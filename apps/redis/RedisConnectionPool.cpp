#include "RedisConnectionPool.h"
#include "RedisConnection.h"
#include "RedisUtils.h"

#include <AmEventDispatcher.h>

#define EPOLL_MAX_EVENTS  2048
#define session_container AmSessionContainer::instance()
#define event_dispatcher  AmEventDispatcher::instance()

bool RedisConnectionPool::log_cmds = false;

int parseReply(redisReply *reply, RedisReply::result_type &result, AmArg &data)
{
    if (!reply) {
        result = RedisReply::IOError;
        return -1;
    }

    // serialize redisReply to AmArg
    if (redis::isReplyError(reply)) {
        result = RedisReply::ErrorReply;
        // data = string("error: ") + string(reply->str,reply->len);
    } else if (redis::isReplyStatus(reply)) {
        result = RedisReply::StatusReply;
        // data = string("status: ") + string(reply->str,reply->len);
    } else {
        result = RedisReply::SuccessReply;
    }

    redisReply2Amarg(data, reply);
    return 0;
}

static void redis_request_cb_static(redisAsyncContext *, void *r, void *privdata)
{
    RedisReplyCtx *ctx   = static_cast<RedisReplyCtx *>(privdata);
    redisReply    *reply = static_cast<redisReply *>(r);

    bool access_error = false;
    if (reply == nullptr) {
        if (!ctx->pool->is_running()) {
            ERROR("%s: I/O error", ctx->session_id.c_str());
        }
    } else if (redis::isReplyError(reply)) {
        ERROR("%s: error: %s", ctx->session_id.c_str(), redis::getReplyError(reply));
        access_error = (strstr(redis::getReplyError(reply), "READONLY") != nullptr);
    }

    RedisReply::result_type result;
    AmArg                   data;
    parseReply(reply, result, data);

    if (RedisConnectionPool::is_cmds_logging_enabled())
        DBG("redis_log: reply: %s", data.print().c_str());

    if (ctx->internal)
        ctx->pool->process_internal_reply(ctx->c, result, ctx->user_data.get(), data);
    else if (ctx->session_id.empty() == false)
        session_container->postEvent(ctx->session_id,
                                     new RedisReply(ctx->conn_id, result, data, ctx->user_data, ctx->user_type_id));

    if (access_error) {
        ERROR("Error Access, reconnect");
        redis::redisAsyncDisconnect(ctx->c->get_async_context());
    }
    if (!ctx->persistent_ctx)
        delete ctx;
}

RedisConnectionPool::RedisConnectionPool(const char *name, const string &queue_name)
    : AmEventFdQueue(this)
    , epoll_fd(-1)
    , name(name)
    , queue_name(queue_name)
    , running(false)
{
    event_dispatcher->addEventQueue(queue_name, this);
}

RedisConnectionPool::~RedisConnectionPool()
{
    CLASS_DBG3("RedisConnectionPool::~RedisConnectionPool()");
    event_dispatcher->delEventQueue(queue_name);

    for (auto &ctx : persistent_reply_contexts)
        delete ctx;

    while (!connections.empty()) {
        delete connections.front();
        connections.pop_front();
    }
}

int RedisConnectionPool::init()
{
    if ((epoll_fd = epoll_create(10)) == -1) {
        ERROR("epoll_create call failed");
        return -1;
    }

    stop_event.link(epoll_fd, true);

    reconnect_timer.link(epoll_fd, true);
    reconnect_timer.set(2e6, true);

    retry_reqs_timer.link(epoll_fd, true);
    retry_reqs_timer.set(0, false);

    epoll_link(epoll_fd, true);
    return 0;
}

void RedisConnectionPool::run()
{
    int                ret;
    void              *p;
    struct epoll_event events[EPOLL_MAX_EVENTS];

    setThreadName(name);

    DBG("start async redis '%s'", name);

    auto self_queue_ptr = dynamic_cast<AmEventFdQueue *>(this);
    running             = true;
    do {
        ret = epoll_wait(epoll_fd, events, EPOLL_MAX_EVENTS, -1);

        if (ret == -1 && errno != EINTR) {
            ERROR("epoll_wait: %s", strerror(errno));
        }

        if (ret < 1)
            continue;

        for (int n = 0; n < ret; ++n) {
            struct epoll_event &e = events[n];
            p                     = e.data.ptr;
            if (p == &reconnect_timer) {
                reconnect_timer.read();
                reconnect();
            } else if (p == &retry_reqs_timer) {
                retry_reqs_timer.read();
                on_retry_reqs_timer();
            } else if (p == &stop_event) {
                process_stop_event();
                stop_event.read();
                running = false;
                break;
            } else if (p == self_queue_ptr) {
                processEvents();
            } else {
                if (!p) {
                    CLASS_ERROR("got event on null connection. ignore");
                    continue;
                }
                auto c = static_cast<RedisConnection *>(p);
                if ((e.events & EPOLLIN) && c->get_async_context()) {
                    redis::redisAsyncHandleRead(c->get_async_context());
                }
                if ((e.events & EPOLLOUT) && c->get_async_context()) {
                    redis::redisAsyncHandleWrite(c->get_async_context());
                }
            }
        }
    } while (running);

    epoll_unlink(epoll_fd);
    close(epoll_fd);

    DBG3("async redis '%s' stopped", name);
}

void RedisConnectionPool::process(AmEvent *ev)
{
    switch (ev->event_id) {
    case E_SYSTEM:
    {
        AmSystemEvent *sys_ev = dynamic_cast<AmSystemEvent *>(ev);
        if (sys_ev && sys_ev->sys_event == AmSystemEvent::ServerShutdown) {
            stop_event.fire();
        }
        return;
    }
    }
}

/** vector<AmArg> event_args consist of Redis command and its arguments
 *  event_args[0] : cmd
 *  event_args[1] : arg0
 *  ...
 *  event_args[N] : argN */
static int perform_event(redisAsyncContext *ac, RedisReplyCtx *ctx, const vector<AmArg> &event_args)
{
    char   *cmd      = nullptr;
    ssize_t cmd_size = args2redis_cmd(event_args, &cmd);

    if (RedisConnectionPool::is_cmds_logging_enabled())
        DBG("redis_log: request: %s", cmd);

    int ret = cmd_size > 0 ? redis::redisAsyncFormattedCommand(ac, &redis_request_cb_static, ctx, cmd, cmd_size) : -1;
    if (cmd)
        free_redis_cmd(cmd);

    return ret;
}

/** vector<AmArg> event_args consist of AmArg arrays of Redis commands and their arguments
 * event_args[0] : [cmd0, arg0, arg1 ... argN]
 * event_args[1] : [cmd1, arg0, arg1 ... argN]
 *  ...
 * event_args[N] : [cmdN, arg0, arg1 ... argN] */
static int perform_multi_event(redisAsyncContext *ac, RedisReplyCtx *ctx, const vector<AmArg> &event_args)
{
    if (redis::redisvAsyncCommand(ac, nullptr, nullptr, "MULTI") != REDIS_OK)
        return -1;

    for (const auto &c : event_args) {
        if (!isArgArray(c)) {
            DBG("MULTI event arg expected Array, got %s", c.getTypeStr());
            continue;
        }

        char  *cmd = nullptr;
        size_t cmd_size;
        int    ret;

        cmd_size = args2redis_cmd(c, &cmd);
        if (cmd_size < 0)
            goto failed;

        if (RedisConnectionPool::is_cmds_logging_enabled())
            DBG("redis_log: request: %s", cmd);

        ret = redis::redisAsyncFormattedCommand(ac, nullptr, nullptr, cmd, cmd_size);
        free_redis_cmd(cmd);

        if (ret != REDIS_OK)
            goto failed;
    }

    if (redis::redisvAsyncCommand(ac, redis_request_cb_static, ctx, "EXEC") == REDIS_OK)
        return 0;

failed:
    redis::redisvAsyncCommand(ac, nullptr, nullptr, "DISCARD");
    return -1;
}

void RedisConnectionPool::process_request_event(RedisRequest &event, RedisConnection *c)
{
    redisAsyncContext *ac = c->get_async_context();
    if (c->is_connected() == false) {
        if (event.session_id.empty() == false)
            session_container->postEvent(
                event.session_id,
                new RedisReply(event.conn_id, RedisReply::NotConnected, AmArg(), event.user_data, event.user_type_id));
        return;
    }

    RedisReplyCtx *ctx = new RedisReplyCtx(c, event, this);
    int            ret = event.event_id == RedisEvent::RequestMulti ? perform_multi_event(ac, ctx, event.args)
                                                                    : perform_event(ac, ctx, event.args);

    if (ret == REDIS_OK) {
        if (event.user_data && event.persistent_ctx) {
            ERROR("%s:%d user_data is not allowed for persistent context. clear it", event.session_id.data(),
                  event.user_type_id);
            event.user_data.reset();
        }

        // set reply ctx for persistent contexts
        if (ctx->persistent_ctx)
            persistent_reply_contexts.push_back(ctx);

    } else { /** FAILED */
        if (ctx->session_id.empty() == false)
            session_container->postEvent(ctx->session_id, new RedisReply(ctx->conn_id, RedisReply::FailedToSend,
                                                                         AmArg(), ctx->user_data, ctx->user_type_id));
        delete ctx;
    }
}

void RedisConnectionPool::process_internal_request(RedisConnection *c, AmObject *user_data, const char *fmt...)
{
    va_list args;
    va_start(args, fmt);
    process_internal_vrequest(c, user_data, fmt, args);
    va_end(args);
}

void RedisConnectionPool::process_internal_vrequest(RedisConnection *c, AmObject *user_data, const char *fmt,
                                                    va_list args)
{
    redisAsyncContext *context = c->get_async_context();
    if (c->is_connected() == false)
        return;

    char *cmd;
    int   ret = redis::redisvFormatCommand(&cmd, fmt, args);
    if (ret <= 0)
        return;

    size_t cmd_size = static_cast<size_t>(ret);
    auto   ctx      = new RedisReplyCtx(c, user_data, this);
    if (REDIS_OK != redis::redisAsyncFormattedCommand(context, &redis_request_cb_static, ctx, cmd, cmd_size)) {
        delete ctx;
        ctx = nullptr;
    }

    if (cmd)
        redis::redisFreeCommand(cmd);
}

void RedisConnectionPool::process_stop_event()
{
    // free instead of disconnect: nobody will process replies for not finished requests
    for (auto &connection : connections)
        if (connection->get_async_context())
            redis::redisAsyncFree(connection->get_async_context());
}

RedisConnection *RedisConnectionPool::addConnection(const string &name, const string &host, int port)
{
    RedisConnection *conn = new RedisConnection(name.c_str(), this);
    if (conn->init(epoll_fd, host, port) != 0) {
        delete conn;
        return 0;
    }

    connections.push_back(conn);
    return conn;
}

void RedisConnectionPool::reconnect()
{
    for (auto &connection : connections)
        if (!connection->is_connected())
            connection->connect();
}

void RedisConnectionPool::init_retry_reqs_timer(unsigned int timeout_ms)
{
    retry_reqs_timer.set(timeout_ms * 1000, false);
}

void RedisConnectionPool::on_stop()
{
    stop_event.fire();
    join();
}

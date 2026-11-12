#include "PostgreSQL.h"

#include "log.h"
#include "AmEventDispatcher.h"

#include "PoolWorker.h"
#include "postgresql_cfg.h"

#include "conn/Connection.h"

#include "query/QueryParams.h"

#include "pg_log.h"
#include "format_helper.h"

#include <vector>
using std::vector;

#define EPOLL_MAX_EVENTS 2048

enum RpcMethodId {
    MethodShowStats,
    MethodShowConfig,
    MethodShowRetransmit,
#ifdef TRANS_LOG_ENABLE
    MethodTransLog,
#endif
    MethodLogPgEvents,
    MethodExecute
};

class PostgreSQLFactory : public AmDynInvokeFactory, public AmConfigFactory {
    PostgreSQLFactory(const string &name)
        : AmDynInvokeFactory(name)
        , AmConfigFactory(name)
    {
        PostgreSQL::instance();
    }
    ~PostgreSQLFactory() { PostgreSQL::dispose(); }

  public:
    DECLARE_FACTORY_INSTANCE(PostgreSQLFactory);

    AmDynInvoke *getInstance() { return PostgreSQL::instance(); }
    int          onLoad() { return PostgreSQL::instance()->onLoad(); }
    void         on_destroy() { PostgreSQL::instance()->stop(true); }

    int configure(const std::string &config) { return PostgreSQL::instance()->configure(config); }

    int reconfigure(const std::string &config) { return PostgreSQL::instance()->reconfigure(config); }
};

EXPORT_PLUGIN_CLASS_FACTORY(PostgreSQLFactory);
EXPORT_PLUGIN_CONF_FACTORY(PostgreSQLFactory);
DEFINE_FACTORY_INSTANCE(PostgreSQLFactory, MOD_NAME);

PostgreSQL *PostgreSQL::_instance = 0;

PostgreSQL *PostgreSQL::instance()
{
    if (_instance == nullptr) {
        _instance = new PostgreSQL();
    }
    return _instance;
}


void PostgreSQL::dispose()
{
    if (_instance != nullptr) {
        delete _instance;
    }
    _instance = nullptr;
}

PostgreSQL::PostgreSQL()
    : AmEventFdQueue(this)
    , ShutdownHandler(MOD_NAME, POSTGRESQL_QUEUE)
    , AmDynInvokeFactory(MOD_NAME)
    , epoll_fd(-1)
{
    external_bindings.preproces_PGParamExecute = preproces_PGParamExecute;
}

PostgreSQL::~PostgreSQL()
{
    AmEventDispatcher::instance()->delEventQueue(events_queue_name);
}

int PostgreSQL::onLoad()
{
    if (init()) {
        ERROR("initialization error");
        return -1;
    }

    AmEventDispatcher::instance()->addEventQueue(events_queue_name, this);

    start();
    return 0;
}

void PostgreSQL::invoke(const string &method, const AmArg &args, AmArg &ret)
{
    if (method == "getBindings") {
        ret.setBorrowedPointer(&external_bindings);
        return;
    }

    throw NotImplemented(method);
}


void cfg_error_callback(cfg_t *cfg, const char *fmt, va_list ap)
{
    char  buf[2048];
    char *s = buf;
    char *e = s + sizeof(buf);

    if (cfg->title) {
        s += snprintf(s, e - s, "%s:%d [%s/%s]: ", cfg->filename, cfg->line, cfg->name, cfg->title);
    } else {
        s += snprintf(s, e - s, "%s:%d [%s]: ", cfg->filename, cfg->line, cfg->name);
    }
    s += vsnprintf(s, e - s, fmt, ap);

    ERROR("%.*s", (int)(s - buf), buf);
}

int PostgreSQL::configure(const std::string &config)
{
    return applyConfig(config, false);
}

int PostgreSQL::reconfigure(const std::string &config)
{
    return applyConfig(config, true);
}

int PostgreSQL::applyConfig(const string &config, bool reload)
{
    cfg_t *cfg = cfg_init(pg_opt, CFGF_NONE);
    if (!cfg)
        return -1;

    switch (cfg_parse_buf(cfg, config.c_str())) {
    case CFG_SUCCESS: break;
    case CFG_PARSE_ERROR:
        ERROR("configuration of module %s parse error", MOD_NAME);
        cfg_free(cfg);
        return -1;
    default:
        ERROR("unexpected error on configuration of module %s processing", MOD_NAME);
        cfg_free(cfg);
        return -1;
    }

    PoolWorkerSettings new_settings;
    new_settings.log_events = cfg_getbool(cfg, PARAM_LOG_PG_EVENTS_NAME);
    new_settings.log_time   = cfg_getint(cfg, PARAM_LOG_TIME_NAME);
    new_settings.log_dir    = cfg_getstr(cfg, PARAM_LOG_DIR_NAME);

    string new_queue_name = cfg_getstr(cfg, PARAM_EVENTS_QUEUE_NAME);

    cfg_free(cfg);

    if (!reload) {
        settings          = new_settings;
        events_queue_name = new_queue_name;
        queue_name        = events_queue_name;
        return 0;
    }

    if (new_queue_name != events_queue_name) {
        WARN("%s change from '%s' to '%s' requires restart", PARAM_EVENTS_QUEUE_NAME, events_queue_name.c_str(),
             new_queue_name.c_str());
    }

    postEvent(new WorkerSettingsEvent(new_settings));
    return 0;
}

int PostgreSQL::init()
{
    if ((epoll_fd = epoll_create(10)) == -1) {
        ERROR("epoll_create call failed");
        return -1;
    }

    epoll_link(epoll_fd, true);
    stop_event.link(epoll_fd, true);

    init_rpc();

    DBG3("PostgreSQL Client initialized");
    return 0;
}

void PostgreSQL::run()
{
    void              *p;
    bool               running;
    struct epoll_event events[EPOLL_MAX_EVENTS];

    setThreadName("pg-client");

    running = true;
    do {
        int ret = epoll_wait(epoll_fd, events, EPOLL_MAX_EVENTS, -1);

        if (ret == -1 && errno != EINTR) {
            ERROR("epoll_wait: %s", strerror(errno));
        }

        if (ret < 1)
            continue;

        for (int n = 0; n < ret; ++n) {
            struct epoll_event &e = events[n];
            p                     = e.data.ptr;

            if (p == static_cast<AmEventFdQueue *>(this)) {
                processEvents();
            } else if (p == &stop_event) {
                stop_event.read();
                running = false;
                break;
            }
        }
        checkShutdownFinished();
    } while (running);

    for (auto &worker : workers)
        destroyWorker(worker.second);
    workers.clear();

    epoll_unlink(epoll_fd);
    close(epoll_fd);

    DBG3("PostgreSQL Client stopped");
}

void PostgreSQL::on_stop()
{
    stop_event.fire();
    join();
}

bool PostgreSQL::showStatistics(const string &connection_id, const AmArg &request_id, const AmArg &params)
{
    postEvent(new JsonRpcRequestEvent(connection_id, request_id, false, MethodShowStats, params));
    return true;
}


bool PostgreSQL::showConfiguration(const string &connection_id, const AmArg &request_id, const AmArg &params)
{
    postEvent(new JsonRpcRequestEvent(connection_id, request_id, false, MethodShowConfig, params));
    return true;
}

bool PostgreSQL::showRetransmits(const std::string &connection_id, const AmArg &request_id, const AmArg &params)
{
    if (!params.size() || !isArgCStr(params[0])) {
        throw AmSession::Exception(500, "usage: postgresql.show.retransmit <worker>");
    }

    postEvent(new JsonRpcRequestEvent(connection_id, request_id, false, MethodShowRetransmit, params));
    return true;
}

bool PostgreSQL::logPgEventsAsync(const string &connection_id, const AmArg &request_id, const AmArg &params)
{
    postEvent(new JsonRpcRequestEvent(connection_id, request_id, false, MethodLogPgEvents, params));
    return true;
}

bool PostgreSQL::execRequest(const string &connection_id, const AmArg &request_id, const AmArg &params)
{
    params.assertArrayFmt("ss");
    postEvent(new JsonRpcRequestEvent(connection_id, request_id, false, MethodExecute, params));
    return true;
}

void PostgreSQL::logPgEventsSync(const AmArg &args, AmArg &ret)
{
    if (args.size() != 1) {
        ret = "argument expected";
        return;
    }

    bool new_value;
    if (!str2bool(arg2str(args[0]), new_value)) {
        ret = format("failed to convert '{}' to bool", arg2str(args[0]));
        return;
    }

    PoolWorkerSettings new_settings = settings;
    new_settings.log_events         = new_value;
    applySettings(new_settings);

    ret = AmArg{
        { "log_pg_events", settings.log_events }
    };
}

void PostgreSQL::applySettings(const PoolWorkerSettings &new_settings)
{
    settings = new_settings;
    for (auto &worker : workers)
        worker.second->postEvent(new WorkerSettingsEvent(settings));
}

void PostgreSQL::requestReconnect(const AmArg &args, AmArg &)
{
    if (!args.size() || !isArgCStr(args[0]) || (args.size() > 1 && !isArgCStr(args[1])) ||
        (args.size() > 1 && strcmp(args[1].asCStr(), "master") && strcmp(args[1].asCStr(), "slave")))
    {
        throw AmSession::Exception(500, "usage: postgresql.request.reconnect <worker name> [master | slave]");
    }

    if (args.size() > 1) {
        PGWorkerPoolCreate::PoolType type =
            (strcmp(args[1].asCStr(), "master") ? PGWorkerPoolCreate::Slave : PGWorkerPoolCreate::Master);
        postEvent(new ResetEvent(args[0].asCStr(), type));
    } else {
        postEvent(new ResetEvent(args[0].asCStr()));
    }
}

void PostgreSQL::resetConnection(const AmArg &args, AmArg &)
{
    if (args.size() != 2 || !isArgCStr(args[0])) {
        throw AmSession::Exception(500, "usage: postgresql.request.reset <worker name> <connection fd>");
    }

    int fd = 0;
    if (isArgInt(args[1]))
        fd = args[1].asInt();
    else if (isArgCStr(args[1])) {
        if (!str2int(args[1].asCStr(), fd)) {
            throw AmSession::Exception(500, "usage: postgresql.request.reset <worker name> <connection fd>");
        }
    } else {
        throw AmSession::Exception(500, "usage: postgresql.request.reset <worker name> <connection fd>");
    }

    postEvent(new ResetEvent(args[0].asCStr(), fd));
}

void PostgreSQL::removeTrans(const AmArg &args, AmArg &)
{
    if (args.size() != 2 || !isArgCStr(args[0])) {
        throw AmSession::Exception(500, "usage: postgresql.request.remove.trans <worker name> <transaction_id>");
    }

    if (!isArgCStr(args[1])) {
        throw AmSession::Exception(500, "usage: postgresql.request.reset.trans <worker name> <transaction_id>");
    }

    postEvent(new ResetEvent(args[0].asCStr(), args[1].asCStr()));
}

#ifdef TRANS_LOG_ENABLE
bool PostgreSQL::transLog(const string &connection_id, const AmArg &request_id, const AmArg &params)
{
    if (params.size() != 3 || !isArgCStr(params[0]) || !isArgCStr(params[2])) {
        throw AmSession::Exception(
            500, "usage: postgresql.request.get_connection_log <worker name> <connection fd> <file path>");
    }

    int fd = 0;
    if (isArgInt(params[1]))
        fd = params[1].asInt();
    else if (isArgCStr(params[1])) {
        if (!str2int(params[1].asCStr(), fd)) {
            throw AmSession::Exception(
                500, "usage: postgresql.request.get_connection_log <worker name> <connection fd> <file path>");
        }
    } else {
        throw AmSession::Exception(
            500, "usage: postgresql.request.get_connection_log <worker name> <connection fd> <file path>");
    }

    postEvent(new JsonRpcRequestEvent(connection_id, request_id, false, MethodTransLog, params));
    return true;
}
#endif

void PostgreSQL::init_rpc_tree()
{
    auto &show = reg_leaf(root, "show");
    reg_method(show, "stats", "show statistics", "", &PostgreSQL::showStatistics, this);
    reg_method(show, "config", "show config", "", &PostgreSQL::showConfiguration, this);
    reg_method(show, "retransmit", "show retransmit queue", "", &PostgreSQL::showRetransmits, this);
    auto &request = reg_leaf(root, "request");
    reg_method(request, "reconnect", "reset pq connection", "", &PostgreSQL::requestReconnect, this);
    reg_method(request, "reset", "reset pq connection", "", &PostgreSQL::resetConnection, this);
    reg_method(request, "execute", "execute query", "", &PostgreSQL::execRequest, this);
    auto &remove = reg_leaf(request, "remove");
    reg_method(remove, "trans", "reset pq transaction", "", &PostgreSQL::removeTrans, this);
#ifdef TRANS_LOG_ENABLE
    reg_method(request, "get_connection_log", "get log of pq connection", "", &PostgreSQL::transLog, this);
#endif
    auto &set = reg_leaf(root, "set");
    reg_method(set, "logPgEvents", "enable/disable pg events logs", "", &PostgreSQL::logPgEventsAsync, this);
}

bool PostgreSQL::process_consuming(AmEvent *ev)
{
    PoolWorkerThread *worker = getEventWorker(ev);
    if (!worker) {
        process(ev);
        return false;
    }

    // pass event ownership to the worker thread
    worker->postEvent(ev);
    return true;
}

void PostgreSQL::process(AmEvent *ev)
{
    switch (ev->event_id) {
    case JSONRPC_EVENT_ID:
        if (auto e = dynamic_cast<JsonRpcRequestEvent *>(ev))
            process_jsonrpc_request(*e);
        break;
    case E_SYSTEM:
    {
        if (AmSystemEvent *sys_ev = dynamic_cast<AmSystemEvent *>(ev)) {
            switch (sys_ev->sys_event) {
            case AmSystemEvent::ServerShutdown: stop_event.fire(); break;
            case AmSystemEvent::GracefulShutdownRequested:
                onShutdownRequested();
                if (isFinished())
                    wakeUpWorkers();
                break;
            case AmSystemEvent::GracefulShutdownCancelled: onShutdownCancelled(); break;
            default:                                       break;
            }
        }
    } break;
    default: process_postgres_event(ev);
    }
}

void PostgreSQL::process_postgres_event(AmEvent *ev)
{
    if (settings.log_events)
        pg_log::log_pg_event(ev);

    switch (ev->event_id) {
    case PGEvent::WorkerDestroy:
    {
        if (PGWorkerDestroy *e = dynamic_cast<PGWorkerDestroy *>(ev))
            onWorkerDestroy(*e);
    } break;
    case PGEvent::Result:
    {
        if (PGResponse *e = dynamic_cast<PGResponse *>(ev))
            onRpcRequestResponse(*e);
    } break;
    case AdditionalTypeEvent::WorkerSettings:
    {
        if (WorkerSettingsEvent *e = dynamic_cast<WorkerSettingsEvent *>(ev))
            applySettings(e->settings);
    } break;
    case PGEvent::Timeout:
    {
        if (PGTimeout *e = dynamic_cast<PGTimeout *>(ev))
            onRpcRequestError("timeout", e->token);
    } break;
    case PGEvent::ResultError:
    {
        if (PGResponseError *e = dynamic_cast<PGResponseError *>(ev))
            onRpcRequestError(e->error, e->token);
    } break;
    }
}

void PostgreSQL::process_jsonrpc_request(JsonRpcRequestEvent &request)
{
    switch (request.method_id) {
    case MethodShowStats: startWorkerRpcRequest(WorkerRpcMethod::Stats, string(), request.params, request); break;
#ifdef TRANS_LOG_ENABLE
    case MethodTransLog:
    {
        AmArg params = request.params;
        params.erase((size_t)0);
        startWorkerRpcRequest(WorkerRpcMethod::ConnectionLog, request.params[0].asCStr(), params, request);
    } break;
#endif
    case MethodShowConfig: startWorkerRpcRequest(WorkerRpcMethod::Config, string(), request.params, request); break;
    case MethodShowRetransmit:
        startWorkerRpcRequest(WorkerRpcMethod::Retransmits, request.params[0].asCStr(), request.params, request);
        break;
    case MethodLogPgEvents:
    {
        AmArg ret;
        logPgEventsSync(request.params, ret);
        postJsonRpcReply(request, ret);
    } break;
    case MethodExecute:
    {
        string      worker_name = request.params[0].asCStr();
        string      func        = request.params[1].asCStr();
        PGQueryData qdata(worker_name, func, false, events_queue_name, AmSession::getNewId());

        PoolWorkerThread *worker = getWorker(worker_name);
        if (!worker) {
            postJsonRpcReply(request, "worker not found", true);
            break;
        }

        auto *ev         = new PGParamExecute(qdata, PGTransactionData(), true);
        auto &query_info = ev->qdata.info[0];
        for (int i = 2; i < request.params.size(); i++)
            query_info.addParam(request.params[i]);
        rpcRequests.emplace(qdata.token, request);
        worker->postEvent(ev);
    } break;
    }
}

void PostgreSQL::replyError(const string &error, const string &sender_id, const string &token)
{
    if (sender_id.empty())
        return;

    auto *ev = new PGResponseError(error, token);

    if (settings.log_events)
        pg_log::log_pg_event(ev);

    AmSessionContainer::instance()->postEvent(sender_id, ev);
}

PoolWorkerThread *PostgreSQL::getWorker(const string &worker_name)
{
    auto it = workers.find(worker_name);
    if (it == workers.end()) {
        ERROR("worker %s not found", worker_name.c_str());
        return nullptr;
    }
    return it->second;
}

PoolWorkerThread *PostgreSQL::getEventWorker(AmEvent *ev)
{
    switch (ev->event_id) {
    case PGEvent::WorkerPoolCreate:
        if (PGWorkerPoolCreate *e = dynamic_cast<PGWorkerPoolCreate *>(ev)) {
            auto it = workers.find(e->worker_name);
            return it != workers.end() ? it->second : createWorker(e->worker_name);
        }
        break;
    case PGEvent::WorkerConfig:
        if (PGWorkerConfig *e = dynamic_cast<PGWorkerConfig *>(ev))
            return getWorker(e->worker_name);
        break;
    case PGEvent::SetSearchPath:
        if (PGSetSearchPath *e = dynamic_cast<PGSetSearchPath *>(ev))
            return getWorker(e->worker_name);
        break;
    case PGEvent::SimpleExecute:
        if (PGExecute *e = dynamic_cast<PGExecute *>(ev)) {
            auto *worker = getWorker(e->qdata.worker_name);
            if (!worker)
                replyError("worker not found", e->qdata.sender_id, e->qdata.token);
            return worker;
        }
        break;
    case PGEvent::ParamExecute:
        if (PGParamExecute *e = dynamic_cast<PGParamExecute *>(ev)) {
            auto *worker = getWorker(e->qdata.worker_name);
            if (!worker) {
                replyError("worker not found", e->qdata.sender_id, e->qdata.token);
                delete e->query;
                e->query = nullptr;
            }
            return worker;
        }
        break;
    case PGEvent::Prepare:
        if (PGPrepare *e = dynamic_cast<PGPrepare *>(ev))
            return getWorker(e->worker_name);
        break;
    case PGEvent::PrepareExec:
        if (PGPrepareExec *e = dynamic_cast<PGPrepareExec *>(ev)) {
            auto *worker = getWorker(e->worker_name);
            if (!worker)
                replyError("worker not found", e->sender_id, e->token);
            return worker;
        }
        break;
    case AdditionalTypeEvent::Reset:
        if (ResetEvent *e = dynamic_cast<ResetEvent *>(ev))
            return getWorker(e->worker_name);
        break;
    }
    return nullptr;
}

PoolWorkerThread *PostgreSQL::createWorker(const string &worker_name)
{
    auto *worker = new PoolWorkerThread(worker_name, getWorkerQueueName(worker_name));
    if (worker->init(settings)) {
        ERROR("failed to init worker %s", worker_name.c_str());
        delete worker;
        return nullptr;
    }

    workers[worker_name] = worker;
    worker->start();
    return worker;
}

void PostgreSQL::destroyWorker(PoolWorkerThread *worker)
{
    // stop accepting events before the thread stop
    AmEventDispatcher::instance()->delEventQueue(worker->getQueueName());
    worker->stop(true);
    delete worker;
}

void PostgreSQL::onWorkerDestroy(const PGWorkerDestroy &e)
{
    auto worker_it = workers.find(e.worker_name);
    if (worker_it != workers.end()) {
        destroyWorker(worker_it->second);
        workers.erase(worker_it);
    } else {
        WARN("worker %s not found", e.worker_name.c_str());
    }
}

WorkerRpcReply::WorkerRpcReply(const JsonRpcRequestEvent &request, WorkerRpcMethod method)
    : connection_id(request.connection_id)
    , request_id(request.id)
    , method(method)
{
    switch (method) {
    case WorkerRpcMethod::Stats:
    case WorkerRpcMethod::Config:        result["workers"]; break;
    case WorkerRpcMethod::ConnectionLog: result = false; break;
    default:                             break;
    }
}

WorkerRpcReply::~WorkerRpcReply()
{
    try {
        postJsonRpcReply(connection_id, request_id, result);
    } catch (const std::exception &e) {
        ERROR("failed to post rpc reply: %s", e.what());
    } catch (...) {
        ERROR("failed to post rpc reply");
    }
}

void WorkerRpcReply::addResult(const string &worker_name, const AmArg &worker_result)
{
    std::lock_guard<std::mutex> lock(mutex);

    switch (method) {
    case WorkerRpcMethod::Stats:
    case WorkerRpcMethod::Config: result["workers"][worker_name.c_str()] = worker_result; break;
    default:                      result = worker_result; break;
    }
}

void PostgreSQL::startWorkerRpcRequest(WorkerRpcMethod method, const string &worker_name, const AmArg &params,
                                       const JsonRpcRequestEvent &request)
{
    // the reply is sent when the last worker releases the request event
    auto reply = std::make_shared<WorkerRpcReply>(request, method);

    if (worker_name.empty()) {
        for (auto &w : workers)
            w.second->postEvent(new WorkerRpcRequestEvent(method, params, reply));
    } else if (auto it = workers.find(worker_name); it != workers.end()) {
        it->second->postEvent(new WorkerRpcRequestEvent(method, params, reply));
    }
}

void PostgreSQL::onRpcRequestResponse(const PGResponse &e)
{
    auto it = rpcRequests.find(e.token);
    if (it != rpcRequests.end()) {
        postJsonRpcReply(it->second.connection_id, it->second.id, e.result);
        rpcRequests.erase(it);
    }
}

void PostgreSQL::onRpcRequestError(const string &err, const string &token)
{
    auto it = rpcRequests.find(token);
    if (it != rpcRequests.end()) {
        postJsonRpcReply(it->second.connection_id, it->second.id, err, true);
        rpcRequests.erase(it);
    }
}


void PostgreSQL::checkShutdownFinished()
{
    if (!isShutdownMode())
        return;

    checkFinished();
    if (isFinished())
        wakeUpWorkers();
}

void PostgreSQL::wakeUpWorkers()
{
    // wake up the workers
    // pass nullptr, so worker will call it's checkFinished()
    for (auto &worker : workers)
        worker.second->postEvent(nullptr);
}

uint64_t PostgreSQL::get_active_tasks_count()
{
    uint64_t tasks = 0;

    m_queue.lock();
    tasks += ev_queue.size();
    m_queue.unlock();

    return tasks;
}

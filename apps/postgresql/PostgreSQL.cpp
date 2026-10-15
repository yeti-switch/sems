#include "PostgreSQL.h"

#include "log.h"
#include "AmEventDispatcher.h"

#include "PoolWorker.h"
#include "postgresql_cfg.h"

#include "conn/Connection.h"

#include "trans/NonTransaction.h"
#include "trans/DbTransaction.h"
#include "trans/PreparedTransaction.h"

#include "query/QueryChain.h"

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

IQuery *PostgreSQL::preproces_PGParamExecute(const PGParamExecute &e)
{
    QueryParams *qparams = new QueryParams(e.qdata.info[0].query, e.qdata.info[0].single, e.prepared);
    qparams->addParams(getParams(e.qdata.info[0].params));
    IQuery *query = qparams;
    if (e.qdata.info.size() > 1) {
        QueryChain *chain = new QueryChain(query);
        for (size_t i = 1; i < e.qdata.info.size(); i++) {
            qparams = new QueryParams(e.qdata.info[i].query, e.qdata.info[i].single, e.prepared);
            qparams->addParams(getParams(e.qdata.info[i].params));
            chain->addQuery(qparams);
        }
        query = chain;
    }
    return query;
}

PostgreSQL::PostgreSQL()
    : AmEventFdQueue(this)
    , ShutdownHandler(MOD_NAME, POSTGRESQL_QUEUE)
    , AmDynInvokeFactory(MOD_NAME)
    , epoll_fd(-1)
    , log_time(0)
    , log_pg_events(false)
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

    log_time          = cfg_getint(cfg, PARAM_LOG_TIME_NAME);
    log_dir           = cfg_getstr(cfg, PARAM_LOG_DIR_NAME);
    events_queue_name = cfg_getstr(cfg, PARAM_EVENTS_QUEUE_NAME);
    log_pg_events     = cfg_getbool(cfg, PARAM_LOG_PG_EVENTS_NAME);

    // for ShutdownHandler
    queue_name = events_queue_name;

    cfg_free(cfg);
    return 0;
}

int PostgreSQL::reconfigure(const std::string &config)
{
    return configure(config);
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
            } else {
                for (auto &worker : workers) {
                    if (worker.second->processEvent(p))
                        break;
                }
            }
        }
        checkFinished();
        for (auto &worker : workers)
            worker.second->applyTimer();
    } while (running);

    {
        for (auto &worker : workers)
            delete worker.second;
        workers.clear();
    }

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

void PostgreSQL::showStats(const AmArg &, AmArg &ret)
{
    AmArg &wrs_arr = ret["workers"];
    for (auto &dest : workers) {
        AmArg &worker = wrs_arr[dest.first.c_str()];
        dest.second->getStats(worker);
    }
}

#ifdef TRANS_LOG_ENABLE
void PostgreSQL::getConnectionLog(const AmArg &params, AmArg &ret)
{
    bool res = false;
    // AmArg& wrs_arr = ret["workers"];
    for (auto &dest : workers) {
        if (dest.first == params[0].asCStr()) {
            AmArg p = params;
            p.erase((size_t)0);
            res = dest.second->getConnectionLog(p);
        }
    }
    ret = res;
}
std::string PostgreSQL::getConnectionLogPath()
{
    return log_dir;
}
#endif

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

void PostgreSQL::showConfig(const AmArg &, AmArg &ret)
{
    AmArg &wrs_arr = ret["workers"];
    for (auto &dest : workers) {
        AmArg &worker = wrs_arr[dest.first.c_str()];
        dest.second->getConfig(worker);
    }
}

void PostgreSQL::showRetransmit(const AmArg &params, AmArg &ret)
{
    for (auto &dest : workers) {
        if (dest.first == params[0].asCStr()) {
            dest.second->getRetransmits(ret);
        }
    }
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

    log_pg_events = new_value;
    for (auto &worker : workers)
        worker.second->setLogEvents(new_value);

    ret = AmArg{
        { "log_pg_events", log_pg_events }
    };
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
            case AmSystemEvent::ServerShutdown:            stop_event.fire(); break;
            case AmSystemEvent::GracefulShutdownRequested: onShutdownRequested(); break;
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
    if (log_pg_events)
        DBG(pg_log::print_pg_event(ev).c_str());

    switch (ev->event_id) {
    case PGEvent::WorkerPoolCreate:
    {
        if (PGWorkerPoolCreate *e = dynamic_cast<PGWorkerPoolCreate *>(ev))
            onWorkerPoolCreate(*e);
    } break;
    case PGEvent::WorkerConfig:
    {
        if (PGWorkerConfig *e = dynamic_cast<PGWorkerConfig *>(ev))
            onWorkerConfig(*e);
    } break;
    case PGEvent::WorkerDestroy:
    {
        if (PGWorkerDestroy *e = dynamic_cast<PGWorkerDestroy *>(ev))
            onWorkerDestroy(*e);
    } break;
    case PGEvent::SetSearchPath:
    {
        if (PGSetSearchPath *e = dynamic_cast<PGSetSearchPath *>(ev))
            onSetSearchPath(*e);
    }
    case PGEvent::SimpleExecute:
    {
        if (PGExecute *e = dynamic_cast<PGExecute *>(ev))
            onSimpleExecute(*e);
    } break;
    case PGEvent::ParamExecute:
    {
        if (PGParamExecute *e = dynamic_cast<PGParamExecute *>(ev))
            onParamExecute(*e);
    } break;
    case PGEvent::Prepare:
    {
        if (PGPrepare *e = dynamic_cast<PGPrepare *>(ev))
            onPrepare(*e);
    } break;
    case PGEvent::PrepareExec:
    {
        if (PGPrepareExec *e = dynamic_cast<PGPrepareExec *>(ev))
            onPrepareExecute(*e);
    } break;
    case PGEvent::Result:
    {
        if (PGResponse *e = dynamic_cast<PGResponse *>(ev))
            onRpcRequestResponse(*e);
    } break;
    case PGEvent::Timeout:
    {
        if (PGTimeout *e = dynamic_cast<PGTimeout *>(ev))
            onRpcRequestError("timeout", e->token);
    }
    case PGEvent::ResultError:
    {
        if (PGResponseError *e = dynamic_cast<PGResponseError *>(ev))
            onRpcRequestError(e->error, e->token);
    }
    case AdditionalTypeEvent::Reset:
    {
        if (ResetEvent *e = dynamic_cast<ResetEvent *>(ev))
            onReset(*e);
    } break;
    }
}

void PostgreSQL::process_jsonrpc_request(JsonRpcRequestEvent &request)
{
    switch (request.method_id) {
    case MethodShowStats:
    {
        AmArg ret;
        showStats(request.params, ret);
        postJsonRpcReply(request, ret);
    } break;
#ifdef TRANS_LOG_ENABLE
    case MethodTransLog:
    {
        AmArg ret;
        getConnectionLog(request.params, ret);
        postJsonRpcReply(request, ret);
    } break;
#endif
    case MethodShowConfig:
    {
        AmArg ret;
        showConfig(request.params, ret);
        postJsonRpcReply(request, ret);
    } break;
    case MethodShowRetransmit:
    {
        AmArg ret;
        showRetransmit(request.params, ret);
        postJsonRpcReply(request, ret);
    } break;
    case MethodLogPgEvents:
    {
        AmArg ret;
        logPgEventsSync(request.params, ret);
        postJsonRpcReply(request, ret);
    } break;
    case MethodExecute:
    {
        string         worker_name = request.params[0].asCStr();
        string         func        = request.params[1].asCStr();
        PGQueryData    qdata(worker_name, func, false, events_queue_name, AmSession::getNewId());
        PGParamExecute ev         = PGParamExecute(qdata, PGTransactionData(), true);
        auto          &query_info = ev.qdata.info[0];
        for (int i = 2; i < request.params.size(); i++)
            query_info.addParam(request.params[i]);
        rpcRequests.emplace(qdata.token, request);
        onParamExecute(ev);
    } break;
    }
}

PoolWorker *PostgreSQL::getWorker(const PGQueryData &e)
{
    if (workers.find(e.worker_name) == workers.end()) {
        ERROR("worker %s not found", e.worker_name.c_str());
        if (!e.sender_id.empty()) {
            auto *ev = new PGResponseError("worker not found", e.token);

            if (log_pg_events)
                DBG(pg_log::print_pg_event(ev).c_str());

            AmSessionContainer::instance()->postEvent(e.sender_id, ev);
        }
        return 0;
    }
    return workers[e.worker_name];
}

bool PostgreSQL::checkQueryData(const PGQueryData &data)
{
    if (data.info.empty()) {
        auto *ev = new PGResponseError("absent query", data.token);

        if (log_pg_events)
            DBG(pg_log::print_pg_event(ev).c_str());

        AmSessionContainer::instance()->postEvent(data.sender_id, ev);
        return false;
    }
    return true;
}

void PostgreSQL::onWorkerPoolCreate(const PGWorkerPoolCreate &e)
{
    PoolWorker *worker = 0;
    if (workers.find(e.worker_name) == workers.end()) {
        worker                 = new PoolWorker(e.worker_name, epoll_fd);
        workers[e.worker_name] = worker;
        worker->init();
        worker->setLogEvents(log_pg_events);
    }
    worker = workers[e.worker_name];
    worker->createPool(e.type, e.pool);
}

void PostgreSQL::onSimpleExecute(const PGExecute &e)
{
    if (!checkQueryData(e.qdata))
        return;

    PoolWorker *worker = getWorker(e.qdata);
    if (!worker)
        return;

    IQuery *query = new QueryParams(e.qdata.info[0].query, e.qdata.info[0].single, false);
    if (e.qdata.info.size() > 1) {
        QueryChain *chain = new QueryChain(query);
        for (size_t i = 1; i < e.qdata.info.size(); i++) {
            chain->addQuery(new QueryParams(e.qdata.info[i].query, e.qdata.info[i].single, false));
        }
        query = chain;
    }

    Transaction *trans = 0;
    if (!e.tdata.use_transaction)
        trans = new NonTransaction(worker);
    else
        trans = createDbTransaction(worker, e.tdata.il, e.tdata.wp);

    trans->exec(query);
    worker->runTransaction(trans, e.qdata.sender_id, e.qdata.token);
}

void PostgreSQL::onParamExecute(const PGParamExecute &e)
{
    if (!checkQueryData(e.qdata))
        return;

    PoolWorker *worker = getWorker(e.qdata);
    if (worker) {
        // use preprocessed query if available
        auto query = e.query ? e.query : preproces_PGParamExecute(e);

        Transaction *trans = 0;
        if (!e.tdata.use_transaction)
            trans = new NonTransaction(worker);
        else
            trans = createDbTransaction(worker, e.tdata.il, e.tdata.wp);

        trans->exec(query);
        worker->runTransaction(trans, e.qdata.sender_id, e.qdata.token);
    }
}

void PostgreSQL::onPrepare(const PGPrepare &e)
{
    PGQueryData data(e.worker_name, e.pdata.query, false, "");
    PoolWorker *worker = getWorker(data);
    if (worker) {
        worker->runPrepared(e.pdata);
    }
}

void PostgreSQL::onPrepareExecute(const PGPrepareExec &e)
{
    PoolWorker *worker = getWorker(PGQueryData(e.worker_name, e.sender_id, e.token));
    if (worker) {
        worker->runTransaction(new PreparedTransaction(e, worker), e.sender_id, e.token);
    }
}

void PostgreSQL::onWorkerDestroy(const PGWorkerDestroy &e)
{
    auto worker_it = workers.find(e.worker_name);
    if (worker_it != workers.end()) {
        delete worker_it->second;
        workers.erase(worker_it);
    } else {
        WARN("worker %s not found", e.worker_name.c_str());
    }
}

void PostgreSQL::onWorkerConfig(const PGWorkerConfig &e)
{
    if (workers.find(e.worker_name) == workers.end()) {
        ERROR("worker %s not found", e.worker_name.c_str());
        return;
    }
    PoolWorker *worker = workers[e.worker_name];
    worker->configure(e);
}

void PostgreSQL::onSetSearchPath(const PGSetSearchPath &e)
{
    if (workers.find(e.worker_name) == workers.end()) {
        ERROR("worker %s not found", e.worker_name.c_str());
        return;
    }
    PoolWorker *worker = workers[e.worker_name];
    worker->setSearchPath(e.search_pathes);
}

void PostgreSQL::onReset(const ResetEvent &e)
{
    for (auto &dest : workers) {
        if (dest.first == e.worker_name) {
            if (e.type == ResetEvent::PoolTypeReset) {
                dest.second->resetPools(e.data.type);
            } else if (e.type == ResetEvent::FdReset) {
                dest.second->resetConnection(e.data.fd);
            } else if (e.type == ResetEvent::TransRemove) {
                dest.second->removeTrans(e.data.trans_id);
            } else {
                dest.second->resetPools();
            }
        }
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


uint64_t PostgreSQL::get_active_tasks_count()
{
    uint64_t tasks = 0;

    m_queue.lock();
    tasks += ev_queue.size();
    m_queue.unlock();

    for (const auto &w : workers)
        tasks += w.second->getActiveTasksCount();

    return tasks;
}

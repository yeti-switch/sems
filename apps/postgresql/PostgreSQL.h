#pragma once

#include <ampi/PostgreSqlAPI.h>
#include <AmApi.h>
#include <AmEventFdQueue.h>
#include <RpcTreeHandler.h>
#include "ShutdownHandler.h"
#include "ConnectionPool.h"
#include "PoolWorkerThread.h"

#include <string>
#include <map>
#include <memory>
#include <mutex>
using std::map;
using std::string;

#define MOD_NAME "postgresql"

enum AdditionalTypeEvent { Reset = PGEvent::MaxType, WorkerRpcRequest, WorkerSettings };

class ResetEvent : public PGEvent {
  public:
    union {
        PGWorkerPoolCreate::PoolType type;
        int                          fd;
        char                        *trans_id;
    } data;
    enum { PoolTypeReset, PoolsReset, FdReset, TransRemove } type;
    string worker_name;

    ResetEvent(const string &name, PGWorkerPoolCreate::PoolType type)
        : PGEvent(AdditionalTypeEvent::Reset)
        , type(PoolTypeReset)
        , worker_name(name)
    {
        data.type = type;
    }

    ResetEvent(const string &name, const string &trans_id)
        : PGEvent(AdditionalTypeEvent::Reset)
        , type(TransRemove)
        , worker_name(name)
    {
        data.trans_id = strdup(trans_id.c_str());
    }

    ResetEvent(const string &name)
        : PGEvent(AdditionalTypeEvent::Reset)
        , type(PoolsReset)
        , worker_name(name)
    {
        data.fd = -1;
    }

    ResetEvent(const string &name, int fd)
        : PGEvent(AdditionalTypeEvent::Reset)
        , type(FdReset)
        , worker_name(name)
    {
        data.fd = fd;
    }

    ~ResetEvent()
    {
        if (type == TransRemove)
            free(data.trans_id);
    }
};

enum class WorkerRpcMethod { Stats, Config, Retransmits, ConnectionLog };

class WorkerSettingsEvent : public PGEvent {
  public:
    PoolWorkerSettings settings;

    WorkerSettingsEvent(const PoolWorkerSettings &settings)
        : PGEvent(AdditionalTypeEvent::WorkerSettings)
        , settings(settings)
    {
    }
};

class WorkerRpcReply {
    string          connection_id;
    AmArg           request_id;
    WorkerRpcMethod method;
    std::mutex      mutex;
    AmArg           result;

  public:
    WorkerRpcReply(const JsonRpcRequestEvent &request, WorkerRpcMethod method);
    ~WorkerRpcReply();

    void addResult(const string &worker_name, const AmArg &worker_result);
};

class WorkerRpcRequestEvent : public PGEvent {
  public:
    WorkerRpcMethod                 method;
    AmArg                           params;
    std::shared_ptr<WorkerRpcReply> reply;

    WorkerRpcRequestEvent(WorkerRpcMethod method, const AmArg &params, const std::shared_ptr<WorkerRpcReply> &reply)
        : PGEvent(AdditionalTypeEvent::WorkerRpcRequest)
        , method(method)
        , params(params)
        , reply(reply)
    {
    }
};

class PostgreSQL : public AmThread,
                   public AmEventFdQueue,
                   public AmEventHandler,
                   public RpcTreeHandler,
                   public ShutdownHandler,
                   public AmDynInvokeFactory {
    friend class PostgreSQLFactory;
    static PostgreSQL *_instance;

    AmEventFd                        stop_event;
    map<string, PoolWorkerThread *>  workers;
    map<string, JsonRpcRequestEvent> rpcRequests;
    int                              epoll_fd;

    PoolWorkerSettings settings;
    string             events_queue_name;

    int init();
    int applyConfig(const string &config, bool reload);

    PoolWorkerThread *getWorker(const string &worker_name);
    void              replyError(const string &error, const string &sender_id, const string &token);
    PoolWorkerThread *getEventWorker(AmEvent *ev);
    PoolWorkerThread *createWorker(const string &worker_name);
    void              destroyWorker(PoolWorkerThread *worker);

    void onWorkerDestroy(const PGWorkerDestroy &e);
    void checkShutdownFinished();
    void wakeUpWorkers();

    void startWorkerRpcRequest(WorkerRpcMethod method, const string &worker_name, const AmArg &params,
                               const JsonRpcRequestEvent &request);
    void onRpcRequestResponse(const PGResponse &e);
    void onRpcRequestError(const string &err, const string &token);

    PGBindings external_bindings;

  public:
    PostgreSQL();
    ~PostgreSQL();

    static PostgreSQL *instance();
    static void        dispose();
    AmDynInvoke       *getInstance() override { return static_cast<AmDynInvoke *>(instance()); }
    void               invoke(const string &method, const AmArg &args, AmArg &ret) override;

    int onLoad() override;
    int configure(const string &config);
    int reconfigure(const string &config);

    string getWorkerQueueName(const string &worker_name) const { return events_queue_name + "/" + worker_name; }

    void run() override;
    void on_stop() override;

    void logPgEventsSync(const AmArg &args, AmArg &ret);
    void applySettings(const PoolWorkerSettings &new_settings);

    async_rpc_handler showStatistics;
    async_rpc_handler showConfiguration;
    async_rpc_handler showRetransmits;
    async_rpc_handler logPgEventsAsync;
    async_rpc_handler execRequest;
    rpc_handler       requestReconnect;
    rpc_handler       resetConnection;
    rpc_handler       removeTrans;
#ifdef TRANS_LOG_ENABLE
    async_rpc_handler transLog;
#endif

    void init_rpc_tree() override;

    bool process_consuming(AmEvent *ev) override;
    void process(AmEvent *ev) override;
    void process_postgres_event(AmEvent *ev);
    void process_jsonrpc_request(JsonRpcRequestEvent &request);

    uint64_t get_active_tasks_count() override;
};

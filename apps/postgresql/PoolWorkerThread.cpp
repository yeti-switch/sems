#include "PoolWorkerThread.h"

#include <AmEventDispatcher.h>
#include <AmSessionContainer.h>

#include "PostgreSQL.h"

#include "trans/NonTransaction.h"
#include "trans/DbTransaction.h"
#include "trans/PreparedTransaction.h"

#include "query/QueryChain.h"
#include "query/QueryParams.h"

#include "pg_log.h"

#define EPOLL_MAX_EVENTS 2048

PoolWorkerThread::PoolWorkerThread(const string &name, const string &queue_name)
    : AmEventFdQueue(this)
    , ShutdownHandler(name, queue_name)
    , epoll_fd(-1)
{
}

PoolWorkerThread::~PoolWorkerThread()
{
    processor.unregisterShutdownHandler(this);

    // the thread is joined here, so it is safe to destroy worker from the caller thread
    worker.reset();

    if (epoll_fd != -1) {
        epoll_unlink(epoll_fd);
        close(epoll_fd);
    }
}

int PoolWorkerThread::init(bool log_events)
{
    if ((epoll_fd = epoll_create(10)) == -1) {
        ERROR("worker %s: epoll_create call failed", name.c_str());
        return -1;
    }

    epoll_link(epoll_fd, true);
    stop_event.link(epoll_fd, true);

    worker = std::make_unique<PoolWorker>(name, epoll_fd);
    worker->init();
    worker->setLogEvents(log_events);

    if (!AmEventDispatcher::instance()->addEventQueue(queue_name, this)) {
        ERROR("worker %s: failed to register events queue %s", name.c_str(), queue_name.c_str());
        return -1;
    }

    return 0;
}

void PoolWorkerThread::run()
{
    void              *p;
    bool               running;
    struct epoll_event events[EPOLL_MAX_EVENTS];

    setThreadName(("pg-" + name).substr(0, THREAD_NAME_LEN - 1).c_str());

    checkFinished();

    running = true;
    do {
        int ret = epoll_wait(epoll_fd, events, EPOLL_MAX_EVENTS, -1);

        if (ret == -1 && errno != EINTR) {
            ERROR("worker %s: epoll_wait: %s", name.c_str(), strerror(errno));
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
                worker->processEvent(p);
            }
        }
        worker->applyTimer();

        checkFinished();
    } while (running);

    DBG3("worker %s thread stopped", name.c_str());
}

void PoolWorkerThread::on_stop()
{
    stop_event.fire();
    join();
}

uint64_t PoolWorkerThread::get_active_tasks_count()
{
    uint64_t tasks = 0;

    // the dispatcher queue may contain tasks for this worker
    if (!PostgreSQL::instance()->isFinished())
        tasks++;

    m_queue.lock();
    tasks += ev_queue.size();
    m_queue.unlock();

    tasks += worker->getActiveTasksCount();

    return tasks;
}

void PoolWorkerThread::process(AmEvent *ev)
{
    if (worker->getLogEvents())
        DBG(pg_log::print_pg_event(ev).c_str());

    switch (ev->event_id) {
    case PGEvent::WorkerPoolCreate:
        if (PGWorkerPoolCreate *e = dynamic_cast<PGWorkerPoolCreate *>(ev))
            worker->createPool(e->type, e->pool);
        break;
    case PGEvent::WorkerConfig:
        if (PGWorkerConfig *e = dynamic_cast<PGWorkerConfig *>(ev))
            worker->configure(*e);
        break;
    case PGEvent::SetSearchPath:
        if (PGSetSearchPath *e = dynamic_cast<PGSetSearchPath *>(ev))
            worker->setSearchPath(e->search_pathes);
        break;
    case PGEvent::SimpleExecute:
        if (PGExecute *e = dynamic_cast<PGExecute *>(ev))
            onSimpleExecute(*e);
        break;
    case PGEvent::ParamExecute:
        if (PGParamExecute *e = dynamic_cast<PGParamExecute *>(ev))
            onParamExecute(*e);
        break;
    case PGEvent::Prepare:
        if (PGPrepare *e = dynamic_cast<PGPrepare *>(ev))
            worker->runPrepared(e->pdata);
        break;
    case PGEvent::PrepareExec:
        if (PGPrepareExec *e = dynamic_cast<PGPrepareExec *>(ev))
            onPrepareExecute(*e);
        break;
    case AdditionalTypeEvent::Reset:
        if (ResetEvent *e = dynamic_cast<ResetEvent *>(ev))
            onReset(*e);
        break;
    case AdditionalTypeEvent::WorkerRpcRequest:
        if (WorkerRpcRequestEvent *e = dynamic_cast<WorkerRpcRequestEvent *>(ev))
            onRpcRequest(*e);
        break;
    case E_SYSTEM:
        if (AmSystemEvent *e = dynamic_cast<AmSystemEvent *>(ev))
            onSystemEvent(*e);
        break;
    default: WARN("worker %s: unexpected event %d", name.c_str(), ev->event_id);
    }
}

void PoolWorkerThread::replyError(const string &error, const string &sender_id, const string &token)
{
    auto *ev = new PGResponseError(error, token);

    if (worker->getLogEvents())
        DBG(pg_log::print_pg_event(ev).c_str());

    AmSessionContainer::instance()->postEvent(sender_id, ev);
}

bool PoolWorkerThread::checkShutdown(const string &sender_id, const string &token)
{
    if (finished) {
        replyError("worker is shutting down", sender_id, token);
        return false;
    }
    return true;
}

bool PoolWorkerThread::checkQueryData(const PGQueryData &data)
{
    if (!checkShutdown(data.sender_id, data.token))
        return false;

    if (data.info.empty()) {
        replyError("absent query", data.sender_id, data.token);
        return false;
    }
    return true;
}

void PoolWorkerThread::onSimpleExecute(const PGExecute &e)
{
    if (!checkQueryData(e.qdata))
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
        trans = new NonTransaction(worker.get());
    else
        trans = createDbTransaction(worker.get(), e.tdata.il, e.tdata.wp);

    trans->exec(query);
    worker->runTransaction(trans, e.qdata.sender_id, e.qdata.token);
}

void PoolWorkerThread::onParamExecute(const PGParamExecute &e)
{
    if (!checkQueryData(e.qdata)) {
        delete e.query;
        return;
    }

    // use preprocessed query if available
    auto query = e.query ? e.query : PostgreSQL::preproces_PGParamExecute(e);

    Transaction *trans = 0;
    if (!e.tdata.use_transaction)
        trans = new NonTransaction(worker.get());
    else
        trans = createDbTransaction(worker.get(), e.tdata.il, e.tdata.wp);

    trans->exec(query);
    worker->runTransaction(trans, e.qdata.sender_id, e.qdata.token);
}

void PoolWorkerThread::onPrepareExecute(const PGPrepareExec &e)
{
    if (!checkShutdown(e.sender_id, e.token))
        return;

    worker->runTransaction(new PreparedTransaction(e, worker.get()), e.sender_id, e.token);
}

void PoolWorkerThread::onReset(const ResetEvent &e)
{
    switch (e.type) {
    case ResetEvent::PoolTypeReset: worker->resetPools(e.data.type); break;
    case ResetEvent::FdReset:       worker->resetConnection(e.data.fd); break;
    case ResetEvent::TransRemove:   worker->removeTrans(e.data.trans_id); break;
    default:                        worker->resetPools();
    }
}

void PoolWorkerThread::onSystemEvent(const AmSystemEvent &e)
{
    switch (e.sys_event) {
    case AmSystemEvent::GracefulShutdownRequested: onShutdownRequested(); break;
    case AmSystemEvent::GracefulShutdownCancelled: onShutdownCancelled(); break;
    case AmSystemEvent::ServerShutdown:
        // the thread is stopped by PostgreSQL::destroyWorker()
        break;
    default: break;
    }
}

void PoolWorkerThread::onRpcRequest(const WorkerRpcRequestEvent &e)
{
    AmArg result;

    switch (e.method) {
    case WorkerRpcMethod::Stats:       worker->getStats(result); break;
    case WorkerRpcMethod::Config:      worker->getConfig(result); break;
    case WorkerRpcMethod::Retransmits: worker->getRetransmits(result); break;
#ifdef TRANS_LOG_ENABLE
    case WorkerRpcMethod::ConnectionLog: result = worker->getConnectionLog(e.params); break;
#endif
    case WorkerRpcMethod::SetLogEvents: worker->setLogEvents(e.params.asBool()); break;
    default:                            break;
    }

    if (e.reply)
        e.reply->addResult(name, result);
}

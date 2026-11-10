#pragma once

#include <ampi/PostgreSqlAPI.h>
#include <AmThread.h>
#include <AmEventFdQueue.h>
#include <ShutdownHandler.h>

#include "PoolWorker.h"

#include <memory>
#include <string>

using std::string;

class ResetEvent;

class PoolWorkerThread : public AmThread, public AmEventFdQueue, public AmEventHandler, public ShutdownHandler {
    int                         epoll_fd;
    AmEventFd                   stop_event;
    std::unique_ptr<PoolWorker> worker;

    bool checkQueryData(const PGQueryData &data);

    void onSimpleExecute(const PGExecute &e);
    void onParamExecute(const PGParamExecute &e);
    void onPrepareExecute(const PGPrepareExec &e);
    void onReset(const ResetEvent &e);
    void onSystemEvent(const AmSystemEvent &e);

  protected:
    // ShutdownHandler
    uint64_t get_active_tasks_count() override;

  public:
    PoolWorkerThread(const string &name, const string &queue_name);
    ~PoolWorkerThread();

    int init(bool log_events);

    void run() override;
    void on_stop() override;

    void process(AmEvent *ev) override;

    // TODO: not thread-safe, must be replaced by requests to the worker thread
    PoolWorker *getWorker() { return worker.get(); }
};

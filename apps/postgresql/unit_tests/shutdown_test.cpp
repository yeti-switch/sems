#include "PGHandler.h"
#include "WorkerHandler.h"
#include "../PostgreSQL.h"

#include <AmLcConfig.h>
#include <AmEventDispatcher.h>
#include <ShutdownHandlersProcessor.h>

#define SHUTDOWN_GUARD_QUEUE "pg_unit_shutdown_guard"
#define LONG_QUERY           "SELECT pg_sleep(1)"

class ShutdownTestGuard : public AmEventFdQueue, public AmEventHandler, public ShutdownHandler {
  protected:
    uint64_t get_active_tasks_count() override { return 1; }

  public:
    ShutdownTestGuard()
        : AmEventFdQueue(this)
        , ShutdownHandler(SHUTDOWN_GUARD_QUEUE, SHUTDOWN_GUARD_QUEUE)
    {
        AmEventDispatcher::instance()->addEventQueue(SHUTDOWN_GUARD_QUEUE, this);
    }

    ~ShutdownTestGuard()
    {
        cancel();
        AmEventDispatcher::instance()->delEventQueue(SHUTDOWN_GUARD_QUEUE);
    }

    void process(AmEvent *) override {}

    void request()
    {
        AmConfig.shutdown_mode = true;
        AmConfig.shutdown_handlers_processor.onShutdownRequested();
    }

    void cancel()
    {
        if (!AmConfig.shutdown_mode)
            return;
        AmConfig.shutdown_mode = false;
        AmConfig.shutdown_handlers_processor.onShutdownCancelled();
    }
};

static AmArg workerShutdownStatus(const string &worker_name)
{
    string queue_name = PostgreSQL::instance()->getWorkerQueueName(worker_name);
    AmArg  status;
    AmConfig.shutdown_handlers_processor.getStatus(status);
    for (size_t i = 0; i < status.size(); i++) {
        if (queue_name == status[i]["queue_name"].asCStr())
            return status[i];
    }
    return AmArg();
}

static bool waitWorkerShutdownStatus(const string &worker_name, const std::function<bool(const AmArg &)> &pred,
                                     int timeout_ms = 3000)
{
    for (int t = 0; t < timeout_ms; t += 10) {
        if (pred(workerShutdownStatus(worker_name)))
            return true;
        usleep(10000);
    }
    INFO("worker %s shutdown status: %s", worker_name.c_str(), AmArg::print(workerShutdownStatus(worker_name)).c_str());
    return false;
}

static bool isFinished(const AmArg &s)
{
    return isArgStruct(s) && s["finished"].asBool();
}

static bool isNotFinished(const AmArg &s)
{
    return isArgStruct(s) && s["shutdown_mode"].asBool() && !s["finished"].asBool();
}

static bool waitWorkerReady(const string &worker_name)
{
    AmArg stats;
    showStatsSync(stats);
    return stats["workers"].hasMember(worker_name.c_str());
}

static void createWorker(const string &name, const string &address)
{
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 1;
    PostgreSQL::instance()->postEvent(new PGWorkerPoolCreate(name, PGWorkerPoolCreate::Master, pool));
}

TEST_F(PostgresqlTest, WorkerShutdownIdleTest)
{
    ASSERT_TRUE(waitWorkerReady(WORKER_POOL_NAME));

    ShutdownTestGuard guard;
    guard.request();

    ASSERT_TRUE(waitWorkerShutdownStatus(WORKER_POOL_NAME, isFinished));
}

TEST_F(PostgresqlTest, WorkerShutdownBusyTest)
{
    WorkerHandler::instance().set_expected_events({ PGEvent::Result });

    PGQueryData qdata(WORKER_POOL_NAME, LONG_QUERY, false, WORKER_HANDLER_QUEUE, "token shutdown busy test");
    PostgreSQL::instance()->postEvent(new PGExecute(qdata, PGTransactionData()));
    ASSERT_TRUE(waitWorkerReady(WORKER_POOL_NAME));

    ShutdownTestGuard guard;
    guard.request();

    ASSERT_TRUE(waitWorkerShutdownStatus(WORKER_POOL_NAME, isNotFinished));
    // still not finished while the query is running
    usleep(200000);
    ASSERT_TRUE(isNotFinished(workerShutdownStatus(WORKER_POOL_NAME)));

    WorkerHandler::instance().run();
    ASSERT_TRUE(waitWorkerShutdownStatus(WORKER_POOL_NAME, isFinished));
}

TEST_F(PostgresqlTest, WorkerShutdownFinishedTest)
{
    ASSERT_TRUE(waitWorkerReady(WORKER_POOL_NAME));

    ShutdownTestGuard guard;
    guard.request();
    ASSERT_TRUE(waitWorkerShutdownStatus(WORKER_POOL_NAME, isFinished));

    // the finished worker rejects new tasks
    WorkerHandler::instance().set_expected_events({ PGEvent::ResultError });
    PGQueryData qdata(WORKER_POOL_NAME, LONG_QUERY, false, WORKER_HANDLER_QUEUE, "token shutdown finished test");
    PostgreSQL::instance()->postEvent(new PGExecute(qdata, PGTransactionData()));
    WorkerHandler::instance().run();

    ASSERT_TRUE(isFinished(workerShutdownStatus(WORKER_POOL_NAME)));
}

TEST_F(PostgresqlTest, WorkerShutdownCreatedTest)
{
    ShutdownTestGuard guard;
    guard.request();

    createWorker("shutdown_created", address);
    EXPECT_TRUE(waitWorkerShutdownStatus("shutdown_created", isFinished));

    PostgreSQL::instance()->postEvent(new PGWorkerDestroy("shutdown_created"));
    ASSERT_TRUE(waitWorkerShutdownStatus("shutdown_created", [](const AmArg &s) { return isArgUndef(s); }));
}

TEST_F(PostgresqlTest, WorkerShutdownDestroyedTest)
{
    createWorker("shutdown_destroyed", address);

    // no sender: the result is not posted anywhere
    PGQueryData qdata("shutdown_destroyed", LONG_QUERY, false);
    PostgreSQL::instance()->postEvent(new PGExecute(qdata, PGTransactionData()));
    ASSERT_TRUE(waitWorkerReady("shutdown_destroyed"));

    ShutdownTestGuard guard;
    guard.request();
    ASSERT_TRUE(waitWorkerShutdownStatus("shutdown_destroyed", isNotFinished));

    PostgreSQL::instance()->postEvent(new PGWorkerDestroy("shutdown_destroyed"));
    ASSERT_TRUE(waitWorkerShutdownStatus("shutdown_destroyed", [](const AmArg &s) { return isArgUndef(s); }));
}

TEST_F(PostgresqlTest, WorkerShutdownCancelTest)
{
    ASSERT_TRUE(waitWorkerReady(WORKER_POOL_NAME));
    {
        ShutdownTestGuard guard;
        guard.request();
        ASSERT_TRUE(waitWorkerShutdownStatus(WORKER_POOL_NAME, isFinished));
    }

    ASSERT_TRUE(waitWorkerShutdownStatus(WORKER_POOL_NAME, [](const AmArg &s) {
        return isArgStruct(s) && !s["shutdown_mode"].asBool() && !s["finished"].asBool();
    }));
}

TEST_F(PostgresqlTest, WorkerShutdownBeforeDispatcherTest)
{
    ASSERT_TRUE(waitWorkerReady(WORKER_POOL_NAME));

    ShutdownTestGuard guard;
    AmConfig.shutdown_mode = true;

    // the worker gets the shutdown request before the dispatcher
    AmSessionContainer::instance()->postEvent(PostgreSQL::instance()->getWorkerQueueName(WORKER_POOL_NAME),
                                              new AmSystemEvent(AmSystemEvent::GracefulShutdownRequested));
    ASSERT_TRUE(waitWorkerShutdownStatus(WORKER_POOL_NAME, isNotFinished));

    // the task from the dispatcher queue is executed
    WorkerHandler::instance().set_expected_events({ PGEvent::Result });
    PGQueryData qdata(WORKER_POOL_NAME, "SELECT 1", false, WORKER_HANDLER_QUEUE, "token shutdown before dispatcher");
    PostgreSQL::instance()->postEvent(new PGExecute(qdata, PGTransactionData()));
    WorkerHandler::instance().run();
    ASSERT_TRUE(isNotFinished(workerShutdownStatus(WORKER_POOL_NAME)));

    // the finished dispatcher wakes up the worker
    PostgreSQL::instance()->postEvent(new AmSystemEvent(AmSystemEvent::GracefulShutdownRequested));
    ASSERT_TRUE(waitWorkerShutdownStatus(WORKER_POOL_NAME, isFinished));
}

TEST_F(PostgresqlTest, WorkerShutdownSessionsDrainingTest)
{
    // shutdown mode is set, but handlers are not requested to finish while sessions are active
    AmConfig.shutdown_mode = true;

    createWorker("shutdown_draining", address);
    ASSERT_TRUE(waitWorkerReady("shutdown_draining"));
    EXPECT_TRUE(waitWorkerShutdownStatus("shutdown_draining", [](const AmArg &s) {
        return isArgStruct(s) && !s["shutdown_mode"].asBool() && !s["finished"].asBool();
    }));

    WorkerHandler::instance().set_expected_events({ PGEvent::Result });
    PGQueryData qdata("shutdown_draining", "SELECT 1", false, WORKER_HANDLER_QUEUE, "token shutdown draining test");
    PostgreSQL::instance()->postEvent(new PGExecute(qdata, PGTransactionData()));
    WorkerHandler::instance().run();

    AmConfig.shutdown_mode = false;

    PostgreSQL::instance()->postEvent(new PGWorkerDestroy("shutdown_draining"));
    ASSERT_TRUE(waitWorkerShutdownStatus("shutdown_draining", [](const AmArg &s) { return isArgUndef(s); }));
}

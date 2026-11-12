#include "PGHandler.h"
#include "WorkerHandler.h"
#include "../ConnectionPool.h"
#include "../PostgreSQL.h"
#include "../pqtypes-int.h"

#include "../trans/NonTransaction.h"
#include "../trans/DbTransaction.h"

#include "../query/QueryChain.h"

#define CREATE_TABLE      "CREATE TABLE IF NOT EXISTS test(id int, value float8, data varchar(50), str json);"
#define INSERT_INTO_PARAM "INSERT INTO test(id, value, data, str) VALUES($1, $2, $3, $4);"
#define INSERT_INTO       "INSERT INTO test(id, value, data, str) VALUES(1, 5.13, \'test\', \'{}\');"
#define DROP_TABLE        "DROP TABLE test;"
#define BACKEND           "SELECT pg_backend_pid();"

PGPool GetPoolByAddress(const string &address)
{
    vector<string> params;
    size_t         pos = string::npos, first = 0;
    do {
        pos = address.find(" ", first);
        string data;
        if (pos != string::npos)
            data.append(address.begin() + first, address.begin() + pos);
        else
            data.append(address.begin() + first, address.end());
        if (!data.empty())
            params.push_back(data);
        first = pos + 1;
    } while (pos != string::npos);

    string host, user, pass, db;
    int    port;

    for (auto &param : params) {
        string p, v;
        pos = param.find("=");
        if (pos == string::npos)
            continue;
        p.append(param.begin(), param.begin() + pos);
        v.append(param.begin() + pos + 1, param.end());
        if (p == "host")
            host = v;
        else if (p == "port") {
            if (!str2int(v, port))
                ERROR("incorrect port value `%s` in address", v.c_str());
        } else if (p == "user")
            user = v;
        else if (p == "dbname")
            db = v;
        else if (p == "password")
            pass = v;
    }

    return PGPool(host, port, db, user, pass);
}

TEST_F(PostgresqlTest, WorkerConnectionTest)
{
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 1;
    PostgreSQL::instance()->postEvent(new PGWorkerPoolCreate("test", PGWorkerPoolCreate::Master, pool));
    sleep(1);
    AmArg arg;
    showStatsSync(arg);
    INFO("%s", AmArg::print(arg).c_str());
    ASSERT_TRUE(arg.hasMember("workers"));
    AmArg arg1 = arg["workers"];
    ASSERT_TRUE(arg1.hasMember("test"));
    arg = arg1["test"];
    ASSERT_TRUE(arg.hasMember("master"));
    ASSERT_TRUE(isArgArray(arg["master"]["connections"]));
    ASSERT_FALSE(isArgArray(arg["slave"]["connections"]));
    ASSERT_EQ((int)arg["master"]["connections"].size(), 1);
    bool exit = false;
    while (exit) {
        sleep(1);
        arg.clear();
        showStatsSync(arg);
        INFO("%s", AmArg::print(arg).c_str());
        arg1 = arg["workers"]["test"]["master"]["connections"];
        exit = true;
        for (size_t i = 0; i < arg1.size(); i++) {
            if (arg1[i]["status"].asInt() != CONNECTION_OK)
                exit = false;
        }
    }
}


TEST_F(PostgresqlTest, WorkerDestroyTest)
{
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 1;
    PostgreSQL::instance()->postEvent(new PGWorkerPoolCreate("test", PGWorkerPoolCreate::Master, pool));
    sleep(1);
    AmArg arg;
    showStatsSync(arg);
    ASSERT_TRUE(arg["workers"].hasMember("test"));

    PostgreSQL::instance()->postEvent(new PGWorkerDestroy("test"));
    sleep(1);
    arg.clear();
    showStatsSync(arg);
    ASSERT_FALSE(arg["workers"].hasMember("test"));
}


TEST_F(PostgresqlTest, WorkerTransactionTest)
{
    vector<PGEvent::Type> types = { PGEvent::Result, PGEvent::Result };
    WorkerHandler::instance().set_expected_events(types);

    string      query(BACKEND);
    PGQueryData qdata(WORKER_POOL_NAME, query, false, WORKER_HANDLER_QUEUE, "token transaction test");
    PostgreSQL::instance()->postEvent(new PGExecute(qdata, PGTransactionData()));
    PostgreSQL::instance()->postEvent(new PGExecute(
        qdata, PGTransactionData(PGTransactionData::read_committed, PGTransactionData::write_policy::read_write)));
    WorkerHandler::instance().run();

    AmArg arg;
    showStatsSync(arg);
    AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
    for (size_t i = 0; i < arg1.size(); i++) {
        ASSERT_FALSE(arg1[i]["busy"].asBool());
    }
}

// TODO: needs to be fixed broken test; test failed on the real db
/*
TEST_F(PostgresqlTest, WorkerTransactionParamTest)
{
    vector<PGEvent::Type> types = { PGEvent::Result, PGEvent::Result };
    WorkerHandler::instance().set_expected_events(types);

    PGWorkerConfig *wc = new PGWorkerConfig(WORKER_POOL_NAME, false, true, false, 1, 1, 1, PG_DEFAULT_BATCH_SIZE, 1);
    wc->addReconnectError("42P02");
    PostgreSQL::instance()->postEvent(wc);

    string          query(INSERT_INTO_PARAM);
    PGQueryData     qdata1(WORKER_POOL_NAME, query, false, WORKER_HANDLER_QUEUE);
    PGParamExecute *ev = new PGParamExecute(qdata1, PGTransactionData(), false);
    AmArg           arg_str;
    arg_str["data"] = "test";
    ev->qdata.info[0].addParam(120).addParam(5.25).addParam("test").addParam(arg_str);
    PostgreSQL::instance()->postEvent(ev);

    query = CREATE_TABLE;
    PGQueryData qdata(WORKER_POOL_NAME, query, false, WORKER_HANDLER_QUEUE);
    PostgreSQL::instance()->postEvent(new PGExecute(qdata, PGTransactionData()));

    WorkerHandler::instance().run();
    {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
        for (size_t i = 0; i < arg1.size(); i++) {
            ASSERT_FALSE(arg1[i]["busy"].asBool());
        }
    }
    types = { PGEvent::Result };
    WorkerHandler::instance().set_expected_events(types);

    query = "SELECT * FROM test;";
    PGQueryData qdata2(WORKER_POOL_NAME, query, false, WORKER_HANDLER_QUEUE);
    PostgreSQL::instance()->postEvent(new PGExecute(qdata2, PGTransactionData()));
    WorkerHandler::instance().run();
    {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
        for (size_t i = 0; i < arg1.size(); i++) {
            ASSERT_FALSE(arg1[i]["busy"].asBool());
        }
    }
    WorkerHandler::instance().set_expected_events(types);

    query = DROP_TABLE;
    PGQueryData qdata3(WORKER_POOL_NAME, query, false, WORKER_HANDLER_QUEUE);
    PostgreSQL::instance()->postEvent(new PGExecute(qdata3, PGTransactionData()));

    WorkerHandler::instance().run();
    {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
        for (size_t i = 0; i < arg1.size(); i++) {
            ASSERT_FALSE(arg1[i]["busy"].asBool());
        }
    }
}
*/

TEST_F(PostgresqlTest, WorkerPrepareTest)
{
    vector<PGEvent::Type> types = { PGEvent::Result };
    WorkerHandler::instance().set_expected_events(types);

    string      query(CREATE_TABLE);
    PGQueryData qdata(WORKER_POOL_NAME, query, false, WORKER_HANDLER_QUEUE);
    PostgreSQL::instance()->postEvent(new PGExecute(qdata, PGTransactionData()));

    WorkerHandler::instance().run();
    {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
        for (size_t i = 0; i < arg1.size(); i++) {
            ASSERT_FALSE(arg1[i]["busy"].asBool());
        }
    }
    WorkerHandler::instance().set_expected_events(types);

    query         = INSERT_INTO_PARAM;
    PGPrepare *pr = new PGPrepare(WORKER_POOL_NAME, "insert", query);
    pr->add_param_oid(INT8OID).add_param_oid(FLOAT4OID).add_param_oid(VARCHAROID).add_param_oid(JSONOID);
    PostgreSQL::instance()->postEvent(pr);
    bool wait = true;
    while (wait) {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
        bool  busy = false;
        for (size_t i = 0; i < arg1.size(); i++) {
            if (arg1[i]["busy"].asBool()) {
                busy = true;
                break;
            }
            wait = busy;
        }
        sleep(1);
    }
    WorkerHandler::instance().set_expected_events(types);

    query = DROP_TABLE;
    PGQueryData qdata3(WORKER_POOL_NAME, query, false, WORKER_HANDLER_QUEUE);
    PostgreSQL::instance()->postEvent(new PGExecute(qdata3, PGTransactionData()));

    WorkerHandler::instance().run();
    {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
        for (size_t i = 0; i < arg1.size(); i++) {
            ASSERT_FALSE(arg1[i]["busy"].asBool());
        }
    }
}


TEST_F(PostgresqlTest, WorkerPipelineTest)
{
    PGHandler  handler;
    PoolWorker worker("test", handler.epoll_fd);
    worker.init();
    handler.workers.push_back(&worker);
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 3;
    worker.createPool(PGWorkerPoolCreate::Master, pool);
    PGWorkerConfig config("test", false, true, false, 15, 1);
    config.batch_size   = 10;
    config.use_pipeline = true;
    worker.configure(config);
    Transaction *trans = new NonTransaction(&worker);
    QueryChain  *query = new QueryChain(new QueryParams(CREATE_TABLE, false, false));
    query->addQuery(new QueryParams("SELECT TTT", false, false));
    trans->exec(query);
    worker.runTransaction(trans, "", "");
    while (true) {
        if (handler.check() < 1)
            return;
        AmArg arg;
        worker.getStats(arg);
        if (arg["finished"].asInt() == 1)
            break;
        usleep(500);
    }

    trans = new NonTransaction(&worker);
    trans->exec(new QueryParams("SELECT * FROM test;", false, false));
    worker.runTransaction(trans, "", "");
    while (true) {
        if (handler.check() < 1)
            return;
        AmArg arg;
        worker.getStats(arg);
        if (arg["finished"].asInt() == 2)
            break;
        usleep(500);
    }

    trans = new NonTransaction(&worker);
    trans->exec(new QueryParams(DROP_TABLE, false, false));
    worker.runTransaction(trans, "", "");
    while (true) {
        if (handler.check() < 1)
            return;
        AmArg arg;
        worker.getStats(arg);
        if (arg["finished"].asInt() == 3)
            break;
        usleep(500);
    }
}

TEST_F(PostgresqlTest, WorkerPrepareExecTest)
{
    vector<PGEvent::Type> types = { PGEvent::Result };
    WorkerHandler::instance().set_expected_events(types);

    string      query(CREATE_TABLE);
    PGQueryData qdata(WORKER_POOL_NAME, query, false, WORKER_HANDLER_QUEUE);
    PostgreSQL::instance()->postEvent(new PGExecute(qdata, PGTransactionData()));

    WorkerHandler::instance().run();
    {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
        for (size_t i = 0; i < arg1.size(); i++) {
            ASSERT_FALSE(arg1[i]["busy"].asBool());
        }
    }
    WorkerHandler::instance().set_expected_events(types);

    query             = INSERT_INTO_PARAM;
    PGPrepareExec *pr = new PGPrepareExec(WORKER_POOL_NAME, "add", QueryInfo(query, false), WORKER_HANDLER_QUEUE);
    AmArg          arg_str;
    arg_str["data"] = "test";
    pr->info.addParam(120).addParam(5.25).addParam("test").addParam(arg_str);
    PostgreSQL::instance()->postEvent(pr);

    WorkerHandler::instance().run();
    {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
        for (size_t i = 0; i < arg1.size(); i++) {
            ASSERT_FALSE(arg1[i]["busy"].asBool());
        }
    }
    WorkerHandler::instance().set_expected_events(types);

    query = DROP_TABLE;
    PGQueryData qdata3(WORKER_POOL_NAME, query, false, WORKER_HANDLER_QUEUE);
    PostgreSQL::instance()->postEvent(new PGExecute(qdata3, PGTransactionData()));

    WorkerHandler::instance().run();
    {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
        for (size_t i = 0; i < arg1.size(); i++) {
            ASSERT_FALSE(arg1[i]["busy"].asBool());
        }
    }
}

TEST_F(PostgresqlTest, WorkerConfigTest)
{
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 1;
    PostgreSQL::instance()->postEvent(new PGWorkerPoolCreate("test", PGWorkerPoolCreate::Master, pool));
    PGWorkerConfig *wc = new PGWorkerConfig("test", false, false, false, 2);
    wc->addPrepared("backend", BACKEND);
    wc->addPrepared("sleep", "SELECT pg_sleep($1)").add_param_oid(INT4OID);
    PostgreSQL::instance()->postEvent(wc);
    PGQueryData     qdata("test", "backend", false, WORKER_HANDLER_QUEUE);
    PGParamExecute *ev = new PGParamExecute(qdata, PGTransactionData(), true);
    PostgreSQL::instance()->postEvent(ev);
    PGQueryData qdata1("test", "sleep", false, WORKER_HANDLER_QUEUE);
    ev = new PGParamExecute(qdata1, PGTransactionData(), true);
    ev->qdata.info[0].addParam(1);
    PostgreSQL::instance()->postEvent(ev);

    vector<PGEvent::Type> types = { PGEvent::Result, PGEvent::Result };
    WorkerHandler::instance().set_expected_events(types);
    WorkerHandler::instance().run();
    {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"][WORKER_POOL_NAME]["master"]["connections"];
        for (size_t i = 0; i < arg1.size(); i++) {
            ASSERT_FALSE(arg1[i]["busy"].asBool());
        }
    }
}

TEST_F(PostgresqlTest, WorkerQueueTest)
{
    PGHandler  handler;
    PoolWorker worker("test", handler.epoll_fd);
    worker.init();
    handler.workers.push_back(&worker);
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 1;
    worker.createPool(PGWorkerPoolCreate::Master, pool);
    PGWorkerConfig config("test", false, false, false);
    config.batch_size    = 4;
    config.batch_timeout = 2;
    worker.configure(config);

    Transaction *trans = new NonTransaction(&worker);
    trans->exec(new Query(BACKEND, false));
    worker.runTransaction(trans, "", "");
    trans = createDbTransaction(&worker, PGTransactionData::read_committed, PGTransactionData::write_policy::read_only);
    trans->exec(new Query(BACKEND, false));
    worker.runTransaction(trans, "", "");
    trans = createDbTransaction(&worker, PGTransactionData::read_committed, PGTransactionData::write_policy::read_only);
    trans->exec(new Query(BACKEND, false));
    worker.runTransaction(trans, "", "");
    while (true) {
        if (handler.check() < 1)
            return;
        AmArg arg;
        worker.getStats(arg);
        if (arg["finished"].asInt() == 3)
            break;
    }
}

TEST_F(PostgresqlTest, WorkerQueueErrorTest)
{
    PGHandler  handler;
    PoolWorker worker("test", handler.epoll_fd);
    worker.init();
    handler.workers.push_back(&worker);
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 3;
    worker.createPool(PGWorkerPoolCreate::Master, pool);
    PGWorkerConfig config("test", false, true, false, 3, 1);
    config.batch_size = 4;
    worker.configure(config);

    Transaction *trans =
        createDbTransaction(&worker, PGTransactionData::read_committed, PGTransactionData::write_policy::read_write);
    trans->exec(new Query(CREATE_TABLE, false));
    worker.runTransaction(trans, "", "");
    trans =
        createDbTransaction(&worker, PGTransactionData::read_committed, PGTransactionData::write_policy::read_write);
    trans->exec(new Query("ASSERT 0", false));
    worker.runTransaction(trans, "", "");
    trans =
        createDbTransaction(&worker, PGTransactionData::read_committed, PGTransactionData::write_policy::read_write);
    trans->exec(new Query(INSERT_INTO, false));
    worker.runTransaction(trans, "", "");
    while (true) {
        if (handler.check() < 1)
            return;
        AmArg stats;
        worker.getStats(stats);
        auto &arg = stats;
        if (arg["finished"].asInt() == 2 && arg["retransmit"].asInt() == 1) {
            break;
        }
        usleep(500);
    }

    trans = new NonTransaction(&worker);
    trans->exec(new Query(DROP_TABLE, false));
    worker.runTransaction(trans, "", "");
    while (true) {
        if (handler.check() < 1)
            return;
        AmArg stats;
        worker.getStats(stats);
        auto &arg = stats;
        if (arg["finished"].asInt() == 3 && arg["retransmit"].asInt() == 1) {
            break;
        }
        usleep(500);
    }
}

TEST_F(PostgresqlTest, WorkerPipelineQueueErrorTest)
{
    PGHandler  handler;
    PoolWorker worker("test", handler.epoll_fd);
    worker.init();
    handler.workers.push_back(&worker);
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 3;
    worker.createPool(PGWorkerPoolCreate::Master, pool);
    PGWorkerConfig config("test", false, true, true, 3, 1);
    config.batch_size = 4;
    worker.configure(config);

    Transaction *trans =
        createDbTransaction(&worker, PGTransactionData::read_committed, PGTransactionData::write_policy::read_write);
    trans->exec(new QueryParams(CREATE_TABLE, false, false));
    worker.runTransaction(trans, "", "");
    trans =
        createDbTransaction(&worker, PGTransactionData::read_committed, PGTransactionData::write_policy::read_write);
    trans->exec(new QueryParams("ASSERT 0", false, false));
    worker.runTransaction(trans, "", "");
    trans =
        createDbTransaction(&worker, PGTransactionData::read_committed, PGTransactionData::write_policy::read_write);
    trans->exec(new QueryParams(INSERT_INTO, false, false));
    worker.runTransaction(trans, "", "");
    while (true) {
        if (handler.check() < 1)
            return;
        AmArg stats;
        worker.getStats(stats);
        auto &arg = stats;
        if (arg["finished"].asInt() == 2 && arg["retransmit"].asInt() == 1) {
            break;
        }
        usleep(500);
    }

    trans = new NonTransaction(&worker);
    trans->exec(new QueryParams(DROP_TABLE, false, false));
    worker.runTransaction(trans, "", "");
    while (true) {
        if (handler.check() < 1)
            return;
        AmArg stats;
        worker.getStats(stats);
        auto &arg = stats;
        if (arg["finished"].asInt() == 3 && arg["retransmit"].asInt() == 1) {
            break;
        }
        usleep(500);
    }
}

TEST_F(PostgresqlTest, WorkerTransactionOnResetConnectionTest)
{
    PGHandler  handler;
    PoolWorker worker("test", handler.epoll_fd);
    worker.init();
    handler.workers.push_back(&worker);
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 2;
    worker.createPool(PGWorkerPoolCreate::Master, pool);
    PGWorkerConfig config("test", false, true, false, 9, 1);
    config.batch_size = 2;
    worker.configure(config);
    Transaction *trans =
        createDbTransaction(&worker, PGTransactionData::read_committed, PGTransactionData::write_policy::read_write);
    trans->exec(new QueryParams("SELECT pg_sleep(3)", false, false));
    worker.runTransaction(trans, "", "");
    while (true) {
        if (handler.check() < 1)
            return;
        AmArg arg;
        worker.getStats(arg);
        if (arg["active"].asInt())
            break;
        usleep(500);
    }
    worker.resetPools();

    while (true) {
        if (handler.check() < 1)
            return;
        AmArg arg;
        worker.getStats(arg);
        if (arg["finished"].asInt() == 1)
            break;
        usleep(500);
    }
}

TEST_F(PostgresqlTest, WorkerSearchPathTest)
{
    PGHandler  handler;
    PoolWorker worker("test", handler.epoll_fd);
    worker.init();
    handler.workers.push_back(&worker);
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 2;
    worker.createPool(PGWorkerPoolCreate::Master, pool);

    while (true) {
        if (handler.check() < 1)
            return;
        AmArg arg;
        worker.getStats(arg);
        if (arg["master"]["connections"][0]["status"].asInt() == CONNECTION_OK ||
            arg["master"]["connections"][1]["status"].asInt() == CONNECTION_OK)
            break;
    }

    PGSetSearchPath spath("test");
    spath.addSearchPath("public");
    worker.setSearchPath(spath.search_pathes);

    while (true) {
        if (handler.check() < 1)
            return;
        AmArg stats;
        worker.getStats(stats);
        auto &arg = stats;
        if (!arg["master"]["connections"][0]["busy"].asBool() && !arg["master"]["connections"][1]["busy"].asBool() &&
            arg["master"]["connections"][0]["status"].asInt() == CONNECTION_OK &&
            arg["master"]["connections"][1]["status"].asInt() == CONNECTION_OK)
            break;
    }
}
TEST_F(PostgresqlTest, WorkerRpcConfigTest)
{
    JsonRpcSyncHandler handler;
    AmArg              ret = handler.request(&PostgreSQL::showConfiguration);
    INFO("%s", AmArg::print(ret).c_str());
    ASSERT_TRUE(ret["workers"].hasMember(WORKER_POOL_NAME));
    ASSERT_TRUE(ret["workers"][WORKER_POOL_NAME].hasMember("max_queue_length"));
}

TEST_F(PostgresqlTest, ReconfigureQueueNameTest)
{
    string queue_name = PostgreSQL::instance()->getQueueName();

    // the events queue is registered on the module load and can't be changed by reconfigure
    ASSERT_EQ(PostgreSQL::instance()->reconfigure("events_queue_name = \"pg_unit_other_queue\""), 0);
    ASSERT_EQ(PostgreSQL::instance()->getQueueName(), queue_name);

    // module still processes requests
    AmArg stats;
    showStatsSync(stats);
    ASSERT_TRUE(stats["workers"].hasMember(WORKER_POOL_NAME));

    // restore defaults
    ASSERT_EQ(PostgreSQL::instance()->reconfigure(""), 0);
}

TEST_F(PostgresqlTest, WorkerDestroyPendingTest)
{
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 1;
    PostgreSQL::instance()->postEvent(new PGWorkerPoolCreate("destroy_pending", PGWorkerPoolCreate::Master, pool));

    // the first query is running and the second one is waiting for the connection or in the events queue
    WorkerHandler::instance().set_expected_events({ PGEvent::ResultError, PGEvent::ResultError });
    for (auto token : { "token destroy pending 1", "token destroy pending 2" }) {
        PGQueryData qdata("destroy_pending", "SELECT pg_sleep(1)", false, WORKER_HANDLER_QUEUE, token);
        PostgreSQL::instance()->postEvent(new PGExecute(qdata, PGTransactionData()));
    }
    PostgreSQL::instance()->postEvent(new PGWorkerDestroy("destroy_pending"));

    WorkerHandler::instance().run();
}

TEST_F(PostgresqlTest, WorkerStoppedQueueTest)
{
    PoolWorkerThread worker("stopped_queue", PostgreSQL::instance()->getWorkerQueueName("stopped_queue"));
    ASSERT_EQ(worker.init(PoolWorkerSettings()), 0);

    // the stop event is ready before the task, so the loop exits without processing the events queue
    worker.on_stop();
    WorkerHandler::instance().set_expected_events({ PGEvent::ResultError });
    PGQueryData qdata("stopped_queue", BACKEND, false, WORKER_HANDLER_QUEUE, "token stopped queue");
    worker.postEvent(new PGExecute(qdata, PGTransactionData()));

    // run the loop in a separate thread to not rename the tester thread
    std::thread th([&worker]() { worker.run(); });
    th.join();
    AmEventDispatcher::instance()->delEventQueue(worker.getQueueName());

    WorkerHandler::instance().run();
}

TEST_F(PostgresqlTest, WorkerRpcDestroyedWorkerTest)
{
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 1;
    PostgreSQL::instance()->postEvent(new PGWorkerPoolCreate("rpc_destroy", PGWorkerPoolCreate::Master, pool));

    JsonRpcSyncHandler handler;
    AmArg              params;
    params.push("rpc_destroy");
    handler.post(&PostgreSQL::showRetransmits, params);
    PostgreSQL::instance()->postEvent(new PGWorkerDestroy("rpc_destroy"));

    ASSERT_TRUE(handler.wait()) << "workers rpc request timeout";
    // no second response
    ASSERT_FALSE(handler.wait(100));
    ASSERT_EQ(handler.responses, 1);
}

TEST_F(PostgresqlTest, WorkerReconnectErrorTest)
{
    PGHandler  handler;
    PoolWorker worker("test", handler.epoll_fd);
    worker.init();
    handler.workers.push_back(&worker);
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 1;
    worker.createPool(PGWorkerPoolCreate::Master, pool);

    while (true) {
        if (handler.check() < 1)
            return;
        AmArg arg;
        worker.getStats(arg);
        if (arg["master"]["connections"][0]["status"].asInt() == CONNECTION_OK ||
            arg["master"]["connections"][1]["status"].asInt() == CONNECTION_OK)
            break;
    }

    vector<string> errors;
    errors.push_back("42601");
    worker.setReconnectErrors(errors);

    Transaction *trans = new NonTransaction(&worker);
    trans->exec(new Query("ASSERT 0", false));
    worker.runTransaction(trans, "", "");

    while (true) {
        if (handler.check() < 1)
            return;
        AmArg stats;
        worker.getStats(stats);
        auto &arg = stats;
        if (arg["retransmit"].asInt() == 1)
            break;
    }

    while (true) {
        if (handler.check() < 1)
            return;
        AmArg stats;
        worker.getStats(stats);
        auto &arg = stats;
        if (arg["retransmit"].asInt() == 0)
            break;
    }

    while (true) {
        if (handler.check() < 1)
            return;
        AmArg arg;
        worker.getStats(arg);
        if (arg["master"]["connections"][0]["status"].asInt() == CONNECTION_OK ||
            arg["master"]["connections"][1]["status"].asInt() == CONNECTION_OK)
            break;
    }
}

TEST_F(PostgresqlTest, DISABLED_WorkerCancelTest)
{
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 2;
    PostgreSQL::instance()->postEvent(new PGWorkerPoolCreate("test", PGWorkerPoolCreate::Master, pool));
    PGWorkerConfig *wc = new PGWorkerConfig("test", false, true, true, 3, 5);
    wc->batch_size     = 4;
    wc->batch_timeout  = 2;
    PostgreSQL::instance()->postEvent(wc);

    PGQueryData     qdata("test", "SELECT 3133 FROM pg_sleep(10)", false, WORKER_HANDLER_QUEUE);
    PGParamExecute *ev = new PGParamExecute(qdata, PGTransactionData(), false);
    PostgreSQL::instance()->postEvent(ev);
    int step = 0;
    while (step < 4) {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"]["test"];
        if (arg1["active"].asInt() == 1 && arg1["retransmit"].asInt() == 0 && (!step || step == 2))
            step++;
        if (arg1["active"].asInt() == 0 && arg1["retransmit"].asInt() == 1 && (step == 1 || step == 3))
            step++;
        sleep(1);
    }
    PGWorkerDestroy *wd = new PGWorkerDestroy("test");
    PostgreSQL::instance()->postEvent(wd);
}

// TODO: needs to be fixed broken test; test failed on the real db
/*
TEST_F(PostgresqlTest, WorkerCancelErrorTest)
{
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 2;
    PostgreSQL::instance()->postEvent(new PGWorkerPoolCreate("test", PGWorkerPoolCreate::Master, pool));
    PGWorkerConfig *wc = new PGWorkerConfig("test", false, true, true, 1, 5);
    wc->batch_size     = 4;
    wc->batch_timeout  = 2;
    PostgreSQL::instance()->postEvent(wc);

    string q = "SELECT * from json_each_text('{";
    for (int i = 0; i < 10000000; i++) {
        if (i)
            q += ", ";
        char index[100] = { 0 };
        sprintf(index, "\"i_%d\":\"%d\"", i, i);
        q += index;
    }
    q += "}')";
    PGQueryData     qdata("test", q, false, WORKER_HANDLER_QUEUE);
    PGParamExecute *ev = new PGParamExecute(qdata, PGTransactionData(), false);
    PostgreSQL::instance()->postEvent(ev);
    int step = 0;
    while (step < 4) {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"]["test"];
        if (arg1["active"].asInt() == 1 && arg1["retransmit"].asInt() == 0 && (!step || step == 2))
            step++;
        if (arg1["active"].asInt() == 0 && arg1["retransmit"].asInt() == 1 && (step == 1 || step == 3))
            step++;
        sleep(1);
    }
    PGWorkerDestroy *wd = new PGWorkerDestroy("test");
    PostgreSQL::instance()->postEvent(wd);
}
*/

TEST_F(PostgresqlTest, DISABLED_WorkerStressTest)
{
    PGPool pool    = GetPoolByAddress(address);
    pool.pool_size = 5;
    PostgreSQL::instance()->postEvent(new PGWorkerPoolCreate("test", PGWorkerPoolCreate::Master, pool));
    PGWorkerConfig *wc   = new PGWorkerConfig("test", false, true, true, 20, 5);
    wc->batch_size       = 200;
    wc->batch_timeout    = 2;
    wc->max_queue_length = 10000000;
    PostgreSQL::instance()->postEvent(wc);

    {
        PGQueryData qdata(
            "test", "CREATE TABLE IF NOT EXISTS test(id int CONSTRAINT test_id PRIMARY KEY, value float8)", false, "");
        PGParamExecute *ev = new PGParamExecute(qdata, PGTransactionData(), false);
        PostgreSQL::instance()->postEvent(ev);
    }
    while (true) {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"]["test"];
        if (arg1["finished"].asInt() == 1)
            break;
        sleep(1);
    }
    sleep(5);

    PGPrepare *er = new PGPrepare("test", "add", "INSERT INTO test(id, value) VALUES($1, $2)");
    er->add_param_oid(INT4OID).add_param_oid(FLOAT8OID);
    PostgreSQL::instance()->postEvent(er);

    int limit = 100000;
    for (int i = 0, j = 0; i < limit; i++, j++) {
        // PGQueryData qdata("test", "INSERT INTO test(id, value) VALUES($1, $2)", false, "");
        // PGParamExecute* ev = new PGParamExecute(qdata, PGTransactionData(), false);
        PGQueryData     qdata("test", "add", false, "");
        PGParamExecute *ev = new PGParamExecute(qdata,
                                                PGTransactionData(PGTransactionData::isolation_level::read_committed,
                                                                  PGTransactionData::write_policy::read_write),
                                                true);
        ev->addParam(i);
        ev->addParam(double(j));
        PostgreSQL::instance()->postEvent(ev);
        if (j == 200)
            j = 0;
    }
    while (true) {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"]["test"];
        INFO("arg = %s", AmArg::print(arg1).c_str());
        if (arg1["finished"].asInt() == limit + 1)
            break;
        sleep(1);
    }
    {
        PGQueryData     qdata("test", DROP_TABLE, false, "");
        PGParamExecute *ev = new PGParamExecute(qdata, PGTransactionData(), false);
        PostgreSQL::instance()->postEvent(ev);
    }
    while (true) {
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"]["test"];
        INFO("arg = %s", AmArg::print(arg1).c_str());
        if (arg1["finished"].asInt() == limit + 2)
            break;
        sleep(1);
    }
    PGWorkerDestroy *wd = new PGWorkerDestroy("test");
    PostgreSQL::instance()->postEvent(wd);
}
/*
TEST_F(PostgresqlTest, DISABLED_WorkerLifetimeTest)
{
    PGPool pool = GetPoolByAddress(address);
    pool.pool_size = 5;
    PostgreSQL::instance()->postEvent(new PGWorkerPoolCreate("test", PGWorkerPoolCreate::Master, pool));
    PGWorkerConfig* wc = new PGWorkerConfig("test", false, true, true, 20, 5, 5);
    wc->batch_size = 4;
    wc->batch_timeout = 2;
    wc->connection_lifetime = 3;
    PostgreSQL::instance()->postEvent(wc);

    int step = 0;
    while(step < 3){
        AmArg arg;
        showStatsSync(arg);
        AmArg arg1 = arg["workers"]["test"];
        INFO("arg = %s", AmArg::print(arg1).c_str());
        if((step == 0 || step == 2) && arg1["master"]["connected"].asInt() == 5) step++;
        if(step == 1 && arg1["master"]["connected"].asInt() == 0) step++;
        sleep(1);
    }
}*/

TEST_F(PostgresqlTest, WorkerRpcReplyTest)
{
    JsonRpcSyncHandler  handler;
    JsonRpcRequestEvent request("show.stats");
    request.connection_id = "test";
    request.id            = 1;

    // reply is posted only when the last reference is released
    {
        auto reply = std::make_shared<WorkerRpcReply>(request, WorkerRpcMethod::Stats);

        vector<std::thread> threads;
        for (int i = 0; i < 4; i++) {
            threads.emplace_back([reply, i]() {
                AmArg result;
                result["n"] = i;
                reply->addResult("worker" + std::to_string(i), result);
            });
        }
        for (auto &t : threads)
            t.join();

        ASSERT_FALSE(handler.wait(100));
    }
    ASSERT_TRUE(handler.wait());
    ASSERT_EQ(handler.responses, 1);
    ASSERT_FALSE(handler.is_error);
    ASSERT_EQ(handler.result["workers"].size(), 4);
    for (int i = 0; i < 4; i++)
        ASSERT_EQ(handler.result["workers"][("worker" + std::to_string(i)).c_str()]["n"].asInt(), i);

    // reply is posted even if no worker added a result
    std::make_shared<WorkerRpcReply>(request, WorkerRpcMethod::ConnectionLog);
    ASSERT_TRUE(handler.wait());
    ASSERT_EQ(handler.responses, 2);
    ASSERT_TRUE(isArgBool(handler.result));
    ASSERT_FALSE(handler.result.asBool());
}

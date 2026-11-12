#include "QueryParams.h"
#include "ParameterizedQueryImpl.h"
#include "ExecutePreparedQueryImpl.h"
#include "QueryChain.h"

QueryParams::QueryParams(const string &cmd, bool single, bool prepared)
    : Query(prepared ? (IQueryImpl *)(new ExecutePreparedQueryImpl(cmd, single, this))
                     : (IQueryImpl *)(new ParameterizedQueryImpl(cmd, single, this)))
    , prepared(prepared)
{
}

QueryParams &QueryParams::addParam(const QueryParam &param)
{
    params.push_back(param);
    return *this;
}

void QueryParams::addParams(const vector<QueryParam> &params_)
{
    params = params_;
}

void QueryParams::getParams(AmArg &ret)
{
    ret.assertArray();
    for (auto &p : params) {
        AmArg param;
        param["oid"]    = p.get_oid();
        param["binary"] = p.is_binary_format();
        param["value"]  = get_result(p.get_oid(), p.is_binary_format(), p.get_value(), false, get_query());
        param["size"]   = p.get_length();
        ret.push(param);
    }
}

IQuery *preproces_PGExecute(const PGExecute &e)
{
    IQuery *query = new QueryParams(e.qdata.info[0].query, e.qdata.info[0].single, false);
    if (e.qdata.info.size() > 1) {
        QueryChain *chain = new QueryChain(query);
        for (size_t i = 1; i < e.qdata.info.size(); i++) {
            chain->addQuery(new QueryParams(e.qdata.info[i].query, e.qdata.info[i].single, false));
        }
        query = chain;
    }
    return query;
}

IQuery *preproces_PGParamExecute(const PGParamExecute &e)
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

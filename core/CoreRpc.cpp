#include "CoreRpc.h"
#include "AmPlugIn.h"
#include "sems.h"
#include "AmSession.h"
#include "AmEventDispatcher.h"
#include "SipCtrlInterface.h"
#include "AmSessionContainer.h"
#include "AmLcConfig.h"
#include "ampi/HttpClientAPI.h"
#include "sip/resolver.h"

#include "jsonArg.h"
#include "codecs_bench.h"
#include "AmB2BSession.h"
#include "AmAudioFileRecorder.h"

#include "signal.h"
#include <fstream>
#include <map>
#include "sip/tr_blacklist.h"
#include "sip/trans_layer.h"
#include "sip/ssl_key_logger.h"
#include "format_helper.h"

static const bool RPC_CMD_SUCC = true;

timeval CoreRpc::last_shutdown_time;

static int check_dir_write_permissions(const string &dir)
{
    std::ofstream st;
    string        testfile = dir + "/test";
    st.open(testfile.c_str(), std::ofstream::out | std::ofstream::trunc);
    if (!st.is_open()) {
        ERROR("can't write test file in '%s' directory", dir.c_str());
        return 1;
    }
    st.close();
    std::remove(testfile.c_str());
    return 0;
}

static void addLoggingFacilityLogLevel(AmArg &ret, const string &facility_name)
{
    AmLoggingFacility *fac = AmPlugIn::instance()->getFactory4LogFaclty(facility_name);
    if (0 == fac)
        return;
    ret[fac->getName()] = fac->getLogLevel();
}

static void setLoggingFacilityLogLevel(const AmArg &args, AmArg &ret, const string &facility_name)
{
    int log_level;
    if (!args.size()) {
        throw AmSession::Exception(500, "missed new log_level");
    }
    args.assertArrayFmt("s");
    if (!str2int(args.get(0).asCStr(), log_level)) {
        throw AmSession::Exception(500, "invalid log_level fmt");
    }

    AmLoggingFacility *fac = AmPlugIn::instance()->getFactory4LogFaclty(facility_name);
    if (0 == fac) {
        throw AmSession::Exception(404, "logging facility not loaded");
    }

    fac->setLogLevel(log_level);

    ret = RPC_CMD_SUCC;
}

static void setDumpLevel(int dump_level)
{
    INFO("change system dump_level from %s to %s", dump_level2str(AmConfig.dump_level), dump_level2str(dump_level));
    AmConfig.dump_level = dump_level;
}

static const char *dump_level_names[] = {
    "none",
    "signalling", // LOG_SIP_MASK
    "rtp",        // LOG_RTP_MASK
    "full"        // LOG_FULL_MASK
};
static const int dump_level_names_count = (sizeof(dump_level_names) / sizeof(dump_level_names[0])) - 1;
const char      *dump_level2str(int dump_level)
{
    if (dump_level < 0 || dump_level > dump_level_names_count) {
        return "invalid";
    }
    return dump_level_names[dump_level];
}


static void AmSession2AmArg(AmSession *leg, AmArg &s)
{
    AmB2BSession *b2b_leg = dynamic_cast<AmB2BSession *>(leg);
    if (b2b_leg) {
        s["a_leg"]          = b2b_leg->getALeg();
        s["call_group"]     = b2b_leg->getCallgroup();
        s["session_status"] = b2b_leg->getProcessingStatusStr();
        s["other_id"]       = b2b_leg->getOtherId();
    }

    AmSipDialog *dlg = leg->dlg;
    if (dlg) {
        s["dlg_status"] = dlg->getStatusStr();
        s["dlg_callid"] = dlg->getCallid();
        s["dlg_ruri"]   = dlg->getRemoteUri();
    }
}

void CoreRpc::set_system_shutdown(bool shutdown)
{
    AmConfig.shutdown_mode = shutdown;
    INFO("ShutDownMode changed to %d", AmConfig.shutdown_mode);

    if (shutdown) {
        gettimeofday(&last_shutdown_time, NULL);
    } else {
        timerclear(&last_shutdown_time);
    }

    if (AmConfig.shutdown_mode) {
        if (AmSession::getTerminateOnNoSessions() && !AmSession::getSessionNum()) {
            AmConfig.shutdown_handlers_processor.onShutdownRequested();
        }
    } else {
        AmConfig.shutdown_handlers_processor.onShutdownCancelled();
    }
}

CoreRpc::~CoreRpc() {}

void CoreRpc::init_rpc_tree()
{
    // show
    auto &show = reg_leaf(root, "show");
    reg_method(show, "status", "", "", &CoreRpc::showStatus, this);
    auto &show_shutdown = reg_leaf(show, "shutdown");
    reg_method(show_shutdown, "status", "", "", &CoreRpc::showShutdownStatus, this);
    reg_method(show, "connections", "", "", &CoreRpc::showConnections, this);
    reg_method(show, "connection-aliases", "RFC 5923 aliases: alias id -> connection id", "",
               &CoreRpc::showConnectionAliases, this);
    reg_method(show, "version", "show version", "", &CoreRpc::showVersion, this);
    reg_method(show, "config", "show config", "", &CoreRpc::showConfig, this);
    reg_method(show, "interfaces", "active media streams info", "", &CoreRpc::showInterfaces, this);
    reg_method(show, "payloads", "", "", &CoreRpc::showPayloads, this);
    reg_method(show, "log-level", "", "", &CoreRpc::showLogLevel, this);
    reg_method(show, "dump-level", "", "", &CoreRpc::showDumpLevel, this);
    reg_method(show, "modules", "", "", &CoreRpc::showModules, this);
    auto &show_resolver = reg_leaf(show, "resolver");
    reg_method(show_resolver, "count", "", "", &CoreRpc::showResolverCount, this);
    reg_method(show_resolver, "list", "", "", &CoreRpc::showResolverCache, this);
    auto &show_transport = reg_leaf(show, "transport");
    reg_method(show_transport, "blacklist", "", "", &CoreRpc::showTrBlacklist, this);
    reg_method(show_transport, "used_ports", "", "", &CoreRpc::showUsedPorts, this);
    auto &show_transactions = reg_leaf(show, "transactions");
    reg_method(show_transactions, "count", "", "", &CoreRpc::showTrCount, this);
    reg_method(show_transactions, "list", "", "", &CoreRpc::showTrList, this);
    auto &show_sessions = reg_method_arg(show, "sessions", "show runtime sessions", "active sessions", "<LOCAL-TAG>",
                                         "show sessions related to given local_tag", &CoreRpc::showSessionsInfo, this);
    reg_method(show_sessions, "count", "", "", &CoreRpc::showSessionsCount, this);
    reg_method(show_sessions, "limit", "", "", &CoreRpc::showSessionsLimit, this);
    auto &show_media = reg_leaf(show, "media", "media processor instance");
    reg_method(show_media, "streams", "active media streams info", "", &CoreRpc::showMediaStreams, this);
    auto &show_recorder = reg_leaf(show, "recorder", "async audio recorder instance");
    reg_method(show_recorder, "stats", "", "", &CoreRpc::showRecorderStats, this);

    // request
    auto &request      = reg_leaf(root, "request");
    auto &request_conn = reg_leaf(request, "connection");
    reg_method(request_conn, "terminate", "", "", &CoreRpc::requestConnTerminate, this);
    auto &request_log = reg_leaf(request, "log");
    reg_method(request_log, "dump", "", "", &CoreRpc::requestLogDump, this);
    auto &request_shutdown = reg_leaf(request, "shutdown");
    reg_method(request_shutdown, "normal", "", "", &CoreRpc::requestShutdownNormal, this);
    reg_method(request_shutdown, "immediate", "", "", &CoreRpc::requestShutdownImmediate, this);
    reg_method(request_shutdown, "graceful", "", "", &CoreRpc::requestShutdownGraceful, this);
    reg_method(request_shutdown, "graceful_no_autoterm", "", "", &CoreRpc::requestShutdownGracefulNoAutoTerm, this);
    reg_method(request_shutdown, "cancel", "", "", &CoreRpc::requestShutdownCancel, this);
    auto &request_resolver = reg_leaf(request, "resolver");
    reg_method(request_resolver, "clear", "", "", &CoreRpc::requestResolverClear, this);
    reg_method(request_resolver, "get", "", "", &CoreRpc::requestResolverGet, this);
    reg_method(request_resolver, "refresh", "", "", &CoreRpc::requestResolverRefresh, this);
    auto &request_cerificates = reg_leaf(request, "certificates");
    reg_method(request_cerificates, "reload", "", "", &CoreRpc::requestReloadCertificate, this);
    auto &set_ssl_key_log = reg_leaf(request, "ssl_key_log");
    reg_method(set_ssl_key_log, "stop", "", "", &CoreRpc::stopSslKeyLog, this);
    reg_method(set_ssl_key_log, "restart", "", "", &CoreRpc::restartSslKeyLog, this);

    // set
    auto &set          = reg_leaf(root, "set");
    auto &set_loglevel = reg_leaf(set, "log-level");
    reg_method(set_loglevel, "syslog", "<log_level>", "", &CoreRpc::setLogSyslogLevel, this);
    reg_method(set_loglevel, "di_log", "<log_level>", "", &CoreRpc::setLogDiLogLevel, this);
    reg_method(set_loglevel, "stderr", "<log_level>", "", &CoreRpc::setLogStderrLogLevel, this);

    auto &set_dumplevel = reg_leaf(set, "dump-level");
    reg_method(set_dumplevel, "none", "", "", &CoreRpc::setDumpLevelNone, this);
    reg_method(set_dumplevel, "signalling", "", "", &CoreRpc::setDumpLevelSignalling, this);
    reg_method(set_dumplevel, "rtp", "", "", &CoreRpc::setDumpLevelRtp, this);
    reg_method(set_dumplevel, "full", "", "", &CoreRpc::setDumpLevelFull, this);

    auto &set_sessions = reg_leaf(set, "sessions");
    reg_method(set_sessions, "limit", "", "", &CoreRpc::setSessionsLimit, this);

    auto &set_shutdown = reg_leaf(set, "shutdown");
    reg_method(set_shutdown, "autoterm", "set automatic termination on graceful shutdown", "",
               &CoreRpc::setShutdownAutoTerm, this);
}

void CoreRpc::log_invoke(const string &method, const AmArg &args) const
{
    DBG("CoreRpc::log_invoke(%s,%s)", method.c_str(), AmArg::print(args).c_str());
}

CoreRpc &CoreRpc::instance()
{
    static CoreRpc _instance;
    return _instance;
}

int CoreRpc::onLoad()
{
    _inc_ref();

    if (!AmConfig.log_dump_path.empty() && check_dir_write_permissions(AmConfig.log_dump_path)) {
        return -1;
    }

    start_time = time(NULL);
    timerclear(&last_shutdown_time);

    init_rpc();
    AmPlugIn::registerDIInterface("core", this);

    return 0;
}

void CoreRpc::showVersion(const AmArg &args, AmArg &ret)
{
    ret["core_build"] = get_sems_version();
}

void CoreRpc::showConfig(const AmArg &args, AmArg &ret)
{
    ret = AmLcConfig::instance().serialize();
}

void CoreRpc::showMediaStreams(const AmArg &args, AmArg &ret)
{
    AmMediaProcessor::instance()->getInfo(ret);
}

void CoreRpc::showInterfaces(const AmArg &args, AmArg &ret)
{
    AmArg &sig = ret["sip"];
    for (int i = 0; i < (int)AmConfig.sip_ifs.size(); i++) {
        SIP_interface &iface = AmConfig.sip_ifs[i];
        AmArg          am_iface;
        am_iface["idx"]           = i;
        am_iface["media_if_name"] = iface.default_media_if;
        AmArg am_siarr;
        for (int j = 0; j < (int)iface.proto_info.size(); j++) {
            AmArg     am_sinfo;
            SIP_info *sinfo                  = iface.proto_info[j];
            am_sinfo["type"]                 = sinfo->transportToStr();
            am_sinfo["sys_name"]             = sinfo->net_if;
            am_sinfo["sys_idx"]              = (int)sinfo->net_if_idx;
            am_sinfo["ip_type"]              = sinfo->ipTypeToStr();
            am_sinfo["local_ip"]             = sinfo->local_ip;
            am_sinfo["local_port"]           = (int)sinfo->local_port;
            am_sinfo["public_ip"]            = sinfo->public_ip;
            am_sinfo["contact-domain"]       = sinfo->contact_domain;
            am_sinfo["force-contact-domain"] = sinfo->force_contact_domain;
            am_sinfo["via-domain"]           = sinfo->via_domain;
            am_sinfo["force-via-domain"]     = sinfo->force_via_domain;
            am_sinfo["announce_port"]        = sinfo->announce_port;
            am_sinfo["static_client_port"]   = (sinfo->sig_sock_opts & trsp_socket::static_client_port) != 0;
            am_sinfo["use_raw_sockets"]      = (sinfo->sig_sock_opts & trsp_socket::use_raw_sockets) != 0;
            am_sinfo["force_via_address"]    = (sinfo->sig_sock_opts & trsp_socket::force_via_address) != 0;
            am_sinfo["force_outbound_if"]    = (sinfo->sig_sock_opts & trsp_socket::force_outbound_if) != 0;
            am_sinfo["dscp"]                 = sinfo->dscp;
            am_sinfo["tos_byte"]             = sinfo->tos_byte;
            am_siarr.push(am_sinfo);
        }
        am_iface["sip_addrs"] = am_siarr;
        sig[iface.name]       = am_iface;
    }

    AmArg &rtp = ret["media"];
    for (int i = 0; i < (int)AmConfig.media_ifs.size(); i++) {
        MEDIA_interface &iface = AmConfig.media_ifs[i];
        AmArg            am_iface;
        am_iface["idx"]                             = i;
        AmArg &secure                               = am_iface["secure"];
        secure["srtp_enable"]                       = iface.srtp->srtp_enable;
        secure["dtls_enable"]                       = iface.srtp->dtls_enable;
        secure["server_require_client_certificate"] = iface.srtp->server_settings.require_client_certificate;
        secure["server_verify_client_certificate"]  = iface.srtp->server_settings.verify_client_certificate;
        secure["client_verify_certificate_chain"]   = iface.srtp->client_settings.verify_certificate_chain;
        secure["client_verify_certificate_cn"]      = iface.srtp->client_settings.verify_certificate_cn;
        AmArg am_mearr;
        am_mearr.assertArray();
        for (int j = 0; j < (int)iface.proto_info.size(); j++) {
            AmArg       am_minfo;
            MEDIA_info *minfo           = iface.proto_info[j];
            am_minfo["type"]            = minfo->transportToStr();
            am_minfo["sys_name"]        = minfo->net_if;
            am_minfo["sys_idx"]         = (int)minfo->net_if_idx;
            am_minfo["ip_type"]         = minfo->ipTypeToStr();
            am_minfo["local_ip"]        = minfo->local_ip;
            am_minfo["public_ip"]       = minfo->public_ip;
            am_minfo["domain"]          = minfo->public_domain;
            am_minfo["rtp_low_port"]    = (int)minfo->low_port;
            am_minfo["rtp_high_port"]   = (int)minfo->high_port;
            am_minfo["capacity"]        = (double)(minfo->high_port - minfo->low_port + 1) / 2;
            am_minfo["use_raw_sockets"] = (minfo->sig_sock_opts & trsp_socket::use_raw_sockets) != 0;
            am_minfo["dscp"]            = minfo->dscp;
            am_minfo["tos_byte"]        = minfo->tos_byte;
            am_mearr.push(am_minfo);
        }
        am_iface["media_addrs"] = am_mearr;
        string name             = iface.name.empty() ? "default" : iface.name;
        rtp[name]               = am_iface;
    }

    AmArg &sip_map = ret["sip_ip_map"];
    for (std::multimap<string, unsigned short>::iterator it = AmConfig.local_sip_ip2if.begin();
         it != AmConfig.local_sip_ip2if.end(); ++it)
    {
        SIP_interface &iface = AmConfig.sip_ifs[it->second];
        sip_map[it->first]   = iface.name.empty() ? "default" : iface.name;
    }

    AmArg &sip_names_map = ret["sip_names_map"];
    for (const auto &m : AmConfig.sip_if_names)
        sip_names_map[m.first] = m.second;

    AmArg &media_names_map = ret["media_names_map"];
    for (const auto &m : AmConfig.media_if_names)
        media_names_map[m.first] = m.second;
}

void CoreRpc::showPayloads(const AmArg &args, AmArg &ret)
{
    vector<SdpPayload> payloads;
    unsigned char     *buf  = nullptr;
    int                size = 0;

    bool compute_cost = args.size() && isArgCStr(args[0]) && args[0] == "benchmark";

    string path = args.size() > 1 ? args[1].asCStr() : DEFAULT_BENCH_FILE_PATH;

    const AmPlugIn *plugin = AmPlugIn::instance();
    plugin->getPayloads(payloads);

    if (compute_cost) {
        size         = load_testing_source(path, buf);
        compute_cost = size > 0;
    }

    vector<SdpPayload>::const_iterator it = payloads.begin();
    for (; it != payloads.end(); ++it) {
        const SdpPayload &p = *it;

        AmArg *arg_ptr;

        if (ret.hasMember(p.encoding_name)) {
            if (!isArgArray(ret[p.encoding_name])) {
                AmArg tmp;
                tmp.push(ret[p.encoding_name]);
                ret[p.encoding_name] = tmp;
            }
            auto &a = ret[p.encoding_name];
            a.push(AmArg());
            arg_ptr = &a.back();
        } else {
            ret.push(p.encoding_name, AmArg());
            arg_ptr = &ret[p.encoding_name];
        }

        AmArg &a = *arg_ptr;

        DBG("process codec: %s (%d)", p.encoding_name.c_str(), p.payload_type);
        a["payload_type"] = p.payload_type;
        a["clock_rate"]   = p.clock_rate;
        if (compute_cost) {
            if (p.encoding_name != "telephone-event")
                get_codec_cost(p.payload_type, buf, size, a["cost"]);
        }
    }

    if (buf)
        delete[] buf;
}

void CoreRpc::showLogLevel(const AmArg &args, AmArg &ret)
{
    ret["log_level"] = log_level;
    addLoggingFacilityLogLevel(ret["facilities"], "syslog");
    addLoggingFacilityLogLevel(ret["facilities"], "di_log");
    addLoggingFacilityLogLevel(ret["facilities"], "stderr");
}

void CoreRpc::stopSslKeyLog(const AmArg &, AmArg &ret)
{
    ssl_key_logger()->stop();
    ret = RPC_CMD_SUCC;
}

void CoreRpc::restartSslKeyLog(const AmArg &, AmArg &ret)
{
    string ssl_key_log_filepath = AmConfig.ssl_key_log_filepath;
    if (ssl_key_log_filepath.empty()) {
        if (AmConfig.log_dump_path.empty())
            throw AmSession::Exception(500, "not ssl_key_log_file nor log_dump_path is set");

        struct timeval t;
        gettimeofday(&t, NULL);

        ssl_key_log_filepath = format("{}/secrets_{}.skl", AmConfig.log_dump_path, t.tv_sec);
    }

    restart_ssl_key_logger(ssl_key_log_filepath);

    ret = "restarted with path: " + ssl_key_log_filepath;
}

void CoreRpc::setLogSyslogLevel(const AmArg &args, AmArg &ret)
{
    setLoggingFacilityLogLevel(args, ret, "syslog");
}

void CoreRpc::setLogDiLogLevel(const AmArg &args, AmArg &ret)
{
    setLoggingFacilityLogLevel(args, ret, "di_log");
}

void CoreRpc::setLogStderrLogLevel(const AmArg &args, AmArg &ret)
{
    setLoggingFacilityLogLevel(args, ret, "stderr");
}

void CoreRpc::showDumpLevel(const AmArg &, AmArg &ret)
{
    ret = dump_level2str(AmConfig.dump_level);
}

void CoreRpc::setDumpLevelNone(const AmArg &, AmArg &ret)
{
    setDumpLevel(LOG_NONE_MASK);
    ret = RPC_CMD_SUCC;
}

void CoreRpc::setDumpLevelSignalling(const AmArg &, AmArg &ret)
{
    setDumpLevel(LOG_SIP_MASK);
    ret = RPC_CMD_SUCC;
}

void CoreRpc::setDumpLevelRtp(const AmArg &, AmArg &ret)
{
    setDumpLevel(LOG_RTP_MASK);
    ret = RPC_CMD_SUCC;
}

void CoreRpc::setDumpLevelFull(const AmArg &, AmArg &ret)
{
    setDumpLevel(LOG_FULL_MASK);
    ret = RPC_CMD_SUCC;
}

void CoreRpc::showModules(const AmArg &, AmArg &ret)
{
    /* factory plugins, then codec modules, each sorted by name */
    map<string, AmPlugIn::PluginInfo> plugins, codecs;
    AmPlugIn::instance()->dumpPlugins(plugins);
    AmPlugIn::instance()->dumpAudioPlugIns(codecs);
    for (const auto *modules : { &plugins, &codecs }) {
        for (auto &module_it : *modules) {
            ret.push(AmArg());
            AmArg &arg         = ret.back();
            arg["name"]        = module_it.first;
            arg["version"]     = module_it.second.version;
            arg["description"] = module_it.second.description;
        }
    }
}

void CoreRpc::showStatus(const AmArg &, AmArg &ret)
{
    ret["node_id"]               = AmConfig.node_id;
    ret["shutdown_mode"]         = (bool)AmConfig.shutdown_mode;
    ret["shutdown_request_time"] = !timerisset(&last_shutdown_time) ? AmArg() : timeval2str(last_shutdown_time);
    ret["shutdown_autoterm"]     = AmSession::getTerminateOnNoSessions();
    ret["core_version"]          = SEMS_VERSION;
    ret["sessions"]              = (int)AmSession::getSessionNum();
    ret["dump_level"]            = dump_level2str(AmConfig.dump_level);

    time_t now       = time(NULL);
    ret["localtime"] = now;
    ret["uptime"]    = difftime(now, start_time);
}

void CoreRpc::showShutdownStatus(const AmArg &, AmArg &ret)
{
    AmConfig.shutdown_handlers_processor.getStatus(ret);
}

void CoreRpc::showConnections(const AmArg &, AmArg &ret)
{
    SipCtrlInterface::instance()->getInfo(ret);
}

void CoreRpc::showConnectionAliases(const AmArg &, AmArg &ret)
{
    SipCtrlInterface::instance()->getAliasesInfo(ret);
}

void CoreRpc::showTrBlacklist(const AmArg &, AmArg &ret)
{
    AmArg &l = ret["entries"];
    l.assertArray();
    tr_blacklist::instance()->dump([&l](const bl_addr &k, const bl_entry *) {
        l.push(AmArg());
        AmArg &e   = l.back();
        e["ip"]    = am_inet_ntop(&k);
        e["proto"] = trsp_socket::socket_transport2proto_str(static_cast<trsp_socket::socket_transport>(k.transport()));
    });
}

void CoreRpc::showTrCount(const AmArg &, AmArg &ret)
{
    ret = (int)trans_layer::instance()->get_trans_count();
}

void CoreRpc::showTrList(const AmArg &, AmArg &ret)
{
    trans_layer::instance()->get_trans_list(ret);
}

void CoreRpc::showUsedPorts(const AmArg &, AmArg &ret)

{
    for (MEDIA_interface &interface : AmConfig.media_ifs) {
        ret[interface.name] = AmArg();
        AmArg &intf         = ret[interface.name];
        intf.assertStruct();
        for (MEDIA_info *protoif : interface.proto_info) {
            AmArg proto_used_ports;
            proto_used_ports.assertStruct();

            protoif->iterateUsedPorts(
                [&proto_used_ports](const std::string &address, unsigned short rtp, unsigned short rtcp) {
                    AmArg &ports = proto_used_ports[address];
                    ports.push(rtp);
                    ports.push(rtcp);
                });

            AmArg &tintf                  = intf[protoif->transportToStr()];
            tintf[protoif->ipTypeToStr()] = proto_used_ports;
        }
    }
}

void CoreRpc::showSessionsInfo(const AmArg &args, AmArg &ret)
{
    ret.assertStruct();

    if (!args.size()) {
        AmEventDispatcher::instance()->iterate([&ret](const string &key, const AmEventDispatcher::QueueEntry &entry) {
            if (AmSession *leg = dynamic_cast<AmSession *>(entry.q)) {
                AmSession2AmArg(leg, ret[key]);
            }
        });
    } else {
        const string local_tag    = args[0].asCStr();
        AmArg       &session_info = ret[local_tag];

        AmEventDispatcher::instance()->apply(local_tag, [&session_info](const AmEventDispatcher::QueueEntry &entry) {
            session_info.assertStruct();
            if (AmSession *leg = dynamic_cast<AmSession *>(entry.q)) {
                AmSession2AmArg(leg, session_info);
            }
        });


        if (isArgStruct(session_info) && session_info.hasMember("other_id")) {
            const string other_local_tag    = session_info["other_id"].asCStr();
            AmArg       &other_session_info = ret[other_local_tag];

            AmEventDispatcher::instance()->apply(other_local_tag,
                                                 [&other_session_info](const AmEventDispatcher::QueueEntry &entry) {
                                                     other_session_info.assertStruct();
                                                     if (AmSession *leg = dynamic_cast<AmSession *>(entry.q)) {
                                                         AmSession2AmArg(leg, other_session_info);
                                                     }
                                                 });
        }
    }
}

void CoreRpc::showSessionsCount(const AmArg &, AmArg &ret)
{
    ret = (int)AmSession::getSessionNum();
}

void CoreRpc::showSessionsLimit(const AmArg &, AmArg &ret)
{
    ret["limit"]              = (long int)AmConfig.session_limit;
    ret["limit_error_code"]   = (long int)AmConfig.session_limit_err_code;
    ret["limit_error_reason"] = AmConfig.session_limit_err_reason;
}

void CoreRpc::setSessionsLimit(const AmArg &args, AmArg &ret)
{
    if (args.size() < 3) {
        throw AmSession::Exception(500, "missed parameter");
    }
    args.assertArrayFmt("sss");

    int limit, code;
    if (!str2int(args.get(0).asCStr(), limit)) {
        throw AmSession::Exception(500, "non integer value for sessions limit");
    }
    if (!str2int(args.get(1).asCStr(), code)) {
        throw AmSession::Exception(500, "non integer value for overload response code");
    }

    AmConfig.session_limit            = limit;
    AmConfig.session_limit_err_code   = code;
    AmConfig.session_limit_err_reason = args.get(2).asCStr();

    ret = RPC_CMD_SUCC;
}

void CoreRpc::requestShutdownNormal(const AmArg &args, AmArg &ret)
{
    kill(getpid(), SIGINT);
    ret = RPC_CMD_SUCC;
}

void CoreRpc::requestShutdownImmediate(const AmArg &args, AmArg &ret)
{
    kill(getpid(), SIGTERM);
    ret = RPC_CMD_SUCC;
}

void CoreRpc::requestShutdownGraceful(const AmArg &args, AmArg &ret)
{
    set_system_shutdown(true);
    ret = RPC_CMD_SUCC;
}

void CoreRpc::requestShutdownGracefulNoAutoTerm(const AmArg &, AmArg &ret)
{
    AmSession::setTerminateOnNoSessions(false);
    set_system_shutdown(true);
    ret = RPC_CMD_SUCC;
}

void CoreRpc::requestShutdownCancel(const AmArg &args, AmArg &ret)
{
    set_system_shutdown(false);
    ret = RPC_CMD_SUCC;
}

void CoreRpc::setShutdownAutoTerm(const AmArg &args, AmArg &ret)
{
    bool flag;
    if (args.size() != 1) {
        throw AmSession::Exception(500, "one arg expected");
    }

    AmArg &a = args[0];
    if (isArgInt(a)) {
        flag = a.asInt() != 0;
    } else if (isArgBool(a)) {
        flag = a.asBool();
    } else if (isArgCStr(a)) {
        int parsed_int;
        if (!str2int(a.asCStr(), parsed_int)) {
            throw AmSession::Exception(500, "integer not parsed");
        }
        flag = parsed_int != 0;
    } else {
        throw AmSession::Exception(500, "bool/int or string param expected");
    }

    INFO("set auto termination on graceful shutdown: %d -> %d", AmSession::getTerminateOnNoSessions(), flag);

    AmSession::setTerminateOnNoSessions(flag);
    ret = RPC_CMD_SUCC;
}

void CoreRpc::showRecorderStats(const AmArg &, AmArg &ret)
{
    AmAudioFileRecorderProcessor::instance()->getStats(ret);
}

void CoreRpc::requestResolverClear(const AmArg &, AmArg &ret)
{
    resolver::instance()->clear_cache();
    ret = RPC_CMD_SUCC;
}

void CoreRpc::showResolverCount(const AmArg &, AmArg &ret)
{
    ret = (int)resolver::instance()->count_cache();
}

void CoreRpc::showResolverCache(const AmArg &, AmArg &ret)
{
    resolver::instance()->dump_cache(ret);
}

void CoreRpc::requestResolverGet(const AmArg &args, AmArg &ret)
{
    if (!args.size()) {
        throw AmSession::Exception(500, "missed parameter");
    }
    string       target   = args[0].asCStr();
    dns_priority priority = IPv4_only;
    if (args.size() > 1)
        priority = string_to_priority(args[1].asCStr());
    if (target.empty())
        return;

    dns_handle       h;
    sockaddr_storage remote_ip;

    bzero(&remote_ip, sizeof(remote_ip));
    if (-1 ==
        resolver::instance()->resolve_name(target, &h, &remote_ip, priority, target[0] == '_' ? dns_r_srv : dns_r_ip))
    {
        throw AmSession::Exception(500, "unresolvable destination");
    }
    std::string    addr = get_addr_str_sip(&remote_ip);
    unsigned short port = am_get_port(&remote_ip);
    ret["address"]      = addr.c_str();
    ret["port"]         = port ? port : 5060;

    h.dumpIps(ret["targets"], priority);
    h.dump(ret["handler"]);
}

void CoreRpc::requestResolverRefresh(const AmArg &args, AmArg &ret)
{
    if (!args.size()) {
        throw AmSession::Exception(500, "missed parameter");
    }
    string target = args[0].asCStr();
    if (target.empty())
        return;

    // force a fresh query (bypassing the cache/blacklist); fresh answers are
    // merged into the existing entry, then report the resulting state
    if (target[0] == '_') {
        resolver::instance()->query_dns(target, dns_r_srv, IPnone, true);
    } else {
        resolver::instance()->query_dns(target, dns_r_ip, IPv4, true);
        resolver::instance()->query_dns(target, dns_r_ip, IPv6, true);
    }

    requestResolverGet(args, ret);
}

void CoreRpc::requestLogDump(const AmArg &args, AmArg &ret)
{
    if (AmConfig.log_dump_path.empty())
        throw AmSession::Exception(500, "log_dump_path is not set");

    AmDynInvokeFactory *di_log = AmPlugIn::instance()->getFactory4Di("di_log");
    if (0 == di_log)
        throw AmSession::Exception(404, "di_log module not loaded");

    struct timeval t;
    gettimeofday(&t, NULL);

    string path = AmConfig.log_dump_path + "/";
    path += int2str((unsigned int)t.tv_sec) + "-";
    path += int2hex(get_random());
    path += int2hex(t.tv_sec) + int2hex(t.tv_usec);
    path += int2hex((unsigned int)((unsigned long)pthread_self()));

    AmArg di_log_args;
    di_log_args.push(path);

    di_log->getInstance()->invoke("dumplogtodisk", di_log_args, ret);
}

void CoreRpc::requestConnTerminate(const AmArg &args, AmArg &)
{
    args.assertArrayFmt("s");
    // ip:port/if_num/proto as shown by 'show connections' or 'show connection-aliases'.
    // proto is optional: all transports. alias id drops the alias only
    string conn  = args[0].asCStr();
    auto   parts = explode(conn, "/");
    if (parts.size() != 2 && parts.size() != 3)
        throw AmSession::Exception(500, "incorrect connection format");
    size_t pos = parts[0].find_last_of(":");
    if (pos == string::npos)
        throw AmSession::Exception(500, "incorrect connection format");
    string       portstr(parts[0], pos + 1);
    string       ip(parts[0], 0, pos);
    unsigned int port, if_num;
    if (str2i(portstr, port) || str2i(parts[1], if_num)) {
        throw AmSession::Exception(500, "incorrect connection format");
    }
    SipCtrlInterface::instance()->terminateConection(ip, port, if_num, parts.size() == 3 ? parts[2] : "");
}

class ReloadCertificateThread : public AmThread {
  public:
    ReloadCertificateThread() { start(); }
    void run() override;
    void on_stop() override {}
    void on_finished() override { delete this; }
};

void ReloadCertificateThread::run()
{
    try {
        std::vector<settings *> settings;
        timeval                 start, end, diff;

        gettimeofday(&start, nullptr);

        for (auto &sip_if : AmConfig.sip_ifs) {
            for (auto &proto : sip_if.proto_info) {
                SIP_TLS_info *sip_info = SIP_TLS_info::toSIP_TLS(proto);
                if (sip_info) {
                    if (sip_info->client_settings.checkCertificateAndKey(sip_if.name.c_str(), "SIP", "client")) {
                        settings.push_back(&sip_info->client_settings);
                    } else {
                        throw AmSession::Exception(500, "certificates checking failed");
                    }
                    if (sip_info->server_settings.checkCertificateAndKey(sip_if.name.c_str(), "SIP", "server")) {
                        settings.push_back(&sip_info->server_settings);
                    } else {
                        throw AmSession::Exception(500, "certificates checking failed");
                    }
                }
            }
        }

        for (auto &media_if : AmConfig.media_ifs) {
            if (media_if.srtp->srtp_enable) {
                if (media_if.srtp->client_settings.checkCertificateAndKey(media_if.name.c_str(), "RTP", "client")) {
                    settings.push_back(&media_if.srtp->client_settings);
                } else {
                    throw AmSession::Exception(500, "certificates checking failed");
                }
                if (media_if.srtp->server_settings.checkCertificateAndKey(media_if.name.c_str(), "RTP", "server")) {
                    settings.push_back(&media_if.srtp->server_settings);
                } else {
                    throw AmSession::Exception(500, "certificates checking failed");
                }
            }
        }

        for (auto &setting : settings) {
            setting->load_certificates();
        }

        gettimeofday(&end, nullptr);
        timersub(&end, &start, &diff);

        INFO("%zd certificates reloaded in %f seconds", settings.size(), timeval2double(diff));
    } catch (AmSession::Exception &ex) {
        ERROR("certificates reload failed: %s", ex.reason.c_str());
    } catch (Botan::Exception &ex) {
        ERROR("certificates reload failed: %s", ex.what());
    }
}


void CoreRpc::requestReloadCertificate(const AmArg &args, AmArg &ret)
{
    new ReloadCertificateThread();
    ret = RPC_CMD_SUCC;
}

void CoreRpc::plugin(const AmArg &args, AmArg &ret)
{
    static const string self_factory("core");

    if (!args.size())
        return;

    AmArg params = args;
    AmArg method_arg;
    params.pop(method_arg);
    const string &method = method_arg.asCStr();

    if (method == "_list") {
        AmArg factories_list;
        AmPlugIn::instance()->listFactories4Di(factories_list);
        for (size_t i = 0; i < factories_list.size(); i++)
            if (self_factory != factories_list.get(i).asCStr()) {
                ret.push(AmArg());
                ret.back().push(factories_list.get(i));
                ret.back().push("");
            }
        return;
    }

    if (method == self_factory)
        throw AmSession::Exception(500, "calling 'core' using factory proxy method leads to the loop");

    if (!params.size())
        throw AmSession::Exception(500, "missed method for factory");

    AmDynInvokeFactory *fact = AmPlugIn::instance()->getFactory4Di(method);
    if (fact == NULL)
        throw AmSession::Exception(404, "module not loaded");
    AmDynInvoke *di_inst = fact->getInstance();
    if (!di_inst)
        throw AmSession::Exception(500, "failed to instanciate module");

    AmArg fact_meth;
    params.pop(fact_meth);
    di_inst->invoke(fact_meth.asCStr(), params, ret);
}

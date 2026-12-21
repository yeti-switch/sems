/*
 * Version, description and configuration of codec (amci) modules: AmPlugIn::dumpAudioPlugIns(),
 * core.show.modules (after the other modules) and the module_version metric, amci_configure before module_load. The test
 * modules of unit_tests/amci_modules, loaded here from the build directory, and the core codec
 * module wav (loaded by the tester).
 */
#include <gtest/gtest.h>

#include "AmArg.h"
#include "AmLcConfig.h"
#include "AmPlugIn.h"
#include "CoreRpc.h"
#include "AmStatistics.h"
#include "AmUtils.h"
#include "apps/prometheus_exporter/PrometheusFormat.h"

#include <map>
#include <string>
#include <vector>

#ifndef AMCI_TEST_MODULES_DIR
#error "AMCI_TEST_MODULES_DIR is not set (unit_tests/amci_modules)"
#endif

using std::map;
using std::string;
using std::vector;

/* their sections in sems.conf: amci_test_old has one too, which it cannot be given */
static int load_test_modules()
{
    AmConfig.module_config["amci_test_cpp"] = " value = 42 ";
    AmConfig.module_config["amci_test_old"] = "ignored = 1";
    return AmPlugIn::instance()->load({ AMCI_TEST_MODULES_DIR }, { "amci_test_cpp", "amci_test_c", "amci_test_old" });
}

/* codec modules, with the test modules loaded (once per process) */
static map<string, AmPlugIn::PluginInfo> dump_with_test_modules()
{
    static int rc = load_test_modules();
    EXPECT_EQ(rc, 0) << "loading the test codec modules from " AMCI_TEST_MODULES_DIR;

    map<string, AmPlugIn::PluginInfo> modules;
    AmPlugIn::instance()->dumpAudioPlugIns(modules);
    return modules;
}

TEST(AmciModuleInfo, VersionAndDescription)
{
    auto modules = dump_with_test_modules();
    auto it      = modules.find("amci_test_cpp");
    ASSERT_NE(it, modules.end());
    EXPECT_EQ(it->second.version, "1.2.3-cpp");
    /* configured with the text of its section, then module_load, then the description */
    EXPECT_EQ(it->second.description, "C++ test module, configured with ' value = 42 ', loaded");
}

/* a configuration the module rejects fails its loading (and so the start of sems); one it
   accepts is given as is, before module_load */
TEST(AmciModuleInfo, ConfigureRejected)
{
    dump_with_test_modules();

    AmConfig.module_config["amci_test_badcfg"] = "mode = invalid";
    EXPECT_NE(AmPlugIn::instance()->load({ AMCI_TEST_MODULES_DIR }, { "amci_test_badcfg" }), 0)
        << "a rejected configuration must fail the loading";
    map<string, AmPlugIn::PluginInfo> modules;
    AmPlugIn::instance()->dumpAudioPlugIns(modules);
    EXPECT_EQ(modules.count("amci_test_badcfg"), 0u) << "a module that failed to load is listed";

    AmConfig.module_config["amci_test_badcfg"] = "mode = fine";
    EXPECT_EQ(AmPlugIn::instance()->load({ AMCI_TEST_MODULES_DIR }, { "amci_test_badcfg" }), 0);
    modules.clear();
    AmPlugIn::instance()->dumpAudioPlugIns(modules);
    auto it = modules.find("amci_test_badcfg");
    ASSERT_NE(it, modules.end());
    EXPECT_EQ(it->second.version, "7.8.9-badcfg");
    EXPECT_EQ(it->second.description, "C test module, configured with 'mode = fine'");

    AmConfig.module_config.erase("amci_test_badcfg");
}

TEST(AmciModuleInfo, VersionWithoutDescription)
{
    auto modules = dump_with_test_modules();
    auto it      = modules.find("amci_test_c");
    ASSERT_NE(it, modules.end());
    EXPECT_EQ(it->second.version, "4.5.6-c");
    EXPECT_EQ(it->second.description, "");
}

TEST(AmciModuleInfo, ModuleBuiltBeforeVersionSymbols)
{
    auto modules = dump_with_test_modules();
    auto it      = modules.find("amci_test_old");
    ASSERT_NE(it, modules.end()) << "a module without amci_version must still load and be listed";
    EXPECT_EQ(it->second.version, "");
    EXPECT_EQ(it->second.description, "");
}

TEST(AmciModuleInfo, CoreCodecModule)
{
    /* wav is built with module.rules.txt: MODULE_VERSION from debian/changelog */
    auto modules = dump_with_test_modules();
    auto it      = modules.find("wav");
    ASSERT_NE(it, modules.end()) << "wav codec module not loaded by the tester";
    EXPECT_FALSE(it->second.version.empty());
}

TEST(AmciModuleInfo, FactoryPluginsApart)
{
    auto codecs = dump_with_test_modules();
    EXPECT_EQ(codecs.count("core_unit"), 0u) << "a factory plugin among the codec modules";

    map<string, AmPlugIn::PluginInfo> plugins;
    AmPlugIn::instance()->dumpPlugins(plugins);
    auto it = plugins.find("core_unit");
    ASSERT_NE(it, plugins.end());
    EXPECT_FALSE(it->second.version.empty());
    EXPECT_EQ(it->second.description, "");
    EXPECT_EQ(plugins.count("amci_test_cpp"), 0u) << "a codec module among the factory plugins";
}

/* core.show.modules: the factory plugins, then the codec modules, each sorted by name */
TEST(AmciModuleInfo, ShowModulesRpc)
{
    auto                              codecs = dump_with_test_modules();
    map<string, AmPlugIn::PluginInfo> plugins;
    AmPlugIn::instance()->dumpPlugins(plugins);

    AmArg ret;
    CoreRpc::instance().showModules(AmArg(), ret);
    ASSERT_TRUE(isArgArray(ret));
    ASSERT_EQ(ret.size(), plugins.size() + codecs.size());

    size_t i = 0;
    for (const auto *part : { &plugins, &codecs }) {
        for (const auto &expected : *part) {
            AmArg &m = ret.get(i++);
            ASSERT_TRUE(m.hasMember("name") && m.hasMember("version") && m.hasMember("description"));
            EXPECT_EQ(string(m["name"].asCStr()), expected.first) << "row " << i - 1;
            EXPECT_EQ(string(m["version"].asCStr()), expected.second.version);
            EXPECT_EQ(string(m["description"].asCStr()), expected.second.description);
        }
    }

    /* the test module among the last rows, as dumped */
    ASSERT_EQ(codecs.count("amci_test_cpp"), 1u);
    EXPECT_EQ(codecs["amci_test_cpp"].description, "C++ test module, configured with ' value = 42 ', loaded");
}

/* the module_version metric: one gauge per row of core.show.modules, with the same labels */
TEST(AmciModuleInfo, ModuleVersionMetric)
{
    dump_with_test_modules();
    static bool metrics = (AmPlugIn::instance()->initMetrics(), true);
    (void)metrics;

    AmArg rpc;
    CoreRpc::instance().showModules(AmArg(), rpc);

    vector<map<string, string>> rows;
    string                      exported;
    statistics::instance()->iterate_groups([&](const string &name, StatCountersGroupsInterface &group) {
        if (name != "module_version")
            return;
        EXPECT_EQ(group.getType(), StatCountersGroupsInterface::Gauge);
        group.iterate_counters([&rows](unsigned long long value, const map<string, string> &labels) {
            EXPECT_EQ(value, 1u);
            rows.push_back(labels);
        });
        prometheus_serialize_group(exported, "sems", name, group, {});
    });

    ASSERT_EQ(rows.size(), rpc.size());
    for (size_t i = 0; i < rows.size(); i++) {
        AmArg &m = rpc.get(i);
        EXPECT_EQ(rows[i].size(), 3u) << "row " << i;
        EXPECT_EQ(rows[i]["name"], m["name"].asCStr()) << "row " << i;
        EXPECT_EQ(rows[i]["version"], m["version"].asCStr()) << "row " << i;
        EXPECT_EQ(rows[i]["description"], m["description"].asCStr()) << "row " << i;
    }

    /* as prometheus_exporter writes it: a line per module, the labels escaped */
    string expected = "# TYPE sems_module_version gauge\n"
                      "# HELP sems_module_version loaded modules, as core.show.modules lists them\n";
    for (size_t i = 0; i < rpc.size(); i++) {
        AmArg &m = rpc.get(i);
        expected += "sems_module_version{description=\"" + escape_prometheus_label(m["description"].asCStr()) +
                    "\", name=\"" + escape_prometheus_label(m["name"].asCStr()) + "\", version=\"" +
                    escape_prometheus_label(m["version"].asCStr()) + "\"} 1\n";
    }
    EXPECT_EQ(exported, expected);
}

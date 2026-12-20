/*
 * Version and description of codec (amci) modules in AmPlugIn::dumpAudioPlugIns() and
 * core.show.modules (after the other modules): the test modules of unit_tests/amci_modules, loaded
 * here from the build directory, and the core codec module wav (loaded by the tester).
 */
#include <gtest/gtest.h>

#include "AmArg.h"
#include "AmPlugIn.h"
#include "CoreRpc.h"

#include <map>
#include <string>

#ifndef AMCI_TEST_MODULES_DIR
#error "AMCI_TEST_MODULES_DIR is not set (unit_tests/amci_modules)"
#endif

using std::map;
using std::string;

/* codec modules, with the test modules loaded (once per process) */
static map<string, AmPlugIn::PluginInfo> dump_with_test_modules()
{
    static int rc =
        AmPlugIn::instance()->load({ AMCI_TEST_MODULES_DIR }, { "amci_test_cpp", "amci_test_c", "amci_test_old" });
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
    /* asked for after module_load */
    EXPECT_EQ(it->second.description, "C++ test module, loaded");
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
    EXPECT_EQ(codecs["amci_test_cpp"].description, "C++ test module, loaded");
}

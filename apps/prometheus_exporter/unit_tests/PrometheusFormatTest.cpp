/*
 * Output of the module (PrometheusFormat.cpp): the text exposition format of a metric family,
 * label values escaped.
 */
#include <gtest/gtest.h>

#include "AmStatistics.h"
#include "../PrometheusFormat.h"

#include <map>
#include <string>
#include <utility>
#include <vector>

using std::map;
using std::string;
using std::vector;

namespace {

/* a group of counters with the given values and labels */
struct TestGroup : public StatCountersGroupsInterface {
    vector<std::pair<unsigned long long, map<string, string>>> counters;

    TestGroup(Type type, vector<std::pair<unsigned long long, map<string, string>>> counters = {})
        : StatCountersGroupsInterface(type)
        , counters(std::move(counters))
    {
    }

    void iterate_counters(iterate_counters_callback_type callback) override
    {
        for (const auto &c : counters)
            callback(c.first, c.second);
    }
};

/* the buffer, filled by fill(), as a string */
template <typename F> string serialized(F fill)
{
    evbuffer *buf = evbuffer_new();
    fill(buf);
    string out(evbuffer_get_length(buf), '\0');
    evbuffer_copyout(buf, out.data(), out.size());
    evbuffer_free(buf);
    return out;
}

string serialize(StatCountersGroupsInterface &group, const map<string, string> &common_labels = {})
{
    return serialized(
        [&](evbuffer *buf) { prometheus_serialize_group(buf, "sems", "core_test", group, common_labels); });
}

} // namespace

TEST(PrometheusFormat, NoLabels)
{
    TestGroup group(StatCountersGroupsInterface::Counter, {
                                                              { 42, {} }
    });
    EXPECT_EQ(serialize(group), "# TYPE sems_core_test counter\n"
                                "sems_core_test 42\n");
}

TEST(PrometheusFormat, NoCounters)
{
    TestGroup group(StatCountersGroupsInterface::Gauge);
    EXPECT_EQ(serialize(group), "# TYPE sems_core_test gauge\n");
}

TEST(PrometheusFormat, Help)
{
    TestGroup group(StatCountersGroupsInterface::Gauge, {
                                                            { 1, {} }
    });
    group.setHelp("test metric");
    EXPECT_EQ(serialize(group), "# TYPE sems_core_test gauge\n"
                                "# HELP sems_core_test test metric\n"
                                "sems_core_test 1\n");
}

TEST(PrometheusFormat, Labels)
{
    TestGroup group(StatCountersGroupsInterface::Gauge, {
                                                            {                       1, { { "name", "a" }, { "version", "1.0" } } },
                                                            {                       2,                       { { "name", "b" } } },
                                                            { 18446744073709551615ull,                     { { "name", "max" } } },
    });
    EXPECT_EQ(serialize(group), "# TYPE sems_core_test gauge\n"
                                "sems_core_test{name=\"a\", version=\"1.0\"} 1\n"
                                "sems_core_test{name=\"b\"} 2\n"
                                "sems_core_test{name=\"max\"} 18446744073709551615\n");
}

/* the common labels (prometheus_exporter 'label' options) first, also on counters without labels */
TEST(PrometheusFormat, CommonLabels)
{
    TestGroup group(StatCountersGroupsInterface::Counter, {
                                                              { 1, { { "a", "x" } } },
                                                              { 2,               {} }
    });
    EXPECT_EQ(serialize(group,
                        {
                            { "node",      "7" },
                            {  "pop", "\"eu\"" }
    }),
              "# TYPE sems_core_test counter\n"
              "sems_core_test{node=\"7\", pop=\"\\\"eu\\\"\", a=\"x\"} 1\n"
              "sems_core_test{node=\"7\", pop=\"\\\"eu\\\"\"} 2\n");
}

TEST(PrometheusFormat, EmptyLabelValue)
{
    TestGroup group(StatCountersGroupsInterface::Gauge, {
                                                            { 1, { { "description", "" }, { "name", "jsonrpc" } } }
    });
    EXPECT_EQ(serialize(group), "# TYPE sems_core_test gauge\n"
                                "sems_core_test{description=\"\", name=\"jsonrpc\"} 1\n");
}

/* backslash, double-quote and line feed escaped; the raw value given by the group */
TEST(PrometheusFormat, LabelValueEscaping)
{
    TestGroup group(StatCountersGroupsInterface::Gauge, {
                                                            { 1, { { "cn", R"-(CN="ACME \ Co",O=x)-" } } },
                                                            { 2,   { { "description", "line1\nline2" } } },
                                                            { 3,             { { "path", "C:\\dir\\" } } },
                                                            { 4,       { { "plain", "it's\ta 'test'" } } }
    });
    EXPECT_EQ(serialize(group), "# TYPE sems_core_test gauge\n"
                                R"-(sems_core_test{cn="CN=\"ACME \\ Co\",O=x"} 1)-"
                                "\n"
                                R"-(sems_core_test{description="line1\nline2"} 2)-"
                                "\n"
                                R"-(sems_core_test{path="C:\\dir\\"} 3)-"
                                "\n"
                                "sems_core_test{plain=\"it's\ta 'test'\"} 4\n");
}

/* a group of the statistics, as registered by stat_group() */
TEST(PrometheusFormat, SingleGroup)
{
    StatCountersSingleGroup group(StatCountersGroupsInterface::Counter);
    group.addAtomicCounter().addLabel("reason", "a\"b").set(5);
    group.addFunctionCounter([]() -> unsigned long long { return 7; });
    EXPECT_EQ(serialize(group), "# TYPE sems_core_test counter\n"
                                "sems_core_test{reason=\"a\\\"b\"} 5\n"
                                "sems_core_test 7\n");
}

/* output appended to what the buffer already has */
TEST(PrometheusFormat, Append)
{
    TestGroup a(StatCountersGroupsInterface::Counter, {
                                                          { 1, {} }
    });
    TestGroup b(StatCountersGroupsInterface::Gauge, {
                                                        { 2, {} }
    });
    string    out = serialized([&](evbuffer *buf) {
        prometheus_serialize_group(buf, "sems", "a", a, {});
        prometheus_serialize_group(buf, "yeti", "b", b, {});
    });
    EXPECT_EQ(out, "# TYPE sems_a counter\n"
                   "sems_a 1\n"
                   "# TYPE yeti_b gauge\n"
                   "yeti_b 2\n");
}

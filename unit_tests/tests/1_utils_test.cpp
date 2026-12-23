#include <gtest/gtest.h>
#include <AmUtils.h>

/* label values of the Prometheus text exposition format: backslash, double-quote and line feed */
TEST(Utils, escape_prometheus_label_plain)
{
    ASSERT_EQ(escape_prometheus_label(""), "");
    ASSERT_EQ(escape_prometheus_label("1.226.2"), "1.226.2");
    ASSERT_EQ(escape_prometheus_label("C++ codec, configured with ' value = 42 '\t\r"),
              "C++ codec, configured with ' value = 42 '\t\r");
}

TEST(Utils, escape_prometheus_label_special)
{
    ASSERT_EQ(escape_prometheus_label(R"-(say "hi")-"), R"-(say \"hi\")-");
    ASSERT_EQ(escape_prometheus_label(R"-(C:\dir\)-"), R"-(C:\\dir\\)-");
    ASSERT_EQ(escape_prometheus_label("line1\nline2\n"), R"-(line1\nline2\n)-");
    ASSERT_EQ(escape_prometheus_label("\"\\\n"), R"-(\"\\\n)-");
}

TEST(Utils, escape_prometheus_label_already_escaped)
{
    // the input is a raw value: an escape in it is escaped again
    ASSERT_EQ(escape_prometheus_label(R"-(\"\n)-"), R"-(\\\"\\n)-");
}

TEST(Utils, escape_dquoted_basic)
{
    auto escaped = escape_dquoted("\"head\"\r\ntail\\");
    ASSERT_EQ(escaped, R"-(\"head\"  tail\\)-");
}

TEST(Utils, escape_dquoted_already_escaped)
{
    // it's expected to double-escape for now. we assume that input is not escaped
    auto escaped = escape_dquoted(R"-(\"-\\)-");
    ASSERT_EQ(escaped, R"-(\\\"-\\\\)-");
}

TEST(Utils, join)
{
    ASSERT_EQ(join(std::vector{ "q", "w", "e" }, ":"), "q:w:e");
}

TEST(Utils, join_as)
{
    ASSERT_EQ(join_as(std::vector<int>{ 1, 2, 3 }, [](const auto &v) { return int2str(v); }, ":"), "1:2:3");
}

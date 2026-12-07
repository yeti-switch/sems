// SEMS #657 (cstring) regression test (https://github.com/sems-server/sems/issues/657)
//
// cstring::operator== compares only min(len, rhs.len) bytes:
//     memcmp(rhs.s, s, len <= rhs.len ? len : rhs.len) == 0
// so it is a prefix compare: "a" == "ab" is true and an empty cstring equals anything. The same
// holds for operator==(const char*). This comparator is used in transaction matching
// (e.g. find_uac_trans), so a prefix can be treated as a full match.

#include <gtest/gtest.h>
#include <sip/cstring.h>

TEST(Cstring, EqualityIsNotPrefixMatch)
{
    // equal strings compare equal (both operators)
    EXPECT_TRUE(cstring("abc") == cstring("abc"));
    EXPECT_TRUE(cstring("abc") == "abc");
    EXPECT_TRUE(cstring("") == cstring(""));

    // a prefix must not be equal to the longer string, in either argument order
    EXPECT_FALSE(cstring("a") == cstring("ab")) << "prefix compared equal (SEMS #657)";
    EXPECT_FALSE(cstring("ab") == cstring("a")) << "prefix compared equal (SEMS #657)";
    EXPECT_FALSE(cstring("a") == "ab") << "prefix compared equal (SEMS #657)";

    // an empty cstring must not equal a non-empty one
    EXPECT_FALSE(cstring("") == cstring("x")) << "empty compared equal to non-empty (SEMS #657)";
    EXPECT_FALSE(cstring("") == "x") << "empty compared equal to non-empty (SEMS #657)";

    // same length, differing bytes (holds even with the bug; guards the common case)
    EXPECT_FALSE(cstring("abc") == cstring("abd"));
}

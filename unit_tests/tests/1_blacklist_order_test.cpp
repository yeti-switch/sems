// SEMS #608 regression test (https://github.com/sems-server/sems/issues/608)
//
// sa_storage_transport_key<mask>::less (sa_storage_transport_key.h) returns the int result of
// memcmp() directly as a bool, so for any two distinct keys it reports "less" in both directions.
// That is not a strict weak ordering, and this comparator keys the transaction blacklist's
// std::map (tr_blacklist.h), so blacklist lookups/inserts/erases land in the wrong nodes.

#include <gtest/gtest.h>
#include <sip/tr_blacklist.h> // bl_addr (sa_storage_transport_key<BLACKLIST_HT_MASK>) and its less
#include <sip/ip_util.h>
#include <arpa/inet.h>
#include <cstring>

static bl_addr make_bl(const char *ip, unsigned short port, unsigned char transport)
{
    sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    sockaddr_in *in = reinterpret_cast<sockaddr_in *>(&ss);
    in->sin_family  = AF_INET;
    in->sin_port    = htons(port);
    inet_pton(AF_INET, ip, &in->sin_addr);
    SA_transport(&ss) = transport;
    return bl_addr(&ss);
}

TEST(TrBlacklist, LessIsStrictWeakOrdering)
{
    bl_addr::less less;
    bl_addr       a = make_bl("10.0.0.1", 5060, 1);
    bl_addr       b = make_bl("10.0.0.2", 5060, 1);

    EXPECT_FALSE(less(a, a)); // irreflexive
    EXPECT_FALSE(less(b, b));

    // asymmetric: distinct keys must not compare "less" in both directions
    EXPECT_FALSE(less(a, b) && less(b, a))
        << "bl_addr::less returns memcmp() as a bool (SEMS #608)";

    // exactly one direction holds for a pair of distinct keys
    EXPECT_NE(less(a, b), less(b, a));
}

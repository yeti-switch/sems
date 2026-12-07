// SEMS #625 regression test (https://github.com/sems-server/sems/issues/625), DNS part.
//
// parse_dns.h reads 16/32-bit DNS fields as `ntohs(*(uint16_t*)p)` / `ntohl(*(uint32_t*)p)` on
// pointers that walk a received DNS message, i.e. unaligned loads (undefined behaviour). The fix
// reads the bytes with memcpy. This needs an UndefinedBehaviorSanitizer build to catch anything:
// cmake -DUSE_UB_SANITIZER=ON. On a non-UBSan build it is a harmless no-op.

#include <gtest/gtest.h>
#include <sip/parse_dns.h>
#include <cstdint>

TEST(DnsParse, Accessors16And32DoNotDoUnalignedLoads)
{
    alignas(8) unsigned char buf[16];
    for (int i = 0; i < 16; ++i)
        buf[i] = static_cast<unsigned char>(i);

    // odd offsets force a misaligned 2-/4-byte load, which UBSan's alignment check reports
    volatile uint16_t v16 = dns_get_16(buf + 1);
    volatile uint32_t v32 = dns_get_32(buf + 1);
    (void)v16;
    (void)v32;

    SUCCEED(); // reaching here without a UBSan report is the pass
}

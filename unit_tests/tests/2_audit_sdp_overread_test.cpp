// SEMS #650 regression test (https://github.com/sems-server/sems/issues/650)
//
// AmSdp::parse() parses the body in place. Two helpers in AmSdp.cpp step past the terminating NUL:
//   - is_eql_next() does *(++current_line) and returns s+2 with no end/NUL check, so a line that is
//     a single type letter moves the cursor one byte past the buffer;
//   - parse_until(char*, char) returns one past the position it stopped at, including when it
//     stopped on the NUL.
// Both are out-of-bounds heap reads.
//
// This needs an AddressSanitizer build to catch anything: cmake -DUSE_ADDRESS_SANITIZER=ON.
// Because AmSdp::parse() works on the passed buffer directly (const_cast, no copy), each prefix is
// parsed from a heap allocation sized to exactly len+1, so any read past the end lands in an ASan
// redzone and aborts. On a non-ASan build the test is a harmless no-op that always passes.

#include <gtest/gtest.h>
#include <AmSdp.h>
#include <cstring>

static const char FULL_SDP[] = "v=0\r\n"
                               "o=- 1 1 IN IP4 1.2.3.4\r\n"
                               "s=-\r\n"
                               "c=IN IP4 1.2.3.4\r\n"
                               "t=0 0\r\n"
                               "m=audio 1234 RTP/AVP 0\r\n"
                               "a=rtpmap:0 PCMU/8000";

// Parse every prefix (truncated at each byte position) on an exact-sized heap buffer, so a
// truncated final line ends right where a helper could step past the NUL.
TEST(AmSdpParser, TruncatedBodyDoesNotReadPastEnd)
{
    const size_t full = sizeof(FULL_SDP) - 1;
    for (size_t n = 1; n <= full; ++n) {
        char *buf = new char[n + 1];
        memcpy(buf, FULL_SDP, n);
        buf[n] = '\0';

        AmSdp sdp;
        sdp.parse(buf); // must not read past buf[n]

        delete[] buf;
    }
    SUCCEED(); // reaching here without an ASan abort is the pass
}

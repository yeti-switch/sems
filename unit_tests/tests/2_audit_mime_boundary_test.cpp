// SEMS #657 (findNextBoundary) regression test (https://github.com/sems-server/sems/issues/657)
//
// AmMimeBody::findNextBoundary() dereferences *c (`if (*c == HYPHEN)`) before checking that any
// bytes remain, so a degenerate/empty multipart part is a 1-byte over-read. AmMimeBody::parse()
// hands a MULTIPART body straight to parseMultipart() on the caller's buffer (no setPayload copy),
// so parsing each truncated prefix on a heap buffer sized to exactly len exposes a read past the
// end to ASan. Needs an AddressSanitizer build: cmake -DUSE_ADDRESS_SANITIZER=ON. No-op otherwise.

#include <gtest/gtest.h>
#include <AmMimeBody.h>
#include <cstring>
#include <string>

static const char MULTIPART[] = "--abc\r\n"
                                "Content-Type: application/sdp\r\n"
                                "\r\n"
                                "v=0\r\n"
                                "--abc--\r\n";

TEST(AmMimeBodyParser, TruncatedMultipartDoesNotReadPastEnd)
{
    const std::string ct   = "multipart/mixed;boundary=abc";
    const size_t      full = sizeof(MULTIPART) - 1;

    for (size_t n = 0; n <= full; ++n) {
        unsigned char *buf = new unsigned char[n ? n : 1]; // exact size (1 for the empty case)
        if (n)
            memcpy(buf, MULTIPART, n);

        AmMimeBody body;
        body.parse(ct, buf, n); // parseMultipart runs on buf directly; must not read past buf[n-1]

        delete[] buf;
    }
    SUCCEED(); // reaching here without an ASan abort is the pass
}

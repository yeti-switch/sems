// SEMS #646 regression tests (https://github.com/sems-server/sems/issues/646)
//
// The async TCP stream framer (sip_parser_async.cpp) ignores the return value of str2int() for
// Content-Length, and str2int() accepts a leading '-'. A negative Content-Length is therefore
// accepted and makes parser_state::get_msg_len() negative; a negative length later reaches
// `new char[msg_len + 1]` / memcpy in sip_msg::copy_msg_buf() and crashes the process. A second
// Content-Length header is also silently accepted (the last value wins), which mis-frames a
// pipelined stream.
//
// These drive skip_sip_msg_async() directly (the same harness as 2_async_parser_test.cpp).

#include <gtest/gtest.h>
#include <sip/parse_common.h>
#include <sip/sip_parser_async.h>

static char neg_cl[] = "OPTIONS sip:test@127.0.0.1 SIP/2.0\r\n"
                       "Via: SIP/2.0/TCP 127.0.0.1;branch=z9hG4bKneg\r\n"
                       "From: <sip:e2e@127.0.0.1>;tag=a\r\n"
                       "To: <sip:test@127.0.0.1>\r\n"
                       "Call-ID: negcl@id\r\n"
                       "CSeq: 1 OPTIONS\r\n"
                       "Content-Length: -100000\r\n"
                       "\r\n";

// a second Content-Length (0 then 5) plus a 5-byte "body" that is really the next request's start
static char dup_cl[] = "OPTIONS sip:test@127.0.0.1 SIP/2.0\r\n"
                       "Via: SIP/2.0/TCP 127.0.0.1;branch=z9hG4bKdup\r\n"
                       "From: <sip:e2e@127.0.0.1>;tag=a\r\n"
                       "To: <sip:test@127.0.0.1>\r\n"
                       "Call-ID: dupcl@id\r\n"
                       "CSeq: 1 OPTIONS\r\n"
                       "Content-Length: 0\r\n"
                       "Content-Length: 5\r\n"
                       "\r\n"
                       "12345";

TEST(AsyncSipParser, NegativeContentLengthNotFramedComplete)
{
    parser_state st;
    st.reset(neg_cl);
    char *end = neg_cl + sizeof(neg_cl) - 1;

    int  ret            = skip_sip_msg_async(&st, end);
    bool framed_complete = (ret == 0);
    int  msg_len        = framed_complete ? st.get_msg_len() : 0;

    // A negative Content-Length must not produce a complete frame with a negative length
    // (which would crash sip_msg::copy_msg_buf). Any sane handling is fine: reject the message,
    // or clamp the length to >= 0.
    EXPECT_FALSE(framed_complete && msg_len < 0)
        << "negative Content-Length produced a negative msg_len (SEMS #646)";
}

TEST(AsyncSipParser, DuplicateContentLengthRejected)
{
    parser_state st;
    st.reset(dup_cl);
    char *end = dup_cl + sizeof(dup_cl) - 1;

    // A second Content-Length must be rejected (the synchronous parser rejects duplicates);
    // otherwise the last value wins and the pipelined bytes are mis-framed as a body.
    EXPECT_EQ(skip_sip_msg_async(&st, end), MALFORMED_SIP_MSG)
        << "a duplicate Content-Length header was accepted (SEMS #646)";
}

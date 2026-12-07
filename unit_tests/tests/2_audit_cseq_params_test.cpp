// SEMS #655 regression tests (https://github.com/sems-server/sems/issues/655)
//
// 1. parse_cseq() returns as soon as whitespace follows the method token, without calling
//    parse_method(), so sip_cseq::method (never initialised by the constructor) is left unset.
//    RFC 3261 allows LWS after the method, so "1 INVITE " must still yield method == INVITE.
//
// 2. _parse_gen_params() (parse_common.cpp) is missing a break after case VP_PNAME_EQU, so it
//    falls into VP_PNAME_EQU_SWS. When a space precedes '=' (e.g. "tag = 98asjd8"), the value
//    start is placed at the '=' and the parsed tag becomes "= 98asjd8" instead of "98asjd8".
//    The existing rfc4475 tortuous test feeds such a tag but never checks its value.

#include <gtest/gtest.h>
#include <sip/parse_cseq.h>
#include <sip/parse_from_to.h>
#include <sip/sip_parser.h>
#include <cstring>
#include <memory>
#include <string>

// #655 part 1
TEST(SipCseqParser, TrailingSpaceAfterMethodSetsMethod)
{
    sip_cseq ref;
    char     good[] = "1 INVITE";
    ASSERT_EQ(parse_cseq(&ref, good, strlen(good)), 0);

    sip_cseq c;
    c.method      = -12345; // sentinel: sip_cseq's constructor does not initialise method
    char trail[]  = "1 INVITE "; // one trailing LWS after the method
    ASSERT_EQ(parse_cseq(&c, trail, strlen(trail)), 0);
    EXPECT_EQ(c.method, ref.method)
        << "trailing space after the CSeq method leaves sip_cseq::method unparsed (SEMS #655)";
}

// #655 part 2
TEST(SipParser, WhitespaceBeforeParamEqualsKeepsValue)
{
    std::unique_ptr<sip_msg> msg(new sip_msg());
    msg->type    = SIP_REQUEST;
    char data[]  = "INVITE sip:ivan@test.com SIP/2.0\r\n"
                   "Via: SIP/2.0/UDP test.com:5060;branch=z9hG4bK1\r\n"
                   "To: <sip:ivan@test.com>\r\n"
                   "From: <sip:petr@test.com>;tag = 98asjd8\r\n" // space before and after '='
                   "Call-ID: abc@test.com\r\n"
                   "CSeq: 1 INVITE\r\n"
                   "Contact: <sip:petr@test.com>\r\n"
                   "Content-Length: 0\r\n";
    const char *err;
    msg->copy_msg_buf(data, strlen(data));
    ASSERT_EQ(parse_sip_msg(msg.get(), err), EXIT_SUCCESS);

    sip_from_to *from = dynamic_cast<sip_from_to *>(msg->from->p);
    ASSERT_NE(from, nullptr);
    EXPECT_EQ(std::string(from->tag.s, from->tag.len), std::string("98asjd8"))
        << "whitespace before '=' corrupts the From tag value (SEMS #655)";
}

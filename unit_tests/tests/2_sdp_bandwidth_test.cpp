#include <gtest/gtest.h>

#include <AmSdp.h>

// b= lines (RFC 4566 5.8): kept at session and media level, printed back in place

static const char *volte_offer = "v=0\r\n"
                                 "o=- 1 1 IN IP4 192.0.2.1\r\n"
                                 "s=-\r\n"
                                 "c=IN IP4 192.0.2.1\r\n"
                                 "b=AS:41\r\n"
                                 "t=0 0\r\n"
                                 "m=audio 40000 RTP/AVP 116 107 105\r\n"
                                 "b=AS:41\r\n"
                                 "b=RS:0\r\n"
                                 "b=RR:0\r\n"
                                 "b=TIAS:23850\r\n"
                                 "b=bogus\r\n"
                                 "a=rtpmap:116 AMR-WB/16000\r\n"
                                 "a=fmtp:116 mode-change-capability=2;max-red=0\r\n"
                                 "a=rtpmap:107 AMR/8000\r\n"
                                 "a=rtpmap:105 telephone-event/16000\r\n"
                                 "a=3gpp_mtsi_app_adapt:RedReq,FrameAggReq,AmrCmr\r\n"
                                 "a=ptime:20\r\n"
                                 "a=maxptime:240\r\n";

TEST(SdpBandwidth, ParseSessionAndMedia)
{
    AmSdp sdp;
    ASSERT_EQ(sdp.parse(volte_offer), 0);
    ASSERT_EQ(sdp.bandwidths.size(), 1u);
    EXPECT_EQ(SdpBandwidth::get(sdp.bandwidths, "AS"), 41);
    ASSERT_EQ(sdp.media.size(), 1u);
    const SdpMedia &m = sdp.media[0];
    ASSERT_EQ(m.bandwidths.size(), 4u); // "b=bogus" is not a b= line
    EXPECT_EQ(m.getBandwidth("AS"), 41);
    EXPECT_EQ(m.getBandwidth("rs"), 0); // bwtype case-insensitive
    EXPECT_EQ(m.getBandwidth("RR"), 0);
    EXPECT_EQ(m.getBandwidth("TIAS"), 23850);
    EXPECT_EQ(m.getBandwidth("CT"), -1);
    EXPECT_EQ(m.payloads.size(), 3u);
}

TEST(SdpBandwidth, PrintRoundTrip)
{
    AmSdp sdp;
    ASSERT_EQ(sdp.parse(volte_offer), 0);
    std::string out;
    sdp.print(out);
    // session b= after c=, before t=; media b= after m= (and c=), before the attributes
    size_t sc = out.find("c=IN IP4 192.0.2.1\r\n"), sb = out.find("b=AS:41\r\n"), st = out.find("t=0 0\r\n");
    ASSERT_NE(sc, std::string::npos);
    ASSERT_NE(sb, std::string::npos);
    EXPECT_LT(sc, sb);
    EXPECT_LT(sb, st);
    size_t mm = out.find("m=audio"), mb = out.find("b=AS:41\r\nb=RS:0\r\nb=RR:0\r\nb=TIAS:23850\r\n", mm),
           ma = out.find("a=", mm);
    ASSERT_NE(mb, std::string::npos) << out;
    EXPECT_LT(mb, ma);

    AmSdp again;
    ASSERT_EQ(again.parse(out.c_str()), 0);
    EXPECT_EQ(again.bandwidths, sdp.bandwidths);
    EXPECT_EQ(again.media[0].bandwidths, sdp.media[0].bandwidths);
    AmSdp copy(sdp);
    EXPECT_EQ(copy.bandwidths, sdp.bandwidths);
    EXPECT_TRUE(copy == sdp);
}

TEST(SdpBandwidth, SetRemoveCompare)
{
    AmSdp a, b;
    ASSERT_EQ(a.parse(volte_offer), 0);
    ASSERT_EQ(b.parse(volte_offer), 0);
    EXPECT_TRUE(a.media[0] == b.media[0]);
    b.media[0].setBandwidth("AS", 49);
    EXPECT_EQ(b.media[0].getBandwidth("AS"), 49);
    EXPECT_EQ(b.media[0].bandwidths.size(), 4u);
    EXPECT_FALSE(a.media[0] == b.media[0]); // an SDP change
    SdpBandwidth::remove(b.media[0].bandwidths, "rr");
    EXPECT_EQ(b.media[0].getBandwidth("RR"), -1);
    b.media[0].setBandwidth("RR", 2500);
    EXPECT_EQ(b.media[0].bandwidths.back(), SdpBandwidth("RR", 2500));

    b.clear();
    EXPECT_TRUE(b.bandwidths.empty());
}

TEST(SdpBandwidth, LineSyntax)
{
    SdpBandwidth bw;
    EXPECT_TRUE(SdpBandwidth::parse("AS:64", bw));
    EXPECT_EQ(bw.type, "AS");
    EXPECT_EQ(bw.value, 64u);
    EXPECT_TRUE(SdpBandwidth::parse("X-YZ:0", bw));
    EXPECT_FALSE(SdpBandwidth::parse("AS:", bw));
    EXPECT_FALSE(SdpBandwidth::parse(":64", bw));
    EXPECT_FALSE(SdpBandwidth::parse("AS:6x4", bw));
    EXPECT_FALSE(SdpBandwidth::parse("AS 64", bw));
    EXPECT_FALSE(SdpBandwidth::parse("AS:-1", bw));
    EXPECT_EQ(SdpBandwidth("RS", 600).print(), "b=RS:600\r\n");
}

/*
 * test_fmtp.cpp
 *
 * Unit tests for AmrFmtp parser and offer/answer negotiation.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../AmrFmtp.h"

#include <cstdio>
#include <string>

using namespace amr;


TEST(AmrFmtp, ParseDefaults)
{
    AmrFmtp f;
    EXPECT_TRUE(f.parse(""));
    EXPECT_EQ(f.octet_align, false);
    EXPECT_EQ(static_cast<int>(f.mode_change_period), 1);
    EXPECT_EQ(static_cast<int>(f.mode_change_capability), 1);
    EXPECT_EQ(static_cast<int>(f.channels), 1);
    EXPECT_EQ(static_cast<int>(f.ptime), 20);
    EXPECT_EQ(static_cast<int>(f.maxptime), 240);
    EXPECT_EQ(static_cast<int>(f.mode_set), 0);
}

TEST(AmrFmtp, ParseOctetAlign)
{
    AmrFmtp a, b, c, d;
    EXPECT_TRUE(a.parse("octet-align=1"));
    EXPECT_EQ(a.octet_align, true);
    EXPECT_TRUE(b.parse("octet-align=0"));
    EXPECT_EQ(b.octet_align, false);
    /* Case insensitivity */
    EXPECT_TRUE(c.parse("Octet-Align=1"));
    EXPECT_EQ(c.octet_align, true);
    /* Whitespace tolerance */
    EXPECT_TRUE(d.parse(" octet-align = 1 ; mode-set = 7 "));
    EXPECT_EQ(d.octet_align, true);
}

TEST(AmrFmtp, ParseModeSet)
{
    AmrFmtp f;
    EXPECT_TRUE(f.parse("mode-set=0,2,5,7"));
    EXPECT_TRUE(f.mode_allowed(0));
    EXPECT_TRUE(!f.mode_allowed(1));
    EXPECT_TRUE(f.mode_allowed(2));
    EXPECT_TRUE(!f.mode_allowed(3));
    EXPECT_TRUE(f.mode_allowed(5));
    EXPECT_TRUE(f.mode_allowed(7));
    /* Empty mode set should be all-allowed */
    AmrFmtp g;
    g.parse("");
    EXPECT_TRUE(g.mode_allowed(0));
    EXPECT_TRUE(g.mode_allowed(7));
}

TEST(AmrFmtp, ParseModeChangeFields)
{
    AmrFmtp f;
    EXPECT_TRUE(f.parse("mode-change-period=2; mode-change-neighbor=1; mode-change-capability=2"));
    EXPECT_EQ(static_cast<int>(f.mode_change_period), 2);
    EXPECT_EQ(static_cast<int>(f.mode_change_neighbor), 1);
    EXPECT_EQ(static_cast<int>(f.mode_change_capability), 2);
}

TEST(AmrFmtp, ParseIr92Typical)
{
    /* Typical IMS/VoLTE IR.92 offer */
    AmrFmtp f;
    EXPECT_TRUE(f.parse("octet-align=1; mode-change-capability=2; max-red=220"));
    EXPECT_EQ(f.octet_align, true);
    EXPECT_EQ(static_cast<int>(f.mode_change_capability), 2);
    EXPECT_EQ(static_cast<int>(f.max_red), 220);
}

TEST(AmrFmtp, ParseUnknownIgnored)
{
    AmrFmtp f;
    EXPECT_TRUE(f.parse("octet-align=1; made-up-param=foo; mode-set=7"));
    EXPECT_EQ(f.octet_align, true);
    EXPECT_TRUE(f.mode_allowed(7));
    EXPECT_TRUE(!f.mode_allowed(0));
}

TEST(AmrFmtp, EmitDefaultsEmpty)
{
    AmrFmtp f; /* all defaults */
    EXPECT_EQ(f.emit(), "");
}

TEST(AmrFmtp, EmitMinimal)
{
    AmrFmtp f;
    f.octet_align            = true;
    f.mode_change_capability = 2;
    std::string s            = f.emit();
    /* Should contain both keys */
    EXPECT_TRUE(s.find("octet-align=1") != std::string::npos);
    EXPECT_TRUE(s.find("mode-change-capability=2") != std::string::npos);
}

TEST(AmrFmtp, EmitModeSet)
{
    AmrFmtp f;
    f.octet_align = true;
    f.allow_mode(0);
    f.allow_mode(2);
    f.allow_mode(5);
    f.allow_mode(7);
    std::string s = f.emit();
    EXPECT_TRUE(s.find("mode-set=0,2,5,7") != std::string::npos);
    EXPECT_TRUE(s.find("octet-align=1") != std::string::npos);
}

TEST(AmrFmtp, Roundtrip)
{
    AmrFmtp orig;
    orig.parse("octet-align=1; mode-set=0,2,5,7; mode-change-period=2; "
               "mode-change-neighbor=1; mode-change-capability=2; max-red=220");
    std::string s = orig.emit();
    AmrFmtp     reparsed;
    reparsed.parse(s.c_str());
    EXPECT_EQ(orig.octet_align, reparsed.octet_align);
    EXPECT_EQ(orig.mode_set, reparsed.mode_set);
    EXPECT_EQ(static_cast<int>(orig.mode_change_period), static_cast<int>(reparsed.mode_change_period));
    EXPECT_EQ(static_cast<int>(orig.mode_change_neighbor), static_cast<int>(reparsed.mode_change_neighbor));
    EXPECT_EQ(static_cast<int>(orig.mode_change_capability), static_cast<int>(reparsed.mode_change_capability));
    EXPECT_EQ(static_cast<int>(orig.max_red), static_cast<int>(reparsed.max_red));
}

static AmrFmtp P(const char *s, AmrBand b = AmrBand::WB)
{
    AmrFmtp f;
    f.parse(s, b);
    return f;
}

static std::string answer_str(const char *offer, const char *pref = "", AmrBand b = AmrBand::WB)
{
    AmrFmtp a;
    if (!AmrFmtp::answer(P(offer, b), P(pref, b), b, a))
        return "REJECT";
    return a.emit();
}

/* RFC 4867 8.3.1: octet-align, crc, robust-sorting, interleaving and
 * channels unchanged in the answer, or the payload type rejected */
TEST(AmrFmtp, AnswerConfigUnchanged)
{
    EXPECT_EQ(answer_str("octet-align=1"), "octet-align=1; mode-change-capability=2; max-red=0");
    EXPECT_EQ(answer_str(""), "mode-change-capability=2; max-red=0");
    EXPECT_EQ(answer_str("octet-align=0"), "mode-change-capability=2; max-red=0");
    /* a preference for octet-aligned does not change a BE offer */
    EXPECT_EQ(answer_str("", "octet-align=1"), "mode-change-capability=2; max-red=0");
    EXPECT_EQ(answer_str("channels=1"), "mode-change-capability=2; max-red=0");
}

TEST(AmrFmtp, AnswerRejectsUnsupported)
{
    EXPECT_EQ(answer_str("octet-align=1; crc=1"), "REJECT");
    EXPECT_EQ(answer_str("octet-align=1; robust-sorting=1"), "REJECT");
    EXPECT_EQ(answer_str("octet-align=1; interleaving=4"), "REJECT");
    /* up to 6 channels; the number is in a=rtpmap, not in the fmtp (8.2) */
    EXPECT_EQ(answer_str("channels=2"), "mode-change-capability=2; max-red=0");
    EXPECT_TRUE(P("channels=6").supported());
    EXPECT_TRUE(!P("channels=7").supported());
    /* max-red: the preference's (what the other leg sends, relayed) */
    EXPECT_EQ(answer_str("", "max-red=220"), "mode-change-capability=2; max-red=220");
    /* crc without octet-align is not even valid (8.1) */
    EXPECT_EQ(answer_str("crc=1"), "REJECT");
    /* bad values */
    EXPECT_EQ(answer_str("octet-align=2"), "REJECT");
    EXPECT_EQ(answer_str("mode-set=9"), "REJECT");
    EXPECT_EQ(answer_str("mode-set=8", "", AmrBand::NB), "REJECT"); /* AMR has modes 0-7 */
    EXPECT_EQ(answer_str("mode-set=8", "", AmrBand::WB), "mode-set=8; mode-change-capability=2; max-red=0");
    EXPECT_EQ(answer_str("mode-change-period=3"), "REJECT");
}

TEST(AmrFmtp, AnswerModeSet)
{
    /* offered mode-set: returned unchanged (we transcode any subset) */
    EXPECT_EQ(answer_str("mode-set=0,2,5,7", "mode-set=2,5", AmrBand::NB),
              "mode-set=0,2,5,7; mode-change-capability=2; max-red=0");
    EXPECT_EQ(answer_str("mode-set=0, 2 ,5", "", AmrBand::NB), "mode-set=0,2,5; mode-change-capability=2; max-red=0");
    /* none offered: the answerer may choose one: the preference's */
    EXPECT_EQ(answer_str("", "mode-set=0,1,2"), "mode-set=0,1,2; mode-change-capability=2; max-red=0");
    EXPECT_EQ(answer_str("octet-align=1", "mode-set=2"),
              "octet-align=1; mode-set=2; mode-change-capability=2; max-red=0");
}

TEST(AmrFmtp, AnswerModeChange)
{
    /* the offerer's mode-change-period / neighbor are its requirements on what
     * it receives: honoured by the encoder, not repeated in the answer */
    EXPECT_EQ(answer_str("mode-change-period=2; mode-change-neighbor=1"), "mode-change-capability=2; max-red=0");
    /* we ask for period 2 only if the offerer can send that way */
    EXPECT_EQ(answer_str("mode-change-capability=2", "mode-change-period=2"),
              "mode-change-period=2; mode-change-capability=2; max-red=0");
    EXPECT_EQ(answer_str("", "mode-change-period=2"), "mode-change-capability=2; max-red=0");
    EXPECT_EQ(answer_str("", "mode-change-neighbor=1"), "mode-change-capability=2; mode-change-neighbor=1; max-red=0");
}

TEST(AmrFmtp, AnswerDropsUnknownAndRed)
{
    /* unknown parameters SHALL be removed (8.3.1); SEMS sends no redundancy */
    EXPECT_EQ(answer_str("mode-change-capability=2; max-red=220; foo=bar; x"), "mode-change-capability=2; max-red=0");
    AmrFmtp f = P("foo=bar; octet-align=1");
    EXPECT_EQ(f.unknown, "foo=bar");
    EXPECT_TRUE(f.supported());
}

TEST(AmrFmtp, RelayRule)
{
    auto R = [](const char *s, const char *r, AmrBand b = AmrBand::WB) {
        return AmrFmtp::relay_compatible(P(s, b), P(r, b), b);
    };
    EXPECT_TRUE(R("", ""));
    EXPECT_TRUE(R("octet-align=1", "octet-align=1; mode-change-capability=2"));
    EXPECT_TRUE(!R("", "octet-align=1"));
    EXPECT_TRUE(!R("octet-align=1", ""));
    EXPECT_TRUE(R("octet-align=0", ""));
    /* modes: the sender's must be a subset of the receiver's */
    EXPECT_TRUE(R("mode-set=2", ""));
    EXPECT_TRUE(!R("", "mode-set=2"));
    EXPECT_TRUE(R("mode-set=0,2", "mode-set=0,1,2"));
    EXPECT_TRUE(!R("mode-set=0,2,4,7", "mode-set=0,2,4", AmrBand::NB));
    EXPECT_TRUE(R("", "mode-set=0,1,2,3,4,5,6,7", AmrBand::NB));  /* all NB modes */
    EXPECT_TRUE(!R("", "mode-set=0,1,2,3,4,5,6,7", AmrBand::WB)); /* WB has mode 8 too */
    /* receivers requiring period 2 / neighbor changes get one-mode streams only */
    EXPECT_TRUE(!R("", "mode-change-period=2"));
    EXPECT_TRUE(R("mode-set=2", "mode-change-period=2"));
    EXPECT_TRUE(!R("mode-set=0,2", "mode-change-neighbor=1"));
    EXPECT_TRUE(R("mode-set=8", "mode-set=8; mode-change-neighbor=1"));
    /* configurations we do not support are still only relayed between equals */
    EXPECT_TRUE(!R("octet-align=1; crc=1", "octet-align=1"));
    EXPECT_TRUE(R("octet-align=1; crc=1", "octet-align=1; crc=1"));
    EXPECT_TRUE(!R("mode-set=9", "mode-set=9"));
}

TEST(AmrFmtp, OfferMerge)
{
    auto O = [](const char *in, const char *cfg) { return AmrFmtp::offer(P(in), P(cfg)).emit(); };
    /* nothing configured: the incoming offer's settings go on */
    EXPECT_EQ(O("octet-align=1; mode-set=0,1,2; max-red=0; foo=1", ""),
              "octet-align=1; mode-set=0,1,2; mode-change-capability=2; max-red=0");
    /* configured parameters win; what they leave open comes from the incoming offer */
    EXPECT_EQ(O("mode-set=0,1,2", "octet-align=1"), "octet-align=1; mode-set=0,1,2; mode-change-capability=2");
    EXPECT_EQ(O("octet-align=1", "octet-align=0"), "mode-change-capability=2");
    EXPECT_EQ(O("mode-set=0,1,2", "mode-set=2"), "mode-set=2; mode-change-capability=2");
    EXPECT_EQ(O("mode-change-period=2; mode-change-neighbor=1", ""),
              "mode-change-period=2; mode-change-capability=2; mode-change-neighbor=1");
    /* an unsupported incoming configuration is not passed on */
    EXPECT_EQ(O("octet-align=1; crc=1; mode-set=2", ""), "mode-change-capability=2");
    /* configured parameters this module does not know stay */
    EXPECT_EQ(O("", "x-vendor=1"), "mode-change-capability=2; x-vendor=1");
}

/* b=AS: 3GPP TS 26.114 Tables 6.7 / 6.8 (ptime 20, IPv4 and IPv6, both
 * framings) and Annex K Tables K.9 / K.15 (ptime 40) */
TEST(AmrFmtp, Bandwidth)
{
    static const unsigned nb[4][8] = {
        { 22, 22, 23, 24, 24, 25, 27, 29 }, /* BE IPv4 */
        { 30, 30, 31, 32, 32, 33, 35, 37 }, /* BE IPv6 */
        { 22, 22, 23, 24, 25, 25, 28, 30 }, /* OA IPv4 */
        { 30, 30, 31, 32, 33, 33, 36, 38 }
    }; /* OA IPv6 */
    static const unsigned wb[4][9] = {
        { 24, 26, 30, 31, 33, 35, 37, 40, 41 },
        { 32, 34, 38, 39, 41, 43, 45, 48, 49 },
        { 24, 26, 30, 32, 33, 36, 37, 40, 41 },
        { 32, 34, 38, 40, 41, 44, 45, 48, 49 }
    };
    for (int row = 0; row < 4; ++row) {
        unsigned ovh = row & 1 ? 60 : 40;
        for (unsigned m = 0; m < 9; ++m) {
            AmrFmtp f;
            f.octet_align = row >= 2;
            f.mode_set    = static_cast<uint16_t>(1u << m);
            if (m < 8)
                EXPECT_EQ(f.bandwidth_kbps(AmrBand::NB, 20, ovh), nb[row][m]);
            EXPECT_EQ(f.bandwidth_kbps(AmrBand::WB, 20, ovh), wb[row][m]);
        }
    }
    static const unsigned k9[8]  = { 14, 14, 15, 16, 16, 17, 19, 21 };     /* AMR, BE, IPv4, 40 ms */
    static const unsigned k15[9] = { 16, 18, 22, 23, 25, 27, 29, 32, 33 }; /* AMR-WB, OA, IPv4, 40 ms */
    for (unsigned m = 0; m < 9; ++m) {
        AmrFmtp f;
        f.mode_set = static_cast<uint16_t>(1u << m);
        if (m < 8)
            EXPECT_EQ(f.bandwidth_kbps(AmrBand::NB, 40, 40), k9[m]);
        f.octet_align = true;
        EXPECT_EQ(f.bandwidth_kbps(AmrBand::WB, 40, 40), k15[m]);
    }
    /* the highest mode of the mode-set counts; none: all modes (6.2.5.2) */
    AmrFmtp a;
    EXPECT_TRUE(a.parse("mode-set=0,1,2", AmrBand::WB));
    EXPECT_EQ(a.bandwidth_kbps(AmrBand::WB, 20, 60), 38u); /* the 6.2.5.2 example: 38 at IPv6 */
    AmrFmtp all;
    EXPECT_EQ(all.bandwidth_kbps(AmrBand::NB, 20, 40), 29u);
    EXPECT_EQ(all.bandwidth_kbps(AmrBand::WB, 20, 40), 41u);
    EXPECT_EQ(all.bandwidth_kbps(AmrBand::WB, 30, 40), 41u); /* 30 ms: still one frame per packet */
    /* two channels: CMR, two ToC entries, two 23.85 frames: (4 + 12 + 954) bits = 122 octets */
    AmrFmtp st;
    EXPECT_TRUE(st.parse("channels=2", AmrBand::WB));
    EXPECT_EQ(st.bandwidth_kbps(AmrBand::WB, 20, 40), 65u); /* (122 + 40) * 8 / 20 = 64.8 */
}

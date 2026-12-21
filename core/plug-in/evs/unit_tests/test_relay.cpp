/*
 * test_relay.cpp - EVS AMR-WB IO <-> AMR-WB repacking (TS 26.445 A.2): the
 * coded bits are unchanged both ways, for every mode, SID, NO_DATA,
 * SPEECH_LOST, the Q bit, 1-6 frames per packet, octet-aligned and
 * bandwidth-efficient AMR-WB, every CMR; the EVS side's Compact /
 * Header-Full choice; which parameter combinations open a converter.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../EvsAmrwbRelay.h"

#include <cstring>
#include <memory>
#include <random>

using namespace evs;

static std::mt19937 rng(4867);

static AmrwbFrame amr_frame(uint8_t ft, bool q = true)
{
    AmrwbFrame f;
    f.ft  = ft;
    f.q   = q;
    int n = amrwb_frame_bits(ft);
    f.data.assign((size_t)(n + 7) / 8, 0);
    for (auto &x : f.data)
        x = (uint8_t)rng();
    if (n & 7)
        f.data.back() &= (uint8_t)(0xff00 >> (n & 7));
    return f;
}

static bool same(const AmrwbFrame &a, const AmrwbFrame &b)
{
    return a.ft == b.ft && a.q == b.q && a.data == b.data;
}

static std::unique_ptr<AmrwbRelay> open_(const char *s, const char *sf, const char *d, const char *df)
{
    return std::unique_ptr<AmrwbRelay>(AmrwbRelay::open(s, 16000, sf, d, 16000, df));
}

static void roundtrip(const AmrwbPacket &a, bool oa, const char *evs_fmtp, const char *what, Format *fmt = nullptr)
{
    std::string amr_fmtp = oa ? "octet-align=1" : "";
    auto        to_evs   = open_("AMR-WB", amr_fmtp.c_str(), "EVS", evs_fmtp);
    auto        to_amr   = open_("EVS", evs_fmtp, "AMR-WB", amr_fmtp.c_str());
    EXPECT_TRUE(to_evs && to_amr);
    if (!to_evs || !to_amr)
        return;
    uint8_t in[2000], mid[2000], back[2000];
    size_t  n = amrwb_pack(a, oa, in, sizeof(in));
    EXPECT_TRUE(n > 0);
    bool   marker   = false;
    int    m        = to_evs->convert(in, n, mid, sizeof(mid), marker);
    size_t trailing = a.frames.size();
    while (trailing && a.frames[trailing - 1].ft >= 14)
        trailing--; /* NO_DATA / SPEECH_LOST at the end are not sent */
    if (!trailing && a.cmr > 8) {
        EXPECT_EQ(m, 0); /* nothing to send */
        return;
    }
    EXPECT_TRUE(m > 0);
    if (m <= 0)
        return;
    /* the EVS payload: frames and bits as in the AMR-WB payload */
    Packet e;
    bool   hf_only = strstr(evs_fmtp, "hf-only=1") != nullptr;
    EXPECT_TRUE(parse(mid, (size_t)m, hf_only, e));
    if (fmt)
        *fmt = e.format;
    bool ok = e.frames.size() == std::max(trailing, (size_t)1);
    for (size_t i = 0; ok && i < trailing; i++)
        ok = e.frames[i].amrwb_io && e.frames[i].ft == a.frames[i].ft && e.frames[i].qbit == a.frames[i].q &&
             e.frames[i].data == a.frames[i].data;
    EXPECT_TRUE(ok);
    if (!ok)
        fprintf(stderr, "  %s: EVS frames differ\n", what);
    if (a.cmr <= 8)
        EXPECT_TRUE(e.has_cmr && e.cmr.io_mode() == a.cmr);
    /* and back: the AMR-WB payload as it was (less trailing NO_DATA) */
    int k = to_amr->convert(mid, (size_t)m, back, sizeof(back), marker);
    EXPECT_TRUE(k > 0);
    AmrwbPacket b;
    EXPECT_TRUE(amrwb_parse(back, (size_t)k, oa, b));
    bool bok = b.frames.size() >= trailing;
    for (size_t i = 0; bok && i < trailing; i++)
        bok = same(b.frames[i], a.frames[i]);
    EXPECT_TRUE(bok);
    EXPECT_EQ(b.cmr, a.cmr <= 8 ? a.cmr : 15);
    if (!bok)
        fprintf(stderr, "  %s: AMR-WB frames differ after the round trip\n", what);
}

TEST(EvsRelay, AmrwbPayload)
{
    /* RFC 4867 4.3/4.4: parse what we pack, both framings, and the known sizes */
    for (int oa = 0; oa <= 1; oa++)
        for (int ft = 0; ft <= 9; ft++) {
            AmrwbPacket a;
            a.cmr = (uint8_t)(ft % 9);
            a.frames.push_back(amr_frame((uint8_t)ft));
            uint8_t buf[200];
            size_t  n = amrwb_pack(a, oa, buf, sizeof(buf));
            int     b = amrwb_frame_bits((uint8_t)ft);
            EXPECT_EQ(n, oa ? (size_t)(2 + (b + 7) / 8) : (size_t)(4 + 6 + b + 7) / 8);
            AmrwbPacket c;
            EXPECT_TRUE(amrwb_parse(buf, n, oa, c) && c.frames.size() == 1 && same(c.frames[0], a.frames[0]));
        }
    /* 23.85 BE: 4 + 6 + 477 = 487 bits -> 61 bytes; OA: 1 + 1 + 60 = 62 */
    AmrwbPacket a;
    a.frames.push_back(amr_frame(8));
    uint8_t buf[200];
    EXPECT_EQ(amrwb_pack(a, false, buf, sizeof(buf)), (size_t)61);
    EXPECT_EQ(amrwb_pack(a, true, buf, sizeof(buf)), (size_t)62);
    /* the fmtp */
    AmrwbFmtp f = AmrwbFmtp::parse("octet-align=1; mode-set=0,2,4,7; mode-change-capability=2");
    EXPECT_TRUE(f.octet_align && f.mode_set == 0x95 && !f.unsupported);
    EXPECT_TRUE(AmrwbFmtp::parse("crc=1").unsupported);
    EXPECT_TRUE(!AmrwbFmtp::parse("crc=0;octet-align=0").unsupported);
}

TEST(EvsRelay, Roundtrips)
{
    /* every speech mode alone, every CMR, both framings: Compact unless the CMR needs a byte */
    for (int oa = 0; oa <= 1; oa++)
        for (int ft = 0; ft <= 8; ft++)
            for (int cmr : { 15, 0, 1, 2, 3, 4, 5, 6, 7, 8 }) {
                AmrwbPacket a;
                a.cmr = (uint8_t)cmr;
                a.frames.push_back(amr_frame((uint8_t)ft));
                Format fmt;
                roundtrip(a, oa, "evs-mode-switch=1", "single", &fmt);
                /* 14.25 and 19.85 requests do not fit the 3-bit CMR (A.2.1.2.1) */
                EXPECT_TRUE(fmt == ((cmr == 3 || cmr == 6) ? Format::HeaderFull : Format::Compact));
            }
    /* SID, bad frames, NO_DATA, SPEECH_LOST, several frames */
    for (int oa = 0; oa <= 1; oa++) {
        for (int rep = 0; rep < 200; rep++) {
            AmrwbPacket a;
            a.cmr  = (uint8_t)(rng() % 2 ? 15 : rng() % 9);
            int nf = 1 + (int)(rng() % 6);
            for (int i = 0; i < nf; i++) {
                int     r  = (int)(rng() % 14);
                uint8_t ft = r < 9 ? (uint8_t)r : r < 11 ? 9 : r < 13 ? 15 : 14;
                a.frames.push_back(amr_frame(ft, rng() % 8 != 0));
            }
            roundtrip(a, oa, rep % 3 ? "evs-mode-switch=1" : "evs-mode-switch=1;hf-only=1", "mixed");
        }
        AmrwbPacket sid;
        sid.frames.push_back(amr_frame(9));
        Format fmt;
        roundtrip(sid, oa, "evs-mode-switch=1", "sid", &fmt);
        EXPECT_TRUE(fmt == Format::HeaderFull); /* no Compact AMR-WB IO SID (A.2.1.3): 56 bits with a CMR byte */
        AmrwbPacket badq;
        badq.frames.push_back(amr_frame(2, false));
        roundtrip(badq, oa, "evs-mode-switch=1", "q=0", &fmt);
        EXPECT_TRUE(fmt == Format::HeaderFull); /* the Compact format has no Q bit */
    }
    /* cmr=1 on the EVS leg: a CMR byte in every packet */
    AmrwbPacket a;
    a.frames.push_back(amr_frame(8));
    Format fmt;
    roundtrip(a, true, "evs-mode-switch=1;cmr=1", "cmr=1", &fmt);
    EXPECT_TRUE(fmt == Format::HeaderFull);
}

TEST(EvsRelay, EvsSide)
{
    auto to_amr = open_("EVS", "evs-mode-switch=1", "AMR-WB", "octet-align=1");
    EXPECT_TRUE(to_amr != nullptr);
    uint8_t out[200], in[200];
    bool    marker = true;
    /* an EVS Primary frame has no AMR-WB form: the packet is dropped */
    Frame p;
    p.ft = 4;
    p.data.assign(33, 0x55);
    size_t n = pack({ p }, nullptr, PackOptions(), in, sizeof(in));
    EXPECT_EQ(to_amr->convert(in, n, out, sizeof(out), marker), 0);
    EXPECT_TRUE(marker); /* the marker bit is left alone */
    /* an EVS Primary CMR (not AMR-WB IO) becomes CMR 15 */
    Frame io;
    io.amrwb_io = true;
    io.ft       = 2;
    io.data.assign(32, 0xa5);
    io.data.back() &= 0xf8;
    Cmr c         = Cmr::primary(13200, BW_WB);
    n             = pack({ io }, &c, PackOptions(), in, sizeof(in));
    int         k = to_amr->convert(in, n, out, sizeof(out), marker);
    AmrwbPacket a;
    EXPECT_TRUE(k > 0 && amrwb_parse(out, (size_t)k, true, a) && a.cmr == 15 && a.frames.size() == 1 &&
                a.frames[0].ft == 2);
    /* a packet with a Primary frame among AMR-WB IO frames: the Primary one is lost */
    n = pack({ io, p, io }, nullptr, PackOptions(), in, sizeof(in));
    k = to_amr->convert(in, n, out, sizeof(out), marker);
    EXPECT_TRUE(k > 0 && amrwb_parse(out, (size_t)k, true, a) && a.frames.size() == 3 && a.frames[1].ft == 14 &&
                a.frames[2].ft == 2);
    EXPECT_EQ(to_amr->stats().lost_frames, 2ul); /* this one and the dropped packet's */
}

TEST(EvsRelay, Open)
{
    EXPECT_TRUE(open_("AMR-WB", "", "EVS", "evs-mode-switch=1") != nullptr);
    EXPECT_TRUE(open_("EVS", "evs-mode-switch=1", "AMR-WB", "octet-align=1") != nullptr);
    EXPECT_TRUE(open_("AMR-WB", "", "EVS", "") == nullptr); /* EVS Primary */
    EXPECT_TRUE(open_("AMR-WB", "", "EVS", "evs-mode-switch=0") == nullptr);
    EXPECT_TRUE(open_("AMR-WB", "crc=1", "EVS", "evs-mode-switch=1") == nullptr);
    EXPECT_TRUE(open_("AMR-WB", "", "EVS", "evs-mode-switch=1;dtx=0") == nullptr); /* AMR-WB may DTX */
    EXPECT_TRUE(open_("AMR-WB", "mode-set=0,2", "EVS", "evs-mode-switch=1;mode-set=0,1,2") != nullptr);
    EXPECT_TRUE(open_("AMR-WB", "", "EVS", "evs-mode-switch=1;mode-set=0,2") == nullptr); /* may send 23.85 */
    EXPECT_TRUE(open_("EVS", "evs-mode-switch=1;mode-set=2", "AMR-WB", "mode-set=0,2") != nullptr);
    EXPECT_TRUE(open_("EVS", "evs-mode-switch=1", "AMR-WB", "mode-set=0,2") == nullptr);
    EXPECT_TRUE(open_("AMR", "", "EVS", "evs-mode-switch=1") == nullptr);
    EXPECT_TRUE(open_("EVS", "evs-mode-switch=1", "EVS", "evs-mode-switch=1") == nullptr);
}

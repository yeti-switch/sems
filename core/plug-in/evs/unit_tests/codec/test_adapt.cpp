/*
 * test_adapt.cpp - TS 26.114 10.2.1 RTCP-APP codec control requests (parse,
 * pack, applied to the encoder) and the receiver-driven adaptation of Session
 * (channel-aware mode or a lower AMR-WB IO mode asked for under loss).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../../EvsSession.h"

#include <cmath>
#include <cstring>
#include <memory>
#include <vector>

using namespace evs;

static const int FS = 32000, N = FS / 50;

TEST(EvsAdapt, AppFormat)
{
    /* EVS bandwidth request '1110': NB, WB, SWB, not FB (10.2.1.8) */
    uint8_t     d1[] = { 0x5e, 0, 0, 0 };
    AppRequests r;
    EXPECT_TRUE(app_parse(d1, sizeof(d1), r));
    EXPECT_EQ(r.ebwr_mask, 7);
    /* padding, CMR 2, primary rate 24.4 (index 6), CA-H-O3 (0101), to Primary */
    uint8_t d2[] = { 0x00, 0x32, 0x46, 0x65, 0x80, 0x00, 0x00, 0x00 };
    EXPECT_TRUE(app_parse(d2, sizeof(d2), r));
    EXPECT_EQ(r.cmr, 2);
    EXPECT_EQ(r.eprr_rate, 24400);
    EXPECT_EQ(r.epred_offset, 3);
    EXPECT_EQ(r.epred_hi, 1);
    EXPECT_TRUE(r.ei2p);
    /* redundancy 000000000101 (10.2.1.6's example), aggregation 2 frames */
    uint8_t d3[] = { 0x10, 0x05, 0x21, 0x00 };
    EXPECT_TRUE(app_parse(d3, sizeof(d3), r));
    EXPECT_EQ(r.red_mask, 5);
    EXPECT_EQ(r.agg_frames, 2);
    /* to AMR-WB IO, modes 0, 1, 2 (b4, b5, b6), period 2 flag */
    uint8_t d4[] = { 0x7e, 0x04, 0, 0 };
    EXPECT_TRUE(app_parse(d4, sizeof(d4), r));
    EXPECT_EQ(r.ep2i_modes, 7);
    uint8_t d5[] = { 0x70, 0x00, 0, 0 }; /* no mode: ignored */
    app_parse(d5, sizeof(d5), r);
    EXPECT_EQ(r.ep2i_modes, -1);
    /* an IVAS request (ID 9): parsing stops there */
    uint8_t d6[] = { 0x32, 0x90, 0x46, 0 };
    EXPECT_TRUE(app_parse(d6, sizeof(d6), r));
    EXPECT_EQ(r.cmr, 2);
    EXPECT_EQ(r.eprr_rate, -1);
    /* pack -> parse */
    AppRequests a;
    a.red_mask     = 0x803;
    a.cmr          = 8;
    a.eprr_rate    = 9600;
    a.ebwr_mask    = 6;
    a.epred_offset = 7;
    a.epred_hi     = 0;
    a.ep2i_modes   = 0x1ff;
    uint8_t out[32];
    size_t  n = app_pack(a, out, sizeof(out));
    EXPECT_TRUE(n % 4 == 0 && n >= 8);
    AppRequests b;
    EXPECT_TRUE(app_parse(out, n, b));
    EXPECT_TRUE(b.red_mask == a.red_mask && b.cmr == 8 && b.eprr_rate == 9600 && b.ebwr_mask == 6 &&
                b.epred_offset == 7 && b.epred_hi == 0 && b.ep2i_modes == 0x1ff);
}

static std::unique_ptr<Session> mk(const char *fmtp)
{
    SessionOptions o;
    o.pcm_rate = FS;
    return std::unique_ptr<Session>(Session::create(fmtp, o));
}

TEST(EvsAdapt, AppApply)
{
    uint8_t d[4];
    auto    s = mk("br=9.6-24.4;bw=wb-swb");
    EXPECT_EQ(s->bitrate(), 13200);
    d[0] = 0x46; /* 24.4 */
    d[1] = d[2] = d[3] = 0;
    EXPECT_TRUE(s->apply_rtcp_app(d, 4));
    EXPECT_EQ(s->bitrate(), 24400);
    d[0] = 0x4b; /* 128: not negotiated */
    EXPECT_TRUE(!s->apply_rtcp_app(d, 4));
    EXPECT_EQ(s->bitrate(), 24400);
    d[0] = 0x54; /* WB only */
    EXPECT_TRUE(s->apply_rtcp_app(d, 4));
    EXPECT_EQ(s->bandwidth(), (int)BW_WB);
    d[0] = 0x61; /* CA-L-O3 */
    EXPECT_TRUE(s->apply_rtcp_app(d, 4));
    EXPECT_EQ(s->bitrate(), 13200);
    EXPECT_TRUE(s->describe().find("ca=3") != std::string::npos);
    /* cmr=-1: no Primary CMR in-band, RTCP-APP still applies (26.114 7.3.2) */
    auto c = mk("cmr=-1");
    EXPECT_TRUE(!c->apply_cmr(Cmr::primary(9600, BW_SWB)));
    d[0] = 0x43; /* 9.6 */
    EXPECT_TRUE(c->apply_rtcp_app(d, 4));
    EXPECT_EQ(c->bitrate(), 9600);
    /* to AMR-WB IO (modes 0-2: 12.65 as the initial mode) and back */
    auto io = mk("mode-set=0,1,2,8");
    d[0]    = 0x7e;
    d[1]    = 0x00;
    EXPECT_TRUE(io->apply_rtcp_app(d, 4));
    EXPECT_TRUE(io->amrwb_io());
    EXPECT_EQ(io->bitrate(), 12650);
    d[0] = 0x38; /* CMR 8: 23.85 */
    d[1] = 0;
    EXPECT_TRUE(io->apply_rtcp_app(d, 4));
    EXPECT_EQ(io->bitrate(), 23850);
    d[0] = 0x80; /* to Primary */
    EXPECT_TRUE(io->apply_rtcp_app(d, 4));
    EXPECT_TRUE(!io->amrwb_io());
}

/* a 13.2 SWB stream from an encoder; decode it with lost packets in a pattern */
TEST(EvsAdapt, Adaptation)
{
    auto                              enc = mk("br=13.2;dtx=0");
    std::vector<std::vector<uint8_t>> pk;
    std::vector<int16_t>              x((size_t)N);
    for (int k = 0; k < 900; k++) {
        for (int i = 0; i < N; i++) {
            double t     = (double)(k * N + i) / FS;
            x[(size_t)i] = (int16_t)(6000 * sin(2 * M_PI * 440 * t) * (0.6 + 0.4 * sin(2 * M_PI * 2 * t)) +
                                     2000 * sin(2 * M_PI * 5100 * t));
        }
        uint8_t b[400];
        int     n = enc->encode(x.data(), N, b, sizeof(b));
        pk.emplace_back(b, b + n);
    }
    auto rx = mk("br=13.2");
    rx->rtcp_app_peer("RedReq,AmrCmr,EvsRateReq,EvsBandwidthReq,EvsParRedReq,EvsIoModeReq,EvsPrimaryModeReq");
    int16_t pcm[N * 4];
    uint8_t out[400], app[16];
    /* 5 % loss for 300 frames */
    for (int k = 0; k < 300; k++) {
        if (k % 20 == 7)
            rx->conceal(pcm, N);
        else
            rx->decode(pk[(size_t)k].data(), pk[(size_t)k].size(), pcm, N * 4);
    }
    EXPECT_EQ(rx->adapt_state(), 1);
    EXPECT_EQ(rx->stats().tx_adapt, 1ul);
    /* the next packets we send carry the CMR for CA (SWB, offset 3, HI) */
    int    n = rx->encode(x.data(), N, out, sizeof(out));
    Packet p;
    EXPECT_TRUE(n > 0 && parse(out, (size_t)n, false, p) && p.has_cmr);
    int bw1 = p.cmr.bw(); /* the bandwidth received (the encoder found the content WB or SWB) */
    EXPECT_TRUE(p.cmr.is_channel_aware() && p.cmr.ca_offset() == 3 && p.cmr.ca_hi() && (bw1 == BW_WB || bw1 == BW_SWB));
    size_t an = rx->take_rtcp_app(app, sizeof(app));
    EXPECT_EQ(an, (size_t)1); /* unpadded: the core pads the APP packet */
    EXPECT_EQ(app[0], 0x65);  /* EPRED CA-H-O3 */
    EXPECT_EQ(rx->take_rtcp_app(app, sizeof(app)), (size_t)0);
    int with_cmr = 0;
    for (int k = 0; k < 15; k++) {
        n = rx->encode(x.data(), N, out, sizeof(out));
        with_cmr += n > 0 && parse(out, (size_t)n, false, p) && p.has_cmr;
    }
    EXPECT_EQ(with_cmr, 9); /* repeated: 10 packets in all */
    /* no loss for 6 s: back to 13.2 SWB without CA */
    for (int k = 300; k < 600; k++)
        rx->decode(pk[(size_t)k].data(), pk[(size_t)k].size(), pcm, N * 4);
    EXPECT_EQ(rx->adapt_state(), 0);
    n = rx->encode(x.data(), N, out, sizeof(out));
    EXPECT_TRUE(n > 0 && parse(out, (size_t)n, false, p) && p.has_cmr && !p.cmr.is_channel_aware() &&
                p.cmr.bitrate() == 13200 && p.cmr.bw() == bw1);
    an = rx->take_rtcp_app(app, sizeof(app));
    /* EPRR 13.2; EBWR that bandwidth only (DATA b1 WB = 0100, b2 SWB = 0010) */
    EXPECT_TRUE(an == 2 && app[0] == 0x44 && app[1] == (bw1 == BW_WB ? 0x54 : 0x52));
    /* the peer takes no EVS requests (a=3gpp_mtsi_app_adapt without them, or RTCP off): none sent */
    auto q = mk("br=13.2");
    q->rtcp_app_peer("RedReq,AmrCmr");
    for (int k = 0; k < 300; k++) {
        if (k % 20 == 7)
            q->conceal(pcm, N);
        else
            q->decode(pk[(size_t)k].data(), pk[(size_t)k].size(), pcm, N * 4);
    }
    EXPECT_EQ(q->adapt_state(), 1);
    EXPECT_EQ(q->take_rtcp_app(app, sizeof(app)), (size_t)0);
    /* a=3gpp_mtsi_app_adapt names */
    EXPECT_EQ(app_accepted("RedReq, EvsParRedReq,Foo"), (1u << 1) | (1u << 6));
    EXPECT_EQ(app_accepted(""), 0u);

    /* our ch-aw-recv=-1 (local-ch-aw-recv in the session string): no CA request */
    auto no = mk("br=13.2;local-ch-aw-recv=-1");
    for (int k = 0; k < 300; k++) {
        if (k % 20 == 7)
            no->conceal(pcm, N);
        else
            no->decode(pk[(size_t)k].data(), pk[(size_t)k].size(), pcm, N * 4);
    }
    EXPECT_EQ(no->adapt_state(), 0);
    /* adaptation off */
    SessionOptions o;
    o.pcm_rate      = FS;
    o.adapt_loss_on = 0;
    std::unique_ptr<Session> off(Session::create("br=13.2", o));
    for (int k = 0; k < 300; k++) {
        if (k % 20 == 7)
            off->conceal(pcm, N);
        else
            off->decode(pk[(size_t)k].data(), pk[(size_t)k].size(), pcm, N * 4);
    }
    EXPECT_EQ(off->adapt_state(), 0);
}

TEST(EvsAdapt, Bandwidth)
{
    /* TS 26.114 Annex Q tables Q.1 (IPv4, ptime 20), Q.2 (IPv6), Q.3 (IPv4, ptime 40) */
    struct {
        const char *fmtp;
        unsigned    ptime, overhead;
        int         kbps;
    } t[] = {
        {                                  "br=7.2", 20, 40,  25 },
        {                                    "br=8", 20, 40,  25 },
        {                                  "br=9.6", 20, 40,  27 },
        {                                 "br=13.2", 20, 40,  30 },
        {                                 "br=16.4", 20, 40,  34 },
        {                                 "br=24.4", 20, 40,  42 },
        {                                   "br=32", 20, 40,  49 },
        {                                   "br=48", 20, 40,  65 },
        {                                   "br=64", 20, 40,  81 },
        {                                   "br=96", 20, 40, 113 },
        {                                  "br=128", 20, 40, 145 },
        {                                        "", 20, 40, 145 },
        {                                 "br=13.2", 20, 60,  38 },
        {                                 "br=24.4", 20, 60,  50 },
        {                                  "br=128", 20, 60, 153 },
        {                                  "br=7.2", 40, 40,  16 },
        {                                    "br=8", 40, 40,  17 },
        {                                 "br=13.2", 40, 40,  22 },
        {                                 "br=24.4", 40, 40,  33 },
        {                                  "br=128", 40, 40, 137 },
        {                            "br=13.2-24.4", 20, 40,  42 },
        {                 "br-recv=9.6;br-send=128", 20, 40,  27 },
        {                                   "bw=nb", 20, 40,  42 }, /* NB: up to 24.4 */
        /* AMR-WB IO (Annex K: AMR-WB octet-aligned 23.85: 62 + 40 octets) */
        {               "br=13.2;evs-mode-switch=1", 20, 40,  41 },
        { "evs-mode-switch=1;mode-set=0,1,2;br=9.6", 20, 40,  30 }, /* IO 12.65: 34 octets */
        /* two channels: twice the frames, one CMR */
        {                      "br=13.2;channels=2", 20, 40,  44 },
    };
    for (auto &c : t) {
        Fmtp f;
        EXPECT_TRUE(Fmtp::parse(c.fmtp, f));
        int k = bandwidth_kbps(f, c.ptime, c.overhead);
        if (k != c.kbps)
            fprintf(stderr, "  b=AS %s ptime %u overhead %u: %d, want %d\n", c.fmtp, c.ptime, c.overhead, k, c.kbps);
        EXPECT_EQ(k, c.kbps);
    }
}

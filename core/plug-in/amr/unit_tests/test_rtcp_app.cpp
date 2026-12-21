/*
 * test_rtcp_app.cpp
 *
 * RTCP-APP codec mode requests the codec sends (3GPP TS 26.114 10.2.1.5,
 * 10.2.3): only to a peer that lists AmrCmr in a=3gpp_mtsi_app_adapt, with
 * CMR 15 in the payload then; sent when the request changes and twice more.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../AmrCodec.h"
#include "../AmrConfig.h"

#include <cmath>
#include <cstdio>
#include <vector>

using namespace amr;


namespace {
struct Leg {
    AmrBand              band;
    AmrCodec            *tx; /* the peer */
    AmrCodec            *c;  /* SEMS */
    std::vector<int16_t> pcm, out;
    std::vector<uint8_t> apps; /* RTCP-APP octets SEMS's codec gave */
    int                  last_inband = -1;
    Leg(AmrBand b, const AmrCodecConfig &cfg)
        : band(b)
    {
        AmrCodecConfig peer;
        peer.dtx   = false;
        tx         = AmrCodec::create(b, "", peer);
        c          = AmrCodec::create(b, "", cfg);
        size_t spf = samples_per_frame(b);
        pcm.resize(spf);
        out.resize(spf * 4);
        for (size_t i = 0; i < spf; ++i)
            pcm[i] = static_cast<int16_t>(9000 * std::sin(2 * M_PI * 700 * i / (spf * 50.0)));
    }
    ~Leg()
    {
        delete tx;
        delete c;
    }
    /* one 20 ms tick: receive (or lose) a frame, send one */
    void tick(bool lost)
    {
        uint8_t buf[256];
        if (lost)
            c->conceal(out.data(), out.size() * 2, samples_per_frame(band) * 2);
        else {
            int l = tx->encode(buf, sizeof buf, pcm.data());
            c->decode(out.data(), out.size() * 2, buf, static_cast<size_t>(l));
        }
        int l = c->encode(buf, sizeof buf, pcm.data());
        if (l > 0)
            last_inband = buf[0] >> 4; /* CMR: the first 4 bits in both framings */
        uint8_t  req[8];
        unsigned n = c->rtcp_app_request(req, sizeof req);
        for (unsigned i = 0; i < n; ++i)
            apps.push_back(req[i]);
    }
};
} // namespace

static void test_peer_with_amrcmr(AmrBand band)
{
    AmrCodecConfig cfg;
    cfg.dtx = false;
    Leg leg(band, cfg);
    leg.c->set_peer_app_adapt("RedReq, FrameAggReq,amrcmr");
    EXPECT_TRUE(leg.c->rtcp_app_cmr_in_use());
    for (int i = 0; i < 100; ++i)
        leg.tick(false);
    EXPECT_TRUE(leg.apps.empty()); /* nothing to request */
    EXPECT_EQ(leg.last_inband, 15);
    for (int i = 0; i < 100; ++i)
        leg.tick(i % 10 == 0); /* 10 % loss */
    EXPECT_TRUE(leg.c->outbound_cmr() < 15);
    EXPECT_EQ(leg.apps.size(), 1u);
    if (!leg.apps.empty())
        EXPECT_EQ(static_cast<int>(leg.apps[0]), 0x30 | leg.c->outbound_cmr());
    EXPECT_EQ(leg.last_inband, 15); /* 10.2.1.5: CMR 15 in the payload */
    size_t  before = leg.apps.size();
    uint8_t want   = leg.c->outbound_cmr();
    for (int i = 0; i < 160; ++i)
        leg.tick(i % 10 == 0);
    if (leg.c->outbound_cmr() == want)
        EXPECT_EQ(leg.apps.size(), before + 1); /* repeated after 3 s */
    for (int i = 0; i < 400; ++i)
        leg.tick(i % 10 == 0);
    if (leg.c->outbound_cmr() == want)
        EXPECT_EQ(leg.apps.size(), before + 2); /* and once more, then quiet */
    /* clean: the request goes back up step by step to 15 ("no request"), each change in RTCP-APP */
    for (int i = 0; i < 50 * 60; ++i)
        leg.tick(false);
    EXPECT_EQ(static_cast<int>(leg.c->outbound_cmr()), 15);
    EXPECT_EQ(static_cast<int>(leg.apps.back()), 0x3f);
    EXPECT_EQ(leg.last_inband, 15);
}

static void test_peer_without(AmrBand band, const char *names, bool rtcp_app)
{
    AmrCodecConfig cfg;
    cfg.dtx      = false;
    cfg.rtcp_app = rtcp_app;
    Leg leg(band, cfg);
    leg.c->set_peer_app_adapt(names);
    EXPECT_TRUE(!leg.c->rtcp_app_cmr_in_use());
    for (int i = 0; i < 100; ++i)
        leg.tick(false);
    for (int i = 0; i < 100; ++i)
        leg.tick(i % 10 == 0);
    EXPECT_TRUE(leg.apps.empty());
    EXPECT_TRUE(leg.last_inband < 15); /* in-band as before */
    EXPECT_EQ(leg.last_inband, static_cast<int>(leg.c->outbound_cmr()));
}

TEST(AmrRtcpApp, SwitchOffMidway)
{
    AmrCodecConfig cfg;
    cfg.dtx = false;
    Leg leg(AmrBand::WB, cfg);
    leg.c->set_peer_app_adapt("AmrCmr");
    for (int i = 0; i < 100; ++i)
        leg.tick(false);
    for (int i = 0; i < 100; ++i)
        leg.tick(i % 10 == 0);
    EXPECT_EQ(leg.last_inband, 15);
    leg.c->set_peer_app_adapt(nullptr); /* re-INVITE: RTCP off */
    leg.tick(true);
    EXPECT_EQ(leg.last_inband, static_cast<int>(leg.c->outbound_cmr()));
}

TEST(AmrRtcpApp, Config)
{
    AmrPluginConfig cfg;
    std::string     err;
    EXPECT_TRUE(cfg.codec.rtcp_app && cfg.codec.nb_dc_block && cfg.codec.wb_dc_block);
    EXPECT_TRUE(parse_plugin_config("rtcp_app = no\nnb_dc_block = no\n", cfg, err));
    EXPECT_TRUE(!cfg.codec.rtcp_app && !cfg.codec.nb_dc_block && cfg.codec.wb_dc_block);
    EXPECT_TRUE(!parse_plugin_config("rtcp_app = maybe\n", cfg, err));
}

TEST(AmrRtcpApp, PeerWithAmrcmrNb)
{
    test_peer_with_amrcmr(AmrBand::NB);
}

TEST(AmrRtcpApp, PeerWithAmrcmrWb)
{
    test_peer_with_amrcmr(AmrBand::WB);
}

TEST(AmrRtcpApp, PeerWithoutNbRedreqFrameaggreqTrue)
{
    test_peer_without(AmrBand::NB, "RedReq,FrameAggReq", true);
}

TEST(AmrRtcpApp, PeerWithoutWbNullTrue)
{
    test_peer_without(AmrBand::WB, nullptr, true);
}

TEST(AmrRtcpApp, PeerWithoutWbEmptyTrue)
{
    test_peer_without(AmrBand::WB, "", true);
}

TEST(AmrRtcpApp, PeerWithoutNbAmrcmrFalse)
{
    test_peer_without(AmrBand::NB, "AmrCmr", false);
}

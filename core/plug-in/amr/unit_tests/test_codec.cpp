/*
 * test_codec.cpp
 *
 * AmrCodec: multi-frame packets both ways, frames2samples,
 * RFC 4867 4.3.2 discard rules, Q=0, redundancy, PLC in whole frames, CMR
 * (in-band and RTCP-APP), mode-change-period / -neighbor, the Initial Codec
 * Mode of TS 26.114 7.5.2.1.6, CMR requests on loss, the RTP marker, and the
 * module settings.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../AmrCodec.h"
#include "../AmrConfig.h"
#include "../AmrPacketizer.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace amr;


static std::vector<int16_t> tone(AmrBand band, unsigned frames, double hz, unsigned start = 0)
{
    size_t               spf  = samples_per_frame(band);
    double               rate = band == AmrBand::NB ? 8000.0 : 16000.0;
    std::vector<int16_t> pcm(spf * frames);
    for (size_t i = 0; i < pcm.size(); ++i)
        pcm[i] = static_cast<int16_t>(9000 * std::sin(2 * M_PI * hz * (start * spf + i) / rate));
    return pcm;
}

static AmrCodecConfig no_dtx()
{
    AmrCodecConfig c;
    c.dtx = false;
    return c;
}

static int frames_in(AmrBand band, const uint8_t *p, int n, bool oa, uint8_t *cmr = nullptr, AmrFrame *out = nullptr)
{
    AmrFrame      fr[kMaxFramesPerPacket];
    AmrPacketizer pk(band, oa);
    uint8_t       c = 15;
    int           k = pk.unpack(p, static_cast<size_t>(n), out ? out : fr, kMaxFramesPerPacket, &c);
    if (cmr)
        *cmr = c;
    return k;
}

/* encode_frames(n) gives one payload of n frames; decode() and
 * samples_in_payload() handle up to 12 frames (WB 12 x 640 bytes = 7680 <
 * AUDIO_BUFFER_SIZE) in both framings */
static void test_multiframe(AmrBand band, bool oa)
{
    const char *fmtp = oa ? "octet-align=1" : "";
    for (unsigned n = 1; n <= 12; ++n) {
        AmrCodec            *tx  = AmrCodec::create(band, fmtp, no_dtx());
        AmrCodec            *rx  = AmrCodec::create(band, fmtp, no_dtx());
        auto                 pcm = tone(band, n * 4, 700);
        size_t               spf = samples_per_frame(band);
        std::vector<int16_t> out(spf * 12);
        uint8_t              buf[2048];
        for (unsigned p = 0; p < 4; ++p) {
            int len = tx->encode_frames(buf, sizeof(buf), pcm.data() + p * n * spf, n);
            EXPECT_TRUE(len > 0);
            EXPECT_TRUE(AmrPacketizer::fits(band, buf, static_cast<size_t>(len), oa));
            EXPECT_EQ(frames_in(band, buf, len, oa), static_cast<int>(n));
            EXPECT_EQ(rx->samples_in_payload(buf, static_cast<size_t>(len)), n * spf);
            int d = rx->decode(out.data(), out.size() * 2, buf, static_cast<size_t>(len));
            EXPECT_EQ(d, static_cast<int>(n * spf * 2));
        }
        delete tx;
        delete rx;
    }
}

/* RFC 4867 4.3.2: FT 9-14 (AMR) / 10-13 (AMR-WB) discard the packet: no
 * decoding of its data, but its frames are concealed so the timing holds */
static void test_discard(AmrBand band)
{
    AmrCodec            *c   = AmrCodec::create(band, "octet-align=1", no_dtx());
    size_t               spf = samples_per_frame(band);
    std::vector<int16_t> out(spf * 4);
    uint8_t              bad_ft = band == AmrBand::NB ? 9 : 10;
    /* OA: CMR, 2 ToC entries (speech mode 0, reserved), frame data */
    uint8_t p[64] = { 0xf0, static_cast<uint8_t>(0x80 | (0 << 3) | 4), static_cast<uint8_t>((bad_ft << 3) | 4) };
    size_t  len   = 3 + frame_bytes_oa(band, 0) + 6;
    int     d     = c->decode(out.data(), out.size() * 2, p, len);
    EXPECT_EQ(d, static_cast<int>(2 * spf * 2));
    EXPECT_EQ(c->discarded_packets(), 1u);
    /* AMR FT 14 is not SPEECH_LOST (that is AMR-WB only): discard as well */
    if (band == AmrBand::NB) {
        uint8_t q[2] = { 0xf0, (14 << 3) | 4 };
        d            = c->decode(out.data(), out.size() * 2, q, 2);
        EXPECT_EQ(d, static_cast<int>(spf * 2));
        EXPECT_EQ(c->discarded_packets(), 2u);
    } else {
        uint8_t q[2] = { 0xf0, (14 << 3) | 4 }; /* AMR-WB SPEECH_LOST: fine */
        d            = c->decode(out.data(), out.size() * 2, q, 2);
        EXPECT_EQ(d, static_cast<int>(spf * 2));
        EXPECT_EQ(c->discarded_packets(), 1u);
    }
    /* a cut-off ToC cannot be counted: error */
    uint8_t r[2] = { 0xf0, 0x80 | (1 << 3) };
    EXPECT_TRUE(c->decode(out.data(), out.size() * 2, r, 2) < 0);
    delete c;
}

/* Q=0 frames are concealed, not decoded as good (RFC 4867 4.3.2) */
static void test_q0(AmrBand band)
{
    AmrCodec            *tx  = AmrCodec::create(band, "octet-align=1", no_dtx());
    AmrCodec            *a   = AmrCodec::create(band, "octet-align=1", no_dtx());
    AmrCodec            *b   = AmrCodec::create(band, "octet-align=1", no_dtx());
    size_t               spf = samples_per_frame(band);
    std::vector<int16_t> oa(spf), ob(spf);
    uint8_t              buf[256];
    double               diff = 0;
    for (unsigned i = 0; i < 20; ++i) {
        auto pcm = tone(band, 1, 700, i);
        int  len = tx->encode(buf, sizeof(buf), pcm.data());
        a->decode(oa.data(), oa.size() * 2, buf, static_cast<size_t>(len));
        if (i == 10)
            buf[1] &= ~0x04; /* Q=0 */
        b->decode(ob.data(), ob.size() * 2, buf, static_cast<size_t>(len));
        if (i == 10)
            for (size_t k = 0; k < spf; ++k)
                diff += std::fabs(double(oa[k]) - ob[k]);
    }
    EXPECT_TRUE(diff > 1000); /* frame 10 was not decoded from its bits */
    delete tx;
    delete a;
    delete b;
}

/* redundancy: a packet that repeats the previous packet's frames ahead of its
 * new one decodes only the new frame */
static void test_redundancy(AmrBand band)
{
    AmrCodec            *tx    = AmrCodec::create(band, "", no_dtx());
    AmrCodec            *plain = AmrCodec::create(band, "max-red=0", no_dtx());
    AmrCodec            *red   = AmrCodec::create(band, "max-red=100", no_dtx());
    size_t               spf   = samples_per_frame(band);
    std::vector<int16_t> o1(spf * 3), o2(spf * 3);
    uint8_t              buf[512];
    AmrFrame             prev{}, frames[kMaxFramesPerPacket];
    bool                 have_prev = false;
    double               maxdiff   = 0;
    for (unsigned i = 0; i < 30; ++i) {
        auto pcm = tone(band, 1, 600, i);
        int  len = tx->encode(buf, sizeof(buf), pcm.data());
        EXPECT_TRUE(len > 0);
        frames_in(band, buf, len, false, nullptr, frames);
        plain->decode(o1.data(), o1.size() * 2, buf, static_cast<size_t>(len));
        if (have_prev) {
            AmrFrame      two[2] = { prev, frames[0] };
            AmrPacketizer pk(band, false);
            uint8_t       rbuf[512];
            int           rl = pk.pack(two, 2, 15, rbuf, sizeof(rbuf));
            int           d  = red->decode(o2.data(), o2.size() * 2, rbuf, static_cast<size_t>(rl));
            EXPECT_EQ(d, static_cast<int>(2 * spf * 2));
            for (size_t k = 0; k < spf; ++k)
                maxdiff = std::max(maxdiff, std::fabs(double(o1[k]) - o2[spf + k]));
        } else {
            red->decode(o2.data(), o2.size() * 2, buf, static_cast<size_t>(len));
        }
        prev      = frames[0];
        have_prev = true;
    }
    EXPECT_EQ(red->redundant_frames(), 29u);
    EXPECT_TRUE(maxdiff == 0); /* the new frames decode exactly as without redundancy */
    delete tx;
    delete plain;
    delete red;
}

/* PLC: whole frames for the gap, through the decoder */
static void test_plc_frames(AmrBand band)
{
    AmrCodec            *c   = AmrCodec::create(band, "", no_dtx());
    size_t               spf = samples_per_frame(band);
    std::vector<int16_t> out(spf * 8);
    EXPECT_EQ(c->conceal(out.data(), out.size() * 2, 3 * spf * 2), static_cast<int>(3 * spf * 2));
    EXPECT_EQ(c->concealed_frames(), 3u);
    EXPECT_EQ(c->conceal(out.data(), out.size() * 2, spf), static_cast<int>(spf * 2));          /* at least one */
    EXPECT_EQ(c->conceal(out.data(), 2 * spf * 2, 5 * spf * 2), static_cast<int>(2 * spf * 2)); /* buffer */
    delete c;
}

/* CMR from the peer, mode-set, neighbor, period; RTCP-APP and in-band: the lower wins */
static void test_cmr(AmrBand band)
{
    uint8_t              hi  = band == AmrBand::NB ? 7 : 8;
    size_t               spf = samples_per_frame(band);
    auto                 pcm = tone(band, 1, 700);
    uint8_t              buf[256], peer[256];
    AmrCodec            *peer_tx = AmrCodec::create(band, "", no_dtx());
    int                  pl      = peer_tx->encode(peer, sizeof(peer), pcm.data());
    std::vector<int16_t> out(spf * 4);
    auto                 with_cmr = [&](uint8_t cmr) {
        std::vector<uint8_t> p(peer, peer + pl);
        p[0] = static_cast<uint8_t>((p[0] & 0x0f) | (cmr << 4)); /* BE: CMR = first 4 bits */
        return p;
    };
    auto sent_ft = [&](AmrCodec *c) {
        int      l = c->encode(buf, sizeof(buf), pcm.data());
        AmrFrame f[kMaxFramesPerPacket];
        frames_in(band, buf, l, c->octet_aligned(), nullptr, f);
        return static_cast<int>(f[0].ft);
    };
    {
        AmrCodec *c = AmrCodec::create(band, "", no_dtx());
        EXPECT_EQ(sent_ft(c), hi);
        auto p = with_cmr(2);
        c->decode(out.data(), out.size() * 2, p.data(), p.size());
        EXPECT_EQ(sent_ft(c), 2);
        p = with_cmr(15); /* no request: back up */
        c->decode(out.data(), out.size() * 2, p.data(), p.size());
        EXPECT_EQ(sent_ft(c), hi);
        c->on_rtcp_app_cmr(4);
        EXPECT_EQ(sent_ft(c), 4);
        p = with_cmr(1); /* in-band lower than RTCP-APP: 1 */
        c->decode(out.data(), out.size() * 2, p.data(), p.size());
        EXPECT_EQ(sent_ft(c), 1);
        p = with_cmr(6); /* in-band higher: RTCP-APP's 4 still holds */
        c->decode(out.data(), out.size() * 2, p.data(), p.size());
        EXPECT_EQ(sent_ft(c), 4);
        delete c;
    }
    {
        /* mode-set=0,2,4: CMR 3 -> highest allowed below = 2; CMR 7 -> 4 */
        AmrCodec *c = AmrCodec::create(band, "mode-set=0,2,4", no_dtx());
        EXPECT_EQ(sent_ft(c), 4);
        auto p = with_cmr(3);
        c->decode(out.data(), out.size() * 2, p.data(), p.size());
        EXPECT_EQ(sent_ft(c), 2);
        delete c;
    }
    {
        /* mode-change-neighbor=1: one step per frame */
        AmrCodec *c = AmrCodec::create(band, "mode-change-neighbor=1", no_dtx());
        auto      p = with_cmr(0);
        c->decode(out.data(), out.size() * 2, p.data(), p.size());
        std::vector<int> fts;
        for (int i = 0; i <= hi; ++i)
            fts.push_back(sent_ft(c));
        bool steps = true;
        for (size_t i = 1; i < fts.size(); ++i)
            if (fts[i - 1] - fts[i] > 1)
                steps = false;
        EXPECT_TRUE(steps);
        EXPECT_EQ(fts.back(), 0);
        delete c;
    }
    {
        /* mode-change-period=2: changes only on every 2nd frame */
        AmrCodec *c = AmrCodec::create(band, "mode-change-period=2", no_dtx());
        sent_ft(c); /* frame 1 */
        auto p = with_cmr(1);
        c->decode(out.data(), out.size() * 2, p.data(), p.size());
        EXPECT_EQ(sent_ft(c), 1); /* frame 2: even -> change */
        p = with_cmr(3);
        c->decode(out.data(), out.size() * 2, p.data(), p.size());
        EXPECT_EQ(sent_ft(c), 1); /* frame 3: odd, no change */
        EXPECT_EQ(sent_ft(c), 3); /* frame 4 */
        delete c;
    }
    delete peer_tx;
}

/* TS 26.114 7.5.2.1.6: Initial Codec Mode and step-wise up-switch */
static void test_icm(AmrBand band)
{
    AmrCodecConfig cfg = no_dtx();
    cfg.adapt.icm      = true;
    auto    pcm        = tone(band, 1, 700);
    uint8_t buf[256];
    auto    ft = [&](AmrCodec *c) {
        int      l = c->encode(buf, sizeof(buf), pcm.data());
        AmrFrame f[kMaxFramesPerPacket];
        frames_in(band, buf, l, false, nullptr, f);
        return static_cast<int>(f[0].ft);
    };
    {
        /* all modes (8 or 9): 2nd lowest = 1, then +1 every 30 frames */
        AmrCodec *c = AmrCodec::create(band, "", cfg);
        EXPECT_EQ(ft(c), 1);
        for (int i = 0; i < 28; ++i)
            ft(c);
        EXPECT_EQ(ft(c), 1); /* frame 30 */
        EXPECT_EQ(ft(c), 2); /* frame 31: first up-switch after 600 ms */
        int last = 2;
        for (int i = 0; i < 300; ++i)
            last = ft(c);
        EXPECT_EQ(last, band == AmrBand::NB ? 7 : 8);
        delete c;
    }
    {
        /* 3 modes: the lowest; a CMR ends the ICM at once */
        AmrCodec *c = AmrCodec::create(band, "mode-set=0,1,2", cfg);
        EXPECT_EQ(ft(c), 0);
        c->on_rtcp_app_cmr(2);
        EXPECT_EQ(ft(c), 2);
        delete c;
    }
    {
        AmrCodec *c = AmrCodec::create(band, "mode-set=2", cfg); /* one mode */
        EXPECT_EQ(ft(c), 2);
        delete c;
    }
}

/* CMR SEMS sends: lower on loss (concealed frames), 15 without loss, not
 * fooled by DTX pauses */
static void test_cmr_tx(AmrBand band)
{
    AmrCodec            *tx  = AmrCodec::create(band, "", no_dtx());
    AmrCodec            *c   = AmrCodec::create(band, "", no_dtx());
    size_t               spf = samples_per_frame(band);
    std::vector<int16_t> out(spf * 4);
    uint8_t              buf[256], mine[256];
    auto                 pcm      = tone(band, 1, 700);
    auto                 cmr_sent = [&]() {
        int     l   = c->encode(mine, sizeof(mine), pcm.data());
        uint8_t cmr = 15;
        frames_in(band, mine, l, false, &cmr);
        return static_cast<int>(cmr);
    };
    for (int i = 0; i < 100; ++i) {
        int l = tx->encode(buf, sizeof(buf), pcm.data());
        c->decode(out.data(), out.size() * 2, buf, static_cast<size_t>(l));
    }
    EXPECT_EQ(cmr_sent(), 15);
    /* 10 % loss for 2 s */
    for (int i = 0; i < 100; ++i) {
        if (i % 10 == 0)
            c->conceal(out.data(), out.size() * 2, spf * 2);
        else {
            int l = tx->encode(buf, sizeof(buf), pcm.data());
            c->decode(out.data(), out.size() * 2, buf, static_cast<size_t>(l));
        }
    }
    int lowered = cmr_sent();
    EXPECT_TRUE(lowered < 15);
    EXPECT_EQ(lowered, 0); /* >= 5 %: the lowest mode (conservative policy) */
    /* clean again: steps back up, then 15 */
    for (int i = 0; i < 50 * 60; ++i) {
        int l = tx->encode(buf, sizeof(buf), pcm.data());
        c->decode(out.data(), out.size() * 2, buf, static_cast<size_t>(l));
    }
    EXPECT_EQ(cmr_sent(), 15);
    delete tx;
    delete c;

    /* concealment during the peer's DTX pause (after a SID) is not loss */
    AmrCodecConfig       d;
    AmrCodec            *dtx_tx = AmrCodec::create(band, "", d);
    AmrCodec            *r      = AmrCodec::create(band, "", no_dtx());
    std::vector<int16_t> silence(spf, 0);
    for (int i = 0; i < 300; ++i) {
        int l = dtx_tx->encode(buf, sizeof(buf), silence.data());
        if (l > 0)
            r->decode(out.data(), out.size() * 2, buf, static_cast<size_t>(l));
        else
            r->conceal(out.data(), out.size() * 2, spf * 2);
    }
    EXPECT_TRUE(dtx_tx->encoded_sid_frames() > 0);
    EXPECT_EQ(static_cast<int>(r->outbound_cmr()), 15);
    delete dtx_tx;
    delete r;
}

/* marker: on the first packet of each talk spurt only; DTX trailing NO_DATA
 * frames are not sent; a packet of NO_DATA only is not sent */
static void test_marker_and_dtx_packets(AmrBand band)
{
    AmrCodec            *c   = AmrCodec::create(band, "", AmrCodecConfig());
    size_t               spf = samples_per_frame(band);
    std::vector<int16_t> silence(spf * 2, 0);
    auto                 t = tone(band, 2, 700);
    uint8_t              buf[512];
    int                  markers = 0, empty = 0, sent = 0;
    bool                 trailing_nodata = false;
    for (int round = 0; round < 3; ++round) {
        for (int i = 0; i < 40; ++i) {
            int l = c->encode_frames(buf, sizeof(buf), t.data(), 2);
            if (l > 0)
                sent++;
            if (c->take_marker_flag())
                markers++;
        }
        for (int i = 0; i < 40; ++i) {
            int l = c->encode_frames(buf, sizeof(buf), silence.data(), 2);
            if (l == 0)
                empty++;
            else {
                AmrFrame f[kMaxFramesPerPacket];
                int      n = frames_in(band, buf, l, false, nullptr, f);
                if (n > 0 && f[n - 1].ft == 15)
                    trailing_nodata = true;
            }
            if (c->take_marker_flag())
                markers++;
        }
    }
    EXPECT_EQ(markers, 3);
    EXPECT_TRUE(empty > 20);
    EXPECT_TRUE(!trailing_nodata);
    EXPECT_TRUE(sent >= 120);
    delete c;
}

/* A-law silence (0xD5) is a constant +8: the encoder homing frame (TS 26.071,
 * TS 26.171). With the DC blocker (default) the encoders enter DTX; without
 * it both home on every frame (AMR-NB: AmrNbHoming, AMR-WB: vo-amrwbenc) and
 * send speech frames. */
static void test_alaw_silence_dtx(AmrBand band)
{
    const size_t spf = samples_per_frame(band);
    for (bool block : { true, false }) {
        AmrCodecConfig cfg;
        cfg.nb_dc_block = cfg.wb_dc_block = block;
        AmrCodec            *c            = AmrCodec::create(band, "", cfg);
        auto                 t            = tone(band, 50, 700);
        std::vector<int16_t> eight(spf, 8);
        uint8_t              buf[256];
        for (unsigned i = 0; i < 50; ++i)
            c->encode(buf, sizeof(buf), t.data() + i * spf);
        uint64_t sid0 = c->encoded_sid_frames(), sp0 = c->encoded_speech_frames();
        for (unsigned i = 0; i < 100; ++i)
            c->encode(buf, sizeof(buf), eight.data());
        uint64_t sid = c->encoded_sid_frames() - sid0, speech = c->encoded_speech_frames() - sp0;
        if (block)
            EXPECT_TRUE(sid > 5 && speech < 20);
        else
            EXPECT_TRUE(speech >= 99 && sid == 0);
        delete c;
    }
}

TEST(AmrCodec, PtimeCap)
{
    AmrCodec *a = AmrCodec::create(AmrBand::WB, "maxptime=40");
    EXPECT_EQ(a->max_frames_per_packet(), 2u);
    AmrCodec *b = AmrCodec::create(AmrBand::WB, "");
    EXPECT_EQ(b->max_frames_per_packet(), 12u);
    delete a;
    delete b;
}

TEST(AmrCodec, UnsupportedConfig)
{
    AmrCodec *c = AmrCodec::create(AmrBand::NB, "octet-align=1; crc=1");
    EXPECT_TRUE(!c->supported());
    auto    pcm = tone(AmrBand::NB, 1, 700);
    uint8_t buf[256];
    EXPECT_TRUE(c->encode(buf, sizeof(buf), pcm.data()) < 0);
    delete c;
}

TEST(AmrCodec, Config)
{
    AmrPluginConfig cfg;
    std::string     err;
    EXPECT_TRUE(cfg.codec.dtx && cfg.codec.adapt.icm && cfg.codec.framing_fallback == 3);
    EXPECT_TRUE(parse_plugin_config("# c\n dtx = no \ninitial_codec_mode=off\ncmr = aggressive\nframing_fallback = 0\n"
                                    "redundancy_check = no\nwb_dc_block = no\n",
                                    cfg, err));
    EXPECT_TRUE(!cfg.codec.wb_dc_block);
    EXPECT_TRUE(!cfg.codec.dtx && !cfg.codec.adapt.icm && cfg.codec.framing_fallback == 0 &&
                !cfg.codec.redundancy_check);
    EXPECT_TRUE(cfg.codec.adapt.policy == AmrCmrPolicy::Aggressive);
    EXPECT_TRUE(parse_plugin_config("cmr = off", cfg, err));
    EXPECT_TRUE(cfg.codec.adapt.policy == AmrCmrPolicy::Fixed);
    EXPECT_TRUE(!parse_plugin_config("dtx = maybe", cfg, err));
    EXPECT_TRUE(!parse_plugin_config("colour = blue", cfg, err));
    EXPECT_TRUE(!parse_plugin_config("dtx", cfg, err));
    /* the defaults with an empty section */
    AmrPluginConfig d;
    EXPECT_TRUE(parse_plugin_config("", d, err));
    EXPECT_TRUE(d.codec.dtx && d.codec.adapt.icm && d.codec.adapt.policy == AmrCmrPolicy::Conservative);
    EXPECT_EQ(d.codec.max_red, 100u);
    /* out of range */
    EXPECT_FALSE(parse_plugin_config("max_red = 30", d, err));
    EXPECT_FALSE(parse_plugin_config("max_red = 260", d, err));
    EXPECT_FALSE(parse_plugin_config("framing_fallback = -1", d, err));
}

TEST(AmrCodec, MultiframeNbFalse)
{
    test_multiframe(AmrBand::NB, false);
}

TEST(AmrCodec, MultiframeWbFalse)
{
    test_multiframe(AmrBand::WB, false);
}

TEST(AmrCodec, MultiframeNbTrue)
{
    test_multiframe(AmrBand::NB, true);
}

TEST(AmrCodec, MultiframeWbTrue)
{
    test_multiframe(AmrBand::WB, true);
}

TEST(AmrCodec, DiscardNb)
{
    test_discard(AmrBand::NB);
}

TEST(AmrCodec, DiscardWb)
{
    test_discard(AmrBand::WB);
}

TEST(AmrCodec, Q0Nb)
{
    test_q0(AmrBand::NB);
}

TEST(AmrCodec, Q0Wb)
{
    test_q0(AmrBand::WB);
}

TEST(AmrCodec, RedundancyNb)
{
    test_redundancy(AmrBand::NB);
}

TEST(AmrCodec, RedundancyWb)
{
    test_redundancy(AmrBand::WB);
}

TEST(AmrCodec, PlcFramesNb)
{
    test_plc_frames(AmrBand::NB);
}

TEST(AmrCodec, PlcFramesWb)
{
    test_plc_frames(AmrBand::WB);
}

TEST(AmrCodec, CmrNb)
{
    test_cmr(AmrBand::NB);
}

TEST(AmrCodec, CmrWb)
{
    test_cmr(AmrBand::WB);
}

TEST(AmrCodec, IcmNb)
{
    test_icm(AmrBand::NB);
}

TEST(AmrCodec, IcmWb)
{
    test_icm(AmrBand::WB);
}

TEST(AmrCodec, CmrTxNb)
{
    test_cmr_tx(AmrBand::NB);
}

TEST(AmrCodec, CmrTxWb)
{
    test_cmr_tx(AmrBand::WB);
}

TEST(AmrCodec, MarkerAndDtxPacketsNb)
{
    test_marker_and_dtx_packets(AmrBand::NB);
}

TEST(AmrCodec, MarkerAndDtxPacketsWb)
{
    test_marker_and_dtx_packets(AmrBand::WB);
}

TEST(AmrCodec, AlawSilenceDtxNb)
{
    test_alaw_silence_dtx(AmrBand::NB);
}

TEST(AmrCodec, AlawSilenceDtxWb)
{
    test_alaw_silence_dtx(AmrBand::WB);
}

/*
 * test_redundancy.cpp
 *
 * RFC 4867 redundancy (4.1, 8.1 max-red; TS 26.114 10.2.1.3 / 10.2.1.6) and
 * multi-channel payloads (4.3.1, channels):
 *  - sending: earlier payload chunks repeated on the peer's RTCP-APP request
 *    or by the loss it reports (if its max-red allows), within max-red and
 *    maxptime, leading NO_DATA left out, the RTP timestamp moved back;
 *  - receiving with RTP timestamps: repeated frame-blocks not decoded again,
 *    a lost packet's frames taken from the next one, a gap concealed before
 *    the payload after it;
 *  - under 10 % loss, with and without redundancy;
 *  - 2 channels: the frame in each channel on send, the channels mixed on receive.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../AmrCodec.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace amr;


static std::vector<int16_t> speech(AmrBand band, unsigned frames, unsigned seed)
{
    size_t               spf  = samples_per_frame(band);
    double               rate = band == AmrBand::NB ? 8000 : 16000;
    std::vector<int16_t> pcm(spf * frames);
    unsigned             rng = seed * 2654435761u + 7;
    for (size_t i = 0; i < pcm.size(); ++i) {
        rng      = rng * 1103515245u + 12345u;
        double t = i / rate;
        double v = 8000 * std::sin(2 * M_PI * (180 + 40 * seed) * t) * (0.6 + 0.4 * std::sin(2 * M_PI * 3 * t)) +
                   3000 * std::sin(2 * M_PI * 1100 * t) + ((rng >> 16) % 801) - 400.0;
        pcm[i] = static_cast<int16_t>(v);
    }
    return pcm;
}

static AmrCodecConfig cfg(bool red = true, unsigned max_red = 100)
{
    AmrCodecConfig c;
    c.dtx        = false;
    c.redundancy = red;
    c.max_red    = max_red;
    return c;
}

static int unpack(AmrBand band, const uint8_t *p, int n, AmrFrame *fr)
{
    AmrPacketizer pk(band, false);
    uint8_t       c;
    return pk.unpack(p, static_cast<size_t>(n), fr, kMaxFramesPerPacket, &c);
}

static const uint8_t kRed1[2]  = { 0x10, 0x01 }; /* RTCP_APP_REQ_RED: the previous chunk */
static const uint8_t kRed13[2] = { 0x10, 0x05 }; /* chunks 1 and 3 back */

/* ------------------------------------------------------------------ send */

static void test_send(AmrBand band)
{
    const size_t spf = samples_per_frame(band);
    auto         pcm = speech(band, 20, 1);
    uint8_t      buf[512];
    AmrFrame     fr[kMaxFramesPerPacket], ref[20];

    /* the frames as sent without redundancy */
    {
        AmrCodec *plain = AmrCodec::create(band, "", cfg(false));
        for (unsigned f = 0; f < 20; ++f) {
            int l = plain->encode(buf, sizeof buf, &pcm[f * spf]);
            EXPECT_EQ(unpack(band, buf, l, fr), 1);
            ref[f] = fr[0];
        }
        delete plain;
    }
    auto same = [&](const AmrFrame &a, const AmrFrame &b) {
        return a.ft == b.ft && std::memcmp(a.bits, b.bits, frame_bytes_oa(band, a.ft)) == 0;
    };

    /* none without a request, nor by reported loss when the peer's max-red is 0 */
    AmrCodec *c = AmrCodec::create(band, "max-red=0", cfg());
    c->on_rtcp_feedback(60, 0, 0, 0);
    for (unsigned f = 0; f < 3; ++f) {
        int l = c->encode(buf, sizeof buf, &pcm[f * spf]);
        EXPECT_EQ(unpack(band, buf, l, fr), 1);
        EXPECT_EQ(c->tx_ts_back(), 0u);
    }
    /* RTCP-APP: the previous chunk ahead of the new one, timestamp one frame back */
    c->on_rtcp_app_received(kRed1, 2);
    EXPECT_EQ(c->tx_redundancy_mask(), 1);
    for (unsigned f = 3; f < 6; ++f) {
        int l = c->encode(buf, sizeof buf, &pcm[f * spf]);
        EXPECT_EQ(unpack(band, buf, l, fr), 2);
        EXPECT_TRUE(same(fr[0], ref[f - 1]) && same(fr[1], ref[f]));
        EXPECT_EQ(c->tx_ts_back(), static_cast<unsigned>(spf));
    }
    /* chunks 1 and 3 back: f-3, NO_DATA, f-1, f */
    c->on_rtcp_app_received(kRed13, 2);
    int l = c->encode(buf, sizeof buf, &pcm[6 * spf]);
    EXPECT_EQ(unpack(band, buf, l, fr), 4);
    EXPECT_TRUE(same(fr[0], ref[3]) && fr[1].ft == 15 && same(fr[2], ref[5]) && same(fr[3], ref[6]));
    EXPECT_EQ(c->tx_ts_back(), static_cast<unsigned>(3 * spf));
    /* padding before the request and mask 0: off again */
    const uint8_t off[3] = { 0x00, 0x10, 0x00 };
    c->on_rtcp_app_received(off, 3);
    l = c->encode(buf, sizeof buf, &pcm[7 * spf]);
    EXPECT_EQ(unpack(band, buf, l, fr), 1);
    EXPECT_EQ(c->redundant_frames_sent(), 6u); /* 3 x 1, then f-3, NO_DATA, f-1 */
    delete c;

    /* our max-red (40 ms) leaves chunk 3 out */
    c = AmrCodec::create(band, "", cfg(true, 40));
    c->on_rtcp_app_received(kRed13, 2);
    for (unsigned f = 0; f < 5; ++f)
        l = c->encode(buf, sizeof buf, &pcm[f * spf]);
    EXPECT_EQ(unpack(band, buf, l, fr), 2);
    delete c;
    /* the peer's maxptime: 40 ms, two frames at most */
    c                    = AmrCodec::create(band, "maxptime=40", cfg());
    const uint8_t two[2] = { 0x10, 0x03 };
    c->on_rtcp_app_received(two, 2);
    for (unsigned f = 0; f < 5; ++f)
        l = c->encode(buf, sizeof buf, &pcm[f * spf]);
    EXPECT_EQ(unpack(band, buf, l, fr), 2);
    delete c;
    /* redundancy = no: never */
    c = AmrCodec::create(band, "", cfg(false));
    c->on_rtcp_app_received(kRed1, 2);
    for (unsigned f = 0; f < 3; ++f)
        l = c->encode(buf, sizeof buf, &pcm[f * spf]);
    EXPECT_EQ(unpack(band, buf, l, fr), 1);
    delete c;

    /* by reported loss, the peer's max-red allowing: 200 % at 12 %, off after three clean reports */
    c = AmrCodec::create(band, "max-red=220", cfg());
    for (unsigned f = 0; f < 4; ++f)
        c->encode(buf, sizeof buf, &pcm[f * spf]);
    c->on_rtcp_feedback(31, 0, 0, 0);
    l = c->encode(buf, sizeof buf, &pcm[4 * spf]);
    EXPECT_EQ(unpack(band, buf, l, fr), 3);
    EXPECT_TRUE(same(fr[0], ref[2]) && same(fr[1], ref[3]) && same(fr[2], ref[4]));
    c->on_rtcp_feedback(10, 0, 0, 0);
    l = c->encode(buf, sizeof buf, &pcm[5 * spf]);
    EXPECT_EQ(unpack(band, buf, l, fr), 2);
    for (int i = 0; i < 2; ++i)
        c->on_rtcp_feedback(0, 0, 0, 0);
    l = c->encode(buf, sizeof buf, &pcm[6 * spf]);
    EXPECT_EQ(unpack(band, buf, l, fr), 2);
    c->on_rtcp_feedback(0, 0, 0, 0);
    l = c->encode(buf, sizeof buf, &pcm[7 * spf]);
    EXPECT_EQ(unpack(band, buf, l, fr), 1);
    delete c;

    /* DTX: no NO_DATA-only packets, no leading NO_DATA (the talk spurt's
     * first packet has its own frame only, and the marker) */
    AmrCodecConfig d = cfg();
    d.dtx            = true;
    c                = AmrCodec::create(band, "", d);
    c->on_rtcp_app_received(kRed1, 2);
    std::vector<int16_t> silence(spf * 60, 0);
    for (unsigned f = 0; f < 60; ++f)
        c->encode(buf, sizeof buf, &silence[f * spf]);
    c->take_marker_flag();
    l     = c->encode(buf, sizeof buf, &pcm[0]);
    int n = unpack(band, buf, l, fr);
    EXPECT_TRUE(n >= 1);
    EXPECT_TRUE(is_speech(band, fr[n - 1].ft));
    if (n == 1)
        EXPECT_TRUE(c->take_marker_flag());
    delete c;
}

/* --------------------------------------------------------------- receive */

namespace {
struct Pkt {
    std::vector<uint8_t> b;
    uint32_t             ts;
};
} // namespace

static std::vector<Pkt> stream(AmrBand band, const std::vector<int16_t> &pcm, unsigned frames, bool red,
                               const char *fmtp = "")
{
    const size_t spf = samples_per_frame(band);
    AmrCodec    *c   = AmrCodec::create(band, fmtp, cfg(red));
    if (red)
        c->on_rtcp_app_received(kRed1, 2);
    std::vector<Pkt> out;
    uint8_t          buf[512];
    for (unsigned f = 0; f < frames; ++f) {
        int l = c->encode(buf, sizeof buf, &pcm[f * spf]);
        out.push_back({ std::vector<uint8_t>(buf, buf + l), static_cast<uint32_t>(f * spf - c->tx_ts_back()) });
    }
    delete c;
    return out;
}

/* what a receiver puts out, by RTP time (like SEMS's playout buffer: later
 * writes over earlier ones, gaps from the codec's PLC) */
static std::vector<int16_t> receive(AmrBand band, const std::vector<Pkt> &pkts, const std::vector<bool> &lost,
                                    bool with_ts, const char *fmtp = "")
{
    const size_t         spf = samples_per_frame(band);
    AmrCodec            *c   = AmrCodec::create(band, fmtp, cfg());
    std::vector<int16_t> out(spf * (pkts.size() + 2), 0);
    std::vector<int16_t> pcm(spf * 24);
    uint32_t             end   = 0;
    bool                 first = true;
    for (size_t i = 0; i < pkts.size(); ++i) {
        if (lost[i])
            continue;
        if (with_ts)
            c->on_rx_ts(pkts[i].ts);
        int d = c->decode(pcm.data(), pcm.size() * 2, pkts[i].b.data(), pkts[i].b.size());
        if (d <= 0)
            continue;
        if (!first && pkts[i].ts > end) { /* the gap: PLC */
            std::vector<int16_t> g(pkts[i].ts - end);
            c->conceal(g.data(), g.size() * 2, g.size() * 2);
            std::memcpy(&out[end], g.data(), g.size() * 2);
        }
        std::memcpy(&out[pkts[i].ts], pcm.data(), static_cast<size_t>(d));
        end   = std::max<uint32_t>(end, pkts[i].ts + static_cast<uint32_t>(d / 2));
        first = false;
    }
    delete c;
    out.resize(spf * pkts.size());
    return out;
}

static double snr(const std::vector<int16_t> &ref, const std::vector<int16_t> &x, size_t from)
{
    double s = 0, e = 0;
    for (size_t i = from; i < ref.size(); ++i) {
        s += double(ref[i]) * ref[i];
        e += (double(ref[i]) - x[i]) * (double(ref[i]) - x[i]);
    }
    return e == 0 ? 200 : 10 * std::log10(s / e);
}

static void test_receive(AmrBand band)
{
    const size_t      spf   = samples_per_frame(band);
    const unsigned    N     = 400;
    auto              pcm   = speech(band, N, 2);
    auto              plain = stream(band, pcm, N, false), red = stream(band, pcm, N, true);
    std::vector<bool> none(N, false), loss(N, false);
    unsigned          rng    = 12345;
    unsigned          lost_n = 0;
    for (unsigned i = 5; i < N; ++i) {
        rng = rng * 1103515245u + 12345u;
        if ((rng >> 16) % 100 < 10 && !loss[i - 1]) { /* 10 %, single losses */
            loss[i] = true;
            lost_n++;
        }
    }
    EXPECT_TRUE(lost_n > 25);
    auto ref = receive(band, plain, none, true);
    /* no loss: the redundant stream gives exactly the same audio */
    auto r0 = receive(band, red, none, true);
    EXPECT_TRUE(r0 == ref);
    /* single losses: redundancy fills every one of them */
    auto r1 = receive(band, red, loss, true);
    EXPECT_TRUE(r1 == ref);
    auto   p1    = receive(band, plain, loss, true);
    double s_red = snr(ref, r1, spf * 5), s_plain = snr(ref, p1, spf * 5);
    std::printf("%s 10%% loss: SNR against the loss-free output %.1f dB without redundancy, %.1f dB with\n",
                band == AmrBand::NB ? "AMR" : "AMR-WB", s_plain, s_red);
    EXPECT_TRUE(s_plain < 20);
    EXPECT_TRUE(s_red > 100);
    /* a SEMS without timestamps for the codec: repeats found by content */
    auto r2 = receive(band, red, none, false);
    EXPECT_TRUE(r2 == ref);
}

/* a gap before a payload is concealed first, and SEMS's PLC call for it
 * gets that audio: one concealment per lost frame, not two */
static void test_gap_order(AmrBand band)
{
    const size_t         spf  = samples_per_frame(band);
    auto                 pcm  = speech(band, 30, 3);
    auto                 pkts = stream(band, pcm, 30, false);
    AmrCodec            *c    = AmrCodec::create(band, "", cfg());
    std::vector<int16_t> out(spf * 4);
    for (unsigned i = 0; i < 30; ++i) {
        if (i == 10 || i == 11)
            continue;
        c->on_rx_ts(pkts[i].ts);
        c->decode(out.data(), out.size() * 2, pkts[i].b.data(), pkts[i].b.size());
        if (i == 12) {
            EXPECT_EQ(c->concealed_frames(), 2u);
            c->conceal(out.data(), out.size() * 2, spf * 4); /* the PLC for the gap */
            EXPECT_EQ(c->concealed_frames(), 2u);
        }
    }
    delete c;
}

/* -------------------------------------------------------------- channels */

static void test_channels(AmrBand band)
{
    const size_t spf = samples_per_frame(band);
    auto         a = speech(band, 40, 4), b = speech(band, 40, 5);
    uint8_t      buf[1024];
    AmrFrame     fr[kMaxFramesPerPacket];

    /* send: the frame once per channel; receive: the same audio as mono */
    AmrCodec *tx2 = AmrCodec::create(band, "channels=2", cfg(false));
    AmrCodec *rx2 = AmrCodec::create(band, "channels=2", cfg(false));
    AmrCodec *tx1 = AmrCodec::create(band, "", cfg(false));
    AmrCodec *rx1 = AmrCodec::create(band, "", cfg(false));
    EXPECT_EQ(tx2->channels(), 2u);
    std::vector<int16_t> o2(spf * 4), o1(spf * 4);
    bool                 same = true;
    for (unsigned f = 0; f < 40; ++f) {
        int l2 = tx2->encode(buf, sizeof buf, &a[f * spf]);
        EXPECT_EQ(unpack(band, buf, l2, fr), 2);
        EXPECT_TRUE(fr[0].ft == fr[1].ft && !std::memcmp(fr[0].bits, fr[1].bits, frame_bytes_oa(band, fr[0].ft)));
        EXPECT_EQ(tx2->samples_in_payload(buf, static_cast<size_t>(l2)), spf);
        int d2 = rx2->decode(o2.data(), o2.size() * 2, buf, static_cast<size_t>(l2));
        int l1 = tx1->encode(buf, sizeof buf, &a[f * spf]);
        int d1 = rx1->decode(o1.data(), o1.size() * 2, buf, static_cast<size_t>(l1));
        EXPECT_EQ(d2, d1);
        if (std::memcmp(o1.data(), o2.data(), static_cast<size_t>(d1)))
            same = false;
    }
    EXPECT_TRUE(same);
    delete tx2;
    delete rx2;
    delete tx1;
    delete rx1;

    /* two different channels: each decoded by its own decoder, then mixed */
    AmrCodec     *ea  = AmrCodec::create(band, "", cfg(false));
    AmrCodec     *eb  = AmrCodec::create(band, "", cfg(false));
    AmrCodec     *da  = AmrCodec::create(band, "", cfg(false));
    AmrCodec     *db  = AmrCodec::create(band, "", cfg(false));
    AmrCodec     *mix = AmrCodec::create(band, "channels=2", cfg(false));
    AmrPacketizer pk(band, false);
    bool          mixed = true;
    for (unsigned f = 0; f < 40; ++f) {
        AmrFrame two[2];
        int      la = ea->encode(buf, sizeof buf, &a[f * spf]);
        unpack(band, buf, la, fr);
        two[0] = fr[0];
        da->decode(o1.data(), o1.size() * 2, buf, static_cast<size_t>(la));
        int lb = eb->encode(buf, sizeof buf, &b[f * spf]);
        unpack(band, buf, lb, fr);
        two[1] = fr[0];
        std::vector<int16_t> ob(spf * 4);
        db->decode(ob.data(), ob.size() * 2, buf, static_cast<size_t>(lb));
        int l = pk.pack(two, 2, 15, buf, sizeof buf);
        mix->decode(o2.data(), o2.size() * 2, buf, static_cast<size_t>(l));
        for (size_t i = 0; i < spf; ++i)
            if (o2[i] != static_cast<int16_t>((int32_t(o1[i]) + ob[i]) / 2))
                mixed = false;
    }
    EXPECT_TRUE(mixed);
    delete ea;
    delete eb;
    delete da;
    delete db;
    delete mix;

    /* a payload whose frame count is not a multiple of the channels: discarded */
    AmrCodec *r = AmrCodec::create(band, "channels=2", cfg(false));
    AmrCodec *t = AmrCodec::create(band, "", cfg(false));
    int       l = t->encode(buf, sizeof buf, &a[0]);
    EXPECT_EQ(r->decode(o2.data(), o2.size() * 2, buf, static_cast<size_t>(l)), static_cast<int>(spf * 2));
    EXPECT_EQ(r->discarded_packets(), 1u);
    delete r;
    delete t;

    /* redundancy with 2 channels: whole frame-blocks */
    AmrCodec *c = AmrCodec::create(band, "channels=2", cfg());
    c->on_rtcp_app_received(kRed1, 2);
    for (unsigned f = 0; f < 3; ++f)
        l = c->encode(buf, sizeof buf, &a[f * spf]);
    EXPECT_EQ(unpack(band, buf, l, fr), 4);
    EXPECT_EQ(c->tx_ts_back(), static_cast<unsigned>(spf));
    EXPECT_EQ(c->samples_in_payload(buf, static_cast<size_t>(l)), 2 * spf);
    delete c;
    auto              pa = stream(band, a, 40, true, "channels=2"), pp = stream(band, a, 40, false, "channels=2");
    std::vector<bool> none(40, false), loss(40, false);
    loss[10] = loss[20] = loss[30] = true;
    EXPECT_TRUE(receive(band, pa, loss, true, "channels=2") == receive(band, pp, none, true, "channels=2"));
}

TEST(AmrRedundancy, SendNb)
{
    test_send(AmrBand::NB);
}

TEST(AmrRedundancy, SendWb)
{
    test_send(AmrBand::WB);
}

TEST(AmrRedundancy, ReceiveNb)
{
    test_receive(AmrBand::NB);
}

TEST(AmrRedundancy, ReceiveWb)
{
    test_receive(AmrBand::WB);
}

TEST(AmrRedundancy, GapOrderNb)
{
    test_gap_order(AmrBand::NB);
}

TEST(AmrRedundancy, GapOrderWb)
{
    test_gap_order(AmrBand::WB);
}

TEST(AmrRedundancy, ChannelsNb)
{
    test_channels(AmrBand::NB);
}

TEST(AmrRedundancy, ChannelsWb)
{
    test_channels(AmrBand::WB);
}

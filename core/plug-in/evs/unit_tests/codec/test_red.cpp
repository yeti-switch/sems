/*
 * test_red.cpp - redundancy (RFC 4867 / TS 26.114 10.2.1.3, 10.2.1.6) in
 * Session: received frames repeated in later packets are skipped (decoded
 * once), and fill a loss; sent redundancy follows the RTCP-APP request or the
 * peer's loss report, within max-red, with the RTP timestamp moved back.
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

static std::unique_ptr<Session> mk(const char *fmtp)
{
    SessionOptions o;
    o.pcm_rate = FS;
    return std::unique_ptr<Session>(Session::create(fmtp, o));
}

static std::vector<int16_t> sig(int k)
{
    std::vector<int16_t> x((size_t)N);
    for (int i = 0; i < N; i++) {
        double t     = (double)(k * N + i) / FS;
        x[(size_t)i] = (int16_t)(7000 * sin(2 * M_PI * 310 * t) * (0.6 + 0.4 * sin(2 * M_PI * 3 * t)) +
                                 1500 * sin(2 * M_PI * 2900 * t));
    }
    return x;
}

TEST(EvsRedundancy, Receive)
{
    /* frames of a 13.2 stream, one per packet; then packets [f(n-1), f(n)] */
    auto               enc = mk("br=13.2;dtx=0");
    std::vector<Frame> fr;
    for (int k = 0; k < 100; k++) {
        auto    x = sig(k);
        uint8_t b[400];
        int     n = enc->encode(x.data(), N, b, sizeof(b));
        Packet  p;
        EXPECT_TRUE(n > 0 && parse(b, (size_t)n, false, p) && p.frames.size() == 1);
        fr.push_back(p.frames[0]);
    }
    int16_t pcm[N * 4];
    /* reference: one frame per packet, no loss */
    auto                 ref = mk("");
    std::vector<int16_t> a, b, c;
    for (auto &f : fr) {
        uint8_t pl[400];
        size_t  n = pack({ f }, nullptr, PackOptions(), pl, sizeof(pl));
        ref->decode(pl, n, pcm, N * 4);
        a.insert(a.end(), pcm, pcm + N);
    }
    /* with redundancy, as SEMS gives it (the RTP timestamp first, rx_ts):
     * packets [f(k-1), f(k)] at f(k-1)'s time, the 7th lost; the playout
     * writes each payload's PCM at its time (later writes over earlier ones) */
    auto rx = mk("");
    b.assign(a.size(), 0);
    for (size_t k = 0; k < fr.size(); k++) {
        if (k == 7)
            continue;
        std::vector<Frame> v;
        if (k > 0)
            v.push_back(fr[k - 1]);
        v.push_back(fr[k]);
        uint8_t  pl[800];
        size_t   n  = pack(v, nullptr, PackOptions(), pl, sizeof(pl));
        uint32_t ts = (uint32_t)(k > 0 ? k - 1 : 0) * 320;
        rx->on_rx_ts(ts + 1000);
        int r = rx->decode(pl, n, pcm, N * 4);
        EXPECT_EQ(r, (int)v.size() * N);
        memcpy(b.data() + (k > 0 ? k - 1 : 0) * N, pcm, (size_t)r * 2);
    }
    EXPECT_TRUE(!memcmp(a.data(), b.data(), a.size() * 2));              /* each frame decoded once, the loss filled */
    EXPECT_EQ(rx->stats().rx_redundant, (unsigned long)(fr.size() - 3)); /* all but the first, the lost and the next */
    EXPECT_EQ(rx->stats().rx_lost, 0ul);
    EXPECT_EQ(rx->stats().rx_frames, (unsigned long)fr.size());
    /* a packet with nothing new: what it gave before, nothing decoded */
    auto    d = mk("");
    uint8_t pl[400];
    int16_t first[N * 4];
    size_t  n = pack({ fr[0] }, nullptr, PackOptions(), pl, sizeof(pl));
    d->on_rx_ts(5000);
    d->decode(pl, n, first, N * 4);
    d->on_rx_ts(5000);
    EXPECT_EQ(d->decode(pl, n, pcm, N * 4), N);
    EXPECT_TRUE(!memcmp(first, pcm, N * 2) && d->stats().rx_frames == 1);
    /* a gap: concealed before the packet after it is decoded, handed over by conceal() */
    auto    e = mk(""), e2 = mk("");
    int16_t g1[N * 4], g2[N * 4];
    for (int k = 0; k < 3; k++) {
        size_t m = pack({ fr[(size_t)k] }, nullptr, PackOptions(), pl, sizeof(pl));
        e->on_rx_ts((uint32_t)k * 320);
        e->decode(pl, m, pcm, N * 4);
        e2->decode(pl, m, pcm, N * 4);
    }
    size_t m = pack({ fr[5] }, nullptr, PackOptions(), pl, sizeof(pl));
    e->on_rx_ts(5 * 320); /* 3 and 4 missing */
    e->decode(pl, m, g1, N * 4);
    int16_t gap1[2 * N], gap2[2 * N];
    EXPECT_EQ(e->conceal(gap1, 2 * N), 2 * N);
    EXPECT_EQ(e2->conceal(gap2, 2 * N), 2 * N); /* reference: in time order */
    e2->decode(pl, m, g2, N * 4);
    EXPECT_TRUE(!memcmp(gap1, gap2, sizeof(gap1)) && !memcmp(g1, g2, N * 2));
    (void)c;
}

/* payload frames and the RTP offset of what the session sends for frames k */
struct Sent {
    std::vector<Frame> frames;
    unsigned int       back;
};

static Sent send1(Session &s, int k)
{
    auto    x = sig(k);
    uint8_t b[1200];
    int     n = s.encode(x.data(), N, b, sizeof(b));
    Sent    r;
    r.back = s.tx_ts_back();
    Packet p;
    if (n > 0 && parse(b, (size_t)n, false, p))
        r.frames = p.frames;
    return r;
}

TEST(EvsRedundancy, Send)
{
    uint8_t red1[4] = { 0x10, 0x01, 0, 0 }; /* RTCP-APP: repeat the previous packet */
    uint8_t red5[4] = { 0x10, 0x05, 0, 0 }; /* the previous and the one 3 back */
    uint8_t red0[4] = { 0x10, 0x00, 0, 0 };
    /* our max-red 60, the peer's 220 */
    auto s = mk("dtx=0;max-red=220;local-max-red=60");
    EXPECT_EQ(s->red_mask(), 0);
    Sent a = send1(*s, 0);
    EXPECT_TRUE(a.frames.size() == 1 && a.back == 0);
    EXPECT_TRUE(s->apply_rtcp_app(red1, 4));
    EXPECT_EQ(s->red_mask(), 1);
    Sent b = send1(*s, 1);
    EXPECT_TRUE(b.frames.size() == 2 && b.back == 320);
    EXPECT_TRUE(b.frames.size() == 2 && b.frames[0].data == a.frames[0].data); /* frame 0 again, first */
    EXPECT_TRUE(s->apply_rtcp_app(red5, 4));
    Sent c = send1(*s, 2);
    send1(*s, 3);
    Sent e = send1(*s, 4); /* 3 back: 60 ms, within max-red 60: frames 1 (=k-3), NO_DATA (k-2), 3 (k-1), 4 */
    EXPECT_EQ(e.frames.size(), (size_t)4);
    EXPECT_TRUE(e.frames.size() == 4 && e.frames[1].is_no_data() && e.back == 3 * 320);
    EXPECT_TRUE(c.frames.size() == 2); /* only k-1 existed in full within the history mask for k=2: frame 1 */
    EXPECT_TRUE(s->apply_rtcp_app(red0, 4));
    EXPECT_EQ(send1(*s, 5).frames.size(), (size_t)1);
    EXPECT_EQ(s->stats().tx_red_frames, 6ul); /* 1 + 1 + 2 + 2 */
    /* max-red 40: the frame 3 back (60 ms) is not sent */
    auto t = mk("dtx=0;max-red=220;local-max-red=40");
    t->apply_rtcp_app(red5, 4);
    for (int k = 0; k < 4; k++)
        send1(*t, k);
    Sent f = send1(*t, 4);
    EXPECT_TRUE(f.frames.size() == 2 && f.back == 320);
    /* no max-red of ours, or none from the peer: no redundancy */
    auto u = mk("dtx=0;max-red=220");
    u->apply_rtcp_app(red1, 4);
    EXPECT_EQ(u->red_mask(), 0);
    auto v = mk("dtx=0;local-max-red=220");
    v->apply_rtcp_app(red1, 4);
    EXPECT_EQ(v->red_mask(), 0);
    /* the peer's loss report: 8 % on, 0.4 % off */
    auto w = mk("dtx=0;max-red=220;local-max-red=100");
    w->rtcp_rr(20);
    EXPECT_EQ(w->red_mask(), 1);
    send1(*w, 0);
    EXPECT_EQ(send1(*w, 1).frames.size(), (size_t)2);
    w->rtcp_rr(1);
    EXPECT_EQ(w->red_mask(), 0);
    /* the marker bit stays with the first speech frame of the current packet */
    auto m = mk("max-red=220;local-max-red=100");
    m->rtcp_rr(30);
    std::vector<int16_t> z((size_t)N);
    uint8_t              b2[1200];
    int                  markers = 0;
    for (int k = 0; k < 60; k++) {
        auto x = k < 30 ? sig(k) : z;
        if (m->encode(x.data(), N, b2, sizeof(b2)) > 0)
            markers += m->marker();
    }
    EXPECT_EQ(markers, 1);
}

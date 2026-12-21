/*
 * test_channels.cpp - two channels (TS 26.445 A.2.5, A.3.2, A.3.3): the
 * answer mirrors ch-send / ch-recv, sending puts the same frame in each
 * channel, receiving decodes each channel and averages them, relaying needs
 * the sender's channels to be the receiver's.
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

static Fmtp F(const char *s)
{
    Fmtp f;
    EXPECT_TRUE(Fmtp::parse(s, f));
    return f;
}

static std::unique_ptr<Session> mk(const char *fmtp, int channels)
{
    SessionOptions o;
    o.pcm_rate = FS;
    o.channels = channels;
    return std::unique_ptr<Session>(Session::create(fmtp, o));
}

static std::vector<int16_t> tone(double hz, int k)
{
    std::vector<int16_t> x((size_t)N);
    for (int i = 0; i < N; i++)
        x[(size_t)i] = (int16_t)(8000 * sin(2 * M_PI * hz * (k * N + i) / FS));
    return x;
}

TEST(EvsChannels, All)
{
    /* A.3.3: ch-recv in the answer = the offer's ch-send, and v.v. */
    Fmtp a;
    EXPECT_TRUE(answer(F("ch-send=2;ch-recv=1"), Fmtp(), a));
    EXPECT_TRUE(a.ch_recv == 2 && a.ch_send == 1);
    EXPECT_TRUE(!answer(F("ch-send=7"), Fmtp(), a));
    EXPECT_TRUE(supported(F("ch-send=2;ch-recv=2")));
    EXPECT_TRUE(!supported(F("ch-recv=7")));
    /* relay: the sender's ch-send against the receiver's ch-recv (its leg's string) */
    EXPECT_TRUE(relay_ok(F("ch-send=2"), F("ch-recv=2")));
    EXPECT_TRUE(!relay_ok(F("ch-send=2"), F("ch-recv=1")));
    EXPECT_TRUE(relay_ok(F(""), F(""))); /* the rtpmap's count on both */

    /* sending two channels: the same frame twice per frame-block, Header-Full */
    auto tx = mk("dtx=0", 2);
    EXPECT_EQ(tx->tx_channels(), 2);
    uint8_t out[800];
    auto    x = tone(700, 0);
    int     n = tx->encode(x.data(), N, out, sizeof(out));
    Packet  p;
    EXPECT_TRUE(n > 0 && parse(out, (size_t)n, false, p));
    EXPECT_TRUE(p.format == Format::HeaderFull && p.frames.size() == 2 && p.frames[0].data == p.frames[1].data);
    /* ptime 40: two frame-blocks of two */
    SessionOptions o2;
    o2.pcm_rate          = FS;
    o2.channels          = 2;
    o2.frames_per_packet = 2;
    std::unique_ptr<Session> tx2(Session::create("dtx=0", o2));
    std::vector<int16_t>     xx(2 * N);
    n = tx2->encode(xx.data(), 2 * N, out, sizeof(out));
    EXPECT_TRUE(n > 0 && parse(out, (size_t)n, false, p) && p.frames.size() == 4);

    /* receiving: channel 1 a 700 Hz encoder, channel 2 a 1900 Hz one; the
     * output is the average of each decoded alone */
    auto                 e1 = mk("dtx=0", 1), e2 = mk("dtx=0", 1);
    auto                 rx = mk("", 2), d1 = mk("", 1), d2 = mk("", 1);
    bool                 same = true;
    std::vector<int16_t> mixed;
    for (int k = 0; k < 50; k++) {
        auto    x1 = tone(700, k), x2 = tone(1900, k);
        uint8_t b1[400], b2[400];
        int     n1 = e1->encode(x1.data(), N, b1, sizeof(b1)), n2 = e2->encode(x2.data(), N, b2, sizeof(b2));
        Packet  p1, p2;
        EXPECT_TRUE(parse(b1, (size_t)n1, false, p1) && parse(b2, (size_t)n2, false, p2));
        size_t  m = pack({ p1.frames[0], p2.frames[0] }, nullptr, PackOptions(), out, sizeof(out));
        int16_t y[N * 4], y1[N * 4], y2[N * 4];
        EXPECT_EQ(rx->decode(out, m, y, N * 4), N);
        d1->decode(b1, (size_t)n1, y1, N * 4);
        d2->decode(b2, (size_t)n2, y2, N * 4);
        for (int i = 0; i < N; i++)
            same &= y[i] == (int16_t)(((int32_t)y1[i] + y2[i]) / 2);
        EXPECT_EQ(rx->samples_in_payload(out, m), (size_t)N);
    }
    EXPECT_TRUE(same);
    /* a lost frame-block: each channel's decoder conceals */
    int16_t y[N * 4];
    EXPECT_EQ(rx->conceal(y, N), N);
    /* the rtpmap's channel count, as SEMS appends it to the fmtp ("channels=<n>") */
    auto fc = mk("channels=3", 1);
    EXPECT_TRUE(fc->tx_channels() == 3 && fc->rx_channels() == 3);
    n = fc->encode(x.data(), N, out, sizeof(out));
    EXPECT_TRUE(n > 0 && parse(out, (size_t)n, false, p) && p.frames.size() == 3);
    /* asymmetric: we send two (the peer's ch-recv=2), receive one */
    auto as = mk("ch-send=1;ch-recv=2", 2);
    EXPECT_TRUE(as->tx_channels() == 2 && as->rx_channels() == 1);
    /* a payload whose frames are not a multiple of the channels: refused */
    uint8_t b1[400];
    int     n1 = e1->encode(x.data(), N, b1, sizeof(b1));
    EXPECT_EQ(rx->decode(b1, (size_t)n1, y, N * 4), -1);
}

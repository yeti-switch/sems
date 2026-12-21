/*
 * test_ca.cpp - channel-aware receiving in Session: decoding runs late by the
 * partial-copy offset, without loss it gives the same audio (only later), a
 * lost frame whose partial copy arrives is decoded from it, the delay starts
 * only where it is not heard.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../../EvsSession.h"

#include <cmath>
#include <cstring>
#include <memory>
#include <random>
#include <vector>

using namespace evs;

static const int                          FS = 32000, N = FS / 50;
typedef std::vector<std::vector<uint8_t>> Packets;

/* speech-like: a harmonic series on a gliding pitch, syllables 200 ms on / 100 ms off-ish */
static std::vector<int16_t> signal_(int frames)
{
    std::vector<int16_t> x((size_t)frames * N);
    std::mt19937         rng(26445);
    double               ph = 0;
    for (size_t i = 0; i < x.size(); i++) {
        double t  = (double)i / FS;
        double f0 = 120 + 40 * sin(2 * M_PI * 0.7 * t);
        ph += 2 * M_PI * f0 / FS;
        double env = 0.5 + 0.5 * sin(2 * M_PI * 3.3 * t);
        double v   = 0;
        for (int h = 1; h <= 20; h++)
            v += sin(h * ph) / h;
        v    = v * env * env * 6000 + std::normal_distribution<double>(0, 30)(rng);
        x[i] = (int16_t)std::max(-32768.0, std::min(32767.0, v));
    }
    return x;
}

static Packets encode(const std::vector<int16_t> &pcm, const char *fmtp)
{
    SessionOptions o;
    o.pcm_rate = FS;
    std::unique_ptr<Session> s(Session::create(fmtp, o));
    Packets                  out;
    for (size_t i = 0; i + N <= pcm.size(); i += N) {
        uint8_t b[400];
        int     k = s->encode(&pcm[i], N, b, sizeof(b));
        out.emplace_back(b, b + (k > 0 ? k : 0));
    }
    return out;
}

struct Dec {
    std::vector<int16_t> pcm;
    SessionStats         st;
};

/* as SEMS drives the codec (codec extension rx_ts): the RTP timestamp, the
 * packet decoded, then the gap before it concealed */
static Dec decode(const Packets &p, const std::vector<bool> &lost, int ca_max)
{
    SessionOptions o;
    o.pcm_rate         = FS;
    o.ca_rx_max_offset = ca_max;
    std::unique_ptr<Session> s(Session::create("", o));
    Dec                      d;
    d.pcm.assign(p.size() * N, 0);
    int16_t buf[N * 16];
    size_t  missing = 0;
    for (size_t i = 0; i < p.size(); i++) {
        if (p[i].empty() || (i < lost.size() && lost[i])) {
            missing++;
            continue;
        }
        s->on_rx_ts((uint32_t)i * 320);
        int r = s->decode(p[i].data(), p[i].size(), buf, N * 16);
        EXPECT_EQ(r, N);
        memcpy(&d.pcm[i * N], buf, N * 2);
        if (missing) {
            EXPECT_EQ(s->conceal(buf, missing * N), (int)(missing * N));
            memcpy(&d.pcm[(i - missing) * N], buf, missing * N * 2);
            missing = 0;
        }
    }
    if (missing) {
        s->conceal(buf, missing * N);
        memcpy(&d.pcm[(p.size() - missing) * N], buf, missing * N * 2);
    }
    d.st = s->stats();
    return d;
}

static int partial_of(const std::vector<uint8_t> &p)
{
    Packet k;
    if (p.empty() || !parse(p.data(), p.size(), false, k) || k.frames.size() != 1 || k.frames[0].amrwb_io)
        return 0;
    return evs3gpp_frame_partial_offset(k.frames[0].data.data(), 0, k.frames[0].ft);
}

static double segsnr(const std::vector<int16_t> &x, size_t ox, const std::vector<int16_t> &r, size_t orr)
{
    double seg = 0;
    int    n   = 0;
    for (size_t i = 0; ox + i + N <= x.size() && orr + i + N <= r.size(); i += N) {
        double s = 0, e = 0;
        for (size_t k = i; k < i + N; k++) {
            double a = r[orr + k], b = x[ox + k];
            s += a * a;
            e += (a - b) * (a - b);
        }
        if (s / N < 1e4)
            continue;
        seg += std::max(-10.0, std::min(35.0, 10 * log10((s + 1) / (e + 1))));
        n++;
    }
    return n ? seg / n : 0;
}

TEST(EvsChannelAware, All)
{
    auto    pcm = signal_(500);
    int     first_ca;
    Packets ca    = encode(pcm, "br=13.2;ch-aw-recv=3;dtx=0");
    Packets plain = encode(pcm, "br=13.2;dtx=0");
    int     n_ca  = 0;
    for (auto &p : ca)
        n_ca += partial_of(p) == 3;
    EXPECT_TRUE(n_ca > 400); /* CA frames carry partial copies 3 frames back */
    int n_plain = 0;
    for (auto &p : plain)
        n_plain += partial_of(p) != 0;
    EXPECT_EQ(n_plain, 0);

    /* no loss: the same audio, 3 frames later; the 3 frames inserted where
     * the delay started (the first CA frame) are NO_DATA to the decoder */
    first_ca = 0;
    while (partial_of(ca[(size_t)first_ca]) == 0)
        first_ca++;
    EXPECT_TRUE(first_ca < 10);
    Dec late = decode(ca, {}, 7), now = decode(ca, {}, 0);
    EXPECT_EQ(late.st.rx_ca_delay, 3);
    EXPECT_EQ(now.st.rx_ca_delay, 0);
    EXPECT_TRUE(!memcmp(late.pcm.data(), now.pcm.data(), (size_t)first_ca * N * 2));
    /* the frames inserted after speech conceal it: afterwards the decoder converges */
    EXPECT_TRUE(segsnr(late.pcm, (size_t)(first_ca + 3 + 50) * N, now.pcm, (size_t)(first_ca + 50) * N) > 30);
    /* a stream that begins with a CA frame: silence first, then exactly the same audio */
    Packets ca2(ca.begin() + first_ca, ca.end());
    Dec     late2 = decode(ca2, {}, 7), now2 = decode(ca2, {}, 0);
    EXPECT_EQ(late2.st.rx_ca_delay, 3);
    int zeros = 0;
    for (int i = 0; i < 3 * N; i++)
        zeros += late2.pcm[(size_t)i] == 0;
    EXPECT_EQ(zeros, 3 * N);
    EXPECT_TRUE(!memcmp(late2.pcm.data() + 3 * N, now2.pcm.data(), (now2.pcm.size() - 3 * N) * 2));
    EXPECT_EQ(decode(plain, {}, 7).st.rx_ca_delay, 0);

    /* 10 % loss: each lost frame whose partial copy arrived is decoded from it */
    std::mt19937      rng(7);
    std::vector<bool> lost(ca.size());
    int               expect = 0, n_lost = 0;
    for (size_t i = 0; i < ca.size(); i++)
        lost[i] = i > 5 && rng() % 10 == 0;
    for (size_t i = 0; i < ca.size(); i++) {
        n_lost += lost[i];
        expect += lost[i] && i + 3 < ca.size() && !lost[i + 3] && partial_of(ca[i + 3]) == 3;
    }
    Dec part = decode(ca, lost, 7), plc = decode(ca, lost, 0), pplc = decode(plain, lost, 0);
    Dec pref = decode(plain, {}, 0);
    EXPECT_EQ((int)part.st.rx_partial_used, expect);
    EXPECT_TRUE(expect > n_lost / 2);
    EXPECT_EQ((int)plc.st.rx_partial_used, 0);
    double s_part = segsnr(part.pcm, 3 * N, late.pcm, 3 * N), s_plc = segsnr(plc.pcm, 0, now.pcm, 0),
           s_plain = segsnr(pplc.pcm, 0, pref.pcm, 0);
    printf("segSNR against the lossless decoding, %d of %zu frames lost: CA with partial copies %.2f dB, "
           "CA concealed %.2f dB, no CA concealed %.2f dB\n",
           n_lost, ca.size(), s_part, s_plc, s_plain);
    EXPECT_TRUE(s_part > s_plc + 1.0);

    /* the delay starts at the stream's first frame or after DTX, not in the middle of speech */
    Packets mixed(plain.begin(), plain.begin() + 100); /* CA from the third second on */
    mixed.insert(mixed.end(), ca.begin() + 100, ca.end());
    EXPECT_EQ(decode(mixed, {}, 7).st.rx_ca_delay, 0);
    Packets after_dtx(plain.begin(), plain.begin() + 100);
    after_dtx.push_back(std::vector<uint8_t>()); /* NO_DATA: not sent */
    {
        SessionOptions o;
        o.pcm_rate = FS;
        std::unique_ptr<Session> e(Session::create("br=13.2", o)); /* DTX on: a SID */
        std::vector<int16_t>     z(N * 10);
        for (int i = 0; i < 10; i++) {
            uint8_t b[400];
            int     k = e->encode(&z[(size_t)i * N], N, b, sizeof(b));
            if (k > 0)
                after_dtx.emplace_back(b, b + k);
        }
    }
    after_dtx.insert(after_dtx.end(), ca.begin() + 120, ca.end());
    Dec ad = decode(after_dtx, {}, 7);
    EXPECT_EQ(ad.st.rx_ca_delay, 3);
    EXPECT_TRUE(ad.st.rx_sid > 0);
}

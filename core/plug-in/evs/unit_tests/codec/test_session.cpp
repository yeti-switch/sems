/*
 * test_session.cpp - the codec instance as SEMS uses it: fmtp -> send
 * parameters, encode -> payload -> decode with tones (SNR, bandwidth), DTX,
 * hf-only, cmr=1, AMR-WB IO, CMR handling, multi-frame packets, concealment.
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

static const int RATE = 32000, N = RATE / 50;

static std::vector<int16_t> tone(double hz, int frames, double amp = 8000.0, int phase0 = 0)
{
    std::vector<int16_t> v((size_t)frames * N);
    for (size_t i = 0; i < v.size(); i++)
        v[i] = (int16_t)lrint(amp * sin(2 * M_PI * hz * (double)(i + (size_t)phase0) / RATE));
    return v;
}

/* power of the tone (least-squares sine fit) against the rest, in dB */
static double tone_snr(const int16_t *x, size_t n, double hz)
{
    double sc = 0, ss = 0, cc = 0, sx = 0, cx = 0, tot = 0;
    for (size_t i = 0; i < n; i++) {
        double s = sin(2 * M_PI * hz * (double)i / RATE), c = cos(2 * M_PI * hz * (double)i / RATE);
        ss += s * s;
        cc += c * c;
        sc += s * c;
        sx += s * x[i];
        cx += c * x[i];
        tot += (double)x[i] * x[i];
    }
    double det = ss * cc - sc * sc, a = (sx * cc - cx * sc) / det, b = (cx * ss - sx * sc) / det;
    double fit = 0;
    for (size_t i = 0; i < n; i++) {
        double y = a * sin(2 * M_PI * hz * (double)i / RATE) + b * cos(2 * M_PI * hz * (double)i / RATE);
        fit += y * y;
    }
    double rest = tot - fit;
    return 10 * log10(fit / (rest > 1e-9 ? rest : 1e-9));
}

static double level_db(const int16_t *x, size_t n)
{
    double e = 0;
    for (size_t i = 0; i < n; i++)
        e += (double)x[i] * x[i];
    return 10 * log10(e / (double)n / (32768.0 * 32768.0) + 1e-12);
}

struct Link {
    std::unique_ptr<Session> tx, rx;
    std::vector<size_t>      sizes;
    std::vector<Packet>      packets;
    std::vector<int16_t>     out;
    int                      sent = 0, skipped = 0;
};

static Link make(const std::string &fmtp, int fpp = 1, int32_t pref = 13200)
{
    Link           l;
    SessionOptions o;
    o.pcm_rate          = RATE;
    o.frames_per_packet = fpp;
    o.preferred_bitrate = pref;
    l.tx.reset(Session::create(fmtp, o));
    l.rx.reset(Session::create(fmtp, o));
    EXPECT_TRUE(l.tx && l.rx);
    return l;
}

static void run(Link &l, const std::vector<int16_t> &pcm, int fpp = 1)
{
    uint8_t buf[8192];
    int16_t dec[8192];
    for (size_t off = 0; off + (size_t)N * fpp <= pcm.size(); off += (size_t)N * fpp) {
        int n = l.tx->encode(pcm.data() + off, (size_t)N * fpp, buf, sizeof(buf));
        EXPECT_TRUE(n >= 0);
        if (n == 0) { /* DTX: nothing sent; the receiver conceals / continues CN */
            l.skipped++;
            int c = l.rx->conceal(dec, (size_t)N * fpp);
            l.out.insert(l.out.end(), dec, dec + c);
            continue;
        }
        l.sent++;
        l.sizes.push_back((size_t)n);
        Packet p;
        EXPECT_TRUE(parse(buf, (size_t)n, l.tx->hf_only(), p));
        l.packets.push_back(p);
        int d = l.rx->decode(buf, (size_t)n, dec, 8192);
        EXPECT_TRUE(d > 0);
        EXPECT_EQ(l.rx->samples_in_payload(buf, (size_t)n), (size_t)d);
        if (d > 0)
            l.out.insert(l.out.end(), dec, dec + d);
    }
}

TEST(EvsSession, Default)
{
    Link l = make("");
    EXPECT_EQ(l.tx->bitrate(), 13200);
    EXPECT_EQ(l.tx->bandwidth(), (int)BW_SWB);
    EXPECT_TRUE(l.tx->dtx());
    run(l, tone(1000, 100));
    EXPECT_EQ(l.sent, 100);
    bool all33 = true;
    for (size_t s : l.sizes)
        all33 &= s == 33; /* 13.2 kbit/s Compact: 264 bits */
    EXPECT_TRUE(all33);
    EXPECT_TRUE(l.packets[50].format == Format::Compact);
    double snr = tone_snr(l.out.data() + 20 * N, (size_t)60 * N, 1000);
    printf("  13.2 SWB, 1 kHz: SNR %.1f dB\n", snr);
    EXPECT_TRUE(snr > 15);
}

TEST(EvsSession, Bandwidth)
{
    /* a 10 kHz tone needs SWB: kept at SWB, gone at WB */
    Link swb = make("bw=swb;br=24.4;dtx=0"); /* the VAD calls a lone 10 kHz tone inactive */
    run(swb, tone(10000, 100));
    /* at 24.4 the band above 8 kHz is coded parametrically (TBE/BWE): the
     * tone comes back as band-limited energy, so the level is compared */
    double s1 = level_db(swb.out.data() + 20 * N, (size_t)60 * N);
    Link   wb = make("bw=wb;br=24.4;dtx=0");
    run(wb, tone(10000, 100));
    double l2 = level_db(wb.out.data() + 20 * N, (size_t)60 * N);
    Link   hr = make("bw=swb;br=96;dtx=0");
    run(hr, tone(10000, 100));
    double s3 = tone_snr(hr.out.data() + 20 * N, (size_t)60 * N, 10000);
    printf("  10 kHz tone (input -12.3 dBFS): SWB 24.4 level %.1f dBFS, SWB 96 SNR %.1f dB; WB 24.4 level %.1f dBFS\n",
           s1, s3, l2);
    EXPECT_TRUE(s1 > -25);
    EXPECT_TRUE(s3 > 10);
    EXPECT_TRUE(l2 < -40);
    EXPECT_EQ(wb.tx->bandwidth(), (int)BW_WB);
    /* NB: 3 kHz survives, 5 kHz does not */
    Link nb = make("bw=nb;br=9.6");
    run(nb, tone(3000, 60));
    EXPECT_TRUE(tone_snr(nb.out.data() + 20 * N, (size_t)30 * N, 3000) > 10);
}

TEST(EvsSession, Rates)
{
    /* every EVS Primary rate, Compact, size = protected size */
    const int32_t rates[] = { 7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000 };
    for (int32_t r : rates) {
        std::string f = "br=" + std::to_string(r / 1000) + (r % 1000 ? "." + std::to_string((r % 1000) / 100) : "");
        Link        l = make(f + ";dtx=0", 1, r);
        EXPECT_EQ(l.tx->bitrate(), r);
        run(l, tone(1000, 50));
        bool ok = l.sent == 50;
        for (size_t s : l.sizes)
            ok &= s * 8 == (size_t)r / 50;
        EXPECT_TRUE(ok);
        double snr = tone_snr(l.out.data() + 20 * N, (size_t)25 * N, 1000);
        printf("  %6.1f kbit/s: SNR %.1f dB\n", r / 1000.0, snr);
        EXPECT_TRUE(snr > 8);
    }
    /* 5.9 SC-VBR: 2.8, 7.2 and 8.0 frames */
    Link                 v   = make("br=5.9;dtx=1", 1, 5900);
    std::vector<int16_t> pcm = tone(800, 50, 6000);
    std::vector<int16_t> sil((size_t)N * 50, 0);
    pcm.insert(pcm.end(), sil.begin(), sil.end());
    run(v, pcm);
    for (const Packet &p : v.packets)
        EXPECT_TRUE(!p.frames[0].amrwb_io && (p.frames[0].ft <= 2 || p.frames[0].ft == FT_PRIMARY_SID));
}

TEST(EvsSession, Dtx)
{
    std::vector<int16_t> pcm = tone(1000, 30);
    std::vector<int16_t> sil((size_t)N * 100, 0);
    for (size_t i = 0; i < sil.size(); i++)
        sil[i] = (int16_t)((int)(i * 2654435761u >> 24) % 7 - 3); /* very low noise */
    pcm.insert(pcm.end(), sil.begin(), sil.end());
    Link l = make("");
    run(l, pcm);
    int sid = 0;
    for (const Packet &p : l.packets)
        sid += p.frames[0].is_sid();
    printf("  DTX: %d packets sent (%d SID), %d frames not sent\n", l.sent, sid, l.skipped);
    EXPECT_TRUE(sid >= 8);
    EXPECT_TRUE(l.skipped >= 60);
    EXPECT_TRUE(l.sizes.back() == 6); /* SID: 48 bits Compact */
    /* dtx=0 and dtx-recv=0 from the peer: every frame is sent */
    Link n = make("dtx=0");
    run(n, pcm);
    EXPECT_EQ(n.skipped, 0);
    Link r = make("dtx-recv=0");
    run(r, pcm);
    EXPECT_EQ(r.skipped, 0);
}

/* A.1: the marker bit on the first speech frame of a talk spurt */
TEST(EvsSession, Marker)
{
    SessionOptions o;
    o.pcm_rate = RATE;
    std::unique_ptr<Session> s(Session::create("", o));
    uint8_t                  buf[512];
    std::vector<int16_t>     talk = tone(1000, 1), quiet((size_t)N, 0);
    int                      n    = s->encode(talk.data(), N, buf, sizeof(buf));
    EXPECT_TRUE(n > 0 && s->marker()); /* the first packet of the stream */
    n = s->encode(talk.data(), N, buf, sizeof(buf));
    EXPECT_TRUE(n > 0 && !s->marker());
    int markers = 0, packets = 0;
    for (int k = 0; k < 40; k++) { /* silence: SID / NO_DATA, then talk again */
        n = s->encode(quiet.data(), N, buf, sizeof(buf));
        markers += n > 0 && s->marker();
    }
    EXPECT_EQ(markers, 0);
    for (int k = 0; k < 10; k++) {
        std::vector<int16_t> t = tone(1000, 1, 8000.0, k * N);
        n                      = s->encode(t.data(), N, buf, sizeof(buf));
        packets += n > 0;
        markers += n > 0 && s->marker();
    }
    EXPECT_EQ(markers, 1);
    EXPECT_EQ(packets, 10);
}

TEST(EvsSession, Formats)
{
    Link h = make("hf-only=1");
    run(h, tone(1000, 20));
    bool ok = true;
    for (size_t s : h.sizes)
        ok &= s == 34; /* ToC + 33 bytes */
    EXPECT_TRUE(ok);
    EXPECT_TRUE(h.packets[5].format == Format::HeaderFull && !h.packets[5].has_cmr);
    Link c = make("cmr=1");
    run(c, tone(1000, 20));
    ok = true;
    for (const Packet &p : c.packets)
        ok &= p.format == Format::HeaderFull && p.has_cmr && p.cmr.is_no_req();
    EXPECT_TRUE(ok);
    EXPECT_EQ(c.sizes[3], (size_t)35);
    /* 3 frames per packet (ptime 60): Header-Full with 3 ToCs */
    Link m = make("", 3);
    run(m, tone(1000, 60), 3);
    EXPECT_TRUE(m.packets.size() == 20 && m.packets[4].frames.size() == 3 && m.packets[4].format == Format::HeaderFull);
    EXPECT_TRUE(tone_snr(m.out.data() + 20 * N, (size_t)30 * N, 1000) > 15);
}

TEST(EvsSession, AmrwbIo)
{
    Link l = make("evs-mode-switch=1;dtx=0");
    EXPECT_TRUE(l.tx->amrwb_io());
    EXPECT_EQ(l.tx->bitrate(), 23850);
    run(l, tone(1000, 50));
    bool ok = true;
    for (size_t s : l.sizes)
        ok &= s == 60; /* 480 bits Compact */
    EXPECT_TRUE(ok);
    EXPECT_TRUE(l.packets[3].frames[0].amrwb_io && l.packets[3].frames[0].ft == 8);
    double snr = tone_snr(l.out.data() + 20 * N, (size_t)25 * N, 1000);
    printf("  AMR-WB IO 23.85: SNR %.1f dB\n", snr);
    EXPECT_TRUE(snr > 10);
    /* mode-set restricts the start mode */
    Link m = make("evs-mode-switch=1;mode-set=0,1,2");
    EXPECT_EQ(m.tx->bitrate(), 12650);
}

TEST(EvsSession, Cmr)
{
    SessionOptions o;
    o.pcm_rate = RATE;
    std::unique_ptr<Session> s(Session::create("br=5.9-24.4;bw=nb-swb", o));
    uint8_t                  buf[512];
    int16_t                  pcm[8192];
    /* a packet from the peer carrying a CMR */
    auto rx_cmr = [&](const Cmr &c) {
        Frame f;
        f.ft = 4;
        f.data.assign(33, 0);
        size_t n = pack({ f }, &c, PackOptions(), buf, sizeof(buf));
        EXPECT_TRUE(s->decode(buf, n, pcm, 8192) == N);
    };
    rx_cmr(Cmr::primary(9600, BW_WB));
    EXPECT_EQ(s->bitrate(), 9600);
    EXPECT_EQ(s->bandwidth(), (int)BW_WB);
    std::vector<int16_t> t = tone(1000, 2);
    int                  n = s->encode(t.data(), N, buf, sizeof(buf));
    EXPECT_EQ(n, 24);                    /* 9.6 kbit/s */
    rx_cmr(Cmr::primary(32000, BW_SWB)); /* above br: ignored */
    EXPECT_EQ(s->bitrate(), 9600);
    rx_cmr(Cmr::primary(24400, BW_FB)); /* not in bw: ignored */
    EXPECT_EQ(s->bitrate(), 9600);
    rx_cmr(Cmr::no_req());
    EXPECT_EQ(s->bitrate(), 9600);
    EXPECT_EQ(s->stats().rx_cmr_ignored, 2ul);
    /* AMR-WB IO request: the sender switches to AMR-WB IO */
    rx_cmr(Cmr::amrwb_io(2));
    EXPECT_TRUE(s->amrwb_io());
    EXPECT_EQ(s->bitrate(), 12650);
    n = s->encode(t.data(), N, buf, sizeof(buf));
    EXPECT_EQ(n, 32); /* Compact AMR-WB IO 12.65: 256 bits */
    /* a 3-bit CMR in a Compact AMR-WB IO packet */
    {
        Frame f;
        f.amrwb_io = true;
        f.ft       = 1;
        f.data.assign(23, 0);
        Cmr    c = Cmr::from_compact3(0); /* 6.6 */
        size_t m = pack({ f }, &c, PackOptions(), buf, sizeof(buf));
        EXPECT_EQ(m, (size_t)23);
        EXPECT_TRUE(s->decode(buf, m, pcm, 8192) == N);
        EXPECT_EQ(s->bitrate(), 6600);
    }
    /* back to EVS Primary by a Primary CMR */
    rx_cmr(Cmr::primary(13200, BW_SWB));
    EXPECT_TRUE(!s->amrwb_io());
    EXPECT_EQ(s->bitrate(), 13200);
    EXPECT_EQ(s->bandwidth(), (int)BW_SWB);
    /* channel-aware request: 13.2 SWB with partial redundancy */
    rx_cmr(Cmr::channel_aware(BW_SWB, 3, true));
    EXPECT_EQ(s->bitrate(), 13200);
    n = s->encode(t.data(), N, buf, sizeof(buf));
    EXPECT_EQ(n, 33);
    /* cmr=-1: EVS Primary CMRs are ignored, AMR-WB IO ones are not */
    std::unique_ptr<Session> q(Session::create("cmr=-1", o));
    s.swap(q);
    rx_cmr(Cmr::primary(9600, BW_WB));
    EXPECT_EQ(s->bitrate(), 13200);
    rx_cmr(Cmr::amrwb_io(8));
    EXPECT_TRUE(s->amrwb_io());
    /* mode-set: an AMR-WB IO request outside it is ignored */
    std::unique_ptr<Session> r(Session::create("mode-set=0,2", o));
    s.swap(r);
    rx_cmr(Cmr::amrwb_io(8));
    EXPECT_TRUE(!s->amrwb_io());
    rx_cmr(Cmr::amrwb_io(2));
    EXPECT_TRUE(s->amrwb_io());
    /* a CMR we want to send goes out with the next packet, once */
    s->request(Cmr::primary(9600, BW_WB));
    n = s->encode(t.data(), N, buf, sizeof(buf));
    Packet p;
    EXPECT_TRUE(parse(buf, (size_t)n, false, p) && p.format == Format::HeaderFull && p.has_cmr &&
                p.cmr == Cmr::primary(9600, BW_WB));
    n = s->encode(t.data() + 0, N, buf, sizeof(buf));
    EXPECT_TRUE(parse(buf, (size_t)n, false, p) && p.format == Format::Compact && !p.has_cmr); /* sent once */
}

TEST(EvsSession, Conceal)
{
    Link l = make("dtx=0");
    run(l, tone(1000, 30));
    int16_t c[N * 2];
    EXPECT_EQ(l.rx->conceal(c, N), N);
    EXPECT_TRUE(level_db(c, N) > -40); /* the codec's PLC continues the signal */
    EXPECT_EQ(l.rx->conceal(c, 2 * N), 2 * N);
    /* an invalid payload */
    uint8_t bad[3] = { 0x0d, 0, 0 };
    int16_t pcm[2000];
    EXPECT_EQ(l.rx->decode(bad, 3, pcm, 2000), -1);
    EXPECT_EQ(l.rx->samples_in_payload(bad, 3), (size_t)0);
}

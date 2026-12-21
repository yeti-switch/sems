/*
 * test_threads.cpp
 *
 * SEMS runs codec instances in several media threads at once. Codec instances
 * must not share state: N threads encode and decode different signals at the
 * same time, every mode of both bands, and must give exactly the bytes and
 * samples of a single-threaded run.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../AmrCodec.h"

#include <atomic>
#include <cmath>
#include <cstdio>
#include <thread>
#include <vector>

using namespace amr;

namespace {
struct Job {
    AmrBand              band;
    unsigned             mode;
    unsigned             seed;
    std::vector<uint8_t> bytes;
    std::vector<int16_t> pcm;
};
} // namespace

static void run(Job &j, std::atomic<int> *gate)
{
    size_t         spf  = samples_per_frame(j.band);
    double         rate = j.band == AmrBand::NB ? 8000 : 16000;
    AmrCodecConfig cfg;
    cfg.dtx = (j.seed & 1) != 0;
    /* half the runs without the DC blocker: their homing frames (frames
     * 60-62) reach the encoder, the decoder homes on the DHFs */
    cfg.nb_dc_block = cfg.wb_dc_block = (j.seed & 2) != 0;
    char fmtp[32];
    std::snprintf(fmtp, sizeof(fmtp), "mode-set=%u", j.mode);
    AmrCodec *enc = AmrCodec::create(j.band, fmtp, cfg);
    AmrCodec *dec = AmrCodec::create(j.band, fmtp, cfg);
    if (gate) {
        gate->fetch_sub(1);
        while (gate->load() > 0)
            std::this_thread::yield();
    }
    std::vector<int16_t> in(spf), out(spf * 2);
    uint8_t              buf[256];
    unsigned             rng = j.seed * 2654435761u;
    for (unsigned f = 0; f < 150; ++f) {
        for (size_t i = 0; i < spf; ++i) {
            rng      = rng * 1103515245u + 12345u;
            double t = (f * spf + i) / rate;
            double v = 12000 * std::sin(2 * M_PI * (300 + 97 * j.seed) * t) * (0.6 + 0.4 * std::sin(2 * M_PI * 3 * t)) +
                       ((rng >> 16) % 2001) - 1000.0;
            in[i] = static_cast<int16_t>(f >= 60 && f < 63 ? 8 : f % 50 < 40 ? v : 0);
        }
        int l = enc->encode(buf, sizeof(buf), in.data());
        if (l > 0) {
            j.bytes.insert(j.bytes.end(), buf, buf + l);
            int d = dec->decode(out.data(), out.size() * 2, buf, static_cast<size_t>(l));
            if (d > 0)
                j.pcm.insert(j.pcm.end(), out.begin(), out.begin() + d / 2);
        } else {
            int d = dec->conceal(out.data(), out.size() * 2, spf * 2);
            j.pcm.insert(j.pcm.end(), out.begin(), out.begin() + d / 2);
        }
    }
    delete enc;
    delete dec;
}

static void run_band(AmrBand band)
{
    unsigned modes = band == AmrBand::NB ? 8 : 9;
    for (unsigned mode = 0; mode < modes; ++mode) {
        const unsigned   n = 8;
        std::vector<Job> single(n), multi(n);
        for (unsigned t = 0; t < n; ++t) {
            single[t] = Job{ band, mode, t, {}, {} };
            run(single[t], nullptr);
        }
        for (int round = 0; round < 3; ++round) {
            std::atomic<int>         gate(static_cast<int>(n));
            std::vector<std::thread> th;
            for (unsigned t = 0; t < n; ++t) {
                multi[t] = Job{ band, mode, t, {}, {} };
                th.emplace_back(run, std::ref(multi[t]), &gate);
            }
            for (auto &x : th)
                x.join();
            for (unsigned t = 0; t < n; ++t) {
                EXPECT_TRUE(multi[t].bytes == single[t].bytes)
                    << "mode " << mode << " thread " << t << " round " << round;
                EXPECT_TRUE(multi[t].pcm == single[t].pcm) << "mode " << mode << " thread " << t << " round " << round;
            }
        }
    }
}

TEST(AmrThreads, Nb)
{
    run_band(AmrBand::NB);
}

TEST(AmrThreads, Wb)
{
    run_band(AmrBand::WB);
}

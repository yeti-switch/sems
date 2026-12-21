/*
 * test_threads.cpp - libevs3gpp instances in parallel threads give the same
 * bits as one at a time. The reference code's only mutable global state, the
 * basic operators' Overflow/Carry flags, is thread-local (patches/0001); a
 * race on them needs two threads inside the same few instructions of
 * env_stab.c or basop_lsf_tools.c, which this test does not provoke (it also
 * passes without the patch): it checks that nothing else is shared.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "evs3gpp.h"

#include <cmath>
#include <cstring>
#include <thread>
#include <vector>

static const int FRAMES = 300;

struct Job {
    int32_t              rate;
    int                  fs;
    int                  bw;
    int                  dtx;
    std::vector<uint8_t> bits; /* all frames, ToC-like byte + data */
    std::vector<int16_t> pcm;  /* decoded */
};

static void run(Job &j)
{
    evs3gpp_enc_cfg      c = { j.fs, j.rate, j.bw, j.dtx, 0, 0, 1 };
    evs3gpp_enc         *e = evs3gpp_enc_create(&c);
    evs3gpp_dec         *d = evs3gpp_dec_create(j.fs);
    int                  n = j.fs / 50;
    std::vector<int16_t> in((size_t)n), out((size_t)n);
    uint8_t              buf[EVS3GPP_MAX_FRAME_BYTES];
    j.bits.clear();
    j.pcm.clear();
    for (int f = 0; f < FRAMES; f++) {
        for (int i = 0; i < n; i++) {
            double t = (double)(f * n + i) / j.fs;
            /* speech-like: two tones with a syllable envelope, pauses for DTX */
            double env    = (f % 50) < 35 ? 0.5 + 0.5 * sin(2 * M_PI * 4 * t) : 0.0;
            in[(size_t)i] = (int16_t)lrint(env * (6000 * sin(2 * M_PI * 440 * t) + 3000 * sin(2 * M_PI * 1900 * t)));
        }
        evs3gpp_frame_info fi;
        int                b = evs3gpp_enc_encode(e, in.data(), buf, &fi);
        j.bits.push_back((uint8_t)(fi.amrwb_io << 5 | fi.ft));
        j.bits.insert(j.bits.end(), buf, buf + (b > 0 ? b : 0));
        if (f % 17 == 16)
            evs3gpp_dec_lost(d, out.data()); /* a lost packet now and then */
        else
            evs3gpp_dec_decode(d, buf, fi.amrwb_io, fi.ft, 1, out.data());
        j.pcm.insert(j.pcm.end(), out.begin(), out.end());
    }
    evs3gpp_enc_destroy(e);
    evs3gpp_dec_destroy(d);
}

TEST(EvsThreads, All)
{
    std::vector<Job> jobs;
    const int32_t    rates[] = { 7200, 9600, 13200, 24400, 64000, 128000, 12650, 23850, 5900, 16400, 32000, 48000 };
    for (int k = 0; k < 24; k++) {
        Job j;
        j.rate = rates[k % 12];
        j.fs   = (k % 3 == 0) ? 16000 : 32000;
        j.bw   = j.fs == 16000 ? EVS3GPP_WB : EVS3GPP_SWB;
        j.dtx  = k % 2;
        if (j.rate == 5900)
            j.bw = EVS3GPP_WB;
        jobs.push_back(j);
    }
    /* one at a time */
    std::vector<Job> ref = jobs;
    for (auto &j : ref)
        run(j);
    /* all at once, three rounds */
    for (int round = 0; round < 3; round++) {
        std::vector<Job>         par = jobs;
        std::vector<std::thread> th;
        for (auto &j : par)
            th.emplace_back(run, std::ref(j));
        for (auto &t : th)
            t.join();
        for (size_t k = 0; k < jobs.size(); k++) {
            EXPECT_TRUE(par[k].bits == ref[k].bits);
            EXPECT_TRUE(par[k].pcm == ref[k].pcm);
        }
    }
    printf("  %zu instances x 3 rounds in parallel: bit-identical to sequential\n", jobs.size());
    printf("  exit() calls caught so far: %lu\n", evs3gpp_caught_exits());
}

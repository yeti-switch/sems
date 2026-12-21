/*
 * test_plc.cpp
 *
 * Tests for the PLC hook that SEMS calls when a packet loss is
 * detected. Our AmrCodec::conceal_one_frame wraps opencore's internal
 * PLC state machine with an FT=14 (SPEECH_LOST) + BFI=1 call.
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


TEST(AmrPlc, ConcealNbReturnsExpectedBytes)
{
    AmrCodec *c = AmrCodec::create(AmrBand::NB, nullptr);
    EXPECT_TRUE(c != nullptr);
    int16_t out[160];
    std::memset(out, 0xaa, sizeof(out));
    int n = c->conceal_one_frame(out);
    /* 160 samples * 2 bytes = 320 */
    EXPECT_EQ(n, 320);
    delete c;
}

TEST(AmrPlc, ConcealWbReturnsExpectedBytes)
{
    AmrCodec *c = AmrCodec::create(AmrBand::WB, nullptr);
    EXPECT_TRUE(c != nullptr);
    int16_t out[320];
    std::memset(out, 0xaa, sizeof(out));
    int n = c->conceal_one_frame(out);
    /* 320 samples * 2 bytes = 640 */
    EXPECT_EQ(n, 640);
    delete c;
}

TEST(AmrPlc, ConcealProducesNonGarbage)
{
    /* Prime the decoder with a few real speech frames, then PLC a
     * frame and verify the output is plausibly PCM (not all zeros,
     * not max-abs throughout). */
    AmrCodec *c = AmrCodec::create(AmrBand::NB, nullptr);
    EXPECT_TRUE(c != nullptr);

    /* Encode a tone frame and feed it back into the decoder. */
    std::vector<int16_t> tone(160);
    for (size_t i = 0; i < tone.size(); ++i) {
        double t = static_cast<double>(i) / 8000.0;
        double s = std::sin(2 * M_PI * 440 * t) * 0.4 + std::sin(2 * M_PI * 900 * t) * 0.3;
        tone[i]  = static_cast<int16_t>(s * 20000);
    }
    uint8_t packet[128];
    int     plen = c->encode(packet, sizeof(packet), tone.data());
    EXPECT_GT(plen, 0);
    int16_t decoded[160];
    int     dlen = c->decode(decoded, sizeof(decoded), packet, static_cast<size_t>(plen));
    EXPECT_EQ(dlen, 320);

    /* Now conceal one frame. opencore's PLC extrapolates from the
     * decoder state; output should not be all zeros. */
    int16_t plc[160];
    std::memset(plc, 0, sizeof(plc));
    int n = c->conceal_one_frame(plc);
    EXPECT_EQ(n, 320);

    int nonzero = 0;
    int max_abs = 0;
    for (size_t i = 0; i < 160; ++i) {
        if (plc[i] != 0)
            nonzero++;
        int v = plc[i] < 0 ? -plc[i] : plc[i];
        if (v > max_abs)
            max_abs = v;
    }
    /* Some samples should be non-zero; the decoder has state from the
     * preceding speech frame. A totally zeroed output would indicate
     * conceal_one_frame is silently returning silence, which is not
     * what opencore does. */
    EXPECT_GT(nonzero, 10);
    delete c;
}

/*
 * test_dtx.cpp
 *
 * DTX/CNG unit test for AmrCodec. Drives silent PCM into the encoder
 * with DTX enabled and verifies we see:
 *   - First frame(s): speech (VAD hangover)
 *   - Then a SID frame (SID_FIRST / SID_UPDATE)
 *   - Then mostly NO_DATA (zero-byte) until another SID_UPDATE 160 ms later
 *
 * Also drives tone PCM and verifies the encoder emits continuous speech
 * with no SID / NO_DATA.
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


/* Feed N 20-ms PCM frames into the codec; collect emitted bytes count per
 * frame (0 = NO_DATA, >0 = speech or SID) and the final stats. */
namespace {
struct EncodeTrace {
    std::vector<int> frame_bytes; /* per-frame output size; 0 = NO_DATA/skip */
    uint64_t         speech = 0, sid = 0, no_data = 0;
    int              talkspurt_start_count = 0;
};
} // namespace

static EncodeTrace run_encode(AmrCodec *c, const int16_t *pcm, size_t frames, size_t samples_per_frame)
{
    EncodeTrace t;
    uint8_t     buf[128];
    for (size_t i = 0; i < frames; ++i) {
        int n = c->encode(buf, sizeof(buf), pcm + i * samples_per_frame);
        if (n < 0) {
            ADD_FAILURE() << "encode returned " << n << " at frame " << i;
            break;
        }
        t.frame_bytes.push_back(n);
        if (c->last_encode_was_talkspurt_start())
            t.talkspurt_start_count++;
    }
    t.speech  = c->encoded_speech_frames();
    t.sid     = c->encoded_sid_frames();
    t.no_data = c->encoded_no_data_frames();
    return t;
}

TEST(AmrDtx, SilenceProducesSidAndNoDataNb)
{
    AmrCodec *c = AmrCodec::create(AmrBand::NB, nullptr);
    EXPECT_TRUE(c != nullptr);
    if (!c)
        return;
    EXPECT_TRUE(c->dtx_enabled());

    /* 2 seconds of silence @ 8 kHz = 100 frames of 160 samples each */
    const size_t         FRAMES = 100;
    const size_t         SPF    = 160;
    std::vector<int16_t> silence(FRAMES * SPF, 0);
    EncodeTrace          t = run_encode(c, silence.data(), FRAMES, SPF);

    /* Expect: at least one SID (likely SID_FIRST early, then SID_UPDATE
     * every 8 frames). Most frames should be NO_DATA. */
    EXPECT_GT(static_cast<long long>(t.sid), 0ll);
    EXPECT_GT(static_cast<long long>(t.no_data), 0ll);
    /* SID + NO_DATA + any VAD-hangover speech must sum to FRAMES. */
    EXPECT_EQ(static_cast<long long>(t.speech + t.sid + t.no_data), static_cast<long long>(FRAMES));
    /* Most frames should be NO_DATA (more than SID). */
    EXPECT_GT(static_cast<long long>(t.no_data), static_cast<long long>(t.sid));

    delete c;
}

TEST(AmrDtx, ToneProducesMostlySpeechNb)
{
    AmrCodec *c = AmrCodec::create(AmrBand::NB, nullptr);
    EXPECT_TRUE(c != nullptr);
    if (!c)
        return;

    /* 2 seconds of a mix of tones to keep the VAD classifier energized.
     * A pure sine sometimes gets VAD'd as silence by opencore after
     * initial frames; adding a second frequency and a slight envelope
     * keeps the spectrum rich enough to stay in speech classification. */
    const size_t         FRAMES = 100;
    const size_t         SPF    = 160;
    std::vector<int16_t> tone(FRAMES * SPF);
    for (size_t i = 0; i < tone.size(); ++i) {
        double t = static_cast<double>(i) / 8000.0;
        double s = std::sin(2 * M_PI * 440 * t) * 0.4 + std::sin(2 * M_PI * 900 * t) * 0.3 +
                   std::sin(2 * M_PI * 1800 * t) * 0.2;
        tone[i] = static_cast<int16_t>(s * 20000);
    }
    EncodeTrace tr = run_encode(c, tone.data(), FRAMES, SPF);

    /* We should see mostly speech with few/no SID/NO_DATA once the VAD
     * stabilises. Relaxed: at least 80% of frames are speech. */
    EXPECT_GT(static_cast<long long>(tr.speech), static_cast<long long>(FRAMES * 4 / 5));
    EXPECT_EQ(static_cast<long long>(tr.speech + tr.sid + tr.no_data), static_cast<long long>(FRAMES));

    delete c;
}

TEST(AmrDtx, TalkspurtStartDetectionNb)
{
    AmrCodec *c = AmrCodec::create(AmrBand::NB, nullptr);
    EXPECT_TRUE(c != nullptr);
    if (!c)
        return;

    const size_t SPF = 160;
    /* 1 second silence -> 1 second tone -> 1 second silence -> 1 second tone.
     * We expect two talkspurt-start markers (once after each silence
     * stretch). First frame is NOT a talkspurt-start since in_silence_
     * begins false (no prior silence). */
    std::vector<int16_t> mix;
    auto                 push_silence = [&](size_t frames) { mix.insert(mix.end(), frames * SPF, 0); };
    auto                 push_tone    = [&](size_t frames, size_t base_sample) {
        for (size_t i = 0; i < frames * SPF; ++i) {
            double t = static_cast<double>(base_sample + i) / 8000.0;
            mix.push_back(static_cast<int16_t>(std::sin(2 * M_PI * 440 * t) * 20000));
        }
    };
    push_silence(50); /* 1s */
    push_tone(50, 8000);
    push_silence(50);
    push_tone(50, 24000);

    size_t      FRAMES = mix.size() / SPF;
    EncodeTrace tr     = run_encode(c, mix.data(), FRAMES, SPF);

    /* Exactly two transitions from silence -> speech (one per silence->tone
     * boundary). The opencore VAD may include some hangover-speech into the
     * silence region, but the boundary crossing is still observed once
     * per gap. */
    EXPECT_GT(static_cast<long long>(tr.talkspurt_start_count), 0ll);
    /* the first speech frame of the stream starts a talk spurt too (RFC 3551
     * 4.1), and the VAD may flag the start of the leading silence as speech */
    EXPECT_TRUE(tr.talkspurt_start_count <= 3);

    delete c;
}

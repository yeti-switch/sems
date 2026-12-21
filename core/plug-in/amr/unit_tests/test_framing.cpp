/*
 * test_framing.cpp
 *
 * Framing: SEMS gives the codec the negotiated fmtp (an empty one is the
 * RFC 4867 default, bandwidth-efficient). A peer that sends the other
 * framing anyway is still decoded (AmrPacketizer::fits recognises a payload
 * by its structure) and, after AmrCodecConfig::framing_fallback packets,
 * followed in both directions.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../AmrCodec.h"
#include "../AmrPacketizer.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace amr;


static std::vector<uint8_t> valid_fts(AmrBand band)
{
    std::vector<uint8_t> v;
    for (uint8_t ft = 0; ft <= (band == AmrBand::NB ? 8 : 9); ++ft)
        v.push_back(ft);
    v.push_back(15);
    return v;
}

static AmrFrame frame(AmrBand band, uint8_t ft, unsigned seed)
{
    AmrFrame f{};
    f.ft       = ft;
    f.q        = 1;
    size_t len = frame_bytes_oa(band, ft);
    for (size_t i = 0; i < len; ++i)
        f.bits[i] = static_cast<uint8_t>((i + seed) * 151u + 7u);
    int pad = static_cast<int>(len * 8) - num_bits(band, ft);
    if (len && pad)
        f.bits[len - 1] &= static_cast<uint8_t>(0xff << pad);
    return f;
}

static std::vector<uint8_t> packed(AmrBand band, const std::vector<AmrFrame> &frames, bool oa, uint8_t cmr)
{
    AmrPacketizer        p(band, oa);
    std::vector<uint8_t> out(2048);
    int                  n = p.pack(frames.data(), frames.size(), cmr, out.data(), out.size());
    out.resize(n > 0 ? n : 0);
    return out;
}

/* Every frame type, single and paired, both framings: fits() accepts the
 * packing it came from and rejects the other one. */
TEST(AmrFraming, FitsExhaustive)
{
    for (AmrBand band : { AmrBand::NB, AmrBand::WB }) {
        auto fts = valid_fts(band);
        for (uint8_t cmr : { uint8_t(15), uint8_t(0), uint8_t(7) }) {
            for (uint8_t a : fts) {
                for (int second = -1; second < static_cast<int>(fts.size()); ++second) {
                    std::vector<AmrFrame> fr{ frame(band, a, a + cmr) };
                    if (second >= 0)
                        fr.push_back(frame(band, fts[second], second * 3 + 1));
                    auto oa = packed(band, fr, true, cmr);
                    auto be = packed(band, fr, false, cmr);
                    EXPECT_TRUE(AmrPacketizer::fits(band, oa.data(), oa.size(), true));
                    EXPECT_TRUE(AmrPacketizer::fits(band, be.data(), be.size(), false));
                    EXPECT_TRUE(!AmrPacketizer::fits(band, oa.data(), oa.size(), false));
                    EXPECT_TRUE(!AmrPacketizer::fits(band, be.data(), be.size(), true));
                }
            }
        }
    }
}

TEST(AmrFraming, FitsRejectsDamage)
{
    auto oa = packed(AmrBand::NB, { frame(AmrBand::NB, 7, 1) }, true, 15);
    EXPECT_TRUE(AmrPacketizer::fits(AmrBand::NB, oa.data(), oa.size(), true));
    EXPECT_TRUE(!AmrPacketizer::fits(AmrBand::NB, oa.data(), oa.size() - 1, true)); /* truncated */
    oa.push_back(0);
    EXPECT_TRUE(!AmrPacketizer::fits(AmrBand::NB, oa.data(), oa.size(), true)); /* trailing byte */
    oa.pop_back();
    oa[0] |= 0x01;
    EXPECT_TRUE(!AmrPacketizer::fits(AmrBand::NB, oa.data(), oa.size(), true)); /* reserved bits */
    oa[0] &= 0xf0;
    oa[1] = static_cast<uint8_t>((12 << 3) | 0x04); /* reserved FT 12 */
    EXPECT_TRUE(!AmrPacketizer::fits(AmrBand::NB, oa.data(), oa.size(), true));
    auto be = packed(AmrBand::WB, { frame(AmrBand::WB, 8, 2) }, false, 15);
    be.back() |= 0x01; /* padding bit set */
    EXPECT_TRUE(!AmrPacketizer::fits(AmrBand::WB, be.data(), be.size(), false));
    uint8_t tiny[1] = { 0xf0 };
    EXPECT_TRUE(!AmrPacketizer::fits(AmrBand::NB, tiny, 1, true));
    EXPECT_TRUE(!AmrPacketizer::fits(AmrBand::NB, tiny, 1, false));
    EXPECT_TRUE(!AmrPacketizer::fits(AmrBand::NB, nullptr, 0, true));
}

static std::vector<int16_t> tone(AmrBand band, int frame_no, double hz)
{
    size_t               spf  = samples_per_frame(band);
    double               rate = band == AmrBand::NB ? 8000.0 : 16000.0;
    std::vector<int16_t> pcm(spf);
    for (size_t i = 0; i < spf; ++i)
        pcm[i] = static_cast<int16_t>(9000 * std::sin(2 * M_PI * hz * (frame_no * spf + i) / rate));
    return pcm;
}

/* A codec negotiated in one framing receives the other: it decodes every
 * packet, switches once after framing_fallback (3) packets, and encodes in the
 * remote's framing from then on. */
static void test_codec_follows_remote(AmrBand band, const char *start_fmtp, const char *remote_fmtp)
{
    AmrCodec *local  = AmrCodec::create(band, start_fmtp);
    AmrCodec *remote = AmrCodec::create(band, remote_fmtp);
    EXPECT_TRUE(local != nullptr && remote != nullptr);
    if (!local || !remote)
        return;
    bool remote_oa = remote->octet_aligned();
    EXPECT_TRUE(local->octet_aligned() != remote_oa);

    std::vector<int16_t> pcm(samples_per_frame(band) * kMaxFramesPerPacket);
    uint8_t              buf[1500];
    double               energy  = 0;
    int                  decoded = 0;
    for (int i = 0; i < 25; ++i) {
        auto in = tone(band, i, 1000);
        int  n  = remote->encode(buf, sizeof(buf), in.data());
        if (n <= 0)
            continue;
        EXPECT_EQ(local->samples_in_payload(buf, n), samples_per_frame(band));
        int out = local->decode(pcm.data(), pcm.size() * sizeof(int16_t), buf, n);
        EXPECT_EQ(out, static_cast<int>(samples_per_frame(band) * sizeof(int16_t)));
        if (i == 1)
            EXPECT_EQ(local->framing_switches(), 0u); /* not after one or two packets */
        if (i >= 5 && out > 0) {
            for (size_t k = 0; k < samples_per_frame(band); ++k)
                energy += double(pcm[k]) * pcm[k];
            decoded++;
        }
    }
    EXPECT_EQ(local->octet_aligned(), remote_oa);
    EXPECT_EQ(local->framing_switches(), 1u);
    EXPECT_TRUE(decoded > 0 && energy / (decoded * samples_per_frame(band)) > 1e5); /* audio, not silence */

    auto in = tone(band, 99, 440);
    int  n  = local->encode(buf, sizeof(buf), in.data());
    EXPECT_TRUE(n > 0);
    EXPECT_TRUE(AmrPacketizer::fits(band, buf, n, remote_oa));
    EXPECT_TRUE(!AmrPacketizer::fits(band, buf, n, !remote_oa));

    /* Garbage fits neither framing: no switch. */
    uint8_t junk[7] = { 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde };
    local->decode(pcm.data(), pcm.size() * sizeof(int16_t), junk, sizeof(junk));
    EXPECT_EQ(local->framing_switches(), 1u);

    delete local;
    delete remote;
}

/* framing_fallback = 0: the negotiated framing only; other payloads are
 * not decoded (concealed) and nothing switches */
static void test_no_fallback(AmrBand band)
{
    AmrCodecConfig cfg;
    cfg.framing_fallback        = 0;
    AmrCodec            *local  = AmrCodec::create(band, "octet-align=1", cfg);
    AmrCodec            *remote = AmrCodec::create(band, "");
    uint8_t              buf[1500];
    std::vector<int16_t> pcm(samples_per_frame(band) * kMaxFramesPerPacket);
    for (int i = 0; i < 10; ++i) {
        auto in = tone(band, i, 1000);
        int  n  = remote->encode(buf, sizeof(buf), in.data());
        if (n <= 0)
            continue;
        int out = local->decode(pcm.data(), pcm.size() * sizeof(int16_t), buf, n);
        EXPECT_TRUE(out >= 0);
    }
    EXPECT_EQ(local->framing_switches(), 0u);
    EXPECT_TRUE(local->octet_aligned());
    EXPECT_TRUE(local->discarded_packets() > 0);
    delete local;
    delete remote;
}

TEST(AmrFraming, NoFallbackNb)
{
    test_no_fallback(AmrBand::NB);
}

TEST(AmrFraming, NoFallbackWb)
{
    test_no_fallback(AmrBand::WB);
}

TEST(AmrFraming, CodecFollowsRemoteNbOctetAlign1Empty)
{
    test_codec_follows_remote(AmrBand::NB, "octet-align=1", "");
}

TEST(AmrFraming, CodecFollowsRemoteWbOctetAlign1OctetAlign0)
{
    test_codec_follows_remote(AmrBand::WB, "octet-align=1", "octet-align=0");
}

TEST(AmrFraming, CodecFollowsRemoteNbOctetAlign0OctetAlign1)
{
    test_codec_follows_remote(AmrBand::NB, "octet-align=0", "octet-align=1");
}

TEST(AmrFraming, CodecFollowsRemoteWbOctetAlign0OctetAlign1)
{
    test_codec_follows_remote(AmrBand::WB, "octet-align=0", "octet-align=1");
}

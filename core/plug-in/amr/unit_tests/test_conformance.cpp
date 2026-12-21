/*
 * test_conformance.cpp
 *
 * Regression test of the payloads: a deterministic signal (silence and
 * tones) is encoded through AmrCodec (opencore-amrnb, vo-amrwbenc) and the
 * RFC 4867 payloads are compared with the ones in golden/, so that a change
 * of the packing or of the encoder setup shows. AMR_GOLDEN_REGENERATE=1
 * writes the files anew (after an intended change).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../AmrCodec.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <cmath>

using namespace amr;


/* Deterministic PCM: 200 ms silence + 200 ms 440Hz + 200 ms mix tone +
 * 200 ms silence. Total = 800 ms = 40 frames for NB, 40 frames for WB. */
static std::vector<int16_t> build_pcm(int sample_rate)
{
    size_t               total = static_cast<size_t>(sample_rate * 0.8);
    std::vector<int16_t> s(total, 0);

    auto fill_tone = [&](size_t start, size_t len, double freq, double amp) {
        for (size_t i = 0; i < len && start + i < total; ++i) {
            double t     = static_cast<double>(i) / sample_rate;
            s[start + i] = static_cast<int16_t>(std::sin(2 * M_PI * freq * t) * amp);
        }
    };
    size_t frame_160 = static_cast<size_t>(sample_rate * 0.2);
    fill_tone(frame_160, frame_160, 440.0, 18000);
    /* Second tone: 440+900+1800 mix at slightly lower amplitude. */
    for (size_t i = 0; i < frame_160 && 2 * frame_160 + i < total; ++i) {
        double t = static_cast<double>(i) / sample_rate;
        double v = std::sin(2 * M_PI * 440 * t) * 0.4 + std::sin(2 * M_PI * 900 * t) * 0.3 +
                   std::sin(2 * M_PI * 1800 * t) * 0.2;
        s[2 * frame_160 + i] = static_cast<int16_t>(v * 20000);
    }
    return s;
}

/* Run encode-loop and produce a flat byte stream: for each frame,
 * write [4 bytes: length LE][length bytes: payload]. */
static std::vector<uint8_t> encode_stream(AmrCodec *c, const std::vector<int16_t> &pcm, size_t spf)
{
    std::vector<uint8_t> out;
    uint8_t              buf[256];
    size_t               n_frames = pcm.size() / spf;
    for (size_t i = 0; i < n_frames; ++i) {
        int n = c->encode(buf, sizeof(buf), pcm.data() + i * spf);
        if (n < 0) {
            ADD_FAILURE() << "encode failed at frame " << i;
            break;
        }
        uint32_t len = static_cast<uint32_t>(n);
        out.push_back(static_cast<uint8_t>(len & 0xff));
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
        out.push_back(static_cast<uint8_t>((len >> 16) & 0xff));
        out.push_back(static_cast<uint8_t>((len >> 24) & 0xff));
        if (n > 0)
            out.insert(out.end(), buf, buf + n);
    }
    return out;
}

static bool read_file(const std::string &path, std::vector<uint8_t> &out)
{
    FILE *f = std::fopen(path.c_str(), "rb");
    if (!f)
        return false;
    std::fseek(f, 0, SEEK_END);
    long sz = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (sz <= 0) {
        std::fclose(f);
        return false;
    }
    out.resize(static_cast<size_t>(sz));
    size_t r = std::fread(out.data(), 1, static_cast<size_t>(sz), f);
    std::fclose(f);
    return r == static_cast<size_t>(sz);
}

static bool write_file(const std::string &path, const std::vector<uint8_t> &data)
{
    FILE *f = std::fopen(path.c_str(), "wb");
    if (!f)
        return false;
    size_t w = std::fwrite(data.data(), 1, data.size(), f);
    std::fclose(f);
    return w == data.size();
}

/* AMR_GOLDEN_REGENERATE=1 in the environment writes the files instead */
static void compare_or_regenerate(const std::string &name, const std::vector<uint8_t> &produced)
{
    const std::string path = "core/plug-in/amr/unit_tests/golden/" + name;
    if (std::getenv("AMR_GOLDEN_REGENERATE")) {
        ASSERT_TRUE(write_file(path, produced)) << path;
        return;
    }
    std::vector<uint8_t> expected;
    ASSERT_TRUE(read_file(path, expected)) << path << " (sems-tester runs in the source directory)";
    ASSERT_EQ(expected.size(), produced.size()) << name;
    for (size_t i = 0; i < expected.size(); ++i)
        ASSERT_EQ(expected[i], produced[i]) << name << ": first difference at byte " << i;
}

TEST(AmrGolden, NbOctetAligned)
{
    AmrCodec *c = AmrCodec::create(AmrBand::NB, "octet-align=1");
    ASSERT_TRUE(c != nullptr);
    compare_or_regenerate("nb_oa.bin", encode_stream(c, build_pcm(8000), 160));
    delete c;
}

TEST(AmrGolden, WbOctetAligned)
{
    AmrCodec *c = AmrCodec::create(AmrBand::WB, "octet-align=1");
    ASSERT_TRUE(c != nullptr);
    compare_or_regenerate("wb_oa.bin", encode_stream(c, build_pcm(16000), 320));
    delete c;
}

TEST(AmrGolden, NbBandwidthEfficient)
{
    AmrCodec *c = AmrCodec::create(AmrBand::NB, "");
    ASSERT_TRUE(c != nullptr);
    compare_or_regenerate("nb_be.bin", encode_stream(c, build_pcm(8000), 160));
    delete c;
}

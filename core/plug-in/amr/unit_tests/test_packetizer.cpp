/*
 * test_packetizer.cpp
 *
 * Unit tests for AmrPacketizer RFC 4867 framing.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../AmrPacketizer.h"
#include "../AmrFrameTypes.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace amr;


/* Fill speech bit buffer deterministically so pack/unpack can detect bit
 * flips. Pattern: byte i = 0x80 | ((i * 37) & 0x7f). */
static void fill_pattern(uint8_t *buf, size_t len, unsigned seed)
{
    for (size_t i = 0; i < len; ++i) {
        buf[i] = static_cast<uint8_t>(0x80u ^ ((i + seed) * 37u));
    }
}

/* Mask off trailing zero-padding bits beyond num_bits(ft). Packetizer
 * pack() stores speech as octet-aligned bytes in AmrFrame::bits, so
 * comparing two frames should only look at the top num_bits bits of the
 * last partial byte. */
static void mask_to_nbits(uint8_t *buf, size_t nbits)
{
    size_t full_bytes  = nbits / 8;
    size_t tail_bits   = nbits % 8;
    size_t total_bytes = full_bytes + (tail_bits ? 1 : 0);
    if (tail_bits) {
        uint8_t mask = static_cast<uint8_t>(0xffu << (8 - tail_bits));
        buf[full_bytes] &= mask;
    }
    /* Zero everything after */
    for (size_t i = total_bytes; i < 64; ++i)
        buf[i] = 0;
}

static void test_roundtrip(AmrBand band, bool oa, uint8_t ft, size_t nframes, uint8_t cmr, const char *label)
{
    AmrPacketizer p(band, oa);
    AmrFrame      in_frames[kMaxFramesPerPacket] = {};
    for (size_t i = 0; i < nframes; ++i) {
        in_frames[i].ft = ft;
        in_frames[i].q  = 1;
        size_t sb       = num_bits(band, ft);
        size_t bytes    = (sb + 7) / 8;
        fill_pattern(in_frames[i].bits, bytes, static_cast<unsigned>(i * 11 + 3));
        mask_to_nbits(in_frames[i].bits, sb);
    }

    uint8_t out[2048] = { 0 };
    int     plen      = p.pack(in_frames, nframes, cmr, out, sizeof(out));
    if (plen <= 0) {
        ADD_FAILURE() << label << ": pack returned " << plen;
        return;
    }

    AmrFrame out_frames[kMaxFramesPerPacket] = {};
    uint8_t  got_cmr                         = 0xff;
    int      gn = p.unpack(out, static_cast<size_t>(plen), out_frames, kMaxFramesPerPacket, &got_cmr);
    if (gn < 0) {
        ADD_FAILURE() << label << ": unpack returned " << gn;
        return;
    }

    EXPECT_EQ(static_cast<size_t>(gn), nframes);
    EXPECT_EQ(static_cast<int>(got_cmr), static_cast<int>(cmr & 0x0f));
    for (size_t i = 0; i < nframes; ++i) {
        EXPECT_EQ(static_cast<int>(out_frames[i].ft), static_cast<int>(ft));
        EXPECT_EQ(static_cast<int>(out_frames[i].q), 1);
        size_t bytes = (num_bits(band, ft) + 7) / 8;
        mask_to_nbits(out_frames[i].bits, num_bits(band, ft));
        EXPECT_EQ(std::memcmp(in_frames[i].bits, out_frames[i].bits, bytes), 0) << label << ": frame " << i;
    }
}

static void test_all_fts_single(AmrBand band, bool oa)
{
    const char *bstr   = band == AmrBand::NB ? "NB" : "WB";
    const char *mstr   = oa ? "OA" : "BE";
    uint8_t     max_ft = band == AmrBand::NB ? 8 : 9; /* up to SID inclusive */
    for (uint8_t ft = 0; ft <= max_ft; ++ft) {
        char lbl[64];
        std::snprintf(lbl, sizeof(lbl), "single %s %s FT=%u", bstr, mstr, ft);
        test_roundtrip(band, oa, ft, /*nframes=*/1, /*cmr=*/15, lbl);
    }
}

static void test_multiframe(AmrBand band, bool oa)
{
    const char *bstr      = band == AmrBand::NB ? "NB" : "WB";
    const char *mstr      = oa ? "OA" : "BE";
    uint8_t     speech_ft = band == AmrBand::NB ? 7 : 8; /* highest rate */
    for (size_t n : { 1u, 2u, 4u, 8u, 12u }) {
        char lbl[64];
        std::snprintf(lbl, sizeof(lbl), "multi %s %s n=%zu", bstr, mstr, n);
        test_roundtrip(band, oa, speech_ft, n, /*cmr=*/3, lbl);
    }
}

static void test_cmr_values(AmrBand band, bool oa)
{
    for (uint8_t c = 0; c <= 15; ++c) {
        char lbl[64];
        std::snprintf(lbl, sizeof(lbl), "cmr=%u %s %s", c, band == AmrBand::NB ? "NB" : "WB", oa ? "OA" : "BE");
        test_roundtrip(band, oa, /*ft=*/7, /*nframes=*/1, c, lbl);
    }
}

static void test_no_data(AmrBand band, bool oa)
{
    /* FT=15 NO_DATA should pack with zero speech bits. Roundtrip must
     * preserve FT and produce zero speech body. */
    AmrPacketizer p(band, oa);
    AmrFrame      in{};
    in.ft           = 15;
    in.q            = 1;
    uint8_t out[64] = {};
    int     plen    = p.pack(&in, 1, /*cmr=*/0, out, sizeof(out));
    EXPECT_TRUE(plen > 0);
    AmrFrame got{};
    uint8_t  cmr;
    int      gn = p.unpack(out, static_cast<size_t>(plen), &got, 1, &cmr);
    EXPECT_EQ(gn, 1);
    EXPECT_EQ(static_cast<int>(got.ft), 15);
}

static void test_speech_lost(AmrBand band, bool oa)
{
    AmrPacketizer p(band, oa);
    AmrFrame      in{};
    in.ft           = 14;
    in.q            = 0;
    uint8_t out[64] = {};
    int     plen    = p.pack(&in, 1, 15, out, sizeof(out));
    EXPECT_TRUE(plen > 0);
    AmrFrame got{};
    uint8_t  cmr;
    int      gn = p.unpack(out, static_cast<size_t>(plen), &got, 1, &cmr);
    EXPECT_EQ(gn, 1);
    EXPECT_EQ(static_cast<int>(got.ft), 14);
}

/* Minimum expected wire sizes (sanity, not bit-exact to a captured vector,
 * but enough to catch gross framing regressions). */
TEST(AmrPacketizer, SizeBounds)
{
    { /* NB OA, 1 frame MR122 (FT=7, 244 bits -> 31 bytes). Total = CMR(1)+ToC(1)+body(31) = 33. */
        AmrPacketizer p(AmrBand::NB, true);
        AmrFrame      f{};
        f.ft            = 7;
        f.q             = 1;
        uint8_t out[64] = {};
        int     n       = p.pack(&f, 1, 7, out, sizeof(out));
        EXPECT_EQ(n, 33);
    }
    { /* NB BE, 1 frame MR122: CMR(4) + ToC(6) + 244 = 254 bits -> 32 bytes */
        AmrPacketizer p(AmrBand::NB, false);
        AmrFrame      f{};
        f.ft            = 7;
        f.q             = 1;
        uint8_t out[64] = {};
        int     n       = p.pack(&f, 1, 7, out, sizeof(out));
        EXPECT_EQ(n, 32);
    }
    { /* WB OA, 1 frame mode 8 (477 bits -> 60 bytes). Total = 1+1+60 = 62. */
        AmrPacketizer p(AmrBand::WB, true);
        AmrFrame      f{};
        f.ft             = 8;
        f.q              = 1;
        uint8_t out[128] = {};
        int     n        = p.pack(&f, 1, 7, out, sizeof(out));
        EXPECT_EQ(n, 62);
    }
}

TEST(AmrPacketizer, AllFtsSingleNbTrue)
{
    test_all_fts_single(AmrBand::NB, true);
}

TEST(AmrPacketizer, AllFtsSingleNbFalse)
{
    test_all_fts_single(AmrBand::NB, false);
}

TEST(AmrPacketizer, AllFtsSingleWbTrue)
{
    test_all_fts_single(AmrBand::WB, true);
}

TEST(AmrPacketizer, AllFtsSingleWbFalse)
{
    test_all_fts_single(AmrBand::WB, false);
}

TEST(AmrPacketizer, MultiframeNbTrue)
{
    test_multiframe(AmrBand::NB, true);
}

TEST(AmrPacketizer, MultiframeNbFalse)
{
    test_multiframe(AmrBand::NB, false);
}

TEST(AmrPacketizer, MultiframeWbTrue)
{
    test_multiframe(AmrBand::WB, true);
}

TEST(AmrPacketizer, MultiframeWbFalse)
{
    test_multiframe(AmrBand::WB, false);
}

TEST(AmrPacketizer, CmrValuesNbTrue)
{
    test_cmr_values(AmrBand::NB, true);
}

TEST(AmrPacketizer, CmrValuesNbFalse)
{
    test_cmr_values(AmrBand::NB, false);
}

TEST(AmrPacketizer, CmrValuesWbTrue)
{
    test_cmr_values(AmrBand::WB, true);
}

TEST(AmrPacketizer, CmrValuesWbFalse)
{
    test_cmr_values(AmrBand::WB, false);
}

TEST(AmrPacketizer, NoDataNbTrue)
{
    test_no_data(AmrBand::NB, true);
}

TEST(AmrPacketizer, NoDataNbFalse)
{
    test_no_data(AmrBand::NB, false);
}

TEST(AmrPacketizer, NoDataWbTrue)
{
    test_no_data(AmrBand::WB, true);
}

TEST(AmrPacketizer, NoDataWbFalse)
{
    test_no_data(AmrBand::WB, false);
}

TEST(AmrPacketizer, SpeechLostNbTrue)
{
    test_speech_lost(AmrBand::NB, true);
}

TEST(AmrPacketizer, SpeechLostNbFalse)
{
    test_speech_lost(AmrBand::NB, false);
}

TEST(AmrPacketizer, SpeechLostWbTrue)
{
    test_speech_lost(AmrBand::WB, true);
}

TEST(AmrPacketizer, SpeechLostWbFalse)
{
    test_speech_lost(AmrBand::WB, false);
}

/*
 * test_payload.cpp - TS 26.445 A.2 payload format: every frame type in
 * Compact and Header-Full, every CMR code point, multi-frame packets,
 * collision padding, hf-only, the 56-bit special case, invalid payloads.
 * (Out of tree, every payload built was also unpacked by the depacketizer of
 * the 3GPP reference code, lib_dec/evs_rtp_payload.c, with the same frames.)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../EvsPayload.h"

#include <cstring>
#include <random>
#include <string>
#include <vector>

using namespace evs;

static std::mt19937 rng(26445);

static Frame make_frame(bool io, uint8_t ft, bool q = true)
{
    Frame f;
    f.amrwb_io = io;
    f.ft       = ft;
    f.qbit     = q;
    int b      = f.bits();
    f.data.resize((size_t)(b + 7) / 8);
    for (auto &x : f.data)
        x = (uint8_t)rng();
    if (b & 7)
        f.data.back() &= (uint8_t)(0xff00 >> (b & 7));
    if (!io && ft == 0)
        f.data[0] &= 0x7f; /* 2.8 kbit/s: d(0) is always 0 (A.2.1.3) */
    return f;
}

static bool same_frame(const Frame &a, const Frame &b)
{
    return a.amrwb_io == b.amrwb_io && a.ft == b.ft && a.qbit == b.qbit && a.data == b.data;
}

static void check_roundtrip(const std::vector<Frame> &frames, const Cmr *cmr, const PackOptions &po, Format want,
                            const char *what)
{
    uint8_t buf[4000];
    size_t  n = pack(frames, cmr, po, buf, sizeof(buf));
    EXPECT_TRUE(n > 0);
    if (!n)
        return;
    Packet      p;
    std::string err;
    bool        ok = parse(buf, n, po.hf_only, p, &err);
    EXPECT_TRUE(ok);
    if (!ok) {
        fprintf(stderr, "  %s: %s\n", what, err.c_str());
        return;
    }
    EXPECT_TRUE(p.format == want);
    EXPECT_EQ(p.frames.size(), frames.size());
    bool all = p.frames.size() == frames.size();
    for (size_t i = 0; all && i < frames.size(); i++)
        all = same_frame(p.frames[i], frames[i]);
    EXPECT_TRUE(all);
    if (!all)
        fprintf(stderr, "  %s: frames differ\n", what);
    if (want == Format::HeaderFull && !po.hf_only) {
        bool io_sid = frames.size() == 1 && frames[0].amrwb_io && frames[0].ft == FT_IO_SID;
        EXPECT_TRUE(!is_protected_size(n * 8) || (io_sid && n == 7));
    }
}

TEST(EvsPayload, Tables)
{
    EXPECT_EQ(frame_bits(false, 0), 56);
    EXPECT_EQ(frame_bits(false, 11), 2560);
    EXPECT_EQ(frame_bits(false, 12), 48);
    EXPECT_EQ(frame_bits(false, 13), -1);
    EXPECT_EQ(frame_bits(true, 0), 132);
    EXPECT_EQ(frame_bits(true, 8), 477);
    EXPECT_EQ(frame_bits(true, 9), 40);
    for (int ft = 10; ft <= 13; ft++)
        EXPECT_EQ(frame_bits(true, (uint8_t)ft), -1);
    EXPECT_EQ(frame_bits(true, 14), 0);
    EXPECT_EQ(frame_bits(false, 15), 0);
    /* Table A.1 */
    const int prot[] = { 48,  56,  136, 144, 160, 184, 192, 256, 264,  288,  320,
                         328, 368, 400, 464, 480, 488, 640, 960, 1280, 1920, 2560 };
    int       count  = 0;
    for (int b = 0; b <= 3000; b += 8)
        count += is_protected_size((size_t)b);
    EXPECT_EQ(count, 22);
    for (int b : prot)
        EXPECT_TRUE(is_protected_size((size_t)b));
}

TEST(EvsPayload, Cmr)
{
    int valid = 0;
    for (int b = 0x80; b <= 0xff; b++) {
        Cmr c = Cmr::from_byte((uint8_t)b);
        EXPECT_EQ(c.byte(), b);
        valid += c.valid();
    }
    /* Table A.3: NB 7 + IO 9 + WB 12 + SWB 9 + FB 7 + WB CA 8 + SWB CA 8 + NO_REQ */
    EXPECT_EQ(valid, 7 + 9 + 12 + 9 + 7 + 8 + 8 + 1);
    EXPECT_TRUE(Cmr::from_byte(0xff).is_no_req());
    EXPECT_EQ(Cmr::from_byte(0x00 | 0x80).bitrate(), 5900);  /* NB 5.9 */
    EXPECT_EQ(Cmr::from_byte(0x80 | 0x24).bitrate(), 13200); /* WB 13.2 */
    EXPECT_EQ(Cmr::from_byte(0x80 | 0x24).bw(), (int)BW_WB);
    EXPECT_EQ(Cmr::from_byte(0x80 | 0x3b).bitrate(), 128000); /* SWB 128 */
    EXPECT_TRUE(!Cmr::from_byte(0x80 | 0x32).valid());        /* SWB 8: not used */
    EXPECT_TRUE(!Cmr::from_byte(0x80 | 0x44).valid());        /* FB 13.2: not used */
    EXPECT_EQ(Cmr::from_byte(0x80 | 0x45).bitrate(), 16400);  /* FB 16.4 */
    EXPECT_EQ(Cmr::from_byte(0x80 | 0x18).io_mode(), 8);      /* IO 23.85 */
    EXPECT_TRUE(!Cmr::from_byte(0x80 | 0x19).valid());
    Cmr ca = Cmr::from_byte(0x80 | 0x67); /* SWB CA-H-O7 */
    EXPECT_TRUE(ca.is_channel_aware());
    EXPECT_EQ(ca.ca_offset(), 7);
    EXPECT_TRUE(ca.ca_hi());
    EXPECT_EQ(ca.bw(), (int)BW_SWB);
    EXPECT_EQ(ca.bitrate(), 13200);
    Cmr cal = Cmr::from_byte(0x80 | 0x50); /* WB CA-L-O2 */
    EXPECT_EQ(cal.ca_offset(), 2);
    EXPECT_TRUE(!cal.ca_hi());
    EXPECT_TRUE(Cmr::channel_aware(BW_SWB, 7, true) == ca);
    EXPECT_TRUE(Cmr::channel_aware(BW_WB, 2, false) == cal);
    EXPECT_TRUE(Cmr::channel_aware(BW_NB, 2, false).is_no_req());
    /* constructors agree with Table A.3 */
    EXPECT_EQ(Cmr::primary(13200, BW_SWB).byte(), 0x80 | 0x34);
    EXPECT_EQ(Cmr::primary(24400, BW_FB).byte(), 0x80 | 0x46);
    EXPECT_EQ(Cmr::primary(5900, BW_WB).byte(), 0x80 | 0x20);
    EXPECT_TRUE(Cmr::primary(8000, BW_SWB).is_no_req()); /* not allowed */
    EXPECT_TRUE(Cmr::primary(32000, BW_NB).is_no_req());
    EXPECT_EQ(Cmr::amrwb_io(2).byte(), 0x80 | 0x12);
    /* Table A.2 and the remapping of A.2.1.2.1 */
    const int c3_mode[7] = { 0, 1, 2, 4, 5, 7, 8 };
    for (int c3 = 0; c3 < 7; c3++) {
        EXPECT_EQ(Cmr::from_compact3((uint8_t)c3).io_mode(), c3_mode[c3]);
        EXPECT_EQ(Cmr::from_compact3((uint8_t)c3).compact3(), c3);
    }
    EXPECT_TRUE(Cmr::from_compact3(7).is_no_req());
    EXPECT_EQ(Cmr::amrwb_io(3).compact3(), 2); /* 14.25 -> 12.65 */
    EXPECT_EQ(Cmr::amrwb_io(6).compact3(), 4); /* 19.85 -> 18.25 */
    EXPECT_EQ(Cmr::primary(13200, BW_WB).compact3(), 7);
}

TEST(EvsPayload, Compact)
{
    PackOptions po;
    /* every EVS Primary frame type, alone: Compact (A.2.1.1) */
    for (int ft = 0; ft <= 12; ft++) {
        Frame f = make_frame(false, (uint8_t)ft);
        check_roundtrip({ f }, nullptr, po, Format::Compact, "compact primary");
        uint8_t buf[400];
        size_t  n = pack({ f }, nullptr, po, buf, sizeof(buf));
        EXPECT_EQ(n * 8, (size_t)f.bits());
        EXPECT_TRUE(memcmp(buf, f.data.data(), n) == 0); /* the coded bits, nothing else */
    }
    /* every AMR-WB IO speech mode with every 3-bit CMR (A.2.1.2) */
    for (int ft = 0; ft <= 8; ft++) {
        for (int c3 = 0; c3 <= 7; c3++) {
            Frame   f   = make_frame(true, (uint8_t)ft);
            Cmr     cmr = Cmr::from_compact3((uint8_t)c3);
            uint8_t buf[400];
            size_t  n = pack({ f }, &cmr, po, buf, sizeof(buf));
            EXPECT_TRUE(is_protected_size(n * 8));
            EXPECT_EQ((int)(buf[0] >> 5), c3);
            Packet p;
            EXPECT_TRUE(parse(buf, n, false, p));
            EXPECT_TRUE(p.format == Format::Compact);
            EXPECT_TRUE(p.cmr == cmr);
            EXPECT_EQ(p.has_cmr, c3 != 7);
            EXPECT_TRUE(p.frames.size() == 1 && same_frame(p.frames[0], f));
            check_roundtrip({ f }, &cmr, po, Format::Compact, "compact io");
        }
        /* bit placement: d(0) after d(K-1), d(1) right after the CMR */
        Frame f = make_frame(true, (uint8_t)ft);
        std::fill(f.data.begin(), f.data.end(), 0);
        f.data[0] = 0x80; /* d(0) = 1 */
        uint8_t buf[400];
        size_t  n   = pack({ f }, nullptr, po, buf, sizeof(buf));
        int     K   = f.bits();
        int     pos = 3 + K - 1;
        EXPECT_TRUE((buf[pos / 8] >> (7 - pos % 8)) & 1);
        int ones = 0;
        for (size_t i = 0; i < n; i++)
            ones += __builtin_popcount(buf[i]);
        EXPECT_EQ(ones, 3 + 1); /* CMR 111 + d(0) */
        f.data[0] = 0x40;       /* d(1) = 1 */
        n         = pack({ f }, nullptr, po, buf, sizeof(buf));
        EXPECT_EQ(buf[0], 0xe0 | 0x10);
        /* padding: 6.6 one bit, 8.85 four bits, others none */
        EXPECT_EQ(n * 8 - (size_t)(3 + K), (size_t)(ft == 0 ? 1 : ft == 1 ? 4 : 0));
    }
    /* 14.25 / 19.85 requests do not fit the 3-bit CMR: Header-Full (A.2.3.1) */
    for (int m : { 3, 6 }) {
        Frame f   = make_frame(true, 2);
        Cmr   cmr = Cmr::amrwb_io(m);
        check_roundtrip({ f }, &cmr, po, Format::HeaderFull, "io 14.25/19.85 request");
        uint8_t buf[400];
        size_t  n = pack({ f }, &cmr, po, buf, sizeof(buf));
        Packet  p;
        EXPECT_TRUE(parse(buf, n, false, p) && p.has_cmr && p.cmr == cmr);
    }
}

TEST(EvsPayload, HeaderFull)
{
    PackOptions po;
    /* a CMR with an EVS Primary frame: Header-Full, for every valid CMR */
    for (int b = 0x80; b <= 0xff; b++) {
        Cmr cmr = Cmr::from_byte((uint8_t)b);
        if (!cmr.valid() || cmr.is_no_req() || cmr.is_amrwb_io())
            continue;
        for (int ft : { 0, 1, 4, 6, 11, 12 }) {
            Frame f = make_frame(false, (uint8_t)ft);
            check_roundtrip({ f }, &cmr, po, Format::HeaderFull, "hf primary + cmr");
            uint8_t buf[400];
            size_t  n = pack({ f }, &cmr, po, buf, sizeof(buf));
            EXPECT_EQ(buf[0], b);
            EXPECT_EQ(buf[1], ft); /* ToC: H=0 F=0 mode 0 unused 0 FT */
            Packet p;
            EXPECT_TRUE(parse(buf, n, false, p) && p.has_cmr && p.cmr == cmr);
        }
    }
    /* AMR-WB IO frames in Header-Full always carry a CMR byte (A.2.2.1.1) */
    for (int ft = 0; ft <= 9; ft++) {
        for (bool q : { true, false }) {
            Frame       f = make_frame(true, (uint8_t)ft, q);
            PackOptions hf;
            hf.force_hf = true;
            check_roundtrip({ f }, nullptr, hf, Format::HeaderFull, "hf io");
            uint8_t buf[400];
            size_t  n = pack({ f }, nullptr, hf, buf, sizeof(buf));
            EXPECT_EQ(buf[0], 0xff); /* NO_REQ */
            EXPECT_EQ(buf[1], 0x20 | (q ? 0x10 : 0) | ft);
            (void)n;
        }
    }
    /* the AMR-WB IO SID has no Compact format: CMR + ToC + 40 bits = 56 bits (A.2.1.3) */
    {
        Frame   sid = make_frame(true, FT_IO_SID);
        uint8_t buf[64];
        size_t  n = pack({ sid }, nullptr, po, buf, sizeof(buf));
        EXPECT_EQ(n, (size_t)7);
        EXPECT_TRUE(buf[0] & 0x80);
        Packet p;
        EXPECT_TRUE(parse(buf, n, false, p) && p.format == Format::HeaderFull && p.frames.size() == 1 &&
                    same_frame(p.frames[0], sid));
        check_roundtrip({ sid }, nullptr, po, Format::HeaderFull, "io sid");
        /* the 2.8 kbit/s Compact frame of the same size starts with 0 */
        Frame f28 = make_frame(false, 0);
        n         = pack({ f28 }, nullptr, po, buf, sizeof(buf));
        EXPECT_EQ(n, (size_t)7);
        EXPECT_TRUE(!(buf[0] & 0x80));
        EXPECT_TRUE(parse(buf, n, false, p) && p.format == Format::Compact && same_frame(p.frames[0], f28));
    }
    /* multiple frames: all combinations of 2 frame types (incl. NO_DATA), and longer mixes */
    std::vector<std::pair<bool, uint8_t>> types;
    for (int ft = 0; ft <= 12; ft++)
        types.push_back({ false, (uint8_t)ft });
    for (int ft = 0; ft <= 9; ft++)
        types.push_back({ true, (uint8_t)ft });
    types.push_back({ false, FT_NO_DATA });
    types.push_back({ false, FT_SPEECH_LOST });
    types.push_back({ true, FT_NO_DATA });
    for (auto &a : types)
        for (auto &b : types) {
            std::vector<Frame> fr = { make_frame(a.first, a.second, rng() & 1),
                                      make_frame(b.first, b.second, rng() & 1) };
            for (auto &f : fr)
                if (!f.amrwb_io)
                    f.qbit = true;
            check_roundtrip(fr, nullptr, po, Format::HeaderFull, "hf 2 frames");
            Cmr cmr = Cmr::primary(24400, BW_SWB);
            check_roundtrip(fr, &cmr, po, Format::HeaderFull, "hf 2 frames + cmr");
            PackOptions ho;
            ho.hf_only = true;
            check_roundtrip(fr, nullptr, ho, Format::HeaderFull, "hf-only 2 frames");
        }
    for (int n = 3; n <= 12; n++) {
        for (int rep = 0; rep < 20; rep++) {
            std::vector<Frame> fr;
            for (int i = 0; i < n; i++) {
                auto &t = types[rng() % types.size()];
                fr.push_back(make_frame(t.first, t.second));
            }
            check_roundtrip(fr, nullptr, po, Format::HeaderFull, "hf n frames");
        }
    }
    /* a single NO_DATA frame (a packet sent only for its CMR) */
    {
        Frame nd;
        Cmr   cmr = Cmr::primary(9600, BW_WB);
        check_roundtrip({ nd }, &cmr, po, Format::HeaderFull, "no_data + cmr");
    }
}

TEST(EvsPayload, CollisionPadding)
{
    /* every single-frame Header-Full payload with and without CMR: no protected size */
    int padded = 0;
    for (int io = 0; io <= 1; io++)
        for (int ft = 0; ft <= (io ? 9 : 12); ft++)
            for (int with_cmr = 0; with_cmr <= 1; with_cmr++) {
                Frame       f = make_frame(io, (uint8_t)ft);
                PackOptions po;
                po.force_hf = true;
                po.cmr_byte = with_cmr;
                uint8_t buf[400];
                size_t  n    = pack({ f }, nullptr, po, buf, sizeof(buf));
                size_t  base = (size_t)(1 + (with_cmr || io) + (f.bits() + 7) / 8);
                padded += n > base;
                EXPECT_TRUE(!is_protected_size(n * 8) || (io && ft == 9 && n == 7));
                for (size_t i = base; i < n; i++)
                    EXPECT_EQ(buf[i], 0);
                PackOptions ho = po;
                ho.hf_only     = true;
                EXPECT_EQ(pack({ f }, nullptr, ho, buf, sizeof(buf)), base); /* hf-only: no padding */
            }
    EXPECT_TRUE(padded > 0);
    /* ToC + 48-bit SID = 56 bits would read as 2.8 Compact: padded to 64 */
    Frame       sid = make_frame(false, FT_PRIMARY_SID);
    PackOptions po;
    po.force_hf = true;
    uint8_t buf[64];
    EXPECT_EQ(pack({ sid }, nullptr, po, buf, sizeof(buf)), (size_t)8);
}

TEST(EvsPayload, Invalid)
{
    Packet  p;
    uint8_t b[16] = { 0 };
    EXPECT_TRUE(!parse(b, 0, false, p));
    b[0] = 0x0d; /* ToC primary FT 13: reserved */
    EXPECT_TRUE(!parse(b, 3, false, p));
    b[0] = 0x2a; /* ToC AMR-WB IO FT 10: reserved */
    EXPECT_TRUE(!parse(b, 3, false, p));
    b[0] = 0x40; /* F set, no next ToC */
    EXPECT_TRUE(!parse(b, 1, false, p));
    b[0] = 0xff;
    b[1] = 0x80; /* CMR then a second "CMR" where a ToC belongs */
    EXPECT_TRUE(!parse(b, 3, false, p));
    b[0] = 0x04; /* ToC 13.2 but only 2 bytes of data */
    EXPECT_TRUE(!parse(b, 3, false, p));
    /* hf-only reads a protected size as Header-Full */
    Frame       f = make_frame(false, 4);
    PackOptions ho;
    ho.hf_only = true;
    uint8_t buf[64];
    size_t  n = pack({ f }, nullptr, ho, buf, sizeof(buf));
    EXPECT_EQ(n, (size_t)34);
    EXPECT_TRUE(parse(buf, n, true, p) && p.format == Format::HeaderFull && same_frame(p.frames[0], f));
}

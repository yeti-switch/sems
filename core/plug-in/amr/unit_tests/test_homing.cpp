/*
 * test_homing.cpp
 *
 * Codec homing (3GPP TS 26.071 4.2, TS 26.073 coder.c / decoder.c) of the
 * AMR-NB wrapper around opencore-amrnb (AmrNbHoming.cpp), and through
 * AmrCodec.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../AmrCodec.h"
#include "../AmrNbHoming.h"

#include <opencore-amrnb/interf_enc.h>

#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace amr;


static std::vector<int16_t> speechlike(unsigned frames, unsigned spf, double rate, unsigned seed)
{
    std::vector<int16_t> pcm(spf * frames);
    unsigned             rng = seed * 2654435761u + 1;
    for (size_t i = 0; i < pcm.size(); ++i) {
        rng      = rng * 1103515245u + 12345u;
        double t = i / rate;
        double v = 9000 * std::sin(2 * M_PI * (210 + 30 * seed) * t) * (0.6 + 0.4 * std::sin(2 * M_PI * 4 * t)) +
                   ((rng >> 16) % 1001) - 500.0;
        pcm[i] = static_cast<int16_t>(v);
    }
    return pcm;
}

static const std::vector<int16_t> kEhf(160, 8);

/* the table (generated from 26.073) is what opencore encodes from its home state */
TEST(AmrHoming, DhfTable)
{
    for (int dtx = 0; dtx <= 1; ++dtx)
        for (unsigned m = 0; m < 8; ++m) {
            void   *e = Encoder_Interface_init(dtx);
            int16_t in[160];
            std::memcpy(in, kEhf.data(), sizeof in);
            uint8_t a[64], b[64];
            int     n = Encoder_Interface_Encode(e, static_cast<Mode>(m), in, a, 0);
            size_t  k = nb_dhf_frame(m, b);
            EXPECT_EQ(static_cast<size_t>(n), k);
            EXPECT_TRUE(std::memcmp(a, b, k) == 0);
            EXPECT_TRUE(nb_is_dhf(m, a + 1, false));
            EXPECT_TRUE(nb_is_dhf(m, a + 1, true));
            Encoder_Interface_exit(e);
        }
}

/* an EHF is encoded, then the encoder is reset: what follows is encoded as
 * by a fresh encoder */
TEST(AmrHoming, EncoderHoming)
{
    for (unsigned m : { 0u, 4u, 7u }) {
        NbEncoder h(true), fresh(true);
        auto      s1 = speechlike(30, 160, 8000, 1), s2 = speechlike(40, 160, 8000, 2);
        uint8_t   a[64], b[64];
        for (unsigned f = 0; f < 30; ++f)
            h.encode(m, &s1[f * 160], a);
        EXPECT_TRUE(!h.homed());
        int     n = h.encode(m, kEhf.data(), a); /* not homed: encoded normally */
        uint8_t dhf[64];
        size_t  k = nb_dhf_frame(m, dhf);
        EXPECT_TRUE(n > 0);
        EXPECT_TRUE(h.homed());
        EXPECT_EQ(h.homings(), 1u);
        n = h.encode(m, kEhf.data(), a); /* homed: the DHF */
        EXPECT_EQ(static_cast<size_t>(n), k);
        EXPECT_TRUE(std::memcmp(a, dhf, k) == 0);
        bool same = true;
        for (unsigned f = 0; f < 40; ++f) {
            int x = h.encode(m, &s2[f * 160], a), y = fresh.encode(m, &s2[f * 160], b);
            if (x != y || std::memcmp(a, b, static_cast<size_t>(x)) != 0)
                same = false;
        }
        EXPECT_TRUE(same);
        EXPECT_TRUE(!h.homed());
    }
}

TEST(AmrHoming, DecoderHoming)
{
    for (unsigned m : { 1u, 5u, 7u }) {
        NbEncoder                         enc(false);
        auto                              s1 = speechlike(30, 160, 8000, 3), s2 = speechlike(40, 160, 8000, 4);
        std::vector<std::vector<uint8_t>> f1, f2;
        uint8_t                           buf[64];
        for (unsigned f = 0; f < 30; ++f) {
            int n = enc.encode(m, &s1[f * 160], buf);
            f1.emplace_back(buf, buf + n);
        }
        NbEncoder enc2(false);
        for (unsigned f = 0; f < 40; ++f) {
            int n = enc2.encode(m, &s2[f * 160], buf);
            f2.emplace_back(buf, buf + n);
        }
        uint8_t dhf[64];
        nb_dhf_frame(m, dhf);
        int16_t out[160], ref[160];

        /* homed from the start: a DHF gives the EHF */
        NbDecoder d;
        EXPECT_TRUE(d.homed());
        d.decode(dhf, out);
        EXPECT_TRUE(std::memcmp(out, kEhf.data(), sizeof out) == 0);
        EXPECT_TRUE(d.homed());

        for (auto &f : f1)
            d.decode(f.data(), out);
        EXPECT_TRUE(!d.homed());
        d.decode(dhf, out); /* not homed: decoded, then reset */
        EXPECT_TRUE(std::memcmp(out, kEhf.data(), sizeof out) != 0);
        EXPECT_TRUE(d.homed());
        d.decode(dhf, out); /* homed again: EHF */
        EXPECT_TRUE(std::memcmp(out, kEhf.data(), sizeof out) == 0);
        NbDecoder fresh;
        bool      same = true;
        for (auto &f : f2) {
            d.decode(f.data(), out);
            fresh.decode(f.data(), ref);
            if (std::memcmp(out, ref, sizeof out) != 0)
                same = false;
        }
        EXPECT_TRUE(same);

        /* only the first subframe is compared while homed; the whole frame otherwise */
        uint8_t odd[64];
        size_t  k = nb_dhf_frame(m, odd);
        odd[k - 1] ^= 0x80; /* the last bits: not the first subframe's */
        EXPECT_TRUE(nb_is_dhf(m, odd + 1, true));
        EXPECT_TRUE(!nb_is_dhf(m, odd + 1, false));
        NbDecoder h;
        h.decode(odd, out);
        EXPECT_TRUE(std::memcmp(out, kEhf.data(), sizeof out) == 0);
        NbDecoder u;
        u.decode(f1[0].data(), out);
        u.decode(odd, out);
        EXPECT_TRUE(!u.homed());

        /* NO_DATA and SID frames are never homing frames */
        uint8_t nd[1] = { 15 << 3 };
        h.decode(nd, out);
        EXPECT_TRUE(!h.homed());
    }
}

/* through AmrCodec: EHF in, DHF on the wire, EHF out at the far end (DC
 * blocker off); with the blocker on the encoder never sees the EHF */
static void test_codec_end_to_end(AmrBand band)
{
    const size_t spf = samples_per_frame(band);
    for (bool block : { false, true }) {
        AmrCodecConfig cfg;
        cfg.dtx         = false;
        cfg.nb_dc_block = cfg.wb_dc_block = block;
        cfg.adapt.icm                     = false;
        AmrCodec            *tx           = AmrCodec::create(band, "", cfg);
        AmrCodec            *rx           = AmrCodec::create(band, "", cfg);
        auto                 s = speechlike(20, static_cast<unsigned>(spf), band == AmrBand::NB ? 8000 : 16000, 5);
        std::vector<int16_t> ehf(spf, 8), out(spf * 2);
        uint8_t              buf[256];
        for (unsigned f = 0; f < 20; ++f) {
            int l = tx->encode(buf, sizeof buf, &s[f * spf]);
            rx->decode(out.data(), out.size() * 2, buf, static_cast<size_t>(l));
        }
        unsigned ehf_out = 0;
        for (unsigned f = 0; f < 5; ++f) {
            int l = tx->encode(buf, sizeof buf, ehf.data());
            EXPECT_TRUE(l > 0);
            int d = rx->decode(out.data(), out.size() * 2, buf, static_cast<size_t>(l));
            EXPECT_EQ(d, static_cast<int>(spf * 2));
            bool all8 = true;
            for (size_t i = 0; i < spf; ++i)
                all8 = all8 && out[i] == 8;
            ehf_out += all8;
        }
        /* first EHF: encoded from a non-home state; then DHFs, which the
         * decoder answers with the EHF from the second one on */
        if (block)
            EXPECT_EQ(ehf_out, 0u);
        else
            EXPECT_TRUE(ehf_out >= 3);
        if (band == AmrBand::NB) {
            if (block)
                EXPECT_EQ(tx->encoder_homings(), 0u);
            else
                EXPECT_EQ(tx->encoder_homings(), 5u);
            if (!block)
                EXPECT_TRUE(rx->decoder_homings() >= 4);
        }
        delete tx;
        delete rx;
    }
}

TEST(AmrHoming, CodecEndToEndNb)
{
    test_codec_end_to_end(AmrBand::NB);
}

TEST(AmrHoming, CodecEndToEndWb)
{
    test_codec_end_to_end(AmrBand::WB);
}

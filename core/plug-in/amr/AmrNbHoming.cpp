/*
 * AmrNbHoming.cpp - TS 26.071 codec homing around opencore-amrnb
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "AmrNbHoming.h"
#include "AmrNbHomingTables.h"

#include <opencore-amrnb/interf_dec.h>
#include <opencore-amrnb/interf_enc.h>

#include <cstring>

namespace amr {

static const int16_t  kEhfSample = 0x0008; /* TS 26.071 4.2 (EHF_MASK) */
static const unsigned kNbFrame   = 160;

bool nb_is_ehf(const int16_t *pcm)
{
    for (unsigned i = 0; i < kNbFrame; ++i)
        if (pcm[i] != kEhfSample)
            return false;
    return true;
}

bool nb_is_dhf(unsigned mode, const uint8_t *bits, bool first_subframe_only)
{
    if (mode > 7)
        return false;
    const unsigned nbits  = kNbDhfBits[mode];
    const unsigned nbytes = (nbits + 7) / 8;
    for (unsigned i = 0; i < nbytes; ++i) {
        uint8_t mask;
        if (first_subframe_only) {
            mask = kNbDhfFirstSubframe[mode][i];
        } else {
            mask = 0xff;
            if (i == nbytes - 1 && (nbits & 7))
                mask = static_cast<uint8_t>(0xff << (8 - (nbits & 7)));
        }
        if ((bits[i] ^ kNbDhf[mode][i]) & mask)
            return false;
    }
    return true;
}

size_t nb_dhf_frame(unsigned mode, uint8_t *out)
{
    if (mode > 7)
        mode = 7;
    const size_t nbytes = (kNbDhfBits[mode] + 7) / 8;
    out[0]              = static_cast<uint8_t>((mode << 3) | 0x04);
    std::memcpy(out + 1, kNbDhf[mode], nbytes);
    return nbytes + 1;
}

/* ---------------------------------------------------------------- encoder */

NbEncoder::NbEncoder(bool dtx)
    : st_(::Encoder_Interface_init(dtx ? 1 : 0))
    , dtx_(dtx)
    , homed_(true)
    , homings_(0)
{
}

NbEncoder::~NbEncoder()
{
    if (st_)
        ::Encoder_Interface_exit(st_);
}

int NbEncoder::encode(unsigned mode, const int16_t *pcm, uint8_t *out)
{
    if (!st_ || mode > 7)
        return -1;
    const bool ehf = nb_is_ehf(pcm);
    if (ehf && homed_) {
        /* the EHF encodes to the DHF in the home state, and the encoder is
         * reset after it: no change */
        homings_++;
        return static_cast<int>(nb_dhf_frame(mode, out));
    }
    /* opencore's encoder writes into its (const) input buffer */
    int16_t in[kNbFrame];
    std::memcpy(in, pcm, sizeof in);
    int n  = ::Encoder_Interface_Encode(st_, static_cast<Mode>(mode), in, out, 0);
    homed_ = false;
    if (ehf) {
        /* reset after encoding the homing frame (coder.c:
         * Speech_Encode_Frame_reset, sid_sync_reset) */
        ::Encoder_Interface_exit(st_);
        st_    = ::Encoder_Interface_init(dtx_ ? 1 : 0);
        homed_ = true;
        homings_++;
        if (!st_)
            return -1;
    }
    return n;
}

/* ---------------------------------------------------------------- decoder */

NbDecoder::NbDecoder()
    : st_(::Decoder_Interface_init())
    , homed_(true)
    , decoded_since_reset_(false)
    , homings_(0)
{
}

NbDecoder::~NbDecoder()
{
    if (st_)
        ::Decoder_Interface_exit(st_);
}

void NbDecoder::decode(const uint8_t *in, int16_t *out, int bfi)
{
    if (!st_) {
        std::memset(out, 0, kNbFrame * sizeof(int16_t));
        return;
    }
    const unsigned ft     = (in[0] >> 3) & 0x0f;
    const bool     speech = ft <= 7;
    bool           reset  = false;
    /* homed: is this frame another homing frame (first subframe only)? */
    if (homed_ && speech)
        reset = nb_is_dhf(ft, in + 1, true);
    if (reset) {
        /* homed and a DHF: the EHF, without decoding */
        for (unsigned i = 0; i < kNbFrame; ++i)
            out[i] = kEhfSample;
    } else {
        ::Decoder_Interface_Decode(st_, in, out, bfi);
        decoded_since_reset_ = true;
        /* not homed: is this frame a homing frame (all of it)? */
        if (!homed_ && speech)
            reset = nb_is_dhf(ft, in + 1, false);
    }
    if (reset) {
        if (decoded_since_reset_) {
            ::Decoder_Interface_exit(st_);
            st_                  = ::Decoder_Interface_init();
            decoded_since_reset_ = false;
        }
        homings_++;
    }
    homed_ = reset;
}

} // namespace amr

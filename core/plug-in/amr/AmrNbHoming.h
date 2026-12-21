/*
 * AmrNbHoming.h
 *
 * Codec homing (3GPP TS 26.071 clause 4.2 / TS 26.073) around opencore-amrnb,
 * which has none:
 *
 *  - encoder: a frame of 160 samples of 0x0008 (the encoder homing frame, EHF)
 *    is encoded, then the encoder (speech encoder and SID synchronisation) is
 *    reset. In the home state the EHF encodes to the decoder homing frame
 *    (DHF) of the mode and the encoder stays home, so a run of EHFs costs no
 *    encoder call.
 *  - decoder: in the home state a frame whose first-subframe parameters equal
 *    the DHF's gives the EHF as output without decoding; otherwise the frame is
 *    decoded and, if it is a whole DHF, the decoder is reset afterwards. Like
 *    the reference decoder.c, only speech frame types are compared.
 *
 * Frames are in the RFC 4867 storage format (one header octet FT<<3 | Q<<2,
 * the class-sorted bits), what opencore's interface reads and writes.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include <cstddef>
#include <cstdint>

namespace amr {

/* the 160 samples are the encoder homing frame */
bool nb_is_ehf(const int16_t *pcm);
/* speech frame of mode `mode` (0..7, storage bits without the header octet)
 * equals the DHF: whole frame, or the first subframe's parameters only */
bool nb_is_dhf(unsigned mode, const uint8_t *bits, bool first_subframe_only);
/* the DHF of `mode` as one storage frame (header octet + bits); returns its size */
size_t nb_dhf_frame(unsigned mode, uint8_t *out);

class NbEncoder {
  public:
    explicit NbEncoder(bool dtx);
    ~NbEncoder();
    NbEncoder(const NbEncoder &)            = delete;
    NbEncoder &operator=(const NbEncoder &) = delete;
    bool       ok() const { return st_ != nullptr; }
    /* 160 samples (not modified) -> one storage frame; returns its size or < 0 */
    int      encode(unsigned mode, const int16_t *pcm, uint8_t *out);
    bool     homed() const { return homed_; }
    uint64_t homings() const { return homings_; }

  private:
    void    *st_;
    bool     dtx_;
    bool     homed_;
    uint64_t homings_;
};

class NbDecoder {
  public:
    NbDecoder();
    ~NbDecoder();
    NbDecoder(const NbDecoder &)            = delete;
    NbDecoder &operator=(const NbDecoder &) = delete;
    bool       ok() const { return st_ != nullptr; }
    /* one storage frame -> 160 samples; bfi as in opencore's interface */
    void     decode(const uint8_t *in, int16_t *out, int bfi = 0);
    bool     homed() const { return homed_; }
    uint64_t homings() const { return homings_; }

  private:
    void    *st_;
    bool     homed_;
    bool     decoded_since_reset_;
    uint64_t homings_;
};

} // namespace amr

/*
 * AmrPacketizer.h
 *
 * RTP payload (de)serialization for AMR-NB and AMR-WB per RFC 4867.
 * Supports both bandwidth-efficient (Section 4.3) and octet-aligned
 * (Section 4.4) framing, with multi-frame packets (F-bit chained ToC).
 *
 * A ToC/frame array is the canonical intermediate representation:
 *
 *   - pack()   accepts CMR + up to N AmrFrame entries, produces RTP payload.
 *   - unpack() reverses.
 *
 * Frame speech bits are stored in the AmrFrame::bits buffer in the format
 * delivered by opencore-amr's Decoder_Interface_Decode input / produced by
 * Encoder_Interface_Encode output (i.e. octets carrying the raw codec bits,
 * MSB first, padded to octet boundary on the final byte). This matches the
 * octet-aligned representation used on the wire, which keeps the packing
 * path trivial; BE mode does an extra bit-level repack.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "AmrFrameTypes.h"

#include <cstddef>
#include <cstdint>

namespace amr {

/* A single AMR frame as produced by the codec and carried in an RTP
 * packet. `bits` holds the codec output bytes (size == frame_bytes_oa(ft));
 * `ft` is the 4-bit frame type; `q` is the quality bit (1 = good). */
struct AmrFrame {
    uint8_t ft;       /* 0..15 */
    uint8_t q;        /* 0 or 1 */
    uint8_t bits[64]; /* room for the largest WB frame (461 bits -> 58 bytes) */
};

class AmrPacketizer {
  public:
    AmrPacketizer(AmrBand band, bool octet_aligned);

    void    set_octet_aligned(bool oa) { octet_aligned_ = oa; }
    bool    octet_aligned() const { return octet_aligned_; }
    AmrBand band() const { return band_; }

    /**
     * Serialize `nframes` frames + `cmr` into an RTP payload.
     * @param frames    Input frames in transmission order.
     * @param nframes   Count of frames (1..kMaxFramesPerPacket).
     * @param cmr       Codec Mode Request (0..15; 15 = "no preference").
     * @param out       Output buffer (must be large enough for worst case).
     * @param out_cap   Capacity of `out`.
     * @return          Bytes written to `out`, or -1 on error.
     */
    int pack(const AmrFrame *frames, size_t nframes, uint8_t cmr, uint8_t *out, size_t out_cap) const;

    /**
     * Parse an RTP payload into frames + CMR.
     * @param in        Input payload bytes.
     * @param in_size   Size of input.
     * @param out_frames  Output frame array (capacity = max_frames).
     * @param max_frames  Capacity of out_frames.
     * @param out_cmr   Receives the CMR field (0..15).
     * @return          Number of frames parsed, or -1 on error.
     */
    int unpack(const uint8_t *in, size_t in_size, AmrFrame *out_frames, size_t max_frames, uint8_t *out_cmr) const;

    /**
     * Strict check (unlike unpack): true if `in` is a well-formed payload in
     * the given framing - known frame types, zero reserved/padding bits,
     * exact length. A BE payload practically never passes as OA and vice
     * versa, which is what framing detection relies on.
     */
    static bool fits(AmrBand band, const uint8_t *in, size_t in_size, bool octet_aligned);

    /** Number of ToC entries (frames) of a payload, -1 if the ToC is cut off. */
    static int toc_count(const uint8_t *in, size_t in_size, bool octet_aligned);

  private:
    AmrBand band_;
    bool    octet_aligned_;

    /* Bit-level helpers for BE framing. */
    static void     put_bits(uint8_t *buf, size_t bit_offset, uint32_t value, size_t nbits);
    static uint32_t get_bits(const uint8_t *buf, size_t bit_offset, size_t nbits);

    int pack_oa(const AmrFrame *frames, size_t nframes, uint8_t cmr, uint8_t *out, size_t out_cap) const;
    int pack_be(const AmrFrame *frames, size_t nframes, uint8_t cmr, uint8_t *out, size_t out_cap) const;
    int unpack_oa(const uint8_t *in, size_t in_size, AmrFrame *out_frames, size_t max_frames, uint8_t *out_cmr) const;
    int unpack_be(const uint8_t *in, size_t in_size, AmrFrame *out_frames, size_t max_frames, uint8_t *out_cmr) const;
};

} // namespace amr

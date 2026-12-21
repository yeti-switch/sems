/*
 * AmrPacketizer.cpp
 *
 * RFC 4867 payload framing for AMR-NB / AMR-WB.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "AmrPacketizer.h"

#include <cstring>

namespace amr {

AmrPacketizer::AmrPacketizer(AmrBand band, bool octet_aligned)
    : band_(band)
    , octet_aligned_(octet_aligned)
{
}

/* ============================= bit helpers ============================= */

/* Write `nbits` LSBs of `value` into `buf` starting at `bit_offset` (MSB-first,
 * i.e. the first bit written is the most significant bit of the first target
 * byte). `buf` is assumed to be zeroed where we write (callers must zero the
 * output buffer before packing). nbits <= 24. */
void AmrPacketizer::put_bits(uint8_t *buf, size_t bit_offset, uint32_t value, size_t nbits)
{
    if (nbits == 0)
        return;
    value &= (nbits < 32 ? ((1u << nbits) - 1u) : 0xffffffffu);

    while (nbits > 0) {
        size_t   byte_idx    = bit_offset >> 3;
        size_t   in_byte     = bit_offset & 7; /* 0 = MSB */
        size_t   can_write   = 8 - in_byte;
        size_t   take        = nbits <= can_write ? nbits : can_write;
        size_t   shift_out   = nbits - take; /* top `take` bits of remaining */
        uint32_t chunk       = (value >> shift_out) & ((1u << take) - 1u);
        size_t   place_shift = can_write - take; /* position within dest byte */
        buf[byte_idx] |= static_cast<uint8_t>(chunk << place_shift);
        nbits -= take;
        bit_offset += take;
    }
}

/* Read `nbits` bits from `buf` starting at `bit_offset` (MSB-first). */
uint32_t AmrPacketizer::get_bits(const uint8_t *buf, size_t bit_offset, size_t nbits)
{
    uint32_t v = 0;
    while (nbits > 0) {
        size_t   byte_idx = bit_offset >> 3;
        size_t   in_byte  = bit_offset & 7;
        size_t   avail    = 8 - in_byte;
        size_t   take     = nbits <= avail ? nbits : avail;
        uint32_t chunk    = (buf[byte_idx] >> (avail - take)) & ((1u << take) - 1u);
        v                 = (v << take) | chunk;
        nbits -= take;
        bit_offset += take;
    }
    return v;
}

/* ============================= octet-aligned =========================== */

int AmrPacketizer::pack_oa(const AmrFrame *frames, size_t nframes, uint8_t cmr, uint8_t *out, size_t out_cap) const
{
    if (nframes == 0 || nframes > kMaxFramesPerPacket)
        return -1;

    /* OA layout:
     *   byte 0: CMR (4 MSB) | 4 bits reserved (0)
     *   ToC: one byte per frame, F(1) | FT(4) | Q(1) | R(2)
     *   speech: per-frame, each padded to octet boundary
     */
    size_t out_size = 1 + nframes; /* CMR + ToC entries */
    for (size_t i = 0; i < nframes; ++i) {
        out_size += frame_bytes_oa(band_, frames[i].ft);
    }
    if (out_size > out_cap)
        return -1;

    std::memset(out, 0, out_size);
    out[0] = static_cast<uint8_t>((cmr & 0x0f) << 4);

    /* ToC entries */
    for (size_t i = 0; i < nframes; ++i) {
        uint8_t f  = (i == nframes - 1) ? 0 : 1;
        uint8_t ft = frames[i].ft & 0x0f;
        uint8_t q  = frames[i].q & 0x01;
        out[1 + i] = static_cast<uint8_t>((f << 7) | (ft << 3) | (q << 2));
    }

    /* Speech payloads */
    size_t pos = 1 + nframes;
    for (size_t i = 0; i < nframes; ++i) {
        size_t len = frame_bytes_oa(band_, frames[i].ft);
        if (len > 0) {
            std::memcpy(out + pos, frames[i].bits, len);
            pos += len;
        }
    }
    return static_cast<int>(pos);
}

int AmrPacketizer::unpack_oa(const uint8_t *in, size_t in_size, AmrFrame *out_frames, size_t max_frames,
                             uint8_t *out_cmr) const
{
    if (in_size < 1)
        return -1;
    if (out_cmr)
        *out_cmr = static_cast<uint8_t>((in[0] >> 4) & 0x0f);

    size_t pos     = 1;
    size_t nframes = 0;
    bool   more    = true;

    while (more) {
        if (pos >= in_size)
            return -1;
        if (nframes >= max_frames)
            return -1;
        uint8_t t              = in[pos++];
        uint8_t f              = (t >> 7) & 0x01;
        uint8_t ft             = (t >> 3) & 0x0f;
        uint8_t q              = (t >> 2) & 0x01;
        out_frames[nframes].ft = ft;
        out_frames[nframes].q  = q;
        std::memset(out_frames[nframes].bits, 0, sizeof(out_frames[nframes].bits));
        nframes++;
        more = (f != 0);
    }

    /* Speech payloads */
    for (size_t i = 0; i < nframes; ++i) {
        size_t len = frame_bytes_oa(band_, out_frames[i].ft);
        if (len > 0) {
            if (pos + len > in_size) {
                /* Bad packet: truncate but mark quality=0 */
                size_t avail = pos < in_size ? in_size - pos : 0;
                std::memcpy(out_frames[i].bits, in + pos, avail);
                pos += avail;
                out_frames[i].q = 0;
            } else {
                std::memcpy(out_frames[i].bits, in + pos, len);
                pos += len;
            }
        }
    }
    return static_cast<int>(nframes);
}

/* ========================== bandwidth-efficient ======================== */

int AmrPacketizer::pack_be(const AmrFrame *frames, size_t nframes, uint8_t cmr, uint8_t *out, size_t out_cap) const
{
    if (nframes == 0 || nframes > kMaxFramesPerPacket)
        return -1;

    /* Compute total bit length:
     *   CMR (4)
     *   per frame: ToC (6) = F(1)+FT(4)+Q(1)
     *   per frame: speech bits (num_bits[ft])
     *   + padding to octet boundary
     */
    size_t total_bits = 4;
    for (size_t i = 0; i < nframes; ++i)
        total_bits += 6;
    for (size_t i = 0; i < nframes; ++i)
        total_bits += num_bits(band_, frames[i].ft);
    size_t out_size = (total_bits + 7) / 8;
    if (out_size > out_cap)
        return -1;

    std::memset(out, 0, out_size);
    size_t off = 0;

    put_bits(out, off, cmr & 0x0f, 4);
    off += 4;

    /* ToC entries (6 bits each) */
    for (size_t i = 0; i < nframes; ++i) {
        uint32_t f  = (i == nframes - 1) ? 0 : 1;
        uint32_t ft = frames[i].ft & 0x0f;
        uint32_t q  = frames[i].q & 0x01;
        uint32_t v  = (f << 5) | (ft << 1) | q;
        put_bits(out, off, v, 6);
        off += 6;
    }

    /* Speech bits */
    for (size_t i = 0; i < nframes; ++i) {
        size_t sbits   = num_bits(band_, frames[i].ft);
        size_t src_off = 0;
        while (src_off < sbits) {
            size_t chunk = sbits - src_off;
            if (chunk > 24)
                chunk = 24;
            /* Extract `chunk` bits from frames[i].bits starting at src_off */
            uint32_t v      = 0;
            size_t   b      = src_off;
            size_t   remain = chunk;
            while (remain > 0) {
                size_t   bi = b >> 3;
                size_t   ib = b & 7;
                size_t   av = 8 - ib;
                size_t   tk = remain <= av ? remain : av;
                uint32_t c  = (frames[i].bits[bi] >> (av - tk)) & ((1u << tk) - 1u);
                v           = (v << tk) | c;
                remain -= tk;
                b += tk;
            }
            put_bits(out, off, v, chunk);
            off += chunk;
            src_off += chunk;
        }
    }

    return static_cast<int>(out_size);
}

int AmrPacketizer::unpack_be(const uint8_t *in, size_t in_size, AmrFrame *out_frames, size_t max_frames,
                             uint8_t *out_cmr) const
{
    if (in_size < 1)
        return -1;
    size_t total_bits = in_size * 8;
    size_t off        = 0;

    uint8_t cmr = static_cast<uint8_t>(get_bits(in, off, 4));
    off += 4;
    if (out_cmr)
        *out_cmr = cmr;

    /* Parse ToC chain */
    size_t nframes       = 0;
    bool   more          = true;
    size_t toc_off_start = off;
    while (more) {
        if (off + 6 > total_bits)
            return -1;
        if (nframes >= max_frames)
            return -1;
        uint32_t v = get_bits(in, off, 6);
        off += 6;
        uint8_t f              = (v >> 5) & 0x01;
        uint8_t ft             = (v >> 1) & 0x0f;
        uint8_t q              = v & 0x01;
        out_frames[nframes].ft = ft;
        out_frames[nframes].q  = q;
        std::memset(out_frames[nframes].bits, 0, sizeof(out_frames[nframes].bits));
        nframes++;
        more = (f != 0);
    }
    (void)toc_off_start;

    /* Speech bits */
    for (size_t i = 0; i < nframes; ++i) {
        size_t sbits   = num_bits(band_, out_frames[i].ft);
        size_t dst_off = 0;
        /* Zero the destination byte buffer beyond last bit. Target buffer
         * already memset. */
        while (dst_off < sbits) {
            size_t chunk = sbits - dst_off;
            if (chunk > 24)
                chunk = 24;
            if (off + chunk > total_bits) {
                /* Truncated; mark Q=0 */
                out_frames[i].q = 0;
                break;
            }
            uint32_t v = get_bits(in, off, chunk);
            off += chunk;
            /* Write `chunk` bits starting at dst_off into out_frames[i].bits */
            size_t rem = chunk;
            size_t b   = dst_off;
            while (rem > 0) {
                size_t   bi        = b >> 3;
                size_t   ib        = b & 7;
                size_t   av        = 8 - ib;
                size_t   tk        = rem <= av ? rem : av;
                size_t   shift_out = rem - tk;
                uint32_t piece     = (v >> shift_out) & ((1u << tk) - 1u);
                out_frames[i].bits[bi] |= static_cast<uint8_t>(piece << (av - tk));
                rem -= tk;
                b += tk;
            }
            dst_off += chunk;
        }
    }
    return static_cast<int>(nframes);
}

/* ============================ strict check ============================= */

static bool known_ft(AmrBand band, uint8_t ft)
{
    return is_valid_ft(band, ft);
}

bool AmrPacketizer::fits(AmrBand band, const uint8_t *in, size_t in_size, bool octet_aligned)
{
    if (!in || in_size < 2)
        return false;
    size_t nframes = 0, speech = 0;
    if (octet_aligned) {
        if (in[0] & 0x0f)
            return false;
        size_t pos = 1;
        for (bool more = true; more; ++nframes) {
            if (pos >= in_size || nframes >= kMaxFramesPerPacket)
                return false;
            uint8_t t  = in[pos++];
            uint8_t ft = (t >> 3) & 0x0f;
            if ((t & 0x03) || !known_ft(band, ft))
                return false;
            speech += frame_bytes_oa(band, ft);
            more = (t & 0x80) != 0;
        }
        return pos + speech == in_size;
    }
    size_t total = in_size * 8, off = 4;
    for (bool more = true; more; ++nframes) {
        if (off + 6 > total || nframes >= kMaxFramesPerPacket)
            return false;
        uint32_t v = get_bits(in, off, 6);
        off += 6;
        uint8_t ft = static_cast<uint8_t>((v >> 1) & 0x0f);
        if (!known_ft(band, ft))
            return false;
        speech += num_bits(band, ft);
        more = (v & 0x20) != 0;
    }
    size_t used = off + speech;
    if (used > total || total - used >= 8)
        return false;
    return used == total || get_bits(in, used, total - used) == 0;
}

int AmrPacketizer::toc_count(const uint8_t *in, size_t in_size, bool octet_aligned)
{
    if (!in || in_size < 1)
        return -1;
    size_t n = 0;
    if (octet_aligned) {
        for (size_t pos = 1;; ++pos) {
            if (pos >= in_size || n >= kMaxFramesPerPacket)
                return -1;
            ++n;
            if (!(in[pos] & 0x80))
                return static_cast<int>(n);
        }
    }
    size_t total = in_size * 8;
    for (size_t off = 4;; off += 6) {
        if (off + 6 > total || n >= kMaxFramesPerPacket)
            return -1;
        ++n;
        if (!(get_bits(in, off, 6) & 0x20))
            return static_cast<int>(n);
    }
}

/* =============================== dispatch ============================== */

int AmrPacketizer::pack(const AmrFrame *frames, size_t nframes, uint8_t cmr, uint8_t *out, size_t out_cap) const
{
    return octet_aligned_ ? pack_oa(frames, nframes, cmr, out, out_cap) : pack_be(frames, nframes, cmr, out, out_cap);
}

int AmrPacketizer::unpack(const uint8_t *in, size_t in_size, AmrFrame *out_frames, size_t max_frames,
                          uint8_t *out_cmr) const
{
    return octet_aligned_ ? unpack_oa(in, in_size, out_frames, max_frames, out_cmr)
                          : unpack_be(in, in_size, out_frames, max_frames, out_cmr);
}

} // namespace amr

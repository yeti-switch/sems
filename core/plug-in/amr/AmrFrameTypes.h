/*
 * AmrFrameTypes.h
 *
 * Frame-type metadata and bit-count tables for AMR-NB and AMR-WB
 * speech frames per 3GPP TS 26.101 (NB) and 3GPP TS 26.201 (WB).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include <cstddef>
#include <cstdint>

namespace amr {

enum class AmrBand {
    NB, // AMR-NB, 8 kHz
    WB  // AMR-WB, 16 kHz
};

/* AMR-NB frame types (3GPP TS 26.101 Table 1a).
 * FT 0-7: speech @ MR475..MR1220
 * FT 8  : AMR SID (comfort noise)
 * FT 9-14: reserved (GSM-EFR SID / TDMA-EFR SID / PDC-EFR SID etc.)
 * FT 14  : speech lost
 * FT 15  : no data
 */
constexpr int kNbNumBits[16] = {
    /* MR475  */ 95,
    /* MR515  */ 103,
    /* MR590  */ 118,
    /* MR670  */ 134,
    /* MR740  */ 148,
    /* MR795  */ 159,
    /* MR1020 */ 204,
    /* MR1220 */ 244,
    /* AMR SID */ 39,
    /* GSM-EFR SID */ 43,
    /* TDMA-EFR SID */ 38,
    /* PDC-EFR SID */ 37,
    /* reserved */ 0,
    /* reserved */ 0,
    /* speech lost */ 0,
    /* no data */ 0,
};

/* AMR-WB frame types (3GPP TS 26.201 Table 1a).
 * FT 0-8: speech @ 6.60..23.85 kbit/s
 * FT 9  : AMR-WB SID
 * FT 10-13: reserved
 * FT 14  : speech lost
 * FT 15  : no data
 */
constexpr int kWbNumBits[16] = {
    /* 6.60  */ 132,
    /* 8.85  */ 177,
    /* 12.65 */ 253,
    /* 14.25 */ 285,
    /* 15.85 */ 317,
    /* 18.25 */ 365,
    /* 19.85 */ 397,
    /* 23.05 */ 461,
    /* 23.85 */ 477,
    /* AMR-WB SID */ 40,
    /* reserved */ 0,
    /* reserved */ 0,
    /* reserved */ 0,
    /* reserved */ 0,
    /* speech lost */ 0,
    /* no data */ 0,
};

/* Frame-type helpers. Speech frames are FT 0-7 (NB) or FT 0-8 (WB).
 * SID is FT 8 for NB, FT 9 for WB. */

inline int num_bits(AmrBand band, uint8_t ft)
{
    if (ft > 15)
        return 0;
    return band == AmrBand::NB ? kNbNumBits[ft] : kWbNumBits[ft];
}

/* Octet-aligned per-frame size = (num_bits + 7) / 8.
 * Bandwidth-efficient per-frame size is the raw bit count. */
inline size_t frame_bytes_oa(AmrBand band, uint8_t ft)
{
    return (num_bits(band, ft) + 7) / 8;
}

inline bool is_speech(AmrBand band, uint8_t ft)
{
    if (band == AmrBand::NB)
        return ft <= 7;
    return ft <= 8;
}

inline bool is_sid(AmrBand band, uint8_t ft)
{
    return band == AmrBand::NB ? ft == 8 : ft == 9;
}

inline bool is_no_data(uint8_t ft)
{
    return ft == 15;
}

inline bool is_speech_lost(uint8_t ft)
{
    return ft == 14;
}

/* Valid FT values produce PCM output when decoded (others -> PLC/silence).
 * For NB: 0-8 (speech+SID). For WB: 0-9. */
inline bool is_decodable(AmrBand band, uint8_t ft)
{
    return band == AmrBand::NB ? ft <= 8 : ft <= 9;
}

/* RFC 4867 4.3.2: a ToC entry with FT 9-14 (AMR) or 10-13 (AMR-WB) means
 * the whole packet SHOULD be discarded. */
inline bool is_discard_ft(AmrBand band, uint8_t ft)
{
    return band == AmrBand::NB ? (ft >= 9 && ft <= 14) : (ft >= 10 && ft <= 13);
}

/* Frame types a well-formed payload of this band can carry. */
inline bool is_valid_ft(AmrBand band, uint8_t ft)
{
    return !is_discard_ft(band, ft) && ft <= 15;
}

/* PCM samples per frame */
constexpr size_t kSamplesPerFrameNb = 160; /* 20 ms @ 8 kHz */
constexpr size_t kSamplesPerFrameWb = 320; /* 20 ms @ 16 kHz */

inline size_t samples_per_frame(AmrBand band)
{
    return band == AmrBand::NB ? kSamplesPerFrameNb : kSamplesPerFrameWb;
}

/* Maximum frames per RTP packet we'll accept / emit. IR.92 allows up to
 * maxptime=240 = 12 frames. 50 is a comfortable ceiling. */
constexpr size_t kMaxFramesPerPacket = 50;

} // namespace amr

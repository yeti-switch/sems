/*
 * EvsPayload.h - the EVS RTP payload format, 3GPP TS 26.445 Annex A.2:
 * Compact (A.2.1) and Header-Full (A.2.2) formats, ToC and CMR bytes,
 * multiple frames per packet, EVS Primary and EVS AMR-WB IO frames, the
 * protected sizes and size collision avoidance (A.2.1, A.2.2.1.4.2) and the
 * format handling rules (A.2.3).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace evs {

/* frame type index values (low 4 bits of the ToC FT field), Tables A.4/A.5 */
enum : uint8_t {
    FT_PRIMARY_2800   = 0,
    FT_PRIMARY_128000 = 11,
    FT_PRIMARY_SID    = 12,
    FT_IO_6600        = 0,
    FT_IO_23850       = 8,
    FT_IO_SID         = 9,
    FT_SPEECH_LOST    = 14,
    FT_NO_DATA        = 15
};

/* audio bandwidth */
enum Bw : int { BW_NB = 0, BW_WB = 1, BW_SWB = 2, BW_FB = 3 };

/* One coded 20 ms frame. AMR-WB IO bits are in IF1 order d(0)..d(K-1);
 * an AMR-WB IO SID is 35 bits + STI + CMI (40 bits). */
struct Frame {
    bool                 amrwb_io = false;
    uint8_t              ft       = FT_NO_DATA;
    bool                 qbit     = true; /* AMR-WB IO only: 0 = severely damaged */
    std::vector<uint8_t> data;            /* (bits + 7) / 8 bytes */

    int  bits() const;      /* coded bits of ft (0 for NO_DATA, SPEECH_LOST; -1 reserved) */
    bool is_speech() const; /* an active (non-SID) frame */
    bool is_sid() const;
    bool is_no_data() const { return ft == FT_NO_DATA || ft == FT_SPEECH_LOST; }
};

int     frame_bits(bool amrwb_io, uint8_t ft);
int32_t frame_bitrate(bool amrwb_io, uint8_t ft); /* bit/s; SID 2400/1750; 0 NO_DATA */

/* The CMR byte (A.2.2.1.1, Table A.3): H=1, T (3 bits), D (4 bits). */
struct Cmr {
    uint8_t t = 7, d = 15; /* NO_REQ */

    static Cmr no_req() { return Cmr(); }
    static Cmr from_byte(uint8_t b)
    {
        Cmr c;
        c.t = (b >> 4) & 7;
        c.d = b & 15;
        return c;
    }
    uint8_t byte() const { return (uint8_t)(0x80 | (t & 7) << 4 | (d & 15)); }

    bool is_no_req() const { return t == 7 && d == 15; }
    bool is_reserved() const { return t == 7 && d != 15; }
    bool is_amrwb_io() const { return t == 1; }
    bool is_channel_aware() const { return t == 5 || t == 6; }
    bool valid() const; /* a code point Table A.3 defines (NO_REQ included) */

    /* the request: EVS Primary bit rate in bit/s (5900 = SC-VBR) and bandwidth,
     * or an AMR-WB IO mode; channel-aware: bandwidth WB/SWB at 13.2 with
     * ca_offset (2,3,5,7) and ca_hi (FEC indicator HI) */
    int32_t bitrate() const;   /* -1 if none */
    int     bw() const;        /* BW_*, -1 for AMR-WB IO / NO_REQ */
    int     io_mode() const;   /* 0..8, -1 if not an AMR-WB IO request */
    int     ca_offset() const; /* 0 if not channel-aware */
    bool    ca_hi() const;

    static Cmr primary(int32_t bitrate, int bw); /* NO_REQ if not in Table A.3 */
    static Cmr amrwb_io(int mode);
    static Cmr channel_aware(int bw, int offset, bool hi);

    /* the 3-bit CMR of the Compact AMR-WB IO format (Table A.2): 0..6, 7 = none */
    static Cmr from_compact3(uint8_t c3);
    uint8_t    compact3() const; /* AMR-WB IO request mapped to Table A.2 (14.25 ->
                                    12.65, 19.85 -> 18.25, A.2.1.2.1); 7 otherwise */

    std::string str() const;
    bool        operator==(const Cmr &o) const { return t == o.t && d == o.d; }
    bool        operator!=(const Cmr &o) const { return !(*this == o); }
};

enum class Format { Compact, HeaderFull };

struct Packet {
    Format             format  = Format::Compact;
    bool               has_cmr = false; /* HF: CMR byte present; Compact IO: 3-bit CMR != none */
    Cmr                cmr;
    std::vector<Frame> frames;
};

/* Parses one RTP payload. hf_only: the session's hf-only=1 (A.2.3.2: sizes are
 * not looked at, everything is Header-Full). Returns false (and err) if the
 * payload is not a valid EVS payload. */
bool parse(const uint8_t *p, size_t len, bool hf_only, Packet &out, std::string *err = nullptr);

/* Is this a protected (Compact) payload size in bits (Table A.1)? */
bool is_protected_size(size_t bits);

struct PackOptions {
    bool hf_only  = false; /* hf-only=1: Header-Full, no collision padding */
    bool force_hf = false; /* Header-Full even where Compact may be used */
    bool cmr_byte = false; /* a CMR is to be sent (cmr in Packet, or NO_REQ if cmr=1) */
};

/* Builds the payload for frames (one frame-block each; mono) and an optional CMR
 * following A.2.3: Compact for one EVS Primary frame without CMR or one AMR-WB
 * IO frame (3-bit CMR) when allowed, Header-Full otherwise, with zero padding
 * against the protected sizes unless hf-only. An AMR-WB IO CMR for 14.25 or
 * 19.85 goes in a CMR byte (A.2.3.1 exception). Returns the payload size or 0. */
size_t pack(const std::vector<Frame> &frames, const Cmr *cmr, const PackOptions &opt, uint8_t *out, size_t cap);

} // namespace evs

/*
 * EvsAmrwbRelay.h - EVS AMR-WB IO <-> AMR-WB (RFC 4867) without decoding.
 *
 * EVS AMR-WB IO frames are AMR-WB frames: the same coded bits in the same
 * order (TS 26.445 A.2.1.2.2, A.2.2.1.3: "as RFC 4867 octet-aligned"; the SID
 * of Figure A.6 is AMR-WB's of TS 26.201). A stream can be relayed between an
 * EVS leg in AMR-WB IO mode and an AMR-WB leg by repacking each RTP payload
 * (TS 26.445 A.2.1.2.1 NOTE, A.2.4; TS 26.114 interworking): frames, Q bits,
 * NO_DATA and SPEECH_LOST, and the codec mode request (RFC 4867 CMR 0-8 / 15 <->
 * EVS 3-bit CMR or CMR byte T=001 / none, NO_REQ).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "EvsFmtp.h"
#include "EvsPayload.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace evs {

/* RFC 4867 AMR-WB payload (single channel, no interleaving, no CRC) */
struct AmrwbFrame {
    uint8_t              ft = 15; /* 0-8 speech, 9 SID, 14 SPEECH_LOST, 15 NO_DATA */
    bool                 q  = true;
    std::vector<uint8_t> data; /* (bits + 7) / 8 bytes, d(0) first */
};

struct AmrwbPacket {
    uint8_t                 cmr = 15; /* 0-8, 15 = no request */
    std::vector<AmrwbFrame> frames;
};

int  amrwb_frame_bits(uint8_t ft); /* -1 for a reserved frame type */
bool amrwb_parse(const uint8_t *p, size_t len, bool octet_aligned, AmrwbPacket &out);
/* returns the payload size, 0 if it does not fit */
size_t amrwb_pack(const AmrwbPacket &pkt, bool octet_aligned, uint8_t *out, size_t cap);

/* The AMR-WB SDP parameters the conversion cares about (RFC 4867 8.1) */
struct AmrwbFmtp {
    bool             octet_align = false;
    uint16_t         mode_set    = 0x1ff;
    bool             unsupported = false; /* crc, robust-sorting, interleaving, channels > 1 */
    static AmrwbFmtp parse(const std::string &s);
};

struct RelayStats {
    unsigned long packets = 0, frames = 0, dropped_packets = 0, lost_frames = 0, cmr = 0;
};

class AmrwbRelay {
  public:
    /* nullptr: no conversion between these (transcode) */
    static AmrwbRelay *open(const std::string &src_name, int src_rate, const std::string &src_fmtp,
                            const std::string &dst_name, int dst_rate, const std::string &dst_fmtp,
                            std::string *why = nullptr);

    /* returns the new payload length; 0: drop the packet */
    int convert(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len, bool &marker);

    bool              to_evs() const { return to_evs_; }
    const RelayStats &stats() const { return st_; }
    std::string       describe() const;

  private:
    bool       to_evs_       = true;  /* AMR-WB -> EVS; else EVS -> AMR-WB */
    bool       amr_oa_       = false; /* the AMR-WB leg's octet-align */
    bool       evs_hf_only_  = false;
    bool       evs_cmr_each_ = false; /* cmr=1 on the EVS leg */
    RelayStats st_;
};

} // namespace evs

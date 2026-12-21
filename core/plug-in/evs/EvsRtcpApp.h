/*
 * EvsRtcpApp.h - codec control requests of 3GPP TS 26.114 10.2.1: the
 * application-dependent data of an RTCP APP packet (subtype 0, name "3GM7").
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include <cstddef>
#include <cstdint>

namespace evs {

/* request IDs (TS 26.114 Figures 10.2a-10.6f) */
enum {
    APP_PADDING = 0, /* 1 octet */
    APP_REQ_RED = 1, /* 2 octets: 12-bit mask of earlier payload chunks to repeat */
    APP_REQ_AGG = 2, /* 1 octet: frames per packet - 1 */
    APP_CMR     = 3, /* 1 octet: AMR / AMR-WB / EVS AMR-WB IO codec mode request */
    APP_EPRR    = 4, /* 1 octet: EVS Primary rate (Table 10.1a index) */
    APP_EBWR    = 5, /* 1 octet: EVS bandwidths NB, WB, SWB, FB (b0..b3) */
    APP_EPRED   = 6, /* 1 octet: EVS channel-aware (Table 10.1b) */
    APP_EP2I    = 7, /* 2 octets: to AMR-WB IO: 9-bit mode-set, period, neighbor, R */
    APP_EI2P    = 8, /* 1 octet: to EVS Primary */
};

/* -1: not in the packet */
struct AppRequests {
    int  red_mask     = -1;
    int  agg_frames   = -1; /* 1..4 */
    int  cmr          = -1; /* 0..15 */
    int  eprr_rate    = -1; /* bit/s */
    int  ebwr_mask    = -1; /* bit 0 NB .. bit 3 FB */
    int  epred_offset = -1, epred_hi = -1;
    int  ep2i_modes = -1; /* bit i: AMR-WB mode i */
    bool ei2p       = false;
    bool any() const
    {
        return red_mask >= 0 || agg_frames >= 0 || cmr >= 0 || eprr_rate >= 0 || ebwr_mask >= 0 || epred_offset >= 0 ||
               ep2i_modes >= 0 || ei2p;
    }
};

/* the data after the name "3GM7"; stops at an ID of unknown length (false if
 * nothing could be read) */
bool app_parse(const uint8_t *d, size_t len, AppRequests &out);
/* the requests, zero-padded to 32 bits (pad) or not; only the IDs set in
 * `accept` (bit i: ID i); 0 if none or it does not fit */
size_t app_pack(const AppRequests &r, uint8_t *out, size_t cap, unsigned accept = 0xffff, bool pad = true);

/* the IDs a=3gpp_mtsi_app_adapt names (TS 26.114 10.2.3: "RedReq,AmrCmr,..."), bit i: ID i */
unsigned app_accepted(const char *names);

} // namespace evs

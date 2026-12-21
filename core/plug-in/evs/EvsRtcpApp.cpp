/*
 * EvsRtcpApp.cpp - TS 26.114 10.2.1 codec control requests
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "EvsRtcpApp.h"
#include "EvsFmtp.h"

#include <string>

namespace evs {

static const int kOffsets[4] = { 2, 3, 5, 7 };

bool app_parse(const uint8_t *d, size_t len, AppRequests &out)
{
    out      = AppRequests();
    bool any = false;
    for (size_t i = 0; i < len;) {
        int id = d[i] >> 4, data = d[i] & 15;
        switch (id) {
        case APP_PADDING: i++; continue;
        case APP_REQ_RED:
            if (i + 2 > len)
                return any;
            out.red_mask = data << 8 | d[i + 1];
            i += 2;
            break;
        case APP_REQ_AGG:
            if (data <= 3)
                out.agg_frames = data + 1;
            i++;
            break;
        case APP_CMR:
            out.cmr = data;
            i++;
            break;
        case APP_EPRR:
            if (data <= 11)
                out.eprr_rate = kPrimaryRates[data];
            i++;
            break;
        case APP_EBWR:
            /* b0 (NB) is bit 4 of the octet, b3 (FB) bit 7: the DATA field MSB first */
            out.ebwr_mask = (data >> 3 & 1) | (data >> 1 & 2) | (data << 1 & 4) | (data << 3 & 8);
            i++;
            break;
        case APP_EPRED:
            if (data <= 7) {
                out.epred_offset = kOffsets[data & 3];
                out.epred_hi     = data >= 4;
            }
            i++;
            break;
        case APP_EP2I:
        {
            if (i + 2 > len)
                return any;
            unsigned v = (unsigned)data << 8 | d[i + 1]; /* b4..b15 */
            int      m = 0;
            for (int k = 0; k < 9; k++) /* b4 = 6.60 (mode 0) .. b12 = 23.85 */
                if (v >> (11 - k) & 1)
                    m |= 1 << k;
            if (m)
                out.ep2i_modes = m; /* all zero: ignored (10.2.1.10) */
            i += 2;
            break;
        }
        case APP_EI2P:
            out.ei2p = true;
            i++;
            break;
        default: return any; /* IVAS (9, 10) and reserved: length unknown here */
        }
        any = true;
    }
    return any;
}

unsigned app_accepted(const char *names)
{
    static const char *const kNames[] = { "",
                                          "RedReq",
                                          "FrameAggReq",
                                          "AmrCmr",
                                          "EvsRateReq",
                                          "EvsBandwidthReq",
                                          "EvsParRedReq",
                                          "EvsIoModeReq",
                                          "EvsPrimaryModeReq" };
    unsigned                 m        = 0;
    std::string              all(names ? names : "");
    size_t                   pos = 0;
    while (pos <= all.size()) {
        size_t      c = all.find(',', pos);
        std::string t = all.substr(pos, c == std::string::npos ? std::string::npos : c - pos);
        pos           = c == std::string::npos ? all.size() + 1 : c + 1;
        size_t a = t.find_first_not_of(" \t"), z = t.find_last_not_of(" \t");
        if (a == std::string::npos)
            continue;
        t = t.substr(a, z - a + 1);
        for (unsigned i = 1; i < sizeof(kNames) / sizeof(kNames[0]); i++)
            if (t == kNames[i])
                m |= 1u << i;
    }
    return m;
}

size_t app_pack(const AppRequests &r, uint8_t *out, size_t cap, unsigned accept, bool pad)
{
    uint8_t b[16];
    size_t  n  = 0;
    auto    ok = [accept](int id) { return (accept >> id & 1) != 0; };
    if (r.red_mask >= 0 && ok(APP_REQ_RED)) {
        b[n++] = (uint8_t)(APP_REQ_RED << 4 | (r.red_mask >> 8 & 15));
        b[n++] = (uint8_t)(r.red_mask & 0xff);
    }
    if (r.agg_frames >= 1 && r.agg_frames <= 4 && ok(APP_REQ_AGG))
        b[n++] = (uint8_t)(APP_REQ_AGG << 4 | (r.agg_frames - 1));
    if (r.cmr >= 0 && ok(APP_CMR))
        b[n++] = (uint8_t)(APP_CMR << 4 | (r.cmr & 15));
    if (r.eprr_rate > 0 && ok(APP_EPRR))
        for (int k = 0; k < 12; k++)
            if (kPrimaryRates[k] == r.eprr_rate)
                b[n++] = (uint8_t)(APP_EPRR << 4 | k);
    if (r.ebwr_mask >= 0 && ok(APP_EBWR)) {
        int m  = r.ebwr_mask;
        b[n++] = (uint8_t)(APP_EBWR << 4 | (m & 1) << 3 | (m & 2) << 1 | (m & 4) >> 1 | (m & 8) >> 3);
    }
    if (r.epred_offset > 0 && ok(APP_EPRED))
        for (int k = 0; k < 4; k++)
            if (kOffsets[k] == r.epred_offset)
                b[n++] = (uint8_t)(APP_EPRED << 4 | (r.epred_hi > 0 ? 4 : 0) | k);
    if (r.ep2i_modes > 0 && ok(APP_EP2I)) {
        unsigned v = 0;
        for (int k = 0; k < 9; k++)
            if (r.ep2i_modes >> k & 1)
                v |= 1u << (11 - k);
        b[n++] = (uint8_t)(APP_EP2I << 4 | (v >> 8 & 15));
        b[n++] = (uint8_t)(v & 0xff);
    }
    if (r.ei2p && ok(APP_EI2P))
        b[n++] = (uint8_t)(APP_EI2P << 4);
    size_t total = pad ? (n + 3) / 4 * 4 : n;
    if (!n || total > cap)
        return 0;
    for (size_t i = 0; i < total; i++)
        out[i] = i < n ? b[i] : 0;
    return total;
}

} // namespace evs

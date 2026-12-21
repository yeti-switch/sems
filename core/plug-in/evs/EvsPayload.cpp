/*
 * EvsPayload.cpp - TS 26.445 Annex A.2 payload format
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "EvsPayload.h"

#include <cstring>

namespace evs {

static const int16_t kPrimaryBits[16] = { 56, 144, 160, 192, 264, 328, 488, 640, 960, 1280, 1920, 2560, 48, -1, 0, 0 };
static const int16_t kIoBits[16]      = { 132, 177, 253, 285, 317, 365, 397, 461, 477, 40, -1, -1, -1, -1, 0, 0 };
static const int32_t kPrimaryRate[16] = { 2800,  7200,  8000,  9600,   13200, 16400, 24400, 32000,
                                          48000, 64000, 96000, 128000, 2400,  -1,    0,     0 };
static const int32_t kIoRate[16]      = { 6600,  8850, 12650, 14250, 15850, 18250, 19850, 23050,
                                          23850, 1750, -1,    -1,    -1,    -1,    0,     0 };

/* Table A.1: protected payload sizes (bits) -> (AMR-WB IO, frame type) */
struct Protected {
    uint16_t bits;
    bool     io;
    uint8_t  ft;
};
static const Protected kProtected[] = {
    {   48, false, FT_PRIMARY_SID },
    {   56, false,              0 }, /* 2.8, or Header-Full AMR-WB IO SID with CMR (A.2.1.3) */
    {  136,  true,              0 },
    {  144, false,              1 },
    {  160, false,              2 },
    {  184,  true,              1 },
    {  192, false,              3 },
    {  256,  true,              2 },
    {  264, false,              4 },
    {  288,  true,              3 },
    {  320,  true,              4 },
    {  328, false,              5 },
    {  368,  true,              5 },
    {  400,  true,              6 },
    {  464,  true,              7 },
    {  480,  true,              8 },
    {  488, false,              6 },
    {  640, false,              7 },
    {  960, false,              8 },
    { 1280, false,              9 },
    { 1920, false,             10 },
    { 2560, false,             11 },
};

int frame_bits(bool io, uint8_t ft)
{
    if (ft > 15)
        return -1;
    return io ? kIoBits[ft] : kPrimaryBits[ft];
}

int32_t frame_bitrate(bool io, uint8_t ft)
{
    if (ft > 15)
        return -1;
    return io ? kIoRate[ft] : kPrimaryRate[ft];
}

int Frame::bits() const
{
    return frame_bits(amrwb_io, ft);
}

bool Frame::is_sid() const
{
    return amrwb_io ? ft == FT_IO_SID : ft == FT_PRIMARY_SID;
}

bool Frame::is_speech() const
{
    return amrwb_io ? ft <= FT_IO_23850 : ft <= FT_PRIMARY_128000;
}

bool is_protected_size(size_t bits)
{
    for (const auto &p : kProtected)
        if (p.bits == bits)
            return true;
    return false;
}

static inline int get_bit(const uint8_t *b, size_t pos)
{
    return (b[pos >> 3] >> (7 - (pos & 7))) & 1;
}

static inline void put_bit(uint8_t *b, size_t pos, int v)
{
    if (v)
        b[pos >> 3] |= (uint8_t)(0x80 >> (pos & 7));
    else
        b[pos >> 3] &= (uint8_t)~(0x80 >> (pos & 7));
}

/* ------------------------------------------------------------------ CMR */

bool Cmr::valid() const
{
    switch (t) {
    case 0:  return d <= 6;            /* NB 5.9 .. 24.4 */
    case 1:  return d <= 8;            /* AMR-WB IO 6.6 .. 23.85 */
    case 2:  return d <= 11;           /* WB 5.9 .. 128 */
    case 3:  return d >= 3 && d <= 11; /* SWB 9.6 .. 128 */
    case 4:  return d >= 5 && d <= 11; /* FB 16.4 .. 128 */
    case 5:
    case 6:  return d <= 7;  /* WB / SWB 13.2 channel-aware */
    default: return d == 15; /* NO_REQ; others reserved */
    }
}

int32_t Cmr::bitrate() const
{
    if (!valid() || is_no_req())
        return -1;
    switch (t) {
    case 1:  return kIoRate[d];
    case 5:
    case 6:  return 13200;
    default: return d == 0 ? 5900 : kPrimaryRate[d];
    }
}

int Cmr::bw() const
{
    if (!valid())
        return -1;
    static const int8_t bw_of_t[8] = { BW_NB, -1, BW_WB, BW_SWB, BW_FB, BW_WB, BW_SWB, -1 };
    return bw_of_t[t & 7];
}

int Cmr::io_mode() const
{
    return (t == 1 && d <= 8) ? d : -1;
}

int Cmr::ca_offset() const
{
    static const int8_t off[4] = { 2, 3, 5, 7 };
    return (is_channel_aware() && d <= 7) ? off[d & 3] : 0;
}

bool Cmr::ca_hi() const
{
    return is_channel_aware() && (d & 4);
}

Cmr Cmr::primary(int32_t bitrate, int bw)
{
    static const uint8_t t_of_bw[4] = { 0, 2, 3, 4 };
    Cmr                  c;
    if (bw < BW_NB || bw > BW_FB)
        return c;
    int d = -1;
    if (bitrate == 5900)
        d = 0;
    else
        for (int i = 1; i <= 11; i++)
            if (kPrimaryRate[i] == bitrate)
                d = i;
    if (d < 0)
        return c;
    Cmr r;
    r.t = t_of_bw[bw];
    r.d = (uint8_t)d;
    return r.valid() ? r : c;
}

Cmr Cmr::amrwb_io(int mode)
{
    Cmr c;
    if (mode >= 0 && mode <= 8) {
        c.t = 1;
        c.d = (uint8_t)mode;
    }
    return c;
}

Cmr Cmr::channel_aware(int bw, int offset, bool hi)
{
    Cmr c;
    int o = offset == 2 ? 0 : offset == 3 ? 1 : offset == 5 ? 2 : offset == 7 ? 3 : -1;
    if (o < 0 || (bw != BW_WB && bw != BW_SWB))
        return c;
    c.t = bw == BW_WB ? 5 : 6;
    c.d = (uint8_t)(o | (hi ? 4 : 0));
    return c;
}

/* Table A.2 */
static const int8_t kCompact3ToIo[7] = { 0, 1, 2, 4, 5, 7, 8 };
static const int8_t kIoToCompact3[9] = { 0, 1, 2, 2, 3, 4, 4, 5, 6 };

Cmr Cmr::from_compact3(uint8_t c3)
{
    return c3 < 7 ? amrwb_io(kCompact3ToIo[c3]) : no_req();
}

uint8_t Cmr::compact3() const
{
    int m = io_mode();
    return m < 0 ? 7 : (uint8_t)kIoToCompact3[m];
}

std::string Cmr::str() const
{
    static const char *bwn[] = { "NB", "WB", "SWB", "FB" };
    char               buf[64];
    if (is_no_req())
        return "NO_REQ";
    if (!valid())
        snprintf(buf, sizeof(buf), "reserved(T=%u,D=%u)", t, d);
    else if (t == 1)
        snprintf(buf, sizeof(buf), "IO %.2f", kIoRate[d] / 1000.0);
    else if (is_channel_aware())
        snprintf(buf, sizeof(buf), "%s 13.2 CA-%s-O%d", bwn[bw()], ca_hi() ? "H" : "L", ca_offset());
    else
        snprintf(buf, sizeof(buf), "%s %.1f", bwn[bw()], bitrate() / 1000.0);
    return buf;
}

/* ------------------------------------------------------------------ parse */

static bool fail(std::string *err, const char *msg)
{
    if (err)
        *err = msg;
    return false;
}

bool parse(const uint8_t *p, size_t len, bool hf_only, Packet &out, std::string *err)
{
    out = Packet();
    if (!p || len == 0)
        return fail(err, "empty payload");
    const size_t bits = len * 8;

    /* A.2.1: a protected size is Compact, except 56 bits with MSB 1 (A.2.1.3) */
    if (!hf_only && is_protected_size(bits) && !(bits == 56 && (p[0] & 0x80))) {
        const Protected *pr = nullptr;
        for (const auto &x : kProtected)
            if (x.bits == bits)
                pr = &x;
        out.format = Format::Compact;
        Frame f;
        f.amrwb_io = pr->io;
        f.ft       = pr->ft;
        if (!pr->io) {
            f.data.assign(p, p + len); /* A.2.1.1 */
        } else {
            /* A.2.1.2.2: CMR(3) d(1)..d(K-1) d(0) padding */
            const int K = kIoBits[pr->ft];
            f.data.assign((size_t)(K + 7) / 8, 0);
            put_bit(f.data.data(), 0, get_bit(p, (size_t)(3 + K - 1)));
            for (int i = 1; i < K; i++)
                put_bit(f.data.data(), (size_t)i, get_bit(p, (size_t)(3 + i - 1)));
            uint8_t c3  = p[0] >> 5;
            out.cmr     = Cmr::from_compact3(c3);
            out.has_cmr = c3 != 7;
        }
        out.frames.push_back(std::move(f));
        return true;
    }

    /* A.2.2: Header-Full */
    out.format = Format::HeaderFull;
    size_t pos = 0;
    if (p[0] & 0x80) {
        out.has_cmr = true;
        out.cmr     = Cmr::from_byte(p[0]);
        pos         = 1;
    }
    bool follow = true;
    while (follow) {
        if (pos >= len)
            return fail(err, "truncated ToC");
        uint8_t toc = p[pos++];
        if (toc & 0x80)
            return fail(err, "H bit set in a ToC byte");
        follow = toc & 0x40;
        Frame f;
        f.amrwb_io = (toc >> 5) & 1;
        f.qbit     = f.amrwb_io ? ((toc >> 4) & 1) : true;
        f.ft       = toc & 15;
        if (f.bits() < 0)
            return fail(err, "reserved frame type");
        out.frames.push_back(std::move(f));
        if (out.frames.size() > 64)
            return fail(err, "too many ToC entries");
    }
    for (auto &f : out.frames) {
        size_t nbytes = (size_t)(f.bits() + 7) / 8;
        if (pos + nbytes > len)
            return fail(err, "speech data shorter than the ToC says");
        f.data.assign(p + pos, p + pos + nbytes);
        pos += nbytes;
    }
    /* what is left is zero padding (A.2.2.1.4.2): discarded */
    return true;
}

/* ------------------------------------------------------------------ pack */

size_t pack(const std::vector<Frame> &frames, const Cmr *cmr, const PackOptions &opt, uint8_t *out, size_t cap)
{
    if (frames.empty())
        return 0;
    for (const auto &f : frames) {
        int b = f.bits();
        if (b < 0 || f.data.size() < (size_t)(b + 7) / 8)
            return 0;
    }
    const Cmr  noreq;
    const Cmr *req        = (cmr && !cmr->is_no_req() && cmr->valid()) ? cmr : nullptr;
    const bool compact_ok = !opt.hf_only && !opt.force_hf && frames.size() == 1 && !frames[0].is_no_data();

    if (compact_ok) {
        const Frame &f = frames[0];
        if (!f.amrwb_io && !req && !opt.cmr_byte) {
            /* A.2.1.1 (the 48-bit SID and the 56-bit 2.8 frame are protected sizes too) */
            size_t n = (size_t)f.bits() / 8;
            if (n > cap)
                return 0;
            memcpy(out, f.data.data(), n);
            return n;
        }
        if (f.amrwb_io && f.ft <= FT_IO_23850 && !opt.cmr_byte &&
            (!req || (req->is_amrwb_io() && req->io_mode() != 3 && req->io_mode() != 6)))
        {
            /* A.2.1.2.2 */
            const int K     = f.bits();
            size_t    nbits = (size_t)(3 + K);
            size_t    n     = (nbits + 7) / 8;
            if (n > cap)
                return 0;
            memset(out, 0, n);
            uint8_t c3 = req ? req->compact3() : 7;
            out[0]     = (uint8_t)(c3 << 5);
            for (int i = 1; i < K; i++)
                put_bit(out, (size_t)(3 + i - 1), get_bit(f.data.data(), (size_t)i));
            put_bit(out, (size_t)(3 + K - 1), get_bit(f.data.data(), 0));
            return n;
        }
    }

    /* A.2.2 Header-Full */
    bool any_io = false;
    for (const auto &f : frames)
        any_io |= f.amrwb_io;
    bool   with_cmr = req || opt.cmr_byte || any_io; /* A.2.2.1.1: required with AMR-WB IO */
    size_t n        = (with_cmr ? 1 : 0) + frames.size();
    for (const auto &f : frames)
        n += (size_t)(f.bits() + 7) / 8;
    if (n > cap)
        return 0;
    size_t pos = 0;
    if (with_cmr)
        out[pos++] = (req ? *req : noreq).byte();
    for (size_t i = 0; i < frames.size(); i++) {
        const Frame &f   = frames[i];
        uint8_t      ft6 = (uint8_t)((f.amrwb_io ? 0x20 | (f.qbit ? 0x10 : 0) : 0) | (f.ft & 15));
        out[pos++]       = (uint8_t)((i + 1 < frames.size() ? 0x40 : 0) | ft6);
    }
    for (const auto &f : frames) {
        int    b      = f.bits();
        size_t nbytes = (size_t)(b + 7) / 8;
        memcpy(out + pos, f.data.data(), nbytes);
        if (b & 7) /* A.2.2.1.4.1: zero padding to the octet */
            out[pos + nbytes - 1] &= (uint8_t)(0xff00 >> (b & 7));
        pos += nbytes;
    }
    if (!opt.hf_only) {
        /* A.2.2.1.4.2; the AMR-WB IO SID with CMR byte and one ToC keeps its 56 bits */
        bool io_sid_special = with_cmr && frames.size() == 1 && frames[0].amrwb_io && frames[0].ft == FT_IO_SID;
        while (is_protected_size(pos * 8) && !(pos * 8 == 56 && io_sid_special)) {
            if (pos >= cap)
                return 0;
            out[pos++] = 0;
        }
    }
    return pos;
}

} // namespace evs

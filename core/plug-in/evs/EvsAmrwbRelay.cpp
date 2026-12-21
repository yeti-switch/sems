/*
 * EvsAmrwbRelay.cpp - EVS AMR-WB IO <-> AMR-WB repacking
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "EvsAmrwbRelay.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <strings.h>

namespace evs {

static const int16_t kAmrwbBits[16] = { 132, 177, 253, 285, 317, 365, 397, 461, 477, 40, -1, -1, -1, -1, 0, 0 };

int amrwb_frame_bits(uint8_t ft)
{
    return ft < 16 ? kAmrwbBits[ft] : -1;
}

namespace {
struct BitReader {
    const uint8_t *p;
    size_t         nbits, pos = 0;
    BitReader(const uint8_t *p, size_t len)
        : p(p)
        , nbits(len * 8)
    {
    }
    bool     ok(size_t n) const { return pos + n <= nbits; }
    unsigned get(int n)
    {
        unsigned v = 0;
        for (int i = 0; i < n; i++, pos++)
            v = v << 1 | ((p[pos >> 3] >> (7 - (pos & 7))) & 1);
        return v;
    }
};
struct BitWriter {
    uint8_t *p;
    size_t   cap, pos = 0;
    BitWriter(uint8_t *p, size_t cap)
        : p(p)
        , cap(cap)
    {
        memset(p, 0, cap);
    }
    bool put(unsigned v, int n)
    {
        if (pos + (size_t)n > cap * 8)
            return false;
        for (int i = n - 1; i >= 0; i--, pos++)
            if ((v >> i) & 1)
                p[pos >> 3] |= (uint8_t)(0x80 >> (pos & 7));
        return true;
    }
    bool put_bits(const std::vector<uint8_t> &d, int n)
    {
        for (int i = 0; i < n; i++)
            if (!put((d[(size_t)i >> 3] >> (7 - (i & 7))) & 1, 1))
                return false;
        return true;
    }
    size_t bytes() const { return (pos + 7) / 8; }
};
} // namespace

bool amrwb_parse(const uint8_t *p, size_t len, bool oa, AmrwbPacket &out)
{
    out = AmrwbPacket();
    if (!p || !len)
        return false;
    BitReader r(p, len);
    out.cmr = (uint8_t)r.get(4);
    if (oa)
        r.get(4); /* reserved */
    struct Toc {
        uint8_t ft;
        bool    q;
    };
    std::vector<Toc> tocs;
    bool             follow = true;
    while (follow) {
        if (!r.ok(oa ? 8 : 6))
            return false;
        follow     = r.get(1);
        uint8_t ft = (uint8_t)r.get(4);
        bool    q  = r.get(1);
        if (oa)
            r.get(2);
        if (amrwb_frame_bits(ft) < 0)
            return false;
        tocs.push_back({ ft, q });
        if (tocs.size() > 64)
            return false;
    }
    for (const Toc &t : tocs) {
        AmrwbFrame f;
        f.ft  = t.ft;
        f.q   = t.q;
        int n = amrwb_frame_bits(t.ft);
        f.data.assign((size_t)(n + 7) / 8, 0);
        if (!r.ok((size_t)n))
            return false;
        for (int i = 0; i < n; i++)
            if (r.get(1))
                f.data[(size_t)i >> 3] |= (uint8_t)(0x80 >> (i & 7));
        if (oa && (r.pos & 7))
            r.pos += 8 - (r.pos & 7); /* frames are octet-aligned */
        out.frames.push_back(std::move(f));
    }
    /* the rest: BE zero padding to the octet; OA nothing */
    size_t left = r.nbits - r.pos;
    if (oa)
        return left == 0;
    return left < 8 && r.get((int)left) == 0;
}

size_t amrwb_pack(const AmrwbPacket &pkt, bool oa, uint8_t *out, size_t cap)
{
    BitWriter w(out, cap);
    bool      ok = w.put(pkt.cmr & 15, 4);
    if (oa)
        ok = ok && w.put(0, 4);
    for (size_t i = 0; ok && i < pkt.frames.size(); i++) {
        const AmrwbFrame &f = pkt.frames[i];
        ok                  = w.put(i + 1 < pkt.frames.size(), 1) && w.put(f.ft, 4) && w.put(f.q, 1);
        if (oa)
            ok = ok && w.put(0, 2);
    }
    for (size_t i = 0; ok && i < pkt.frames.size(); i++) {
        int n = amrwb_frame_bits(pkt.frames[i].ft);
        ok    = n >= 0 && pkt.frames[i].data.size() >= (size_t)(n + 7) / 8 && w.put_bits(pkt.frames[i].data, n);
        if (ok && oa && (w.pos & 7))
            w.pos += 8 - (w.pos & 7);
    }
    return ok ? w.bytes() : 0;
}

AmrwbFmtp AmrwbFmtp::parse(const std::string &s)
{
    AmrwbFmtp f;
    size_t    pos = 0;
    while (pos <= s.size()) {
        size_t      semi = s.find(';', pos);
        std::string item = s.substr(pos, semi == std::string::npos ? std::string::npos : semi - pos);
        pos              = semi == std::string::npos ? s.size() + 1 : semi + 1;
        size_t      eq   = item.find('=');
        std::string k, v;
        for (char c : item.substr(0, eq))
            if (!isspace((unsigned char)c))
                k += (char)tolower((unsigned char)c);
        if (eq != std::string::npos)
            for (char c : item.substr(eq + 1))
                if (!isspace((unsigned char)c))
                    v += c;
        if (k == "octet-align")
            f.octet_align = v == "1";
        else if (k == "mode-set") {
            uint16_t m = 0;
            size_t   p = 0;
            while (p <= v.size()) {
                size_t c = v.find(',', p);
                int    x = atoi(v.substr(p, c == std::string::npos ? std::string::npos : c - p).c_str());
                if (x >= 0 && x <= 8)
                    m |= (uint16_t)(1u << x);
                p = c == std::string::npos ? v.size() + 1 : c + 1;
            }
            if (m)
                f.mode_set = m;
        } else if ((k == "crc" || k == "robust-sorting" || k == "interleaving") && v != "0")
            f.unsupported = true;
        else if (k == "channels" && v != "1")
            f.unsupported = true;
    }
    return f;
}

AmrwbRelay *AmrwbRelay::open(const std::string &src_name, int src_rate, const std::string &src_fmtp,
                             const std::string &dst_name, int dst_rate, const std::string &dst_fmtp, std::string *why)
{
    auto no = [why](const char *m) -> AmrwbRelay * {
        if (why)
            *why = m;
        return nullptr;
    };
    bool s_evs = !strcasecmp(src_name.c_str(), "EVS"), d_evs = !strcasecmp(dst_name.c_str(), "EVS");
    bool s_amr = !strcasecmp(src_name.c_str(), "AMR-WB"), d_amr = !strcasecmp(dst_name.c_str(), "AMR-WB");
    if (src_rate != 16000 || dst_rate != 16000 || !((s_amr && d_evs) || (s_evs && d_amr)))
        return no("not AMR-WB <-> EVS");
    const std::string &evs_f = s_evs ? src_fmtp : dst_fmtp;
    const std::string &amr_f = s_amr ? src_fmtp : dst_fmtp;
    Fmtp               e;
    if (!Fmtp::parse(evs_f, e))
        return no("EVS fmtp not understood");
    AmrwbFmtp a = AmrwbFmtp::parse(amr_f);
    /* TS 26.445 A.3.1: evs-mode-switch=1, the EVS leg in AMR-WB IO mode */
    if (e.evs_mode_switch != 1)
        return no("the EVS leg is not in AMR-WB IO mode (evs-mode-switch)");
    if (a.unsupported)
        return no("AMR-WB crc, robust-sorting, interleaving or channels");
    if (std::max(e.ch_send, 1) != 1 || std::max(e.ch_recv, 1) != 1)
        return no("multi-channel");
    uint16_t em = e.mode_set ? e.mode_set : 0x1ff;
    /* the sender's modes within the receiver's mode-set */
    if (s_amr ? (a.mode_set & ~em) : (em & ~a.mode_set))
        return no("the sender's modes are not within the receiver's mode-set");
    /* DTX: AMR-WB senders may always use it (RFC 4867); an EVS receiver that refused it cannot take them */
    if (s_amr && !e.dtx_towards_sender())
        return no("the EVS leg takes no DTX");
    AmrwbRelay *r    = new AmrwbRelay();
    r->to_evs_       = s_amr;
    r->amr_oa_       = a.octet_align;
    r->evs_hf_only_  = e.hf_only == 1;
    r->evs_cmr_each_ = e.cmr == 1;
    return r;
}

int AmrwbRelay::convert(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len, bool &)
{
    st_.packets++;
    if (to_evs_) {
        AmrwbPacket a;
        if (!amrwb_parse(in, in_len, amr_oa_, a) && !amrwb_parse(in, in_len, !amr_oa_, a)) {
            st_.dropped_packets++;
            return 0;
        }
        std::vector<Frame> frames;
        bool               bad = false;
        for (const AmrwbFrame &af : a.frames) {
            Frame f;
            f.amrwb_io = true;
            f.ft       = af.ft;
            f.qbit     = af.q;
            f.data     = af.data;
            bad |= !af.q;
            frames.push_back(std::move(f));
            st_.frames++;
        }
        /* A.2.2.1.2: no NO_DATA frame-blocks at the end */
        while (!frames.empty() && frames.back().is_no_data())
            frames.pop_back();
        Cmr  cmr;
        bool has_cmr = a.cmr <= 8;
        if (has_cmr) {
            cmr = Cmr::amrwb_io(a.cmr);
            st_.cmr++;
        }
        if (frames.empty()) {
            if (!has_cmr) {
                st_.dropped_packets++;
                return 0; /* only NO_DATA */
            }
            frames.push_back(Frame()); /* the CMR alone */
        }
        PackOptions po;
        po.hf_only  = evs_hf_only_;
        po.force_hf = bad; /* the Compact format has no Q bit (A.2.1.2.2 NOTE) */
        po.cmr_byte = evs_cmr_each_;
        size_t n    = pack(frames, has_cmr ? &cmr : nullptr, po, out, out_len);
        if (!n)
            st_.dropped_packets++;
        return (int)n;
    }
    Packet e;
    if (!parse(in, in_len, evs_hf_only_, e)) {
        st_.dropped_packets++;
        return 0;
    }
    AmrwbPacket a;
    if (e.has_cmr && e.cmr.is_amrwb_io()) {
        a.cmr = (uint8_t)e.cmr.io_mode();
        st_.cmr++;
    }
    bool any = false;
    for (const Frame &f : e.frames) {
        AmrwbFrame af;
        st_.frames++;
        if (f.is_no_data()) {
            af.ft = f.ft; /* 14 SPEECH_LOST / 15 NO_DATA, as in AMR-WB */
            af.q  = f.qbit;
        } else if (!f.amrwb_io) {
            af.ft = 14; /* an EVS Primary frame has no AMR-WB form: lost */
            af.q  = false;
            st_.lost_frames++;
        } else {
            af.ft   = f.ft;
            af.q    = f.qbit;
            af.data = f.data;
            any     = true;
        }
        a.frames.push_back(std::move(af));
    }
    while (!a.frames.empty() && a.frames.back().ft == 15)
        a.frames.pop_back();
    if (a.frames.empty()) {
        if (a.cmr == 15) {
            st_.dropped_packets++;
            return 0;
        }
        a.frames.push_back(AmrwbFrame());
    }
    if (!any && a.cmr == 15) {
        bool only_lost = true;
        for (const auto &f : a.frames)
            only_lost &= f.ft == 14;
        if (only_lost) {
            st_.dropped_packets++;
            return 0; /* nothing the AMR-WB leg could use */
        }
    }
    size_t n = amrwb_pack(a, amr_oa_, out, out_len);
    if (!n)
        st_.dropped_packets++;
    return (int)n;
}

std::string AmrwbRelay::describe() const
{
    char b[200];
    snprintf(b, sizeof(b), "%s, AMR-WB %s, EVS %s%s; %lu packets, %lu frames, %lu dropped, %lu lost frames, %lu CMR",
             to_evs_ ? "AMR-WB -> EVS AMR-WB IO" : "EVS AMR-WB IO -> AMR-WB",
             amr_oa_ ? "octet-aligned" : "bandwidth-efficient", evs_hf_only_ ? "hf-only" : "compact/header-full",
             evs_cmr_each_ ? " cmr=1" : "", st_.packets, st_.frames, st_.dropped_packets, st_.lost_frames, st_.cmr);
    return b;
}

} // namespace evs

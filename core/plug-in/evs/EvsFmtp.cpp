/*
 * EvsFmtp.cpp - TS 26.445 A.3 media type parameters and offer/answer
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "EvsFmtp.h"
#include "EvsPayload.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <cstring>

namespace evs {

const int32_t kPrimaryRates[12] = { 5900, 7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000 };

bool rate_bw_allowed(int32_t rate, int bw)
{
    switch (bw) {
    case BW_NB:  return rate >= 5900 && rate <= 24400;
    case BW_WB:  return rate >= 5900 && rate <= 128000;
    case BW_SWB: return rate >= 9600 && rate <= 128000;
    case BW_FB:  return rate >= 16400 && rate <= 128000;
    default:     return false;
    }
}

static std::string rate_str(int32_t r)
{
    char b[16];
    if (r % 1000 == 0)
        snprintf(b, sizeof(b), "%d", r / 1000);
    else
        snprintf(b, sizeof(b), "%d.%d", r / 1000, (r % 1000) / 100);
    return b;
}

std::string BrRange::str() const
{
    if (!present())
        return "";
    return lo == hi ? rate_str(lo) : rate_str(lo) + "-" + rate_str(hi);
}

static const char *kBwNames[4] = { "nb", "wb", "swb", "fb" };

std::string BwRange::str() const
{
    if (!present())
        return "";
    if (lo == hi)
        return kBwNames[lo];
    return std::string(kBwNames[lo]) + "-" + kBwNames[hi];
}

static std::string trim(const std::string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && isspace((unsigned char)s[a]))
        a++;
    while (b > a && isspace((unsigned char)s[b - 1]))
        b--;
    return s.substr(a, b - a);
}

static std::string lower(std::string s)
{
    for (auto &c : s)
        c = (char)tolower((unsigned char)c);
    return s;
}

static bool parse_int(const std::string &v, int &out)
{
    if (v.empty())
        return false;
    char *end = nullptr;
    long  x   = strtol(v.c_str(), &end, 10);
    if (*end || x < -1000000 || x > 1000000)
        return false;
    out = (int)x;
    return true;
}

static bool parse_rate(const std::string &v, int32_t &out)
{
    if (v.empty())
        return false;
    char  *end = nullptr;
    double x   = strtod(v.c_str(), &end);
    if (*end)
        return false;
    int32_t r = (int32_t)lround(x * 1000.0);
    for (int32_t k : kPrimaryRates)
        if (k == r) {
            out = r;
            return true;
        }
    return false;
}

static bool parse_br(const std::string &v, BrRange &out)
{
    size_t dash = v.find('-');
    if (dash == std::string::npos) {
        if (!parse_rate(trim(v), out.lo))
            return false;
        out.hi = out.lo;
        return true;
    }
    if (!parse_rate(trim(v.substr(0, dash)), out.lo) || !parse_rate(trim(v.substr(dash + 1)), out.hi))
        return false;
    return out.lo < out.hi; /* A.3.1: br1 shall be smaller than br2 */
}

static int bw_index(const std::string &s)
{
    for (int i = 0; i < 4; i++)
        if (s == kBwNames[i])
            return i;
    return -1;
}

static bool parse_bw(const std::string &v, BwRange &out)
{
    std::string s    = lower(trim(v));
    size_t      dash = s.find('-');
    if (dash == std::string::npos) {
        out.lo = out.hi = bw_index(s);
        return out.lo >= 0;
    }
    /* A.3.1 defines nb-wb, nb-swb and nb-fb; other ranges are accepted on input */
    out.lo = bw_index(s.substr(0, dash));
    out.hi = bw_index(s.substr(dash + 1));
    return out.lo >= 0 && out.hi > out.lo;
}

bool Fmtp::parse(const std::string &s, Fmtp &out, std::string *err)
{
    out        = Fmtp();
    size_t pos = 0;
    while (pos <= s.size()) {
        size_t      semi = s.find(';', pos);
        std::string item = trim(s.substr(pos, semi == std::string::npos ? std::string::npos : semi - pos));
        pos              = semi == std::string::npos ? s.size() + 1 : semi + 1;
        if (item.empty())
            continue;
        size_t      eq  = item.find('=');
        std::string key = lower(trim(item.substr(0, eq)));
        std::string val = eq == std::string::npos ? "" : trim(item.substr(eq + 1));
        bool        ok  = true;
        int         iv  = 0;
        auto        bit = [&](int &dst) {
            ok = parse_int(val, iv) && (iv == 0 || iv == 1);
            if (ok)
                dst = iv;
        };
        if (key == "evs-mode-switch")
            bit(out.evs_mode_switch);
        else if (key == "hf-only")
            bit(out.hf_only);
        else if (key == "dtx")
            bit(out.dtx);
        else if (key == "dtx-recv")
            bit(out.dtx_recv);
        else if (key == "max-red") {
            ok = parse_int(val, iv) && iv >= 0;
            if (ok)
                out.max_red = iv;
        } else if (key == "cmr") {
            ok = parse_int(val, iv) && iv >= -1 && iv <= 1;
            if (ok)
                out.cmr = iv;
        } else if (key == "br")
            ok = parse_br(val, out.br);
        else if (key == "br-send")
            ok = parse_br(val, out.br_send);
        else if (key == "br-recv")
            ok = parse_br(val, out.br_recv);
        else if (key == "bw")
            ok = parse_bw(val, out.bw);
        else if (key == "bw-send")
            ok = parse_bw(val, out.bw_send);
        else if (key == "bw-recv")
            ok = parse_bw(val, out.bw_recv);
        else if (key == "ch-send" || key == "ch-recv") {
            ok = parse_int(val, iv) && iv >= 1 && iv <= 255;
            if (ok)
                (key == "ch-send" ? out.ch_send : out.ch_recv) = iv;
        } else if (key == "local-max-red") {
            ok = parse_int(val, iv) && iv >= 0 && iv <= 65535;
            if (ok)
                out.local_max_red = iv;
        } else if (key == "ch-aw-recv" || key == "local-ch-aw-recv") {
            ok = parse_int(val, iv) && (iv == -1 || iv == 0 || iv == 2 || iv == 3 || iv == 5 || iv == 7);
            if (ok)
                (key == "ch-aw-recv" ? out.ch_aw_recv : out.local_ch_aw_recv) = iv;
        } else if (key == "mode-set") {
            uint16_t set = 0;
            size_t   p   = 0;
            while (ok && p <= val.size()) {
                size_t c = val.find(',', p);
                ok       = parse_int(trim(val.substr(p, c == std::string::npos ? std::string::npos : c - p)), iv) &&
                     iv >= 0 && iv <= 8;
                if (ok)
                    set |= (uint16_t)(1u << iv);
                p = c == std::string::npos ? val.size() + 1 : c + 1;
            }
            if (ok)
                out.mode_set = set;
        } else if (key == "mode-change-period") {
            ok = parse_int(val, iv) && (iv == 1 || iv == 2);
            if (ok)
                out.mode_change_period = iv;
        } else if (key == "mode-change-capability") {
            ok = parse_int(val, iv) && (iv == 1 || iv == 2);
            if (ok)
                out.mode_change_capability = iv;
        } else if (key == "mode-change-neighbor") {
            ok = parse_int(val, iv) && (iv == 0 || iv == 1);
            if (ok)
                out.mode_change_neighbor = iv;
        } else if (key == "channels") {
            ok = parse_int(val, iv) && iv >= 1 && iv <= 255;
            if (ok)
                out.channels = iv;
        } else if (key == "ptime" || key == "maxptime") {
            ok = parse_int(val, iv) && iv > 0;
            if (ok)
                (key == "ptime" ? out.ptime : out.maxptime) = iv;
        } else {
            out.unknown.emplace_back(key, val); /* A.3.1: "must ignore any unspecified parameter" */
        }
        if (!ok) {
            if (err)
                *err = "invalid " + key + "=" + val;
            return false;
        }
    }
    return true;
}

std::string Fmtp::str() const
{
    std::string r;
    auto        add = [&r](const std::string &k, const std::string &v) {
        if (!r.empty())
            r += ";";
        r += k + "=" + v;
    };
    if (br.present())
        add("br", br.str());
    if (br_send.present())
        add("br-send", br_send.str());
    if (br_recv.present())
        add("br-recv", br_recv.str());
    if (bw.present())
        add("bw", bw.str());
    if (bw_send.present())
        add("bw-send", bw_send.str());
    if (bw_recv.present())
        add("bw-recv", bw_recv.str());
    if (evs_mode_switch >= 0)
        add("evs-mode-switch", std::to_string(evs_mode_switch));
    if (hf_only >= 0)
        add("hf-only", std::to_string(hf_only));
    if (dtx >= 0)
        add("dtx", std::to_string(dtx));
    if (dtx_recv >= 0)
        add("dtx-recv", std::to_string(dtx_recv));
    if (cmr >= -1)
        add("cmr", std::to_string(cmr));
    if (max_red >= 0)
        add("max-red", std::to_string(max_red));
    if (ch_send >= 1)
        add("ch-send", std::to_string(ch_send));
    if (ch_recv >= 1)
        add("ch-recv", std::to_string(ch_recv));
    if (ch_aw_recv > -100)
        add("ch-aw-recv", std::to_string(ch_aw_recv));
    if (local_ch_aw_recv > -100)
        add("local-ch-aw-recv", std::to_string(local_ch_aw_recv));
    if (local_max_red >= 0)
        add("local-max-red", std::to_string(local_max_red));
    if (mode_set) {
        std::string m;
        for (int i = 0; i <= 8; i++)
            if (mode_set & (1u << i))
                m += (m.empty() ? "" : ",") + std::to_string(i);
        add("mode-set", m);
    }
    if (mode_change_period > 0)
        add("mode-change-period", std::to_string(mode_change_period));
    if (mode_change_capability > 0)
        add("mode-change-capability", std::to_string(mode_change_capability));
    if (mode_change_neighbor >= 0)
        add("mode-change-neighbor", std::to_string(mode_change_neighbor));
    for (const auto &kv : unknown)
        add(kv.first, kv.second);
    return r;
}

BrRange Fmtp::recv_br() const
{
    return br.present() ? br : br_recv;
}
BrRange Fmtp::send_br() const
{
    return br.present() ? br : br_send;
}
BwRange Fmtp::recv_bw() const
{
    return bw.present() ? bw : bw_recv;
}
BwRange Fmtp::send_bw() const
{
    return bw.present() ? bw : bw_send;
}

bool Fmtp::dtx_towards_sender() const
{
    if (dtx >= 0)
        return dtx == 1;
    if (dtx_recv >= 0)
        return dtx_recv == 1;
    return true;
}

/* is there a rate in r and a bandwidth in w that Table A.6 allows together */
static bool any_combination(const BrRange &r, const BwRange &w)
{
    int32_t lo = r.present() ? r.lo : 5900, hi = r.present() ? r.hi : 128000;
    int     bl = w.present() ? w.lo : BW_NB, bh = w.present() ? w.hi : BW_FB;
    for (int32_t k : kPrimaryRates)
        if (k >= lo && k <= hi)
            for (int b = bl; b <= bh; b++)
                if (rate_bw_allowed(k, b))
                    return true;
    return false;
}

bool Fmtp::consistent(std::string *why) const
{
    auto no = [why](const char *m) {
        if (why)
            *why = m;
        return false;
    };
    if (br.present() && ((br_send.present() && !(br_send == br)) || (br_recv.present() && !(br_recv == br))))
        return no("br-send/br-recv differ from br");
    if (bw.present() && ((bw_send.present() && !(bw_send == bw)) || (bw_recv.present() && !(bw_recv == bw))))
        return no("bw-send/bw-recv differ from bw");
    if (dtx >= 0 && dtx_recv >= 0 && dtx != dtx_recv)
        return no("dtx-recv differs from dtx");
    if (!any_combination(send_br(), send_bw()) || !any_combination(recv_br(), recv_bw()))
        return no("no bit rate / bandwidth combination of Table A.6");
    if (mode_change_capability == 1)
        return no("mode-change-capability must be 2");
    return true;
}

SendParams send_params(const Fmtp &peer)
{
    SendParams p;
    p.hf_only        = peer.hf_only == 1;
    p.dtx            = peer.dtx_towards_sender();
    p.start_amrwb_io = peer.evs_mode_switch == 1;
    p.cmr            = peer.cmr >= -1 ? peer.cmr : 0;
    BrRange r        = peer.recv_br();
    if (r.present()) {
        p.br_lo = r.lo;
        p.br_hi = r.hi;
    }
    BwRange w = peer.recv_bw();
    if (w.present()) {
        p.bw_lo = w.lo;
        p.bw_hi = w.hi;
    }
    if (peer.mode_set)
        p.io_modes = peer.mode_set;
    p.ca_allowed     = peer.ch_aw_recv != -1;
    p.ca_offset      = peer.ch_aw_recv > 0 ? peer.ch_aw_recv : 0;
    p.max_red        = peer.max_red;
    p.ch_tx          = peer.ch_recv > 0 ? std::min(peer.ch_recv, EVS_MAX_CHANNELS) : 0;
    p.ch_rx          = peer.ch_send > 0 ? std::min(peer.ch_send, EVS_MAX_CHANNELS) : 0;
    p.channels       = peer.channels > 0 ? std::min(peer.channels, EVS_MAX_CHANNELS) : 0;
    p.may_request_ca = peer.local_ch_aw_recv != -1;
    p.local_max_red  = peer.local_max_red;
    return p;
}

static bool rate_ok(const SendParams &p, int32_t r, int bw_cap)
{
    if (r < p.br_lo || r > p.br_hi)
        return false;
    for (int b = p.bw_lo; b <= std::min(p.bw_hi, bw_cap); b++)
        if (rate_bw_allowed(r, b))
            return true;
    return false;
}

int32_t pick_bitrate(const SendParams &p, int32_t preferred, int bw_cap)
{
    if (rate_ok(p, preferred, bw_cap))
        return preferred;
    int32_t below = 0, lowest = 0;
    for (int32_t k : kPrimaryRates) {
        if (!rate_ok(p, k, bw_cap))
            continue;
        if (!lowest)
            lowest = k;
        if (k <= preferred)
            below = k;
    }
    if (below)
        return below;
    if (lowest)
        return lowest;
    if (bw_cap < BW_FB) /* e.g. bw=fb with a 32 kHz encoder: the encoder caps the bandwidth */
        return pick_bitrate(p, preferred, BW_FB);
    /* nothing fits the bandwidth cap (e.g. bw=fb with 13.2 only and a 32 kHz
     * encoder): the lowest rate of the range, the encoder caps the bandwidth */
    for (int32_t k : kPrimaryRates)
        if (k >= p.br_lo && k <= p.br_hi)
            return k;
    return 13200;
}

/* ------------------------------------------------------------ offer/answer */

static bool intersect_br(const BrRange &a, const BrRange &b, BrRange &out)
{
    if (!a.present()) {
        out = b;
        return true;
    }
    if (!b.present()) {
        out = a;
        return true;
    }
    out.lo = std::max(a.lo, b.lo);
    out.hi = std::min(a.hi, b.hi);
    return out.lo <= out.hi;
}

static bool intersect_bw(const BwRange &a, const BwRange &b, BwRange &out)
{
    if (!a.present()) {
        out = b;
        return true;
    }
    if (!b.present()) {
        out = a;
        return true;
    }
    out.lo = std::max(a.lo, b.lo);
    out.hi = std::min(a.hi, b.hi);
    return out.lo <= out.hi;
}

/* A.3.1 allows bw ranges starting at nb only; an answer narrowed to e.g.
 * wb-swb is widened back down to the offered lower end if that is nb */
static BwRange legal_bw(const BwRange &w, const BwRange &offered)
{
    if (!w.present() || w.lo == w.hi || w.lo == BW_NB)
        return w;
    BwRange r = w;
    if (!offered.present() || offered.lo == BW_NB)
        r.lo = BW_NB;
    else
        r.lo = r.hi; /* a single bandwidth */
    return r;
}

/* Table A.6 trims a rate range against a bandwidth range */
static void trim_br(BrRange &r, const BwRange &w)
{
    if (!r.present())
        return;
    int32_t lo = 0, hi = 0;
    for (int32_t k : kPrimaryRates) {
        if (k < r.lo || k > r.hi)
            continue;
        bool ok = false;
        for (int b = w.present() ? w.lo : BW_NB; b <= (w.present() ? w.hi : BW_FB); b++)
            ok |= rate_bw_allowed(k, b);
        if (ok) {
            if (!lo)
                lo = k;
            hi = k;
        }
    }
    r.lo = lo;
    r.hi = hi;
}

bool answer(const Fmtp &offer, const Fmtp &local, Fmtp &out, std::string *why)
{
    auto reject = [why](const std::string &m) {
        if (why)
            *why = m;
        return false;
    };
    out = Fmtp();
    std::string inc;
    if (!offer.consistent(&inc))
        return reject("inconsistent offer: " + inc);

    /* channels (A.3.3: the answer's ch-recv is the offer's ch-send and v.v.) */
    if (offer.ch_send > EVS_MAX_CHANNELS || offer.ch_recv > EVS_MAX_CHANNELS)
        return reject("more than " + std::to_string(EVS_MAX_CHANNELS) + " channels offered");
    if (offer.ch_send >= 1)
        out.ch_recv = offer.ch_send;
    if (offer.ch_recv >= 1)
        out.ch_send = offer.ch_recv;

    /* the answerer's capabilities: what it can receive and send */
    const BrRange loc_recv_br = local.recv_br(), loc_send_br = local.send_br();
    const BwRange loc_recv_bw = local.recv_bw(), loc_send_bw = local.send_bw();

    if (offer.br.present()) {
        /* br: identical or a subset, in both directions */
        BrRange both, tmp;
        if (!intersect_br(loc_recv_br, loc_send_br, both) || !intersect_br(offer.br, both, tmp))
            return reject("no common bit rate");
        if (offer.br.lo == offer.br.hi && !(tmp == offer.br))
            return reject("offered bit rate not supported");
        out.br = tmp;
    } else {
        /* br-send offered: answer br-recv within it; br-recv offered: br-send */
        if (offer.br_send.present()) {
            if (!intersect_br(offer.br_send, loc_recv_br, out.br_recv))
                return reject("no common receive bit rate");
            if (offer.br_send.lo == offer.br_send.hi && !(out.br_recv == offer.br_send))
                return reject("offered send bit rate not supported");
        } else if (loc_recv_br.present()) {
            out.br_recv = loc_recv_br;
        }
        if (offer.br_recv.present()) {
            if (!intersect_br(offer.br_recv, loc_send_br, out.br_send))
                return reject("no common send bit rate");
            if (offer.br_recv.lo == offer.br_recv.hi && !(out.br_send == offer.br_recv))
                return reject("offered receive bit rate not supported");
        } else if (loc_send_br.present()) {
            out.br_send = loc_send_br;
        }
        if (out.br_send.present() && out.br_recv.present() && out.br_send == out.br_recv) {
            out.br      = out.br_send; /* "br should be used" when the same */
            out.br_send = out.br_recv = BrRange();
        }
    }

    if (offer.bw.present()) {
        BwRange both, tmp;
        if (!intersect_bw(loc_recv_bw, loc_send_bw, both) || !intersect_bw(offer.bw, both, tmp))
            return reject("no common bandwidth");
        out.bw = legal_bw(tmp, offer.bw);
        if (!intersect_bw(out.bw, offer.bw, tmp) || !(tmp == out.bw))
            return reject("no common bandwidth range of A.3.1");
    } else {
        if (offer.bw_send.present()) {
            BwRange t;
            if (!intersect_bw(offer.bw_send, loc_recv_bw, t))
                return reject("no common receive bandwidth");
            out.bw_recv = legal_bw(t, offer.bw_send);
        } else if (loc_recv_bw.present()) {
            out.bw_recv = loc_recv_bw;
        }
        if (offer.bw_recv.present()) {
            BwRange t;
            if (!intersect_bw(offer.bw_recv, loc_send_bw, t))
                return reject("no common send bandwidth");
            out.bw_send = legal_bw(t, offer.bw_recv);
        } else if (loc_send_bw.present()) {
            out.bw_send = loc_send_bw;
        }
        if (out.bw_send.present() && out.bw_recv.present() && out.bw_send == out.bw_recv) {
            out.bw      = out.bw_send;
            out.bw_send = out.bw_recv = BwRange();
        }
    }

    /* Table A.6: keep only rates some negotiated bandwidth allows */
    trim_br(out.br, out.recv_bw());
    trim_br(out.br_send, out.send_bw());
    trim_br(out.br_recv, out.recv_bw());
    if ((offer.br.present() && !out.br.present()) ||
        (offer.br_send.present() && !out.br_recv.present() && !out.br.present()) ||
        (offer.br_recv.present() && !out.br_send.present() && !out.br.present()))
        return reject("no bit rate the negotiated bandwidth allows (Table A.6)");
    if (!out.consistent(&inc))
        return reject("no consistent answer: " + inc);

    /* dtx / dtx-recv (A.3.3.1, Table A.7) */
    if (offer.dtx >= 0) {
        out.dtx = offer.dtx;
    } else if (local.dtx >= 0) {
        if (offer.dtx_recv < 0 || offer.dtx_recv == local.dtx)
            out.dtx = local.dtx;
        else
            out.dtx_recv = local.dtx;
    }
    if (out.dtx < 0 && local.dtx_recv >= 0)
        out.dtx_recv = local.dtx_recv;

    /* parameters the answerer must not change, or may add */
    out.hf_only         = offer.hf_only >= 0 ? offer.hf_only : local.hf_only;
    out.evs_mode_switch = offer.evs_mode_switch >= 0 ? offer.evs_mode_switch : local.evs_mode_switch;
    out.cmr             = offer.cmr >= -1 ? offer.cmr : local.cmr;

    /* AMR-WB IO mode-set: what both allow */
    if (offer.mode_set || local.mode_set) {
        uint16_t m = (offer.mode_set ? offer.mode_set : 0x1ff) & (local.mode_set ? local.mode_set : 0x1ff);
        if (!m)
            return reject("no common AMR-WB IO mode");
        out.mode_set = m;
    }
    if (offer.mode_change_period > 0)
        out.mode_change_period = offer.mode_change_period;
    if (offer.mode_change_neighbor >= 0)
        out.mode_change_neighbor = offer.mode_change_neighbor;

    /* the answerer's own declarations */
    out.max_red    = local.max_red;
    out.ch_aw_recv = local.ch_aw_recv;
    return true;
}

Fmtp session(const Fmtp &local, const Fmtp &remote)
{
    Fmtp out;
    /* our send range: what the peer receives, within what our own SDP says we send */
    BrRange br;
    if (!intersect_br(remote.recv_br(), local.send_br(), br))
        br = remote.recv_br(); /* inconsistent SDPs: the peer's wish wins */
    out.br_recv = br;
    BwRange bw;
    if (!intersect_bw(remote.recv_bw(), local.send_bw(), bw))
        bw = remote.recv_bw();
    out.bw_recv = bw;
    /* session-wide parameters: the answer keeps the offer's; either side's 1 counts */
    out.hf_only         = std::max(local.hf_only, remote.hf_only);
    out.evs_mode_switch = local.evs_mode_switch >= 0 ? local.evs_mode_switch : remote.evs_mode_switch;
    out.cmr             = local.cmr >= -1 ? local.cmr : remote.cmr;
    /* DTX towards the peer (Table A.7): dtx in either SDP, else the peer's dtx-recv */
    if (local.dtx >= 0)
        out.dtx = local.dtx;
    else if (remote.dtx >= 0)
        out.dtx = remote.dtx;
    else if (remote.dtx_recv >= 0)
        out.dtx = remote.dtx_recv;
    if (local.mode_set || remote.mode_set) {
        uint16_t m   = (local.mode_set ? local.mode_set : 0x1ff) & (remote.mode_set ? remote.mode_set : 0x1ff);
        out.mode_set = m ? m : (remote.mode_set ? remote.mode_set : local.mode_set);
    }
    out.ch_aw_recv       = remote.ch_aw_recv;
    out.local_ch_aw_recv = local.ch_aw_recv;
    out.max_red          = remote.max_red; /* the peer's: what it sends, and that it knows redundancy */
    out.local_max_red    = local.max_red;  /* ours: the redundancy we may send (RFC 4867 8.1, 26.114 10.2.1.6) */
    /* as the rest of this string, from the peer's side: what it sends, what it takes */
    out.ch_send = remote.ch_send;
    out.ch_recv = remote.ch_recv;
    return out;
}

static bool br_within(const BrRange &x, const BrRange &y) /* x within y; absent = all */
{
    if (!y.present())
        return true;
    if (!x.present())
        return y.lo <= 5900 && y.hi >= 128000;
    return x.lo >= y.lo && x.hi <= y.hi;
}

static bool bw_within(const BwRange &x, const BwRange &y)
{
    if (!y.present())
        return true;
    if (!x.present())
        return y.lo == BW_NB && y.hi == BW_FB;
    return x.lo >= y.lo && x.hi <= y.hi;
}

bool relay_ok(const Fmtp &s, const Fmtp &r, std::string *why)
{
    auto no = [why](const std::string &m) {
        if (why)
            *why = m;
        return false;
    };
    if (std::max(s.hf_only, 0) != std::max(r.hf_only, 0))
        return no("hf-only differs");
    if (std::max(s.evs_mode_switch, 0) != std::max(r.evs_mode_switch, 0))
        return no("evs-mode-switch differs");
    if (!br_within(s.send_br(), r.recv_br()))
        return no("the sender's bit rates " + (s.send_br().present() ? s.send_br().str() : std::string("5.9-128")) +
                  " are not within the receiver's " + r.recv_br().str());
    if (!bw_within(s.send_bw(), r.recv_bw()))
        return no("the sender's bandwidths are not within the receiver's");
    if (s.dtx != 0 && !r.dtx_towards_sender())
        return no("the receiver takes no DTX");
    if (r.cmr == 1 && s.cmr != 1)
        return no("the receiver wants a CMR in every packet (cmr=1)");
    uint16_t ms = s.mode_set ? s.mode_set : 0x1ff, mr = r.mode_set ? r.mode_set : 0x1ff;
    if (ms & ~mr)
        return no("the sender's AMR-WB IO modes are not within the receiver's mode-set");
    /* channels: what the sender sends, what the receiver takes (absent: the
     * rtpmap's count, the same on both legs: SEMS matched the payloads by it) */
    if (s.ch_send > 0 && r.ch_recv > 0 && s.ch_send != r.ch_recv)
        return no("the sender's channels (ch-send) are not the receiver's (ch-recv)");
    return true;
}

bool supported(const Fmtp &f, std::string *why)
{
    if (f.ch_send > EVS_MAX_CHANNELS || f.ch_recv > EVS_MAX_CHANNELS) {
        if (why)
            *why = "more than " + std::to_string(EVS_MAX_CHANNELS) + " channels";
        return false;
    }
    return f.consistent(why);
}

bool offer(const Fmtp &in, const Fmtp &cfg, Fmtp &out)
{
    out     = in;
    auto br = [](const BrRange &a, const BrRange &b) {
        BrRange r;
        if (!intersect_br(a, b, r))
            r = b; /* nothing in common: the configured range */
        return r;
    };
    auto bw = [](const BwRange &a, const BwRange &b) {
        BwRange r;
        if (!intersect_bw(a, b, r))
            r = b;
        return r;
    };
    out.br      = br(in.br, cfg.br);
    out.br_send = br(in.br_send, cfg.br_send);
    out.br_recv = br(in.br_recv, cfg.br_recv);
    out.bw      = bw(in.bw, cfg.bw);
    out.bw_send = bw(in.bw_send, cfg.bw_send);
    out.bw_recv = bw(in.bw_recv, cfg.bw_recv);
    /* br with br-send/br-recv: one of them came from each side; br wins */
    if (out.br.present()) {
        out.br_send = out.br_recv = BrRange();
    }
    if (out.bw.present()) {
        out.bw_send = out.bw_recv = BwRange();
    }
    auto win            = [](int c, int i, int absent) { return c != absent ? c : i; };
    out.evs_mode_switch = win(cfg.evs_mode_switch, in.evs_mode_switch, -1);
    out.hf_only         = win(cfg.hf_only, in.hf_only, -1);
    out.dtx             = win(cfg.dtx, in.dtx, -1);
    out.dtx_recv        = win(cfg.dtx_recv, in.dtx_recv, -1);
    out.max_red         = win(cfg.max_red, in.max_red, -1);
    out.cmr             = win(cfg.cmr, in.cmr, -2);
    out.ch_send         = win(cfg.ch_send, in.ch_send, -1);
    out.ch_recv         = win(cfg.ch_recv, in.ch_recv, -1);
    out.ch_aw_recv      = win(cfg.ch_aw_recv, in.ch_aw_recv, -100);
    if (cfg.mode_set)
        out.mode_set = in.mode_set && (in.mode_set & cfg.mode_set) ? (in.mode_set & cfg.mode_set) : cfg.mode_set;
    if (out.dtx >= 0 && out.dtx_recv >= 0 && out.dtx != out.dtx_recv)
        out.dtx_recv = -1;
    out.unknown.clear(); /* parameters we do not know are not passed on */
    return out.consistent();
}

bool relay_compatible(const Fmtp &a, const Fmtp &b, std::string *why)
{
    auto no = [why](const std::string &m) {
        if (why)
            *why = m;
        return false;
    };
    if (std::max(a.hf_only, 0) != std::max(b.hf_only, 0))
        return no("hf-only differs");
    if (std::max(a.evs_mode_switch, 0) != std::max(b.evs_mode_switch, 0))
        return no("evs-mode-switch differs");
    /* what one side sends must be what the other receives */
    if (!br_within(a.send_br(), b.recv_br()) || !br_within(b.send_br(), a.recv_br()))
        return no("bit rates differ (br " + a.send_br().str() + " / " + b.recv_br().str() + ")");
    if (!bw_within(a.send_bw(), b.recv_bw()) || !bw_within(b.send_bw(), a.recv_bw()))
        return no("bandwidths differ");
    if (a.dtx_towards_sender() != b.dtx_towards_sender())
        return no("dtx differs");
    if ((a.cmr == 1) != (b.cmr == 1))
        return no("cmr=1 on one side only");
    uint16_t ma = a.mode_set ? a.mode_set : 0x1ff, mb = b.mode_set ? b.mode_set : 0x1ff;
    if (ma != mb)
        return no("mode-set differs");
    if (std::max(a.ch_send, 1) != std::max(b.ch_send, 1) || std::max(a.ch_recv, 1) != std::max(b.ch_recv, 1))
        return no("channels differ");
    if ((a.ch_aw_recv == -1) != (b.ch_aw_recv == -1))
        return no("ch-aw-recv=-1 on one side only");
    return true;
}

} // namespace evs

namespace evs {

int bandwidth_kbps(const Fmtp &f, unsigned int ptime_ms, unsigned int overhead)
{
    const unsigned frames = std::max(1u, ptime_ms / 20);
    const unsigned ch     = (unsigned)std::max(1, f.ch_recv > 0 ? f.ch_recv : f.channels);
    const BrRange  r      = f.recv_br();
    const BwRange  w      = f.recv_bw();
    int32_t        hi = r.present() ? r.hi : 128000, best = 0;
    for (int32_t k : kPrimaryRates) /* the highest rate a negotiated bandwidth allows */
        if (k <= hi && (!r.present() || k >= r.lo) && k != 5900)
            for (int b = w.present() ? w.lo : BW_NB; b <= (w.present() ? w.hi : BW_FB); b++)
                if (rate_bw_allowed(k, b))
                    best = std::max(best, k);
    if (r.present() && r.hi == 5900)
        best = 7200; /* SC-VBR: up to 8.0 kbit/s frames; 7.2 is the nearest Annex Q column */
    size_t bytes = 0;
    if (best > 0) {
        size_t fb = (size_t)(best / 50 + 7) / 8;
        bytes     = 1 + frames * ch + frames * ch * fb; /* CMR, ToCs, frames */
        while (f.hf_only != 1 && is_protected_size(bytes * 8))
            bytes++; /* A.2.2.1.4.2: no protected size */
    }
    if (f.evs_mode_switch == 1) { /* AMR-WB IO, Annex K (octet-aligned AMR-WB) */
        static const int io_bits[9] = { 132, 177, 253, 285, 317, 365, 397, 461, 477 };
        int              m          = 8;
        while (m > 0 && f.mode_set && !(f.mode_set >> m & 1))
            m--;
        size_t io = 1 + frames * ch + frames * ch * (size_t)((io_bits[m] + 7) / 8);
        bytes     = std::max(bytes, io);
    }
    if (!bytes)
        return -1;
    unsigned long bits = (unsigned long)(bytes + overhead) * 8, ms = frames * 20;
    return (int)((bits + ms - 1) / ms); /* bits per ms = kbit/s, rounded up */
}

} // namespace evs

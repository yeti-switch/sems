/*
 * AmrFmtp.cpp
 *
 * SDP a=fmtp parser/emitter and offer/answer rules for AMR / AMR-WB.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "AmrFmtp.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace amr {

static void tolower_inplace(std::string &s)
{
    for (auto &c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
}

static std::string trim(const std::string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a])))
        ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1])))
        --b;
    return s.substr(a, b - a);
}

static std::vector<std::string> split(const std::string &s, char d)
{
    std::vector<std::string> out;
    size_t                   i = 0;
    while (i <= s.size()) {
        size_t j = s.find(d, i);
        if (j == std::string::npos)
            j = s.size();
        std::string t = trim(s.substr(i, j - i));
        if (!t.empty())
            out.push_back(t);
        if (j == s.size())
            break;
        i = j + 1;
    }
    return out;
}

static bool parse_uint(const std::string &s, unsigned long &out)
{
    if (s.empty())
        return false;
    for (char c : s)
        if (!std::isdigit(static_cast<unsigned char>(c)))
            return false;
    char         *end = nullptr;
    unsigned long v   = std::strtoul(s.c_str(), &end, 10);
    if (!end || *end != '\0')
        return false;
    out = v;
    return true;
}

static std::string emit_mode_set(uint16_t mask)
{
    std::string out;
    for (unsigned m = 0; m <= 15; ++m) {
        if (mask & (1u << m)) {
            if (!out.empty())
                out += ',';
            out += std::to_string(m);
        }
    }
    return out;
}

bool AmrFmtp::parse(const char *s, AmrBand band)
{
    *this = AmrFmtp{};
    if (!s || !*s)
        return true;
    const unsigned max_mode = band == AmrBand::NB ? 7 : 8;

    for (auto &tok : split(std::string(s), ';')) {
        size_t      eq   = tok.find('=');
        std::string key  = trim(eq == std::string::npos ? tok : tok.substr(0, eq));
        std::string val  = eq == std::string::npos ? std::string() : trim(tok.substr(eq + 1));
        std::string lkey = key;
        tolower_inplace(lkey);
        unsigned long n   = 0;
        bool          num = parse_uint(val, n);

        if (lkey == "octet-align") {
            present |= P_OCTET_ALIGN;
            if (!num || n > 1)
                invalid = true;
            else
                octet_align = n == 1;
        } else if (lkey == "mode-set") {
            present |= P_MODE_SET;
            uint16_t mask  = 0;
            auto     parts = split(val, ',');
            if (parts.empty())
                invalid = true;
            for (const auto &p : parts) {
                unsigned long m;
                if (!parse_uint(p, m) || m > max_mode) {
                    invalid = true;
                    continue;
                }
                mask |= static_cast<uint16_t>(1u << m);
            }
            mode_set = mask;
        } else if (lkey == "mode-change-period") {
            present |= P_MCP;
            if (!num || (n != 1 && n != 2))
                invalid = true;
            else
                mode_change_period = static_cast<uint8_t>(n);
        } else if (lkey == "mode-change-neighbor") {
            present |= P_MCN;
            if (!num || n > 1)
                invalid = true;
            else
                mode_change_neighbor = static_cast<uint8_t>(n);
        } else if (lkey == "mode-change-capability") {
            present |= P_MCC;
            if (!num || (n != 1 && n != 2))
                invalid = true;
            else
                mode_change_capability = static_cast<uint8_t>(n);
        } else if (lkey == "crc") {
            present |= P_CRC;
            if (!num || n > 1)
                invalid = true;
            else
                crc = static_cast<uint8_t>(n);
        } else if (lkey == "robust-sorting") {
            present |= P_ROBUST;
            if (!num || n > 1)
                invalid = true;
            else
                robust_sorting = static_cast<uint8_t>(n);
        } else if (lkey == "interleaving") {
            present |= P_INTERLEAVING;
            /* frames per interleaving group, 1..63 (RFC 4867 8.1) */
            if (!num || n < 1 || n > 63)
                invalid = true;
            else
                interleaving = static_cast<uint8_t>(n);
        } else if (lkey == "channels") {
            present |= P_CHANNELS;
            if (!num || n < 1 || n > 6)
                invalid = true;
            else
                channels = static_cast<uint8_t>(n);
        } else if (lkey == "max-red") {
            present |= P_MAX_RED;
            if (!num || n > 65535)
                invalid = true;
            else {
                max_red         = static_cast<uint16_t>(n);
                max_red_present = true;
            }
        } else if (lkey == "ptime") {
            if (num && n > 0 && n <= 65535)
                ptime = static_cast<uint16_t>(n);
        } else if (lkey == "maxptime") {
            if (num && n > 0 && n <= 65535)
                maxptime = static_cast<uint16_t>(n);
        } else if (!key.empty()) {
            if (!unknown.empty())
                unknown += "; ";
            unknown += tok;
        }
    }
    /* crc, robust-sorting and interleaving imply octet-aligned mode (8.1) */
    if ((crc || robust_sorting || interleaving) && !octet_align)
        invalid = true;
    return !invalid;
}

std::string AmrFmtp::emit() const
{
    AmrFmtp     def{};
    std::string out;
    auto        add = [&](const char *k, const std::string &v) {
        if (!out.empty())
            out += "; ";
        out += k;
        out += '=';
        out += v;
    };
    if (octet_align != def.octet_align)
        add("octet-align", octet_align ? "1" : "0");
    if (mode_set != 0)
        add("mode-set", emit_mode_set(mode_set));
    if (mode_change_period != def.mode_change_period)
        add("mode-change-period", std::to_string(mode_change_period));
    if (mode_change_capability != def.mode_change_capability)
        add("mode-change-capability", std::to_string(mode_change_capability));
    if (mode_change_neighbor != def.mode_change_neighbor)
        add("mode-change-neighbor", std::to_string(mode_change_neighbor));
    if (crc)
        add("crc", "1");
    if (robust_sorting)
        add("robust-sorting", "1");
    if (interleaving)
        add("interleaving", std::to_string(interleaving));
    if (max_red_present || max_red)
        add("max-red", std::to_string(max_red));
    if (ptime != def.ptime)
        add("ptime", std::to_string(ptime));
    if (maxptime != def.maxptime)
        add("maxptime", std::to_string(maxptime));
    if (!unknown.empty()) {
        if (!out.empty())
            out += "; ";
        out += unknown;
    }
    return out;
}

bool AmrFmtp::relay_compatible(const AmrFmtp &s, const AmrFmtp &r, AmrBand band)
{
    if (s.invalid || r.invalid)
        return false;
    /* RFC 4867 8.3.1: each combination of the configuration parameters is a
     * payload format of its own */
    if (s.octet_align != r.octet_align || s.crc != r.crc || s.robust_sorting != r.robust_sorting ||
        s.interleaving != r.interleaving || s.channels != r.channels)
        return false;
    uint16_t sm = s.modes(band), rm = r.modes(band);
    if (!sm || !rm)
        return false;
    if (sm & ~rm)
        return false; /* the sender may use a mode the receiver did not accept */
    bool single = mode_count(sm) == 1;
    if (r.mode_change_period == 2 && !single)
        return false;
    if (r.mode_change_neighbor == 1 && !single)
        return false;
    return true;
}

bool AmrFmtp::answer(const AmrFmtp &offer, const AmrFmtp &pref, AmrBand band, AmrFmtp &a)
{
    a = AmrFmtp{};
    if (!offer.supported())
        return false;
    /* configuration parameters unchanged */
    a.octet_align = offer.octet_align;
    a.channels    = offer.channels;
    /* mode-set: unchanged if offered (or reject); free choice otherwise */
    if (offer.mode_set) {
        if (!offer.modes(band))
            return false;
        a.mode_set = offer.mode_set;
    } else if (pref.mode_set && pref.modes(band)) {
        a.mode_set = pref.modes(band);
    }
    /* we require mode-change-period=2 only when asked to, and only if the
     * offerer can send that way (else 8.3.1 wants the payload rejected; the
     * stream is transcoded instead, which needs no restriction) */
    if (pref.mode_change_period == 2 && (offer.mode_change_capability == 2 || offer.mode_change_period == 2))
        a.mode_change_period = 2;
    if (pref.mode_change_neighbor == 1)
        a.mode_change_neighbor = 1;
    /* this plug-in can send with a mode-change period of 2 */
    a.mode_change_capability = 2;
    /* max-red: what SEMS sends; relayed from the other leg: its max-red (the
     * plug-in raises it to its own max_red setting) */
    a.max_red         = pref.max_red_present ? pref.max_red : 0;
    a.max_red_present = true;
    return true;
}

AmrFmtp AmrFmtp::offer(const AmrFmtp &in, const AmrFmtp &cfg)
{
    AmrFmtp o = cfg;
    AmrFmtp def{};
    /* what the configured parameters leave at the RFC default is taken from
     * the incoming offer, if that one is a configuration we support */
    if (in.supported()) {
        if (!cfg.has(P_OCTET_ALIGN))
            o.octet_align = in.octet_align;
        if (!cfg.has(P_MODE_SET))
            o.mode_set = in.mode_set;
        if (!cfg.has(P_MCP))
            o.mode_change_period = in.mode_change_period;
        if (!cfg.has(P_MCN))
            o.mode_change_neighbor = in.mode_change_neighbor;
        if (!cfg.has(P_MAX_RED) && in.max_red_present) {
            o.max_red         = in.max_red;
            o.max_red_present = true;
        }
    }
    o.crc = o.robust_sorting = o.interleaving = 0;
    o.channels                                = 1;
    o.mode_change_capability                  = 2;
    o.ptime                                   = def.ptime;
    o.maxptime                                = def.maxptime;
    o.invalid                                 = false;
    return o;
}

unsigned AmrFmtp::bandwidth_kbps(AmrBand band, unsigned ptime_ms, unsigned overhead) const
{
    uint16_t m   = modes(band);
    int      top = 15;
    while (top >= 0 && !(m & (1u << top)))
        --top;
    if (top < 0)
        return 0;
    const unsigned bits   = static_cast<unsigned>(num_bits(band, static_cast<uint8_t>(top)));
    const unsigned blocks = ptime_ms >= 40 ? ptime_ms / 20 : 1;
    const unsigned n      = blocks * std::max<unsigned>(1, channels); /* frames: one per channel and block */
    /* K.3: CMR (4 bits) and one ToC entry (6 bits) per frame, bandwidth-
     * efficient padded at the end; octet-aligned: each one octet, each
     * frame padded to octets */
    const unsigned      payload     = octet_align ? 1 + n + n * ((bits + 7) / 8) : (4 + n * 6 + n * bits + 7) / 8;
    const unsigned long packet_bits = (payload + overhead) * 8ul;
    const unsigned long ms          = blocks * 20ul;
    return static_cast<unsigned>((packet_bits + ms - 1) / ms); /* bit/ms = kbit/s */
}

} // namespace amr

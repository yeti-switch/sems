/*
 * AmrFmtp.h
 *
 * SDP a=fmtp parameters of AMR / AMR-WB (RFC 4867 8.1, 8.2) and the
 * offer/answer rules of RFC 4867 8.3.1 and 3GPP TS 26.114 6.2.2.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "AmrFrameTypes.h"

#include <cstdint>
#include <string>

namespace amr {

struct AmrFmtp {
    /* RFC 4867 8.1 parameters; the defaults are the RFC's */
    bool     octet_align            = false; /* default: bandwidth-efficient */
    uint16_t mode_set               = 0;     /* bit m = mode m allowed; 0 = no mode-set (all) */
    uint8_t  mode_change_period     = 1;     /* 1 or 2 */
    uint8_t  mode_change_neighbor   = 0;     /* 0 or 1 */
    uint8_t  mode_change_capability = 1;     /* 1 or 2 */
    uint8_t  crc                    = 0;     /* 0 or 1 */
    uint8_t  robust_sorting         = 0;     /* 0 or 1 */
    uint8_t  interleaving           = 0;     /* 0 = absent; else frames per block */
    uint8_t  channels               = 1;     /* 1..6 */
    uint16_t max_red                = 0;     /* ms */
    bool     max_red_present        = false;
    uint16_t ptime                  = 20;  /* ms; normally an SDP attribute */
    uint16_t maxptime               = 240; /* ms; normally an SDP attribute */
    /* something in the string could not be read (a bad value): such a payload
     * type is not accepted (RFC 4867 8.1: values out of range are errors) */
    bool invalid = false;
    /* which parameters the string had (P_* bits) */
    enum : uint32_t {
        P_OCTET_ALIGN  = 1u << 0,
        P_MODE_SET     = 1u << 1,
        P_MCP          = 1u << 2,
        P_MCN          = 1u << 3,
        P_MCC          = 1u << 4,
        P_CRC          = 1u << 5,
        P_ROBUST       = 1u << 6,
        P_INTERLEAVING = 1u << 7,
        P_CHANNELS     = 1u << 8,
        P_MAX_RED      = 1u << 9,
    };
    uint32_t present = 0;
    bool     has(uint32_t p) const { return (present & p) != 0; }
    /* parameters RFC 4867 does not define (they are dropped from answers) */
    std::string unknown;

    bool mode_allowed(uint8_t mode) const
    {
        if (mode_set == 0)
            return true;
        return mode < 16 && (mode_set & (1u << mode)) != 0;
    }
    void allow_mode(uint8_t mode) { mode_set |= static_cast<uint16_t>(1u << mode); }
    void clear_mode_set() { mode_set = 0; }

    /* The modes of this band the parameters allow (mode-set, else all). */
    uint16_t modes(AmrBand band) const
    {
        uint16_t all = band == AmrBand::NB ? 0x00ff : 0x01ff;
        return mode_set ? static_cast<uint16_t>(mode_set & all) : all;
    }

    /* Parse a `;`-separated fmtp parameter list ("octet-align=1; mode-set=0,2").
     * Names are case-insensitive; spaces around names, values and list items
     * are ignored. With a band, modes the band does not have make the string
     * invalid. Returns !invalid. */
    bool parse(const char *s, AmrBand band = AmrBand::WB);

    /* Canonical fmtp string, defaults left out. The number of channels is
     * not in it: SDP has it in a=rtpmap (RFC 4867 8.2). */
    std::string emit() const;

    /* Can this plug-in send and receive with these parameters? Not with crc,
     * robust-sorting or interleaving (RFC 4867 4.4.2, 4.4.3, 4.4.5): such
     * payload types must be left out of an answer. Up to 6 channels
     * (4.3.1; SEMS mixes them on receive and sends its audio in each). */
    bool supported() const
    {
        return !invalid && crc == 0 && robust_sorting == 0 && interleaving == 0 && channels >= 1 && channels <= 6;
    }

    /* May packets of a stream negotiated with `sender` go unchanged to a
     * receiver that negotiated `receiver` (B2BUA relay instead of transcoding)?
     * The payload configuration (octet-align, crc, robust-sorting,
     * interleaving, channels) must be the same, every mode the sender may use
     * must be one the receiver accepts, and a receiver that requires
     * mode-change-period=2 or mode-change-neighbor=1 only gets streams that
     * cannot change mode at all (one mode). */
    static bool relay_compatible(const AmrFmtp &sender, const AmrFmtp &receiver, AmrBand band);

    /* The answer to an offered payload type (RFC 4867 8.3.1). `pref` holds
     * SEMS's wishes for this leg (codec group format parameters, or what the
     * other leg negotiated): its mode-set is used only when the offer has
     * none, its mode-change-period=2 / mode-change-neighbor=1 only where the
     * offerer can honour them. Returns false if the payload type must be
     * rejected (configuration not supported, mode-set without a mode of the
     * band, invalid parameters). */
    static bool answer(const AmrFmtp &offer, const AmrFmtp &pref, AmrBand band, AmrFmtp &out);

    /* The fmtp to offer toward a leg: the configured parameters (codec
     * group), with what they leave open taken from the incoming offer of the
     * other leg (payload configuration, mode-set, mode-change restrictions,
     * max-red), so that the two legs can be relayed when the callee accepts.
     * mode-change-capability=2 is added (this plug-in can send with a
     * mode-change period of 2, RFC 4867 8.3.1). Configured parameters this
     * module does not know are kept as they are. */
    static AmrFmtp offer(const AmrFmtp &incoming, const AmrFmtp &configured);

    /* b=AS (3GPP TS 26.114 6.2.5.2, Annex K): the kbit/s, rounded up, of
     * receiving the highest mode these parameters allow in packets of
     * ptime_ms (whole 20 ms frames, at least one), with `overhead` octets of
     * IP/UDP/RTP headers per packet (40 IPv4, 60 IPv6) and no extra bandwidth
     * for redundancy. */
    unsigned bandwidth_kbps(AmrBand band, unsigned ptime_ms, unsigned overhead) const;
};

/* Number of modes in a mode bitmask. */
inline int mode_count(uint16_t m)
{
    int n = 0;
    for (; m; m &= static_cast<uint16_t>(m - 1))
        ++n;
    return n;
}

} // namespace amr

/*
 * EvsFmtp.h - EVS media type parameters (TS 26.445 A.3.1), their SDP mapping
 * (A.3.2) and the offer/answer rules (A.3.3).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace evs {

/* a bit-rate range in bit/s (5900 = SC-VBR); lo == hi for a single rate */
struct BrRange {
    int32_t     lo = 0, hi = 0; /* 0: not present */
    bool        present() const { return lo > 0; }
    bool        contains(int32_t r) const { return !present() || (r >= lo && r <= hi); }
    bool        operator==(const BrRange &o) const { return lo == o.lo && hi == o.hi; }
    std::string str() const;
};

/* a bandwidth range NB..FB (bw values: nb, wb, swb, fb, nb-wb, nb-swb, nb-fb) */
struct BwRange {
    int         lo = -1, hi = -1; /* -1: not present */
    bool        present() const { return lo >= 0; }
    bool        contains(int bw) const { return !present() || (bw >= lo && bw <= hi); }
    bool        operator==(const BwRange &o) const { return lo == o.lo && hi == o.hi; }
    std::string str() const;
};

/* the EVS bit rates of Table A.6 in ascending order (5900 first) */
extern const int32_t kPrimaryRates[12];
bool                 rate_bw_allowed(int32_t rate, int bw); /* Table A.6 */

struct Fmtp {
    /* -1: parameter not present */
    int     evs_mode_switch = -1;
    int     hf_only         = -1;
    int     dtx             = -1;
    int     dtx_recv        = -1;
    int     max_red         = -1;
    int     cmr             = -2; /* -1, 0, 1; -2 not present */
    BrRange br, br_send, br_recv;
    BwRange bw, bw_send, bw_recv;
    int     ch_send = -1, ch_recv = -1;
    int     ch_aw_recv = -100; /* -1, 0, 2, 3, 5, 7; -100 not present */
    /* not an SDP parameter: in the string session() makes for the codec, our
     * own ch-aw-recv (may we ask the peer for channel-aware mode) */
    int      local_ch_aw_recv   = -100;
    int      local_max_red      = -1; /* not SDP: our own max-red (session() string) */
    uint16_t mode_set           = 0;  /* bit i: AMR-WB IO mode i; 0: not present (all) */
    int      mode_change_period = -1, mode_change_neighbor = -1, mode_change_capability = -1;
    int      ptime = -1, maxptime = -1; /* if given inside the fmtp (they belong in a=ptime) */
    int      channels = -1;             /* a=rtpmap's channels, as SEMS appends them ("channels=<n>") */
    std::vector<std::pair<std::string, std::string>> unknown; /* ignored (A.3.1), kept */

    /* Parses an a=fmtp value ("br=13.2-24.4; bw=nb-swb; max-red=0").
     * Invalid values of known parameters make it return false (with err);
     * unknown parameters are kept and ignored. */
    static bool parse(const std::string &s, Fmtp &out, std::string *err = nullptr);
    std::string str() const; /* "br=13.2-24.4;bw=nb-swb" (unknown ones last) */

    /* A.3.1 consistency: br with br-send/br-recv identical, dtx with dtx-recv
     * identical, bit rates against bandwidths (Table A.6) ... */
    bool consistent(std::string *why = nullptr) const;

    /* the bit-rate / bandwidth range the SDP's sender wants to receive, and
     * what it will send (br/bw, else br-recv/bw-recv resp. br-send/bw-send;
     * absent: everything Table A.6 allows) */
    BrRange recv_br() const;
    BrRange send_br() const;
    BwRange recv_bw() const;
    BwRange send_bw() const;
    bool    dtx_towards_sender() const; /* may DTX be used towards the SDP's sender (A.3.3.3) */
};

/* What one side may send, from the peer's SDP (its fmtp) and ours. */
struct SendParams {
    bool     hf_only        = false;
    bool     dtx            = true;
    bool     start_amrwb_io = false;
    int      cmr            = 0; /* -1, 0, 1 */
    int32_t  br_lo = 5900, br_hi = 128000;
    int      bw_lo = 0, bw_hi = 3;
    uint16_t io_modes       = 0x1ff;
    int      ca_offset      = 0;    /* channel-aware at the start (peer's ch-aw-recv > 0) */
    bool     ca_allowed     = true; /* peer's ch-aw-recv != -1 */
    int      max_red        = 0;
    bool     may_request_ca = true; /* our ch-aw-recv != -1 (session() string) */
    int      local_max_red  = -1;   /* our max-red: the redundancy we may send, ms (-1: none given) */
    int      ch_tx = 0, ch_rx = 0;  /* channels we send / receive (A.2.5); 0: the rtpmap's */
    int      channels = 0;          /* the rtpmap's ("channels=<n>" from SEMS), 0: not given (1) */
};

/* b=AS (kbit/s, rounded up) receiving under f (the fmtp of an SDP we send)
 * needs, per 3GPP TS 26.114 Annex Q: the highest EVS Primary rate f allows
 * (with a bandwidth Table A.6 allows), Header-Full with a CMR byte, the
 * protected-size padding unless hf-only, ptime_ms/20 frames per packet, each
 * channel; with evs-mode-switch=1 also the highest AMR-WB IO mode (Annex K:
 * as AMR-WB octet-aligned); overhead: IP/UDP/RTP octets per packet. */
int bandwidth_kbps(const Fmtp &f, unsigned int ptime_ms, unsigned int overhead);

/* the most channels (ch-send / ch-recv, rtpmap EVS/16000/N) taken: SEMS is
 * mono inside; received channels are downmixed, sent ones carry the same audio */
#define EVS_MAX_CHANNELS 6

/* Our send parameters from the fmtp the codec is given (the peer's, or ours
 * when the peer sent none: SEMS passes one string, see README). */
SendParams send_params(const Fmtp &peer);

/* Picks the bit rate to start with: preferred if allowed, else the highest
 * allowed rate not above it, else the lowest allowed. */
int32_t pick_bitrate(const SendParams &p, int32_t preferred, int bw);

/* A.3.3.1 answer to an EVS offer, from the answerer's own capabilities
 * (its codec group's fmtp: the ranges it supports, its dtx/hf-only/cmr
 * choices). Returns false if the payload type must be rejected (no common
 * bit rate / bandwidth, or an offered single rate the answerer does not
 * support). */
bool answer(const Fmtp &offer, const Fmtp &local, Fmtp &out, std::string *why = nullptr);

/* The fmtp a codec instance works with, from both SDPs of the session: our
 * local one (offer or answer: session-wide br/bw/dtx/hf-only/cmr bind us too)
 * and the peer's (what it wants to receive). The result is read like a
 * peer's fmtp by send_params(): br-recv/bw-recv are our send ranges. */
Fmtp session(const Fmtp &local, const Fmtp &remote);

/* Is an EVS<->EVS relay without transcoding compatible: does what each side
 * sends fit what the other negotiated to receive (A.3.3: br, bw, hf-only,
 * evs-mode-switch, dtx, cmr, channels)? a and b are the negotiated fmtp of
 * the two legs (each as seen on its own leg). */
bool relay_compatible(const Fmtp &a, const Fmtp &b, std::string *why = nullptr);

/* One direction of a relay (the SEMS core's amci_codec_ext_t::
 * fmtp_relay_compatible): may the packets of a peer that declared `sender`
 * go unchanged to a peer that negotiated `receiver` (as session() gives it:
 * br-recv/bw-recv are what that peer receives)? */
bool relay_ok(const Fmtp &sender, const Fmtp &receiver, std::string *why = nullptr);

/* Can SEMS handle a payload type with these parameters (mono, consistent)? */
bool supported(const Fmtp &f, std::string *why = nullptr);

/* The fmtp of an offer towards the other leg: the incoming offer's
 * parameters with the configured ones (codec group) winning; bit-rate and
 * bandwidth ranges in both are intersected, so that a callee answering
 * within them can be relayed. false: no consistent merge (keep the
 * configured fmtp). */
bool offer(const Fmtp &incoming, const Fmtp &configured, Fmtp &out);

} // namespace evs

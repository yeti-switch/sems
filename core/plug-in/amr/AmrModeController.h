/*
 * AmrModeController.h
 *
 * Codec mode control of one AMR / AMR-WB call leg:
 *
 *  - the encoder mode SEMS sends: within the negotiated mode-set, following
 *    the peer's Codec Mode Requests (RFC 4867 4.3.1, 3GPP TS 26.114 10.2:
 *    a CMR is the highest mode the peer wants to receive), honouring
 *    mode-change-period and mode-change-neighbor (RFC 4867 8.1), and
 *    optionally starting with the Initial Codec Mode of TS 26.114 7.5.2.1.6;
 *  - the CMR SEMS sends: requests a lower mode from the peer when the frames
 *    it receives get lost (PLR-triggered adaptation, TS 26.114 10.3), and
 *    "no request" (15) otherwise.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "AmrFmtp.h"
#include "AmrFrameTypes.h"

#include <cstdint>

namespace amr {

enum class AmrCmrPolicy {
    /* never request a mode (CMR 15) */
    Fixed,
    /* one mode lower from 2 % loss, the lowest mode from 5 % */
    Conservative,
    /* two modes lower from 2 % loss, the lowest mode from 3 % */
    Aggressive,
};

struct AmrAdaptConfig {
    /* TS 26.114 7.5.2.1.6: start low, step up every icm_wait_frames */
    bool     icm             = false;
    unsigned icm_wait_frames = 30; /* 600 ms: Initial (Up-switch) Waiting Time */
    /* requests to the peer from the loss of the frames received */
    AmrCmrPolicy policy        = AmrCmrPolicy::Conservative;
    unsigned     window_frames = 50; /* 1 s windows */
    unsigned     up_windows    = 5;  /* that many clean windows before asking for more */
};

class AmrModeController {
  public:
    AmrModeController(AmrBand band, const AmrFmtp &negotiated, const AmrAdaptConfig &cfg = AmrAdaptConfig());

    /* ---- encoder mode (what SEMS sends) ---- */

    uint8_t encoder_mode() const { return current_mode_; }

    /* A CMR from the peer (in-band or RTCP-APP). 15: no request. Returns
     * true if the encoder mode changed at once (it may change later, in
     * tick_frame(), with mode-change-period=2 or mode-change-neighbor=1). */
    bool on_cmr_received(uint8_t cmr);

    /* Once per encoded frame, before encoding it. */
    void tick_frame();

    /* ---- CMR SEMS sends ---- */

    uint8_t outbound_cmr() const { return outbound_cmr_; }

    /* Frames received from the peer: `received` decoded, `lost` concealed
     * because their packets did not arrive. Frames during the peer's DTX
     * pauses are not losses and are not counted (in_dtx). */
    void on_rx_frames(unsigned received, unsigned lost, bool in_dtx);

    /* RTCP receiver report of the peer (fraction lost, RFC 3550: /256):
     * stateless mapping by the policy, kept for the RTCP hook. */
    void update_outbound_cmr(uint8_t fraction_lost, uint32_t jitter_samples);

    void           set_policy(AmrCmrPolicy p) { cfg_.policy = p; }
    AmrCmrPolicy   policy() const { return cfg_.policy; }
    const AmrFmtp &fmtp() const { return fmtp_; }
    uint16_t       allowed() const { return allowed_; }
    uint8_t        highest() const { return highest_allowed_(); }
    uint8_t        lowest() const { return lowest_allowed_(); }
    /* the mode the peer's requests allow (highest allowed without a request) */
    uint8_t requested_cap() const { return cmr_cap_; }
    double  last_window_loss() const { return last_loss_; }

  private:
    uint8_t highest_allowed_() const;
    uint8_t lowest_allowed_() const;
    uint8_t clamp_down_(uint8_t mode) const;    /* highest allowed <= mode, else lowest */
    uint8_t step_(uint8_t from, int dir) const; /* neighbour in the allowed set */
    uint8_t target_() const;
    bool    move_toward_(uint8_t target);

    AmrFmtp        fmtp_;
    AmrAdaptConfig cfg_;
    uint16_t       allowed_;

    uint8_t  current_mode_;
    uint8_t  cmr_cap_;  /* from the peer's CMR */
    bool     cmr_seen_; /* rate control information received (ends ICM) */
    uint8_t  icm_cap_;  /* ICM ceiling, raised step by step */
    bool     icm_done_;
    unsigned icm_frames_;
    uint32_t frame_ctr_;

    uint8_t  outbound_cmr_;
    unsigned win_rx_, win_lost_, clean_windows_;
    uint8_t  req_; /* mode requested from the peer (internal path) */
    double   last_loss_;
};

} // namespace amr

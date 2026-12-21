/*
 * AmrModeController.cpp
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "AmrModeController.h"

namespace amr {

AmrModeController::AmrModeController(AmrBand band, const AmrFmtp &negotiated, const AmrAdaptConfig &cfg)
    : fmtp_(negotiated)
    , cfg_(cfg)
    , allowed_(negotiated.modes(band))
    , current_mode_(0)
    , cmr_cap_(0)
    , cmr_seen_(false)
    , icm_cap_(0)
    , icm_done_(true)
    , icm_frames_(0)
    , frame_ctr_(0)
    , outbound_cmr_(15)
    , win_rx_(0)
    , win_lost_(0)
    , clean_windows_(0)
    , req_(0)
    , last_loss_(0)
{
    if (!allowed_)
        allowed_ = band == AmrBand::NB ? 0x00ff : 0x01ff;
    cmr_cap_      = highest_allowed_();
    req_          = highest_allowed_();
    current_mode_ = highest_allowed_();
    int n         = mode_count(allowed_);
    if (cfg_.icm && n > 1) {
        /* TS 26.114 7.5.2.1.6: 2-3 modes: the lowest; 4 or more: the 2nd lowest */
        uint8_t lo    = lowest_allowed_();
        icm_cap_      = n >= 4 ? step_(lo, +1) : lo;
        icm_done_     = false;
        current_mode_ = icm_cap_;
    }
}

uint8_t AmrModeController::highest_allowed_() const
{
    for (int m = 8; m >= 0; --m)
        if (allowed_ & (1u << m))
            return static_cast<uint8_t>(m);
    return 0;
}

uint8_t AmrModeController::lowest_allowed_() const
{
    for (int m = 0; m <= 8; ++m)
        if (allowed_ & (1u << m))
            return static_cast<uint8_t>(m);
    return 0;
}

uint8_t AmrModeController::clamp_down_(uint8_t mode) const
{
    for (int m = mode > 8 ? 8 : mode; m >= 0; --m)
        if (allowed_ & (1u << m))
            return static_cast<uint8_t>(m);
    return lowest_allowed_();
}

uint8_t AmrModeController::step_(uint8_t from, int dir) const
{
    for (int m = from + dir; m >= 0 && m <= 8; m += dir)
        if (allowed_ & (1u << m))
            return static_cast<uint8_t>(m);
    return from;
}

uint8_t AmrModeController::target_() const
{
    uint8_t t = cmr_cap_;
    if (!icm_done_ && icm_cap_ < t)
        t = icm_cap_;
    return t;
}

bool AmrModeController::move_toward_(uint8_t target)
{
    if (target == current_mode_)
        return false;
    if (fmtp_.mode_change_neighbor == 1)
        current_mode_ = step_(current_mode_, target > current_mode_ ? +1 : -1);
    else
        current_mode_ = target;
    return true;
}

bool AmrModeController::on_cmr_received(uint8_t cmr)
{
    uint8_t cap = cmr >= 15 ? highest_allowed_() : clamp_down_(cmr);
    if (cmr < 15) {
        cmr_seen_ = true;
        icm_done_ = true; /* rate control information received */
    }
    cmr_cap_ = cap;
    if (fmtp_.mode_change_period >= 2)
        return false; /* applied in tick_frame() */
    return move_toward_(target_());
}

void AmrModeController::tick_frame()
{
    frame_ctr_++;
    /* icm_frames_: frames sent at the current ICM step */
    if (!icm_done_) {
        if (icm_frames_ >= cfg_.icm_wait_frames) {
            icm_frames_ = 0;
            uint8_t up  = step_(icm_cap_, +1);
            if (up == icm_cap_ || up >= highest_allowed_())
                icm_done_ = true;
            icm_cap_ = up;
        }
        icm_frames_++;
    }
    if (fmtp_.mode_change_period >= 2 && frame_ctr_ % fmtp_.mode_change_period != 0)
        return;
    move_toward_(target_());
}

void AmrModeController::on_rx_frames(unsigned received, unsigned lost, bool in_dtx)
{
    if (cfg_.policy == AmrCmrPolicy::Fixed) {
        outbound_cmr_ = 15;
        return;
    }
    if (in_dtx)
        lost = 0;
    win_rx_ += received;
    win_lost_ += lost;
    if (win_rx_ + win_lost_ < cfg_.window_frames)
        return;
    double loss = static_cast<double>(win_lost_) / (win_rx_ + win_lost_);
    last_loss_  = loss;
    win_rx_ = win_lost_ = 0;
    uint8_t hi = highest_allowed_(), lo = lowest_allowed_();
    bool    agg = cfg_.policy == AmrCmrPolicy::Aggressive;
    if (loss >= (agg ? 0.03 : 0.05)) {
        req_           = lo;
        clean_windows_ = 0;
    } else if (loss >= 0.02) {
        req_ = step_(req_, -1);
        if (agg)
            req_ = step_(req_, -1);
        clean_windows_ = 0;
    } else if (loss < 0.01) {
        if (++clean_windows_ >= cfg_.up_windows && req_ < hi) {
            req_           = step_(req_, +1);
            clean_windows_ = 0;
        }
    } else {
        clean_windows_ = 0;
    }
    outbound_cmr_ = req_ >= hi ? 15 : req_;
}

void AmrModeController::update_outbound_cmr(uint8_t fraction_lost, uint32_t /*jitter_samples*/)
{
    if (cfg_.policy == AmrCmrPolicy::Fixed) {
        outbound_cmr_ = 15;
        return;
    }
    uint8_t hi = highest_allowed_(), lo = lowest_allowed_();
    uint8_t t;
    /* fraction_lost is /256: 5 = 2 %, 8 = 3 %, 13 = 5 % */
    if (cfg_.policy == AmrCmrPolicy::Conservative) {
        if (fraction_lost < 5)
            t = hi;
        else if (fraction_lost < 13)
            t = clamp_down_(hi > 0 ? hi - 1 : hi);
        else
            t = lo;
    } else {
        if (fraction_lost < 5)
            t = hi;
        else if (fraction_lost < 8)
            t = clamp_down_(hi >= 2 ? hi - 2 : 0);
        else
            t = lo;
    }
    outbound_cmr_ = t;
}

} // namespace amr

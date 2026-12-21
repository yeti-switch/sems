/*
 * test_mode_controller.cpp
 *
 * Unit tests for AmrModeController CMR rx/tx state machine.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../AmrModeController.h"
#include "../AmrFmtp.h"

#include <cstdio>

using namespace amr;


/* -------- CMR receive -------- */

TEST(AmrModeController, InitialModeIsHighestAllowed)
{
    AmrFmtp f;
    f.octet_align = true;
    /* mode_set=0 => all allowed */
    AmrModeController m(AmrBand::NB, f);
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 7); /* MR122 for NB */

    AmrModeController mwb(AmrBand::WB, f);
    EXPECT_EQ(static_cast<int>(mwb.encoder_mode()), 8); /* 23.85 for WB */
}

TEST(AmrModeController, InitialModeRestricted)
{
    AmrFmtp f;
    f.octet_align = true;
    f.allow_mode(0);
    f.allow_mode(2);
    f.allow_mode(5); /* highest = 5 */
    AmrModeController m(AmrBand::NB, f);
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 5);
}

TEST(AmrModeController, CmrRxChangesMode)
{
    AmrFmtp f;
    f.octet_align = true; /* all modes allowed */
    AmrModeController m(AmrBand::NB, f);
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 7);
    /* Peer requests MR475 (mode 0). */
    bool changed = m.on_cmr_received(0);
    EXPECT_TRUE(changed);
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 0);
}

TEST(AmrModeController, CmrRx15NoChange)
{
    AmrFmtp f;
    f.octet_align = true;
    AmrModeController m(AmrBand::NB, f);
    EXPECT_TRUE(!m.on_cmr_received(15));
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 7);
}

TEST(AmrModeController, CmrRxOutOfModeSetClamped)
{
    AmrFmtp f;
    f.octet_align = true;
    f.allow_mode(0);
    f.allow_mode(2);
    f.allow_mode(5);
    AmrModeController m(AmrBand::NB, f);
    /* Peer asks for mode 7, not in our set. Should clamp to the
     * nearest allowed going down => 5. Since current=5 initially, no
     * actual change. Start at mode 0 first. */
    m.on_cmr_received(0);
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 0);
    /* Now request 7 -> clamp to 5. */
    bool changed = m.on_cmr_received(7);
    EXPECT_TRUE(changed);
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 5);
}

TEST(AmrModeController, CmrRxNeighborOnly)
{
    AmrFmtp f;
    f.octet_align          = true;
    f.mode_change_neighbor = 1;
    AmrModeController m(AmrBand::NB, f);
    /* Initial mode = 7. Peer requests mode 0. Neighbor-only means
     * we can only step by 1: go to 6. */
    bool changed = m.on_cmr_received(0);
    EXPECT_TRUE(changed);
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 6);
    /* Request 0 again -> step to 5. */
    m.on_cmr_received(0);
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 5);
}

TEST(AmrModeController, CmrRxPeriod2Delayed)
{
    AmrFmtp f;
    f.octet_align        = true;
    f.mode_change_period = 2;
    AmrModeController m(AmrBand::NB, f);
    /* frame_ctr_ starts at 0. CMR=3 is pending. */
    bool changed = m.on_cmr_received(3);
    EXPECT_TRUE(!changed); /* deferred */
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 7);
    /* Tick one frame: 1 % 2 != 0, still no change. */
    m.tick_frame();
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 7);
    /* Tick second: 2 % 2 == 0, apply. */
    m.tick_frame();
    EXPECT_EQ(static_cast<int>(m.encoder_mode()), 3);
}

/* -------- CMR transmit -------- */

TEST(AmrModeController, CmrTxDefaultNoPreference)
{
    AmrFmtp f;
    f.octet_align = true;
    AmrModeController m(AmrBand::NB, f);
    /* Initial outbound_cmr=15 (no preference) before any RR. */
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 15);
}

TEST(AmrModeController, CmrTxConservativePolicy)
{
    AmrFmtp f;
    f.octet_align = true;
    AmrModeController m(AmrBand::NB, f);
    m.set_policy(AmrCmrPolicy::Conservative);

    /* < 2% loss (fl=3) -> highest mode (7). */
    m.update_outbound_cmr(3, 0);
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 7);

    /* 2-5% loss (fl=8 ~ 3%) -> one step down (6). */
    m.update_outbound_cmr(8, 0);
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 6);

    /* > 5% loss (fl=20) -> lowest (0). */
    m.update_outbound_cmr(20, 0);
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 0);
}

TEST(AmrModeController, CmrTxAggressivePolicy)
{
    AmrFmtp f;
    f.octet_align = true;
    AmrModeController m(AmrBand::NB, f);
    m.set_policy(AmrCmrPolicy::Aggressive);

    m.update_outbound_cmr(3, 0);
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 7);

    /* ~2% loss (fl=6) -> two steps down = 5. */
    m.update_outbound_cmr(6, 0);
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 5);

    /* >= 3% loss (fl=10) -> lowest. */
    m.update_outbound_cmr(10, 0);
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 0);
}

TEST(AmrModeController, CmrTxFixedPolicy)
{
    AmrFmtp f;
    f.octet_align = true;
    AmrModeController m(AmrBand::NB, f);
    m.set_policy(AmrCmrPolicy::Fixed);
    m.update_outbound_cmr(255, 1000);
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 15);
}

TEST(AmrModeController, CmrTxRespectsModeSet)
{
    AmrFmtp f;
    f.octet_align = true;
    /* Only modes 0 and 4 allowed. */
    f.allow_mode(0);
    f.allow_mode(4);
    AmrModeController m(AmrBand::NB, f);
    m.set_policy(AmrCmrPolicy::Conservative);

    m.update_outbound_cmr(0, 0); /* want 7 (highest) -> clamp to 4 */
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 4);

    /* fl=8 (2-5%) -> policy wants hi-1 = 3. mode_set has no 3/2/1; clamp
     * walks down through 3->2->1->0 and picks 0. This is the expected
     * behaviour with a sparse mode_set: "one step down from 4" in the
     * restricted set {0,4} is 0. */
    m.update_outbound_cmr(8, 0);
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 0);

    m.update_outbound_cmr(50, 0); /* want lowest (0) */
    EXPECT_EQ(static_cast<int>(m.outbound_cmr()), 0);
}

/*
 * AmrConfig.h
 *
 * Settings of the amr module, from its section in sems.conf (all optional):
 *
 *   module "amr" {
 *       dtx = yes                  # SID and NO_DATA in silence (TS 26.093, TS 26.193)
 *       initial_codec_mode = yes   # TS 26.114 7.5.2.1.6: start low, step up every 600 ms
 *       cmr = conservative         # ask the peer for lower modes on loss: off | conservative | aggressive
 *       framing_fallback = 3       # follow a peer that sends the other framing after n packets; 0: never
 *       redundancy_check = yes     # frames a payload repeats (RFC 4867 redundancy) are not decoded again
 *       nb_dc_block = yes          # AMR: DC blocker in front of the encoder (A-law silence is the homing frame)
 *       wb_dc_block = yes          # AMR-WB: the same
 *       rtcp_app = yes             # codec mode requests in RTCP-APP to peers that accept them (TS 26.114 10.2)
 *       redundancy = yes           # RFC 4867 redundancy on the peer's request (RTCP-APP) or reported loss
 *       max_red = 100              # ms, the max-red SEMS declares and keeps to (0-240, a multiple of 20)
 *   }
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "AmrCodec.h"

#include <string>

namespace amr {

struct AmrPluginConfig {
    AmrCodecConfig codec;
    AmrPluginConfig() { codec.adapt.icm = true; }
};

/* Parses the module section (libconfuse syntax, as the rest of sems.conf).
 * Returns false and sets err on an error. */
bool parse_plugin_config(const std::string &text, AmrPluginConfig &cfg, std::string &err);

} // namespace amr

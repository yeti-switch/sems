EVS codec plug-in (evs)

EVS (3GPP TS 26.441-26.451) with the RTP payload format of TS 26.445 Annex A.
The plug-in is built only when the EVS codec library is found (see "Codec
library" below); SEMS does not ship the codec.

RTP payload format and SDP (TS 26.445 A.2, A.3)

- Compact and Header-Full payloads (A.2.1, A.2.2), the 3-bit CMR and the CMR
  byte, several frames per packet, collision padding, hf-only; received
  payloads are taken as A.2.3.1 allows, whatever was negotiated
- all A.3 parameters: br, br-send, br-recv, bw, bw-send, bw-recv, hf-only,
  dtx, dtx-recv, cmr, evs-mode-switch, mode-set, ch-aw-recv, ch-send,
  ch-recv, max-red, mode-change-*; offer/answer by A.3.3.1 and Table A.7, the
  relay rule, b=AS (TS 26.114 Annex Q), through the codec extension table
  (amci_codec_ext_t) for applications such as sems-yeti
- EVS Primary 5.9 (SC-VBR) - 128 kbit/s, NB/WB/SWB/FB, EVS AMR-WB IO
  6.6 - 23.85, DTX, the decoder's concealment and comfort noise
- codec mode requests (CMR and the RTCP-APP requests of TS 26.114 10.2.1);
  channel-aware mode (partial copies sent on request, and used on receive);
  redundancy (max-red); up to 6 channels (mixed on receive, the same audio in
  each channel on send)
- EVS in AMR-WB IO mode and AMR-WB (RFC 4867) are relayed without decoding:
  the plug-in repacks the frames (amci_codec_ext_t::relay_conv_open)

Settings, all optional, in the module's section of sems.conf:

    module "evs" {
        pcm_rate = 32000    # 8000, 16000, 32000 or 48000: the codec's PCM rate.
                            # Default: SYSTEM_SAMPLECLOCK_RATE (32 kHz, up to SWB);
                            # 48000 carries FB between EVS legs
    }

Codec library

The plug-in calls the codec through the C API of libevs3gpp (evs3gpp.h, API
version 1): encoder and decoder instances per call direction, frames in the
bit order of the RTP payload (TS 26.445 A.2.2.1.3), reconfiguration of bit
rate, bandwidth and channel-aware mode, concealment of lost frames and
decoding from partial copies. The instances must be independent (SEMS runs
codecs in several threads).

libevs3gpp is the 3GPP EVS floating-point reference code (TS 26.443) behind
that API. The 3GPP code is not part of SEMS: it has no open-source licence
(TS 26.443: "No part may be reproduced except as authorized by written
permission ... All rights reserved"). Get it from 3GPP
(https://www.3gpp.org/ftp/Specs/archive/26_series/26.443/), build libevs3gpp
from it, check whether you may distribute the result, and point the SEMS
build at it:

    cmake -DEVS3GPP_PREFIX=/opt/evs3gpp ...     # include/evs3gpp.h, lib/libevs3gpp.so

Without it the evs plug-in is not built; the unit tests of the
codec-independent parts (payload format, SDP parameters, relay conversion)
run anyway (evs_unit).

EVS is covered by patents; using it may need licences.

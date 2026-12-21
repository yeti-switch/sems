AMR and AMR-WB codec plug-in (amr)

Codecs: AMR (AMR-NB, 3GPP TS 26.071 / 26.090) with opencore-amrnb, AMR-WB
(TS 26.171 / 26.190) with vo-amrwbenc and opencore-amrwb. RTP payload format
of RFC 4867, from the negotiated format parameters (a=fmtp):

- bandwidth-efficient and octet-aligned payloads, every packet checked
  strictly; a peer that sends the other framing than negotiated is decoded
  and, after framing_fallback packets, followed
- multi-frame packets both ways (ptime, maxptime), up to 12 frames
- up to 6 channels (RFC 4867 4.3.1): mixed to mono on receive, the same audio
  in every channel on send
- the discard rules of RFC 4867 4.3.2 (frame types 9-14 / 10-13), no packets
  of NO_DATA only
- crc, robust-sorting and interleaving are not supported: such payload types
  are left out of offers and answers, and not encoded or decoded
- DTX (TS 26.093 / 26.193) with the RTP marker bit on talk spurts, comfort
  noise between SID updates, lost frames concealed by the decoder
- codec mode requests: the peer's CMR (in the payload and in RTCP-APP, 3GPP
  TS 26.114 10.2.1.5) within the mode-set, mode-change-period and
  mode-change-neighbor; the Initial Codec Mode of TS 26.114 7.5.2.1.6; SEMS
  asks the peer for lower modes when its frames get lost (in-band, or in
  RTCP-APP to peers whose a=3gpp_mtsi_app_adapt lists AmrCmr)
- redundancy (RFC 4867 4.1, max-red): received payloads are placed by their
  RTP timestamp, repeats are not decoded again and fill lost packets; sent on
  the peer's RTCP-APP request or by the loss it reports
- codec homing (TS 26.071 4.2, TS 26.171), and a DC blocker in front of the
  encoders, since A-law silence decodes to the encoder homing frame
- SDP: the offer/answer rules of RFC 4867 8.3.1 and the relay rule, through
  the codec extension table (amci_codec_ext_t), for applications such as
  sems-yeti; b=AS of TS 26.114 6.2.5

Settings, all optional, in the module's section of sems.conf:

    module "amr" {
        dtx = yes                  # SID and NO_DATA in silence
        initial_codec_mode = yes   # start low, step up every 600 ms until the peer sends a CMR
        cmr = conservative         # ask for lower modes on loss: off | conservative | aggressive
        framing_fallback = 3       # follow a peer that sends the other framing after n packets; 0: never
        redundancy_check = yes     # frames a payload repeats are not decoded again
        nb_dc_block = yes          # AMR: DC blocker in front of the encoder
        wb_dc_block = yes          # AMR-WB: the same
        rtcp_app = yes             # codec mode requests in RTCP-APP to peers that accept them
        redundancy = yes           # send redundancy on request or reported loss
        max_red = 100              # ms, the max-red SEMS declares and keeps to (0-240, multiple of 20)
    }

With nb_dc_block / wb_dc_block = no, encoder homing can be triggered from the
PCM side (codec test equipment); with them on (the default), DTX starts while
an A-law leg is silent.

AMR and AMR-WB are covered by patents; using them may need licences.

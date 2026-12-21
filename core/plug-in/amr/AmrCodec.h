/*
 * AmrCodec.h
 *
 * One AMR / AMR-WB codec instance of SEMS (one direction pair of a call
 * leg): opencore-amr / vo-amrwbenc state, the RFC 4867 packetizer set up
 * from the negotiated fmtp, DTX, mode control and CMR, PLC.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "AmrFmtp.h"
#include "AmrFrameTypes.h"
#include "AmrModeController.h"
#include "AmrNbHoming.h"
#include "AmrPacketizer.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace amr {

struct AmrRxSlot;

struct AmrCodecConfig {
    /* DTX (TS 26.093 / 26.193): SID and NO_DATA during silence. TS 26.114
     * 5.2.1.2/5.2.1.3: MTSI clients shall support DTX. */
    bool dtx = true;
    /* a peer whose payloads only fit the other framing than the negotiated
     * one is followed (both directions) after this many packets; 0: never */
    unsigned framing_fallback = 3;
    /* frames a packet repeats (RFC 4867 redundancy) are not decoded again */
    bool redundancy_check = true;
    /* DC blocker in front of the encoder (see dc_x1_), AMR-NB and AMR-WB */
    bool nb_dc_block = true;
    bool wb_dc_block = true;
    /* TS 26.114 10.2.1.5: codec mode requests go in RTCP-APP (CMR 15 in the
     * payload) when the peer's SDP lists AmrCmr in a=3gpp_mtsi_app_adapt */
    bool rtcp_app = true;
    /* RFC 4867 redundancy SEMS sends: on the peer's RTCP-APP redundancy
     * request, or by the loss the peer reports when its SDP has max-red > 0;
     * no frame older than max_red ms (SEMS's own max-red in its SDP) */
    bool           redundancy = true;
    unsigned       max_red    = 100;
    AmrAdaptConfig adapt;
};

class AmrCodec {
  public:
    /* fmtp: the negotiated parameters (AmPlugIn::effectiveFmtp(), with
     * "channels=<n>" from a=rtpmap and the remote's "maxptime=<ms>"); empty
     * means the RFC 4867 defaults. */
    static AmrCodec *create(AmrBand band, const char *fmtp, const AmrCodecConfig &cfg = AmrCodecConfig());

    ~AmrCodec();

    /* Encode `nframes` 20 ms frames of (mono) PCM (160 / 320 samples each)
     * into one RTP payload: each frame-block has the frame once per channel,
     * redundant frame-blocks may precede the new ones (tx_ts_back()).
     * Returns its length, 0 when there is nothing to send (only NO_DATA
     * during DTX), <0 on error. */
    int encode_frames(uint8_t *out, size_t out_cap, const int16_t *pcm, unsigned nframes);
    int encode(uint8_t *out, size_t out_cap, const int16_t *pcm) { return encode_frames(out, out_cap, pcm, 1); }
    /* samples the last payload starts before the audio just encoded (its
     * redundant frame-blocks): the RTP timestamp is that much earlier */
    unsigned tx_ts_back() const { return ts_back_; }

    /* The RTP timestamp of the payload decode() gets next
     * (amci_codec_ext_t::rx_ts). With it, frames a payload repeats are
     * known by their time, and a gap before a payload is concealed before the
     * payload is decoded (the PCM is kept for SEMS's PLC call that follows). */
    void on_rx_ts(uint32_t ts)
    {
        rx_ts_     = ts;
        rx_ts_set_ = true;
    }

    /* Decode one RTP payload (any number of frame-blocks) to mono PCM (the
     * channels mixed). Returns the PCM bytes written, <0 if the payload cannot
     * be read at all. */
    int decode(int16_t *out_pcm, size_t out_cap_bytes, const uint8_t *in, size_t in_size);

    /* Concealment for `want_bytes` of missing audio (lost packets, DTX
     * pauses): whole frames of NO_DATA through the decoder (TS 26.093 /
     * 26.193 RX DTX handling: substitution and muting in speech, comfort
     * noise in a pause). Returns the bytes written. */
    int conceal(int16_t *out_pcm, size_t out_cap_bytes, size_t want_bytes);
    int conceal_one_frame(int16_t *out_pcm)
    {
        return conceal(out_pcm, samples_per_frame(band_) * 2, samples_per_frame(band_) * 2);
    }

    /* PCM samples an RTP payload decodes to (frames2samples). */
    size_t samples_in_payload(const uint8_t *in, size_t in_size) const;

    AmrBand        band() const { return band_; }
    unsigned       channels() const { return channels_; }
    bool           octet_aligned() const { return packetizer_.octet_aligned(); }
    const AmrFmtp &negotiated_fmtp() const { return fmtp_; }
    bool           supported() const { return fmtp_.supported(); }
    uint8_t        outbound_cmr() const { return mode_ctrl_->outbound_cmr(); }
    uint8_t        encoder_mode() const { return mode_ctrl_->encoder_mode(); }
    bool           dtx_enabled() const { return cfg_.dtx; }
    void           set_dtx(bool on) { cfg_.dtx = on; }
    unsigned       max_frames_per_packet() const { return max_frames_; }

    /* true if the last encode_frames() started a talk spurt (RTP marker) */
    bool last_encode_was_talkspurt_start() const { return talkspurt_start_; }
    bool take_marker_flag()
    {
        bool f          = marker_pending_;
        marker_pending_ = false;
        return f;
    }

    uint64_t encoded_speech_frames() const { return stat_speech_; }
    uint64_t encoded_sid_frames() const { return stat_sid_; }
    uint64_t encoded_no_data_frames() const { return stat_no_data_; }
    uint64_t framing_switches() const { return stat_framing_switches_; }
    uint64_t redundant_frames() const { return stat_redundant_; }
    uint64_t discarded_packets() const { return stat_discarded_; }
    uint64_t concealed_frames() const { return stat_concealed_; }
    /* redundant frame-blocks sent */
    uint64_t redundant_frames_sent() const { return stat_red_sent_; }

    /* The peer's RTCP report block on the stream SEMS sends: drives the
     * redundancy SEMS sends (fraction lost /256), when the peer's max-red
     * allows it and no RTCP-APP redundancy request came */
    void on_rtcp_feedback(uint8_t fraction_lost, uint32_t cumulative_lost, uint32_t jitter_samples, uint32_t rtt_usec);
    /* CMR from an RTCP-APP packet (TS 26.114 10.2.1.5) */
    void on_rtcp_app_cmr(uint8_t cmr);
    /* all RTCP-APP '3GM7' requests of a packet: CMR (10.2.1.5), redundancy
     * (10.2.1.3); frame aggregation is SEMS's ptime and stays */
    void     on_rtcp_app_received(const uint8_t *data, size_t len);
    uint8_t  last_fraction_lost() const { return last_fraction_lost_; }
    uint32_t last_jitter_samples() const { return last_jitter_samples_; }
    uint32_t last_rtt_usec() const { return last_rtt_usec_; }
    /* the chunk offsets (bit 0: the previous packet's frames) repeated now */
    uint16_t tx_redundancy_mask() const;

    /* the peer's a=3gpp_mtsi_app_adapt request names (TS 26.114 10.2.3),
     * NULL when RTCP is off: with AmrCmr our codec mode requests go in
     * RTCP-APP and the payload's CMR is 15 (10.2.1.5) */
    void set_peer_app_adapt(const char *req_names);
    bool rtcp_app_cmr_in_use() const { return app_cmr_peer_ && cfg_.rtcp_app; }
    /* RTCP-APP requests to send now (after encode_frames()): the codec mode
     * request when it changed, repeated twice 3 s apart; 0 if none */
    unsigned rtcp_app_request(uint8_t *data, unsigned size);
    /* encoder / decoder homings (TS 26.071; AMR-NB: AmrNbHoming) */
    uint64_t encoder_homings() const { return nb_enc_ ? nb_enc_->homings() : 0; }
    uint64_t decoder_homings() const { return nb_dec_.empty() ? 0 : nb_dec_[0]->homings(); }

    const AmrModeController &mode_controller() const { return *mode_ctrl_; }
    AmrModeController       &mode_controller() { return *mode_ctrl_; }

  private:
    explicit AmrCodec(AmrBand band);

    /* one frame-block, mono out (channels mixed) */
    void             decode_block(const AmrFrame *f, int16_t *out);
    void             conceal_block(int16_t *out);
    void             decode_one(unsigned ch, const AmrFrame &f, int16_t *out);
    void             conceal_one(unsigned ch, int16_t *out);
    void             remember(const AmrFrame *f, uint8_t kind, const int16_t *pcm);
    const AmrRxSlot *slot_at(uint32_t ts) const;
    /* which framing to read `in` with (-1: neither fits strictly) */
    int  framing_of(const uint8_t *in, size_t in_size) const;
    void apply_cmr(uint8_t cmr);

    AmrBand                                 band_;
    AmrCodecConfig                          cfg_;
    AmrPacketizer                           packetizer_;
    AmrFmtp                                 fmtp_;
    std::unique_ptr<AmrModeController>      mode_ctrl_;
    unsigned                                channels_;
    void                                   *encoder_ctx_; /* AMR-WB */
    std::vector<void *>                     wb_dec_;      /* AMR-WB, one per channel */
    std::unique_ptr<NbEncoder>              nb_enc_;      /* AMR-NB: opencore with codec homing */
    std::vector<std::unique_ptr<NbDecoder>> nb_dec_;
    unsigned                                max_frames_; /* frame-blocks per packet */

    /* DC blocker in front of the encoder. G.711 A-law silence (0xD5)
     * decodes to a constant +8, and a frame of +8 is exactly the encoder
     * homing frame (TS 26.071 / 26.171): an encoder with codec homing
     * (vo-amrwbenc, AmrNbHoming for AMR-NB) resets on every such frame
     * and sends the decoder homing frame as speech, so DTX never starts while
     * the other leg is silent. The blocker (-3 dB at 13 Hz, below the
     * encoders' own high-pass filters) takes the offset away; the price is
     * that encoder homing cannot be triggered from the PCM side (test
     * equipment). nb_dc_block / wb_dc_block = no turn it off. */
    int32_t  dc_x1_, dc_y1_;
    bool     in_silence_;
    bool     talkspurt_start_;
    bool     marker_pending_;
    bool     rx_in_dtx_;
    unsigned other_framing_run_;
    uint8_t  rtcp_app_cmr_;
    uint8_t  inband_cmr_;
    /* RTCP-APP sending (TS 26.114 10.2.1.5) */
    bool     app_cmr_peer_; /* the peer accepts RTCP_APP_CMR */
    uint8_t  app_cmr_sent_; /* last CMR sent in RTCP-APP (15: none) */
    unsigned app_repeats_;  /* repetitions of it still to send */
    unsigned app_frames_;   /* frames since it was last sent */

    /* receive side: the last frame-blocks decoded / concealed, by time */
    static constexpr unsigned    kHistory = 16;
    static constexpr unsigned    kMaxCh   = 6;
    std::unique_ptr<AmrRxSlot[]> hist_; /* kHistory slots */
    unsigned                     hist_n_, hist_pos_;
    uint32_t                     rx_ts_; /* from on_rx_ts() */
    bool                         rx_ts_set_;
    bool                         next_ts_known_;
    uint32_t                     next_ts_; /* time of the next frame-block expected */
    /* gap concealed ahead of a payload, for the PLC call that follows */
    static constexpr unsigned  kPreMax = 10;
    std::unique_ptr<int16_t[]> pre_pcm_;
    unsigned                   pre_n_, pre_pos_;

    /* send side: the last frame-blocks sent (one frame: channels are copies) */
    static constexpr unsigned kTxHistory = 12;
    AmrFrame                  tx_hist_[kTxHistory];
    unsigned                  tx_hist_n_, tx_hist_pos_;
    unsigned                  ts_back_;
    bool                      app_red_set_; /* the peer sent an RTCP-APP redundancy request */
    uint16_t                  app_red_mask_;
    unsigned                  auto_red_level_; /* 0..2 chunks, from the peer's reports */
    unsigned                  low_loss_reports_;

    uint64_t stat_speech_, stat_sid_, stat_no_data_, stat_framing_switches_, stat_redundant_, stat_discarded_,
        stat_concealed_, stat_red_sent_;
    uint8_t  last_fraction_lost_;
    uint32_t last_cumulative_lost_, last_jitter_samples_, last_rtt_usec_;
};

} // namespace amr

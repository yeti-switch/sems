/*
 * EvsSession.h - one EVS codec instance of a SEMS RTP stream: the encoder
 * and the decoder (libevs3gpp), the payload format, the negotiated
 * parameters, CMR handling (TS 26.445 A.2.1.2.1, A.2.2.1.1), DTX and
 * concealment. No SEMS dependency: the plug-in glue and the unit tests use it.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "EvsFmtp.h"
#include "EvsPayload.h"
#include "EvsRtcpApp.h"
#include "evs3gpp.h"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

namespace evs {

struct SessionOptions {
    int     pcm_rate          = 32000; /* PCM in/out: SEMS's internal rate */
    int32_t preferred_bitrate = 13200;
    int     max_bw            = BW_SWB; /* encoder input bandwidth cap */
    int     frames_per_packet = 1;      /* ptime / 20 */
    int     channels          = 1;      /* the payload's (rtpmap EVS/16000/N), unless ch-send / ch-recv say */
    /* channel-aware receiving: when the peer sends partial copies (offset
     * 2..7 frames), decode that many frames late, so that a lost frame can be
     * decoded from its partial copy in a later one (TS 26.448 / the 3GPP JBM)
     * instead of concealed. 0: never (lost frames are concealed at once).
     * Needs the payloads' RTP timestamps (on_rx_ts(): codec extension rx_ts),
     * so that a gap is concealed before the payload after it. The delay starts at a CA frame in the stream's first
     * second or at a talk spurt after DTX, where the inserted frames are hardly heard. */
    int ca_rx_max_offset = 7;
    /* receiver-driven adaptation (TS 26.114 10.2, 10.2.1.9): when at least
     * adapt_loss_on of the last 100 frames the peer sent in speech were lost,
     * ask it for channel-aware mode (EVS Primary WB/SWB; CMR and RTCP-APP), or
     * for AMR-WB IO 12.65 at most (AMR-WB IO); when below adapt_loss_off for
     * 5 s, ask for what it sent before. 0: off */
    double adapt_loss_on = 0.03, adapt_loss_off = 0.01;
};

struct SessionStats {
    unsigned long rx_packets = 0, rx_frames = 0, rx_bad = 0, rx_lost = 0, rx_cmr = 0, rx_cmr_ignored = 0;
    unsigned long rx_compact = 0, rx_hf = 0, rx_io = 0, rx_sid = 0, rx_no_data = 0;
    unsigned long tx_packets = 0, tx_frames = 0, tx_sid = 0, tx_no_data = 0, tx_io = 0;
    unsigned long codec_errors    = 0;
    unsigned long rx_partial_used = 0;            /* lost frames decoded from a partial copy */
    unsigned long rx_app = 0, rx_app_ignored = 0; /* RTCP-APP requests received */
    unsigned long tx_adapt      = 0;              /* adaptation requests made (CMR / RTCP-APP) */
    unsigned long rx_redundant  = 0;              /* frames received again (redundancy), not decoded */
    unsigned long tx_red_frames = 0;              /* frames sent again (redundancy) */
    int           rx_ca_delay   = 0;              /* frames decoding runs late (channel-aware receiving) */
};

class Session {
  public:
    /* fmtp: the string SEMS gives the codec (see send_params()) */
    static Session *create(const std::string &fmtp, const SessionOptions &opt, std::string *err = nullptr);
    ~Session();

    int pcm_frame_samples() const { return opt_.pcm_rate / 50; }

    /* Encodes frames_per_packet frames of PCM (pcm_frame_samples() each) into
     * one RTP payload. Returns its size, 0 if nothing is to be sent (DTX), -1
     * on error. */
    int encode(const int16_t *pcm, size_t samples, uint8_t *out, size_t cap);

    /* Decodes one RTP payload; returns the number of samples written (20 ms of
     * PCM per frame), -1 for an invalid payload. */
    int decode(const uint8_t *payload, size_t len, int16_t *pcm, size_t cap_samples);

    /* number of PCM samples a payload decodes to (0 if invalid) */
    size_t samples_in_payload(const uint8_t *payload, size_t len) const;

    /* concealment of samples missing samples (multiples of 20 ms) */
    int conceal(int16_t *pcm, size_t samples);

    /* a CMR to send to the peer with the next packet (our receive wishes) */
    void request(const Cmr &c)
    {
        pending_cmr_     = c;
        has_pending_cmr_ = true;
    }

    /* applies a CMR received from the peer (A.2.2.1.1); false if ignored */
    bool apply_cmr(const Cmr &c) { return apply_request(c, false); }

    /* RTCP-APP codec control requests from the peer (TS 26.114 10.2.1; the
     * data after the name "3GM7"): rate, bandwidth, channel-aware, AMR-WB IO
     * <-> Primary switching, CMR in AMR-WB IO; they apply also with cmr=-1
     * (26.114 7.3.2: RTCP-APP is then the way to adapt). false if none applied */
    bool apply_rtcp_app(const uint8_t *d, size_t len);

    /* our requests to send in an RTCP-APP packet (TS 26.114 10.2.1, the ones
     * the peer takes, unpadded), taken once; 0 if none */
    size_t take_rtcp_app(uint8_t *out, size_t cap);

    /* the RTP timestamp of the payload decode() gets next (codec extension
     * rx_ts): frames a payload repeats (redundancy) are known by their time
     * and not decoded again, and a gap before a payload is concealed before
     * it is decoded (conceal() then hands that audio over) */
    void on_rx_ts(uint32_t ts)
    {
        rx_ts_     = ts;
        rx_ts_set_ = rx_ts_seen_ = true;
    }

    /* the RTCP-APP requests the peer takes (its a=3gpp_mtsi_app_adapt, TS
     * 26.114 10.2.3), NULL: RTCP off */
    void rtcp_app_peer(const char *names);

    /* redundancy sent (TS 26.114 10.2.1.6): earlier frames repeated in front
     * of the current ones when the peer asks (RTCP-APP redundancy request) or
     * reports loss (RTCP RR), within our max-red and only if the peer's SDP
     * has max-red > 0. tx_ts_back(): RTP clock units the last payload begins
     * before its current frames */
    unsigned int tx_ts_back() const { return tx_ts_back_; }
    void         rtcp_rr(unsigned int fraction_lost); /* 0..255 */
    int          red_mask() const;                    /* the redundancy in effect (bit 0: the previous packet) */

    /* the adaptation state: 0 none, 1 asked for channel-aware, 2 asked for a lower AMR-WB IO mode */
    int adapt_state() const { return adapt_state_; }

    /* RTP marker bit of the packet encode() just made (A.1: its first frame
     * is the first speech frame of a talk spurt) */
    bool marker() const { return marker_; }

    int                 tx_channels() const { return ch_tx_; }
    int                 rx_channels() const { return ch_rx_; }
    bool                amrwb_io() const { return io_; }
    int32_t             bitrate() const { return io_ ? frame_bitrate(true, (uint8_t)io_mode_) : bitrate_; }
    int                 bandwidth() const { return bw_; }
    bool                dtx() const { return dtx_; }
    bool                hf_only() const { return sp_.hf_only; }
    const SendParams   &params() const { return sp_; }
    const SessionStats &stats() const { return st_; }
    std::string         describe() const;

  private:
    Session() = default;
    bool reconfigure_encoder();
    bool apply_request(const Cmr &c, bool rtcp);
    void rx_adapt(bool lost);
    void ask(const Cmr &c, const AppRequests &app);

    SessionOptions opt_;
    SendParams     sp_;
    evs3gpp_enc   *enc_ = nullptr;
    evs3gpp_dec   *dec_ = nullptr;
    /* channels (A.2.5): received ones downmixed (a decoder each), sent ones the same audio */
    int                        ch_tx_ = 1, ch_rx_ = 1;
    std::vector<evs3gpp_dec *> ch_dec_; /* channels 2.. */

    bool    io_        = false; /* sending EVS AMR-WB IO */
    int     io_mode_   = 8;
    int32_t bitrate_   = 13200;  /* EVS Primary rate */
    int     bw_        = BW_SWB; /* EVS Primary max bandwidth */
    int     ca_offset_ = 0;
    bool    ca_hi_     = true;
    bool    dtx_       = true;

    bool marker_      = false;
    bool prev_speech_ = false; /* the last frame sent was speech */

    bool has_pending_cmr_ = false;
    Cmr  pending_cmr_;

    /* receive side: frames (or losses) waiting to be decoded, oldest first */
    struct RxSlot {
        bool  lost = true; /* missing: concealed, or decoded from a later partial copy */
        Frame f;
        int   partial = 0; /* f carries a partial copy of the frame this many before it */
    };
    std::deque<RxSlot> line_;
    int                ca_delay_ = 0;
    bool               rx_quiet_ = true; /* nothing yet, or the last frame was SID / NO_DATA */
    unsigned long      rx_slots_ = 0;
    int                ca_seen_  = 0; /* the last partial-copy offset received */

    /* adaptation: speech slots of the last 100 (1 = lost), what the peer sent */
    std::deque<uint8_t> loss_win_;
    unsigned            loss_n_      = 0;
    int                 adapt_state_ = 0;
    unsigned long       adapt_since_ = 0;
    Cmr                 adapt_back_; /* what to ask for when loss is gone */
    int                 rx_last_rate_ = 0, rx_last_bw_ = -1, rx_last_io_mode_ = -1;
    unsigned            cmr_repeat_ = 0; /* the pending CMR goes in this many more packets */
    AppRequests         app_out_;
    bool                has_app_out_ = false;

    /* receiving by RTP time (rx_ts): what was played, a gap concealed ahead */
    static const uint32_t kRtpFrame  = 320;              /* 20 ms at the 16 kHz RTP clock */
    static const size_t   kRxHistory = 16, kPreMax = 13; /* 320 ms back; gaps up to 260 ms */
    struct RxHist {
        uint32_t ts    = 0;
        bool     valid = false;
        int16_t  pcm[960];
    };
    RxHist         rx_hist_[kRxHistory];
    size_t         rx_hist_pos_ = 0;
    uint32_t       rx_ts_ = 0, next_ts_ = 0;
    bool           rx_ts_set_ = false, rx_ts_seen_ = false, next_ts_known_ = false;
    int16_t        pre_pcm_[kPreMax * 960];
    size_t         pre_n_ = 0, pre_pos_ = 0;
    unsigned       app_peer_ = 0; /* bit i: RTCP-APP request ID i the peer takes */
    void           produce(Frame *blk, int16_t *out);
    void           remember(uint32_t ts, const int16_t *pcm);
    const int16_t *played(uint32_t ts) const;

    /* redundancy */
    int                            red_req_mask_ = 0;     /* RTCP-APP redundancy request */
    bool                           red_loss_     = false; /* the peer reports loss */
    unsigned int                   tx_ts_back_   = 0;
    std::deque<std::vector<Frame>> tx_hist_; /* the frames of earlier packets, newest first */
    void                           rx_push(RxSlot &&s);
    int                            rx_pop(int16_t *pcm);

    SessionStats st_;
};

} // namespace evs

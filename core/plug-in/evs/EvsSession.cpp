/*
 * EvsSession.cpp - per-stream EVS codec state
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "EvsSession.h"

#include <algorithm>
#include <cstring>

namespace evs {

static int highest_io_mode(uint16_t modes)
{
    for (int m = 8; m >= 0; m--)
        if (modes & (1u << m))
            return m;
    return 2; /* 12.65 */
}

Session *Session::create(const std::string &fmtp, const SessionOptions &opt, std::string *err)
{
    Fmtp f;
    if (!Fmtp::parse(fmtp, f, err))
        f = Fmtp(); /* unusable fmtp: the defaults of A.3.1 */

    Session *s                = new Session();
    s->opt_                   = opt;
    s->opt_.frames_per_packet = std::max(1, std::min(opt.frames_per_packet, 12));
    s->sp_                    = send_params(f);
    s->dtx_                   = s->sp_.dtx;
    s->io_                    = s->sp_.start_amrwb_io;
    s->io_mode_               = highest_io_mode(s->sp_.io_modes);
    int cap                   = std::min(opt.max_bw, (int)BW_SWB + (opt.pcm_rate >= 48000 ? 1 : 0));
    if (opt.pcm_rate <= 8000)
        cap = BW_NB;
    else if (opt.pcm_rate <= 16000)
        cap = std::min(cap, (int)BW_WB);
    s->bw_      = std::max(s->sp_.bw_lo, std::min(s->sp_.bw_hi, cap));
    s->bitrate_ = pick_bitrate(s->sp_, opt.preferred_bitrate, s->bw_);
    if (s->sp_.ca_offset && s->bitrate_ == 13200 && (s->bw_ == BW_WB || s->bw_ == BW_SWB)) {
        s->ca_offset_ = s->sp_.ca_offset;
        s->ca_hi_     = true; /* A.3.1 NOTE 4: initialised to HI */
    }

    evs3gpp_enc_cfg c = {};
    c.input_fs        = opt.pcm_rate;
    c.bitrate         = s->io_ ? frame_bitrate(true, (uint8_t)s->io_mode_) : s->bitrate_;
    c.max_bw          = s->bw_;
    c.dtx             = s->dtx_ ? 1 : 0;
    c.sid_interval    = 0;
    c.rf_offset       = s->io_ ? 0 : s->ca_offset_;
    c.rf_fec_hi       = s->ca_hi_ ? 1 : 0;
    s->enc_           = evs3gpp_enc_create(&c);
    s->dec_           = evs3gpp_dec_create(opt.pcm_rate);
    int chans         = std::max(1, std::min(s->sp_.channels > 0 ? s->sp_.channels : opt.channels, EVS_MAX_CHANNELS));
    s->ch_tx_         = s->sp_.ch_tx > 0 ? s->sp_.ch_tx : chans;
    s->ch_rx_         = s->sp_.ch_rx > 0 ? s->sp_.ch_rx : chans;
    for (int i = 1; i < s->ch_rx_; i++)
        s->ch_dec_.push_back(evs3gpp_dec_create(opt.pcm_rate));
    if (!s->enc_ || !s->dec_) {
        if (err)
            *err = "codec initialisation failed";
        delete s;
        return nullptr;
    }
    return s;
}

Session::~Session()
{
    evs3gpp_enc_destroy(enc_);
    evs3gpp_dec_destroy(dec_);
    for (evs3gpp_dec *d : ch_dec_)
        evs3gpp_dec_destroy(d);
}

bool Session::reconfigure_encoder()
{
    int32_t rate = io_ ? frame_bitrate(true, (uint8_t)io_mode_) : bitrate_;
    int     ca   = (!io_ && bitrate_ == 13200 && (bw_ == BW_WB || bw_ == BW_SWB)) ? ca_offset_ : 0;
    return evs3gpp_enc_reconfigure(enc_, rate, bw_, ca, ca_hi_ ? 1 : 0) == 0;
}

bool Session::apply_request(const Cmr &c, bool rtcp)
{
    if (!c.valid() || c.is_no_req())
        return false; /* NO_REQ: ignored; reserved code points: ignored */
    st_.rx_cmr++;
    auto ignored = [this]() {
        st_.rx_cmr_ignored++;
        return false;
    };
    if (c.is_amrwb_io()) {
        int m = c.io_mode();
        if (!(sp_.io_modes & (1u << m)))
            return ignored(); /* not in the negotiated mode-set */
        if (io_ && io_mode_ == m)
            return true;
        io_      = true;
        io_mode_ = m;
        return reconfigure_encoder();
    }
    if (sp_.cmr == -1 && !rtcp)
        return ignored(); /* cmr=-1: no EVS Primary CMR in this session */
    int32_t r = c.bitrate();
    int     b = c.bw();
    if (r < sp_.br_lo || r > sp_.br_hi || b < sp_.bw_lo || b > sp_.bw_hi || !rate_bw_allowed(r, b))
        return ignored(); /* does not comply with the negotiated parameters */
    if (c.is_channel_aware()) {
        if (!sp_.ca_allowed)
            return ignored();
        ca_offset_ = c.ca_offset();
        ca_hi_     = c.ca_hi();
    } else {
        ca_offset_ = 0;
    }
    io_      = false;
    bitrate_ = r;
    bw_      = b;
    return reconfigure_encoder();
}

int Session::encode(const int16_t *pcm, size_t samples, uint8_t *out, size_t cap)
{
    const size_t fs = (size_t)pcm_frame_samples();
    size_t       nf = samples / fs;
    if (nf == 0)
        return -1;
    std::vector<Frame> frames;
    frames.reserve(nf);
    for (size_t i = 0; i < nf; i++) {
        uint8_t            buf[EVS3GPP_MAX_FRAME_BYTES];
        evs3gpp_frame_info fi;
        int                b = evs3gpp_enc_encode(enc_, pcm + i * fs, buf, &fi);
        if (b < 0) {
            st_.codec_errors++;
            return -1;
        }
        Frame f;
        f.amrwb_io = fi.amrwb_io;
        f.ft       = (uint8_t)fi.ft;
        f.data.assign(buf, buf + b);
        if (f.is_no_data())
            st_.tx_no_data++;
        else if (f.is_sid())
            st_.tx_sid++;
        if (f.amrwb_io)
            st_.tx_io++;
        frames.push_back(std::move(f));
    }
    /* channels (A.2.5): the same frame in each, frame-block by frame-block */
    if (ch_tx_ > 1) {
        std::vector<Frame> blocks;
        for (const Frame &f : frames)
            for (int c = 0; c < ch_tx_; c++)
                blocks.push_back(f);
        frames.swap(blocks);
    }

    /* redundancy (TS 26.114 10.2.1.6): the payload chunks the mask selects,
     * oldest first, in front of the current one; chunks not selected in
     * between as NO_DATA; no frame older than our max-red */
    tx_ts_back_              = 0;
    const int          mask  = red_mask();
    std::vector<Frame> chunk = frames; /* the current chunk, for the history */
    if (mask) {
        int ms_per_chunk = 20 * (int)nf, oldest = 0;
        for (int k = 1; k <= 12; k++)
            if ((mask >> (k - 1) & 1) && k <= (int)tx_hist_.size() && k * ms_per_chunk <= sp_.local_max_red)
                oldest = k;
        std::vector<Frame> red;
        for (int k = oldest; k >= 1; k--) {
            const std::vector<Frame> &c   = tx_hist_[(size_t)k - 1];
            bool                      use = mask >> (k - 1) & 1;
            for (const Frame &f : c) {
                red.push_back(use ? f : Frame());
                st_.tx_red_frames += use && !f.is_no_data();
            }
        }
        size_t lead = 0; /* leading NO_DATA frame-blocks are not sent: the timestamp moves on */
        while (lead + (size_t)ch_tx_ <= red.size() && red[lead].is_no_data())
            lead += (size_t)ch_tx_;
        red.erase(red.begin(), red.begin() + (long)lead);
        tx_ts_back_ = (unsigned int)(red.size() / (size_t)ch_tx_) * 320; /* 20 ms at the 16 kHz RTP clock */
        frames.insert(frames.begin(), red.begin(), red.end());
    }
    tx_hist_.push_front(std::move(chunk));
    while (tx_hist_.size() > 12)
        tx_hist_.pop_back();

    /* A.2.2.1.2: trailing NO_DATA frame-blocks are not sent (leading ones stay:
     * the RTP timestamp is the first frame's) */
    while (frames.size() >= (size_t)ch_tx_ && frames.back().is_no_data())
        frames.resize(frames.size() - (size_t)ch_tx_); /* whole frame-blocks */

    bool send_cmr = has_pending_cmr_ && !(sp_.cmr == -1 && !io_ && !pending_cmr_.is_amrwb_io());
    marker_       = false;
    if (frames.empty() && !send_cmr) {
        prev_speech_ = false;
        tx_ts_back_  = 0;
        return 0; /* DTX: nothing to send */
    }
    if (frames.empty()) /* a packet with only NO_DATA, to send the CMR now */
        frames.assign((size_t)ch_tx_, Frame());

    PackOptions po;
    po.hf_only  = sp_.hf_only;
    po.cmr_byte = sp_.cmr == 1; /* cmr=1: a CMR in each packet */
    size_t n    = pack(frames, send_cmr ? &pending_cmr_ : nullptr, po, out, cap);
    if (n == 0) {
        st_.codec_errors++;
        return -1;
    }
    if (send_cmr) {
        if (cmr_repeat_ > 0)
            cmr_repeat_--;
        else
            has_pending_cmr_ = false;
    }
    /* A.1: M=1 when the first frame-block is the first speech frame of a talk
     * spurt (with redundancy: the first of the current frames) */
    {
        size_t first = tx_ts_back_ / 320 * (size_t)ch_tx_;
        marker_      = first < frames.size() && frames[first].is_speech() && !prev_speech_;
        prev_speech_ = first < frames.size() && frames.back().is_speech();
    }
    st_.tx_packets++;
    st_.tx_frames += frames.size();
    return (int)n;
}

size_t Session::samples_in_payload(const uint8_t *payload, size_t len) const
{
    Packet p;
    if (!parse(payload, len, sp_.hf_only, p))
        return 0;
    return p.frames.size() / (size_t)ch_rx_ * (size_t)pcm_frame_samples();
}

/* one frame-block of what arrived (or nothing: lost) to fs samples of PCM:
 * mono through the channel-aware delay line; several channels each by its
 * decoder, averaged (A.2.5; SEMS is mono inside) */
void Session::produce(Frame *blk, int16_t *out)
{
    const size_t fs = (size_t)pcm_frame_samples();
    if (ch_rx_ <= 1) {
        RxSlot s;
        if (blk) {
            Frame &f  = blk[0];
            s.lost    = false;
            s.partial = f.is_no_data() || f.amrwb_io ? 0 : evs3gpp_frame_partial_offset(f.data.data(), 0, f.ft);
            s.f       = std::move(f);
        }
        rx_push(std::move(s));
        if (rx_pop(out) != (int)fs) {
            st_.codec_errors++;
            memset(out, 0, fs * sizeof(int16_t));
        }
        return;
    }
    int16_t tmp[960];
    int32_t mix[960] = {};
    for (int c = 0; c < ch_rx_; c++) {
        evs3gpp_dec *d = c ? ch_dec_[(size_t)c - 1] : dec_;
        int          r;
        if (!blk)
            r = evs3gpp_dec_lost(d, tmp);
        else if (blk[c].is_no_data())
            r = evs3gpp_dec_decode(d, nullptr, 0, blk[c].ft, 0, tmp);
        else
            r = evs3gpp_dec_decode(d, blk[c].data.data(), blk[c].amrwb_io, blk[c].ft, blk[c].qbit ? 1 : 0, tmp);
        if (r != (int)fs) {
            st_.codec_errors++;
            memset(tmp, 0, sizeof(tmp));
        }
        for (size_t i = 0; i < fs; i++)
            mix[i] += tmp[i];
    }
    for (size_t i = 0; i < fs; i++)
        out[i] = (int16_t)(mix[i] / ch_rx_);
}

void Session::remember(uint32_t ts, const int16_t *pcm)
{
    RxHist &h = rx_hist_[rx_hist_pos_++ % kRxHistory];
    h.ts      = ts;
    h.valid   = true;
    memcpy(h.pcm, pcm, (size_t)pcm_frame_samples() * sizeof(int16_t));
}

const int16_t *Session::played(uint32_t ts) const
{
    for (const RxHist &h : rx_hist_)
        if (h.valid && h.ts == ts)
            return h.pcm;
    return nullptr;
}

int Session::decode(const uint8_t *payload, size_t len, int16_t *pcm, size_t cap_samples)
{
    const bool     have_ts = rx_ts_set_;
    const uint32_t ts      = rx_ts_;
    rx_ts_set_             = false;
    pre_n_ = pre_pos_ = 0; /* a gap concealed ahead of the last payload and not asked for */

    Packet p;
    if (!parse(payload, len, sp_.hf_only, p)) {
        st_.rx_bad++;
        return -1;
    }
    const size_t ch = (size_t)std::max(1, ch_rx_);
    if (p.frames.size() % ch) {
        st_.rx_bad++;
        return -1;
    }
    st_.rx_packets++;
    (p.format == Format::Compact ? st_.rx_compact : st_.rx_hf)++;
    if (p.has_cmr)
        apply_cmr(p.cmr);

    const size_t fs = (size_t)pcm_frame_samples();
    const size_t nb = p.frames.size() / ch;
    if (nb * fs > cap_samples)
        return -1;

    /* with the payload's RTP timestamp (codec extension rx_ts): a gap before
     * it is concealed now, in time order (SEMS asks for that audio after the
     * payload was decoded: conceal() hands it over), and frame-blocks already
     * played (redundancy: repeated in a later packet) are not decoded again:
     * they give what they gave then */
    size_t skip = 0;
    if (have_ts) {
        if (!next_ts_known_) {
            next_ts_       = ts;
            next_ts_known_ = true;
        }
        int32_t d = (int32_t)(ts - next_ts_);
        if (d < 0 && (uint32_t)(-d) / kRtpFrame <= kRxHistory) {
            skip = std::min(nb, (size_t)((uint32_t)(-d) / kRtpFrame));
        } else if (d < 0 || (uint32_t)d / kRtpFrame > kPreMax) {
            next_ts_ = ts; /* far apart: a new time base (after a long pause, a new source) */
        } else if (d > 0) {
            size_t gap = (size_t)d / kRtpFrame;
            for (size_t g = 0; g < gap; g++) {
                int16_t *o = pre_pcm_ + g * fs;
                produce(nullptr, o);
                remember(next_ts_ + (uint32_t)(g * kRtpFrame), o);
                st_.rx_lost++;
            }
            pre_n_   = gap;
            next_ts_ = ts;
        }
    }
    for (size_t b = 0; b < skip; b++) {
        const int16_t *h = played(ts + (uint32_t)(b * kRtpFrame));
        if (h)
            memcpy(pcm + b * fs, h, fs * sizeof(int16_t));
        else
            memset(pcm + b * fs, 0, fs * sizeof(int16_t));
        st_.rx_redundant++;
    }
    for (size_t b = skip; b < nb; b++) {
        Frame *blk = &p.frames[b * ch];
        for (size_t c = 0; c < ch; c++) {
            if (blk[c].is_no_data())
                st_.rx_no_data++;
            else {
                if (blk[c].is_sid())
                    st_.rx_sid++;
                if (blk[c].amrwb_io)
                    st_.rx_io++;
            }
            st_.rx_frames++;
        }
        produce(blk, pcm + b * fs);
        if (have_ts)
            remember(ts + (uint32_t)(b * kRtpFrame), pcm + b * fs);
    }
    if (have_ts) {
        uint32_t end = ts + (uint32_t)(nb * kRtpFrame);
        if ((int32_t)(end - next_ts_) > 0)
            next_ts_ = end;
    }
    return (int)(nb * fs);
}

int Session::conceal(int16_t *pcm, size_t samples)
{
    const size_t fs = (size_t)pcm_frame_samples();
    size_t       n  = 0;
    int16_t      tmp[960];
    while (n < samples) {
        const int16_t *src = tmp;
        if (pre_pos_ < pre_n_) {
            src = pre_pcm_ + pre_pos_++ * fs; /* concealed already, ahead of the payload after the gap */
        } else {
            produce(nullptr, tmp);
            if (next_ts_known_) {
                remember(next_ts_, tmp);
                next_ts_ += kRtpFrame;
            }
            st_.rx_lost++;
        }
        size_t k = std::min(fs, samples - n);
        memcpy(pcm + n, src, k * sizeof(int16_t));
        n += k;
    }
    return (int)n;
}

void Session::rx_push(RxSlot &&s)
{
    /* channel-aware receiving starts where a delay is hardly heard: at a CA
     * frame in the first second of the stream (a CA encoder's first frames
     * carry no partial copy yet), or at the start of a talk spurt after DTX
     * once the peer was seen sending CA (the first frame of a spurt carries no
     * partial copy either); the frames it waits for are NO_DATA to the decoder
     * (silence, comfort noise, or concealment once) */
    bool speech = !s.lost && !s.f.is_no_data() && !s.f.is_sid();
    if (!s.lost && s.partial > 0)
        ca_seen_ = s.partial;
    int want = s.partial > 0 ? s.partial : ca_seen_;
    if (!ca_delay_ && rx_ts_seen_ && ch_rx_ <= 1 && speech && want > 0 && want <= opt_.ca_rx_max_offset &&
        ((rx_quiet_ && (s.partial > 0 || rx_slots_ >= 50)) || (rx_slots_ < 50 && s.partial > 0)))
    {
        ca_delay_       = want;
        st_.rx_ca_delay = ca_delay_;
        for (int i = 0; i < ca_delay_; i++) {
            RxSlot nd;
            nd.lost = false; /* f: NO_DATA */
            line_.push_back(std::move(nd));
        }
    }
    if (!rx_quiet_ || speech) /* losses count in speech, not in DTX */
        rx_adapt(s.lost);
    if (speech) {
        rx_last_io_mode_ = s.f.amrwb_io ? s.f.ft : -1;
        rx_last_rate_    = s.f.amrwb_io ? 0 : frame_bitrate(false, s.f.ft);
    }
    if (!s.lost) /* a gap keeps the state: in DTX it is DTX, in speech a loss */
        rx_quiet_ = s.f.is_no_data() || s.f.is_sid();
    line_.push_back(std::move(s));
    rx_slots_++;
}

/* ------------------------------------------------------------ adaptation */

void Session::ask(const Cmr &c, const AppRequests &app)
{
    st_.tx_adapt++;
    if (sp_.cmr != -1 || c.is_amrwb_io()) { /* in-band, in the next 10 packets */
        request(c);
        cmr_repeat_ = 9;
    }
    app_out_     = app; /* and RTCP-APP, when the core sends it */
    has_app_out_ = true;
}

void Session::rx_adapt(bool lost)
{
    loss_win_.push_back(lost ? 1 : 0);
    loss_n_ += lost ? 1 : 0;
    if (loss_win_.size() > 100) {
        loss_n_ -= loss_win_.front();
        loss_win_.pop_front();
    }
    adapt_since_++;
    if (opt_.adapt_loss_on <= 0 || loss_win_.size() < 100)
        return;
    double loss = loss_n_ / 100.0;
    int    bw   = evs3gpp_dec_last_bw(dec_);
    if (bw >= 0)
        rx_last_bw_ = bw;
    if (adapt_state_ == 0 && loss >= opt_.adapt_loss_on) {
        if (rx_last_io_mode_ < 0 && rx_last_rate_ > 0 && sp_.may_request_ca && ca_seen_ == 0 &&
            (rx_last_bw_ == BW_WB || rx_last_bw_ == BW_SWB))
        {
            /* EVS Primary WB/SWB: channel-aware 13.2, offset 3, FEC indicator HI */
            AppRequests a;
            a.epred_offset = 3;
            a.epred_hi     = 1;
            adapt_back_    = Cmr::primary(rx_last_rate_, rx_last_bw_);
            ask(Cmr::channel_aware(rx_last_bw_, 3, true), a);
            adapt_state_ = 1;
            adapt_since_ = 0;
        } else if (rx_last_io_mode_ > 2) {
            /* AMR-WB IO: no channel-aware mode; a lower mode (12.65) */
            AppRequests a;
            a.cmr       = 2;
            adapt_back_ = Cmr::amrwb_io(rx_last_io_mode_);
            ask(Cmr::amrwb_io(2), a);
            adapt_state_ = 2;
            adapt_since_ = 0;
        }
    } else if (adapt_state_ != 0 && adapt_since_ >= 250 && loss < opt_.adapt_loss_off) {
        AppRequests a;
        if (adapt_back_.is_amrwb_io())
            a.cmr = adapt_back_.io_mode();
        else if (adapt_back_.valid() && !adapt_back_.is_no_req()) {
            a.eprr_rate = adapt_back_.bitrate();
            a.ebwr_mask = 1 << adapt_back_.bw();
        }
        ask(adapt_back_, a);
        adapt_state_ = 0;
        adapt_since_ = 0;
    }
}

bool Session::apply_rtcp_app(const uint8_t *d, size_t len)
{
    AppRequests r;
    if (!app_parse(d, len, r))
        return false;
    st_.rx_app++;
    bool ok = false;
    if (r.red_mask >= 0) { /* redundancy (10.2.1.3), until the next request; within max-red when sending */
        red_req_mask_ = r.red_mask & 0xfff;
        ok            = true;
    }
    if (r.ei2p && io_) { /* to EVS Primary, at the session's start rate */
        io_      = false;
        bitrate_ = pick_bitrate(sp_, opt_.preferred_bitrate, bw_);
        ok       = reconfigure_encoder();
    }
    if (r.ep2i_modes > 0) { /* to AMR-WB IO within the negotiated modes */
        uint16_t m    = (uint16_t)(r.ep2i_modes & sp_.io_modes);
        int      mode = r.cmr >= 0 && r.cmr <= 8 && (m >> r.cmr & 1) ? r.cmr : -1;
        for (int k = 2; mode < 0 && k >= 0; k--) /* initial codec mode: 12.65 or below */
            if (m >> k & 1)
                mode = k;
        for (int k = 3; mode < 0 && k <= 8; k++)
            if (m >> k & 1)
                mode = k;
        if (mode >= 0)
            ok |= apply_request(Cmr::amrwb_io(mode), true);
    } else if (r.cmr >= 0 && r.cmr <= 8 && io_)
        ok |= apply_request(Cmr::amrwb_io(r.cmr), true);
    if (!io_) {
        int bw = bw_;
        if (r.ebwr_mask > 0) /* the widest requested within the negotiated */
            for (int b = BW_FB; b >= BW_NB; b--)
                if ((r.ebwr_mask >> b & 1) && b >= sp_.bw_lo && b <= sp_.bw_hi) {
                    bw = b;
                    break;
                }
        if (r.epred_offset > 0) {
            if (bw != BW_WB && bw != BW_SWB)
                bw = sp_.bw_hi >= BW_SWB && sp_.bw_lo <= BW_SWB ? BW_SWB : BW_WB;
            ok |= apply_request(Cmr::channel_aware(bw, r.epred_offset, r.epred_hi > 0), true);
        } else if (r.eprr_rate > 0 || r.ebwr_mask > 0) {
            int32_t rate = r.eprr_rate > 0 ? r.eprr_rate : bitrate_;
            /* a bandwidth the rate allows (Table A.6), nearest below the requested */
            int b = bw;
            while (b > BW_NB && !rate_bw_allowed(rate, b))
                b--;
            while (b < BW_FB && !rate_bw_allowed(rate, b))
                b++;
            ok |= apply_request(Cmr::primary(rate, b), true);
        }
    }
    if (!ok)
        st_.rx_app_ignored++;
    return ok;
}

int Session::red_mask() const
{
    /* our max-red caps it (no max-red in our SDP: none); the peer shows with
     * max-red > 0 that it takes redundancy */
    if (sp_.local_max_red < 20 || sp_.max_red <= 0)
        return 0;
    return red_req_mask_ ? red_req_mask_ : (red_loss_ ? 1 : 0);
}

void Session::rtcp_rr(unsigned int fraction_lost)
{
    /* the peer lost 5 % or more of our packets: repeat each packet once in
     * the next; below 1 %: stop (an RTCP-APP request has the last word) */
    if (fraction_lost >= 13)
        red_loss_ = true;
    else if (fraction_lost < 3)
        red_loss_ = false;
}

void Session::rtcp_app_peer(const char *names)
{
    app_peer_ = names ? app_accepted(names) : 0;
}

size_t Session::take_rtcp_app(uint8_t *out, size_t cap)
{
    if (!has_app_out_)
        return 0;
    has_app_out_ = false;
    /* only what the peer said it takes (a=3gpp_mtsi_app_adapt), no padding (the core pads) */
    return app_pack(app_out_, out, cap, app_peer_, false);
}

int Session::rx_pop(int16_t *pcm)
{
    if (line_.size() <= (size_t)ca_delay_)
        return evs3gpp_dec_lost(dec_, pcm); /* not reached: one pop per push */
    RxSlot s = std::move(line_.front());
    line_.pop_front();
    const Frame *next =
        !line_.empty() && !line_.front().lost && !line_.front().f.is_no_data() ? &line_.front().f : nullptr;
    if (s.lost) {
        /* a later frame with a partial copy of this one: the i-th next carries offset i + 1 */
        for (size_t i = 0; i < line_.size(); i++) {
            const RxSlot &l = line_[i];
            if (!l.lost && l.partial == (int)i + 1) {
                st_.rx_partial_used++;
                return evs3gpp_dec_partial(dec_, l.f.data.data(), l.f.ft, next ? next->data.data() : nullptr,
                                           next ? next->amrwb_io : 0, next ? next->ft : 0, pcm);
            }
        }
        return evs3gpp_dec_lost(dec_, pcm);
    }
    if (s.f.is_no_data())
        return evs3gpp_dec_decode(dec_, nullptr, 0, s.f.ft, 0, pcm);
    return evs3gpp_dec_decode_next(dec_, s.f.data.data(), s.f.amrwb_io, s.f.ft, s.f.qbit ? 1 : 0,
                                   next ? next->data.data() : nullptr, next ? next->amrwb_io : 0, next ? next->ft : 0,
                                   pcm);
}

std::string Session::describe() const
{
    static const char *bwn[] = { "NB", "WB", "SWB", "FB" };
    char               b[256];
    if (io_)
        snprintf(b, sizeof(b), "AMR-WB IO %.2f kbit/s, dtx=%d, %s, cmr=%d",
                 frame_bitrate(true, (uint8_t)io_mode_) / 1000.0, dtx_, sp_.hf_only ? "hf-only" : "compact/header-full",
                 sp_.cmr);
    else
        snprintf(b, sizeof(b), "Primary %.1f kbit/s %s (allowed %d-%d, %s-%s), dtx=%d, %s, cmr=%d, ca=%d",
                 bitrate_ / 1000.0, bwn[bw_], sp_.br_lo, sp_.br_hi, bwn[sp_.bw_lo], bwn[sp_.bw_hi], dtx_,
                 sp_.hf_only ? "hf-only" : "compact/header-full", sp_.cmr, ca_offset_);
    if (ch_tx_ > 1 || ch_rx_ > 1) {
        size_t l = strlen(b);
        snprintf(b + l, sizeof(b) - l, ", channels %d sent / %d received", ch_tx_, ch_rx_);
    }
    return b;
}

} // namespace evs

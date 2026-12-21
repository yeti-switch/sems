/*
 * AmrCodec.cpp
 *
 * Per-call AMR codec state and hot path: opencore-amrnb with codec homing
 * (AmrNbHoming), opencore-amrwb and vo-amrwbenc for AMR-WB.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "AmrCodec.h"

#include <opencore-amrwb/dec_if.h>
#include <vo-amrwbenc/enc_if.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <strings.h>
#include <string>

namespace amr {

/* a frame-block received (decoded, NO_DATA, or concealed), by time */
struct AmrRxSlot {
    uint32_t ts;
    bool     ts_valid;
    uint8_t  kind; /* 0: empty, 1: speech / SID decoded, 2: NO_DATA, 3: concealed */
    uint8_t  ft[6];
    uint8_t  bits[6][61];
    int16_t  pcm[320];
};

enum : uint8_t { kSlotEmpty = 0, kSlotDecoded = 1, kSlotNoData = 2, kSlotConcealed = 3 };

AmrCodec *AmrCodec::create(AmrBand band, const char *fmtp, const AmrCodecConfig &cfg)
{
    AmrCodec *c = new AmrCodec(band);
    c->cfg_     = cfg;
    /* an empty fmtp is the RFC 4867 default: bandwidth-efficient, all modes */
    c->fmtp_.parse(fmtp ? fmtp : "", band);
    c->packetizer_.set_octet_aligned(c->fmtp_.octet_align);
    c->mode_ctrl_.reset(new AmrModeController(band, c->fmtp_, cfg.adapt));
    c->channels_ = std::max<unsigned>(1, std::min<unsigned>(c->fmtp_.channels, kMaxCh));
    /* frame-blocks per packet: at most maxptime (RFC 4867 8.1), 12, and
     * what the packetizer takes */
    unsigned mf    = c->fmtp_.maxptime / 20;
    c->max_frames_ = std::max(1u, std::min({ mf, 12u, static_cast<unsigned>(kMaxFramesPerPacket) / c->channels_ }));
    bool ok        = true;
    if (band == AmrBand::NB) {
        c->nb_enc_.reset(new NbEncoder(c->cfg_.dtx));
        ok = c->nb_enc_->ok();
        for (unsigned ch = 0; ch < c->channels_; ++ch) {
            c->nb_dec_.emplace_back(new NbDecoder());
            ok = ok && c->nb_dec_.back()->ok();
        }
    } else {
        c->encoder_ctx_ = ::E_IF_init();
        ok              = c->encoder_ctx_ != nullptr;
        for (unsigned ch = 0; ch < c->channels_; ++ch) {
            c->wb_dec_.push_back(::D_IF_init());
            ok = ok && c->wb_dec_.back();
        }
    }
    if (!ok) {
        delete c;
        return nullptr;
    }
    return c;
}

AmrCodec::AmrCodec(AmrBand band)
    : band_(band)
    , packetizer_(band, false)
    , channels_(1)
    , encoder_ctx_(nullptr)
    , max_frames_(12)
    , dc_x1_(0)
    , dc_y1_(0)
    , in_silence_(true)
    , talkspurt_start_(false)
    , marker_pending_(false)
    , rx_in_dtx_(false)
    , other_framing_run_(0)
    , rtcp_app_cmr_(15)
    , inband_cmr_(15)
    , app_cmr_peer_(false)
    , app_cmr_sent_(15)
    , app_repeats_(0)
    , app_frames_(0)
    , hist_(new AmrRxSlot[kHistory]())
    , hist_n_(0)
    , hist_pos_(0)
    , rx_ts_(0)
    , rx_ts_set_(false)
    , next_ts_known_(false)
    , next_ts_(0)
    , pre_pcm_(new int16_t[kPreMax * 320])
    , pre_n_(0)
    , pre_pos_(0)
    , tx_hist_n_(0)
    , tx_hist_pos_(0)
    , ts_back_(0)
    , app_red_set_(false)
    , app_red_mask_(0)
    , auto_red_level_(0)
    , low_loss_reports_(0)
    , stat_speech_(0)
    , stat_sid_(0)
    , stat_no_data_(0)
    , stat_framing_switches_(0)
    , stat_redundant_(0)
    , stat_discarded_(0)
    , stat_concealed_(0)
    , stat_red_sent_(0)
    , last_fraction_lost_(0)
    , last_cumulative_lost_(0)
    , last_jitter_samples_(0)
    , last_rtt_usec_(0)
{
}

AmrCodec::~AmrCodec()
{
    if (encoder_ctx_)
        ::E_IF_exit(encoder_ctx_);
    for (void *d : wb_dec_)
        if (d)
            ::D_IF_exit(d);
}

/* The peer's reports on what SEMS sends: redundancy against the loss it
 * sees (when its SDP has max-red > 0 and it did not ask by RTCP-APP):
 * 100 % from 3 % loss, 200 % from 10 %, off after three reports under 1 %. */
void AmrCodec::on_rtcp_feedback(uint8_t fraction_lost, uint32_t cumulative_lost, uint32_t jitter_samples,
                                uint32_t rtt_usec)
{
    last_fraction_lost_   = fraction_lost;
    last_cumulative_lost_ = cumulative_lost;
    last_jitter_samples_  = jitter_samples;
    last_rtt_usec_        = rtt_usec;
    if (fraction_lost >= 26) {
        auto_red_level_   = 2;
        low_loss_reports_ = 0;
    } else if (fraction_lost >= 8) {
        auto_red_level_   = 1;
        low_loss_reports_ = 0;
    } else if (fraction_lost < 3) {
        if (++low_loss_reports_ >= 3)
            auto_red_level_ = 0;
    } else {
        low_loss_reports_ = 0;
    }
}

void AmrCodec::on_rtcp_app_received(const uint8_t *d, size_t len)
{
    for (size_t i = 0; i < len;) {
        unsigned id = d[i] >> 4;
        size_t   n  = (id == 1 || id == 7) ? 2 : 1;
        if (id > 10 || i + n > len)
            break;
        if (id == 3) {
            on_rtcp_app_cmr(d[i] & 0x0f);
        } else if (id == 1) {
            /* 10.2.1.3: bit k-1 (LSB first) repeats the payload chunk sent k packets ago */
            app_red_set_  = true;
            app_red_mask_ = static_cast<uint16_t>(((d[i] & 0x0f) << 8) | d[i + 1]);
        }
        i += n;
    }
}

uint16_t AmrCodec::tx_redundancy_mask() const
{
    if (!cfg_.redundancy || cfg_.max_red < 20)
        return 0;
    uint16_t m;
    if (app_red_set_)
        m = app_red_mask_;
    else if (fmtp_.max_red_present && fmtp_.max_red > 0 && auto_red_level_)
        m = static_cast<uint16_t>((1u << auto_red_level_) - 1);
    else
        return 0;
    /* at most 300 % (10.2.1.3): the three most recent chunks asked for */
    uint16_t out = 0;
    for (unsigned b = 0, n = 0; b < 12 && n < 3; ++b)
        if (m & (1u << b)) {
            out |= static_cast<uint16_t>(1u << b);
            ++n;
        }
    return out;
}

/* TS 26.114 10.2.1.5: with CMRs both in the payload and in RTCP-APP, the
 * lower mode applies; an RTCP-APP CMR is valid until the next one. */
void AmrCodec::apply_cmr(uint8_t cmr)
{
    inband_cmr_ = cmr;
    uint8_t eff = std::min(inband_cmr_, rtcp_app_cmr_);
    mode_ctrl_->on_cmr_received(eff);
}

void AmrCodec::on_rtcp_app_cmr(uint8_t cmr)
{
    rtcp_app_cmr_ = cmr > 15 ? 15 : cmr;
    mode_ctrl_->on_cmr_received(std::min(inband_cmr_, rtcp_app_cmr_));
}

void AmrCodec::set_peer_app_adapt(const char *req_names)
{
    bool cmr = false;
    if (req_names) {
        std::string names(req_names), item;
        names += ',';
        for (char ch : names) {
            if (ch == ',') {
                if (item.size() == 6 && strncasecmp(item.c_str(), "AmrCmr", 6) == 0)
                    cmr = true;
                item.clear();
            } else if (!std::isspace(static_cast<unsigned char>(ch))) {
                item += ch;
            }
        }
    }
    if (cmr != app_cmr_peer_) {
        app_cmr_peer_ = cmr;
        app_cmr_sent_ = 15; /* nothing requested in RTCP-APP yet */
        app_repeats_  = 0;
    }
}

/* TS 26.114 10.2.1.5: a transcoding MGW should send its codec mode requests
 * in RTCP_APP_CMR (with CMR 15 in the payload); RTCP-APP is sent "as a result
 * of transport characteristics", not in every RTCP packet: here when the
 * request changes, and twice more 3 s apart, since RTCP packets get lost too. */
unsigned AmrCodec::rtcp_app_request(uint8_t *data, unsigned size)
{
    if (!rtcp_app_cmr_in_use() || size < 1)
        return 0;
    uint8_t want = mode_ctrl_->outbound_cmr();
    if (want != app_cmr_sent_) {
        app_cmr_sent_ = want;
        app_repeats_  = 2;
    } else if (app_repeats_ && app_frames_ >= 150) {
        app_repeats_--;
    } else {
        return 0;
    }
    app_frames_ = 0;
    data[0]     = static_cast<uint8_t>(0x30 | (want & 0x0f)); /* ID 3: RTCP_APP_CMR */
    return 1;
}

/* ---------------------------------------------------------------- encode */

int AmrCodec::encode_frames(uint8_t *out, size_t out_cap, const int16_t *pcm, unsigned nframes)
{
    talkspurt_start_ = false;
    ts_back_         = 0;
    if (!fmtp_.supported())
        return -1;
    if (nframes == 0 || nframes > 12 || nframes * channels_ > kMaxFramesPerPacket)
        return -1;
    AmrFrame     newf[12];
    const size_t spf            = samples_per_frame(band_);
    unsigned     last_data      = 0; /* frames up to the last one with data */
    bool         first_is_onset = false;
    for (unsigned i = 0; i < nframes; ++i) {
        mode_ctrl_->tick_frame();
        uint8_t mode    = mode_ctrl_->encoder_mode();
        uint8_t raw[64] = { 0 };
        int     raw_len;
        /* the encoders write into their input buffer: give them a copy, the
         * caller's PCM stays as it was */
        int16_t in[320];
        std::memcpy(in, pcm + i * spf, spf * sizeof(int16_t));
        if (band_ == AmrBand::WB ? cfg_.wb_dc_block : cfg_.nb_dc_block) {
            /* y[n] = x[n] - x[n-1] + 0.995 y[n-1]: -3 dB at 13 Hz */
            for (size_t k = 0; k < spf; ++k) {
                int32_t x = in[k];
                int32_t y = x - dc_x1_ + static_cast<int32_t>((static_cast<int64_t>(dc_y1_) * 32604) >> 15);
                dc_x1_    = x;
                dc_y1_    = y;
                in[k]     = static_cast<int16_t>(std::max<int32_t>(-32768, std::min<int32_t>(32767, y)));
            }
        }
        if (band_ == AmrBand::NB)
            raw_len = nb_enc_->encode(mode, in, raw);
        else
            raw_len = ::E_IF_encode(encoder_ctx_, mode, in, raw, cfg_.dtx ? 1 : 0);
        if (raw_len < 0)
            return -1;
        AmrFrame &f = newf[i];
        std::memset(&f, 0, sizeof(f));
        if (raw_len == 0) {
            f.ft = 15;
        } else {
            f.ft       = static_cast<uint8_t>((raw[0] >> 3) & 0x0f);
            f.q        = 1;
            size_t len = frame_bytes_oa(band_, f.ft);
            if (len > sizeof(f.bits) || static_cast<size_t>(raw_len - 1) < len)
                return -1;
            std::memcpy(f.bits, raw + 1, len);
        }
        if (is_speech(band_, f.ft)) {
            stat_speech_++;
            if (in_silence_) {
                talkspurt_start_ = true;
                if (i == 0)
                    first_is_onset = true;
            }
            in_silence_ = false;
        } else if (is_sid(band_, f.ft)) {
            stat_sid_++;
            in_silence_ = true;
        } else {
            f.ft = 15;
            f.q  = 1;
            stat_no_data_++;
            in_silence_ = true;
        }
        if (f.ft != 15)
            last_data = i + 1;
        tx_hist_[tx_hist_pos_] = f;
        tx_hist_pos_           = (tx_hist_pos_ + 1) % kTxHistory;
        if (tx_hist_n_ < kTxHistory)
            tx_hist_n_++;
    }
    app_frames_ += nframes;
    /* RFC 4867 4.3.2: no packets of NO_DATA only, no trailing NO_DATA */
    if (last_data == 0)
        return 0;

    /* redundancy (RFC 4867 4.1, TS 26.114 10.2.1.6): the payload chunks of
     * earlier packets the mask asks for go ahead of the new frames, chunks
     * in between as NO_DATA; none older than max-red (ours; the peer's too
     * unless it asked by RTCP-APP), the packet within max_frames_ */
    AmrFrame blocks[24];
    unsigned nb   = 0;
    uint16_t mask = tx_redundancy_mask();
    if (mask) {
        const unsigned k      = nframes;
        unsigned       cap_ms = cfg_.max_red;
        if (!app_red_set_ && fmtp_.max_red_present)
            cap_ms = std::min<unsigned>(cap_ms, fmtp_.max_red);
        unsigned jmax = 0;
        for (unsigned j = 1; j <= 12; ++j)
            if ((mask & (1u << (j - 1))) && j * k * 20 <= cap_ms && j * k + last_data <= max_frames_ &&
                j * k + nframes <= tx_hist_n_)
                jmax = j;
        unsigned lead    = 0;
        bool     leading = true;
        for (unsigned idx = jmax * k; idx >= 1; --idx) {
            unsigned j = (idx + k - 1) / k;
            AmrFrame f;
            std::memset(&f, 0, sizeof f);
            f.ft = 15;
            f.q  = 1;
            if (mask & (1u << (j - 1))) {
                unsigned back = nframes + idx - 1; /* 0: the newest frame */
                f             = tx_hist_[(tx_hist_pos_ + kTxHistory - 1 - back) % kTxHistory];
            }
            if (leading && f.ft == 15) {
                lead++;
                continue;
            }
            leading      = false;
            blocks[nb++] = f;
        }
        (void)lead;
    }
    const unsigned nred = nb;
    for (unsigned i = 0; i < last_data; ++i)
        blocks[nb++] = newf[i];
    ts_back_ = static_cast<unsigned>(nred * spf);
    stat_red_sent_ += nred;

    /* RFC 4867 4.1: M=1 if the first frame-block is the first of a talk spurt */
    if (first_is_onset && nred == 0)
        marker_pending_ = true;
    /* with RTCP_APP_CMR the payload says "no request" (TS 26.114 10.2.1.5) */
    uint8_t cmr = rtcp_app_cmr_in_use() ? 15 : mode_ctrl_->outbound_cmr();
    if (channels_ == 1)
        return packetizer_.pack(blocks, nb, cmr, out, out_cap);
    /* the same (mono) frame in every channel of a frame-block (RFC 4867 4.3.1) */
    AmrFrame frames[kMaxFramesPerPacket];
    if (nb * channels_ > kMaxFramesPerPacket)
        return -1;
    for (unsigned b = 0; b < nb; ++b)
        for (unsigned ch = 0; ch < channels_; ++ch)
            frames[b * channels_ + ch] = blocks[b];
    return packetizer_.pack(frames, nb * channels_, cmr, out, out_cap);
}

/* ---------------------------------------------------------------- decode */

int AmrCodec::framing_of(const uint8_t *in, size_t in_size) const
{
    bool oa = packetizer_.octet_aligned();
    if (AmrPacketizer::fits(band_, in, in_size, oa))
        return oa ? 1 : 0;
    if (cfg_.framing_fallback && AmrPacketizer::fits(band_, in, in_size, !oa))
        return oa ? 0 : 1;
    return -1;
}

void AmrCodec::conceal_one(unsigned ch, int16_t *out)
{
    /* NO_DATA: substitution and muting in speech, comfort noise in a pause
     * (TS 26.093 / TS 26.193, RX DTX handler) */
    uint8_t nd[1] = { static_cast<uint8_t>(15 << 3) };
    if (band_ == AmrBand::NB)
        nb_dec_[ch]->decode(nd, out, 0);
    else
        ::D_IF_decode(wb_dec_[ch], nd, out, 0);
}

void AmrCodec::decode_one(unsigned ch, const AmrFrame &f, int16_t *out)
{
    if (!is_decodable(band_, f.ft) || !f.q) {
        /* NO_DATA, SPEECH_LOST, or a damaged frame (Q=0: SPEECH_BAD /
         * SID_BAD, RFC 4867 4.3.2; opencore's interface reads no Q bit, so
         * the frame is given as missing) */
        uint8_t nd[1] = { static_cast<uint8_t>((f.ft == 14 && band_ == AmrBand::WB ? 14 : 15) << 3) };
        if (band_ == AmrBand::NB)
            nb_dec_[ch]->decode(nd, out, 0);
        else
            ::D_IF_decode(wb_dec_[ch], nd, out, 0);
        return;
    }
    uint8_t body[64];
    body[0]    = static_cast<uint8_t>(((f.ft & 0x0f) << 3) | ((f.q & 1) << 2));
    size_t len = frame_bytes_oa(band_, f.ft);
    std::memcpy(body + 1, f.bits, len);
    if (band_ == AmrBand::NB)
        nb_dec_[ch]->decode(body, out, 0);
    else
        ::D_IF_decode(wb_dec_[ch], body, out, 0);
}

/* SEMS is mono inside: the channels of a frame-block are mixed */
static void mix_into(int16_t *out, const int16_t *chs, unsigned n, size_t spf)
{
    for (size_t i = 0; i < spf; ++i) {
        int32_t sum = 0;
        for (unsigned c = 0; c < n; ++c)
            sum += chs[c * spf + i];
        out[i] = static_cast<int16_t>(sum / static_cast<int32_t>(n));
    }
}

void AmrCodec::decode_block(const AmrFrame *f, int16_t *out)
{
    if (channels_ == 1) {
        decode_one(0, f[0], out);
        return;
    }
    const size_t spf = samples_per_frame(band_);
    int16_t      tmp[kMaxCh * 320];
    for (unsigned ch = 0; ch < channels_; ++ch)
        decode_one(ch, f[ch], tmp + ch * spf);
    mix_into(out, tmp, channels_, spf);
}

void AmrCodec::conceal_block(int16_t *out)
{
    stat_concealed_++;
    if (channels_ == 1) {
        conceal_one(0, out);
        return;
    }
    const size_t spf = samples_per_frame(band_);
    int16_t      tmp[kMaxCh * 320];
    for (unsigned ch = 0; ch < channels_; ++ch)
        conceal_one(ch, tmp + ch * spf);
    mix_into(out, tmp, channels_, spf);
}

void AmrCodec::remember(const AmrFrame *f, uint8_t kind, const int16_t *pcm)
{
    AmrRxSlot &h = hist_[hist_pos_];
    h.kind       = kind;
    h.ts_valid   = next_ts_known_;
    h.ts         = next_ts_;
    for (unsigned ch = 0; ch < channels_; ++ch) {
        h.ft[ch]   = f ? f[ch].ft : 15;
        size_t len = f ? std::min(frame_bytes_oa(band_, f[ch].ft), sizeof(h.bits[ch])) : 0;
        if (len)
            std::memcpy(h.bits[ch], f[ch].bits, len);
    }
    std::memcpy(h.pcm, pcm, samples_per_frame(band_) * sizeof(int16_t));
    hist_pos_ = (hist_pos_ + 1) % kHistory;
    if (hist_n_ < kHistory)
        hist_n_++;
    if (next_ts_known_)
        next_ts_ += static_cast<uint32_t>(samples_per_frame(band_));
}

const AmrRxSlot *AmrCodec::slot_at(uint32_t ts) const
{
    for (unsigned i = 1; i <= hist_n_; ++i) {
        const AmrRxSlot &h = hist_[(hist_pos_ + kHistory - i) % kHistory];
        if (h.ts_valid && h.ts == ts)
            return &h;
    }
    return nullptr;
}

int AmrCodec::decode(int16_t *out_pcm, size_t out_cap_bytes, const uint8_t *in, size_t in_size)
{
    const bool     have_ts = rx_ts_set_;
    const uint32_t ts      = rx_ts_;
    rx_ts_set_             = false;
    pre_n_ = pre_pos_ = 0; /* a gap concealed ahead of the last payload and not asked for */
    if (!fmtp_.supported() || !in || in_size == 0)
        return -1;
    const size_t spf    = samples_per_frame(band_);
    const size_t fbytes = spf * sizeof(int16_t);

    int  fr = framing_of(in, in_size);
    bool oa = packetizer_.octet_aligned();
    if (fr >= 0 && (fr == 1) != oa) {
        /* the peer sends the other framing than negotiated: read it as it
         * is, and after a few packets send that way too (octet-align covers
         * both directions, RFC 4867 8.1) */
        if (++other_framing_run_ >= cfg_.framing_fallback) {
            packetizer_.set_octet_aligned(fr == 1);
            stat_framing_switches_++;
            other_framing_run_ = 0;
        }
    } else if (fr >= 0) {
        other_framing_run_ = 0;
    }
    bool          use_oa = fr >= 0 ? fr == 1 : oa;
    AmrPacketizer p(band_, use_oa);

    AmrFrame frames[kMaxFramesPerPacket];
    uint8_t  cmr     = 15;
    int      n       = p.unpack(in, in_size, frames, kMaxFramesPerPacket, &cmr);
    bool     discard = fr < 0;
    if (n <= 0) {
        int t = AmrPacketizer::toc_count(in, in_size, use_oa);
        if (t <= 0)
            return -1;
        n = std::min<int>(t, static_cast<int>(kMaxFramesPerPacket));
        for (int i = 0; i < n; ++i)
            frames[i].ft = 15, frames[i].q = 0;
    }
    /* a frame-block has one frame per channel (RFC 4867 4.3.1) */
    if (n % static_cast<int>(channels_))
        discard = true;
    const unsigned nb = std::max(1u, static_cast<unsigned>(n) / channels_);
    if (nb * fbytes > out_cap_bytes)
        return -1;

    /* where the payload starts against what was played: with the RTP
     * timestamp, a gap before it is concealed now (so that the decoder sees
     * the frames in their order; SEMS asks for that audio afterwards), and
     * frame-blocks already played are not decoded again */
    unsigned skip = 0;
    if (have_ts) {
        if (!next_ts_known_) {
            next_ts_       = ts;
            next_ts_known_ = true;
        }
        int32_t d = static_cast<int32_t>(ts - next_ts_);
        if (d < 0 && static_cast<uint32_t>(-d) / spf <= kHistory) {
            skip = std::min<unsigned>(nb, static_cast<uint32_t>(-d) / spf);
        } else if (d < 0 || static_cast<uint32_t>(d) / spf > kPreMax) {
            next_ts_ = ts; /* far apart: a new time base (talk spurt after a long pause, a new source) */
        } else if (d > 0) {
            unsigned gap = static_cast<uint32_t>(d) / spf;
            for (unsigned g = 0; g < gap; ++g) {
                int16_t *o = pre_pcm_.get() + g * spf;
                conceal_block(o);
                remember(nullptr, kSlotConcealed, o);
            }
            pre_n_ = gap;
            if (gap)
                mode_ctrl_->on_rx_frames(0, gap, rx_in_dtx_);
            next_ts_ = ts;
        }
    }

    for (int i = 0; i < n; ++i)
        if (is_discard_ft(band_, frames[i].ft))
            discard = true;
    if (discard) {
        /* RFC 4867 4.3.2: discard the packet; its frames count as lost */
        stat_discarded_++;
        for (unsigned b = 0; b < nb; ++b) {
            int16_t         *o = out_pcm + b * spf;
            const AmrRxSlot *h = b < skip ? slot_at(ts + static_cast<uint32_t>(b * spf)) : nullptr;
            if (b < skip) {
                if (h)
                    std::memcpy(o, h->pcm, fbytes);
                else
                    std::memset(o, 0, fbytes);
                continue;
            }
            conceal_block(o);
            remember(nullptr, kSlotConcealed, o);
        }
        if (nb > skip)
            mode_ctrl_->on_rx_frames(0, nb - skip, rx_in_dtx_);
        return static_cast<int>(nb * fbytes);
    }

    apply_cmr(cmr);

    if (have_ts) {
        /* the frame-blocks already played: what they gave then */
        for (unsigned b = 0; b < skip; ++b) {
            int16_t         *o = out_pcm + b * spf;
            const AmrRxSlot *h = slot_at(ts + static_cast<uint32_t>(b * spf));
            if (h)
                std::memcpy(o, h->pcm, fbytes);
            else
                std::memset(o, 0, fbytes);
        }
        stat_redundant_ += skip;
    } else if (cfg_.redundancy_check && hist_n_ && (fmtp_.max_red > 0 || !fmtp_.max_red_present)) {
        /* no timestamp (a SEMS without rx_ts): leading frame-blocks that
         * repeat the ones decoded last get the PCM they gave then */
        for (unsigned k = std::min(nb, hist_n_); k >= 1 && !skip; --k) {
            bool match = true;
            for (unsigned j = 0; j < k && match; ++j) {
                const AmrRxSlot &h = hist_[(hist_pos_ + kHistory - k + j) % kHistory];
                if (h.kind != kSlotDecoded)
                    match = false;
                for (unsigned ch = 0; ch < channels_ && match; ++ch) {
                    const AmrFrame &f = frames[j * channels_ + ch];
                    if (!is_speech(band_, f.ft) || h.ft[ch] != f.ft ||
                        std::memcmp(h.bits[ch], f.bits, frame_bytes_oa(band_, f.ft)) != 0)
                        match = false;
                }
            }
            if (match) {
                /* only a real repetition: not a single frame-block equal to
                 * the last one unless the packet also carries new ones */
                if (k == nb && k == 1)
                    break;
                skip = k;
                for (unsigned j = 0; j < k; ++j)
                    std::memcpy(out_pcm + j * spf, hist_[(hist_pos_ + kHistory - k + j) % kHistory].pcm, fbytes);
                stat_redundant_ += k;
            }
        }
    }

    unsigned got = 0;
    for (unsigned b = skip; b < nb; ++b) {
        int16_t        *o = out_pcm + b * spf;
        const AmrFrame *f = frames + b * channels_;
        decode_block(f, o);
        if (is_speech(band_, f[0].ft) || is_sid(band_, f[0].ft)) {
            got++;
            rx_in_dtx_ = is_sid(band_, f[0].ft);
            remember(f, kSlotDecoded, o);
        } else {
            /* NO_DATA in a payload: the sender is in a DTX pause, or sends the
             * frame elsewhere */
            if (f[0].ft == 15)
                got++;
            remember(f, kSlotNoData, o);
        }
    }
    mode_ctrl_->on_rx_frames(got, 0, rx_in_dtx_);
    return static_cast<int>(nb * fbytes);
}

int AmrCodec::conceal(int16_t *out_pcm, size_t out_cap_bytes, size_t want_bytes)
{
    const size_t spf    = samples_per_frame(band_);
    const size_t fbytes = spf * sizeof(int16_t);
    size_t       n      = want_bytes / fbytes;
    if (n == 0)
        n = 1;
    n             = std::min(n, out_cap_bytes / fbytes);
    unsigned lost = 0;
    for (size_t i = 0; i < n; ++i) {
        int16_t *o = out_pcm + i * spf;
        if (pre_pos_ < pre_n_) {
            /* concealed already, ahead of the payload after the gap */
            std::memcpy(o, pre_pcm_.get() + pre_pos_++ * spf, fbytes);
            continue;
        }
        conceal_block(o);
        remember(nullptr, kSlotConcealed, o);
        lost++;
    }
    if (lost)
        mode_ctrl_->on_rx_frames(0, lost, rx_in_dtx_);
    return static_cast<int>(n * fbytes);
}

size_t AmrCodec::samples_in_payload(const uint8_t *in, size_t in_size) const
{
    int fr = framing_of(in, in_size);
    int n  = AmrPacketizer::toc_count(in, in_size, fr >= 0 ? fr == 1 : packetizer_.octet_aligned());
    if (n <= 0)
        return 0;
    return std::max<size_t>(1, static_cast<size_t>(n) / channels_) * samples_per_frame(band_);
}

} // namespace amr

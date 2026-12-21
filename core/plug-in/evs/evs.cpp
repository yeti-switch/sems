/*
 * evs.cpp - SEMS codec plug-in "evs": EVS (3GPP TS 26.441-26.451) with the
 * RTP payload format of TS 26.445 Annex A. The codec itself is an external
 * library with the libevs3gpp C API (evs3gpp.h, doc/Readme.evs.txt).
 *
 * The codec works at SEMS's internal sample rate (SYSTEM_SAMPLECLOCK_RATE,
 * 32 kHz by default) or at 48 kHz (pcm_rate): EVS NB/WB/SWB/FB is decoded to
 * it, the encoder sends up to SWB (FB at 48 kHz) from it. The RTP clock rate
 * is 16000 (A.1, A.3.2); SEMS converts timestamps between the two (as for
 * G.722).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "amci/amci.h"
#include "amci/codecs.h"
#include "AmLcConfig.h"
#include "log.h"

#include "EvsAmrwbRelay.h"
#include "EvsSession.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <strings.h>

/* the PCM rate of the codec, one of EVS's 8/16/32/48 kHz: by default SEMS's
 * SYSTEM_SAMPLECLOCK_RATE (32 kHz: up to SWB); 48 kHz (FB) with pcm_rate in
 * the module's section of sems.conf. SEMS moves a transcoded call's audio at
 * the source codec's own rate (AmB2BMedia), so 48 kHz carries FB from one EVS
 * leg to another. */
#if SYSTEM_SAMPLECLOCK_RATE >= 48000
#define EVS_PCM_RATE_DEFAULT 48000
#elif SYSTEM_SAMPLECLOCK_RATE >= 32000
#define EVS_PCM_RATE_DEFAULT 32000
#elif SYSTEM_SAMPLECLOCK_RATE >= 16000
#define EVS_PCM_RATE_DEFAULT 16000
#else
#define EVS_PCM_RATE_DEFAULT 8000
#endif
#define EVS_RTP_CLOCK 16000
static int EVS_PCM_RATE = EVS_PCM_RATE_DEFAULT;

#define EVS_INFO(fmt, ...)  INFO(fmt, ##__VA_ARGS__)
#define EVS_ERROR(fmt, ...) ERROR(fmt, ##__VA_ARGS__)
#define EVS_DBG(fmt, ...)   DBG(fmt, ##__VA_ARGS__)

static int          evs_load(void);
static long         evs_create(const char *fmtp, amci_codec_fmt_info_t *desc);
static void         evs_destroy(long h);
static int          pcm16_2_evs(unsigned char *out, unsigned char *in, unsigned int size, unsigned int channels,
                                unsigned int rate, long h);
static int          evs_2_pcm16(unsigned char *out, unsigned char *in, unsigned int size, unsigned int channels,
                                unsigned int rate, long h);
static int          evs_plc(unsigned char *out, unsigned int size, unsigned int channels, unsigned int rate, long h);
static unsigned int evs_bytes2samples(long h, unsigned int bytes);
static unsigned int evs_samples2bytes(long h, unsigned int samples);
static unsigned int evs_frames2samples(long h, unsigned char *in, unsigned int size);

BEGIN_EXPORTS("evs", evs_load, AMCI_NO_MODULEDESTROY)

BEGIN_CODECS
CODEC_VARIABLE_FRAMES(CODEC_EVS, pcm16_2_evs, evs_2_pcm16, evs_plc, reinterpret_cast<amci_codec_init_t>(evs_create),
                      reinterpret_cast<amci_codec_destroy_t>(evs_destroy), evs_bytes2samples, evs_samples2bytes,
                      evs_frames2samples)
END_CODECS

BEGIN_PAYLOADS
/* channels 0 (any): the codec gets the number from a=rtpmap ("channels=<n>" in
 * its format parameters, see amci_codec_ext_t) */
PAYLOAD(-1, "EVS", EVS_PCM_RATE_DEFAULT, EVS_RTP_CLOCK, 0, CODEC_EVS, AMCI_PT_AUDIO_FRAME)
END_PAYLOADS

BEGIN_FILE_FORMATS
END_FILE_FORMATS

END_EXPORTS

/* the module's section of sems.conf: pcm_rate = 8000 | 16000 | 32000 | 48000 */
static int conf_pcm_rate(int &rate)
{
    rate    = EVS_PCM_RATE_DEFAULT;
    auto it = AmConfig.module_config.find(MOD_NAME);
    if (it == AmConfig.module_config.end())
        return 0;
    cfg_opt_t opts[] = { CFG_INT("pcm_rate", EVS_PCM_RATE_DEFAULT, CFGF_NONE), CFG_END() };
    cfg_t    *cfg    = cfg_init(opts, CFGF_NONE);
    if (!cfg)
        return -1;
    if (cfg_parse_buf(cfg, it->second.c_str()) != CFG_SUCCESS) {
        ERROR("module %s: configuration parse error", MOD_NAME);
        cfg_free(cfg);
        return -1;
    }
    long v = cfg_getint(cfg, "pcm_rate");
    cfg_free(cfg);
    if (v != 8000 && v != 16000 && v != 32000 && v != 48000) {
        ERROR("module %s: pcm_rate %ld is not 8000, 16000, 32000 or 48000", MOD_NAME, v);
        return -1;
    }
    if (v > AMCI_MAX_CODEC_SAMPLE_RATE) {
        ERROR("module %s: pcm_rate %ld is above AMCI_MAX_CODEC_SAMPLE_RATE (%d)", MOD_NAME, v,
              AMCI_MAX_CODEC_SAMPLE_RATE);
        return -1;
    }
    rate = (int)v;
    return 0;
}

static int evs_load(void)
{
    if (conf_pcm_rate(EVS_PCM_RATE))
        return -1;
    /* SEMS registers the payloads after module_load(): the PCM rate is set
     * here (the table itself stays constant-initialized) */
    for (amci_payload_t *p = amci_exports.payloads; p && p->name; p++)
        if (p->codec_id == CODEC_EVS)
            p->sample_rate = EVS_PCM_RATE;
    INFO("evs: %s, codec PCM at %d Hz, RTP clock %d Hz", evs3gpp_version(), EVS_PCM_RATE, EVS_RTP_CLOCK);
    return 0;
}

static long evs_create(const char *fmtp, amci_codec_fmt_info_t *desc)
{
    evs::SessionOptions opt;
    opt.pcm_rate = EVS_PCM_RATE;
    /* SEMS gives the packet length (ptime) in ms */
    int frame_ms = 20;
    for (int i = 0; desc && desc[i].id; i++)
        if (desc[i].id == AMCI_FMT_FRAME_LENGTH && desc[i].value >= 20)
            frame_ms = desc[i].value;
    opt.frames_per_packet = frame_ms / 20;

    std::string   err;
    evs::Session *s = evs::Session::create(fmtp ? fmtp : "", opt, &err);
    if (!s) {
        EVS_ERROR("evs: codec init failed: %s (fmtp '%s')\n", err.c_str(), fmtp ? fmtp : "");
        return -1;
    }
    if (!err.empty())
        EVS_ERROR("evs: fmtp '%s': %s, using the defaults\n", fmtp ? fmtp : "", err.c_str());
    EVS_INFO("evs: codec start, fmtp '%s': %s, %d frame(s) per packet\n", fmtp ? fmtp : "", s->describe().c_str(),
             opt.frames_per_packet);

    if (desc) {
        desc[0].id    = AMCI_FMT_FRAME_LENGTH;
        desc[0].value = 20 * opt.frames_per_packet;
        desc[1].id    = AMCI_FMT_FRAME_SIZE;
        desc[1].value = s->pcm_frame_samples() * opt.frames_per_packet;
        desc[2].id    = AMCI_FMT_ENCODED_FRAME_SIZE;
        desc[2].value = 33 * opt.frames_per_packet; /* 13.2 kbit/s, a hint */
        desc[3].id    = 0;
    }
    return reinterpret_cast<long>(s);
}

static void evs_destroy(long h)
{
    if (!h || h == -1)
        return;
    evs::Session *s  = reinterpret_cast<evs::Session *>(h);
    const auto   &st = s->stats();
    EVS_DBG("evs: codec end: rx %lu packets (%lu compact, %lu header-full, %lu bad), %lu frames (%lu SID, %lu NO_DATA, "
            "%lu AMR-WB IO), %lu concealed, %lu CMR (%lu ignored); tx %lu packets, %lu frames (%lu SID, %lu NO_DATA); "
            "%lu codec errors; now %s\n",
            st.rx_packets, st.rx_compact, st.rx_hf, st.rx_bad, st.rx_frames, st.rx_sid, st.rx_no_data, st.rx_io,
            st.rx_lost, st.rx_cmr, st.rx_cmr_ignored, st.tx_packets, st.tx_frames, st.tx_sid, st.tx_no_data,
            st.codec_errors, s->describe().c_str());
    if (st.rx_redundant || st.tx_red_frames)
        EVS_INFO("evs: redundancy: %lu frames received again (not decoded), %lu frames sent again; %lu frames "
                 "received, %lu concealed\n",
                 st.rx_redundant, st.tx_red_frames, st.rx_frames, st.rx_lost);
    if (st.rx_ca_delay)
        EVS_INFO("evs: channel-aware receiving: decoded %d frames late; %lu lost frames decoded from partial copies, "
                 "%lu concealed\n",
                 st.rx_ca_delay, st.rx_partial_used, st.rx_lost - st.rx_partial_used);
    delete s;
}

static int pcm16_2_evs(unsigned char *out, unsigned char *in, unsigned int size, unsigned int, unsigned int, long h)
{
    if (!h || h == -1)
        return -1;
    evs::Session *s = reinterpret_cast<evs::Session *>(h);
    return s->encode(reinterpret_cast<const int16_t *>(in), size / 2, out, AUDIO_BUFFER_SIZE);
}

static int evs_2_pcm16(unsigned char *out, unsigned char *in, unsigned int size, unsigned int, unsigned int, long h)
{
    if (!h || h == -1)
        return -1;
    evs::Session *s = reinterpret_cast<evs::Session *>(h);
    int           n = s->decode(in, size, reinterpret_cast<int16_t *>(out), AUDIO_BUFFER_SIZE / 2);
    return n < 0 ? -1 : n * 2;
}

static int evs_plc(unsigned char *out, unsigned int size, unsigned int, unsigned int, long h)
{
    if (!h || h == -1)
        return -1;
    evs::Session *s = reinterpret_cast<evs::Session *>(h);
    unsigned int  n = size / 2;
    if (n > AUDIO_BUFFER_SIZE)
        n = AUDIO_BUFFER_SIZE;
    return s->conceal(reinterpret_cast<int16_t *>(out), n) * 2;
}

/* size hints for SEMS's buffer sizing (13.2 kbit/s frames); the RTP path uses
 * evs_frames2samples() */
static unsigned int evs_bytes2samples(long, unsigned int bytes)
{
    return bytes * (EVS_PCM_RATE / 50) / 33;
}

static unsigned int evs_samples2bytes(long, unsigned int samples)
{
    return samples * 33 / (EVS_PCM_RATE / 50);
}

static unsigned int evs_frames2samples(long h, unsigned char *in, unsigned int size)
{
    if (!h || h == -1 || !in || !size)
        return 0;
    return (unsigned int)reinterpret_cast<evs::Session *>(h)->samples_in_payload(in, size);
}

/* ---------------- codec extension table (amci_codec_ext_t) ------------------ */

static int out_str(const std::string &s, char *out, unsigned int out_len)
{
    if (!out || s.size() + 1 > out_len)
        return -1;
    memcpy(out, s.c_str(), s.size() + 1);
    return (int)s.size();
}

/* may the packets of a peer that declared sender_fmtp go unchanged to a peer
 * that negotiated receiver_fmtp (TS 26.445 A.3: br, bw, hf-only,
 * evs-mode-switch, dtx, cmr, mode-set, channels)? */
static int evs_fmtp_relay(const char *sender_fmtp, const char *receiver_fmtp)
{
    evs::Fmtp   s, r;
    std::string why;
    if (!evs::Fmtp::parse(sender_fmtp ? sender_fmtp : "", s, &why) ||
        !evs::Fmtp::parse(receiver_fmtp ? receiver_fmtp : "", r, &why) || !evs::relay_ok(s, r, &why))
    {
        EVS_INFO("evs: [%s] -> [%s] not relayed, transcoding: %s\n", sender_fmtp ? sender_fmtp : "",
                 receiver_fmtp ? receiver_fmtp : "", why.c_str());
        return 0;
    }
    return 1;
}

static int evs_fmtp_supported(const char *fmtp)
{
    evs::Fmtp   f;
    std::string why;
    if (evs::Fmtp::parse(fmtp ? fmtp : "", f, &why) && evs::supported(f, &why))
        return 1;
    EVS_INFO("evs: payload type with fmtp [%s] not supported: %s\n", fmtp ? fmtp : "", why.c_str());
    return 0;
}

/* the answer to an EVS offer (A.3.3.1); pref: the other leg's negotiated
 * fmtp (relay) or the codec group's. A preference that leaves nothing in
 * common with the offer is dropped (SEMS transcodes); the payload type is
 * rejected only if the offer itself cannot be answered. */
static int evs_fmtp_answer(const char *offer_fmtp, const char *pref_fmtp, char *out, unsigned int out_len)
{
    evs::Fmtp   o, p, a;
    std::string why;
    if (!evs::Fmtp::parse(offer_fmtp ? offer_fmtp : "", o, &why)) {
        EVS_INFO("evs: offer [%s]: %s\n", offer_fmtp ? offer_fmtp : "", why.c_str());
        return -1;
    }
    if (!evs::Fmtp::parse(pref_fmtp ? pref_fmtp : "", p))
        p = evs::Fmtp();
    if (!evs::answer(o, p, a, &why) && !evs::answer(o, evs::Fmtp(), a, &why)) {
        EVS_INFO("evs: offer [%s] cannot be answered: %s\n", offer_fmtp ? offer_fmtp : "", why.c_str());
        return -1;
    }
    return out_str(a.str(), out, out_len);
}

static int evs_fmtp_offer(const char *incoming_fmtp, const char *configured_fmtp, char *out, unsigned int out_len)
{
    evs::Fmtp in, cfg, o;
    if (!evs::Fmtp::parse(incoming_fmtp ? incoming_fmtp : "", in) ||
        !evs::Fmtp::parse(configured_fmtp ? configured_fmtp : "", cfg) || !evs::offer(in, cfg, o))
        return -1; /* keep the configured fmtp */
    return out_str(o.str(), out, out_len);
}

static int evs_marker(long h)
{
    if (!h || h == -1)
        return 0;
    return reinterpret_cast<evs::Session *>(h)->marker() ? 1 : 0;
}

static int evs_fmtp_effective(const char *local_fmtp, const char *remote_fmtp, char *out, unsigned int out_len)
{
    evs::Fmtp local, remote;
    if (!evs::Fmtp::parse(local_fmtp ? local_fmtp : "", local))
        local = evs::Fmtp();
    if (!evs::Fmtp::parse(remote_fmtp ? remote_fmtp : "", remote))
        return -1; /* the default: the remote string (the codec reports what is wrong with it) */
    return out_str(evs::session(local, remote).str(), out, out_len);
}

/* comfort noise between SID updates: SEMS gives the codec's PLC gaps up to this
 * long (a SID every 8 frames, 140 ms gaps, by default); SEMS itself caps it at
 * its audio buffer (8192 samples: 256 ms at 32 kHz) */
#define EVS_PLC_MAX_MS 250

/* b=AS, RTCP-APP, RTCP reports, redundancy */

static int evs_fmtp_bandwidth(const char *fmtp, unsigned int ptime_ms, unsigned int overhead)
{
    evs::Fmtp f;
    if (!evs::Fmtp::parse(fmtp ? fmtp : "", f))
        return -1;
    return evs::bandwidth_kbps(f, ptime_ms, overhead);
}

static void evs_rtcp_app_peer(long h, const char *names)
{
    if (h && h != -1)
        reinterpret_cast<evs::Session *>(h)->rtcp_app_peer(names);
}

static unsigned int evs_rtcp_app_request(long h, unsigned char *data, unsigned int size)
{
    if (!h || h == -1)
        return 0;
    return (unsigned int)reinterpret_cast<evs::Session *>(h)->take_rtcp_app(data, size);
}

static void evs_rtcp_app_received(long h, const unsigned char *data, unsigned int len)
{
    if (!h || h == -1)
        return;
    evs::Session *s = reinterpret_cast<evs::Session *>(h);
    if (s->apply_rtcp_app(data, len))
        EVS_DBG("evs: RTCP-APP requests applied: now %s\n", s->describe().c_str());
}

static void evs_rtcp_report(long h, unsigned int fraction_lost, unsigned int, unsigned int)
{
    if (!h || h == -1)
        return;
    evs::Session *s   = reinterpret_cast<evs::Session *>(h);
    int           old = s->red_mask();
    s->rtcp_rr(fraction_lost);
    if (s->red_mask() != old)
        EVS_INFO("evs: the peer reports %u/256 lost: redundancy %s\n", fraction_lost, s->red_mask() ? "on" : "off");
}

static unsigned int evs_tx_ts_back(long h)
{
    return h && h != -1 ? reinterpret_cast<evs::Session *>(h)->tx_ts_back() : 0;
}

static void evs_rx_ts(long h, unsigned int ts)
{
    if (h && h != -1)
        reinterpret_cast<evs::Session *>(h)->on_rx_ts(ts);
}

/* TS 26.114 10.2.3: the requests EVS acts on (AmrCmr: in AMR-WB IO) */
static const char evs_app_names[] = "RedReq,AmrCmr,EvsRateReq,EvsBandwidthReq,EvsParRedReq,EvsIoModeReq,"
                                    "EvsPrimaryModeReq";

/* ---------------- relay with conversion (EVS AMR-WB IO <-> AMR-WB) ------- */

/* EVS in AMR-WB IO mode and AMR-WB carry the same frames (TS 26.445 A.2): SEMS
 * relays such a stream and the RTP payloads are repacked instead of decoded
 * and encoded again (amci_codec_ext_t::relay_conv_open) */
static void *evs_relay_open(const char *src_name, int src_rate, const char *src_fmtp, const char *dst_name,
                            int dst_rate, const char *dst_fmtp)
{
    std::string      why;
    evs::AmrwbRelay *r = evs::AmrwbRelay::open(src_name ? src_name : "", src_rate, src_fmtp ? src_fmtp : "",
                                               dst_name ? dst_name : "", dst_rate, dst_fmtp ? dst_fmtp : "", &why);
    if (r)
        EVS_INFO("evs: relay without transcoding: %s/%d [%s] -> %s/%d [%s] (%s)\n", src_name, src_rate,
                 src_fmtp ? src_fmtp : "", dst_name, dst_rate, dst_fmtp ? dst_fmtp : "", r->describe().c_str());
    else if (src_name && dst_name && strcasecmp(src_name, dst_name))
        EVS_DBG("evs: no relay conversion %s -> %s: %s\n", src_name, dst_name, why.c_str());
    return r;
}

static int evs_relay_convert(void *state, const unsigned char *in, unsigned int in_len, unsigned char *out,
                             unsigned int out_len, int *marker)
{
    if (!state)
        return -1;
    bool m = marker && *marker;
    int  n = reinterpret_cast<evs::AmrwbRelay *>(state)->convert(in, in_len, out, out_len, m);
    if (marker)
        *marker = m ? 1 : 0;
    return n;
}

static void evs_relay_close(void *state)
{
    if (!state)
        return;
    evs::AmrwbRelay *r = reinterpret_cast<evs::AmrwbRelay *>(state);
    EVS_INFO("evs: relay conversion end: %s\n", r->describe().c_str());
    delete r;
}

extern "C" {
struct amci_codec_ext_t amci_codec_ext[] = {
    {
     .size                  = sizeof(amci_codec_ext_t),
     .codec_id              = CODEC_EVS,
     .fmtp_relay_compatible = evs_fmtp_relay,
     .fmtp_supported        = evs_fmtp_supported,
     .fmtp_answer           = evs_fmtp_answer,
     .fmtp_offer            = evs_fmtp_offer,
     .marker                = evs_marker,
     .plc_max_ms            = EVS_PLC_MAX_MS,
     .fmtp_effective        = evs_fmtp_effective,
     .fmtp_bandwidth        = evs_fmtp_bandwidth,
     .rtcp_app_peer         = evs_rtcp_app_peer,
     .rtcp_app_request      = evs_rtcp_app_request,
     .rtcp_app_names        = evs_app_names,
     .rtcp_app_received     = evs_rtcp_app_received,
     .rtcp_report           = evs_rtcp_report,
     .tx_ts_back            = evs_tx_ts_back,
     .rx_ts                 = evs_rx_ts,
     .relay_conv_open       = evs_relay_open,
     .relay_conv            = evs_relay_convert,
     .relay_conv_close      = evs_relay_close,
     },
    { .size = sizeof(amci_codec_ext_t), .codec_id = -1 },
};
}

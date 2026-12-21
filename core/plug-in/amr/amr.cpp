/*
 * amr.cpp
 *
 * AMR (RFC 4867, 3GPP TS 26.071 / 26.090) and AMR-WB (TS 26.171 / 26.190)
 * codec plug-in: the amci glue and the codec extension table between SEMS
 * and AmrCodec / AmrFmtp.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "amci/amci.h"
#include "amci/codecs.h"
#include "AmLcConfig.h"
#include "log.h"

#include "AmrCodec.h"
#include "AmrConfig.h"
#include "AmrFrameTypes.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>

using amr::AmrBand;
using amr::AmrCodec;
using amr::AmrFmtp;
using amr::samples_per_frame;

static int          pcm16_2_amr(unsigned char *, unsigned char *, unsigned int, unsigned int, unsigned int, long);
static int          amr_2_pcm16(unsigned char *, unsigned char *, unsigned int, unsigned int, unsigned int, long);
static int          amr_plc(unsigned char *, unsigned int, unsigned int, unsigned int, long);
static long         amr_create(const char *, amci_codec_fmt_info_t *);
static long         amrwb_create(const char *, amci_codec_fmt_info_t *);
static void         amr_destroy(long);
static unsigned int amr_bytes2samples(long, unsigned int);
static unsigned int amr_samples2bytes(long, unsigned int);
static unsigned int amrwb_bytes2samples(long, unsigned int);
static unsigned int amrwb_samples2bytes(long, unsigned int);
static unsigned int amr_frames2samples(long, unsigned char *, unsigned int);
static int          amr_module_load();

#define AMR_PAYLOAD_ID   118
#define AMRWB_PAYLOAD_ID 119

/* channels 0 (any): the codec gets the number from a=rtpmap ("channels=<n>"
 * in its format parameters, see amci_codec_ext_t) */
BEGIN_EXPORTS("amr", amr_module_load, AMCI_NO_MODULEDESTROY)
BEGIN_CODECS
CODEC_VARIABLE_FRAMES(CODEC_AMR, pcm16_2_amr, amr_2_pcm16, amr_plc, reinterpret_cast<amci_codec_init_t>(amr_create),
                      reinterpret_cast<amci_codec_destroy_t>(amr_destroy), amr_bytes2samples, amr_samples2bytes,
                      amr_frames2samples)
CODEC_VARIABLE_FRAMES(CODEC_AMRWB, pcm16_2_amr, amr_2_pcm16, amr_plc, reinterpret_cast<amci_codec_init_t>(amrwb_create),
                      reinterpret_cast<amci_codec_destroy_t>(amr_destroy), amrwb_bytes2samples, amrwb_samples2bytes,
                      amr_frames2samples)
END_CODECS
BEGIN_PAYLOADS
PAYLOAD(AMR_PAYLOAD_ID, "AMR", 8000, 8000, 0, CODEC_AMR, AMCI_PT_AUDIO_FRAME)
PAYLOAD(AMRWB_PAYLOAD_ID, "AMR-WB", 16000, 16000, 0, CODEC_AMRWB, AMCI_PT_AUDIO_FRAME)
END_PAYLOADS
BEGIN_FILE_FORMATS
END_FILE_FORMATS
END_EXPORTS

/* ---------------------------------------------------------------- config */

static amr::AmrPluginConfig g_cfg;

static int amr_module_load()
{
    std::string section;
    auto        it = AmConfig.module_config.find(MOD_NAME);
    if (it != AmConfig.module_config.end())
        section = it->second;

    std::string err;
    if (!amr::parse_plugin_config(section, g_cfg, err)) {
        ERROR("module %s: %s", MOD_NAME, err.c_str());
        return -1;
    }
    const auto &c = g_cfg.codec;
    INFO("amr: dtx=%d initial_codec_mode=%d cmr=%s framing_fallback=%u dc_block=%d/%d rtcp_app=%d redundancy=%d "
         "max_red=%u",
         c.dtx, c.adapt.icm,
         c.adapt.policy == amr::AmrCmrPolicy::Fixed        ? "off"
         : c.adapt.policy == amr::AmrCmrPolicy::Aggressive ? "aggressive"
                                                           : "conservative",
         c.framing_fallback, c.nb_dc_block, c.wb_dc_block, c.rtcp_app, c.redundancy, c.max_red);
    return 0;
}

/* ------------------------------------------------------- init / destroy */

static const char *band_name(AmrBand band)
{
    return band == AmrBand::NB ? "AMR" : "AMR-WB";
}

static long create(AmrBand band, const char *fmtp, amci_codec_fmt_info_t *desc)
{
    AmrCodec *c = AmrCodec::create(band, fmtp, g_cfg.codec);
    if (!c) {
        ERROR("amr: %s codec state allocation failed", band_name(band));
        return 0;
    }
    if (!c->supported())
        WARN("amr: %s fmtp [%s]: crc, robust-sorting, interleaving or more than 6 channels are not supported; "
             "this stream is neither encoded nor decoded",
             band_name(band), fmtp ? fmtp : "");

    /* frames per packet: SEMS gives the packet time (ptime) in ms */
    unsigned spf  = static_cast<unsigned>(samples_per_frame(band));
    unsigned want = 20;
    for (int i = 0; desc && desc[i].id; ++i)
        if (desc[i].id == AMCI_FMT_FRAME_LENGTH && desc[i].value > 0)
            want = static_cast<unsigned>(desc[i].value);
    unsigned nframes = std::max(1u, std::min(want / 20, c->max_frames_per_packet()));
    for (int i = 0; desc && desc[i].id; ++i) {
        if (desc[i].id == AMCI_FMT_FRAME_LENGTH)
            desc[i].value = static_cast<int>(nframes * 20);
        else if (desc[i].id == AMCI_FMT_FRAME_SIZE)
            desc[i].value = static_cast<int>(nframes * spf);
    }

    DBG("amr: %s fmtp [%s]: %s, modes 0x%03x, encoder mode %u, %u frame(s) per packet, %u channel(s), dtx %d",
        band_name(band), fmtp ? fmtp : "", c->octet_aligned() ? "octet-aligned" : "bandwidth-efficient",
        c->negotiated_fmtp().modes(band), c->encoder_mode(), nframes, c->channels(), c->dtx_enabled());
    return reinterpret_cast<long>(c);
}

static long amr_create(const char *fmtp, amci_codec_fmt_info_t *desc)
{
    return create(AmrBand::NB, fmtp, desc);
}

static long amrwb_create(const char *fmtp, amci_codec_fmt_info_t *desc)
{
    return create(AmrBand::WB, fmtp, desc);
}

static inline AmrCodec *codec(long h)
{
    return (h && h != -1) ? reinterpret_cast<AmrCodec *>(h) : nullptr;
}

static void amr_destroy(long h)
{
    AmrCodec *c = codec(h);
    if (!c)
        return;
    if (c->framing_switches() || c->discarded_packets() || c->redundant_frames() || c->redundant_frames_sent())
        DBG("amr: %s: %llu switch(es) to the peer's framing, %llu packet(s) discarded, %llu redundant frame(s) "
            "received, %llu sent",
            band_name(c->band()), (unsigned long long)c->framing_switches(), (unsigned long long)c->discarded_packets(),
            (unsigned long long)c->redundant_frames(), (unsigned long long)c->redundant_frames_sent());
    delete c;
}

/* ------------------------------------------------------------ media path */

static int pcm16_2_amr(unsigned char *out, unsigned char *in, unsigned int size, unsigned int, unsigned int, long h)
{
    AmrCodec *c = codec(h);
    if (!c)
        return -1;
    unsigned fbytes = static_cast<unsigned>(samples_per_frame(c->band()) * 2);
    unsigned n      = size / fbytes;
    if (!n)
        return -1;
    return c->encode_frames(out, AUDIO_BUFFER_SIZE, reinterpret_cast<const int16_t *>(in), n);
}

static int amr_2_pcm16(unsigned char *out, unsigned char *in, unsigned int size, unsigned int, unsigned int, long h)
{
    AmrCodec *c = codec(h);
    if (!c)
        return -1;
    bool oa = c->octet_aligned();
    int  r  = c->decode(reinterpret_cast<int16_t *>(out), AUDIO_BUFFER_SIZE, in, size);
    if (c->octet_aligned() != oa)
        INFO("amr: %s peer sends %s payloads although %s was negotiated; following it both ways", band_name(c->band()),
             c->octet_aligned() ? "octet-aligned" : "bandwidth-efficient",
             oa ? "octet-aligned" : "bandwidth-efficient");
    return r;
}

static int amr_plc(unsigned char *out, unsigned int size, unsigned int, unsigned int, long h)
{
    AmrCodec *c = codec(h);
    if (!c)
        return -1;
    unsigned fbytes = static_cast<unsigned>(samples_per_frame(c->band()) * 2);
    if (size < fbytes) {
        int16_t tmp[320];
        c->conceal(tmp, sizeof(tmp), fbytes);
        std::memcpy(out, tmp, size);
        return static_cast<int>(size);
    }
    return c->conceal(reinterpret_cast<int16_t *>(out), size, size);
}

/* bytes <-> samples: estimates for SEMS's generic paths (one 12.2 / 23.85
 * frame); decoding sizes its buffer with frames2samples() */
static unsigned int amr_bytes2samples(long, unsigned int n)
{
    return (160u * n) / 32u;
}

static unsigned int amr_samples2bytes(long, unsigned int n)
{
    return (32u * n) / 160u;
}

static unsigned int amrwb_bytes2samples(long, unsigned int n)
{
    return (320u * n) / 61u;
}

static unsigned int amrwb_samples2bytes(long, unsigned int n)
{
    return (61u * n) / 320u;
}

static unsigned int amr_frames2samples(long h, unsigned char *in, unsigned int size)
{
    AmrCodec *c = codec(h);
    if (!c || !in || !size)
        return 0;
    return static_cast<unsigned int>(c->samples_in_payload(in, size));
}

/* ---------------------------------------------- codec extension table */

static int write_out(const std::string &s, char *out, unsigned int len)
{
    if (!out || s.size() + 1 > len)
        return -1;
    std::memcpy(out, s.c_str(), s.size() + 1);
    return static_cast<int>(s.size());
}

static AmrFmtp parse(const char *fmtp, AmrBand band)
{
    AmrFmtp f;
    f.parse(fmtp ? fmtp : "", band);
    return f;
}

/* RFC 4867 8.3.1: what a sender declared may go unchanged to a receiver */
template <AmrBand B> static int ext_relay(const char *sender, const char *receiver)
{
    return AmrFmtp::relay_compatible(parse(sender, B), parse(receiver, B), B) ? 1 : 0;
}

template <AmrBand B> static int ext_supported(const char *fmtp)
{
    return parse(fmtp, B).supported() ? 1 : 0;
}

template <AmrBand B> static int ext_answer(const char *offer, const char *pref, char *out, unsigned int len)
{
    AmrFmtp a;
    if (!AmrFmtp::answer(parse(offer, B), parse(pref, B), B, a))
        return -1;
    if (g_cfg.codec.redundancy)
        a.max_red = static_cast<uint16_t>(std::max<unsigned>(a.max_red, g_cfg.codec.max_red));
    return write_out(a.emit(), out, len);
}

template <AmrBand B> static int ext_offer(const char *incoming, const char *configured, char *out, unsigned int len)
{
    AmrFmtp c = parse(configured, B);
    AmrFmtp o = AmrFmtp::offer(parse(incoming, B), c);
    /* max-red: what SEMS may send, its own redundancy or the other leg's relayed */
    unsigned own = g_cfg.codec.redundancy ? g_cfg.codec.max_red : 0;
    if (!c.has(AmrFmtp::P_MAX_RED) && (own || o.max_red_present)) {
        o.max_red         = static_cast<uint16_t>(std::max<unsigned>(o.max_red_present ? o.max_red : 0, own));
        o.max_red_present = true;
    }
    return write_out(o.emit(), out, len);
}

/* the parameters the codec works with, from both SDPs of the leg: the
 * remote's, and the local mode-set when the remote has none (an answer may
 * set one when the offer had none, and it binds both sides, RFC 4867 8.3.1) */
template <AmrBand B> static int ext_effective(const char *local, const char *remote, char *out, unsigned int len)
{
    AmrFmtp     l = parse(local, B), r = parse(remote, B);
    std::string s = remote ? remote : "";
    if (!r.has(AmrFmtp::P_MODE_SET) && l.has(AmrFmtp::P_MODE_SET) && !l.invalid) {
        AmrFmtp m;
        m.mode_set = l.mode_set;
        if (!s.empty())
            s += "; ";
        s += m.emit();
    }
    return write_out(s, out, len);
}

/* b=AS of an SDP SEMS sends (TS 26.114 6.2.5.2, Annex K) */
template <AmrBand B> static int ext_bandwidth(const char *fmtp, unsigned int ptime_ms, unsigned int overhead)
{
    AmrFmtp f = parse(fmtp, B);
    if (!f.supported())
        return -1;
    return static_cast<int>(f.bandwidth_kbps(B, ptime_ms ? ptime_ms : 20, overhead));
}

static int ext_marker(long h)
{
    AmrCodec *c = codec(h);
    return c && c->take_marker_flag() ? 1 : 0;
}

/* redundant frame-blocks ahead of the new ones: the RTP timestamp is earlier */
static unsigned int ext_ts_back(long h)
{
    AmrCodec *c = codec(h);
    return c ? c->tx_ts_back() : 0;
}

/* the RTP timestamp of the payload decoded next */
static void ext_rx_ts(long h, unsigned int ts)
{
    AmrCodec *c = codec(h);
    if (c)
        c->on_rx_ts(ts);
}

/* the peer's a=3gpp_mtsi_app_adapt (TS 26.114 10.2.3) */
static void ext_app_peer(long h, const char *names)
{
    AmrCodec *c = codec(h);
    if (c)
        c->set_peer_app_adapt(names);
}

/* RTCP_APP_CMR to send (TS 26.114 10.2.1.5) */
static unsigned int ext_app_request(long h, unsigned char *data, unsigned int size)
{
    AmrCodec *c = codec(h);
    return c ? c->rtcp_app_request(data, size) : 0;
}

/* the RTCP-APP requests the peer sent (CMR, redundancy) */
static void ext_app_received(long h, const unsigned char *data, unsigned int len)
{
    AmrCodec *c = codec(h);
    if (c)
        c->on_rtcp_app_received(data, len);
}

/* the peer's RTCP report on what SEMS sends: redundancy against its loss */
static void ext_rtcp_report(long h, unsigned int fraction_lost, unsigned int jitter, unsigned int rtt_usec)
{
    AmrCodec *c = codec(h);
    if (c)
        c->on_rtcp_feedback(static_cast<uint8_t>(fraction_lost), 0, jitter, rtt_usec);
}

/* SID updates come every 8th frame (TS 26.093, TS 26.193): the codec's
 * concealment fills the 140 ms between them with comfort noise */
#define AMR_PLC_MAX_MS 200

/* the codec mode request comes with the other RTCP-APP requests
 * (rtcp_app_received), so rtcp_app_cmr is not needed */
template <AmrBand B> static constexpr amci_codec_ext_t ext_entry(int codec_id)
{
    return amci_codec_ext_t{
        .size                  = sizeof(amci_codec_ext_t),
        .codec_id              = codec_id,
        .fmtp_relay_compatible = ext_relay<B>,
        .fmtp_supported        = ext_supported<B>,
        .fmtp_answer           = ext_answer<B>,
        .fmtp_offer            = ext_offer<B>,
        .marker                = ext_marker,
        .plc_max_ms            = AMR_PLC_MAX_MS,
        .fmtp_effective        = ext_effective<B>,
        .fmtp_bandwidth        = ext_bandwidth<B>,
        .rtcp_app_peer         = ext_app_peer,
        .rtcp_app_request      = ext_app_request,
        /* what the codec acts on when received: codec mode requests and
         * redundancy requests (frame aggregation is SEMS's ptime) */
        .rtcp_app_names    = "AmrCmr,RedReq",
        .rtcp_app_received = ext_app_received,
        .rtcp_report       = ext_rtcp_report,
        .tx_ts_back        = ext_ts_back,
        .rx_ts             = ext_rx_ts,
    };
}

extern "C" {
struct amci_codec_ext_t amci_codec_ext[] = {
    ext_entry<AmrBand::NB>(CODEC_AMR),
    ext_entry<AmrBand::WB>(CODEC_AMRWB),
    amci_codec_ext_t{ .size = sizeof(amci_codec_ext_t), .codec_id = -1 },
};
}

/*
 * Copyright (C) 2002-2003 Fhg Fokus
 *
 * This file is part of SEMS, a free SIP media server.
 *
 * SEMS is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version. This program is released under
 * the GPL with the additional exemption that compiling, linking,
 * and/or using OpenSSL is allowed.
 *
 * For a license to use the SEMS software under conditions
 * other than those described here, or to purchase support for this
 * software, please contact iptel.org by e-mail at the following addresses:
 *    info@iptel.org
 *
 * SEMS is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#ifndef _amci_h_
#define _amci_h_

/** AUDIO_BUFFER_SIZE must be a power of 2 */
#define AUDIO_BUFFER_SIZE (1 << 13) /* 8192  */

// #define SYSTEM_SAMPLERATE 8000 // fixme: sr per session
#ifndef SYSTEM_SAMPLECLOCK_RATE
#define SYSTEM_SAMPLECLOCK_RATE 32000
#endif

/** the highest PCM rate a codec may declare (its payload's sample_rate): the
 *  B2B playout buffers are sized for it, also above SYSTEM_SAMPLECLOCK_RATE */
#ifndef AMCI_MAX_CODEC_SAMPLE_RATE
#define AMCI_MAX_CODEC_SAMPLE_RATE 48000
#endif

/*#ifdef __cplusplus
extern "C" {
#endif*/

#ifdef __linux
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif
#include <stddef.h>
#include <stdio.h>

/**
 * @file amci.h
 * @brief Definition of the codec interface.
 *
 * This codec interface makes it possible for third-party
 * developer to implement and integrate their own codecs and file formats.
 *
 * Three entities can be declared within a plug-in:
 * <ol>
 * <li>Codecs: transform samples to/from the internal coding scheme
 *             from/to these described in the plug-in.
 *
 * <li>Payloads: special format definition used by the RTP protocol
 *               and including a codec.
 *
 * <li>File formats: collection of subtypes sharing the same header
 *                   scheme whereby each subtype can use a different codec.
 * </ol>
 * @warning
 *   Please use only the macros at the end of this file
 *   for export definition. This is a much more portable solution
 *   than using directly the structures.<br>
 * \example plug-in/wav/wav.c
 */

/** @def AMCI_RDONLY Read only mode. */
#define AMCI_RDONLY 1
/** @def AMCI_WRONLY Write only mode. */
#define AMCI_WRONLY 2

/** @def AMCI_FMT_FRAME_LENGTH  frame length in ms (for framed codecs; must be multiple of 10) see codec_init */
#define AMCI_FMT_FRAME_LENGTH 1
/** @def AMCI_FMT_FRAME_SIZE frame size in samples */
#define AMCI_FMT_FRAME_SIZE 2
/** @def AMCI_FMT_ENCODED_FRAME_SIZE encoded frame size in bytes */
#define AMCI_FMT_ENCODED_FRAME_SIZE 3

struct amci_codec_t;

/**
 * \brief File format declaration
 */
struct amci_file_desc_t {

    /** subtype from current file format */
    int subtype;

    /** sampling rate */
    int rate;

    /** # channels */
    int channels;

    /** size of the data. -1 for unknown/unlimited */
    int data_size;

    /** output buffer size. 0 for no buffering */
    int buffer_size;

    /** output buffer refill threshold */
    int buffer_thresh;

    /** output buffer refill threshold */
    int buffer_full_thresh;
};

/**
 * \brief Sound converter function pointer.
 * @param out      [out] output buffer
 * @param in       [in] input buffer
 * @param size       [in] size of input buffer
 * @param channels [in] number of channels
 * @param rate     [in] sampling rate
 * @param h_codec  [in] codec handle
 * @return
 *     <ul>
 *     <li>if sucess:  bytes written in output buffer (0 is legal)
 *     <li>if failure: err < 0
 *     </ul>
 * @see amci_codec_t::intern2type
 * @see amci_codec_t::type2intern
 */
typedef int (*amci_converter_t)(unsigned char *out, unsigned char *in, unsigned int size, unsigned int channels,
                                unsigned int rate, long h_codec);

/**
 * \brief Codec specific packet loss concealment function pointer.
 * @param out      [out] output buffer
 * @param size     [in] required size of output
 * @param channels [in] number of channels
 * @param rate     [in] sampling rate
 * @param h_codec  [in] codec handle
 * @return
 *     <ul>
 *     <li>if sucess:  bytes written in output buffer (0 is legal)
 *     <li>if failure: err < 0
 *     </ul>
 * @see amci_codec_t::plc
 */
typedef int (*amci_plc_t)(unsigned char *out, unsigned int size, unsigned int channels, unsigned int rate,
                          long h_codec);

/**
 * \brief File format handler's open function
 * @param fptr     [in] fresh opened file pointer
 * @param fmt_desc [out] file description
 * @param options  [in] options (see amci_inoutfmt_t)
 * @param h_codec  [in] handle of the codec
 * @return if failure -1, else 0.
 * @see amci_inoutfmt_t::open
 */
typedef int (*amci_file_open_t)(FILE *fptr, struct amci_file_desc_t *fmt_desc, int options, long h_codec);

/**
 * File format handler's close function
 * @param fptr     [in] fresh opened file pointer
 * @param fmt_desc [out] file description
 * @param options  [in] options (see amci_inoutfmt_t)
 * @param h_codec  [in] handle of the codec
 * @param codec    [in] codec structure
 * @return if failure -1, else 0.
 * @see amci_inoutfmt_t::on_close
 */
typedef int (*amci_file_close_t)(FILE *fptr, struct amci_file_desc_t *fmt_desc, int options, long h_codec,
                                 struct amci_codec_t *codec);

/**
 * File format handler's open function from memory area
 * @param fptr     [in]  pointer to memory where file is loaded
 * @param size     [in]  length of file in mem
 * @param pos      [out] position after open
 * @param fmt_desc [out] file description
 * @param options  [in]  options (see amci_inoutfmt_t)
 * @param h_codec  [in]  handle of the codec
 * @return if failure -1, else 0.
 * @see amci_inoutfmt_t::open
 */
typedef int (*amci_file_mem_open_t)(unsigned char *mptr, unsigned long size, unsigned long *pos,
                                    struct amci_file_desc_t *fmt_desc, int options, long h_codec);

/**
 * File format handler's mem close function (usually no-op)
 * @param fptr     [in]  pointer to memory where file is loaded
 * @param pos      [in,out]  position in memory
 * @param fmt_desc [out] file description
 * @param options  [in]  options (see amci_inoutfmt_t)
 * @param h_codec  [in]  handle of the codec
 * @param codec    [in]  codec structure
 * @return if failure -1, else 0.
 * @see amci_inoutfmt_t::on_close
 */
typedef int (*amci_file_mem_close_t)(unsigned char *mptr, unsigned long *pos, struct amci_file_desc_t *fmt_desc,
                                     int options, long h_codec, struct amci_codec_t *codec);

/**
 * \brief Codec module 's init function pointer.
 * this function initializes the codec module.
 * @return 0 on success, <0 on error
 */
typedef int (*amci_codec_module_load_t)(void);

/**
 * \brief Codec's module's destroy function pointer.
 */
typedef void (*amci_codec_module_destroy_t)(void);


/**
 * \brief Codec's init function pointer.
 *
 * @param format_parameters  [in] parameters as passed by fmtp tag, 0 if none
 * @param format_description [out] pointer to describing block, with amci_codec_fmt_info_t array; zero-terminated. 0 if
 * none <table><tr><td><b>key</b></td><td><b>value</b></td></tr> <tr><td>AMCI_FMT_FRAME_LENGTH (1)</td><td>  frame
 * length in ms (for framed codecs; must be multiple of 10)</td></tr> <tr><td>AMCI_FMT_FRAME_SIZE (2)</td><td>  frame
 * size in samples</td></tr> <tr><td>AMCI_FMT_ENCODED_FRAME_SIZE (3)</td><td>  encoded frame size</td></tr></table>
 * @return -1 if failed, else some handle which will be
 *         passed by each further call (0 is legal).
 *
 */

typedef struct {
    int id;
    int value;
} amci_codec_fmt_info_t;

typedef long (*amci_codec_init_t)(const char *format_parameters, amci_codec_fmt_info_t *format_description);

/**
 * \brief Codec's destroy function pointer.
 * @param h_codec Codec handle (from init function).
 */
typedef void (*amci_codec_destroy_t)(long h_codec);

/**
 * \brief Codec's function for calculating the number of samples from bytes
 */
typedef unsigned int (*amci_codec_bytes2samples_t)(long h_codec, unsigned int num_bytes);

/**
 * \brief Codec's function for calculating the number of bytes from samples
 */
typedef unsigned int (*amci_codec_samples2bytes_t)(long h_codec, unsigned int num_samples);

/**
 * \brief Codec's function for calculating the number of samples from buffer considering frames
 */
typedef unsigned int (*amci_codec_frames2samples_t)(long h_codec, unsigned char *in, unsigned int size);


/**
 * \brief Codec description
 */
struct amci_codec_t {

    /** internal codec id (the ones from codecs.h) */
    int id;

    /**
     * Converts the input buffer (internal format: Pcm16)
     * to the format described in this structure.
     */
    amci_converter_t encode;

    /** Does the opposite of encode. */
    amci_converter_t decode;

    /** Codec specific packet loss concealment. can be NULL */
    amci_plc_t plc;

    /** Init function. can be NULL. */
    amci_codec_init_t init;
    /** Destroy function. can be NULL. */
    amci_codec_destroy_t destroy;

    /** Function for calculating the number of bytes from samples. */
    amci_codec_bytes2samples_t bytes2samples;

    /** Function for calculating the number of samples from bytes. */
    amci_codec_samples2bytes_t samples2bytes;

    /** Function for calculating the number of samples considering frames
        (for codecs with variable frame size)*/
    amci_codec_frames2samples_t frames2samples;
};

/**
 * \brief Optional codec extensions
 *
 * What SEMS needs to know from some codecs (AMR, AMR-WB, EVS) about their
 * format parameters (SDP fmtp) and media handling, beyond amci_codec_t.
 *
 * A plug-in may export, next to amci_exports, an array of
 * struct amci_codec_ext_t named AMCI_CODEC_EXT_EXPORT ("amci_codec_ext"),
 * one entry per codec, ended by an entry with codec_id < 0. AmPlugIn reads it
 * when it loads the plug-in (AmPlugIn::codecExt(),
 * AmPlugIn::payloadCodecExt()). Codecs without an entry behave as before.
 *
 * 'size' is sizeof(struct amci_codec_ext_t) as the plug-in was built: SEMS
 * steps through the array by it and uses only the members that fit
 * (AMCI_CODEC_EXT_HAS()). New members are only ever appended, so plug-ins
 * built against an older amci.h keep working, and amci_codec_t keeps its
 * layout. Every member may be NULL or 0. Version 1 of the table had the
 * members up to fmtp_effective, version 2 those up to rx_ts; version 3
 * appended the relay converter.
 *
 * The format parameters a codec with an entry is initialised with
 * (amci_codec_init_t) also carry "channels=<n>" when the a=rtpmap of its
 * payload type has n > 1 channels, and "maxptime=<ms>" from the remote's
 * a=maxptime.
 */
#define AMCI_CODEC_EXT_VERSION 3
#define AMCI_CODEC_EXT_EXPORT  "amci_codec_ext"

/** May RTP of a stream whose sender declared sender_fmtp be passed unchanged
 *  to a receiver that negotiated receiver_fmtp (B2B relay)? 1: yes, 0: no
 *  (the stream is transcoded). */
typedef int (*amci_fmtp_relay_t)(const char *sender_fmtp, const char *receiver_fmtp);
/** Can the codec send and receive with these format parameters? 1 / 0 */
typedef int (*amci_fmtp_check_t)(const char *fmtp);
/** SDP answer: the fmtp to answer an offered payload type with. pref_fmtp:
 *  wishes for this leg (configured format parameters, or what the other leg
 *  negotiated), may be empty. Returns the length written to out (the string
 *  and its terminating NUL fit into out_len), or -1: reject the payload type. */
typedef int (*amci_fmtp_answer_t)(const char *offer_fmtp, const char *pref_fmtp, char *out, unsigned int out_len);
/** SDP offer: the fmtp to offer toward a leg, from the fmtp of the offer that
 *  came in on the other leg (may be empty) and the configured one. Returns the
 *  length written to out, or -1: keep the configured fmtp as it is. */
typedef int (*amci_fmtp_offer_t)(const char *incoming_fmtp, const char *configured_fmtp, char *out,
                                 unsigned int out_len);
/** RTP marker bit of the packet just encoded (the first of a talk spurt): 1 / 0 */
typedef int (*amci_codec_marker_t)(long h_codec);
/** A codec mode request from the peer in RTCP-APP (3GPP TS 26.114 10.2.1.5),
 *  for codecs without rtcp_app_received */
typedef void (*amci_codec_cmr_t)(long h_codec, int cmr);
/** The format parameters a stream's codec is initialised with, from the local
 *  and the remote fmtp of its leg (default: the remote's, else the local
 *  ones). Returns the length written to out, or -1: use the default. */
typedef int (*amci_fmtp_effective_t)(const char *local_fmtp, const char *remote_fmtp, char *out, unsigned int out_len);
/** SDP bandwidth (b=AS): the kbit/s, rounded up, that receiving this payload
 *  type needs with these format parameters (of an SDP SEMS sends) and ptime_ms
 *  of audio per packet, at the codec's highest allowed rate, with
 *  overhead_octets of IP, UDP and RTP headers per packet (3GPP TS 26.114
 *  6.2.5). <= 0: not known. */
typedef int (*amci_fmtp_bandwidth_t)(const char *fmtp, unsigned int ptime_ms, unsigned int overhead_octets);
/** The RTCP-APP requests the peer accepts (its a=3gpp_mtsi_app_adapt, 3GPP TS
 *  26.114 10.2.3, e.g. "RedReq,AmrCmr"); NULL when RTCP is off. */
typedef void (*amci_codec_app_peer_t)(long h_codec, const char *req_names);
/** RTCP-APP requests the codec wants sent now (TS 26.114 10.2.1: ID << 4 |
 *  data, one or two octets each, no padding); called after each packet sent.
 *  Returns the octets written to data (at most size), 0: none. */
typedef unsigned int (*amci_codec_app_request_t)(long h_codec, unsigned char *data, unsigned int size);
/** RTCP-APP requests received from the peer (the application-dependent data
 *  of an APP packet with name "3GM7", TS 26.114 10.2.1, as it came); a codec
 *  with this member gets the codec mode request here, not by rtcp_app_cmr. */
typedef void (*amci_codec_app_received_t)(long h_codec, const unsigned char *data, unsigned int len);
/** The report block the peer sent about the stream SEMS sends: fraction lost
 *  (/256), interarrival jitter (RTP timestamp units), round-trip time (usec,
 *  0: not known). */
typedef void (*amci_codec_rtcp_report_t)(long h_codec, unsigned int fraction_lost, unsigned int jitter,
                                         unsigned int rtt_usec);
/** The packet just encoded starts this many samples before the audio given to
 *  the encoder (redundant frames ahead of the new ones, RFC 4867 4.1): SEMS
 *  sends it with an RTP timestamp that much earlier. */
typedef unsigned int (*amci_codec_ts_back_t)(long h_codec);
/** The RTP timestamp of the payload the codec decodes next, called right
 *  before its decode function: repeated (redundant) frames are known by their
 *  time, and a gap before the payload can be concealed first. */
typedef void (*amci_codec_rx_ts_t)(long h_codec, unsigned int rtp_ts);
/** Relay with conversion: a stream relayed between two legs whose payload
 *  formats differ but carry the same coded frames (e.g. EVS in AMR-WB IO mode,
 *  3GPP TS 26.445 A.2, and AMR-WB, RFC 4867), each RTP payload rewritten instead
 *  of decoded and encoded again. relay_conv_open(): a converter for one
 *  direction, from the sender's payload src_name/src_rate with the format
 *  parameters its leg negotiated (src_fmtp) to the receiver's dst_name/dst_rate
 *  (dst_fmtp); returns its state, or NULL: no conversion between these (the
 *  stream is transcoded). SEMS asks the sender's codec first, then the
 *  receiver's. */
typedef void *(*amci_relay_conv_open_t)(const char *src_name, int src_rate, const char *src_fmtp, const char *dst_name,
                                        int dst_rate, const char *dst_fmtp);
/** Converts one RTP payload. *marker: the RTP marker bit, in and out.
 *  Returns the new payload length; 0: drop the packet; < 0: error (dropped). */
typedef int (*amci_relay_conv_t)(void *state, const unsigned char *in, unsigned int in_len, unsigned char *out,
                                 unsigned int out_len, int *marker);
typedef void (*amci_relay_conv_close_t)(void *state);

struct amci_codec_ext_t {
    unsigned int size;     /**< sizeof(struct amci_codec_ext_t) of the plug-in */
    int          codec_id; /**< codec id (amci/codecs.h); < 0 ends the array */

    amci_fmtp_relay_t   fmtp_relay_compatible;
    amci_fmtp_check_t   fmtp_supported;
    amci_fmtp_answer_t  fmtp_answer;
    amci_fmtp_offer_t   fmtp_offer;
    amci_codec_marker_t marker;
    /** the codec's PLC may fill gaps of up to this many ms (e.g. comfort
     *  noise between DTX SID updates), also before a talk spurt; 0: the
     *  default limit (PLC_MAX_SAMPLES) */
    unsigned int          plc_max_ms;
    amci_codec_cmr_t      rtcp_app_cmr;
    amci_fmtp_effective_t fmtp_effective;

    /* version 2 */
    amci_fmtp_bandwidth_t    fmtp_bandwidth;
    amci_codec_app_peer_t    rtcp_app_peer;
    amci_codec_app_request_t rtcp_app_request;
    /** the RTCP-APP requests the codec acts on, for the a=3gpp_mtsi_app_adapt
     *  of the SDP SEMS sends (e.g. "AmrCmr,RedReq"); NULL: none */
    const char               *rtcp_app_names;
    amci_codec_app_received_t rtcp_app_received;
    amci_codec_rtcp_report_t  rtcp_report;
    amci_codec_ts_back_t      tx_ts_back;
    amci_codec_rx_ts_t        rx_ts;

    /* version 3: relay with conversion */
    amci_relay_conv_open_t  relay_conv_open;
    amci_relay_conv_t       relay_conv;
    amci_relay_conv_close_t relay_conv_close;
};

/** Does the extension table entry ext have the member m (and is it set)? */
#define AMCI_CODEC_EXT_HAS(ext, m)                                                                                     \
    ((ext) && (ext)->size >= offsetof(struct amci_codec_ext_t, m) + sizeof((ext)->m) && (ext)->m)

/** \brief supported subtypes for a file */
struct amci_subtype_t {

    /** ex. 0x06 for Wav's Mu-Law */
    int type;

    /** ex. "Mu-Law" */
    const char *name;

    /**
     * This must be initialized.<br>
     * example: 8000 Hz.
     */
    int sample_rate;

    /**
     * This must be initialized.<br>
     * <br>example 1 (mono), 2 (stereo).
     */
    int channels;

    /**
     * Internal codec id (see codecs.h)
     */
    int codec_id;
};

/**
 * \brief File format declaration.
 */
struct amci_inoutfmt_t {

    /** example: "Wav". */
    const char *name;

    /** example: "wav". */
    const char *ext;

    /** example: "audio/x-wav". */
    const char *email_content_type;

    /** options: AMCI_RDONLY, AMCI_WRONLY. */
    amci_file_open_t open;

    /** no options at the moment. */
    amci_file_close_t on_close;

    /** options: AMCI_RDONLY, AMCI_WRONLY. */
    amci_file_mem_open_t mem_open;

    /** no options at the moment. */
    amci_file_mem_close_t mem_close;

    /** NULL terminated subtype array. */
    struct amci_subtype_t *subtypes;
};

/** Payload type for continuous audio */
#define AMCI_PT_AUDIO_LINEAR 0
/** Payload type for frame based audio */
#define AMCI_PT_AUDIO_FRAME 1
/** Payload type omitted from the default SDP offer*/
#define AMCI_PT_AUDIO_OPT_IN 2

/**
 * \brief payload declaration
 */
struct amci_payload_t {

    /** static payload id (see RFC 1890) */
    int payload_id;

    /** example: "PCMU" (see RFC 1890)*/
    const char *name;

    /**
     * example: 8000 (Hz).
     * @note For frame based payloads:
     *    use instead the in/out sampling rate
     *    needed for the converting functions.
     */
    int sample_rate;

    /**
     * Sample rate that is advertised in SDP.
     * example: g722 has advertised_sample_rate 8000, and sample_rate 16000.
     */
    int advertised_sample_rate;

    /**
     * If this type is not bound to a fixed number of channels,
     * set this parameter to -1.
     * <br>example 1 (mono), 2 (stereo).
     */
    int channels;

    /** internal codec id (see codecs.h) */
    int codec_id;

    /** @see AMCI_PT_AUDIO_LINEAR, AMCI_PT_AUDIO_FRAME */
    int type;
};


/**
 * \brief Complete plug-in declaration.
 */
struct amci_exports_t {

    /** Module name */
    const char *name;

    /** Codec module load function. can be NULL */
    amci_codec_module_load_t module_load;
    /** Codec module destroy function. can be NULL */
    amci_codec_module_destroy_t module_destroy;

    /** NULL terminated array of amci_codec_t */
    struct amci_codec_t *codecs;
    /** NULL terminated array of amci_payload_t */
    struct amci_payload_t *payloads;
    /** NULL terminated array of amci_inoutfmt_t */
    struct amci_inoutfmt_t *file_formats;
};


/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define BEGIN_EXPORTS(name, module_load, module_destroy)                                                               \
    struct amci_exports_t amci_exports = { name, module_load, module_destroy,


/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define END_EXPORTS                                                                                                    \
    }                                                                                                                  \
    ;

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define BEGIN_CODECS                                                                                                   \
    (struct amci_codec_t[])                                                                                            \
    {

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define END_CODECS                                                                                                     \
                    { -1, 0, 0, 0, 0, 0, 0, 0 } \
                }                                                                                                      \
    ,

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define CODEC(id, intern2type, type2intern, plc, init, destroy, bytes2samples, samples2bytes)                          \
    { id, intern2type, type2intern, plc, init, destroy, bytes2samples, samples2bytes, NULL },

/**
 * Portable export definition macro for codecs with variable frames like g723.1
 * @hideinitializer
 */
#define CODEC_VARIABLE_FRAMES(id, intern2type, type2intern, plc, init, destroy, bytes2samples, samples2bytes,          \
                              frames2bytes)                                                                            \
    { id, intern2type, type2intern, plc, init, destroy, bytes2samples, samples2bytes, frames2bytes },

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define BEGIN_PAYLOADS                                                                                                 \
    (struct amci_payload_t[])                                                                                          \
    {

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define END_PAYLOADS                                                                                                   \
                    { -1, 0, -1, -1, -1, -1, -1 } \
                }                                                                                                      \
    ,

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define PAYLOAD(id, name, rate, advertised_rate, channels, codec_id, type)                                             \
    { id, name, rate, advertised_rate, channels, codec_id, type },

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define BEGIN_FILE_FORMATS                                                                                             \
    (struct amci_inoutfmt_t[])                                                                                         \
    {

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define END_FILE_FORMATS                                                                                               \
    {                                                                                                                  \
        0, 0, 0, 0, 0, 0, 0, (struct amci_subtype_t[])                                                                 \
        { {-1, 0, -1, -1, -1} }                                                                                        \
    }                                                                                                                  \
    }

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define BEGIN_FILE_FORMAT(name, ext, email_content_type, open, on_close, mem_open, mem_close)                          \
    {                                                                                                                  \
        name, ext, email_content_type, open, on_close, mem_open, mem_close,

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define END_FILE_FORMAT                                                                                                \
    }                                                                                                                  \
    ,

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define BEGIN_SUBTYPES                                                                                                 \
    (struct amci_subtype_t[])                                                                                          \
    {

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define END_SUBTYPES                                                                                                   \
                            {-1, 0, -1, -1, -1} \
                        }

/**
 * Portable export definition macro
 * see example media plug-in 'wav' (plug-in/wav/wav.c).
 * @hideinitializer
 */
#define SUBTYPE(type, name, rate, channels, codec_id) { type, name, rate, channels, codec_id },


/* defines to make definitions more expressive */
#define AMCI_NO_MODULEINIT    NULL
#define AMCI_NO_MODULEDESTROY NULL
#define AMCI_NO_CODEC_PLC     NULL
#define AMCI_NO_CODECCREATE   NULL
#define AMCI_NO_CODECDESTROY  NULL

/*#ifdef __cplusplus
}
#endif*/

#endif

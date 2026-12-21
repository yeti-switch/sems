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

#define __APPLE_USE_RFC_3542
#include <netinet/in.h>

#include "AmRtpPacket.h"
#include "rtcp/RtcpPacket.h"
#include "rtp/rtp.h"
#include "log.h"
#include "AmLcConfig.h"

#include "sip/raw_sender.h"
#include "sip/transport.h"
#include "sip/ip_util.h"

#include <assert.h>
#include <string.h>
#include <errno.h>

#include <sys/socket.h>
#include <arpa/inet.h>

#include "sip/msg_logger.h"
#include "media/AmSrtpConnection.h"

#define RTCP_PAYLOAD_MIN   72
#define RTCP_PAYLOAD_MAX   76
#define IS_RTCP_PAYLOAD(p) ((p) >= RTCP_PAYLOAD_MIN && (p) <= RTCP_PAYLOAD_MAX)

#define RTCP_PARSE_DEBUG 1

#if RTCP_PARSE_DEBUG == 1
#define RTCP_DBG(fmt, args...) DBG3(fmt, ##args);
#else
#define RTCP_DBG(fmt, args...) ;
#endif

#define NTP32_TO_USEC_SCALING_FACTOR (1e6 / 65536.0)

AmRtpPacket::AmRtpPacket()
    : data_offset(0)
    , pending_ext_count(0)
{
    relay_payload = -1;
}

AmRtpPacket::~AmRtpPacket()
{
    //
}

void AmRtpPacket::setAddr(struct sockaddr_storage *a)
{
    memcpy(&saddr, a, sizeof(sockaddr_storage));
}

void AmRtpPacket::getAddr(struct sockaddr_storage *a)
{
    memcpy(a, &saddr, sizeof(sockaddr_storage));
}

void AmRtpPacket::setLocalAddr(struct sockaddr_storage *a)
{
    memcpy(&laddr, a, sizeof(sockaddr_storage));
}

void AmRtpPacket::getLocalAddr(struct sockaddr_storage *a)
{
    memcpy(&laddr, a, sizeof(sockaddr_storage));
}

bool AmRtpPacket::isRtcp()
{
    rtp_hdr_t *hdr = (rtp_hdr_t *)buffer;
    return IS_RTCP_PAYLOAD(hdr->pt);
}

bool AmRtpPacket::replacePayload(const unsigned char *data, unsigned int size, bool m)
{
    if (data_offset + size > sizeof(buffer))
        return false;
    memmove(buffer + data_offset, data, size);
    d_size         = size;
    b_size         = data_offset + size;
    rtp_hdr_t *hdr = (rtp_hdr_t *)buffer;
    hdr->p         = 0;
    hdr->m         = m ? 1 : 0;
    marker         = m;
    return true;
}

int AmRtpPacket::rtp_parse(AmObject *caller)
{
    relay_payload = -1;
    assert(buffer);
    assert(b_size);

    rtp_hdr_t *hdr = (rtp_hdr_t *)buffer;
    // ZRTP "Hello" packet has version == 0
    if ((hdr->version != RTP_VERSION) && (hdr->version != 0)) {
        DBG3("[%p] received RTP packet with unsupported version (%i).", caller, hdr->version);
        return RTP_PACKET_PARSE_ERROR;
    }

    data_offset = sizeof(rtp_hdr_t) + (hdr->cc * 4);

    if (hdr->x != 0) {
        // skip the extension block(RFC 3550 / RFC 8285)
        if (b_size >= data_offset + sizeof(rtp_xhdr_t)) {
            data_offset += sizeof(rtp_xhdr_t) + ntohs(((rtp_xhdr_t *)(buffer + data_offset))->len) * 4;
        }
    }

    payload = hdr->pt;

    if (IS_RTCP_PAYLOAD(payload)) {
        return RTP_PACKET_PARSE_RTCP;
    }

    marker    = hdr->m;
    sequence  = ntohs(hdr->seq);
    timestamp = ntohl(hdr->ts);
    ssrc      = ntohl(hdr->ssrc);
    version   = hdr->version;

    if (data_offset > b_size) {
        DBG3("[%p] bad rtp packet (hdr-size=%u;pkt-size=%u) !", caller, data_offset, b_size);
        return RTP_PACKET_PARSE_ERROR;
    }

    d_size = b_size - data_offset;

    if (hdr->p) {
        if (buffer[b_size - 1] >= d_size) {
            DBG3("[%p] bad rtp packet (invalid padding size) !", caller);
            return RTP_PACKET_PARSE_ERROR;
        }
        d_size -= buffer[b_size - 1];
    }

    return RTP_PACKET_PARSE_OK;
}

int AmRtpPacket::rtcp_parse_update_stats(RtcpBidirectionalStat &stats)
{
    unsigned char *r, *end, *chunk_end, *p;
    size_t         chunk_size;
    int            idx;

    assert(buffer);
    assert(b_size);

    r   = buffer;
    end = r + b_size;

    // RTCP_DBG("got RTCP with size: %u",b_size);

    idx = 0;
    do {
        chunk_size = end - r;
        if (chunk_size < sizeof(RtcpCommonHeader)) {
            RTCP_DBG("received RTCP packet part %d is too short: %lu (expected %lu)", idx, chunk_size,
                     sizeof(RtcpCommonHeader));
            return RTP_PACKET_PARSE_ERROR;
        }

        RtcpCommonHeader &h = *(RtcpCommonHeader *)r;

        if (h.version != RTP_VERSION) {
            // RTCP_DBG("received RTCP packet with wrong version %u",h.version);
            return RTP_PACKET_PARSE_ERROR;
        }

        if (h.p != 0) {
            RTCP_DBG("received RTCP packet with non-zero padding bit");
            return RTP_PACKET_PARSE_ERROR;
        }

        chunk_end = r + sizeof(uint32_t) * (ntohs(h.length) + 1);

        if (chunk_end > end) {
            RTCP_DBG("RTCP%d: too small buffer for provided chunk length value: %d. "
                     "expected at least %lu but tail is %lu",
                     idx, ntohs(h.length), chunk_end - r, chunk_size);
            return RTP_PACKET_PARSE_ERROR;
        }

        RTCP_DBG("RTCP chunk %d > version: %u, pt: %u, p: %u, count: %u, length: %u(%lu), ssrc: 0x%x", idx, h.version,
                 h.pt, h.p, h.count, ntohs(h.length), chunk_end - r, ntohl(h.ssrc));

        switch (h.pt) {
        case RtcpCommonHeader::RTCP_SR:

            RTCP_DBG("RTCP: parse Sender Report");
            if (chunk_size < (sizeof(RtcpCommonHeader) + sizeof(RtcpSenderReportHeader) +
                              h.count * sizeof(RtcpReceiverReportHeader)))
            {
                RTCP_DBG("RTCP: chunk is too small (%lu) to be a valid SenderReport", chunk_size);
                return RTP_PACKET_PARSE_ERROR;
            }

            p = r + sizeof(RtcpCommonHeader);
            process_sender_report(*(RtcpSenderReportHeader *)p, stats);

            if (h.count) {
                p += sizeof(RtcpSenderReportHeader);
                parse_receiver_reports(p, chunk_end - p, stats);
            } else {
                RTCP_DBG("SR with empty RR");
            }

            break;

        case RtcpCommonHeader::RTCP_RR:

            RTCP_DBG("RTCP: parse Receiver Report");
            p = r + sizeof(RtcpCommonHeader);
            if (chunk_size < (sizeof(RtcpCommonHeader) + h.count * sizeof(RtcpReceiverReportHeader))) {
                RTCP_DBG("RTCP: chunk is too small (%lu) to be a valid ReceiverReport. RC = %u", chunk_size, h.count);
                return RTP_PACKET_PARSE_ERROR;
            }

            if (h.count)
                parse_receiver_reports(p, chunk_end - p, stats);
            else
                RTCP_DBG("got empty RR");

            break;

        case RtcpCommonHeader::RTCP_SDES:

            RTCP_DBG("RTCP: parse Source Description");
            p = r + sizeof(RtcpCommonHeader);

            if (parse_sdes(p, chunk_end, h.ssrc, stats)) {
                DBG3("RTCP: failed to parse SDES packet");
                return RTP_PACKET_PARSE_ERROR;
            }

            break;

        case RtcpCommonHeader::RTCP_APP:
        {
            /* 3GPP TS 26.114 10.2.1: subtype 0, name "3GM7", the requests
             * (one or two octets each, a 4-bit ID first) as
             * application-dependent data. They are kept as they are, for the
             * codec (AmRtpAudio) or to relay them
             * (AmRtpStream::onRtcpAppReceived()), and the codec mode request
             * (ID 3: ID | CMR) separately. Redundancy (ID 1) and EVS primary
             * to AMR-WB IO switching (ID 7) requests are two octets, the
             * others up to ID 10 one; an unknown ID ends the list. */
            p = r + sizeof(RtcpCommonHeader);
            if (h.count != 0 || chunk_end - p < 4 || memcmp(p, "3GM7", 4))
                break;
            size_t n = static_cast<size_t>(chunk_end - (p + 4));
            if (n > RTCP_APP_MAX_REQUESTS)
                n = RTCP_APP_MAX_REQUESTS;
            AmLock l(stats);
            memcpy(stats.rtcp_app_data, p + 4, n);
            stats.rtcp_app_len = static_cast<unsigned int>(n);
            stats.rtcp_app_seq++;
            RTCP_DBG("RTCP: APP 3GM7 with %zu octets of requests", n);
            for (p += 4; p < chunk_end; p++) {
                unsigned id = *p >> 4;
                if (id == 1 || id == 7) {
                    p++;
                    continue;
                }
                if (id == 3) {
                    stats.rtcp_app_cmr = *p & 0x0f;
                    stats.rtcp_app_cmr_seq++;
                    continue;
                }
                if (id > 10)
                    break;
            }
        } break;

        default: DBG3("RTCP: skip parsing unsupported payload type: %d", h.pt);
        } // switch(h.pt)

        r = chunk_end;
        idx++;

    } while (r < end);

    if (r != end) {
        RTCP_DBG("wrong format of the RTCP compound packet");
    }

    return RTP_PACKET_PARSE_OK;
}


int AmRtpPacket::parse_receiver_reports(unsigned char *chunk, size_t chunk_size, RtcpBidirectionalStat &stats)
{
    unsigned char *end = chunk + chunk_size;
    do {
        process_receiver_report(*(RtcpReceiverReportHeader *)chunk, stats);
        chunk += sizeof(RtcpReceiverReportHeader);
    } while (chunk < end);
    if (chunk != end) {
        DBG3("received reports possibly contain garbage");
    }
    return 0;
}

int AmRtpPacket::parse_sdes(unsigned char *chunk, unsigned char *chunk_end, uint32_t ssrc, RtcpBidirectionalStat &)
{
    u_int8 sdes_type;
    u_int8 sdes_len;

    bool prev_item_is_null = false;

    while (chunk < chunk_end) {
        sdes_type = *chunk++;

        if (chunk == chunk_end)
            break;

        if (sdes_type == RtcpSourceDescriptionHeader::RTCP_SDES_NULL) {
            prev_item_is_null = true;
            continue;
        } else {
            if (prev_item_is_null) {
                prev_item_is_null = false;

                if (chunk + sizeof(uint32_t) > chunk_end)
                    break;

                ssrc = *(uint32_t *)chunk;
                chunk += sizeof(uint32_t);

                continue;
            }
        }

        sdes_len = *chunk++;

        if (chunk + sdes_len > chunk_end)
            break;

        DBG3("RTCP: SDES item %d with value '%.*s' for SSRC 0x%x", sdes_type, sdes_len, chunk, ntohl(ssrc));

        chunk += sdes_len;
    }

    return 0;
}

int AmRtpPacket::process_sender_report(RtcpSenderReportHeader &sr, RtcpBidirectionalStat &stats)
{
    stats.lock();

    stats.rtcp_sr_recv++;

    DBG3("RTCP SR ntp_sec: %u, ntp_frac: %u, rtp_ts: %u, sender_pcount: %u, sender_bcount: %u", ntohl(sr.ntp_sec),
         ntohl(sr.ntp_frac), ntohl(sr.rtp_ts), ntohl(sr.sender_pcount), ntohl(sr.sender_bcount));

    stats.sr_lsr = ((ntohl(sr.ntp_sec) << 16) | (ntohl(sr.ntp_frac) >> 16));

    stats.sr_recv_time = recv_time;

    stats.unlock();

    return 0;
}

int AmRtpPacket::process_receiver_report(RtcpReceiverReportHeader &rr, RtcpBidirectionalStat &stats)
{
    stats.lock();

    stats.rtcp_rr_recv++;

    DBG3("RTCP RR ssrc: 0x%x, last_seq: %u, lsr: %u,dlsr: %u, jitter: %u, fract_lost: %u, total_lost_0: %u, "
         "total_lost_1: %u, total_lost_2: %u",
         ntohl(rr.ssrc), ntohl(rr.last_seq), ntohl(rr.lsr), ntohl(rr.dlsr), ntohl(rr.jitter), rr.fract_lost,
         rr.total_lost_0, rr.total_lost_1, rr.total_lost_2);

    if (rr.dlsr) {
        // https://tools.ietf.org/search/rfc3550#section-4
        // https://tools.ietf.org/search/rfc3550#section-6.4.1

        int64_t rtt = ((recv_time.tv_sec + NTP_TIME_OFFSET) & 0xffff) * 1e6 + recv_time.tv_usec;
        rtt -= ntohl(rr.dlsr) * NTP32_TO_USEC_SCALING_FACTOR;
        rtt -= ntohl(rr.lsr) * NTP32_TO_USEC_SCALING_FACTOR;

        if (rtt > 0) {
            stats.rtt.update(rtt);
            stats.rtcp_rtt_last = static_cast<uint32_t>(rtt);
        }
    }

    stats.tx.loss = (rr.total_lost_2 << 16) | (rr.total_lost_1 << 8) | rr.total_lost_0;
    DBG3("stats.tx.loss: %u", stats.tx.loss);

    stats.rtcp_remote_fraction_lost = rr.fract_lost;
    stats.rtcp_remote_jitter_last   = ntohl(rr.jitter);

    if (rr.jitter) {
        stats.rtcp_remote_jitter.update(ntohl(rr.jitter));
    }

    stats.unlock();

    return 0;
}

bool AmRtpPacket::addHeaderExtension(uint8_t id, const unsigned char *value, uint8_t len)
{
    // one-byte form: id 1..14 (0 is padding, 15 is reserved), data length 1..16
    if (id < 1 || id > 14 || len < 1 || len > MAX_RTP_EXT_VALUE || !value)
        return false;
    if (pending_ext_count >= MAX_RTP_EXT)
        return false;
    RtpExtension &e = pending_ext[pending_ext_count++];
    e.id            = id;
    e.len           = len;
    memcpy(e.value, value, len);
    return true;
}

bool AmRtpPacket::getHeaderExtension(uint8_t id, unsigned char *out, size_t out_cap, size_t &out_len) const
{
    out_len = 0;
    if (b_size < sizeof(rtp_hdr_t))
        return false;

    const rtp_hdr_t *hdr = (const rtp_hdr_t *)buffer;
    if (!hdr->x)
        return false;

    unsigned int xoff = sizeof(rtp_hdr_t) + hdr->cc * 4;
    if (b_size < xoff + sizeof(rtp_xhdr_t))
        return false;

    const rtp_xhdr_t *xh       = (const rtp_xhdr_t *)(buffer + xoff);
    uint16_t          profile  = ntohs(xh->profile);
    bool              one_byte = (profile == RTP_XHDR_PROFILE_ONE_BYTE);
    bool              two_byte = ((profile & 0xFFF0) == RTP_XHDR_PROFILE_TWO_BYTE);
    if (!one_byte && !two_byte)
        return false;

    unsigned int p   = xoff + sizeof(rtp_xhdr_t);
    unsigned int end = p + ntohs(xh->len) * 4;
    if (end > b_size)
        end = b_size;

    while (p < end) {
        uint8_t eid, elen;
        if (one_byte) {
            uint8_t b = buffer[p++];
            if (b == 0) // padding
                continue;
            eid  = b >> 4;
            elen = (b & 0x0F) + 1;
            if (eid == 15) // reserved: stop parsing
                break;
        } else {
            eid = buffer[p++];
            if (eid == 0) // padding
                continue;
            if (p >= end)
                break;
            elen = buffer[p++];
        }
        if (p + elen > end)
            break;
        if (eid == id) {
            size_t n = (elen < out_cap) ? elen : out_cap;
            if (out && n)
                memcpy(out, buffer + p, n);
            out_len = n;
            return true;
        }
        p += elen;
    }
    return false;
}

unsigned char *AmRtpPacket::getData()
{
    return buffer + data_offset;
}

unsigned char *AmRtpPacket::getBuffer()
{
    return buffer;
}

int AmRtpPacket::compile(unsigned char *data_buf, unsigned int size)
{
    assert(data_buf);
    assert(size);

    d_size = size;

    // RFC 8285 one-byte header extension block: 4-byte xhdr + elements padded to 32-bit words
    unsigned int ext_size = 0;
    if (pending_ext_count) {
        unsigned int elems = 0;
        for (unsigned int i = 0; i < pending_ext_count; i++)
            elems += 1 + pending_ext[i].len; // 1-byte element header + value
        ext_size = sizeof(rtp_xhdr_t) + ((elems + 3) & ~3u);
    }

    b_size = sizeof(rtp_hdr_t) + ext_size + d_size;
    if (b_size > sizeof(buffer)) {
        ERROR("builtin buffer size (%d) exceeded: %d", (int)sizeof(buffer), b_size);
        return -1;
    }

    rtp_hdr_t *hdr = (rtp_hdr_t *)buffer;
    memset(hdr, 0, sizeof(rtp_hdr_t));
    hdr->version = RTP_VERSION;
    hdr->m       = marker;
    hdr->pt      = payload;

    hdr->seq  = htons(sequence);
    hdr->ts   = htonl(timestamp);
    hdr->ssrc = htonl(ssrc);

    unsigned int off = sizeof(rtp_hdr_t);
    if (ext_size) {
        hdr->x         = 1;
        rtp_xhdr_t *xh = (rtp_xhdr_t *)(buffer + off);
        xh->profile    = htons(RTP_XHDR_PROFILE_ONE_BYTE);
        xh->len        = htons((ext_size - sizeof(rtp_xhdr_t)) / 4);
        unsigned int p = off + sizeof(rtp_xhdr_t);
        for (unsigned int i = 0; i < pending_ext_count; i++) {
            buffer[p++] = (pending_ext[i].id << 4) | ((pending_ext[i].len - 1) & 0x0F);
            memcpy(buffer + p, pending_ext[i].value, pending_ext[i].len);
            p += pending_ext[i].len;
        }
        while (p < off + ext_size) // padding to 32-bit word boundary
            buffer[p++] = 0;
        off += ext_size;
    }

    data_offset = off;
    memcpy(&buffer[data_offset], data_buf, d_size);

    pending_ext_count = 0; // consumed
    return 0;
}

int AmRtpPacket::compile_raw(unsigned char *data_buf, unsigned int size)
{
    if ((!size) || (!data_buf))
        return -1;

    if (size > sizeof(buffer)) {
        ERROR("builtin buffer size (%d) exceeded: %d", (int)sizeof(buffer), size);
        return -1;
    }

    memcpy(&buffer[0], data_buf, size);
    b_size = d_size = size;
    data_offset     = 0;

    return size;
}

int AmRtpPacket::compile_raw(const std::vector<iovec> &iovecs)
{
    b_size = 0;
    for (const auto &iov : iovecs) {
        if (b_size + iov.iov_len > RTP_PACKET_BUF_SIZE) {
            return -1;
        }
        std::memcpy(buffer + b_size, iov.iov_base, iov.iov_len);
        b_size += iov.iov_len;
    }
    d_size = b_size;

    return b_size;
}

void AmRtpPacket::setBuffer(unsigned char *buf, unsigned int b)
{
    memcpy(buffer, buf, b);
    b_size = b;
}

void AmRtpPacket::setBufferSize(unsigned int b)
{
    b_size = b;
}

void AmRtpPacket::logReceived(msg_logger *logger, struct sockaddr_storage *laddr)
{
    static const cstring empty;
    logger->log((const char *)buffer, b_size, &saddr, laddr, empty);
}

void AmRtpPacket::logSent(msg_logger *logger, struct sockaddr_storage *laddr)
{
    static const cstring empty;
    logger->log((const char *)buffer, b_size, laddr, &saddr, empty);
}

void AmRtpPacket::mirrorReceived(msg_sensor *sensor, struct sockaddr_storage *laddr)
{
    sensor->feed((const char *)buffer, b_size, &saddr, laddr, msg_sensor::PTYPE_RTP);
}

void AmRtpPacket::mirrorSent(msg_sensor *sensor, struct sockaddr_storage *laddr)
{
    sensor->feed((const char *)buffer, b_size, laddr, &saddr, msg_sensor::PTYPE_RTP);
}

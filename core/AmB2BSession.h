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
/** @file AmB2BSession.h */
#pragma once

#include "AmSession.h"
#include "AmSipDialog.h"
#include "AmB2BMedia.h"
#include "AmSipSubscription.h"

#define MAX_RELAY_STREAMS 3 // voice, video, rtt

enum {
    B2BTerminateLeg,
    B2BConnectLeg,
    B2BSipRequest,
    B2BSipReply,
    B2BMsgBody,
    B2BDtmfEvent,
    B2BClearMedia,
};

/** \brief base class for event in B2B session */
struct B2BEvent : public AmEvent {
    enum B2BEventType {
        B2BCore,
        B2BApplication,
    } ev_type;

    map<string, string> params;

    B2BEvent(int ev_id)
        : AmEvent(ev_id)
        , ev_type(B2BCore)
    {
    }

    B2BEvent(int ev_id, B2BEventType ev_type)
        : AmEvent(ev_id)
        , ev_type(ev_type)
    {
    }

    B2BEvent(int ev_id, B2BEventType ev_type, map<string, string> params)
        : AmEvent(ev_id)
        , ev_type(ev_type)
        , params(params)
    {
    }
};

/** \brief base class for SIP event in B2B session */
struct B2BSipEvent : public B2BEvent {
    bool forward;

    B2BSipEvent(int ev_id, bool forward)
        : B2BEvent(ev_id)
        , forward(forward)
    {
    }
};

/** \brief SIP request in B2B session */
struct B2BSipRequestEvent : public B2BSipEvent {
    AmSipRequest req;

    B2BSipRequestEvent(const AmSipRequest &req, bool forward)
        : B2BSipEvent(B2BSipRequest, forward)
        , req(req)
    {
    }
};

/** \brief SIP reply in B2B session */
struct B2BSipReplyEvent : public B2BSipEvent {
    AmSipReply reply;
    string     trans_method;
    string     sender_ltag;

    B2BSipReplyEvent(const AmSipReply &reply, bool forward, string trans_method, string sender_ltag)
        : B2BSipEvent(B2BSipReply, forward)
        , reply(reply)
        , trans_method(trans_method)
        , sender_ltag(sender_ltag)
    {
    }

    B2BSipReplyEvent(const B2BSipReplyEvent &e)
        : B2BSipEvent(B2BSipReply, e.forward)
        , reply(e.reply)
        , trans_method(e.trans_method)
        , sender_ltag(e.sender_ltag)
    {
    }
};

/** \brief trigger connecting the callee leg in B2B session */
struct B2BConnectEvent : public B2BEvent {
    string remote_party;
    string remote_uri;

    AmMimeBody     body;
    AmSipHeaderMap hdrs;

    bool         relayed_invite;
    unsigned int r_cseq;

    B2BConnectEvent(const string &remote_party, const string &remote_uri)
        : B2BEvent(B2BConnectLeg)
        , remote_party(remote_party)
        , remote_uri(remote_uri)
        , relayed_invite(false)
        , r_cseq(0)
    {
    }
};

enum HoldMethod { SendonlyStream, InactiveStream, ZeroedConnection };

/**
 * \brief Base class for Sessions in B2BUA mode.
 *
 * It has two legs as independent sessions:
 * Callee- and caller-leg.
 */
class AmB2BSession : public AmSession, protected RelayController {
  public:
    enum RTPRelayMode {
        /* audio will go directly between caller and callee
         * SDP bodies of relayed requests are filtered */
        RTP_Direct,

        /* audio will be realyed through us
         * SDP bodies of relayed requests are filtered
         * and connection addresses are replaced by us
         */
        RTP_Relay,

        /*
         * similar to RTP_Relay, but additionally transcoding
         * might be used depending on payload IDs
         */
        RTP_Transcoding
    };

  private:
    /** local tag of the other leg */
    string other_id;

    /** CSeq map for REFER subscriptions */
    map<unsigned int, unsigned int> refer_id_map;

  protected:
    /** Tell if the session should
     *  process SIP request itself
     * or only relay them (B2B mode).
     */
    bool sip_relay_only;

    bool a_leg;

    bool remote_on_hold; // remote is on hold
    // enum { HoldRequested, ResumeRequested, PreserveHoldStatus } hold;

    /**
     * Requests which have been relayed
     * from the other leg and sent as SIP
     */
    TransMap relayed_req;

    /** Requests received for relaying */
    TransMap recvd_req;

    /** CSeq of the INVITE that established this call */
    unsigned int est_invite_cseq;
    unsigned int est_invite_other_cseq;

    /** SUBSCRIBE/NOTIFY handling */
    AmSipSubscription *subs;

    /** body of established session */
    AmMimeBody established_body;

    /** hash of body (from o-line) */
    uint32_t body_hash;

    /** save current session description (SDP) */
    virtual bool saveSessionDescription(const AmMimeBody &body);

    /** @return whether session description (SDP) has changed */
    virtual bool updateSessionDescription(const AmMimeBody &body);

    /** reset relation with other leg */
    virtual void clear_other();

    /** send a relayed SIP Request */
    int relaySip(const AmSipRequest &req);

    /** send a relayed SIP Reply */
    int relaySip(const AmSipRequest &orig, const AmSipReply &reply);

  public:
    void relayError(const string &method, unsigned cseq, bool forward, int sip_code, const char *reason);
    void relayError(const string &method, unsigned cseq, bool forward, int err_code);

  protected:
    /** Terminate our leg and forget the other. */
    virtual void terminateLeg();

    /** Terminate the other leg and forget it.*/
    virtual void terminateOtherLeg();


    /** @see AmSession */
    virtual void updateUACTransCSeq(unsigned int old_cseq, unsigned int new_cseq) override;

    void onSipRequest(const AmSipRequest &req) override;
    void onSipReply(const AmSipRequest &req, const AmSipReply &reply, AmBasicSipDialog::Status old_dlg_status) override;

    void onRequestSent(const AmSipRequest &req) override;
    void onReplySent(const AmSipRequest &req, const AmSipReply &reply) override;

    void onInvite2xx(const AmSipReply &reply) override;

    int onSdpCompleted(const AmSdp &local_sdp, const AmSdp &remote_sdp, bool sdp_offer_owner) override;

    virtual void onHoldRequest() {}
    virtual void onResumeRequest() {}

    void onRemoteDisappeared(const AmSipReply &reply) override;

    void onInitStreamFailed(const string &reason) override;
    void onRtpTimeout() override;
    void onRtpSendingError() override;
    void onSessionTimeout() override;
    void onNoAck(unsigned int cseq) override;

    /** send re-INVITE with established session description
     *  @return 0 on success
     */
    int sendEstablishedReInvite();

    /** do session refresh */
    bool refresh(int flags = 0, bool force_reinvite = false) override;

    /** @see AmEventQueue */
    void process(AmEvent *event) override;

    /** @see AmEventQueue */
    void finalize() override;

    /** B2BEvent handler */
    virtual void onB2BEvent(B2BEvent *ev);

    /** handle BYE on other leg */
    virtual void onOtherBye(const AmSipRequest &req);

    /**
     * Reply received from other leg has been replied
     * @return true if reply was processed (should be absorbed)
     * @return false if reply was not processed
     */
    virtual bool onOtherReply(const AmSipReply &reply);

    AmB2BSession(const string &other_local_tag = "", AmSipDialog *p_dlg = nullptr, AmSipSubscription *p_subs = nullptr);

    virtual ~AmB2BSession();

    /** flag to enable RTP relay mode */
    RTPRelayMode rtp_relay_mode;

    /** force symmetric RTP */
    bool rtp_relay_force_symmetric_rtp;
    /** send rtp ping  */
    bool rtp_ping;
    /** transparent seqno for RTP relay */
    bool rtp_relay_transparent_seqno;
    /** transparent SSRC for RTP relay */
    bool rtp_relay_transparent_ssrc;
    /** if true, try to adjust timestamp on relay */
    bool rtp_relay_timestamp_aligning;
    /** If true, transcoded audio is injected into
      the inband DTMF detector */
    bool enable_dtmf_transcoding;
    /** Avoid sending samples with detected inbound dtmf */
    bool enable_inbound_dtmf_filtering;
    /** filter RTP DTMF (2833 / 4733) packets */
    bool enable_dtmf_rtp_filtering;
    /** detect DTMF through RTP DTMF (2833 / 4733) packets */
    bool enable_dtmf_rtp_detection;
    /** relay DTMD even in active state */
    bool enable_dtmf_rtp_force_relay;
    /** force relay CN payload */
    bool enable_cn_rtp_force_relay;
    /** rtp dead time */
    unsigned int dead_rtp_time;

    bool ignore_relay_streams;

    /** Low fidelity payloads for which inband DTMF
        transcoding should be used */
    vector<SdpPayload> lowfi_payloads;

    /** clear our and the other side's RTP streams from RTPReceiver */
    void clearRtpReceiverRelay();
    /** update remote connection in relay_streams */
    void updateRelayStreams(const AmMimeBody &body, AmSdp &parser_sdp);

    /** replace connection with our address */
    void updateLocalBody(AmMimeBody &body, const string &sip_msg_method, unsigned int sip_msg_cseq);

    /** Called when SDP relayed from other leg should be sent to the remote party.
     * Default implementation updates connection address and ports. */
    virtual void updateLocalSdp(AmSdp &sdp, const string &sip_msg_method, unsigned int sip_msg_cseq);

    /**
     * Returns true and sets mapped_id if refer_id corresponds to an existing
     * refer event subscription which has been relayed.
     */
    bool         getMappedReferID(unsigned int refer_id, unsigned int &mapped_id) const;
    virtual void insertMappedReferID(unsigned int refer_id, unsigned int mapped_id);

  public:
    virtual void          setOtherId(const string &n_other_id) { other_id = n_other_id; }
    virtual const string &getOtherId() const { return other_id; }

    /** Relay one event to the other side.
     *  @return nullopt on success, or a tuple<int,string> where:
     *    - code == -1  : target session not found; caller should terminate the leg;
     *                    use errCode2RelayedReply to convert error code to SIP response code for SIP reply
     *    - code < -1   : negated error code (e.g. -488); relay failed and session is not finished
     *                    use errCode2RelayedReply to convert error code to SIP response code for SIP reply
     *    - code > 0    : SIP response code; the session was terminated and the
     *                    caller must invoke relayError(method, cseq, forward, code, reason) */
    virtual std::optional<std::tuple<int, std::string>> relayEvent(AmEvent *ev);

    void set_sip_relay_only(bool r);

    /** set RTP relay mode (possibly initiaze by given INVITE) */
    virtual void setRtpRelayMode(RTPRelayMode mode);

    /** link RTP streams of other_session to our streams */
    RTPRelayMode getRtpRelayMode() const { return rtp_relay_mode; }
    bool         getRtpRelayForceSymmetricRtp() const { return rtp_relay_force_symmetric_rtp; }
    bool         getRtpPing() const { return rtp_ping; }
    unsigned int getRtpTimeout() const { return dead_rtp_time; }
    bool         getEnableDtmfTranscoding() const { return enable_dtmf_transcoding; }
    bool         getEnableInboundDtmfFiltering() const { return enable_inbound_dtmf_filtering; }
    bool         getEnableDtmfRtpFiltering() const { return enable_dtmf_rtp_filtering; }
    bool         getEnableDtmfRtpDetection() const { return enable_dtmf_rtp_detection; }
    bool         getEnableDtmfForceRelay() const { return enable_dtmf_rtp_force_relay; }
    bool         getEnableCNForceRelay() const { return enable_cn_rtp_force_relay; }
    bool         getRtpRelayTimestampAligning() const { return rtp_relay_timestamp_aligning; }
    bool         getIgnoreRelayStreams() const { return ignore_relay_streams; }
    void         getLowFiPLs(vector<SdpPayload> &lowfi_payloads) const;

    virtual void setRtpInterface(int relay_interface);
    virtual void setRtpRelayForceSymmetricRtp(bool force_symmetric);
    void         setRtpRelayTransparentSeqno(bool transparent);
    void         setRtpRelayTransparentSSRC(bool transparent);
    void         setRtpRelayTimestampAligning(bool enable);
    void         setIgnoreRelayStreams(bool ignore);

    void setEnableDtmfTranscoding(bool enable);
    void setEnableInboundDtmfFiltering(bool enable);
    void setEnableDtmfRtpFiltering(bool enable);
    void setEnableDtmfRtpDetection(bool enable);
    void setEnableRtpPing(bool enable);
    void setRtpTimeout(unsigned int timeout);
    void setEnableDtmfForceRelay(bool enable);
    void setEnableCNForceRelay(bool enable);
    void setLowFiPLs(const vector<SdpPayload> &lowfi_payloads);

    bool getRtpRelayTransparentSeqno() { return rtp_relay_transparent_seqno; }
    bool getRtpRelayTransparentSSRC() { return rtp_relay_transparent_ssrc; }

    bool getALeg() { return a_leg; }

    virtual bool isRemoteOnHold() { return remote_on_hold; }

    /* -------------- media processing -------------- */

  private:
    AmB2BMedia *media_session;

  public:
    virtual void setMediaSession(AmB2BMedia *new_session);
    AmB2BMedia  *getMediaSession() { return media_session; }
    // called when owned AmB2BMedia changes session
    void onSessionChange(AmB2BSession *new_session);

    // see RelayController
    virtual void computeRelayMask(const SdpMedia &m, bool &enable, PayloadMask &mask, PayloadRelayMap &map) override;
    /** May RTP of the dynamic payload `sender` (as the other leg's remote
     *  declared it) be relayed unchanged to this leg's remote, which declared
     *  `receiver`? The same number of channels, and the codec's
     *  amci_codec_ext_t::fmtp_relay_compatible() rule, if it has one, with
     *  the receiver's parameters as negotiated in receiver_local (our local
     *  SDP of the receiving leg, may be NULL). */
    static bool  relayFmtpCompatible(const SdpPayload &sender, const SdpPayload &receiver, const AmSdp *receiver_local,
                                     int media_type);
    virtual void clearRelayConverters() override;
    virtual void getRelayConverters(PayloadRelayConverters &conv) override;
    /** converters computeRelayMask() found (relay with conversion) */
    PayloadRelayConverters relay_converters;
};

class AmB2BCalleeSession;

/** \brief Caller leg of a B2B session */
class AmB2BCallerSession : public AmB2BSession {
  public:
    enum CalleeStatus { None = 0, NoReply, Ringing, Connected };

  private:
    // Callee Status
    CalleeStatus callee_status;

    int reinviteCaller(const AmSipReply &callee_reply);

  protected:
    AmSipRequest                                invite_req;
    virtual void                                createCalleeSession();
    std::optional<std::tuple<int, std::string>> relayEvent(AmEvent *ev);

    /** Tell if the session should
     *  relay early media SDPs to
     *  caller leg
     */
    bool sip_relay_early_media_sdp;

  public:
    AmB2BCallerSession(const string &other_local_tag = "", AmSipDialog *p_dlg = nullptr);
    virtual ~AmB2BCallerSession();

    CalleeStatus getCalleeStatus() { return callee_status; }
    void         setCalleeStatus(CalleeStatus c) { callee_status = c; }

    virtual AmB2BCalleeSession *newCalleeSession();

    void connectCallee(const string &remote_party, const string &remote_uri, bool relayed_invite = false);

    const AmSipRequest &getOriginalRequest() { return invite_req; }

    // @see AmSession
    void onInvite(const AmSipRequest &req);
    void onInvite2xx(const AmSipReply &reply);
    void onCancel(const AmSipRequest &req);
    void onBye(const AmSipRequest &req);

    void onRemoteDisappeared(const AmSipReply &reply);

    void onSystemEvent(AmSystemEvent *ev);

    // @see AmB2BSession
    void         terminateLeg();
    void         terminateOtherLeg();
    virtual void onB2BEvent(B2BEvent *ev);

    AmSipRequest *getInviteReq() { return &invite_req; }

    void set_sip_relay_early_media_sdp(bool r);

    /** initialize RTP relay mode, if rtp_relay_enabled
        must be called *before* callee_session is started
     */
    void initializeRTPRelay(AmB2BCalleeSession *callee_session);
};

/** \brief Callee leg of a B2B session */
class AmB2BCalleeSession : public AmB2BSession {
  public:
    AmB2BCalleeSession(const string &other_local_tag);
    AmB2BCalleeSession(const AmB2BCallerSession *caller);

    virtual ~AmB2BCalleeSession();

    virtual void onB2BEvent(B2BEvent *ev);
};

bool isHoldRequest(const AmSdp &sdp, HoldMethod &method);

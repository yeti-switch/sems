#pragma once

#include "AmSession.h"
#include "RtspConnection.h"

using namespace Rtsp;

class RtspClient;

using Rtsp::RtspMsg;
using Rtsp::RtspSession;

/** RTSP media endpoint: transports created on the RtspClient interface/proto, IPv4 only. */
class RtspMediaEndpoint : public AmMediaEndpoint {
  protected:
    void initIP4Transport() override;
    void initIP6Transport() override;

  public:
    RtspMediaEndpoint(AmRtpStream *s, AmSession *sess, int iface)
        : AmMediaEndpoint(s, sess, iface)
    {
    }

    bool isZrtpEnabled() const override { return false; }
    void onTransportEstablished() override {}
};

class RtspAudio : public AmRtpAudio {
    typedef enum { Ready = 0, Progress, Playing } State;

    uint64_t    id = 0; /** unique per open() ID */
    RtspClient *agent;

    uint32_t ssrc;
    int      streamid;       /** streamid from media server RTP-Info header */
    int      last_sent_cseq; /** cseq of the last sent request */
    int      samplerate;
    uint64_t start_progress_time; /** opening time **/

    State  state;
    string uri;
    AmSdp  offer, answer;

  private:
    bool initSdpAnswer();
    void initRtpAudio(unsigned short int r_rtp_port);
    int  initRtpAudio_by_sdp(const char *sdp_msg);
    void describe();
    void teardown();
    void setup(int l_port);
    void play();
    void rtsp_play(const RtspMsg &msg);

    void onRtpTimeout() override;
    void onMaxRtpTimeReached() override;

    // supply the Rtsp-specific endpoint type (lazily created via AmRtpStream::getEndpoint())
    AmMediaEndpoint *createEndpoint() const override
    {
        return new RtspMediaEndpoint(const_cast<RtspAudio *>(this), session, l_if);
    }

  public:
    RtspAudio(AmSession *_s, const string &uri, int samplerate_hint = 0);
    ~RtspAudio();

    uint32_t getStreamSSRC() { return ssrc; }
    int      getStreamID() { return streamid; }
    bool     isPlaying() { return state == Playing; }

    void close() override;
    void detach() override;
    void open(const string &uri, int samplerate_hint = 0);
    void checkState(uint64_t timeout);
    void onRtspMessage(const RtspMsg &msg);
    void onRtspPlayNotify(const RtspMsg &msg);
};

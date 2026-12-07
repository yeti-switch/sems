#include <gtest/gtest.h>

#include "AmRtpStream.h"
#include "AmAudio.h" // WALLCLOCK_RATE
#include "rtcp/RtcpPacket.h"

typedef std::function<void(AmRtpPacket *)> SendCallback;

class RtcpConnectionMock : public AmStreamConnection {
    SendCallback send_callback;

  public:
    RtcpConnectionMock(AmMediaTransport *_transport, SendCallback send_callback)
        : AmStreamConnection(_transport, "127.0.0.1", 0, ConnectionType::RTCP_CONN)
        , send_callback(send_callback)
    {
    }
    void    handleConnection(uint8_t *, unsigned int, struct sockaddr_storage *, struct timeval) override {}
    ssize_t send(AmRtpPacket *packet) override
    {
        send_callback(packet);
        return 0;
    }
};

class RtcpTransportMock : public AmMediaTransport {
  public:
    RtcpTransportMock(AmMediaEndpoint *endpoint, SendCallback send_callback)
        : AmMediaTransport(endpoint, 0, 0, RTCP_TRANSPORT)
    {
        setCurRtcpConn(new RtcpConnectionMock(this, send_callback));
    }
};

class RtcpEndpointMock : public AmMediaEndpoint {
    std::unique_ptr<RtcpTransportMock> _transport;

  public:
    RtcpEndpointMock(AmRtpStream *stream, SendCallback send_callback)
        : AmMediaEndpoint(stream, nullptr, 0)
    {
        _transport.reset(new RtcpTransportMock(this, send_callback));
        setCurrentTransport(_transport.get());
    }
};

class RtcpStreamMock : public AmRtpStream {
    SendCallback                     send_callback;
    std::unique_ptr<AmMediaEndpoint> owned_endpoint; // session-less: no pool to own the endpoint

  protected:
    AmMediaEndpoint *createEndpoint() const override
    {
        return new RtcpEndpointMock(const_cast<RtcpStreamMock *>(this), send_callback);
    }

  public:
    // the session creates streams with the unresolved (-1) interface
    explicit RtcpStreamMock(SendCallback send_callback)
        : AmRtpStream(nullptr, -1, 0)
        , send_callback(send_callback)
    {
        rtcp_reports.init(l_ssrc, "test");
        owned_endpoint.reset(createEndpoint());
        endpoint = owned_endpoint.get();
    }
};

TEST(RtcpReport, SentWithUnresolvedStreamInterface)
{
    int sent = 0, pt = -1;

    RtcpStreamMock stream([&](AmRtpPacket *p) {
        sent++;
        pt = reinterpret_cast<const RtcpCommonHeader *>(p->getBuffer())->pt;
    });

    // the first call only arms the timer
    stream.processRtcpTimers(1 * WALLCLOCK_RATE, 0);
    EXPECT_EQ(sent, 0);

    // within the report interval
    stream.processRtcpTimers(2 * WALLCLOCK_RATE, 0);
    EXPECT_EQ(sent, 0);

    stream.processRtcpTimers(5 * WALLCLOCK_RATE, 0);
    EXPECT_EQ(sent, 1);
    EXPECT_EQ(pt, RtcpCommonHeader::RTCP_RR); // nothing sent or received yet: empty RR
}

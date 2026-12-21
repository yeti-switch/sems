#include <gtest/gtest.h>

#include "AmRtpStream.h"
#include "AmAudio.h" // WALLCLOCK_RATE
#include "rtcp/RtcpPacket.h"

#include <arpa/inet.h>

// RTCP-APP requests of 3GPP TS 26.114 10.2.1 in the RTCP SEMS sends

typedef std::function<void(AmRtpPacket *)> AppSendCallback;

class AppRtcpConnectionMock : public AmStreamConnection {
    AppSendCallback send_callback;

  public:
    AppRtcpConnectionMock(AmMediaTransport *_transport, AppSendCallback send_callback)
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

class AppRtcpTransportMock : public AmMediaTransport {
  public:
    AppRtcpTransportMock(AmMediaEndpoint *endpoint, AppSendCallback send_callback)
        : AmMediaTransport(endpoint, 0, 0, RTCP_TRANSPORT)
    {
        setCurRtcpConn(new AppRtcpConnectionMock(this, send_callback));
    }
};

class AppRtcpEndpointMock : public AmMediaEndpoint {
    std::unique_ptr<AppRtcpTransportMock> _transport;

  public:
    AppRtcpEndpointMock(AmRtpStream *stream, AppSendCallback send_callback)
        : AmMediaEndpoint(stream, nullptr, 0)
    {
        _transport.reset(new AppRtcpTransportMock(this, send_callback));
        setCurrentTransport(_transport.get());
    }
};

class AppRtcpStreamMock : public AmRtpStream {
    AppSendCallback                  send_callback;
    std::unique_ptr<AmMediaEndpoint> owned_endpoint;

  protected:
    AmMediaEndpoint *createEndpoint() const override
    {
        return new AppRtcpEndpointMock(const_cast<AppRtcpStreamMock *>(this), send_callback);
    }

  public:
    explicit AppRtcpStreamMock(AppSendCallback send_callback)
        : AmRtpStream(nullptr, -1, 0)
        , send_callback(send_callback)
    {
        rtcp_reports.init(l_ssrc, "test");
        owned_endpoint.reset(createEndpoint());
        endpoint = owned_endpoint.get();
    }
    void setRemote(const string &app_adapt, bool off)
    {
        remote_app_adapt = app_adapt;
        rtcp_off         = off;
    }
};

// the APP packet of a compound: its application-dependent data, or "" if none
static std::string app_data(const unsigned char *b, size_t len, std::string *name = nullptr)
{
    size_t i = 0;
    while (i + 4 <= len) {
        unsigned pt    = b[i + 1];
        size_t   plen  = (static_cast<size_t>(b[i + 2]) << 8 | b[i + 3]) * 4 + 4;
        unsigned count = b[i] & 0x1f;
        EXPECT_EQ(b[i] >> 6, 2u);
        if (pt == RtcpCommonHeader::RTCP_APP && i + plen <= len) {
            EXPECT_EQ(count, 0u); // subtype 0
            if (name)
                *name = std::string(reinterpret_cast<const char *>(b + i + 8), 4);
            return std::string(reinterpret_cast<const char *>(b + i + 12), plen - 12);
        }
        i += plen;
    }
    EXPECT_EQ(i, len) << "compound packet length";
    return "";
}

TEST(RtcpApp, SentEarlyWithTheNextReport)
{
    std::vector<std::string> sent;
    AppRtcpStreamMock        stream([&](AmRtpPacket *p) {
        sent.push_back(std::string(reinterpret_cast<const char *>(p->getBuffer()), p->getBufferSize()));
    });

    stream.processRtcpTimers(1 * WALLCLOCK_RATE, 0); // arms the timer
    const unsigned char cmr[] = { 0x34 };            // ID 3 (CMR), AMR 5.9
    stream.queueRtcpApp(cmr, 1);
    stream.processRtcpTimers(1 * WALLCLOCK_RATE + WALLCLOCK_RATE / 2, 0); // < 1 s after the last one
    EXPECT_EQ(sent.size(), 0u);
    stream.processRtcpTimers(2 * WALLCLOCK_RATE, 0); // 1 s: early
    ASSERT_EQ(sent.size(), 1u);
    std::string name;
    const auto &b = sent[0];
    EXPECT_EQ(app_data(reinterpret_cast<const unsigned char *>(b.data()), b.size(), &name),
              std::string("\x34\0\0\0", 4)); // zero-padded to 32 bits
    EXPECT_EQ(name, "3GM7");
    EXPECT_EQ(static_cast<unsigned char>(b[1]), RtcpCommonHeader::RTCP_RR); // RR first

    // nothing queued: the next report after the regular interval, without APP
    stream.processRtcpTimers(4 * WALLCLOCK_RATE, 0);
    EXPECT_EQ(sent.size(), 1u);
    stream.processRtcpTimers(6 * WALLCLOCK_RATE, 0);
    ASSERT_EQ(sent.size(), 2u);
    EXPECT_EQ(app_data(reinterpret_cast<const unsigned char *>(sent[1].data()), sent[1].size()), "");
}

TEST(RtcpApp, NothingWhenRtcpIsOff)
{
    int               sent = 0;
    AppRtcpStreamMock stream([&](AmRtpPacket *) { sent++; });
    stream.setRemote("AmrCmr", true);
    const unsigned char cmr[] = { 0x37 };
    stream.queueRtcpApp(cmr, 1);
    for (int s = 1; s < 20; s++)
        stream.processRtcpTimers(s * WALLCLOCK_RATE, 0);
    EXPECT_EQ(sent, 0);
}

TEST(RtcpApp, OnlyAcceptedRequestsRelayed)
{
    std::vector<std::string> sent;
    AppRtcpStreamMock        stream([&](AmRtpPacket *p) {
        sent.push_back(std::string(reinterpret_cast<const char *>(p->getBuffer()), p->getBufferSize()));
    });
    stream.setRemote("AmrCmr, FrameAggReq", false);
    // padding, RED (2 octets), AGG, CMR, EVS rate
    const unsigned char req[] = { 0x00, 0x10, 0x05, 0x21, 0x33, 0x48 };
    stream.processRtcpTimers(1 * WALLCLOCK_RATE, 0);
    stream.queueRtcpApp(req, sizeof(req), true);
    stream.processRtcpTimers(3 * WALLCLOCK_RATE, 0);
    ASSERT_EQ(sent.size(), 1u);
    EXPECT_EQ(app_data(reinterpret_cast<const unsigned char *>(sent[0].data()), sent[0].size()),
              std::string("\x21\x33\0\0", 4));
}

TEST(RtcpApp, FilterRequests)
{
    unsigned char out[RTCP_APP_MAX_REQUESTS];
    // EVS primary to AMR-WB IO switching (ID 7) has two octets; an unknown ID ends the list
    const unsigned char in[] = { 0x71, 0xff, 0x37, 0xb0, 0x31 };
    unsigned int        n    = AmRtpStream::filterRtcpAppRequests(in, sizeof(in), "EvsIoModeReq,AmrCmr", out);
    ASSERT_EQ(n, 3u);
    EXPECT_EQ(std::string(reinterpret_cast<char *>(out), n), std::string("\x71\xff\x37", 3));
    EXPECT_EQ(AmRtpStream::filterRtcpAppRequests(in, sizeof(in), "", out), 0u);
    const unsigned char cut[] = { 0x10 }; // RED without its second octet
    EXPECT_EQ(AmRtpStream::filterRtcpAppRequests(cut, 1, "RedReq", out), 0u);
}

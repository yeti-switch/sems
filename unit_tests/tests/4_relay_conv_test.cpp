#include <gtest/gtest.h>

#include "AmRelayConverter.h"
#include "AmRtpPacket.h"
#include "amci/amci.h"
#include "rtp/rtp.h"

#include <cstring>
#include <string>

// relay with conversion: the converter of a codec's extension table
// (amci_codec_ext_t::relay_conv_*), and the RTP packet rewritten with it

namespace {

int closed = 0;

void *conv_open(const char *src_name, int, const char *, const char *dst_name, int, const char *)
{
    return (!strcmp(src_name, "A") && !strcmp(dst_name, "B")) ? reinterpret_cast<void *>(0x1) : nullptr;
}

// reverses the payload, drops payloads of one octet, sets the marker on payloads starting with 'M'
int conv(void *, const unsigned char *in, unsigned int in_len, unsigned char *out, unsigned int out_len, int *marker)
{
    if (in_len <= 1 || in_len > out_len)
        return 0;
    for (unsigned int i = 0; i < in_len; ++i)
        out[i] = in[in_len - 1 - i];
    if (in[0] == 'M')
        *marker = 1;
    return static_cast<int>(in_len);
}

void conv_close(void *)
{
    closed++;
}

amci_codec_ext_t ext = { .size             = sizeof(amci_codec_ext_t),
                         .codec_id         = 1000,
                         .relay_conv_open  = conv_open,
                         .relay_conv       = conv,
                         .relay_conv_close = conv_close };

} // namespace

TEST(RelayConv, ConverterCallsTheCodec)
{
    ASSERT_TRUE(AMCI_CODEC_EXT_HAS(&ext, relay_conv_open));
    EXPECT_EQ(ext.relay_conv_open("A", 16000, "", "C", 16000, ""), nullptr);
    int before = closed;
    {
        AmRelayConverter c(&ext, ext.relay_conv_open("A", 16000, "", "B", 16000, ""), 97);
        EXPECT_EQ(c.dstPayload(), 97);
        unsigned char out[16];
        bool          marker = false;
        ASSERT_EQ(c.convert(reinterpret_cast<const unsigned char *>("Mabc"), 4, out, sizeof(out), marker), 4);
        EXPECT_EQ(std::string(reinterpret_cast<char *>(out), 4), "cbaM");
        EXPECT_TRUE(marker);
        EXPECT_EQ(c.convert(reinterpret_cast<const unsigned char *>("x"), 1, out, sizeof(out), marker), 0);
    }
    EXPECT_EQ(closed, before + 1);
}

TEST(RelayConv, ReplacePayload)
{
    AmRtpPacket   p;
    unsigned char payload[] = { 1, 2, 3, 4, 5, 6 };
    p.payload               = 96;
    p.marker                = false;
    p.sequence              = 1;
    p.timestamp             = 160;
    p.ssrc                  = 0x1234;
    ASSERT_EQ(p.compile(payload, sizeof(payload)), 0);
    ASSERT_EQ(p.rtp_parse(), 0);
    EXPECT_EQ(p.getDataSize(), sizeof(payload));

    unsigned char other[] = { 9, 8, 7 };
    ASSERT_TRUE(p.replacePayload(other, sizeof(other), true));
    EXPECT_EQ(p.getDataSize(), sizeof(other));
    EXPECT_EQ(memcmp(p.getData(), other, sizeof(other)), 0);
    EXPECT_TRUE(p.marker);
    EXPECT_EQ(p.getBufferSize(), sizeof(rtp_hdr_t) + sizeof(other));
    EXPECT_TRUE(reinterpret_cast<rtp_hdr_t *>(p.getBuffer())->m);

    // the parsed packet again: the same payload type, the new payload
    ASSERT_EQ(p.rtp_parse(), 0);
    EXPECT_EQ(p.payload, 96);
    EXPECT_EQ(p.getDataSize(), sizeof(other));

    std::string big(8192, 'x');
    EXPECT_FALSE(p.replacePayload(reinterpret_cast<const unsigned char *>(big.data()), big.size(), false));
}

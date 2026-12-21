/*
 * AmRelayConverter.h - a payload converter for relaying a stream between
 * two legs whose payload formats differ but carry the same coded frames
 * (amci_codec_ext_t::relay_conv_open() of a codec plug-in, amci/amci.h).
 */
#pragma once

#include <map>
#include <memory>

struct amci_codec_ext_t;

class AmRelayConverter {
    const amci_codec_ext_t *ext;
    void                   *state;
    unsigned char           dst_payload;

  public:
    AmRelayConverter(const amci_codec_ext_t *ext, void *state, unsigned char dst_payload);
    ~AmRelayConverter();
    AmRelayConverter(const AmRelayConverter &)            = delete;
    AmRelayConverter &operator=(const AmRelayConverter &) = delete;

    /** converts one RTP payload; returns the new length, <= 0: drop the packet */
    int convert(const unsigned char *in, unsigned int in_len, unsigned char *out, unsigned int out_len, bool &marker);
    /** the payload type of the converted packets (the receiving leg's) */
    unsigned char dstPayload() const { return dst_payload; }
};

/** sender payload type -> its converter (one stream direction) */
typedef std::map<unsigned char, std::shared_ptr<AmRelayConverter>> PayloadRelayConverters;

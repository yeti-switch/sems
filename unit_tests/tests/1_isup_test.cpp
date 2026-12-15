#include <gtest/gtest.h>
#include <AmISUP.h>
#include <AmMimeBody.h>

#include <string>
#include <vector>

using std::string;
using std::vector;

using bytes = vector<unsigned char>;

namespace {

int parse_isup(AmISUP &isup, const bytes &payload)
{
    AmMimeBody body;
    body.parse("application/isup;version=itu-t92+", payload.data(), payload.size());
    return isup.parse(&body);
}

/* ITU IAM up to and including the pointers, followed by the called party number.
 * optional: the optional part, without the end octet */
bytes make_iam(const bytes &called_party_num, const bytes &optional)
{
    bytes iam = {
        0x01,       // IAM
        0x00,       // nature of connection indicators
        0x60, 0x01, // forward call indicators
        0x0a,       // calling party's category: ordinary subscriber
        0x00,       // transmission medium requirement: speech
        0x02,       // pointer to the called party number
        0x00,       // pointer to the optional part, set below
    };
    iam.push_back(static_cast<unsigned char>(called_party_num.size()));
    iam.insert(iam.end(), called_party_num.begin(), called_party_num.end());
    if (!optional.empty()) {
        iam[7] = static_cast<unsigned char>(iam.size() - 7);
        iam.insert(iam.end(), optional.begin(), optional.end());
        iam.push_back(0x00); // end of optional parameters
    }
    return iam;
}

bytes bcd_number_param(unsigned char nai, unsigned char octet2, size_t digits_octets)
{
    bytes p = { nai, octet2 };
    p.insert(p.end(), digits_octets, 0x21); // "12" repeated
    return p;
}

} // namespace

TEST(Isup, ParseIam)
{
    // called: national (3), odd, "1234567"; calling: national, odd, "7654321", screening 3
    const bytes called   = { 0x83, 0x10, 0x21, 0x43, 0x65, 0x07 };
    const bytes optional = {
        0x0a, 0x06, 0x83, 0x13, 0x67, 0x45, 0x23, 0x01, // calling party number
        0x31, 0x02, 0x00, 0x0f,                         // propagation delay counter: 15 ms
    };

    AmISUP isup;
    ASSERT_EQ(parse_isup(isup, make_iam(called, optional)), 0);
    EXPECT_EQ(isup.message_type, 0x01);
    EXPECT_EQ(isup.calling_party_cat, 0x0a);
    EXPECT_EQ(isup.called_party_num, "1234567");
    EXPECT_EQ(isup.called_nai, 3);
    EXPECT_EQ(isup.calling_party_num, "7654321");
    EXPECT_EQ(isup.calling_nai, 3);
    EXPECT_EQ(isup.screening_ind, 3);
    EXPECT_EQ(isup.propagation_delay, 15);
}

TEST(Isup, FieldsAreInitialized)
{
    AmISUP isup;
    ASSERT_EQ(parse_isup(isup, make_iam({ 0x83, 0x10, 0x21 }, {})), 0);
    EXPECT_EQ(isup.propagation_delay, 0);
    EXPECT_TRUE(isup.calling_party_num.empty());
}

TEST(Isup, LongNumbersAreTruncated)
{
    // a 125-octet called number (250 digits) and a 253-octet calling number, both inside the payload
    const bytes called = bcd_number_param(0x03, 0x10, 125);
    bytes       optional{ 0x0a, 0xff };
    const bytes calling = bcd_number_param(0x03, 0x13, 253);
    optional.insert(optional.end(), calling.begin(), calling.end());

    AmISUP isup;
    ASSERT_EQ(parse_isup(isup, make_iam(called, optional)), 0);
    EXPECT_EQ(isup.called_party_num.size(), ISUP_MAX_NUM - 1);
    EXPECT_EQ(isup.calling_party_num.size(), ISUP_MAX_NUM - 1);
    EXPECT_EQ(isup.called_party_num.substr(0, 4), "1212");
}

TEST(Isup, Ia5DigitsAreTruncated)
{
    // generic digits, encoding scheme 3 (IA5), 254 characters
    bytes optional{ 0xc1, 0xff, 0x60 };
    optional.insert(optional.end(), 254, '5');

    AmISUP isup;
    ASSERT_EQ(parse_isup(isup, make_iam({ 0x83, 0x10, 0x21 }, optional)), 0);
    EXPECT_EQ(isup.gen_dig_number, string(ISUP_MAX_NUM - 1, '5'));
}

TEST(Isup, VariableParameterBeyondPayload)
{
    bytes iam = make_iam({ 0x83, 0x10, 0x21, 0x43 }, {});
    iam[8]    = 0x7f; // called party number claims 127 octets

    AmISUP isup;
    EXPECT_NE(parse_isup(isup, iam), 0);
}

TEST(Isup, PointerBeyondPayload)
{
    bytes iam = make_iam({ 0x83, 0x10, 0x21 }, {});
    iam[6]    = 0xf0; // pointer to the called party number

    AmISUP isup;
    EXPECT_NE(parse_isup(isup, iam), 0);
}

TEST(Isup, TruncatedMessages)
{
    const bytes full = make_iam({ 0x83, 0x10, 0x21, 0x43 }, { 0x31, 0x02, 0x00, 0x0f });

    // every prefix of a valid IAM must be handled without reading past its end
    for (size_t len = 1; len < full.size(); len++) {
        AmISUP isup;
        parse_isup(isup, bytes(full.begin(), full.begin() + len));
    }
}

TEST(Isup, OptionalParameterBeyondPayload)
{
    bytes iam = make_iam({ 0x83, 0x10, 0x21 }, { 0x0a, 0x06, 0x83, 0x13, 0x67, 0x45, 0x23, 0x01 });
    iam.pop_back(); // no end of optional parameters octet
    iam.pop_back();
    iam.pop_back(); // the calling party number is cut short

    AmISUP isup;
    EXPECT_NE(parse_isup(isup, iam), 0);
}

TEST(Isup, OptionalPartWithoutEndOctet)
{
    bytes iam = make_iam({ 0x83, 0x10, 0x21 }, { 0x31, 0x02, 0x00, 0x0f });
    iam.pop_back(); // no end of optional parameters octet

    AmISUP isup;
    ASSERT_EQ(parse_isup(isup, iam), 0);
    EXPECT_EQ(isup.propagation_delay, 15);
}

TEST(Isup, ShortParameters)
{
    // called party number with no address octets, calling party number and generic name empty
    AmISUP isup;
    ASSERT_EQ(parse_isup(isup, make_iam({ 0x83 }, { 0x0a, 0x00, 0xc7, 0x00, 0x31, 0x00 })), 0);
    EXPECT_TRUE(isup.called_party_num.empty());
    EXPECT_TRUE(isup.calling_party_num.empty());
    EXPECT_TRUE(isup.generic_name.empty());
}

TEST(Isup, RangeAndStatus)
{
    // GRA, range 255: 256 circuits, more than the status array holds
    bytes gra = { 0x29, 0x01, 33, 0xff };
    gra.insert(gra.end(), 32, 0xff);

    AmISUP isup;
    ASSERT_EQ(parse_isup(isup, gra), 0);
    EXPECT_EQ(isup.range, 255);
    EXPECT_EQ(isup.status[sizeof(isup.status) - 1], 1);

    // range larger than the status octets present
    AmISUP isup2;
    ASSERT_EQ(parse_isup(isup2, { 0x29, 0x01, 0x02, 0xff, 0x01 }), 0);
    EXPECT_EQ(isup2.status[0], 1);
    EXPECT_EQ(isup2.status[8], 0);
}

TEST(Isup, ReparseAndCopy)
{
    const bytes iam = make_iam({ 0x83, 0x10, 0x21, 0x43, 0x65, 0x07 }, { 0x31, 0x02, 0x00, 0x0f });

    AmISUP isup;
    ASSERT_EQ(parse_isup(isup, iam), 0);
    ASSERT_EQ(parse_isup(isup, iam), 0);

    AmMimeBody no_version;
    no_version.parse("application/isup", iam.data(), iam.size());
    EXPECT_NE(isup.parse(&no_version), 0);
    EXPECT_TRUE(isup.called_party_num.empty());
    ASSERT_EQ(parse_isup(isup, iam), 0);

    AmISUP copy(isup);
    EXPECT_EQ(copy.called_party_num, "1234567");
    copy = isup;
    EXPECT_EQ(copy.propagation_delay, 15);
}

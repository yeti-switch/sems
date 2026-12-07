#include <gtest/gtest.h>
#include "../UACAuth.h"

/* UAC credentials realm (UACAuthCred::realm):
 *   empty: challenge with any realm is answered, HA1 is calculated with the challenge realm
 *   set: challenge realm must be equal to it, otherwise the challenge is not answered */

class UACAuthRealmTest : public ::testing::Test {
  protected:
    static inline const string user         = "auth-user";
    static inline const string password     = "auth-password";
    static inline const string nonce        = "test-nonce";
    static inline const string method       = "REGISTER";
    static inline const string domain_realm = "registrar.example";
    static inline const string other_realm  = "registrar-realm.example";
    static inline const string uri          = "sip:" + domain_realm;

    // no qop: response is deterministic (no cnonce)
    static string challenge(const string &realm)
    {
        return "Digest realm=\"" + realm + "\", nonce=\"" + nonce + "\", algorithm=MD5";
    }

    // keeps headers of the request resent with credentials instead of sending it
    struct FakeDialog : AmBasicSipDialog {
        AmSipHeaderMap tx_hdrs;

        int sendRequest(const string &, const AmMimeBody *, const AmSipHeaderMap &hdrs, int, sip_timers_override *,
                        sip_target_set *, unsigned int) override
        {
            tx_hdrs = hdrs;
            return 0;
        }
    };

    // request is challenged with 401/407, result is the value of the auth header in the resent request
    bool auth(const string &cred_realm, const string &challenge_realm, string &result, unsigned int code = 401)
    {
        UACAuthCred cred(cred_realm, user, password);
        FakeDialog  dlg;
        UACAuth     auth(&dlg, &cred);

        dlg.setRemoteUri(uri);

        AmSipRequest req;
        int          flags = 0;
        req.method         = method;
        req.cseq           = 1;
        auth.onSendRequest(req, flags);

        AmSipReply reply;
        reply.code        = code;
        reply.cseq        = req.cseq;
        reply.cseq_method = method;
        reply.hdrs.emplace(code == 401 ? SIP_HDR_WWW_AUTHENTICATE : SIP_HDR_PROXY_AUTHENTICATE,
                           challenge(challenge_realm));
        if (!auth.onSipReply(req, reply, dlg.getStatus()))
            return false;

        result = getHeader(dlg.tx_hdrs, code == 401 ? SIP_HDR_AUTHORIZATION : SIP_HDR_PROXY_AUTHORIZATION);
        return true;
    }

    static string attr(const string &name, const string &value) { return name + "=\"" + value + "\""; }

    // expected Authorization response attribute, calculated independently of HashCalculation
    static string response(const string &realm)
    {
        string ha1 = calculateMD5(user + ":" + realm + ":" + password);
        string ha2 = calculateMD5(method + ":" + uri);
        return attr("response", calculateMD5(ha1 + ":" + nonce + ":" + ha2));
    }
};

TEST_F(UACAuthRealmTest, EmptyRealmAcceptsOtherRealm)
{
    string result;
    ASSERT_TRUE(auth("", other_realm, result));
    EXPECT_NE(result.find(attr("username", user)), string::npos) << result;
    EXPECT_NE(result.find(attr("realm", other_realm)), string::npos) << result;
    EXPECT_NE(result.find(response(other_realm)), string::npos) << result;
}

TEST_F(UACAuthRealmTest, EmptyRealmAcceptsDomainRealm)
{
    string result;
    ASSERT_TRUE(auth("", domain_realm, result));
    EXPECT_NE(result.find(attr("realm", domain_realm)), string::npos) << result;
    EXPECT_NE(result.find(response(domain_realm)), string::npos) << result;
}

TEST_F(UACAuthRealmTest, EmptyRealmProxyAuth)
{
    string result;
    ASSERT_TRUE(auth("", other_realm, result, 407));
    EXPECT_NE(result.find(response(other_realm)), string::npos) << result;
}

TEST_F(UACAuthRealmTest, RealmMatch)
{
    string result;
    ASSERT_TRUE(auth(other_realm, other_realm, result));
    EXPECT_NE(result.find(response(other_realm)), string::npos) << result;
}

TEST_F(UACAuthRealmTest, RealmMismatch)
{
    string result;
    EXPECT_FALSE(auth(domain_realm, other_realm, result));
    EXPECT_FALSE(auth(domain_realm, other_realm, result, 407));
}

TEST_F(UACAuthRealmTest, RealmMatchIsCaseSensitive)
{
    // realm is compared as is
    string result;
    EXPECT_FALSE(auth("Registrar-Realm.example", other_realm, result));
}

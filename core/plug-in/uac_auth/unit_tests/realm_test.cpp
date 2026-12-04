#include <gtest/gtest.h>
#include "../UACAuth.h"

/* UAC credentials realm (UACAuthCred::realm):
 *   empty: challenge with any realm is answered, HA1 is calculated with the challenge realm
 *   set: challenge realm must be equal to it, otherwise the challenge is not answered */

class UACAuthRealmTest : public ::testing::Test {
  protected:
    static constexpr const char *uri = "sip:registrar.example";

    // no qop: response is deterministic (no cnonce)
    static string challenge(const string &realm)
    {
        return "Digest realm=\"" + realm + "\", nonce=\"test-nonce\", algorithm=MD5";
    }

    bool auth(const string &cred_realm, const string &challenge_realm, string &result, unsigned int code = 401)
    {
        UACAuthCred cred(cred_realm, "auth-user", "auth-password");
        UACAuth     auth(nullptr, &cred);
        return auth.do_auth(code, { challenge(challenge_realm) }, "REGISTER", uri, nullptr, result);
    }
};

// MD5(MD5("auth-user:<challenge realm>:auth-password") ":test-nonce:" MD5("REGISTER:sip:registrar.example"))
#define RESPONSE_OTHER_REALM  "d140e48cd7f3beff2a79179260bbd159" // registrar-realm.example
#define RESPONSE_DOMAIN_REALM "b66a0f17596c7e7db94d1e913249d146" // registrar.example

TEST_F(UACAuthRealmTest, EmptyRealmAcceptsOtherRealm)
{
    string result;
    ASSERT_TRUE(auth("", "registrar-realm.example", result));
    EXPECT_NE(result.find("username=\"auth-user\""), string::npos) << result;
    EXPECT_NE(result.find("realm=\"registrar-realm.example\""), string::npos) << result;
    EXPECT_NE(result.find("response=\"" RESPONSE_OTHER_REALM "\""), string::npos) << result;
}

TEST_F(UACAuthRealmTest, EmptyRealmAcceptsDomainRealm)
{
    string result;
    ASSERT_TRUE(auth("", "registrar.example", result));
    EXPECT_NE(result.find("realm=\"registrar.example\""), string::npos) << result;
    EXPECT_NE(result.find("response=\"" RESPONSE_DOMAIN_REALM "\""), string::npos) << result;
}

TEST_F(UACAuthRealmTest, EmptyRealmProxyAuth)
{
    string result;
    ASSERT_TRUE(auth("", "registrar-realm.example", result, 407));
    EXPECT_NE(result.find("response=\"" RESPONSE_OTHER_REALM "\""), string::npos) << result;
}

TEST_F(UACAuthRealmTest, RealmMatch)
{
    string result;
    ASSERT_TRUE(auth("registrar-realm.example", "registrar-realm.example", result));
    EXPECT_NE(result.find("response=\"" RESPONSE_OTHER_REALM "\""), string::npos) << result;
}

TEST_F(UACAuthRealmTest, RealmMismatch)
{
    string result;
    EXPECT_FALSE(auth("registrar.example", "registrar-realm.example", result));
    EXPECT_FALSE(auth("registrar.example", "registrar-realm.example", result, 407));
}

TEST_F(UACAuthRealmTest, RealmMatchIsCaseSensitive)
{
    // realm is compared as is
    string result;
    EXPECT_FALSE(auth("Registrar-Realm.example", "registrar-realm.example", result));
}

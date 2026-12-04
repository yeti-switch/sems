#include <gtest/gtest.h>
#include "../OptionsSingleProbe.h"

/* prober credentials (SipSingleProbe::getCredentials):
 *   realm: auth_realm. not derived from ruri_domain:
 *     missed/null/empty: any challenge realm is accepted (uac_auth)
 *     set: challenge realm must be equal to it */

static AmArg probe_arg()
{
    AmArg a;
    a["id"]            = 1;
    a["name"]          = "probe";
    a["ruri_domain"]   = "probe-target.example";
    a["from_uri"]      = "sip:prober@probe-source.example";
    a["to_uri"]        = "sip:probe-user@probe-target.example";
    a["interval"]      = 60;
    a["auth_username"] = "auth-user";
    a["auth_password"] = "auth-password";
    return a;
}

TEST(OptionsProberAuth, AuthRealmMissed)
{
    SipSingleProbe p;
    ASSERT_TRUE(p.initFromAmArg(probe_arg()));
    auto *cred = p.getCredentials();
    EXPECT_EQ(cred->realm, "") << "realm must not be derived from ruri_domain";
    EXPECT_EQ(cred->user, "auth-user");
    EXPECT_EQ(cred->pwd, "auth-password");
}

TEST(OptionsProberAuth, AuthRealmNull)
{
    AmArg a = probe_arg();
    a["auth_realm"]; // Undef: NULL column

    SipSingleProbe p;
    ASSERT_TRUE(p.initFromAmArg(a));
    EXPECT_EQ(p.getCredentials()->realm, "");
}

TEST(OptionsProberAuth, AuthRealmEmpty)
{
    AmArg a         = probe_arg();
    a["auth_realm"] = "";

    SipSingleProbe p;
    ASSERT_TRUE(p.initFromAmArg(a));
    EXPECT_EQ(p.getCredentials()->realm, "");
}

TEST(OptionsProberAuth, AuthRealmSet)
{
    AmArg a         = probe_arg();
    a["auth_realm"] = "probe-realm.example";

    SipSingleProbe p;
    ASSERT_TRUE(p.initFromAmArg(a));
    EXPECT_EQ(p.getCredentials()->realm, "probe-realm.example");

    AmArg info;
    p.getInfo(info, RequestShaper::timep::clock::now());
    EXPECT_EQ(info["auth_realm"], AmArg("probe-realm.example"));
}

TEST(OptionsProberAuth, AuthRealmWrongType)
{
    AmArg a         = probe_arg();
    a["auth_realm"] = 1;

    SipSingleProbe p;
    EXPECT_FALSE(p.initFromAmArg(a));
}

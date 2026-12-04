#include <gtest/gtest.h>
#include <AmSipRegistration.h>

/* outgoing registration credentials (AmSIPRegistration::getCredentials):
 *   user: auth_user (auth_username), pwd: pwd (auth_password)
 *   realm: auth_realm. not derived from the registration domain:
 *     missed/empty: any challenge realm is accepted (uac_auth)
 *     set: challenge realm must be equal to it */

static AmArg registration_arg()
{
    AmArg a;
    a["id"]            = "1";
    a["domain"]        = "registrar.example";
    a["user"]          = "reg-user";
    a["auth_username"] = "auth-user";
    a["auth_password"] = "auth-password";
    return a;
}

TEST(SIPRegistration, AuthRealmMissed)
{
    SIPRegistrationInfo info;
    ASSERT_TRUE(info.init_from_amarg(registration_arg()));
    EXPECT_EQ(info.auth_realm, "");

    AmSIPRegistration reg("handle", info, "");
    auto             *cred = reg.getCredentials();
    EXPECT_EQ(cred->realm, "") << "realm must not be derived from the domain";
    EXPECT_EQ(cred->user, "auth-user");
    EXPECT_EQ(cred->pwd, "auth-password");
}

TEST(SIPRegistration, AuthRealmEmpty)
{
    AmArg a         = registration_arg();
    a["auth_realm"] = "";

    SIPRegistrationInfo info;
    ASSERT_TRUE(info.init_from_amarg(a));
    AmSIPRegistration reg("handle", info, "");
    EXPECT_EQ(reg.getCredentials()->realm, "");
}

TEST(SIPRegistration, AuthRealmSet)
{
    AmArg a         = registration_arg();
    a["auth_realm"] = "registrar-realm.example";

    SIPRegistrationInfo info;
    ASSERT_TRUE(info.init_from_amarg(a));
    EXPECT_EQ(info.auth_realm, "registrar-realm.example");

    AmSIPRegistration reg("handle", info, "");
    EXPECT_EQ(reg.getCredentials()->realm, "registrar-realm.example");
}

TEST(SIPRegistration, AuthRealmWrongType)
{
    AmArg a         = registration_arg();
    a["auth_realm"] = 1;

    SIPRegistrationInfo info;
    EXPECT_FALSE(info.init_from_amarg(a));
}

TEST(SIPRegistration, SetRegistrationInfoUpdatesCredentials)
{
    SIPRegistrationInfo info;
    ASSERT_TRUE(info.init_from_amarg(registration_arg()));
    AmSIPRegistration reg("handle", info, "");

    AmArg a            = registration_arg();
    a["auth_username"] = "new-auth-user";
    a["auth_password"] = "new-auth-password";
    a["auth_realm"]    = "registrar-realm.example";
    SIPRegistrationInfo new_info;
    ASSERT_TRUE(new_info.init_from_amarg(a));
    reg.setRegistrationInfo(new_info);

    auto *cred = reg.getCredentials();
    EXPECT_EQ(cred->user, "new-auth-user") << "auth_user must be used, not user";
    EXPECT_EQ(cred->pwd, "new-auth-password");
    EXPECT_EQ(cred->realm, "registrar-realm.example");

    // realm is reset when it is removed
    SIPRegistrationInfo info_without_realm;
    ASSERT_TRUE(info_without_realm.init_from_amarg(registration_arg()));
    reg.setRegistrationInfo(info_without_realm);
    EXPECT_EQ(reg.getCredentials()->realm, "");
}

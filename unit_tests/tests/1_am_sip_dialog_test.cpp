#include <gtest/gtest.h>
#include <AmSipDialog.h>

static std::string remote_uri_local_udp{ "sip:127.0.0.1" };
static std::string remote_uri_local_tcp{ "sip:127.0.0.1;transport=tcp" };

TEST(AmSipDialog, getContactUri_default)
{
    AmSipDialog dlg;
    dlg.setRemoteUri(remote_uri_local_udp);

    ASSERT_EQ(dlg.getContactUri(), "sip:127.0.0.1:50600");
}

TEST(AmSipDialog, getContactUri_force_contact_domain_udp_iface)
{
    AmSipDialog dlg;
    dlg.setRemoteUri(remote_uri_local_udp);
    dlg.setForceContactDomain(true);
    ASSERT_EQ(dlg.getContactUri(), "sip:udp.domain.invalid:50600");
}

TEST(AmSipDialog, getContactUri_force_contact_domain_tcp_iface)
{
    AmSipDialog dlg;
    dlg.setRemoteUri(remote_uri_local_tcp);
    dlg.setForceContactDomain(true);
    ASSERT_EQ(dlg.getContactUri(), "sip:tcp.domain.invalid:50600");
}

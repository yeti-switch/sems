/*
 * test_fmtp.cpp - TS 26.445 A.3 parameters, A.3.3 offer/answer, Table A.7
 * (dtx / dtx-recv), the send parameters taken from the peer's fmtp and the
 * EVS<->EVS relay rule.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <gtest/gtest.h>

#include "../EvsFmtp.h"
#include "../EvsPayload.h"

#include <string>

using namespace evs;

static Fmtp P(const std::string &s)
{
    Fmtp        f;
    std::string err;
    bool        ok = Fmtp::parse(s, f, &err);
    if (!ok)
        fprintf(stderr, "parse '%s': %s\n", s.c_str(), err.c_str());
    EXPECT_TRUE(ok);
    return f;
}

TEST(EvsFmtp, Parse)
{
    Fmtp f = P("br=13.2-24.4; bw=nb-swb; max-red=0; cmr=1; ch-aw-recv=-1; dtx=0; hf-only=1; evs-mode-switch=0");
    EXPECT_EQ(f.br.lo, 13200);
    EXPECT_EQ(f.br.hi, 24400);
    EXPECT_EQ(f.bw.lo, (int)BW_NB);
    EXPECT_EQ(f.bw.hi, (int)BW_SWB);
    EXPECT_EQ(f.max_red, 0);
    EXPECT_EQ(f.cmr, 1);
    EXPECT_EQ(f.ch_aw_recv, -1);
    EXPECT_EQ(f.dtx, 0);
    EXPECT_EQ(f.hf_only, 1);
    EXPECT_EQ(f.evs_mode_switch, 0);
    EXPECT_EQ(f.str(), "br=13.2-24.4;bw=nb-swb;evs-mode-switch=0;hf-only=1;dtx=0;cmr=1;max-red=0;ch-aw-recv=-1");
    /* every value round-trips */
    for (const char *s :
         { "br=5.9", "br=5.9-128", "br=8-9.6", "br-send=7.2;br-recv=96-128", "bw=fb", "bw=nb-wb",
           "bw-send=swb;bw-recv=nb-fb", "dtx-recv=0", "ch-send=1;ch-recv=1", "ch-aw-recv=7", "mode-set=0,2,4,7",
           "mode-change-period=2;mode-change-capability=2;mode-change-neighbor=1", "cmr=-1", "max-red=220" })
        EXPECT_EQ(P(s).str(), s);
    /* spacing, case, empty items, unknown parameters kept and ignored */
    Fmtp u = P(" BR = 9.6 ;; Foo=bar;bw=WB; x ");
    EXPECT_EQ(u.br.lo, 9600);
    EXPECT_EQ(u.bw.lo, (int)BW_WB);
    EXPECT_EQ(u.unknown.size(), (size_t)2);
    EXPECT_TRUE(P("").str().empty());
    /* invalid values */
    Fmtp x;
    for (const char *s : { "br=10", "br=24.4-13.2", "br=13.2-13.2", "bw=xb", "bw=swb-nb", "dtx=2", "cmr=2",
                           "ch-aw-recv=4", "mode-set=9", "hf-only=yes", "ch-send=0", "mode-change-capability=3" })
        EXPECT_TRUE(!Fmtp::parse(s, x));
    /* consistency (A.3.1) */
    EXPECT_TRUE(P("br=13.2;br-send=13.2").consistent());
    EXPECT_TRUE(!P("br=13.2;br-send=24.4").consistent());
    EXPECT_TRUE(!P("bw=wb;bw-recv=swb").consistent());
    EXPECT_TRUE(!P("dtx=1;dtx-recv=0").consistent());
    EXPECT_TRUE(!P("br=5.9-8;bw=swb").consistent()); /* Table A.6 */
    EXPECT_TRUE(!P("br=13.2;bw=fb").consistent());
    EXPECT_TRUE(P("br=16.4;bw=fb").consistent());
    EXPECT_TRUE(!P("mode-change-capability=1").consistent());
    /* Table A.6 */
    EXPECT_TRUE(rate_bw_allowed(5900, BW_NB));
    EXPECT_TRUE(!rate_bw_allowed(32000, BW_NB));
    EXPECT_TRUE(!rate_bw_allowed(8000, BW_SWB));
    EXPECT_TRUE(rate_bw_allowed(9600, BW_SWB));
    EXPECT_TRUE(!rate_bw_allowed(13200, BW_FB));
    EXPECT_TRUE(rate_bw_allowed(128000, BW_WB));
}

TEST(EvsFmtp, SendParams)
{
    SendParams d = send_params(P(""));
    EXPECT_TRUE(!d.hf_only && d.dtx && !d.start_amrwb_io && d.cmr == 0);
    EXPECT_TRUE(d.br_lo == 5900 && d.br_hi == 128000 && d.bw_lo == BW_NB && d.bw_hi == BW_FB && d.io_modes == 0x1ff);
    SendParams p = send_params(P("br-recv=9.6-24.4;bw-recv=wb-swb;br-send=128;dtx-recv=0;hf-only=1;mode-set=0,2"));
    EXPECT_TRUE(p.br_lo == 9600 && p.br_hi == 24400 && p.bw_lo == BW_WB && p.bw_hi == BW_SWB);
    EXPECT_TRUE(!p.dtx && p.hf_only && p.io_modes == 0x5);
    EXPECT_TRUE(send_params(P("evs-mode-switch=1")).start_amrwb_io);
    EXPECT_EQ(send_params(P("ch-aw-recv=3")).ca_offset, 3);
    EXPECT_TRUE(!send_params(P("ch-aw-recv=-1")).ca_allowed);
    /* the start bit rate */
    EXPECT_EQ(pick_bitrate(d, 13200, BW_SWB), 13200);
    EXPECT_EQ(pick_bitrate(send_params(P("br=24.4-64")), 13200, BW_SWB), 24400);
    EXPECT_EQ(pick_bitrate(send_params(P("br=5.9-9.6")), 13200, BW_SWB), 9600);
    EXPECT_EQ(pick_bitrate(send_params(P("br=5.9")), 13200, BW_SWB), 5900);
    EXPECT_EQ(pick_bitrate(send_params(P("br=5.9-13.2;bw=swb")), 8000, BW_SWB), 9600); /* 8 not allowed in SWB */
    EXPECT_EQ(pick_bitrate(send_params(P("bw=fb")), 13200, BW_SWB), 16400); /* FB only: 16.4 up (sent as SWB) */
}

/* answer() checked against the A.3.3.1 rules */
TEST(EvsFmtp, Answer)
{
    Fmtp        a;
    std::string why;
    Fmtp        all = P("");
    /* br offered: the answer has br, identical or a subset */
    EXPECT_TRUE(answer(P("br=13.2-24.4;bw=nb-swb"), all, a, &why));
    EXPECT_EQ(a.br.str(), "13.2-24.4");
    EXPECT_EQ(a.bw.str(), "nb-swb");
    EXPECT_TRUE(answer(P("br=5.9-128"), P("br=9.6-24.4"), a));
    EXPECT_EQ(a.br.str(), "9.6-24.4");
    EXPECT_TRUE(answer(P("br=13.2-128"), P("br=5.9-13.2"), a)); /* narrowed to a single rate */
    EXPECT_EQ(a.br.str(), "13.2");
    EXPECT_TRUE(!answer(P("br=32-64"), P("br=5.9-24.4"), a, &why)); /* no common rate: rejected */
    EXPECT_TRUE(!answer(P("br=48"), P("br=5.9-24.4"), a));          /* single rate not supported */
    EXPECT_TRUE(answer(P("br=16.4"), all, a) && a.br.str() == "16.4");
    /* br-send / br-recv offered: br-recv / br-send in the answer */
    EXPECT_TRUE(answer(P("br-send=9.6-24.4;br-recv=13.2"), P("br=5.9-16.4"), a, &why));
    EXPECT_EQ(a.br_recv.str(), "9.6-16.4");
    EXPECT_EQ(a.br_send.str(), "13.2");
    EXPECT_TRUE(answer(P("br-send=13.2;br-recv=13.2"), all, a) && a.br.str() == "13.2" && !a.br_send.present());
    /* br not offered: the answerer may add its own */
    EXPECT_TRUE(answer(all, P("br=13.2-24.4"), a) && a.br.str() == "13.2-24.4");
    /* bw */
    EXPECT_TRUE(answer(P("bw=nb-fb"), P("bw=nb-swb"), a) && a.bw.str() == "nb-swb");
    EXPECT_TRUE(answer(P("bw=nb-fb"), P("bw=wb-swb"), a) && a.bw.str() == "nb-swb"); /* only nb-* ranges exist */
    EXPECT_TRUE(answer(P("bw=swb"), all, a) && a.bw.str() == "swb");
    EXPECT_TRUE(!answer(P("bw=fb"), P("bw=nb-swb"), a));
    EXPECT_TRUE(answer(P("bw-send=swb;bw-recv=wb"), all, a) && a.bw_recv.str() == "swb" && a.bw_send.str() == "wb");
    /* Table A.6 between the answered br and bw */
    EXPECT_TRUE(answer(P("br=7.2-24.4;bw=swb"), all, a) && a.br.str() == "9.6-24.4");
    EXPECT_TRUE(!answer(P("br=5.9-8;bw=nb-swb"), P("bw=swb"), a));
    /* parameters the answerer must not modify, or may add */
    EXPECT_TRUE(answer(P("hf-only=1;cmr=-1;evs-mode-switch=1"), P("hf-only=0;cmr=1"), a));
    EXPECT_TRUE(a.hf_only == 1 && a.cmr == -1 && a.evs_mode_switch == 1);
    EXPECT_TRUE(answer(all, P("hf-only=1;cmr=1"), a) && a.hf_only == 1 && a.cmr == 1);
    EXPECT_TRUE(answer(all, P("max-red=0;ch-aw-recv=-1"), a) && a.max_red == 0 && a.ch_aw_recv == -1);
    /* channels: up to six (A.2.5, as AMR in RFC 4867); the answer mirrors them (A.3.3) */
    EXPECT_TRUE(answer(P("ch-send=1;ch-recv=1"), all, a) && a.ch_recv == 1 && a.ch_send == 1);
    EXPECT_TRUE(answer(P("ch-send=2"), all, a) && a.ch_recv == 2 && a.ch_send == -1);
    EXPECT_TRUE(!answer(P("ch-send=7"), all, a));
    /* mode-set */
    EXPECT_TRUE(answer(P("mode-set=0,1,2"), P("mode-set=2,8"), a) && a.mode_set == 0x4);
    EXPECT_TRUE(!answer(P("mode-set=0,1"), P("mode-set=2,8"), a));
    /* every answer is consistent and within the offer */
    const char *offers[] = { "",
                             "br=5.9-24.4",
                             "br=13.2",
                             "br=9.6-128;bw=nb-swb",
                             "bw=wb",
                             "br-send=13.2-24.4",
                             "br-recv=7.2-13.2;bw-recv=nb-wb",
                             "dtx=0",
                             "dtx-recv=0",
                             "hf-only=1",
                             "cmr=1" };
    const char *locals[] = { "", "br=5.9-24.4", "br=13.2-128;bw=wb-swb", "dtx=0", "dtx-recv=1", "bw=nb-wb" };
    for (const char *o : offers)
        for (const char *l : locals) {
            Fmtp off = P(o), ans;
            if (!answer(off, P(l), ans))
                continue;
            EXPECT_TRUE(ans.consistent());
            if (off.br.present())
                EXPECT_TRUE(ans.br.present() && ans.br.lo >= off.br.lo && ans.br.hi <= off.br.hi);
            if (off.bw.present())
                EXPECT_TRUE(ans.bw.present() && ans.bw.lo >= off.bw.lo && ans.bw.hi <= off.bw.hi);
            if (off.hf_only >= 0)
                EXPECT_EQ(ans.hf_only, off.hf_only);
            if (off.dtx >= 0)
                EXPECT_EQ(ans.dtx, off.dtx);
            if (off.cmr >= -1)
                EXPECT_EQ(ans.cmr, off.cmr);
        }
}

/* Table A.7: the answer we build and the DTX each side may send */
TEST(EvsFmtp, DtxTable)
{
    struct Row {
        const char *offer, *answer;
        bool        to_offerer, to_answerer;
    };
    const Row rows[] = {
        {                 "",                 "",  true,  true }, /* 1 */
        {       "dtx-recv=0",                 "", false,  true }, /* 2 */
        {       "dtx-recv=1",                 "",  true,  true }, /* 3 */
        {                 "",            "dtx=0", false, false }, /* 4 */
        {            "dtx=0",            "dtx=0", false, false }, /* 5 */
        {       "dtx-recv=0",            "dtx=0", false, false }, /* 6 */
        { "dtx=0;dtx-recv=0",            "dtx=0", false, false }, /* 7 */
        {                 "",            "dtx=1",  true,  true }, /* 8 */
        {            "dtx=1",            "dtx=1",  true,  true }, /* 9 */
        {       "dtx-recv=1",            "dtx=1",  true,  true }, /* 10 */
        { "dtx=1;dtx-recv=1",            "dtx=1",  true,  true }, /* 11 */
        {                 "",       "dtx-recv=0",  true, false }, /* 12 */
        {       "dtx-recv=0",       "dtx-recv=0", false, false }, /* 13 */
        {       "dtx-recv=1",       "dtx-recv=0",  true, false }, /* 14 */
        {                 "", "dtx=0;dtx-recv=0", false, false }, /* 15 */
        {            "dtx=0", "dtx=0;dtx-recv=0", false, false }, /* 16 */
        {       "dtx-recv=0", "dtx=0;dtx-recv=0", false, false }, /* 17 */
        { "dtx=0;dtx-recv=0", "dtx=0;dtx-recv=0", false, false }, /* 18 */
        {                 "",       "dtx-recv=1",  true,  true }, /* 19 */
        {       "dtx-recv=0",       "dtx-recv=1", false,  true }, /* 20 */
        {       "dtx-recv=1",       "dtx-recv=1",  true,  true }, /* 21 */
        {                 "", "dtx=1;dtx-recv=1",  true,  true }, /* 22 */
        {            "dtx=1", "dtx=1;dtx-recv=1",  true,  true }, /* 23 */
        {       "dtx-recv=1", "dtx=1;dtx-recv=1",  true,  true }, /* 24 */
        { "dtx=1;dtx-recv=1", "dtx=1;dtx-recv=1",  true,  true }, /* 25 */
    };
    int n = 0;
    for (const Row &r : rows) {
        n++;
        Fmtp o = P(r.offer), a = P(r.answer);
        /* DTX towards the offerer: the answerer reads the offer, unless the answer has dtx */
        bool to_off = a.dtx >= 0 ? a.dtx == 1 : o.dtx_towards_sender();
        bool to_ans = o.dtx >= 0 ? o.dtx == 1 : (a.dtx >= 0 ? a.dtx == 1 : a.dtx_towards_sender());
        if (to_off != r.to_offerer || to_ans != r.to_answerer)
            fprintf(stderr, "Table A.7 row %d\n", n);
        EXPECT_EQ(to_off, r.to_offerer);
        EXPECT_EQ(to_ans, r.to_answerer);
        /* answer() with a local preference equal to the row's answer gives an allowed row */
        Fmtp ours;
        EXPECT_TRUE(answer(o, a, ours));
        bool ok = false;
        for (const Row &q : rows)
            ok |= P(q.offer).str() == o.str() && P(q.answer).str() == [&] {
                Fmtp t;
                t.dtx      = ours.dtx;
                t.dtx_recv = ours.dtx_recv;
                return t.str();
            }();
        EXPECT_TRUE(ok);
    }
}

TEST(EvsFmtp, Relay)
{
    std::string why;
    EXPECT_TRUE(relay_compatible(P(""), P(""), &why));
    EXPECT_TRUE(relay_compatible(P("br=13.2-24.4;bw=nb-swb"), P("br=13.2-24.4;bw=nb-swb")));
    EXPECT_TRUE(relay_compatible(P("br=13.2"), P("br=9.6-24.4")) == false); /* B may send 24.4 to A */
    EXPECT_TRUE(!relay_compatible(P("br=5.9-24.4"), P("br=13.2"), &why));
    EXPECT_TRUE(!relay_compatible(P("hf-only=1"), P(""), &why));
    EXPECT_TRUE(!relay_compatible(P("bw=swb"), P("bw=wb"), &why));
    EXPECT_TRUE(!relay_compatible(P("dtx=0"), P(""), &why));
    EXPECT_TRUE(!relay_compatible(P("evs-mode-switch=1"), P(""), &why));
    EXPECT_TRUE(!relay_compatible(P("cmr=1"), P(""), &why));
    EXPECT_TRUE(relay_compatible(P("cmr=-1"), P("cmr=0")));
    EXPECT_TRUE(!relay_compatible(P("mode-set=2"), P(""), &why));
    EXPECT_TRUE(relay_compatible(P("br-send=13.2;br-recv=9.6-24.4"), P("br-send=9.6-24.4;br-recv=13.2")));
    EXPECT_TRUE(!relay_compatible(P("br-send=13.2;br-recv=13.2"), P("br-send=9.6-24.4;br-recv=13.2")));
}

TEST(EvsFmtp, SessionFmtp)
{
    /* our send range: the peer's receive range within what our SDP says */
    SendParams p = send_params(session(P("br=13.2-24.4"), P("br=5.9-24.4")));
    EXPECT_TRUE(p.br_lo == 13200 && p.br_hi == 24400);
    p = send_params(session(P(""), P("br-recv=9.6-24.4;br-send=128")));
    EXPECT_TRUE(p.br_lo == 9600 && p.br_hi == 24400);
    p = send_params(session(P("br-send=13.2;br-recv=5.9-128"), P("br=5.9-24.4")));
    EXPECT_TRUE(p.br_lo == 13200 && p.br_hi == 13200);
    p = send_params(session(P("bw=nb-wb"), P("bw=nb-swb")));
    EXPECT_TRUE(p.bw_lo == BW_NB && p.bw_hi == BW_WB);
    /* session-wide parameters from either side */
    EXPECT_TRUE(send_params(session(P("hf-only=1"), P(""))).hf_only);
    EXPECT_TRUE(send_params(session(P(""), P("hf-only=1"))).hf_only);
    EXPECT_TRUE(!send_params(session(P("dtx=0"), P(""))).dtx);
    EXPECT_TRUE(!send_params(session(P(""), P("dtx-recv=0"))).dtx);
    EXPECT_TRUE(send_params(session(P("dtx-recv=0"), P(""))).dtx); /* our wish, not the peer's */
    EXPECT_TRUE(send_params(session(P("evs-mode-switch=1"), P(""))).start_amrwb_io);
    EXPECT_EQ(send_params(session(P("cmr=1"), P(""))).cmr, 1);
    EXPECT_EQ(send_params(session(P("mode-set=0,2,8"), P("mode-set=2,8"))).io_modes, 0x104);
    /* inconsistent SDPs: the peer's receive range wins */
    p = send_params(session(P("br=48"), P("br=13.2")));
    EXPECT_TRUE(p.br_lo == 13200 && p.br_hi == 13200);
}

/* one direction of a relay: the sender as it declared itself, the receiver as
 * session() gives its negotiated parameters */
TEST(EvsFmtp, RelayOk)
{
    std::string why;
    auto        rx = [](const char *local, const char *remote) { return session(P(local), P(remote)); };
    EXPECT_TRUE(relay_ok(P(""), rx("", ""), &why));
    EXPECT_TRUE(relay_ok(P("br=13.2"), rx("", "br=9.6-24.4")));
    EXPECT_TRUE(!relay_ok(P("br=9.6-24.4"), rx("", "br=13.2"), &why)); /* may send 24.4 */
    EXPECT_TRUE(!relay_ok(P(""), rx("", "br=13.2"), &why));            /* may send anything */
    EXPECT_TRUE(relay_ok(P("br-send=13.2;br-recv=5.9-128"), rx("", "br-recv=13.2")));
    EXPECT_TRUE(!relay_ok(P("br=24.4"), rx("br=13.2", "br=5.9-24.4"), &why)); /* our answer narrowed it */
    EXPECT_TRUE(!relay_ok(P("bw=nb-swb"), rx("", "bw=nb-wb"), &why));
    EXPECT_TRUE(!relay_ok(P("hf-only=1"), rx("", ""), &why));
    EXPECT_TRUE(!relay_ok(P(""), rx("hf-only=1", ""), &why));
    EXPECT_TRUE(!relay_ok(P("evs-mode-switch=1"), rx("", ""), &why));
    EXPECT_TRUE(!relay_ok(P(""), rx("", "dtx=0"), &why));
    EXPECT_TRUE(relay_ok(P("dtx=0"), rx("", "dtx=0")));
    EXPECT_TRUE(!relay_ok(P(""), rx("", "cmr=1"), &why));
    EXPECT_TRUE(!relay_ok(P(""), rx("", "mode-set=0,2"), &why));
    EXPECT_TRUE(relay_ok(P("mode-set=2"), rx("", "mode-set=0,2")));
    EXPECT_TRUE(!relay_ok(P("ch-send=2"), rx("", "ch-recv=1"), &why));
    EXPECT_TRUE(relay_ok(P("ch-send=2"), rx("", "ch-recv=2")));
}

TEST(EvsFmtp, OfferSupported)
{
    Fmtp o;
    /* the configured parameters win; ranges are intersected */
    EXPECT_TRUE(offer(P("br=5.9-24.4;bw=nb-swb;dtx-recv=0;max-red=220;foo=1"), P("br=13.2-64;max-red=0"), o));
    EXPECT_EQ(o.str(), "br=13.2-24.4;bw=nb-swb;dtx-recv=0;max-red=0");
    EXPECT_TRUE(offer(P("br=24.4"), P("br=9.6-13.2"), o) && o.br.str() == "9.6-13.2"); /* nothing in common */
    EXPECT_TRUE(offer(P("hf-only=1;cmr=1"), P("cmr=-1"), o) && o.hf_only == 1 && o.cmr == -1);
    EXPECT_TRUE(offer(P("mode-set=0,2,8"), P("mode-set=2,8"), o) && o.mode_set == 0x104);
    EXPECT_TRUE(offer(P("br-send=13.2;br-recv=9.6-24.4"), P(""), o) && o.br_send.str() == "13.2");
    EXPECT_TRUE(!offer(P("br=5.9-8"), P("bw=swb"), o)); /* no rate for swb: keep the configured */
    EXPECT_TRUE(supported(P("br=13.2-24.4;bw=nb-swb")));
    EXPECT_TRUE(supported(P("ch-recv=2")));
    EXPECT_TRUE(!supported(P("ch-recv=7")));
    EXPECT_TRUE(!supported(P("br=13.2;bw=fb")));
}

/*
 * $Id: parse_uri.cpp 1714 2010-03-30 14:47:36Z rco $
 *
 * Copyright (C) 2007 Raphael Coeffic
 *
 * This file is part of SEMS, a free SIP media server.
 *
 * SEMS is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version. This program is released under
 * the GPL with the additional exemption that compiling, linking,
 * and/or using OpenSSL is allowed.
 *
 * For a license to use the SEMS software under conditions
 * other than those described here, or to purchase support for this
 * software, please contact iptel.org by e-mail at the following addresses:
 *    info@iptel.org
 *
 * SEMS is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */


#include "parse_common.h"
#include "parse_uri.h"
#include "log.h"
#include "AmLCContainers.h"

sip_uri::sip_uri()
    : scheme(UNKNOWN)
    , port(0)
    , trsp(nullptr)
{
}

sip_uri::~sip_uri()
{
    list<sip_avp *>::iterator it;

    for (it = params.begin(); it != params.end(); ++it) {
        delete *it;
    }

    for (it = hdrs.begin(); it != hdrs.end(); ++it) {
        delete *it;
    }

    for (it = uri_params.begin(); it != uri_params.end(); ++it) {
        delete *it;
    }
}

bool sip_uri::is_secure()
{
    if (scheme == sip_uri::SIPS)
        return true;

    if (trsp) {
        auto transport_type = SIP_info::cstring2TransportType(trsp->value);
        switch (transport_type) {
        case SIP_info::TLS:
        case SIP_info::WSS: return true;
        default:            break;
        }
    }

    return false;
}

static int parse_sip_uri(sip_uri *uri, const char *beg, int len, bool no_default_port)
{
    enum { URI_USER = 0, URI_PW, URI_HOST, URI_HOST_V6, URI_PORT, URI_PNAME, URI_PVALUE, URI_HNAME, URI_HVALUE };

    int         st = URI_HOST;
    const char *c  = beg;
    // int escaped = 0;

    cstring tmp1, tmp2;

    // Search for '@', so that we can decide
    // wether to start in URI_USER or URI_HOST state.
    // This is not very efficient, but it makes the
    // parser much easier!

    for (; c != beg + len; c++) {
        // user part present in URI
        if (*c == '@') {
            st = URI_USER;
            break;
        }
    }

    if (st == URI_USER) {
        uri->user.s = beg;
    } else {
        uri->host.s = beg;
    }

    c = beg;

    for (; c != beg + len; c++) {
        switch (*c) {
        case HCOLON:
            switch (st) {
            case URI_USER:
                uri->user.len = c - uri->user.s;
                if (!uri->user.len) {
                    DBG("Password given for empty user!");
                    return MALFORMED_URI;
                }
                uri->passwd.s = c + 1;
                st            = URI_PW;
                break;
            case URI_HOST:
                uri->host.len = c - uri->host.s;
                if (!uri->host.len) {
                    DBG("Empty host part");
                    return MALFORMED_URI;
                }
                uri->port_str.s = c + 1;
                st              = URI_PORT;
                break;
            } // switch(st)
            break;
        case '@':
            switch (st) {
            case URI_USER:
                uri->user.len = c - uri->user.s;
                st            = URI_HOST;
                uri->host.set(c + 1, 0);
                break;
            case URI_PW:
                uri->passwd.len = c - uri->passwd.s;
                st              = URI_HOST;
                uri->host.set(c + 1, 0);
                break;
            default:
                DBG("Illegal char '@' in non-user part");
                return MALFORMED_URI;
                break;
            } // switch(st)
            break;
        case ';':
            switch (st) {
            case URI_HOST:
                uri->host.len = c - uri->host.s;
                st            = URI_PNAME;
                tmp1.set(c + 1, 0);
                break;
            case URI_PORT:
                uri->port_str.len = c - uri->port_str.s;
                st                = URI_PNAME;
                tmp1.set(c + 1, 0);
                break;
            case URI_HNAME:
                tmp1.len = c - tmp1.s;
                uri->hdrs.push_back(new sip_avp(tmp1, cstring(0, 0)));
                st = URI_PNAME;
                tmp1.set(c + 1, 0);
                break;
            case URI_PNAME:
                // DBG("Empty URI parameter");
                // return MALFORMED_URI;
                tmp1.len = c - tmp1.s;
                uri->params.push_back(new sip_avp(tmp1, cstring(0, 0)));
                tmp1.s = c + 1;
                break;
            case URI_PVALUE:
                tmp2.len = c - tmp2.s;
                uri->params.push_back(new sip_avp(tmp1, tmp2));
                // DBG("uri param: \"%.*s\"=\"%.*s\"",
                //     tmp1.len, tmp1.s,
                //     tmp2.len, tmp2.s);
                tmp1.s = c + 1;
                st     = URI_PNAME;
                break;
            } // switch(st)
            break;
        case '?':
            switch (st) {
            case URI_HOST:
                uri->host.len = c - uri->host.s;
                st            = URI_HNAME;
                tmp1.s        = c + 1;
                break;
            case URI_PORT:
                uri->port_str.len = c - uri->port_str.s;
                st                = URI_HNAME;
                tmp1.s            = c + 1;
                break;
            case URI_PNAME:
                // DBG("Empty URI parameter");
                // return MALFORMED_URI;
                tmp1.len = c - tmp1.s;
                uri->params.push_back(new sip_avp(tmp1, cstring(0, 0)));
                tmp1.s = c + 1;
                st     = URI_HNAME;
                break;
            case URI_PVALUE:
                tmp2.len = c - tmp2.s;
                uri->params.push_back(new sip_avp(tmp1, tmp2));
                // DBG("uri param: \"%.*s\"=\"%.*s\"",
                //     tmp1.len, tmp1.s,
                //     tmp2.len, tmp2.s);
                tmp1.s = c + 1;
                st     = URI_HNAME;
                break;
            } // switch(st)
            break;
        case '=':
            switch (st) {
            case URI_PNAME:
            case URI_HNAME:
                tmp1.len = c - tmp1.s;
                if (!tmp1.len) {
                    DBG("Empty param/header name");
                    return MALFORMED_URI;
                }
                tmp2.s = c + 1;
                st++;
                break;
            }
            break;
        case '&':
            switch (st) {
            case URI_HNAME: DBG("Empty URI header"); return MALFORMED_URI;
            case URI_HVALUE:
                tmp2.len = c - tmp2.s;
                uri->hdrs.push_back(new sip_avp(tmp1, tmp2));
                // DBG("uri hdr: \"%.*s\"=\"%.*s\"",
                //     tmp1.len, tmp1.s,
                //     tmp2.len, tmp2.s);
                tmp1.s = c + 1;
                st     = URI_HNAME;
                break;
            }
            break;
        case '[':
            switch (st) {
            case URI_HOST: st = URI_HOST_V6; break;
            }
            break;
        case ']':
            switch (st) {
            case URI_HOST_V6: st = URI_HOST; break;
            }
            break;
        } // switch(*c)
    } // for(;c!=beg+len;c++)

    switch (st) {
    case URI_USER:
    case URI_PW:   DBG("Missing host part"); return MALFORMED_URI;
    case URI_HOST:
        uri->host.len = c - uri->host.s;
        if (!uri->host.len) {
            DBG("Missing host part");
            return MALFORMED_URI;
        }
        break;
    case URI_HOST_V6: DBG("Missing closing ] for IPv6 host"); return MALFORMED_URI;
    case URI_PORT:    uri->port_str.len = c - uri->port_str.s; break;
    case URI_PNAME:
        // DBG("Empty URI parameter");
        // return MALFORMED_URI;
        tmp1.len = c - tmp1.s;
        uri->params.push_back(new sip_avp(tmp1, cstring(0, 0)));
        break;
    case URI_PVALUE:
        tmp2.len = c - tmp2.s;
        uri->params.push_back(new sip_avp(tmp1, tmp2));
        // DBG("uri param: \"%.*s\"=\"%.*s\"",
        //     tmp1.len, tmp1.s,
        //     tmp2.len, tmp2.s);
        break;
    case URI_HNAME: DBG("Empty URI header"); return MALFORMED_URI;
    case URI_HVALUE:
        tmp2.len = c - tmp2.s;
        uri->hdrs.push_back(new sip_avp(tmp1, tmp2));
        // DBG("uri hdr: \"%.*s\"=\"%.*s\"",
        //     tmp1.len, tmp1.s,
        //     tmp2.len, tmp2.s);
        break;
    } // switch(st)

    if (uri->port_str.len) {
        uri->port = 0;
        for (unsigned int i = 0; i < uri->port_str.len; i++) {
            uri->port = uri->port * 10 + (uri->port_str.s[i] - '0');
        }
    } else if (!no_default_port) {
        uri->port = 5060;
    }

    /*DBG("Converted URI port (%.*s) to int (%i)",
        uri->port_str.len,uri->port_str.s,uri->port);*/

    for (list<sip_avp *>::iterator it = uri->params.begin(); it != uri->params.end(); it++) {
        if (!lower_cmp_n((*it)->name.s, (*it)->name.len, "transport", 9)) {
            uri->trsp = *it;
        }
    }

    return 0;
}

static int parse_tel_uri(sip_uri *uri, const char *beg, int len)
{
    // https://www.rfc-editor.org/rfc/rfc3966#section-3
    enum { TEL_NUMBER = 0, TEL_PNAME, TEL_PVALUE, TEL_HNAME, TEL_HVALUE };
    int st = TEL_NUMBER;

    cstring     tmp1, tmp2;
    const char *c = beg;

    uri->user.s = beg;

    for (; c != beg + len; c++) {
        switch (*c) {
        case SEMICOLON:
            switch (st) {
            case TEL_NUMBER:
                uri->user.len = c - uri->user.s;
                if (!uri->user.len) {
                    DBG("empty number");
                    return MALFORMED_URI;
                }
                st = TEL_PNAME;
                tmp1.set(c + 1, 0);
                break;
            case TEL_PNAME:
                tmp1.len = c - tmp1.s;
                uri->params.push_back(new sip_avp(tmp1, cstring(0, 0)));
                tmp1.s = c + 1;
                break;
            case TEL_PVALUE:
                tmp2.len = c - tmp2.s;
                uri->params.push_back(new sip_avp(tmp1, tmp2));
                tmp1.s = c + 1;
                st     = TEL_PNAME;
                break;
            }
            break;
        case '?':
            switch (st) {
            case TEL_NUMBER:
                uri->user.len = c - uri->user.s;
                if (!uri->user.len) {
                    DBG("empty number");
                    return MALFORMED_URI;
                }
                st     = TEL_HNAME;
                tmp1.s = c + 1;
                break;
            case TEL_PNAME:
                tmp1.len = c - tmp1.s;
                uri->params.push_back(new sip_avp(tmp1, cstring(0, 0)));
                st     = TEL_HNAME;
                tmp1.s = c + 1;
                break;
            case TEL_PVALUE:
                tmp2.len = c - tmp2.s;
                uri->params.push_back(new sip_avp(tmp1, tmp2));
                st     = TEL_HNAME;
                tmp1.s = c + 1;
                break;
            }
            break;
        case '&':
            switch (st) {
            case TEL_HNAME:
                tmp1.len = c - tmp1.s;
                if (!tmp1.len) {
                    DBG("empty URI header name");
                    return MALFORMED_URI;
                }
                uri->hdrs.push_back(new sip_avp(tmp1, cstring(0, 0)));
                tmp1.s = c + 1;
                break;
            case TEL_HVALUE:
                tmp2.len = c - tmp2.s;
                uri->hdrs.push_back(new sip_avp(tmp1, tmp2));
                st     = TEL_HNAME;
                tmp1.s = c + 1;
                break;
            }
            break;
        case '=':
            switch (st) {
            case TEL_NUMBER: DBG("not allowed symbol"); return MALFORMED_URI;
            case TEL_PNAME:
            case TEL_HNAME:
                tmp1.len = c - tmp1.s;
                if (!tmp1.len) {
                    DBG("empty param/header name");
                    return MALFORMED_URI;
                }
                tmp2.s = c + 1;
                st     = (st == TEL_PNAME) ? TEL_PVALUE : TEL_HVALUE;
                break;
            case TEL_PVALUE: break;
            case TEL_HVALUE: break;
            }
            break;
            /*
            //global-number-digits = "+" *phonedigit DIGIT *phonedigit
            case '+':
                if(st==TEL_NUMBER && c!=beg) {
                    DBG("'+' is allowed at the number start only");
                    return MALFORMED_URI;
                }
                break;
            //phonedigit = DIGIT / [ visual-separator ]
            //visual-separator = "-" / "." / "(" / ")"
            case '0'...'9':
            case '-':
            case '.':
            case '(':
            case ')':
                break;
            default:
                if(st==TEL_NUMBER) {
                    DBG("not allowed symbol '%c' in the tel number",
                        *c);
                    return MALFORMED_URI;
                }
                break;
            */
        }
    }

    switch (st) {
    case TEL_NUMBER:
        uri->user.len = c - uri->user.s;
        if (!uri->user.len) {
            DBG("empty number");
            return MALFORMED_URI;
        }
        break;
    case TEL_PNAME:
        tmp1.len = c - tmp1.s;
        uri->params.push_back(new sip_avp(tmp1, cstring(0, 0)));
        break;
    case TEL_PVALUE:
        tmp2.len = c - tmp2.s;
        uri->params.push_back(new sip_avp(tmp1, tmp2));
        break;
    case TEL_HNAME:
        tmp1.len = c - tmp1.s;
        if (!tmp1.len) {
            DBG("empty URI header name");
            return MALFORMED_URI;
        }
        uri->hdrs.push_back(new sip_avp(tmp1, cstring(0, 0)));
        break;
    case TEL_HVALUE:
        tmp2.len = c - tmp2.s;
        uri->hdrs.push_back(new sip_avp(tmp1, tmp2));
        break;
    }

    return 0;
}

sip_uri::uri_scheme parse_uri_scheme(const char *&c, int len)
{
    enum {
        URI_BEG = 0,
        SIP_S,  // Sip
        SIP_I,  // sIp
        SIP_P,  // siP
        SIPS_S, // sipS
        TEL_T,  // Tel
        TEL_E,  // tEl
        TEL_L   // teL
    };

    int         st  = URI_BEG;
    const char *end = c + len;

    for (; c != end; c++) {
        switch (st) {
        case URI_BEG:
            switch (*c) {
            case 's':
            case 'S': st = SIP_S; continue;
            case 't':
            case 'T': st = TEL_T; continue;
            default:  return sip_uri::UNKNOWN;
            }
            break;
        case SIP_S:
            switch (*c) {
            case 'i':
            case 'I': st = SIP_I; continue;
            default:  return sip_uri::UNKNOWN;
            }
            break;
        case SIP_I:
            switch (*c) {
            case 'p':
            case 'P': st = SIP_P; continue;
            default:  return sip_uri::UNKNOWN;
            }
            break;
        case SIP_P:
            switch (*c) {
            case HCOLON: return sip_uri::SIP;
            case 's':
            case 'S':    st = SIPS_S; continue;
            default:     return sip_uri::UNKNOWN;
            }
            break;
        case SIPS_S:
            switch (*c) {
            case HCOLON:
                // DBG("scheme: sips");
                return sip_uri::SIPS;
            default: return sip_uri::UNKNOWN;
            }
            break;
        case TEL_T:
            switch (*c) {
            case 'e':
            case 'E': st = TEL_E; continue;
            default:  return sip_uri::UNKNOWN;
            }
            break;
        case TEL_E:
            switch (*c) {
            case 'l':
            case 'L': st = TEL_L; continue;
            default:  return sip_uri::UNKNOWN;
            }
            break;
        case TEL_L:
            switch (*c) {
            case HCOLON: return sip_uri::TEL;
            default:     return sip_uri::UNKNOWN;
            }
        default: DBG("bug: unknown state"); return sip_uri::UNKNOWN;
        } // switch(st)
    } // for(;c!=beg+len;c++)
    return sip_uri::UNKNOWN;
}

const std::string_view &uri_scheme2str(sip_uri::uri_scheme scheme_id)
{
    const static std::string_view sip{ "sip" };
    const static std::string_view sips{ "sips" };
    const static std::string_view tel{ "tel" };
    const static std::string_view empty{};

    switch (scheme_id) {
    case sip_uri::SIP:     return sip;
    case sip_uri::SIPS:    return sips;
    case sip_uri::TEL:     return tel;
    case sip_uri::UNKNOWN: return empty;
    }
}

int parse_uri(sip_uri *uri, const char *beg, int len, bool no_default_port)
{
    const char *c = beg;
    uri->scheme   = parse_uri_scheme(c, len);
    c++;

    switch (uri->scheme) {
    case sip_uri::SIP:
    case sip_uri::SIPS:    return parse_sip_uri(uri, c, len - (c - beg), no_default_port);
    case sip_uri::TEL:     return parse_tel_uri(uri, c, len - (c - beg));
    case sip_uri::UNKNOWN: DBG("Unknown URI scheme"); return MALFORMED_URI;
    }

    return 0;
}

/** EMACS **
 * Local variables:
 * mode: c++
 * c-basic-offset: 4
 * End:
 */

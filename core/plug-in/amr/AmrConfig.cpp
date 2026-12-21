/*
 * AmrConfig.cpp
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "AmrConfig.h"

#include "AmLcConfig.h"

#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace amr {

static thread_local std::string *cfg_errors = nullptr;

static void cfg_error(cfg_t *cfg, const char *fmt, va_list ap)
{
    char buf[512];
    int  n = 0;
    if (cfg && cfg->line > 0)
        n = std::snprintf(buf, sizeof(buf), "line %d: ", cfg->line);
    if (n < 0 || n >= static_cast<int>(sizeof(buf)))
        n = 0;
    std::vsnprintf(buf + n, sizeof(buf) - n, fmt, ap);
    if (cfg_errors) {
        if (!cfg_errors->empty())
            *cfg_errors += "; ";
        *cfg_errors += buf;
    }
}

bool parse_plugin_config(const std::string &text, AmrPluginConfig &cfg, std::string &err)
{
    const AmrPluginConfig def;
    cfg_opt_t             opts[] = { CFG_BOOL("dtx", def.codec.dtx ? cfg_true : cfg_false, CFGF_NONE),
                                     CFG_BOOL("initial_codec_mode", def.codec.adapt.icm ? cfg_true : cfg_false, CFGF_NONE),
                                     CFG_STR("cmr", "conservative", CFGF_NONE),
                                     CFG_INT("framing_fallback", static_cast<long>(def.codec.framing_fallback), CFGF_NONE),
                                     CFG_BOOL("redundancy_check", def.codec.redundancy_check ? cfg_true : cfg_false, CFGF_NONE),
                                     CFG_BOOL("nb_dc_block", def.codec.nb_dc_block ? cfg_true : cfg_false, CFGF_NONE),
                                     CFG_BOOL("wb_dc_block", def.codec.wb_dc_block ? cfg_true : cfg_false, CFGF_NONE),
                                     CFG_BOOL("rtcp_app", def.codec.rtcp_app ? cfg_true : cfg_false, CFGF_NONE),
                                     CFG_BOOL("redundancy", def.codec.redundancy ? cfg_true : cfg_false, CFGF_NONE),
                                     CFG_INT("max_red", static_cast<long>(def.codec.max_red), CFGF_NONE),
                                     CFG_END() };
    cfg_t                *c      = cfg_init(opts, CFGF_NONE);
    if (!c) {
        err = "cfg_init failed";
        return false;
    }
    std::string errors;
    cfg_errors = &errors;
    cfg_set_error_function(c, cfg_error);
    int r      = cfg_parse_buf(c, text.c_str());
    cfg_errors = nullptr;
    if (r != CFG_SUCCESS) {
        err = errors.empty() ? "parse error" : errors;
        cfg_free(c);
        return false;
    }

    AmrPluginConfig out;
    out.codec.dtx              = cfg_getbool(c, "dtx");
    out.codec.adapt.icm        = cfg_getbool(c, "initial_codec_mode");
    out.codec.redundancy_check = cfg_getbool(c, "redundancy_check");
    out.codec.nb_dc_block      = cfg_getbool(c, "nb_dc_block");
    out.codec.wb_dc_block      = cfg_getbool(c, "wb_dc_block");
    out.codec.rtcp_app         = cfg_getbool(c, "rtcp_app");
    out.codec.redundancy       = cfg_getbool(c, "redundancy");
    std::string cmr            = cfg_getstr(c, "cmr");
    long        ff             = cfg_getint(c, "framing_fallback");
    long        max_red        = cfg_getint(c, "max_red");
    cfg_free(c);

    if (cmr == "off" || cmr == "no")
        out.codec.adapt.policy = AmrCmrPolicy::Fixed;
    else if (cmr == "conservative" || cmr == "yes")
        out.codec.adapt.policy = AmrCmrPolicy::Conservative;
    else if (cmr == "aggressive")
        out.codec.adapt.policy = AmrCmrPolicy::Aggressive;
    else {
        err = "cmr must be off, conservative or aggressive";
        return false;
    }
    if (ff < 0 || ff > 1000) {
        err = "framing_fallback must be 0-1000";
        return false;
    }
    if (max_red < 0 || max_red > 240 || max_red % 20) {
        err = "max_red must be 0-240 ms, a multiple of 20";
        return false;
    }
    out.codec.framing_fallback = static_cast<unsigned>(ff);
    out.codec.max_red          = static_cast<unsigned>(max_red);
    cfg                        = out;
    return true;
}

} // namespace amr

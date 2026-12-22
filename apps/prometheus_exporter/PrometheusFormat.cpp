#include "PrometheusFormat.h"

#include <cstring>

using std::map;
using std::string;

/* the label value up to its first NUL (as "%s" writes it), escaped as the text exposition format
   requires: the runs without backslash, double-quote or line feed are added as they are, so most
   values in one call */
static void add_label_value(evbuffer *buf, const char *s)
{
    while (*s) {
        size_t len = strcspn(s, "\\\"\n");
        if (len)
            evbuffer_add(buf, s, len);
        s += len;

        switch (*s) {
        case '\\': evbuffer_add(buf, "\\\\", 2); break;
        case '"':  evbuffer_add(buf, "\\\"", 2); break;
        case '\n': evbuffer_add(buf, "\\n", 2); break;
        default:   return; /* end of the value */
        }
        s++;
    }
}

static void serialize_labels(evbuffer *buf, const map<string, string> &labels, bool &first)
{
    for (const auto &label : labels) {
        if (!first)
            evbuffer_add(buf, ", ", 2);
        first = false;

        evbuffer_add_printf(buf, "%s=\"", label.first.c_str());
        add_label_value(buf, label.second.c_str());
        evbuffer_add(buf, "\"", 1);
    }
}

void prometheus_serialize_group(evbuffer *buf, const string &prefix, const string &name,
                                StatCountersGroupsInterface &group, const map<string, string> &common_labels)
{
    evbuffer_add_printf(buf, "# TYPE %s_%s %s\n", prefix.c_str(), name.c_str(),
                        StatCountersGroupsInterface::type2str(group.getType()));
    if (!group.getHelp().empty())
        evbuffer_add_printf(buf, "# HELP %s_%s %s\n", prefix.c_str(), name.c_str(), group.getHelp().c_str());

    group.iterate_counters([&](unsigned long long value, const map<string, string> &counter_labels) {
        if (common_labels.empty() && counter_labels.empty()) {
            evbuffer_add_printf(buf, "%s_%s %llu\n", prefix.c_str(), name.c_str(), value);
            return;
        }

        evbuffer_add_printf(buf, "%s_%s{", prefix.c_str(), name.c_str());
        bool first = true;
        serialize_labels(buf, common_labels, first);
        serialize_labels(buf, counter_labels, first);
        evbuffer_add_printf(buf, "} %llu\n", value);
    });
}

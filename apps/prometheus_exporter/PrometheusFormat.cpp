#include "PrometheusFormat.h"
#include "AmUtils.h"

using std::map;
using std::string;

static void serialize_labels(string &out, const map<string, string> &labels, bool &first)
{
    for (const auto &label : labels) {
        if (!first)
            out += ", ";
        first = false;

        out += label.first;
        out += "=\"";
        out += escape_prometheus_label(label.second);
        out += '"';
    }
}

void prometheus_serialize_group(string &out, const string &prefix, const string &name,
                                StatCountersGroupsInterface &group, const map<string, string> &common_labels)
{
    const string metric = prefix + "_" + name;

    out += "# TYPE " + metric + " " + StatCountersGroupsInterface::type2str(group.getType()) + "\n";
    if (!group.getHelp().empty())
        out += "# HELP " + metric + " " + group.getHelp() + "\n";

    group.iterate_counters([&](unsigned long long value, const map<string, string> &counter_labels) {
        out += metric;
        if (!common_labels.empty() || !counter_labels.empty()) {
            bool first = true;
            out += '{';
            serialize_labels(out, common_labels, first);
            serialize_labels(out, counter_labels, first);
            out += '}';
        }
        out += ' ';
        out += std::to_string(value);
        out += '\n';
    });
}

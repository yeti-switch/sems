#pragma once

#include "AmStatistics.h"

#include <event2/buffer.h>

#include <string>
#include <map>

/**
 * Append one metric family to buf in the Prometheus text exposition format (version 0.0.4):
 * '# TYPE', '# HELP' if the group has one, then a line per counter of the group, the common labels
 * first. Label values are escaped (backslash, double-quote, line feed): pass them raw.
 */
void prometheus_serialize_group(evbuffer *buf, const std::string &prefix, const std::string &name,
                                StatCountersGroupsInterface                &group,
                                const std::map<std::string, std::string> &common_labels);

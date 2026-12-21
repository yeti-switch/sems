/*
 * evs_unit.cpp - the unit test module of the evs plug-in. With the codec
 * library it is the plug-in with its tests; without it, the tests of the
 * codec-independent parts (payload format, SDP parameters, relay
 * conversion), loaded into sems-tester by this factory.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "AmApi.h"

class EvsUnitFactory : public AmPluginFactory {
    EvsUnitFactory(const string &name)
        : AmPluginFactory(name)
    {
    }

  public:
    DECLARE_FACTORY_INSTANCE(EvsUnitFactory);
    int onLoad() override { return 0; }
};

EXPORT_PLUGIN_FACTORY(EvsUnitFactory)
DEFINE_FACTORY_INSTANCE(EvsUnitFactory, "evs_unit");

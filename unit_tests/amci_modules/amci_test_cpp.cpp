/* test codec module, C++: version (MODULE_VERSION), configuration (AMCI_CONFIGURE) and a
   description that tells the configuration it was given and whether module_load ran after it,
   before the description was asked for */
#include "amci/amci.h"

#include <string>

static std::string config_text;
static bool        configured = false;
static bool        loaded     = false;
static std::string description;

/* "configured with '<text>', loaded", or what went otherwise */
static std::string string_state()
{
    if (!configured)
        return "C++ test module, loaded without configuration";
    return "C++ test module, configured with '" + config_text + "', loaded";
}

static int amci_test_configure(const char *config)
{
    config_text = config ? config : "(null)";
    configured  = true;
    return 0;
}

static int amci_test_load()
{
    loaded      = true;
    description = string_state();
    return 0;
}

static const char *amci_test_description()
{
    return loaded ? description.c_str() : "C++ test module, description asked before module_load";
}

BEGIN_EXPORTS("amci_test_cpp", amci_test_load, AMCI_NO_MODULEDESTROY)

BEGIN_CODECS
END_CODECS

BEGIN_PAYLOADS
END_PAYLOADS

BEGIN_FILE_FORMATS
END_FILE_FORMATS

END_EXPORTS

AMCI_CONFIGURE(amci_test_configure)
AMCI_DESCRIPTION(amci_test_description)

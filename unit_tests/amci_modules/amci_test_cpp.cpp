/* test codec module, C++: version (MODULE_VERSION) and a description that tells whether
   module_load ran before it was asked for */
#include "amci/amci.h"

static bool loaded = false;

static int amci_test_load()
{
    loaded = true;
    return 0;
}

static const char *amci_test_description()
{
    return loaded ? "C++ test module, loaded" : "C++ test module, description asked before module_load";
}

BEGIN_EXPORTS("amci_test_cpp", amci_test_load, AMCI_NO_MODULEDESTROY)

BEGIN_CODECS
END_CODECS

BEGIN_PAYLOADS
END_PAYLOADS

BEGIN_FILE_FORMATS
END_FILE_FORMATS

END_EXPORTS

AMCI_DESCRIPTION(amci_test_description)

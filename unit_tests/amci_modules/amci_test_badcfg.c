/* test codec module, C, configured (AMCI_CONFIGURE): rejects a configuration that contains
   "invalid", which must fail its loading; describes the configuration it accepted */
#include "amci/amci.h"

#include <stdio.h>
#include <string.h>

static char description[128];

static int amci_test_configure(const char *config)
{
    if (strstr(config, "invalid"))
        return -1;
    snprintf(description, sizeof(description), "C test module, configured with '%s'", config);
    return 0;
}

static const char *amci_test_description(void)
{
    return description;
}

BEGIN_EXPORTS("amci_test_badcfg", AMCI_NO_MODULEINIT, AMCI_NO_MODULEDESTROY)

BEGIN_CODECS
END_CODECS

BEGIN_PAYLOADS
END_PAYLOADS

BEGIN_FILE_FORMATS
END_FILE_FORMATS

END_EXPORTS

AMCI_CONFIGURE(amci_test_configure)
AMCI_DESCRIPTION(amci_test_description)

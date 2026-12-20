/* test codec module as built before amci_version and amci_description: amci_exports only (what
   BEGIN_EXPORTS ... END_EXPORTS expanded to then) */
#include "amci/amci.h"

struct amci_exports_t amci_exports = { "amci_test_old", AMCI_NO_MODULEINIT, AMCI_NO_MODULEDESTROY,

                                       BEGIN_CODECS END_CODECS

                                           BEGIN_PAYLOADS END_PAYLOADS

                                               BEGIN_FILE_FORMATS END_FILE_FORMATS

                                       END_EXPORTS

/*
 * class uses parts of code from project:
 * http://www.asterisk.org/downloads/libss7
 */

#ifndef __ISUPparser__
#define __ISUPparser__

#include "AmArg.h"
#include "AmMimeBody.h"

#define ISUP_MAX_NUM 64
/* From GR-317 for the generic name filed: 15 + 1 */
#define ISUP_MAX_NAME 16

/**
 * \brief The ISUP parser class.
 */
class AmISUP {
    string raw; // payload as received, for raw_dump()

    enum isup_parm_type { PARM_TYPE_FIXED = 1, PARM_TYPE_VARIABLE, PARM_TYPE_OPTIONAL };

    int parse_mime(const AmMimeBody *body);
    int parse_payload(const unsigned char *buf, size_t len);
    int parse_param(int parm, const unsigned char *parmbuf, size_t parmlen, isup_parm_type parmtype);

  public:
    AmISUP()                               = default;
    AmISUP(const AmISUP &other)            = default;
    AmISUP &operator=(const AmISUP &other) = default;

    /**
     * Parse the ISUP message passed in buffer
     * @return !=0 if error encountered.
     */
    int  parse(const AmMimeBody *body);
    bool operator==(const AmISUP &other) const;
    void clear();
    void raw_dump() const;
    void dump() const;
    void getInfo(AmArg &ret) const;

    /**
     * @brief validate
     * @return true if supported, false otherwise
     */
    bool validate();

    /* SS7 types */
    enum isup_proto_type { SS7_ITU = 0, SS7_ANSI, SS7_UNKNOWN };
    isup_proto_type proto_type = SS7_UNKNOWN;
    string          version;
    string          base_version;

    // parsed ISUP fields
    unsigned char  message_type = 0;
    string         called_party_num;
    unsigned char  called_nai = 0;
    string         calling_party_num;
    bool           calling_party_num_finite = false;
    unsigned char  calling_party_cat        = 0;
    unsigned char  calling_nai              = 0;
    unsigned char  presentation_ind         = 0;
    unsigned char  screening_ind            = 0;
    string         charge_number;
    unsigned char  charge_nai       = 0;
    unsigned char  charge_num_plan  = 0;
    unsigned char  gen_add_num_plan = 0;
    unsigned char  gen_add_nai      = 0;
    string         gen_add_number;
    unsigned char  gen_add_pres_ind = 0;
    unsigned char  gen_add_type     = 0;
    string         gen_dig_number;
    unsigned char  gen_dig_type   = 0;
    unsigned char  gen_dig_scheme = 0;
    string         jip_number;
    unsigned char  lspi_type    = 0;
    unsigned char  lspi_scheme  = 0;
    unsigned char  lspi_context = 0;
    unsigned char  lspi_spare   = 0;
    string         lspi_ident;
    int            oli_ani2       = 0;
    unsigned int   call_ref_ident = 0;
    unsigned int   call_ref_pc    = 0;
    string         orig_called_num;
    unsigned char  orig_called_nai           = 0;
    unsigned char  orig_called_pres_ind      = 0;
    unsigned char  orig_called_screening_ind = 0;
    string         redirecting_num;
    unsigned char  redirecting_num_nai              = 0;
    unsigned char  redirecting_num_presentation_ind = 0;
    unsigned char  redirecting_num_screening_ind    = 0;
    unsigned char  generic_name_typeofname          = 0;
    unsigned char  generic_name_avail               = 0;
    unsigned char  generic_name_presentation        = 0;
    string         generic_name;
    int            range                   = 0;
    unsigned char  status[255]             = {};
    int            transcap                = 0;
    int            l1prot                  = 0;
    int            cause                   = 0;
    int            causecode               = 0;
    int            causeloc                = 0;
    int            cot_check_passed        = 0;
    int            cot_check_required      = 0;
    int            cicgroupsupervisiontype = 0;
    unsigned char  event_info              = 0;
    unsigned short cic                     = 0;
    unsigned char  sls                     = 0;
    /* set DPC according to CIC's DPC, not linkset */
    unsigned int dpc = 0;
    /* Backward Call Indicator variables */
    unsigned char  called_party_status_ind = 0;
    unsigned short propagation_delay       = 0;
};

#endif

// Local Variables:
// mode:C++
// End:

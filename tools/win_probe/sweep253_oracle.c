/*
 * sweep253_oracle.c - suite "q1440ldap4": questions 303, 304 and 327, wldap32.
 *   ldap_d  LDAP_OPT_HOST_NAME set after the connection was lost, or before there was any; and a list of two servers of which the first one
 *           does not listen at first: which server gets the password again after a loss.
 *           A second loss of the connection, and a loss that a call hears.
 * Cases: ldap_cases.inc. Servers, client and rows: sweep226_oracle.c. Frame and output: see q1440.h.
 */
#define Q226_PART
#include "sweep226_oracle.c"
static const Group groups[] = { { "ldap_d", grp_z, 3, 0, 60000 } };
int main(int argc, char **argv) { (void)main_150; (void)grp_env; if (argc == 3 && !strcmp(argv[1], "ldapcase")) return z_case(atoi(argv[2])); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440ldap4"); }

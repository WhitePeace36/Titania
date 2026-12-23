#pragma once
#include <stdint.h>
/* The token the calling thread impersonates, as the key of a cache: a number that no other token of this process has or had,
 * and a new one after every change of the token (integrity level, privileges, owner, group, default DACL). 0: none. TokenId and
 * ModifiedId are no such key: a token of another process may have the same ones. Defined in src/security.cpp */
uint64_t tt_impersonation_serial(void);

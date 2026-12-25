#pragma once
#include <string>
#include <vector>
#include "titania.h"
#include "reg_list.h"

/* Direct internal registry reads for Titania runtime/services (CD-1 / SR-1).
 * Runs with system rights regardless of caller token, tt_reg_depth, or guest
 * hooks on public Reg* exports; ignores RegOverridePredefKey on predefined
 * roots; and skips synthesized built-in COM class keys (LOGIC-4). */
LONG tt_reg_internal_get_value(HANDLE root, const char16_t *sub, const char16_t *name,
                               DWORD flags, DWORD *type, void *data, DWORD *len);
bool tt_reg_internal_key_exists(HANDLE root, const char16_t *sub, DWORD sam = 0);
LONG tt_reg_internal_list_keys(HANDLE root, const char16_t *sub, DWORD sam, std::vector<std::u16string> &names);
LONG tt_reg_internal_list_values(HANDLE root, const char16_t *sub, DWORD sam, std::vector<tt_reg_item> &items);

/* Built-in COM class and ProgID metadata for the lazy in-memory Software\Classes
 * layer (LOGIC-4-PLAN; implemented in src/com_runtime.cpp, consumed by src/registry.cpp). */
struct tt_com_builtin_reg_class {
    char clsid[40];               /* "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" */
    const char *name;
    const char *dll;              /* e.g. "msxml6.dll", nullptr if local-server-only */
    const char *local_server;     /* e.g. "C:\\windows\\system32\\msiexec.exe /V", nullptr if inproc-only */
    const char *threading_model;  /* "Apartment" or "Both", nullptr if no InprocServer32 */
    const char *progid;           /* versioned/most-specific ProgID if any */
    const char *ver_indep_progid; /* version-independent ProgID if any */
};
struct tt_com_builtin_reg_progid {
    const char *progid;
    char clsid[40];               /* "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" */
    const char *curver;           /* versioned ProgID if this is version-independent */
};
void tt_com_builtin_reg_entries(std::vector<tt_com_builtin_reg_class> &classes,
                                std::vector<tt_com_builtin_reg_progid> &progids);

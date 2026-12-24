/* Internal print spooler hooks shared between src/winspool.cpp and src/winspool_ext.cpp. */
#pragma once
#include "print.h"
#include "user.h"
#include "fingerprint.h"
#include <stdint.h>
#include <string>
#include <vector>

struct tt_systemtime {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
};
static_assert(sizeof(tt_systemtime) == 16, "SYSTEMTIME size");

struct tt_custom_form {
    tt_wstr name;
    DWORD flags = 0; /* 0 = FORM_USER, 1 = FORM_BUILTIN, 2 = FORM_PRINTER */
    int w = 0, h = 0; /* 1/1000 mm */
    RECT area = {};
};

struct tt_job_record {
    DWORD id = 0;
    tt_wstr printer;
    tt_wstr machine;
    tt_wstr user;
    tt_wstr document;
    tt_wstr datatype;
    tt_wstr print_processor;
    tt_wstr parameters;
    tt_wstr driver;
    tt_wstr status_str;
    DWORD status = 0;
    DWORD priority = 1;
    DWORD position = 1;
    DWORD total_pages = 0;
    DWORD pages_printed = 0;
    DWORD size = 0;
    tt_devmodew dm = {};
    tt_systemtime submitted = {};
    std::string spool_path;
};

/* Hooks implemented in src/winspool_ext.cpp, called by src/winspool.cpp */
std::vector<tt_printer_desc> tt_ext_dynamic_printers(void);
void tt_ext_apply_printer_overrides(tt_printer_desc &d);
bool tt_ext_is_printer_deleted(const WCHAR *name);
bool tt_ext_default_devmode(const tt_wstr &name, tt_devmodew *out);
std::vector<tt_custom_form> tt_ext_custom_forms(void);
bool tt_ext_find_custom_form(const WCHAR *name, tt_custom_form *out);
void tt_ext_job_register(const tt_job_record &rec);
void tt_ext_job_update_size(DWORD job_id, DWORD add_bytes);
void tt_ext_job_update_pages(DWORD job_id, DWORD delta_pages);
void tt_ext_job_remove(DWORD job_id);
void tt_ext_notify_printer_change(const WCHAR *printer, DWORD change_bits);

/* Hooks implemented in src/winspool.cpp, called by src/winspool_ext.cpp */
bool tt_ws_is_valid_handle(HANDLE hp, bool *is_server, tt_printer_desc *out_desc, tt_devmodew *out_dm);
bool tt_ws_open_printer_handle(const tt_printer_desc &desc, const tt_devmodew *dm, HANDLE *out);
bool tt_ws_reset_handle(HANDLE hp, const void *devmode, bool wide);
bool tt_ws_update_handle_desc(HANDLE hp, const tt_printer_desc &desc, const tt_devmodew *dm);
bool tt_ws_abort_handle_job(HANDLE hp);
bool tt_ws_read_handle(HANDLE hp, void *buf, DWORD cb, DWORD *read_out);
bool tt_ws_seek_handle(HANDLE hp, int64_t dist, int64_t *new_pos, DWORD method);
bool tt_ws_get_spool_path(HANDLE hp, std::string *path_out, DWORD *job_id_out);
LONG tt_ws_document_properties(HWND owner, HANDLE hp, const WCHAR *device, void *out, const void *in, DWORD mode, bool wide);
int tt_ws_device_caps_a(LPCSTR device, LPCSTR port, WORD cap, LPSTR out, const void *dm);
tt_wstr tt_ws_ask_output_file(const tt_wstr &title);
const char16_t *tt_ws_validate_env(const WCHAR *env, bool allow_all);
void tt_ws_default_devmode(const tt_printer_desc &p, tt_devmodew *dm);
bool tt_ws_same_name(const tt_wstr &a, const WCHAR *b);
tt_wstr tt_ws_from_acp(const char *s);
std::string tt_ws_to_acp(const tt_wstr &s);
tt_wstr tt_ws_from_u8(const char *s);
std::string tt_ws_to_u8(const tt_wstr &s);
bool tt_ws_is_builtin_form(const WCHAR *name);

/* Shared DRIVER_INFO_1..8 ABI structs and packer (used by winspool.cpp & winspool_ext.cpp) */
struct tt_driver_entry {
    DWORD version = 3;
    tt_wstr name;
    tt_wstr env;
    tt_wstr driver_path;
    tt_wstr data_file;
    tt_wstr config_file;
    tt_wstr help_file;
    tt_wstr monitor_name;
    tt_wstr default_datatype;
    tt_wstr mfg;
    tt_wstr provider;
    tt_wstr print_processor;
    bool builtin = false;
};
struct tt_driver_info_1 { void *pName; };
struct tt_driver_info_2 { DWORD cVersion; void *pName, *pEnvironment, *pDriverPath, *pDataFile, *pConfigFile; };
struct tt_driver_info_3 { DWORD cVersion; void *pName, *pEnvironment, *pDriverPath, *pDataFile, *pConfigFile,
                          *pHelpFile, *pDependentFiles, *pMonitorName, *pDefaultDataType; };
struct tt_driver_info_4 { DWORD cVersion; void *pName, *pEnvironment, *pDriverPath, *pDataFile, *pConfigFile,
                          *pHelpFile, *pDependentFiles, *pMonitorName, *pDefaultDataType, *pszzPreviousNames; };
struct tt_driver_info_5 { DWORD cVersion; void *pName, *pEnvironment, *pDriverPath, *pDataFile, *pConfigFile;
                          DWORD dwDriverAttributes, dwConfigVersion, dwDriverVersion; };
struct tt_driver_info_6 { DWORD cVersion; void *pName, *pEnvironment, *pDriverPath, *pDataFile, *pConfigFile,
                          *pHelpFile, *pDependentFiles, *pMonitorName, *pDefaultDataType, *pszzPreviousNames;
                          DWORD ftLow, ftHigh; alignas(8) uint64_t dwlDriverVersion;
                          void *pszMfgName, *pszOEMUrl, *pszHardwareID, *pszProvider; };
struct tt_driver_info_8 { DWORD cVersion; void *pName, *pEnvironment, *pDriverPath, *pDataFile, *pConfigFile,
                          *pHelpFile, *pDependentFiles, *pMonitorName, *pDefaultDataType, *pszzPreviousNames;
                          DWORD ftLow, ftHigh; alignas(8) uint64_t dwlDriverVersion;
                          void *pszMfgName, *pszOEMUrl, *pszHardwareID, *pszProvider;
                          void *pszPrintProcessor, *pszVendorSetup, *pszzColorProfiles, *pszInfPath;
                          DWORD dwPrinterDriverAttributes; void *pszzCoreDriverDependencies;
                          DWORD minFtLow, minFtHigh; alignas(8) uint64_t dwlMinInboxDriverVerVersion; };
static_assert(sizeof(tt_driver_info_1) == (TT_64 ? 8 : 4), "DRIVER_INFO_1 size");
static_assert(sizeof(tt_driver_info_2) == (TT_64 ? 48 : 24), "DRIVER_INFO_2 size");
static_assert(sizeof(tt_driver_info_3) == (TT_64 ? 80 : 40), "DRIVER_INFO_3 size");
static_assert(sizeof(tt_driver_info_4) == (TT_64 ? 88 : 44), "DRIVER_INFO_4 size");
static_assert(sizeof(tt_driver_info_5) == (TT_64 ? 64 : 36), "DRIVER_INFO_5 size");
static_assert(sizeof(tt_driver_info_6) == (TT_64 ? 136 : 80) && offsetof(tt_driver_info_6, dwlDriverVersion) == (TT_64 ? 96 : 56), "DRIVER_INFO_6 ABI");
static_assert(sizeof(tt_driver_info_8) == (TT_64 ? 200 : 120) && offsetof(tt_driver_info_8, dwlMinInboxDriverVerVersion) == (TT_64 ? 192 : 112), "DRIVER_INFO_8 ABI");

static inline size_t tt_driver_info_size(DWORD level)
{
    switch (level) {
    case 1: return sizeof(tt_driver_info_1); case 2: return sizeof(tt_driver_info_2); case 3: return sizeof(tt_driver_info_3);
    case 4: return sizeof(tt_driver_info_4); case 5: return sizeof(tt_driver_info_5); case 6: return sizeof(tt_driver_info_6);
    case 8: return sizeof(tt_driver_info_8);
    }
    return 0;
}

template <typename Packer>
static inline void tt_pack_driver_info(Packer &pk, uint8_t *at, DWORD level, const tt_driver_entry &d, const tt_wstr &env)
{
    bool w = pk.fits();
    /* 2006-06-21 00:00:00 UTC (Windows inbox driver timestamp) and current Windows build version */
    constexpr DWORD DRV_DATE_LO = 0x3D62B800u, DRV_DATE_HI = 0x01C694C5u;
    constexpr uint64_t DRV_VER = ((uint64_t)TT_WIN_MAJOR << 48) | ((uint64_t)TT_WIN_MINOR << 32) | ((uint64_t)TT_WIN_BUILD << 16) | 1ull;
    auto def_str = [](const tt_wstr &s, const char16_t *fb) -> tt_wstr { return s.empty() ? tt_wstr((const WCHAR *)fb) : s; };
    switch (level) {
    case 1: {
        tt_driver_info_1 i = {}; i.pName = pk.str(d.name);
        if (w && pk.fits()) memcpy(at, &i, sizeof i);
        break;
    }
    case 2: {
        tt_driver_info_2 i = {}; i.cVersion = d.version;
        i.pName = pk.str(d.name); i.pEnvironment = pk.str(env);
        i.pDriverPath = pk.str(d.driver_path); i.pDataFile = pk.str(d.data_file); i.pConfigFile = pk.str(d.config_file);
        if (w && pk.fits()) memcpy(at, &i, sizeof i);
        break;
    }
    case 3: {
        tt_driver_info_3 i = {}; i.cVersion = d.version;
        i.pName = pk.str(d.name); i.pEnvironment = pk.str(env);
        i.pDriverPath = pk.str(d.driver_path); i.pDataFile = pk.str(d.data_file); i.pConfigFile = pk.str(d.config_file);
        i.pHelpFile = pk.str(d.help_file); i.pMonitorName = pk.str_opt(d.monitor_name);
        i.pDefaultDataType = pk.str(def_str(d.default_datatype, u"RAW"));
        if (w && pk.fits()) memcpy(at, &i, sizeof i);
        break;
    }
    case 4: {
        tt_driver_info_4 i = {}; i.cVersion = d.version;
        i.pName = pk.str(d.name); i.pEnvironment = pk.str(env);
        i.pDriverPath = pk.str(d.driver_path); i.pDataFile = pk.str(d.data_file); i.pConfigFile = pk.str(d.config_file);
        i.pHelpFile = pk.str(d.help_file); i.pMonitorName = pk.str_opt(d.monitor_name);
        i.pDefaultDataType = pk.str(def_str(d.default_datatype, u"RAW"));
        if (w && pk.fits()) memcpy(at, &i, sizeof i);
        break;
    }
    case 5: {
        tt_driver_info_5 i = {}; i.cVersion = d.version;
        i.pName = pk.str(d.name); i.pEnvironment = pk.str(env);
        i.pDriverPath = pk.str(d.driver_path); i.pDataFile = pk.str(d.data_file); i.pConfigFile = pk.str(d.config_file);
        i.dwConfigVersion = d.version; i.dwDriverVersion = d.version;
        if (w && pk.fits()) memcpy(at, &i, sizeof i);
        break;
    }
    case 6: {
        tt_driver_info_6 i = {}; i.cVersion = d.version;
        i.pName = pk.str(d.name); i.pEnvironment = pk.str(env);
        i.pDriverPath = pk.str(d.driver_path); i.pDataFile = pk.str(d.data_file); i.pConfigFile = pk.str(d.config_file);
        i.pHelpFile = pk.str(d.help_file); i.pDefaultDataType = pk.str(def_str(d.default_datatype, u"RAW"));
        i.ftLow = DRV_DATE_LO; i.ftHigh = DRV_DATE_HI; i.dwlDriverVersion = DRV_VER;
        i.pszMfgName = pk.str(def_str(d.mfg, u"Microsoft"));
        i.pszProvider = pk.str(def_str(d.provider, u"Microsoft"));
        if (w && pk.fits()) memcpy(at, &i, sizeof i);
        break;
    }
    case 8: {
        tt_driver_info_8 i = {}; i.cVersion = d.version;
        i.pName = pk.str(d.name); i.pEnvironment = pk.str(env);
        i.pDriverPath = pk.str(d.driver_path); i.pDataFile = pk.str(d.data_file); i.pConfigFile = pk.str(d.config_file);
        i.pHelpFile = pk.str(d.help_file); i.pDefaultDataType = pk.str(def_str(d.default_datatype, u"RAW"));
        i.ftLow = DRV_DATE_LO; i.ftHigh = DRV_DATE_HI; i.dwlDriverVersion = DRV_VER;
        i.pszMfgName = pk.str(def_str(d.mfg, u"Microsoft"));
        i.pszProvider = pk.str(def_str(d.provider, u"Microsoft"));
        i.pszPrintProcessor = pk.str(def_str(d.print_processor, u"winprint"));
        if (w && pk.fits()) memcpy(at, &i, sizeof i);
        break;
    }
    }
}

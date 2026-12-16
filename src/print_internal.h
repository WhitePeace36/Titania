/* Internal print spooler hooks shared between src/winspool.cpp and src/winspool_ext.cpp. */
#pragma once
#include "print.h"
#include "user.h"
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

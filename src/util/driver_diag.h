#pragma once
/*
 * Shared Ring-0 kernel driver boundary validation & deduplicated diagnostic logging.
 * Implemented in src/services.cpp; shared by SCM StartService and ntdll NtLoadDriver/NtUnloadDriver.
 */
#include "titania.h"
#include <string>

/* Extract the clean driver filename (e.g. "vgk.sys") from a driver ImagePath or service name. */
static inline std::string tt_driver_basename(const std::string &image_path, const std::string &service_name)
{
    size_t a = 0, b = image_path.size();
    while (a < b && (image_path[a] == ' ' || image_path[a] == '\t' || image_path[a] == '"')) a++;
    while (b > a && (image_path[b - 1] == ' ' || image_path[b - 1] == '\t' || image_path[b - 1] == '"' ||
                     image_path[b - 1] == '\\' || image_path[b - 1] == '/')) b--;
    std::string s = image_path.substr(a, b - a);
    size_t sep = s.find_last_of("\\/");
    if (sep != std::string::npos) s = s.substr(sep + 1);
    while (!s.empty() && (s.back() == '.' || s.back() == ' ')) s.pop_back();
    if (!s.empty()) return s;
    std::string fb = service_name;
    while (!fb.empty() && (fb.back() == '.' || fb.back() == ' ')) fb.pop_back();
    if (!fb.empty()) {
        if (fb.find_last_of('.') != std::string::npos) return fb;
        return fb + ".sys";
    }
    return "unknown.sys";
}

/* Resolve a driver ImagePath and validate that it is a native x64 PE32+ image on disk.
 * Returns 0 if valid x64 PE32+ image (caller should block at Ring-0 boundary), else a Win32 error
 * (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_ACCESS_DENIED, or ERROR_BAD_EXE_FORMAT). */
DWORD tt_validate_driver_image(const std::string &image_path);

/* True if service_name matches a built-in running virtual Windows driver (AFD, Null, KsecDD, etc.). */
bool tt_is_builtin_running_driver(const std::string &service_name);

/* Emit a single per-process deduplicated diagnostic line:
 *   "unsupported kernel driver requested: <name>.sys\n" */
void tt_log_unsupported_driver(const std::string &image_path, const std::string &service_name);

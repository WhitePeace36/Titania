/* The verb of WinHttpOpenRequest and HttpOpenRequest */
#pragma once
#include "ascii.h"
#include <string>

/* Windows 11 cuts blanks and tabs off both ends and refuses (false: ERROR_INVALID_PARAMETER) a blank, CR or LF inside or at an end and
 * a character outside ASCII; WinHTTP a colon too, WinINet sends it. WinHTTP writes "get" as GET (run20 sweep317 q1440.verbs.*). Not recorded: a tab inside,
 * other verbs in small letters; they go out as they are. */
static inline bool tt_http_verb(std::string &v, bool winhttp)
{
    size_t a = v.find_first_not_of(" \t"), b = v.find_last_not_of(" \t");
    v = a == std::string::npos ? "" : v.substr(a, b - a + 1);
    for (unsigned char c : v) if (c == ' ' || c == '\r' || c == '\n' || c >= 0x80 || (winhttp && c == ':')) return false;
    if (v.empty() || (winhttp && !tt_ascii_strcasecmp(v.c_str(), "get"))) v = "GET";
    return true;
}

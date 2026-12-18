/* HTTP URL / header / date / cookie / FTP LIST parsers (src/wininet.cpp + src/http.cpp):
 * InternetCrackUrlW/A, tt_crack_url (WinINet & WinHTTP modes), InternetCreateUrlW/A,
 * InternetCanonicalizeUrlW/A, InternetCombineUrlW/A, InternetTimeToSystemTimeA/W,
 * tt_http_parse_date, tt_http_add_headers, tt_http_escape_path, and ftp_parse_list_line. */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "wininet.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t sel = in.byte();
    if (in.n > 8192) in.n = 8192;

    std::string sa((const char *)in.p, in.n);
    std::vector<WCHAR> sw(in.n + 1);
    for (size_t i = 0; i < in.n; i++) sw[i] = (WCHAR)in.p[i];
    sw[in.n] = 0;

    static const DWORD crack_flags[] = { 0, 0x10000000u /* ICU_DECODE */, 0x80000000u /* ICU_ESCAPE */ };
    DWORD cf = crack_flags[sel % 3];

    /* 1. InternetCrackUrlA / W (both zero-copy and caller-buffer modes) + InternetCreateUrlA / W */
    {
        char sch[64], host[128], user[64], pass[64], path[256], extra[128];
        url_components<char> uca{};
        uca.dwStructSize = sizeof uca;
        if (sel & 4) {
            uca.lpszScheme = sch; uca.dwSchemeLength = sizeof sch;
            uca.lpszHostName = host; uca.dwHostNameLength = sizeof host;
            uca.lpszUserName = user; uca.dwUserNameLength = sizeof user;
            uca.lpszPassword = pass; uca.dwPasswordLength = sizeof pass;
            uca.lpszUrlPath = path; uca.dwUrlPathLength = sizeof path;
            uca.lpszExtraInfo = extra; uca.dwExtraInfoLength = sizeof extra;
        } else {
            uca.dwSchemeLength = 1; uca.dwHostNameLength = 1; uca.dwUserNameLength = 1;
            uca.dwPasswordLength = 1; uca.dwUrlPathLength = 1; uca.dwExtraInfoLength = 1;
        }
        if (tt_InternetCrackUrlA(sa.c_str(), (sel & 8) ? (DWORD)sa.size() : 0, cf, &uca)) {
            char out[512]; DWORD olen = sizeof out;
            tt_InternetCreateUrlA(&uca, (sel & 16) ? 0x80000000u : 0, out, &olen);
        }
    }
    {
        WCHAR sch[64], host[128], user[64], pass[64], path[256], extra[128];
        tt_url_components<WCHAR> ucw{};
        ucw.dwStructSize = sizeof ucw;
        if (sel & 4) {
            ucw.lpszScheme = sch; ucw.dwSchemeLength = 64;
            ucw.lpszHostName = host; ucw.dwHostNameLength = 128;
            ucw.lpszUserName = user; ucw.dwUserNameLength = 64;
            ucw.lpszPassword = pass; ucw.dwPasswordLength = 64;
            ucw.lpszUrlPath = path; ucw.dwUrlPathLength = 256;
            ucw.lpszExtraInfo = extra; ucw.dwExtraInfoLength = 128;
        } else {
            ucw.dwSchemeLength = 1; ucw.dwHostNameLength = 1; ucw.dwUserNameLength = 1;
            ucw.dwPasswordLength = 1; ucw.dwUrlPathLength = 1; ucw.dwExtraInfoLength = 1;
        }
        /* WinHTTP mode */
        tt_crack_url(sw.data(), (sel & 8) ? (DWORD)in.n : 0, cf, &ucw, true);
        /* WinINet mode */
        url_components<WCHAR> ucw2{};
        ucw2.dwStructSize = sizeof ucw2;
        ucw2.lpszScheme = sch; ucw2.dwSchemeLength = 64;
        ucw2.lpszHostName = host; ucw2.dwHostNameLength = 128;
        ucw2.lpszUrlPath = path; ucw2.dwUrlPathLength = 256;
        ucw2.lpszExtraInfo = extra; ucw2.dwExtraInfoLength = 128;
        if (tt_InternetCrackUrlW(sw.data(), (sel & 8) ? (DWORD)in.n : 0, cf, &ucw2)) {
            WCHAR out[512]; DWORD olen = 512;
            tt_InternetCreateUrlW(&ucw2, (sel & 16) ? 0x80000000u : 0, out, &olen);
        }
    }

    /* 2. InternetCanonicalizeUrlA/W & InternetCombineUrlA/W */
    {
        DWORD cflags = ((sel & 1) ? 0x04000000u : 0) | ((sel & 2) ? 0x08000000u : 0) |
                       ((sel & 4) ? 0x10000000u : 0) | ((sel & 8) ? 0x02000000u : 0) |
                       ((sel & 16) ? 0x20000000u : 0);
        char outa[512]; DWORD la = sizeof outa;
        tt_InternetCanonicalizeUrlA(sa.c_str(), outa, &la, cflags);
        WCHAR outw[512]; DWORD lw = 512;
        tt_InternetCanonicalizeUrlW(sw.data(), outw, &lw, cflags);

        size_t split = sa.find('\0');
        if (split == std::string::npos) split = sa.size() / 2;
        std::string base = sa.substr(0, split);
        std::string rel = split < sa.size() ? sa.substr(split) : std::string();
        la = sizeof outa;
        tt_InternetCombineUrlA(base.c_str(), rel.c_str(), outa, &la, cflags);
        std::vector<WCHAR> wbase(base.size() + 1), wrel(rel.size() + 1);
        for (size_t i = 0; i < base.size(); i++) wbase[i] = (WCHAR)(uint8_t)base[i];
        for (size_t i = 0; i < rel.size(); i++) wrel[i] = (WCHAR)(uint8_t)rel[i];
        lw = 512;
        tt_InternetCombineUrlW(wbase.data(), wrel.data(), outw, &lw, cflags);
    }

    /* 3. HTTP header parser, date parser, path escaping, FTP LIST parser */
    {
        std::vector<std::pair<std::string, std::string>> hdrs;
        tt_http_add_headers(hdrs, sa, 0x20000000u /* HTTP_ADDREQ_FLAG_ADD */, (sel & 1) != 0);
        tt_http_add_headers(hdrs, sa, 0x80000000u /* HTTP_ADDREQ_FLAG_REPLACE */, (sel & 2) != 0);

        tt_systemtime st{};
        tt_http_parse_date(sa.c_str(), &st);
        tt_http_parse_time_api(sa.c_str(), &st);
        tt_InternetTimeToSystemTimeA(sa.c_str(), &st, 0);
        tt_InternetTimeToSystemTimeW(sw.data(), &st, 0);

        auto esc = tt_http_escape_path(sa);
        (void)esc;

        std::vector<FtpFindItem> items;
        ftp_parse_list_line(sa, items);
    }

    return 0;
}

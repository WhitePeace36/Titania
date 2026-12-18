/* WinHTTP PAC JavaScript evaluator, proxy-spec parser, and URL/time APIs (src/winhttp.cpp). */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "winhttp.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t sel = in.byte();
    if (in.n > 16384) in.n = 16384;
    std::string s((const char *)in.p, in.n);

    /* 1. PAC script parser & evaluator */
    {
        std::string out;
        eval_pac_script(s, "https://sub.example.com:8443/a/b?q=1", "sub.example.com", out);
    }

    /* 2. Proxy list specification parser */
    {
        std::string host;
        WORD port = 0;
        int scheme = 0;
        parse_proxy_spec(s, (sel & 1) != 0, host, port, scheme);
    }

    /* 3. WinHttpCrackUrl / WinHttpCreateUrl / WinHttpTimeToSystemTime */
    {
        std::vector<WCHAR> w(in.n + 1);
        for (size_t i = 0; i < in.n; i++) w[i] = (WCHAR)in.p[i];
        w[in.n] = 0;

        WCHAR sch[64], host[128], user[64], pass[64], path[256], extra[128];
        tt_url_components<WCHAR> uc{};
        uc.dwStructSize = sizeof uc;
        uc.lpszScheme = sch; uc.dwSchemeLength = 64;
        uc.lpszHostName = host; uc.dwHostNameLength = 128;
        uc.lpszUserName = user; uc.dwUserNameLength = 64;
        uc.lpszPassword = pass; uc.dwPasswordLength = 64;
        uc.lpszUrlPath = path; uc.dwUrlPathLength = 256;
        uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = 128;

        DWORD cflags = (sel & 2) ? 0x80000000u : ((sel & 4) ? 0x10000000u : 0);
        if (tt_WinHttpCrackUrl(w.data(), (sel & 8) ? (DWORD)in.n : 0, cflags, &uc)) {
            WCHAR out[512]; DWORD olen = 512;
            tt_WinHttpCreateUrl(&uc, (sel & 16) ? 0x80000000u : ((sel & 32) ? 0x4000u : 0), out, &olen);
        }

        tt_systemtime st{};
        if (tt_WinHttpTimeToSystemTime(w.data(), &st)) {
            WCHAR out_t[64];
            tt_WinHttpTimeFromSystemTime(&st, out_t);
        }
    }

    return 0;
}

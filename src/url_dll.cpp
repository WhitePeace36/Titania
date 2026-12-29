/*
 * Builtin url.dll (Internet Shortcut Shell Extension, Topic 443):
 *   - InetIsOffline
 *   - AddMIMEFileTypesPS
 *   - FileProtocolHandler / FileProtocolHandlerA
 *   - OpenURL / OpenURLA
 *   - TelnetProtocolHandler / TelnetProtocolHandlerA
 *   - TranslateURLA / TranslateURLW
 */
#include "titania.h"
#include "com.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <vector>

namespace {

#define URL_API(dll, name, ret, ...) TT_BUILTIN_FN(dll, name, ret __VA_OPT__(,) __VA_ARGS__)

constexpr DWORD TRANSLATEURL_FL_GUESS_PROTOCOL_       = 0x0001u;
constexpr DWORD TRANSLATEURL_FL_USE_DEFAULT_PROTOCOL_ = 0x0002u;
constexpr DWORD URL_APPLY_DEFAULT_                    = 0x00000001u;
constexpr DWORD URL_APPLY_GUESSSCHEME_                = 0x00000002u;
constexpr DWORD URL_APPLY_GUESSFILE_                  = 0x00000004u;
constexpr HRESULT URL_E_INVALID_SYNTAX_               = (HRESULT)0x80041001;

template <class C> bool has_valid_scheme(const C *u)
{
    size_t n = 0;
    while ((u[n] >= 'a' && u[n] <= 'z') || (u[n] >= 'A' && u[n] <= 'Z') ||
           (u[n] >= '0' && u[n] <= '9') || u[n] == '+' || u[n] == '-' || u[n] == '.')
        n++;
    return n >= 2 && u[n] == ':';
}

bool read_guest_astr(const char *s, size_t max_chars, std::string &out)
{
    return tt_read_guest_astr(s, out, max_chars);
}

bool read_guest_wstr(const WCHAR *s, size_t max_chars, std::basic_string<WCHAR> &out)
{
    std::u16string tmp;
    if (!tt_read_guest_wstr(s, tmp, max_chars)) { out.clear(); return false; }
    out.assign(reinterpret_cast<const WCHAR *>(tmp.data()), tmp.size());
    return true;
}

std::string trim_quotes_a(const std::string &in)
{
    size_t a = 0, b = in.size();
    while (a < b && (in[a] == ' ' || in[a] == '\t')) a++;
    while (b > a && (in[b - 1] == ' ' || in[b - 1] == '\t')) b--;
    if (b - a >= 2 && in[a] == '"' && in[b - 1] == '"') { a++; b--; }
    return in.substr(a, b - a);
}

bool ends_with_ci(const std::string &s, const char *suffix)
{
    size_t slen = strlen(suffix);
    if (s.size() < slen) return false;
    size_t off = s.size() - slen;
    for (size_t i = 0; i < slen; i++) {
        char a = s[off + i], b = suffix[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != b) return false;
    }
    return true;
}

} // namespace

static WINAPI BOOL tt_InetIsOffline(DWORD dwFlags)
{
    (void)dwFlags;
    DWORD offline = 0, cb = sizeof(offline);
    auto rgv = URL_API("advapi32", RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    if (rgv && rgv((HANDLE)(ULONG_PTR)0x80000001u /* HKEY_CURRENT_USER */,
                   (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                   (const WCHAR *)u"GlobalUserOffline", 0x00000010u /* RRF_RT_REG_DWORD */,
                   nullptr, &offline, &cb) == 0)
        return offline != 0 ? TRUE : FALSE;
    return FALSE;
}

static WINAPI DWORD tt_AddMIMEFileTypesPS(void *unknown1, void *lppsh)
{
    (void)unknown1;
    if (!lppsh || !tt_mem_readable(lppsh, sizeof(DWORD)))
        return (DWORD)E_INVALIDARG;
    DWORD cb = 0;
    memcpy(&cb, lppsh, sizeof(cb));
    if (cb < sizeof(DWORD) || !tt_mem_readable(lppsh, cb))
        return (DWORD)E_INVALIDARG;
    return 0;
}

static WINAPI void tt_FileProtocolHandlerA(HWND hWnd, HINSTANCE /*hInst*/, const char *pszUrl, int nShowCmd)
{
    std::string url;
    if (!read_guest_astr(pszUrl, SIZE_MAX, url) || url.empty()) return;

    char sbo[2048];
    std::unique_ptr<char[]> heap;
    size_t cap = sizeof(sbo);
    char *buf = sbo;
    if (url.size() + 16 > cap) {
        cap = url.size() + 16;
        heap.reset(new (std::nothrow) char[cap]);
        if (heap) buf = heap.get();
        else cap = sizeof(sbo);
    }
    buf[0] = 0;
    DWORD cch = cap <= (size_t)UINT32_MAX ? (DWORD)cap : UINT32_MAX;
    auto pcfu = URL_API("shlwapi", PathCreateFromUrlA, HRESULT, const char *, char *, DWORD *, DWORD);
    const char *target = url.c_str();
    if (pcfu) {
        HRESULT hr = pcfu(url.c_str(), buf, &cch, 0);
        if (hr == E_POINTER && cch > 0 && cch < UINT32_MAX) {
            DWORD need = cch + 1;
            heap.reset(new (std::nothrow) char[need]);
            if (heap) {
                buf = heap.get();
                buf[0] = 0;
                cch = need;
                hr = pcfu(url.c_str(), buf, &cch, 0);
            }
        }
        if (hr == S_OK && buf[0]) target = buf;
    }

    auto shex = URL_API("shell32", ShellExecuteA, HINSTANCE, HWND, const char *, const char *, const char *, const char *, int);
    if (shex) shex(hWnd, nullptr, target, nullptr, nullptr, nShowCmd);
}

static WINAPI void tt_OpenURLA(HWND hWnd, HINSTANCE /*hInst*/, const char *pszCmdLine, int nShowCmd)
{
    std::string raw;
    if (!read_guest_astr(pszCmdLine, SIZE_MAX, raw) || raw.empty()) return;
    std::string target = trim_quotes_a(raw);
    if (target.empty()) return;

    /* If given a .url Internet Shortcut file, extract [InternetShortcut] URL=... */
    if (ends_with_ci(target, ".url")) {
        auto gpps = URL_API("kernel32", GetPrivateProfileStringA, DWORD, const char *, const char *, const char *, char *, DWORD, const char *);
        if (gpps) {
            char sbo[2048];
            std::unique_ptr<char[]> heap;
            size_t cap = sizeof(sbo);
            char *buf = sbo;
            for (;;) {
                buf[0] = 0;
                DWORD n = gpps("InternetShortcut", "URL", "", buf, (DWORD)cap, target.c_str());
                if (n < cap - 1 || cap >= (size_t)UINT32_MAX / 2) {
                    if (n > 0 && buf[0] && tt::try_str_reset_resize(target, n)) memcpy(&target[0], buf, n);
                    break;
                }
                size_t next_cap = cap * 2;
                std::unique_ptr<char[]> next(new (std::nothrow) char[next_cap]);
                if (!next) {
                    if (n > 0 && buf[0] && tt::try_str_reset_resize(target, n)) memcpy(&target[0], buf, n);
                    break;
                }
                heap = std::move(next);
                buf = heap.get();
                cap = next_cap;
            }
        }
    }

    auto shex = URL_API("shell32", ShellExecuteA, HINSTANCE, HWND, const char *, const char *, const char *, const char *, int);
    if (shex) shex(hWnd, "open", target.c_str(), nullptr, nullptr, nShowCmd);
}

static WINAPI HRESULT tt_TelnetProtocolHandlerA(HWND hWnd, char *lpStr)
{
    std::string raw;
    if (!read_guest_astr(lpStr, SIZE_MAX, raw) || raw.empty()) return E_INVALIDARG;

    std::string url = trim_quotes_a(raw);
    if (url.empty()) return E_INVALIDARG;
    /* Ensure telnet: scheme prefix */
    bool has_telnet = (url.size() >= 7 &&
        (url[0] == 't' || url[0] == 'T') && (url[1] == 'e' || url[1] == 'E') &&
        (url[2] == 'l' || url[2] == 'L') && (url[3] == 'n' || url[3] == 'N') &&
        (url[4] == 'e' || url[4] == 'E') && (url[5] == 't' || url[5] == 'T') &&
        url[6] == ':');
    std::string full = has_telnet ? url : (std::string("telnet://") + url);

    auto shex = URL_API("shell32", ShellExecuteA, HINSTANCE, HWND, const char *, const char *, const char *, const char *, int);
    if (!shex) return E_FAIL;
    uintptr_t res = (uintptr_t)shex(hWnd, "open", full.c_str(), nullptr, nullptr, 1 /* SW_SHOWNORMAL */);
    return res > 32 ? S_OK : E_FAIL;
}

static WINAPI HRESULT tt_TranslateURLA(const char *pcszURL, DWORD dwInFlags, char **ppszTranslatedURL)
{
    if (!ppszTranslatedURL || !tt_mem_writable(ppszTranslatedURL, sizeof(char *))) return E_POINTER;
    *ppszTranslatedURL = nullptr;
    std::string url;
    if (!read_guest_astr(pcszURL, SIZE_MAX, url) || url.empty()) return URL_E_INVALID_SYNTAX_;

    if (has_valid_scheme(url.c_str())) {
        if (url.size() >= SIZE_MAX) return E_OUTOFMEMORY;
        char *copy = (char *)tt_LocalAlloc(0 /* LMEM_FIXED */, url.size() + 1);
        if (!copy) return E_OUTOFMEMORY;
        memcpy(copy, url.c_str(), url.size() + 1);
        *ppszTranslatedURL = copy;
        return S_OK;
    }

    DWORD apply_flags = 0;
    if (dwInFlags & TRANSLATEURL_FL_GUESS_PROTOCOL_) apply_flags |= URL_APPLY_GUESSSCHEME_ | URL_APPLY_GUESSFILE_;
    if (dwInFlags & TRANSLATEURL_FL_USE_DEFAULT_PROTOCOL_) apply_flags |= URL_APPLY_DEFAULT_;
    if (!apply_flags) return URL_E_INVALID_SYNTAX_;

    if (url.size() > (size_t)UINT32_MAX - 64u) return E_OUTOFMEMORY;
    DWORD cch = (DWORD)(url.size() + 64u);
    std::unique_ptr<char[]> out_buf(new (std::nothrow) char[cch]());
    if (!out_buf) return E_OUTOFMEMORY;
    auto uas = URL_API("shlwapi", UrlApplySchemeA, HRESULT, const char *, char *, DWORD *, DWORD);
    if (!uas) return E_FAIL;
    HRESULT hr = uas(url.c_str(), out_buf.get(), &cch, apply_flags);
    if (hr == E_POINTER && cch > 0) {
        if (cch >= UINT32_MAX) return E_OUTOFMEMORY;
        DWORD need = cch + 1u;
        out_buf.reset(new (std::nothrow) char[need]());
        if (!out_buf) return E_OUTOFMEMORY;
        cch = need;
        hr = uas(url.c_str(), out_buf.get(), &cch, apply_flags);
    }
    if (hr == S_FALSE) return URL_E_INVALID_SYNTAX_;
    if (hr < 0) return hr;

    size_t len = strlen(out_buf.get());
    char *copy = (char *)tt_LocalAlloc(0 /* LMEM_FIXED */, len + 1);
    if (!copy) return E_OUTOFMEMORY;
    memcpy(copy, out_buf.get(), len + 1);
    *ppszTranslatedURL = copy;
    return S_OK;
}

static WINAPI HRESULT tt_TranslateURLW(const WCHAR *pcszURL, DWORD dwInFlags, WCHAR **ppszTranslatedURL)
{
    if (!ppszTranslatedURL || !tt_mem_writable(ppszTranslatedURL, sizeof(WCHAR *))) return E_POINTER;
    *ppszTranslatedURL = nullptr;
    std::basic_string<WCHAR> url;
    if (!read_guest_wstr(pcszURL, SIZE_MAX / sizeof(WCHAR), url) || url.empty()) return URL_E_INVALID_SYNTAX_;

    if (has_valid_scheme(url.c_str())) {
        size_t bytes = 0;
        if (url.size() >= SIZE_MAX || !tt::checked_mul(url.size() + 1u, sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY;
        WCHAR *copy = (WCHAR *)tt_LocalAlloc(0 /* LMEM_FIXED */, bytes);
        if (!copy) return E_OUTOFMEMORY;
        memcpy(copy, url.c_str(), bytes);
        *ppszTranslatedURL = copy;
        return S_OK;
    }

    DWORD apply_flags = 0;
    if (dwInFlags & TRANSLATEURL_FL_GUESS_PROTOCOL_) apply_flags |= URL_APPLY_GUESSSCHEME_ | URL_APPLY_GUESSFILE_;
    if (dwInFlags & TRANSLATEURL_FL_USE_DEFAULT_PROTOCOL_) apply_flags |= URL_APPLY_DEFAULT_;
    if (!apply_flags) return URL_E_INVALID_SYNTAX_;

    if (url.size() > (size_t)UINT32_MAX - 64u) return E_OUTOFMEMORY;
    DWORD cch = (DWORD)(url.size() + 64u);
    std::unique_ptr<WCHAR[]> out_buf(new (std::nothrow) WCHAR[cch]());
    if (!out_buf) return E_OUTOFMEMORY;
    auto uas = URL_API("shlwapi", UrlApplySchemeW, HRESULT, const WCHAR *, WCHAR *, DWORD *, DWORD);
    if (!uas) return E_FAIL;
    HRESULT hr = uas(url.c_str(), out_buf.get(), &cch, apply_flags);
    if (hr == E_POINTER && cch > 0) {
        if (cch >= UINT32_MAX) return E_OUTOFMEMORY;
        DWORD need = cch + 1u;
        out_buf.reset(new (std::nothrow) WCHAR[need]());
        if (!out_buf) return E_OUTOFMEMORY;
        cch = need;
        hr = uas(url.c_str(), out_buf.get(), &cch, apply_flags);
    }
    if (hr == S_FALSE) return URL_E_INVALID_SYNTAX_;
    if (hr < 0) return hr;

    size_t len = tt_wcslen(out_buf.get());
    size_t bytes = 0;
    if (!tt::checked_mul(len + 1u, sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY;
    WCHAR *copy = (WCHAR *)tt_LocalAlloc(0 /* LMEM_FIXED */, bytes);
    if (!copy) return E_OUTOFMEMORY;
    memcpy(copy, out_buf.get(), bytes);
    *ppszTranslatedURL = copy;
    return S_OK;
}

TT_EXPORTS("url", url_dll,
    TT_X(AddMIMEFileTypesPS),
    { "FileProtocolHandler", (void *)tt_FileProtocolHandlerA },
    TT_X(FileProtocolHandlerA),
    TT_X(InetIsOffline),
    { "OpenURL", (void *)tt_OpenURLA },
    TT_X(OpenURLA),
    { "TelnetProtocolHandler", (void *)tt_TelnetProtocolHandlerA },
    TT_X(TelnetProtocolHandlerA),
    TT_X(TranslateURLA),
    TT_X(TranslateURLW))

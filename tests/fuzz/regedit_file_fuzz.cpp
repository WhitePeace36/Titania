/* Registry .reg file text parser (src/regedit.cpp): exercises reg_import on Windows 3.1,
 * REGEDIT4 (ANSI), and Windows Registry Editor Version 5.00 (UTF-16) inputs, including
 * escaped quoted strings, dword:, hex(N): multi-line continuations, deletions, and export_value. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "regedit.cpp"
#include <stdlib.h>

namespace {
volatile uint8_t reg_sink;
void touch_bytes(const void *p, size_t n)
{
    if (!p || !n) return;
    const uint8_t *b = (const uint8_t *)p;
    for (size_t i = 0; i < n; i += 32) reg_sink ^= b[i];
    reg_sink ^= b[n - 1];
}
void touch_wstr(const WCHAR *s)
{
    if (!s) return;
    for (size_t i = 0; s[i]; i++) reg_sink ^= (uint8_t)s[i];
}
WINAPI LONG fake_RegCreateKeyExW(HANDLE, const WCHAR *sub, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *out, DWORD *)
{
    touch_wstr(sub);
    if (out) *out = (HANDLE)(uintptr_t)0x1234;
    return 0;
}
WINAPI LONG fake_RegOpenKeyExW(HANDLE, const WCHAR *sub, DWORD, DWORD, HANDLE *out)
{
    touch_wstr(sub);
    if (out) *out = (HANDLE)(uintptr_t)0x1234;
    return 0;
}
WINAPI LONG fake_RegSetValueExW(HANDLE, const WCHAR *name, DWORD, DWORD, const BYTE *data, DWORD cb)
{
    touch_wstr(name);
    touch_bytes(data, cb);
    return 0;
}
WINAPI LONG fake_RegDeleteValueW(HANDLE, const WCHAR *name) { touch_wstr(name); return 0; }
WINAPI LONG fake_RegDeleteTreeW(HANDLE, const WCHAR *sub) { touch_wstr(sub); return 0; }
WINAPI LONG fake_RegCloseKey(HANDLE) { return 0; }
} // namespace

void *fuzz_lookup_hook(const char *dll, const char *fn)
{
    if (!strcmp(dll, "advapi32")) {
        if (!strcmp(fn, "RegCreateKeyExW")) return (void *)fake_RegCreateKeyExW;
        if (!strcmp(fn, "RegOpenKeyExW")) return (void *)fake_RegOpenKeyExW;
        if (!strcmp(fn, "RegSetValueExW")) return (void *)fake_RegSetValueExW;
        if (!strcmp(fn, "RegDeleteValueW")) return (void *)fake_RegDeleteValueW;
        if (!strcmp(fn, "RegDeleteTreeW")) return (void *)fake_RegDeleteTreeW;
        if (!strcmp(fn, "RegCloseKey")) return (void *)fake_RegCloseKey;
    }
    return nullptr;
}

WINAPI WCHAR tt_downcase16_ms(WCHAR c) { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; }

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;

    using namespace cli;
    ws text;
    if (mode & 1) {
        /* Interpret raw bytes as UTF-16LE code units */
        size_t chars = in.n / 2;
        text.resize(chars);
        if (chars) memcpy(&text[0], in.p, chars * 2);
    } else {
        /* Interpret raw bytes as ASCII/Latin-1 (REGEDIT4 / text) */
        text.resize(in.n);
        for (size_t i = 0; i < in.n; i++) text[i] = (char16_t)in.p[i];
    }

    RegImport opt;
    opt.short_roots = (mode & 2) != 0;
    reg_import(text, opt);

    /* Also exercise export_value across value types on raw payload */
    ws exported;
    std::vector<BYTE> vbytes(in.p, in.p + std::min<size_t>(in.n, 512));
    export_value(exported, u"FuzzVal", (DWORD)((mode >> 2) % 12), vbytes, (mode & 1) != 0);
    return 0;
}

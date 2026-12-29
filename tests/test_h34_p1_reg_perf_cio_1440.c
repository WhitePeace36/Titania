/*
 * Regression test for Bug Hunt 34 P1/P2 fixes in src/registry.cpp:
 *  - H34-PERF-06: 0-XMM6-15 spills & exact parity across hot Registry exports
 *                 (RegCloseKey, RegQueryValueExW/A, RegOpenKeyExW/A, RegGetValueW/A,
 *                  RegEnumKeyExW/A, RegEnumValueW/A, RegQueryInfoKeyW/A, etc.)
 *  - H34-CIO-03:  CRS-1 fsync + parent-dir fsync on ensure_log / compact / finish_compaction
 *  - H34-SC-06:   O(D) ancestor-path assembly in tt_reg_key_names (NtQueryKey) and tt_key_export (inherited HKEY)
 *  - H34-ABI-06:  O_NOFOLLOW | O_NONBLOCK | S_ISREG hygiene on hive/app lock files
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <errno.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtQueryKey)(HANDLE, ULONG, PVOID, ULONG, PULONG);

#if defined(__x86_64__)
typedef struct __attribute__((aligned(16))) {
    uint64_t lo, hi;
} Xmm128;

static void xmm_fill_pattern(Xmm128 out[10], uint64_t seed)
{
    for (int i = 0; i < 10; i++) {
        out[i].lo = seed ^ (0x1111111111111111ULL * (uint64_t)(i + 1));
        out[i].hi = (seed * 0x9E3779B97F4A7C15ULL) ^ (0x2222222222222222ULL * (uint64_t)(i + 1));
    }
}

static __attribute__((noinline)) void xmm_load(const Xmm128 in[10])
{
    __asm__ volatile(
        "movdqa   0(%0), %%xmm6\n\t"
        "movdqa  16(%0), %%xmm7\n\t"
        "movdqa  32(%0), %%xmm8\n\t"
        "movdqa  48(%0), %%xmm9\n\t"
        "movdqa  64(%0), %%xmm10\n\t"
        "movdqa  80(%0), %%xmm11\n\t"
        "movdqa  96(%0), %%xmm12\n\t"
        "movdqa 112(%0), %%xmm13\n\t"
        "movdqa 128(%0), %%xmm14\n\t"
        "movdqa 144(%0), %%xmm15\n\t"
        : : "r"(in) : "memory");
}

static __attribute__((noinline)) void xmm_save(Xmm128 out[10])
{
    __asm__ volatile(
        "movdqa %%xmm6,    0(%0)\n\t"
        "movdqa %%xmm7,   16(%0)\n\t"
        "movdqa %%xmm8,   32(%0)\n\t"
        "movdqa %%xmm9,   48(%0)\n\t"
        "movdqa %%xmm10,  64(%0)\n\t"
        "movdqa %%xmm11,  80(%0)\n\t"
        "movdqa %%xmm12,  96(%0)\n\t"
        "movdqa %%xmm13, 112(%0)\n\t"
        "movdqa %%xmm14, 128(%0)\n\t"
        "movdqa %%xmm15, 144(%0)\n\t"
        : : "r"(out) : "memory");
}

/* Indirect call wrapper so GCC treats the call as an opaque MS-ABI boundary preserving XMM6-15. */
#define CALL_XMM_CHECK(tag, seed, expr) do { \
    Xmm128 _exp[10], _got[10]; \
    xmm_fill_pattern(_exp, (seed)); \
    xmm_load(_exp); \
    expr; \
    xmm_save(_got); \
    for (int _xi = 0; _xi < 10; _xi++) { \
        if (_got[_xi].lo != _exp[_xi].lo || _got[_xi].hi != _exp[_xi].hi) { \
            fprintf(stderr, "FAIL [%s:%d]: XMM%d clobbered in %s\n", __FILE__, __LINE__, 6 + _xi, (tag)); \
            g_fail++; \
            break; \
        } \
    } \
} while (0)
#else
#define CALL_XMM_CHECK(tag, seed, expr) do { expr; } while (0)
#endif

static int child_mode(const char *arg)
{
    if (strncmp(arg, "inherit:", 8) == 0) {
        uintptr_t hv = (uintptr_t)_strtoui64(arg + 8, NULL, 16);
        HKEY hk = (HKEY)hv;
        DWORD typ = 0, val = 0, sz = sizeof(val);
        LONG r = RegQueryValueExW(hk, L"DeepCanary", NULL, &typ, (BYTE *)&val, &sz);
        if (r != ERROR_SUCCESS || typ != REG_DWORD || val != 0x51A7BEEFu) {
            fprintf(stderr, "child inherit query failed: r=%ld typ=%lu val=%lx\n", (long)r, (unsigned long)typ, (unsigned long)val);
            return 2;
        }
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        pNtQueryKey fn = nt ? (pNtQueryKey)GetProcAddress(nt, "NtQueryKey") : NULL;
        if (!fn) return 3;
        ULONG need = 0;
        NTSTATUS st = fn(hk, 3 /* KeyNameInformation */, NULL, 0, &need);
        if (st != (NTSTATUS)0xC0000023 && st != (NTSTATUS)0x80000005 && need == 0) {
            fprintf(stderr, "child NtQueryKey size failed: st=0x%lx need=%lu\n", (unsigned long)st, (unsigned long)need);
            return 4;
        }
        BYTE *buf = (BYTE *)malloc(need + 16);
        if (!buf) return 5;
        st = fn(hk, 3, buf, need + 16, &need);
        if (st != 0) { free(buf); return 6; }
        ULONG nbytes = *(ULONG *)buf;
        WCHAR *wstr = (WCHAR *)(buf + 4);
        /* Verify path ends with \d118\d119 */
        const WCHAR *tail = L"\\d118\\d119";
        size_t tlen = wcslen(tail), wlen = nbytes / 2;
        if (wlen < tlen || wcsncmp(wstr + wlen - tlen, tail, tlen) != 0) {
            fprintf(stderr, "child NtQueryKey bad tail (wlen=%u)\n", (unsigned)wlen);
            free(buf);
            return 7;
        }
        free(buf);
        RegCloseKey(hk);
        return 0;
    }
    if (strcmp(arg, "compact-check") == 0) {
        HKEY hk = NULL;
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H34_1440\\Compact", 0, KEY_READ, &hk);
        if (r != ERROR_SUCCESS) {
            fprintf(stderr, "child compact open failed: %ld\n", (long)r);
            return 10;
        }
        DWORD typ = 0, dw = 0, sz = sizeof(dw);
        r = RegQueryValueExW(hk, L"PostCompact", NULL, &typ, (BYTE *)&dw, &sz);
        if (r != ERROR_SUCCESS || typ != REG_DWORD || dw != 0xC0100003u) {
            fprintf(stderr, "child PostCompact failed: r=%ld typ=%lu dw=0x%lx\n", (long)r, (unsigned long)typ, (unsigned long)dw);
            RegCloseKey(hk);
            return 11;
        }
        DWORD bsz = 0;
        r = RegQueryValueExW(hk, L"BigBlob", NULL, &typ, NULL, &bsz);
        if (r != ERROR_SUCCESS || typ != REG_BINARY || bsz != (1280u * 1024u)) {
            fprintf(stderr, "child BigBlob size failed: r=%ld typ=%lu bsz=%lu\n", (long)r, (unsigned long)typ, (unsigned long)bsz);
            RegCloseKey(hk);
            return 12;
        }
        BYTE *blob = (BYTE *)malloc(bsz);
        if (!blob) { RegCloseKey(hk); return 13; }
        r = RegQueryValueExW(hk, L"BigBlob", NULL, &typ, blob, &bsz);
        int ok = (r == ERROR_SUCCESS && blob[0] == 0x5Au && blob[bsz / 2] == 0xA5u && blob[bsz - 1] == 0x3Cu);
        free(blob);
        RegCloseKey(hk);
        return ok ? 0 : 14;
    }
    return 99;
}

static void test_perf_xmm_and_parity(void)
{
    const WCHAR *root_sub = L"Software\\TitaniaTest_H34_1440\\Perf";
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H34_1440");

    HKEY hk = NULL;
    DWORD disp = 0;
    LONG r = 0;
    CALL_XMM_CHECK("RegCreateKeyExW", 0x101ULL,
        r = RegCreateKeyExW(HKEY_CURRENT_USER, root_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp));
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW r=%ld", (long)r);

    /* Populate values covering fast path (ASCII <= 128), default value, binary, QWORD, string, non-ASCII, >128-char name */
    DWORD dw_in = 0x12345678u;
    UINT64 qw_in = 0x0123456789ABCDEFULL;
    const WCHAR sz_in[] = L"Hello_H34_Registry";
    const BYTE bin_in[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    const WCHAR def_in[] = L"DefaultVal";
    const WCHAR uni_name[] = { L'V', L'a', L'l', L'_', 0x00E9, 0 }; /* Val_é -> non-ASCII slow path */
    WCHAR long_name[145];
    for (int i = 0; i < 140; i++) long_name[i] = (WCHAR)(L'a' + (i % 26));
    long_name[140] = 0;

    CALL_XMM_CHECK("RegSetValueExW-dw", 0x102ULL,
        r = RegSetValueExW(hk, L"MixedCaseDword", 0, REG_DWORD, (const BYTE *)&dw_in, sizeof(dw_in)));
    CHECK(r == ERROR_SUCCESS, "set dw r=%ld", (long)r);
    CHECK(RegSetValueExW(hk, L"QwordVal", 0, REG_QWORD, (const BYTE *)&qw_in, sizeof(qw_in)) == ERROR_SUCCESS, "set qw");
    CHECK(RegSetValueExW(hk, L"StrVal", 0, REG_SZ, (const BYTE *)sz_in, sizeof(sz_in)) == ERROR_SUCCESS, "set sz");
    CHECK(RegSetValueExW(hk, L"BinVal", 0, REG_BINARY, bin_in, sizeof(bin_in)) == ERROR_SUCCESS, "set bin");
    CHECK(RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)def_in, sizeof(def_in)) == ERROR_SUCCESS, "set def");
    CHECK(RegSetValueExW(hk, uni_name, 0, REG_DWORD, (const BYTE *)&dw_in, sizeof(dw_in)) == ERROR_SUCCESS, "set uni");
    CHECK(RegSetValueExW(hk, long_name, 0, REG_DWORD, (const BYTE *)&dw_in, sizeof(dw_in)) == ERROR_SUCCESS, "set long");

    /* 1. RegCloseKey predefined + NULL fast paths */
    CALL_XMM_CHECK("RegCloseKey-HKLM", 0x201ULL, r = RegCloseKey(HKEY_LOCAL_MACHINE));
    CHECK(r == ERROR_SUCCESS, "RegCloseKey(HKLM) r=%ld", (long)r);
    CALL_XMM_CHECK("RegCloseKey-HKCU", 0x202ULL, r = RegCloseKey(HKEY_CURRENT_USER));
    CHECK(r == ERROR_SUCCESS, "RegCloseKey(HKCU) r=%ld", (long)r);
    CALL_XMM_CHECK("RegCloseKey-NULL", 0x203ULL, r = RegCloseKey(NULL));
    CHECK(r == ERROR_INVALID_HANDLE, "RegCloseKey(NULL) r=%ld", (long)r);

    /* 2. RegQueryValueExW fast paths + edge cases */
    DWORD typ = 0, dw_out = 0, len = sizeof(dw_out);
    CALL_XMM_CHECK("RegQueryValueExW-dw-ci", 0x301ULL,
        r = RegQueryValueExW(hk, L"mIxEdCaSeDwOrD", NULL, &typ, (BYTE *)&dw_out, &len));
    CHECK(r == ERROR_SUCCESS && typ == REG_DWORD && len == 4 && dw_out == dw_in,
          "query dw ci: r=%ld typ=%lu len=%lu val=0x%lx", (long)r, (unsigned long)typ, (unsigned long)len, (unsigned long)dw_out);

    UINT64 qw_out = 0; len = sizeof(qw_out); typ = 0;
    CALL_XMM_CHECK("RegQueryValueExW-qw", 0x302ULL,
        r = RegQueryValueExW(hk, L"qwordval", NULL, &typ, (BYTE *)&qw_out, &len));
    CHECK(r == ERROR_SUCCESS && typ == REG_QWORD && len == 8 && qw_out == qw_in, "query qw");

    WCHAR sz_out[64] = { 0 }; len = sizeof(sz_out); typ = 0;
    CALL_XMM_CHECK("RegQueryValueExW-sz", 0x303ULL,
        r = RegQueryValueExW(hk, L"STRVAL", NULL, &typ, (BYTE *)sz_out, &len));
    CHECK(r == ERROR_SUCCESS && typ == REG_SZ && wcscmp(sz_out, sz_in) == 0, "query sz");

    WCHAR def_out[32] = { 0 }; len = sizeof(def_out); typ = 0;
    CALL_XMM_CHECK("RegQueryValueExW-def", 0x304ULL,
        r = RegQueryValueExW(hk, NULL, NULL, &typ, (BYTE *)def_out, &len));
    CHECK(r == ERROR_SUCCESS && typ == REG_SZ && wcscmp(def_out, def_in) == 0, "query def");

    /* ERROR_MORE_DATA */
    len = 2; typ = 0;
    CALL_XMM_CHECK("RegQueryValueExW-more", 0x305ULL,
        r = RegQueryValueExW(hk, L"BinVal", NULL, &typ, (BYTE *)sz_out, &len));
    CHECK(r == ERROR_MORE_DATA && typ == REG_BINARY && len == sizeof(bin_in),
          "query more: r=%ld typ=%lu len=%lu", (long)r, (unsigned long)typ, (unsigned long)len);

    /* Missing value W: sets type=REG_NONE and len=0 when data==NULL */
    typ = 0xDEADu; len = 999u;
    CALL_XMM_CHECK("RegQueryValueExW-miss", 0x306ULL,
        r = RegQueryValueExW(hk, L"NoSuchValue", NULL, &typ, NULL, &len));
    CHECK(r == ERROR_FILE_NOT_FOUND && typ == REG_NONE && len == 0,
          "query W miss: r=%ld typ=%lu len=%lu", (long)r, (unsigned long)typ, (unsigned long)len);

    /* Missing value A: leaves type untouched and sets len=0 when data==NULL */
    typ = 0xBEEFu; len = 777u;
    CALL_XMM_CHECK("RegQueryValueExA-miss", 0x307ULL,
        r = RegQueryValueExA(hk, "NoSuchValue", NULL, &typ, NULL, &len));
    CHECK(r == ERROR_FILE_NOT_FOUND && typ == 0xBEEFu && len == 0,
          "query A miss: r=%ld typ=0x%lx len=%lu", (long)r, (unsigned long)typ, (unsigned long)len);

    /* RegQueryValueExA fast path (DWORD) and slow path (REG_SZ) */
    dw_out = 0; len = sizeof(dw_out); typ = 0;
    CALL_XMM_CHECK("RegQueryValueExA-dw", 0x308ULL,
        r = RegQueryValueExA(hk, "mixedcasedword", NULL, &typ, (BYTE *)&dw_out, &len));
    CHECK(r == ERROR_SUCCESS && typ == REG_DWORD && len == 4 && dw_out == dw_in, "query A dw");

    char asz_out[64] = { 0 }; len = sizeof(asz_out); typ = 0;
    CALL_XMM_CHECK("RegQueryValueExA-sz", 0x309ULL,
        r = RegQueryValueExA(hk, "StrVal", NULL, &typ, (BYTE *)asz_out, &len));
    CHECK(r == ERROR_SUCCESS && typ == REG_SZ && strcmp(asz_out, "Hello_H34_Registry") == 0, "query A sz");

    /* Non-ASCII & >128-char value name slow paths */
    dw_out = 0; len = sizeof(dw_out); typ = 0;
    CALL_XMM_CHECK("RegQueryValueExW-uni", 0x30AULL,
        r = RegQueryValueExW(hk, uni_name, NULL, &typ, (BYTE *)&dw_out, &len));
    CHECK(r == ERROR_SUCCESS && dw_out == dw_in, "query uni");

    dw_out = 0; len = sizeof(dw_out); typ = 0;
    CALL_XMM_CHECK("RegQueryValueExW-long", 0x30BULL,
        r = RegQueryValueExW(hk, long_name, NULL, &typ, (BYTE *)&dw_out, &len));
    CHECK(r == ERROR_SUCCESS && dw_out == dw_in, "query long");

    /* Reserved != NULL and bad pointer ERROR_NOACCESS */
    DWORD dummy_res = 0;
    CALL_XMM_CHECK("RegQueryValueExW-res", 0x30CULL,
        r = RegQueryValueExW(hk, L"StrVal", &dummy_res, &typ, NULL, &len));
    CHECK(r == ERROR_INVALID_PARAMETER, "query W res!=NULL r=%ld", (long)r);

    CALL_XMM_CHECK("RegQueryValueExW-noaccess", 0x30DULL,
        r = RegQueryValueExW(hk, (LPCWSTR)(uintptr_t)0x1000u, NULL, &typ, NULL, &len));
    CHECK(r == ERROR_NOACCESS, "query W bad ptr r=%ld", (long)r);

    CALL_XMM_CHECK("RegQueryValueExA-noaccess", 0x30EULL,
        r = RegQueryValueExA(hk, (LPCSTR)(uintptr_t)0x1000u, NULL, &typ, NULL, &len));
    CHECK(r == ERROR_NOACCESS, "query A bad ptr r=%ld", (long)r);

    /* Insufficient access right (KEY_ENUMERATE_SUB_KEYS only -> ERROR_ACCESS_DENIED on QueryValue) */
    HKEY hk_enum = NULL;
    CALL_XMM_CHECK("RegOpenKeyExW-enum", 0x401ULL,
        r = RegOpenKeyExW(HKEY_CURRENT_USER, root_sub, 0, KEY_ENUMERATE_SUB_KEYS, &hk_enum));
    CHECK(r == ERROR_SUCCESS && hk_enum != NULL, "open enum-only r=%ld", (long)r);
    typ = 0x99u; len = 123u;
    CALL_XMM_CHECK("RegQueryValueExW-denied", 0x402ULL,
        r = RegQueryValueExW(hk_enum, L"MixedCaseDword", NULL, &typ, NULL, &len));
    CHECK(r == ERROR_ACCESS_DENIED && typ == REG_NONE && len == 0,
          "query denied: r=%ld typ=%lu len=%lu", (long)r, (unsigned long)typ, (unsigned long)len);
    CALL_XMM_CHECK("RegCloseKey-enum", 0x403ULL, r = RegCloseKey(hk_enum));
    CHECK(r == ERROR_SUCCESS, "close enum-only");

    /* RegGetValueW / RegGetValueA / RegEnumValueW / RegQueryInfoKeyW / RegOpenKeyExA */
    dw_out = 0; len = sizeof(dw_out); typ = 0;
    CALL_XMM_CHECK("RegGetValueW", 0x501ULL,
        r = RegGetValueW(HKEY_CURRENT_USER, root_sub, L"MixedCaseDword", RRF_RT_REG_DWORD, &typ, &dw_out, &len));
    CHECK(r == ERROR_SUCCESS && dw_out == dw_in, "RegGetValueW r=%ld", (long)r);

    DWORD nsub = 99, nval = 0;
    CALL_XMM_CHECK("RegQueryInfoKeyW", 0x502ULL,
        r = RegQueryInfoKeyW(hk, NULL, NULL, NULL, &nsub, NULL, NULL, &nval, NULL, NULL, NULL, NULL));
    CHECK(r == ERROR_SUCCESS && nsub == 0 && nval == 7, "RegQueryInfoKeyW r=%ld nsub=%lu nval=%lu", (long)r, (unsigned long)nsub, (unsigned long)nval);

    WCHAR ename[160]; DWORD enlen = 160;
    CALL_XMM_CHECK("RegEnumValueW", 0x503ULL,
        r = RegEnumValueW(hk, 0, ename, &enlen, NULL, &typ, NULL, NULL));
    CHECK(r == ERROR_SUCCESS && enlen > 0, "RegEnumValueW r=%ld", (long)r);

    HKEY hk_a = NULL;
    CALL_XMM_CHECK("RegOpenKeyExA", 0x504ULL,
        r = RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTest_H34_1440\\Perf", 0, KEY_READ, &hk_a));
    CHECK(r == ERROR_SUCCESS && hk_a != NULL, "RegOpenKeyExA r=%ld", (long)r);
    CALL_XMM_CHECK("RegCloseKey-a", 0x505ULL, r = RegCloseKey(hk_a));
    CHECK(r == ERROR_SUCCESS, "close hk_a");

    /* Deleted key handle fast-path parity */
    HKEY hk_del = NULL;
    CHECK(RegCreateKeyExW(hk, L"ToDelete", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk_del, NULL) == ERROR_SUCCESS, "create ToDelete");
    CHECK(RegDeleteKeyW(hk, L"ToDelete") == ERROR_SUCCESS, "delete ToDelete");
    typ = 0x55u; len = 44u;
    CALL_XMM_CHECK("RegQueryValueExW-deleted", 0x506ULL,
        r = RegQueryValueExW(hk_del, L"Any", NULL, &typ, NULL, &len));
    CHECK(r == ERROR_KEY_DELETED && typ == REG_NONE && len == 0,
          "query deleted: r=%ld typ=%lu len=%lu", (long)r, (unsigned long)typ, (unsigned long)len);
    RegCloseKey(hk_del);

    CALL_XMM_CHECK("RegCloseKey-hk", 0x507ULL, r = RegCloseKey(hk));
    CHECK(r == ERROR_SUCCESS, "close hk");
}

static void test_compaction_and_durability(const WCHAR *self_exe)
{
    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H34_1440\\Compact", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "create Compact key r=%ld", (long)r);
    if (!hk) return;

    /* Write >1 MiB value to force log compaction (compact() with do_fsync=true + parent dir fsync) */
    const DWORD bsz = 1280u * 1024u;
    BYTE *blob = (BYTE *)malloc(bsz);
    CHECK(blob != NULL, "malloc blob");
    if (blob) {
        memset(blob, 0x77, bsz);
        blob[0] = 0x5Au;
        blob[bsz / 2] = 0xA5u;
        blob[bsz - 1] = 0x3Cu;
        r = RegSetValueExW(hk, L"BigBlob", 0, REG_BINARY, blob, bsz);
        CHECK(r == ERROR_SUCCESS, "set BigBlob r=%ld", (long)r);
        free(blob);
    }
    DWORD post = 0xC0100003u;
    r = RegSetValueExW(hk, L"PostCompact", 0, REG_DWORD, (const BYTE *)&post, sizeof(post));
    CHECK(r == ERROR_SUCCESS, "set PostCompact r=%ld", (long)r);
    r = RegFlushKey(hk);
    CHECK(r == ERROR_SUCCESS, "RegFlushKey r=%ld", (long)r);
    RegCloseKey(hk);

    /* Spawn child process to verify fresh disk load of compacted hive + new log */
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" compact-check", self_exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess compact-check err=%lu", (unsigned long)GetLastError());
    if (ok) {
        WaitForSingleObject(pi.hProcess, 30000);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "compact-check child exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static void test_deep_key_export_and_query(const WCHAR *self_exe)
{
    HKEY cur = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H34_1440\\Deep", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &cur, NULL);
    CHECK(r == ERROR_SUCCESS && cur != NULL, "create Deep root r=%ld", (long)r);
    if (!cur) return;

    /* Create 120 nested levels (exercises tt_reg_key_names and tt_key_export O(D) assembly) */
    for (int i = 0; i < 120; i++) {
        WCHAR nm[16];
        swprintf(nm, 16, L"d%d", i);
        HKEY nxt = NULL;
        r = RegCreateKeyExW(cur, nm, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &nxt, NULL);
        CHECK(r == ERROR_SUCCESS && nxt != NULL, "create d%d r=%ld", i, (long)r);
        RegCloseKey(cur);
        cur = nxt;
        if (!cur) return;
    }
    DWORD canary = 0x51A7BEEFu;
    CHECK(RegSetValueExW(cur, L"DeepCanary", 0, REG_DWORD, (const BYTE *)&canary, sizeof(canary)) == ERROR_SUCCESS, "set DeepCanary");

    /* Make handle inheritable and pass to child process (exercises tt_key_export) */
    CHECK(SetHandleInformation(cur, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "SetHandleInformation inherit");
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" inherit:%llx", self_exe, (unsigned long long)(uintptr_t)cur);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(self_exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess inherit err=%lu", (unsigned long)GetLastError());
    if (ok) {
        WaitForSingleObject(pi.hProcess, 30000);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "inherit child exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    RegCloseKey(cur);
}

static void test_app_hive_lock_hygiene(void)
{
    WCHAR tdir[MAX_PATH], hpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    swprintf(hpath, MAX_PATH, L"%ls\\h34_app_%lu.dat", tdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(hpath);

    HKEY ha = NULL, ha2 = NULL;
    LONG r = RegLoadAppKeyW(hpath, &ha, KEY_ALL_ACCESS, 1 /* REG_PROCESS_APPKEY */, 0);
    CHECK(r == ERROR_SUCCESS && ha != NULL, "RegLoadAppKeyW excl r=%ld", (long)r);
    if (ha) {
        DWORD v = 42, out = 0, sz = sizeof(out);
        CHECK(RegSetValueExW(ha, L"AppVal", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS, "app set");
        /* Exclusive app hive refuses second load */
        r = RegLoadAppKeyW(hpath, &ha2, KEY_READ, 0, 0);
        CHECK(r == ERROR_SHARING_VIOLATION, "RegLoadAppKeyW second load r=%ld", (long)r);
        CHECK(RegQueryValueExW(ha, L"AppVal", NULL, NULL, (BYTE *)&out, &sz) == ERROR_SUCCESS && out == 42, "app query");
        RegCloseKey(ha);

        /* Reopen and verify persistence */
        r = RegLoadAppKeyW(hpath, &ha2, KEY_READ, 0, 0);
        CHECK(r == ERROR_SUCCESS && ha2 != NULL, "RegLoadAppKeyW reopen r=%ld", (long)r);
        if (ha2) {
            out = 0; sz = sizeof(out);
            CHECK(RegQueryValueExW(ha2, L"AppVal", NULL, NULL, (BYTE *)&out, &sz) == ERROR_SUCCESS && out == 42, "app reopen query");
            RegCloseKey(ha2);
        }
    }
    DeleteFileW(hpath);
}

int main(int argc, char **argv)
{
    if (argc >= 2) return child_mode(argv[1]);

    WCHAR self_exe[MAX_PATH];
    DWORD len = GetModuleFileNameW(NULL, self_exe, MAX_PATH);
    CHECK(len > 0 && len < MAX_PATH, "GetModuleFileNameW");

    test_perf_xmm_and_parity();
    test_compaction_and_durability(self_exe);
    test_deep_key_export_and_query(self_exe);
    test_app_hive_lock_hygiene();

    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H34_1440");

    if (g_fail) {
        fprintf(stderr, "TEST_H34_P1_REG_PERF_CIO_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H34_P1_REG_PERF_CIO_1440 OK\n");
    return 0;
}

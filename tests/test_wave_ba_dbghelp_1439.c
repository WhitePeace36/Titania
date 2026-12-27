/*
 * Wave BA (1439) regression test: Win11 10.0.26100 64->32 WoW64 host-layer module parity
 * across dbghelp (EnumerateLoadedModulesW64, SymInitialize, SymLoadModuleExW, SymRefreshModuleList,
 * SymGetModuleInfoW64), kernel32/psapi (ReadProcessMemory PE64 headers & GetMappedFileNameW on
 * synthetic WoW64 host modules + access/bounds enforcement), and debugapi (LOAD_DLL_DEBUG_EVENT
 * for 64-bit WoW64 host layer + EXCEPTION_BREAKPOINT -> STATUS_WX86_BREAKPOINT ordering, plus
 * DebugActiveProcess attach).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>
#include "linux_id.h"

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef DWORD (WINAPI *pSymGetOptions_t)(void);
typedef DWORD (WINAPI *pSymSetOptions_t)(DWORD);
typedef BOOL (WINAPI *pSymInitialize_t)(HANDLE, PCSTR, BOOL);
typedef BOOL (WINAPI *pSymCleanup_t)(HANDLE);
typedef BOOL (WINAPI *pSymRefresh_t)(HANDLE);
typedef DWORD64 (WINAPI *pSymLoadModuleExW_t)(HANDLE, HANDLE, PCWSTR, PCWSTR, DWORD64, DWORD, PMODLOAD_DATA, DWORD);
typedef DWORD64 (WINAPI *pSymGetModuleBase64_t)(HANDLE, DWORD64);
typedef BOOL (WINAPI *pSymGetModuleInfoW64_t)(HANDLE, DWORD64, PIMAGEHLP_MODULEW64);
typedef BOOL (WINAPI *pEnumLoadedW64_t)(HANDLE, PENUMLOADED_MODULES_CALLBACKW64, PVOID);
typedef BOOL (WINAPI *pSymEnumW64_t)(HANDLE, PSYM_ENUMMODULES_CALLBACKW64, PVOID);

static pSymGetOptions_t pSymGetOptions;
static pSymSetOptions_t pSymSetOptions;
static pSymInitialize_t pSymInitialize;
static pSymCleanup_t pSymCleanup;
static pSymRefresh_t pSymRefreshModuleList;
static pSymLoadModuleExW_t pSymLoadModuleExW;
static pSymGetModuleBase64_t pSymGetModuleBase64;
static pSymGetModuleInfoW64_t pSymGetModuleInfoW64;
static pEnumLoadedW64_t pEnumerateLoadedModulesW64;
static pSymEnumW64_t pSymEnumerateModulesW64;

static BOOL ends_with_w(const WCHAR *s, const WCHAR *sfx)
{
    size_t sl = wcslen(s), xl = wcslen(sfx);
    return sl >= xl && _wcsicmp(s + sl - xl, sfx) == 0;
}

static BOOL starts_with_w(const WCHAR *s, const WCHAR *pfx)
{
    size_t pl = wcslen(pfx);
    return pl > 0 && _wcsnicmp(s, pfx, pl) == 0;
}

static const WCHAR *base_name_w(const WCHAR *s)
{
    const WCHAR *p = wcsrchr(s, L'\\');
    return p ? p + 1 : s;
}

static void test_self_modules_dual_arch(void)
{
    HANDLE self = GetCurrentProcess();
    CHECK(pSymInitialize(self, NULL, TRUE), "SymInitialize(self) failed: %lu", GetLastError());

    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandleW(ntdll.dll) failed");
    if (hnt) {
        IMAGEHLP_MODULEW64 mi;
        memset(&mi, 0, sizeof mi);
        mi.SizeOfStruct = sizeof mi;
        CHECK(pSymGetModuleInfoW64(self, (DWORD64)(ULONG_PTR)hnt, &mi),
              "SymGetModuleInfoW64(self ntdll) failed: %lu", GetLastError());
#ifdef _WIN64
        CHECK(mi.MachineType == IMAGE_FILE_MACHINE_AMD64, "self ntdll MachineType=0x%lx want AMD64", mi.MachineType);
#else
        CHECK(mi.MachineType == IMAGE_FILE_MACHINE_I386, "self ntdll MachineType=0x%lx want I386", mi.MachineType);
#endif
    }
    CHECK(pSymRefreshModuleList(self), "SymRefreshModuleList(self) failed: %lu", GetLastError());
    CHECK(pSymCleanup(self), "SymCleanup(self) failed: %lu", GetLastError());

    /* Review finding 2a + Win11 26100 S143-RP-01: SymLoadModuleExW on a fake handle with missing image
     * fails 0/ERROR_NO_MORE_FILES when non-deferred, and succeeds with base + LastError=0 under SYMOPT_DEFERRED_LOADS
     * (never clobbering LastError to ERROR_INVALID_HANDLE). */
    HANDLE fake = (HANDLE)(ULONG_PTR)0x1234;
    DWORD saved_opts = pSymGetOptions();
    CHECK(pSymInitialize(fake, NULL, FALSE), "SymInitialize(fake) failed: %lu", GetLastError());
    SetLastError(0);
    DWORD64 fbase0 = pSymLoadModuleExW(fake, NULL, L"C:\\nonexistent_wave_ba_1439.dll", NULL, 0x20000000ULL, 0x1000, NULL, 0);
    DWORD fle0 = GetLastError();
    CHECK(fbase0 == 0 && fle0 == ERROR_NO_MORE_FILES,
          "fake handle non-deferred missing SymLoadModuleExW: base=0x%llx err=%lu (want 0/18)",
          (unsigned long long)fbase0, fle0);
    pSymSetOptions(saved_opts | SYMOPT_DEFERRED_LOADS);
    SetLastError(0);
    DWORD64 fbase = pSymLoadModuleExW(fake, NULL, L"C:\\nonexistent_wave_ba_1439.dll", NULL, 0x20000000ULL, 0x1000, NULL, 0);
    DWORD fle = GetLastError();
    CHECK(fbase == 0x20000000ULL && fle == 0,
          "fake handle deferred SymLoadModuleExW: base=0x%llx err=%lu (must be 0, not ERROR_INVALID_HANDLE)",
          (unsigned long long)fbase, fle);
    CHECK(pSymCleanup(fake), "SymCleanup(fake) failed");

#ifndef _WIN64
    /* Review finding 2b (i386): >4 GiB base must not truncate and read low-32-bit remote PE memory */
    if (hnt) {
        WCHAR self_path[MAX_PATH], cmd[MAX_PATH + 32];
        if (GetModuleFileNameW(NULL, self_path, ARRAYSIZE(self_path)) > 0) {
            _snwprintf(cmd, ARRAYSIZE(cmd), L"\"%s\" --child-sleep", self_path);
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si);
            si.cb = sizeof si;
            memset(&pi, 0, sizeof pi);
            if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
                CHECK(pSymInitialize(pi.hProcess, NULL, FALSE), "SymInitialize(i386 child) failed");
                DWORD64 hi_base = 0x100000000ULL | (DWORD)(ULONG_PTR)hnt;
                DWORD64 lb = pSymLoadModuleExW(pi.hProcess, NULL, L"C:\\nonexistent_wave_ba_hi32.dll", NULL, hi_base, 0x1000, NULL, 0);
                CHECK(lb == hi_base, "i386 >4GiB SymLoadModuleExW got 0x%llx", (unsigned long long)lb);
                IMAGEHLP_MODULEW64 mi;
                memset(&mi, 0, sizeof mi);
                mi.SizeOfStruct = sizeof mi;
                CHECK(pSymGetModuleInfoW64(pi.hProcess, hi_base, &mi), "i386 >4GiB SymGetModuleInfoW64 failed");
                CHECK(mi.ImageSize == 0x1000 && mi.TimeDateStamp == 0,
                      "i386 >4GiB truncated into low-32 ntdll: size=0x%lx ts=0x%lx", mi.ImageSize, mi.TimeDateStamp);
                /* Also with size == 0: must not read low-32 ntdll's SizeOfImage, so +0x100 has no module base */
                DWORD64 hi_base2 = 0x200000000ULL | (DWORD)(ULONG_PTR)hnt;
                CHECK(pSymLoadModuleExW(pi.hProcess, NULL, L"C:\\nonexistent_wave_ba_hi32b.dll", NULL, hi_base2, 0, NULL, 0) == hi_base2,
                      "i386 >4GiB size=0 SymLoadModuleExW failed");
                CHECK(pSymGetModuleBase64(pi.hProcess, hi_base2 + 0x100) == 0,
                      "i386 >4GiB size=0 read truncated low-32 ntdll SizeOfImage");
                CHECK(pSymCleanup(pi.hProcess), "SymCleanup(i386 child) failed");
                TerminateProcess(pi.hProcess, 0);
                WaitForSingleObject(pi.hProcess, 3000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }
#endif
    pSymSetOptions(saved_opts);
}

#ifdef _WIN64
#ifndef STATUS_WX86_BREAKPOINT
#define STATUS_WX86_BREAKPOINT ((DWORD)0x4000001Fu)
#endif

static WCHAR g_sysdir[MAX_PATH];
static WCHAR g_wowdir[MAX_PATH];

struct agg_counts {
    HANDLE proc;
    unsigned count_32;
    unsigned count_64;
    unsigned count_exe;
    unsigned count_ntdll;
    unsigned count_sysdir;
    unsigned count_wowdir;
    DWORD64 wow64_dll_base;
    DWORD wow64_dll_size;
    DWORD64 ntdll64_base;
};

static WORD read_pe_machine(HANDLE proc, DWORD64 base)
{
    IMAGE_DOS_HEADER dos;
    DWORD sig = 0;
    IMAGE_FILE_HEADER fh;
    SIZE_T got = 0;
    if (!ReadProcessMemory(proc, (const void *)(ULONG_PTR)base, &dos, sizeof dos, &got) || got != sizeof dos)
        return 0;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    if (!ReadProcessMemory(proc, (const void *)(ULONG_PTR)(base + dos.e_lfanew), &sig, sizeof sig, &got) ||
        got != sizeof sig || sig != IMAGE_NT_SIGNATURE)
        return 0;
    if (!ReadProcessMemory(proc, (const void *)(ULONG_PTR)(base + dos.e_lfanew + sizeof sig), &fh, sizeof fh, &got) ||
        got != sizeof fh)
        return 0;
    return fh.Machine;
}

static BOOL resolve_mapped_dos_path(HANDLE proc, void *base, WCHAR *out, DWORD out_chars)
{
    WCHAR raw[MAX_PATH * 2];
    DWORD n = GetMappedFileNameW(proc, base, raw, ARRAYSIZE(raw));
    if (!n || n >= ARRAYSIZE(raw)) return FALSE;
    WCHAR drv[3] = { L'A', L':', 0 };
    WCHAR dev[MAX_PATH];
    for (; drv[0] <= L'Z'; drv[0]++) {
        if (QueryDosDeviceW(drv, dev, ARRAYSIZE(dev))) {
            size_t dlen = wcslen(dev);
            if (dlen >= 2 && _wcsnicmp(raw, dev, dlen) == 0 && (raw[dlen] == L'\\' || raw[dlen] == 0)) {
                _snwprintf(out, out_chars, L"%s%s", drv, raw + dlen);
                out[out_chars - 1] = 0;
                return TRUE;
            }
        }
    }
    wcsncpy(out, raw, out_chars - 1);
    out[out_chars - 1] = 0;
    return TRUE;
}

static void agg_record(struct agg_counts *a, DWORD64 base, DWORD size, const WCHAR *path, WORD machine)
{
    if (machine == IMAGE_FILE_MACHINE_I386) a->count_32++;
    else if (machine == IMAGE_FILE_MACHINE_AMD64) a->count_64++;
    else CHECK(0, "unexpected machine 0x%x for %ls", machine, path);

    if (ends_with_w(path, L".exe")) a->count_exe++;
    if (_wcsicmp(base_name_w(path), L"ntdll.dll") == 0) {
        a->count_ntdll++;
        if (machine == IMAGE_FILE_MACHINE_AMD64 && !a->ntdll64_base) a->ntdll64_base = base;
    }
    if (_wcsicmp(base_name_w(path), L"wow64.dll") == 0 && !a->wow64_dll_base) {
        a->wow64_dll_base = base;
        a->wow64_dll_size = size;
    }
    if (starts_with_w(path, g_sysdir)) a->count_sysdir++;
    if (starts_with_w(path, g_wowdir)) a->count_wowdir++;
}

static BOOL CALLBACK cb_enum_rpm(PCWSTR name, DWORD64 base, ULONG size, PVOID ctx)
{
    struct agg_counts *a = (struct agg_counts *)ctx;
    WORD m = read_pe_machine(a->proc, base);
    CHECK(m == IMAGE_FILE_MACHINE_I386 || m == IMAGE_FILE_MACHINE_AMD64,
          "ReadProcessMemory PE header failed for %ls @ 0x%llx (machine=0x%x)",
          name, (unsigned long long)base, m);
    agg_record(a, base, size, name, m);
    return TRUE;
}

static BOOL CALLBACK cb_sym_info(PCWSTR name, DWORD64 base, PVOID ctx)
{
    (void)name;
    struct agg_counts *a = (struct agg_counts *)ctx;
    IMAGEHLP_MODULEW64 mi;
    memset(&mi, 0, sizeof mi);
    mi.SizeOfStruct = sizeof mi;
    CHECK(pSymGetModuleInfoW64(a->proc, base, &mi), "SymGetModuleInfoW64 failed @ 0x%llx", (unsigned long long)base);
    agg_record(a, base, mi.ImageSize, mi.LoadedImageName, (WORD)mi.MachineType);
    return TRUE;
}

struct win_wait_ctx { DWORD pid; BOOL found; };
static BOOL CALLBACK win_wait_cb(HWND hwnd, LPARAM lp)
{
    struct win_wait_ctx *c = (struct win_wait_ctx *)lp;
    DWORD pid = 0;
    if (GetWindowThreadProcessId(hwnd, &pid) && pid == c->pid && IsWindowVisible(hwnd)) {
        c->found = TRUE;
        return FALSE;
    }
    return TRUE;
}
static void wait_child_window_visible(DWORD pid, DWORD timeout_ms)
{
    DWORD end = GetTickCount() + timeout_ms;
    for (;;) {
        struct win_wait_ctx c = { pid, FALSE };
        EnumWindows(win_wait_cb, (LPARAM)&c);
        if (c.found || (int)(GetTickCount() - end) >= 0) break;
        Sleep(25);
    }
}

/* how long the threads of a process have waited for a processor, its main thread alone (*first), and the state of that, as Linux says */
static ULONGLONG waited_ns(DWORD pid, char *state, ULONGLONG *first)
{
    char p[MAX_PATH]; ULONGLONG all = 0, ran, waited; FILE *f; WIN32_FIND_DATAA d;
    *first = 0;
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\*", linux_id(pid));
    HANDLE h = FindFirstFileA(p, &d);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (d.cFileName[0] == '.') continue;
            snprintf(p, sizeof p, "Z:\\proc\\%lu\\task\\%.20s\\schedstat", linux_id(pid), d.cFileName);
            if ((f = fopen(p, "r"))) { if (fscanf(f, "%llu %llu", &ran, &waited) == 2) { all += waited; if (strtoul(d.cFileName, NULL, 10) == linux_id(pid)) *first = waited; } fclose(f); }
        } while (FindNextFileA(h, &d));
        FindClose(h);
    }
    snprintf(p, sizeof p, "Z:\\proc\\%lu\\stat", linux_id(pid));
    if ((f = fopen(p, "r"))) { if (fscanf(f, "%*d %*[^)]) %c", state) != 1) *state = '?'; fclose(f); }
    return all;
}
static void test_wow64_debug_and_dbghelp(void)
{
    WCHAR cmd[MAX_PATH + 32];
    CHECK(GetSystemDirectoryW(g_sysdir, ARRAYSIZE(g_sysdir)) > 0, "GetSystemDirectoryW failed");
    if (!GetSystemWow64DirectoryW(g_wowdir, ARRAYSIZE(g_wowdir))) return;
    _snwprintf(cmd, ARRAYSIZE(cmd), L"%s\\msinfo32.exe", g_wowdir);
    if (GetFileAttributesW(cmd) == INVALID_FILE_ATTRIBUTES) return;

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, DEBUG_PROCESS, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcessW(%ls, DEBUG_PROCESS) failed: %lu", cmd, GetLastError());
        return;
    }

    struct agg_counts ev_agg;
    memset(&ev_agg, 0, sizeof ev_agg);
    ev_agg.proc = pi.hProcess;
    unsigned order = 0, bp_order = 0, bpwx_order = 0, num_wow64 = 0, num_ntdll = 0;
    BOOL saw_create = FALSE;

    /* 2 s without an event are the end after STATUS_WX86_BREAKPOINT. Before that they are a fault, unless the child had no processor for
     * at least half of them (S13-1: a loaded PC): its main thread, or while that sleeps the others that it may wait for */
    for (int silent = 0;;) {
        DEBUG_EVENT de; char state = '?';
        ULONGLONG first, first_now, waited = waited_ns(pi.dwProcessId, &state, &first), now;
        if (!WaitForDebugEvent(&de, 2000)) {
            if (bpwx_order) break;
            now = waited_ns(pi.dwProcessId, &state, &first_now);
            waited = now > waited ? now - waited : 0;   /* (a thread that ended is no longer in the sum) */
            first = first_now > first ? first_now - first : 0;
            if ((state == 'S' ? waited : first) >= 1000000000 && ++silent < 15) continue;
            CHECK(0, "no event for 2 s before the breakpoint, event %u; its threads waited %lu ms for a processor, the main thread %lu, state %c", order, (unsigned long)(waited / 1000000), (unsigned long)(first / 1000000), state);
            break;
        }
        order++;
        switch (de.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: {
            saw_create = TRUE;
            WCHAR path[MAX_PATH];
            CHECK(resolve_mapped_dos_path(pi.hProcess, de.u.CreateProcessInfo.lpBaseOfImage, path, ARRAYSIZE(path)),
                  "resolve main exe path failed");
            WORD m = read_pe_machine(pi.hProcess, (DWORD64)(ULONG_PTR)de.u.CreateProcessInfo.lpBaseOfImage);
            agg_record(&ev_agg, (DWORD64)(ULONG_PTR)de.u.CreateProcessInfo.lpBaseOfImage, 0, path, m);
            if (de.u.CreateProcessInfo.hFile) CloseHandle(de.u.CreateProcessInfo.hFile);
            break;
        }
        case LOAD_DLL_DEBUG_EVENT: {
            WCHAR path[MAX_PATH];
            BOOL got_p = resolve_mapped_dos_path(pi.hProcess, de.u.LoadDll.lpBaseOfDll, path, ARRAYSIZE(path));
            CHECK(got_p, "GetMappedFileNameW failed for LOAD_DLL @ %p (err=%lu)",
                  de.u.LoadDll.lpBaseOfDll, GetLastError());
            if (got_p) {
                const WCHAR *bn = base_name_w(path);
                if (_wcsnicmp(bn, L"wow64", 5) == 0) {
                    CHECK(bpwx_order == 0, "wow64 DLL %ls arrived after STATUS_WX86_BREAKPOINT", bn);
                    num_wow64++;
                } else if (_wcsicmp(bn, L"ntdll.dll") == 0) {
                    CHECK(bp_order == 0 && bpwx_order == 0, "ntdll.dll arrived after breakpoint");
                    num_ntdll++;
                }
                WORD m = read_pe_machine(pi.hProcess, (DWORD64)(ULONG_PTR)de.u.LoadDll.lpBaseOfDll);
                agg_record(&ev_agg, (DWORD64)(ULONG_PTR)de.u.LoadDll.lpBaseOfDll, 0, path, m);
            }
            if (de.u.LoadDll.hFile) CloseHandle(de.u.LoadDll.hFile);
            break;
        }
        case EXCEPTION_DEBUG_EVENT: {
            DWORD code = de.u.Exception.ExceptionRecord.ExceptionCode;
            if (code == EXCEPTION_BREAKPOINT && !bp_order) bp_order = order;
            else if (code == STATUS_WX86_BREAKPOINT && !bpwx_order) bpwx_order = order;
            break;
        }
        }
        CHECK(ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE), "ContinueDebugEvent failed");
        if (de.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
    }

    /* 1. Verify DEBUG_PROCESS startup events for 64->32 WoW64 child */
    CHECK(saw_create, "missed CREATE_PROCESS_DEBUG_EVENT");
    CHECK(num_ntdll == 2, "event ntdll count=%u want 2", num_ntdll);
    CHECK(num_wow64 >= 3, "event wow64* count=%u want >=3", num_wow64);
    CHECK(bp_order > 0 && bpwx_order > 0 && bp_order < bpwx_order,
          "breakpoint order bp=%u bpwx=%u (want 0 < bp < bpwx)", bp_order, bpwx_order);
    CHECK(ev_agg.count_exe == 1 && ev_agg.count_64 >= 4 && ev_agg.count_sysdir >= 4 &&
          ev_agg.count_32 >= 4 && ev_agg.count_wowdir >= 4 && ev_agg.count_ntdll == 2,
          "event counts: exe=%u 64=%u sys=%u 32=%u wow=%u ntdll=%u",
          ev_agg.count_exe, ev_agg.count_64, ev_agg.count_sysdir,
          ev_agg.count_32, ev_agg.count_wowdir, ev_agg.count_ntdll);

    /* 2. Verify dbghelp default (no SYMOPT_INCLUDE_32BIT_MODULES) */
    DWORD old_opt = pSymGetOptions();
    pSymSetOptions(old_opt & ~SYMOPT_INCLUDE_32BIT_MODULES);

    struct agg_counts en0, sy0;
    memset(&en0, 0, sizeof en0); en0.proc = pi.hProcess;
    memset(&sy0, 0, sizeof sy0); sy0.proc = pi.hProcess;
    CHECK(pEnumerateLoadedModulesW64(pi.hProcess, cb_enum_rpm, &en0),
          "EnumerateLoadedModulesW64(default) failed: %lu", GetLastError());
    CHECK(en0.count_exe == 1 && en0.count_32 == 1 && en0.count_64 >= 4 &&
          en0.count_sysdir == en0.count_64 && en0.count_wowdir == 1 && en0.count_ntdll == 1,
          "default enum: exe=%u 32=%u 64=%u sys=%u wow=%u ntdll=%u",
          en0.count_exe, en0.count_32, en0.count_64, en0.count_sysdir, en0.count_wowdir, en0.count_ntdll);

    /* SymLoadModuleExW on remote synthetic wow64.dll (not on disk) populates PE64 MachineType via RPM */
    CHECK(en0.wow64_dll_base != 0 && en0.wow64_dll_size >= 0x1000,
          "missing wow64.dll base=0x%llx sz=0x%lx", (unsigned long long)en0.wow64_dll_base, en0.wow64_dll_size);
    if (en0.wow64_dll_base) {
        CHECK(pSymInitialize(pi.hProcess, NULL, FALSE), "SymInitialize(FALSE) failed");
        WCHAR w64_path[MAX_PATH];
        _snwprintf(w64_path, ARRAYSIZE(w64_path), L"%s\\wow64.dll", g_sysdir);
        DWORD64 lb = pSymLoadModuleExW(pi.hProcess, NULL, w64_path, NULL, en0.wow64_dll_base, en0.wow64_dll_size, NULL, 0);
        CHECK(lb == en0.wow64_dll_base, "SymLoadModuleExW(wow64.dll) got 0x%llx err=%lu",
              (unsigned long long)lb, GetLastError());
        IMAGEHLP_MODULEW64 mi;
        memset(&mi, 0, sizeof mi);
        mi.SizeOfStruct = sizeof mi;
        CHECK(pSymGetModuleInfoW64(pi.hProcess, en0.wow64_dll_base, &mi), "SymGetModuleInfoW64(wow64.dll) failed");
        CHECK(mi.MachineType == IMAGE_FILE_MACHINE_AMD64 && mi.TimeDateStamp != 0,
              "wow64.dll MachineType=0x%lx ts=0x%lx", mi.MachineType, mi.TimeDateStamp);
        CHECK(pSymCleanup(pi.hProcess), "SymCleanup failed");

        /* Review finding 2c: SymLoadModuleExW under SYMOPT_DEFERRED_LOADS with size == 0 discovers ImageSize */
        pSymSetOptions((old_opt & ~SYMOPT_INCLUDE_32BIT_MODULES) | SYMOPT_DEFERRED_LOADS);
        CHECK(pSymInitialize(pi.hProcess, NULL, FALSE), "SymInitialize(deferred) failed");
        DWORD64 db = pSymLoadModuleExW(pi.hProcess, NULL, w64_path, NULL, en0.wow64_dll_base, 0, NULL, 0);
        CHECK(db == en0.wow64_dll_base, "deferred SymLoadModuleExW(wow64.dll, size=0) got 0x%llx", (unsigned long long)db);
        memset(&mi, 0, sizeof mi);
        mi.SizeOfStruct = sizeof mi;
        CHECK(pSymGetModuleInfoW64(pi.hProcess, en0.wow64_dll_base, &mi), "deferred SymGetModuleInfoW64 failed");
        CHECK(mi.ImageSize == en0.wow64_dll_size && mi.SymType == SymDeferred,
              "deferred wow64.dll size=0x%lx (want 0x%lx) symtype=%d", mi.ImageSize, en0.wow64_dll_size, (int)mi.SymType);
        DWORD64 hit_base = pSymGetModuleBase64(pi.hProcess, en0.wow64_dll_base + 0x100);
        CHECK(hit_base == en0.wow64_dll_base, "deferred SymGetModuleBase64(+0x100) got 0x%llx want 0x%llx",
              (unsigned long long)hit_base, (unsigned long long)en0.wow64_dll_base);
        CHECK(pSymCleanup(pi.hProcess), "SymCleanup(deferred) failed");
        pSymSetOptions(old_opt & ~SYMOPT_INCLUDE_32BIT_MODULES);

        /* Boundary, wraparound, PAGE_GUARD & access checks on ReadProcessMemory / GetMappedFileNameW for synthetic wow64.dll */
        BYTE tmp[64];
        SIZE_T nread = 0;
        CHECK(ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)(en0.wow64_dll_base + 0x1000), tmp, sizeof tmp, &nread) &&
              nread == sizeof tmp, "RPM wow64.dll +0x1000 failed: err=%lu n=%Iu", GetLastError(), nread);
        SetLastError(0);
        nread = 999;
        CHECK(!ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)(en0.wow64_dll_base + en0.wow64_dll_size - 8),
                                 tmp, 32, &nread) && GetLastError() == ERROR_PARTIAL_COPY && nread == 8,
              "RPM past end: err=%lu n=%Iu want PARTIAL_COPY/8", GetLastError(), nread);
        SetLastError(0);
        CHECK(!ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)en0.wow64_dll_base, NULL, 16, &nread) &&
              GetLastError() == ERROR_NOACCESS, "RPM NULL buf: err=%lu want NOACCESS", GetLastError());

        /* Review finding 1a: wrapping size (SIZE_T)-1 must fail with *done == 0 and leave buffer untouched */
        memset(tmp, 0xA5, sizeof tmp);
        SetLastError(0);
        nread = 999;
        CHECK(!ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)en0.wow64_dll_base, tmp, (SIZE_T)-1, &nread) &&
              nread == 0, "RPM wraparound (SIZE_T)-1: nread=%Iu want 0 (err=%lu)", nread, GetLastError());
        CHECK(tmp[0] == 0xA5 && tmp[sizeof(tmp) - 1] == 0xA5, "RPM wraparound overwrote destination buffer");

        /* Review finding 1b: PAGE_READWRITE | PAGE_GUARD destination fails with ERROR_NOACCESS and *done == 0 */
        BYTE *gpage = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(gpage != NULL, "VirtualAlloc guard page failed");
        if (gpage) {
            memset(gpage, 0x5A, 64);
            DWORD oldp = 0;
            CHECK(VirtualProtect(gpage, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD failed");
            SetLastError(0);
            nread = 999;
            CHECK(!ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)en0.wow64_dll_base, gpage, 64, &nread) &&
                  GetLastError() == ERROR_NOACCESS && nread == 0,
                  "RPM PAGE_GUARD buf: err=%lu nread=%Iu want NOACCESS/0", GetLastError(), nread);
            VirtualFree(gpage, 0, MEM_RELEASE);
        }

        WCHAR small_buf[4];
        SetLastError(0);
        DWORD gn = GetMappedFileNameW(pi.hProcess, (void *)(ULONG_PTR)en0.wow64_dll_base, small_buf, 4);
        CHECK(gn == 4 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && small_buf[3] == 0,
              "GetMappedFileNameW small buf: ret=%lu err=%lu", gn, GetLastError());
        SetLastError(0);
        WCHAR big_buf[MAX_PATH];
        CHECK(GetMappedFileNameW(pi.hProcess, (void *)(ULONG_PTR)0x7FFF12340000ULL, big_buf, ARRAYSIZE(big_buf)) == 0,
              "GetMappedFileNameW invalid high addr should fail");

        /* Handle lacking PROCESS_VM_READ / PROCESS_QUERY_INFORMATION must still be denied */
        HANDLE hlim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        CHECK(hlim != NULL, "OpenProcess(LIMITED) failed: %lu", GetLastError());
        if (hlim) {
            SetLastError(0);
            CHECK(!ReadProcessMemory(hlim, (void *)(ULONG_PTR)en0.wow64_dll_base, tmp, 16, &nread) &&
                  GetLastError() == ERROR_ACCESS_DENIED,
                  "RPM with LIMITED handle: err=%lu want ACCESS_DENIED", GetLastError());
            SetLastError(0);
            CHECK(GetMappedFileNameW(hlim, (void *)(ULONG_PTR)en0.wow64_dll_base, big_buf, ARRAYSIZE(big_buf)) == 0 &&
                  GetLastError() == ERROR_ACCESS_DENIED,
                  "GetMappedFileNameW with LIMITED handle: err=%lu want ACCESS_DENIED", GetLastError());
            CloseHandle(hlim);
        }
    }

    CHECK(pSymInitialize(pi.hProcess, NULL, TRUE), "SymInitialize(default, TRUE) failed");
    CHECK(pSymEnumerateModulesW64(pi.hProcess, cb_sym_info, &sy0), "SymEnumerateModulesW64(default) failed");
    CHECK(sy0.count_exe == 1 && sy0.count_32 == 1 && sy0.count_64 == en0.count_64 &&
          sy0.count_sysdir == en0.count_sysdir && sy0.count_wowdir == 1 && sy0.count_ntdll == 1,
          "default sym: exe=%u 32=%u 64=%u sys=%u wow=%u ntdll=%u",
          sy0.count_exe, sy0.count_32, sy0.count_64, sy0.count_sysdir, sy0.count_wowdir, sy0.count_ntdll);

    /* 3. Toggle SYMOPT_INCLUDE_32BIT_MODULES + SymRefreshModuleList */
    pSymSetOptions(old_opt | SYMOPT_INCLUDE_32BIT_MODULES);
    CHECK(pSymRefreshModuleList(pi.hProcess), "SymRefreshModuleList(+32bit) failed: %lu", GetLastError());
    struct agg_counts sy1, en1;
    memset(&sy1, 0, sizeof sy1); sy1.proc = pi.hProcess;
    memset(&en1, 0, sizeof en1); en1.proc = pi.hProcess;
    CHECK(pSymEnumerateModulesW64(pi.hProcess, cb_sym_info, &sy1), "SymEnumerateModulesW64(refresh +32bit) failed");
    CHECK(pEnumerateLoadedModulesW64(pi.hProcess, cb_enum_rpm, &en1), "EnumerateLoadedModulesW64(+32bit) failed");
    CHECK(sy1.count_exe == 1 && en1.count_exe == 2, "+32bit exe sym=%u enum=%u (want 1/2)", sy1.count_exe, en1.count_exe);
    CHECK(sy1.count_ntdll == 2 && en1.count_ntdll == 2, "+32bit ntdll sym=%u enum=%u (want 2/2)", sy1.count_ntdll, en1.count_ntdll);
    CHECK(sy1.count_64 == en0.count_64 && en1.count_64 == en0.count_64 &&
          sy1.count_sysdir == en0.count_64 && en1.count_sysdir == en0.count_64,
          "+32bit 64/sys mismatch: sym=%u/%u enum=%u/%u", sy1.count_64, sy1.count_sysdir, en1.count_64, en1.count_sysdir);
    CHECK(sy1.count_32 >= 4 && en1.count_32 == sy1.count_32 + 1 && en1.count_wowdir == sy1.count_wowdir + 1,
          "+32bit 32/wow mismatch: sym=%u/%u enum=%u/%u", sy1.count_32, sy1.count_wowdir, en1.count_32, en1.count_wowdir);

    CHECK(pSymCleanup(pi.hProcess), "SymCleanup failed");
    pSymSetOptions(old_opt);
    TerminateProcess(pi.hProcess, 0);
    /* its last events, or they would be taken for the next child's */
    for (DEBUG_EVENT de = { 0 }; de.dwDebugEventCode != EXIT_PROCESS_DEBUG_EVENT; ) {
        if (!WaitForDebugEvent(&de, 3000)) { CHECK(0, "no EXIT_PROCESS_DEBUG_EVENT of the ended child: %lu", GetLastError()); break; }
        if (de.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && de.u.LoadDll.hFile) CloseHandle(de.u.LoadDll.hFile);
        if (de.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && de.u.CreateProcessInfo.hFile) CloseHandle(de.u.CreateProcessInfo.hFile);
        CHECK(ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE), "ContinueDebugEvent(ended child) failed");
    }
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    /* 4. DebugActiveProcess attach to 32-bit WoW64 process emits 64-bit WoW64 host LOAD_DLLs without STATUS_WX86_BREAKPOINT */
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcessW(attach target) failed: %lu", GetLastError());
        return;
    }
    WaitForInputIdle(pi.hProcess, 5000);
    wait_child_window_visible(pi.dwProcessId, 5000);
    CHECK(DebugActiveProcess(pi.dwProcessId), "DebugActiveProcess(wow64) failed: %lu", GetLastError());
    unsigned att_wow64 = 0, att_ntdll = 0, att_wx86 = 0;
    for (int i = 0; i < 64; i++) {
        DEBUG_EVENT de;
        if (!WaitForDebugEvent(&de, 1000)) break;
        CHECK(de.dwProcessId == pi.dwProcessId, "event %lu of process %lu, not of %lu", de.dwDebugEventCode, de.dwProcessId, pi.dwProcessId);
        if (de.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            WCHAR path[MAX_PATH];
            if (resolve_mapped_dos_path(pi.hProcess, de.u.LoadDll.lpBaseOfDll, path, ARRAYSIZE(path))) {
                const WCHAR *bn = base_name_w(path);
                if (_wcsnicmp(bn, L"wow64", 5) == 0) att_wow64++;
                else if (_wcsicmp(bn, L"ntdll.dll") == 0) att_ntdll++;
            }
            if (de.u.LoadDll.hFile) CloseHandle(de.u.LoadDll.hFile);
        } else if (de.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            if (de.u.CreateProcessInfo.hFile) CloseHandle(de.u.CreateProcessInfo.hFile);
        } else if (de.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            if (de.u.Exception.ExceptionRecord.ExceptionCode == STATUS_WX86_BREAKPOINT) att_wx86++;
        }
        CHECK(ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE), "ContinueDebugEvent(attach) failed");
        if (de.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) break;
    }
    CHECK(att_wow64 >= 3 && att_ntdll == 2 && att_wx86 == 0,
          "attach wow64=%u ntdll=%u wx86=%u (want >=3, 2, 0)", att_wow64, att_ntdll, att_wx86);
    CHECK(DebugActiveProcessStop(pi.dwProcessId), "DebugActiveProcessStop failed: %lu", GetLastError());
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}
#endif

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-sleep") == 0) {
        Sleep(10000);
        return 0;
    }
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "LoadLibraryA(dbghelp.dll) failed: %lu", GetLastError());
    if (hdbg) {
        pSymGetOptions = (pSymGetOptions_t)GetProcAddress(hdbg, "SymGetOptions");
        pSymSetOptions = (pSymSetOptions_t)GetProcAddress(hdbg, "SymSetOptions");
        pSymInitialize = (pSymInitialize_t)GetProcAddress(hdbg, "SymInitialize");
        pSymCleanup = (pSymCleanup_t)GetProcAddress(hdbg, "SymCleanup");
        pSymRefreshModuleList = (pSymRefresh_t)GetProcAddress(hdbg, "SymRefreshModuleList");
        pSymLoadModuleExW = (pSymLoadModuleExW_t)GetProcAddress(hdbg, "SymLoadModuleExW");
        pSymGetModuleBase64 = (pSymGetModuleBase64_t)GetProcAddress(hdbg, "SymGetModuleBase64");
        pSymGetModuleInfoW64 = (pSymGetModuleInfoW64_t)GetProcAddress(hdbg, "SymGetModuleInfoW64");
        pEnumerateLoadedModulesW64 = (pEnumLoadedW64_t)GetProcAddress(hdbg, "EnumerateLoadedModulesW64");
        pSymEnumerateModulesW64 = (pSymEnumW64_t)GetProcAddress(hdbg, "SymEnumerateModulesW64");
        CHECK(pSymGetOptions && pSymSetOptions && pSymInitialize && pSymCleanup && pSymRefreshModuleList &&
              pSymLoadModuleExW && pSymGetModuleBase64 && pSymGetModuleInfoW64 &&
              pEnumerateLoadedModulesW64 && pSymEnumerateModulesW64,
              "missing dbghelp exports");
        if (!g_fails) {
            test_self_modules_dual_arch();
#ifdef _WIN64
            test_wow64_debug_and_dbghelp();
#endif
        }
    }
    if (g_fails) {
        printf("TEST_WAVE_BA_DBGHELP_1439 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_BA_DBGHELP_1439 OK\n");
    return 0;
}

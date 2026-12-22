/*
 * Regression tests for Phase 2 conformance regressions (w1440-p2-conf-reg-fix):
 * 1. gdi32:bitmap — CreateDIBSection & DIB-backed CreateCompatibleBitmap allocate isolated
 *    VirtualAlloc regions so VirtualQuery reports exact page-rounded RegionSize without VMA merging.
 * 2. shell32:shlfolder — IShellFolder2::GetDefaultColumn and GetDefaultSearchGUID on standard
 *    shell folders return E_NOTIMPL without modifying output parameters.
 * 3. dbghelp:dbghelp — WoW64 LOAD_DLL_DEBUG_EVENT reports 32-bit system DLLs under SysWOW64
 *    on both x86_64 and i386, and x86_64 dbghelp (+SYMOPT_INCLUDE_32BIT_MODULES) reports 32-bit
 *    WoW64 system DLLs under SysWOW64 (matching TH32CS_SNAPMODULE32) while i386 keeps system32.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>
#include <shlguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. GDI CreateDIBSection / CreateCompatibleBitmap VirtualQuery isolation ---- */

static void check_dib_mbi(void *bits, SIZE_T expect_sz, const char *label)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    SIZE_T r = VirtualQuery(bits, &mbi, sizeof mbi);
    CHECK(r == sizeof mbi, "%s: VirtualQuery=%Iu", label, r);
    CHECK(mbi.BaseAddress == bits, "%s: BaseAddress=%p != %p", label, mbi.BaseAddress, bits);
    CHECK(mbi.AllocationBase == bits, "%s: AllocationBase=%p != %p", label, mbi.AllocationBase, bits);
    CHECK(mbi.AllocationProtect == PAGE_READWRITE, "%s: AllocProt=0x%lx", label, mbi.AllocationProtect);
    CHECK(mbi.RegionSize == expect_sz, "%s: RegionSize=0x%Ix != 0x%Ix", label, mbi.RegionSize, expect_sz);
    CHECK(mbi.State == MEM_COMMIT, "%s: State=0x%lx", label, mbi.State);
    CHECK(mbi.Protect == PAGE_READWRITE, "%s: Protect=0x%lx", label, mbi.Protect);
    CHECK(mbi.Type == MEM_PRIVATE, "%s: Type=0x%lx", label, mbi.Type);
}

static void test_gdi_dib_virtualquery(void)
{
    HDC hdc = GetDC(0);
    CHECK(hdc != NULL, "GetDC(0)");

    char bmibuf[sizeof(BITMAPINFO) + 16 * sizeof(RGBQUAD)];
    BITMAPINFO *bmi = (BITMAPINFO *)bmibuf;
    memset(bmibuf, 0, sizeof bmibuf);
    bmi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi->bmiHeader.biWidth = 512;
    bmi->bmiHeader.biHeight = 100;
    bmi->bmiHeader.biPlanes = 1;
    bmi->bmiHeader.biBitCount = 24;
    bmi->bmiHeader.biCompression = BI_RGB;

    void *bits1 = NULL, *bits2 = NULL, *bits3 = NULL;
    HBITMAP h1 = CreateDIBSection(hdc, bmi, DIB_RGB_COLORS, &bits1, NULL, 0);
    CHECK(h1 != NULL && bits1 != NULL, "CreateDIBSection 24bpp");
    if (h1 && bits1) check_dib_mbi(bits1, 0x26000, "dib24_first");

    /* Allocate a second DIB while the first is live to ensure distinct VirtualAlloc regions never coalesce. */
    HBITMAP h2 = CreateDIBSection(hdc, bmi, DIB_RGB_COLORS, &bits2, NULL, 0);
    CHECK(h2 != NULL && bits2 != NULL && bits2 != bits1, "CreateDIBSection 24bpp second");
    if (h2 && bits2) check_dib_mbi(bits2, 0x26000, "dib24_second");

    /* Compatible bitmap from a memory DC holding a DIB section also uses VirtualAlloc. */
    HDC memdc = CreateCompatibleDC(hdc);
    CHECK(memdc != NULL, "CreateCompatibleDC");
    if (memdc && h1) {
        HGDIOBJ old = SelectObject(memdc, h1);
        HBITMAP hcb = CreateCompatibleBitmap(memdc, 512, 100);
        CHECK(hcb != NULL, "CreateCompatibleBitmap on DIB DC");
        if (hcb) {
            DIBSECTION ds;
            memset(&ds, 0, sizeof ds);
            CHECK(GetObjectW(hcb, sizeof ds, &ds) == sizeof ds && ds.dsBm.bmBits != NULL, "GetObjectW compat DIB");
            if (ds.dsBm.bmBits) check_dib_mbi(ds.dsBm.bmBits, 0x26000, "compat_dib24");
            DeleteObject(hcb);
        }
        SelectObject(memdc, old);
        DeleteDC(memdc);
    }

    if (h2) DeleteObject(h2);
    if (h1) DeleteObject(h1);
    if (bits1) {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        if (VirtualQuery(bits1, &mbi, sizeof mbi) == sizeof mbi)
            CHECK(mbi.State == MEM_FREE, "dib24 freed state=0x%lx", mbi.State);
    }

    /* 512x100 16bpp BI_BITFIELDS -> 0x19000 */
    bmi->bmiHeader.biBitCount = 16;
    bmi->bmiHeader.biCompression = BI_BITFIELDS;
    ((DWORD *)bmi->bmiColors)[0] = 0xf800;
    ((DWORD *)bmi->bmiColors)[1] = 0x07e0;
    ((DWORD *)bmi->bmiColors)[2] = 0x001f;
    HBITMAP h3 = CreateDIBSection(hdc, bmi, DIB_RGB_COLORS, &bits3, NULL, 0);
    CHECK(h3 != NULL && bits3 != NULL, "CreateDIBSection 16bpp bitfields");
    if (h3 && bits3) check_dib_mbi(bits3, 0x19000, "dib16_bitfields");
    if (h3) DeleteObject(h3);

    ReleaseDC(0, hdc);
}

/* ---- 2. IShellFolder2::GetDefaultColumn & GetDefaultSearchGUID ---- */

static const CLSID kCLSID_MyComputer_    = { 0x20d04fe0, 0x3aea, 0x1069, { 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } };
static const CLSID kCLSID_MyDocuments_   = { 0x450d8fba, 0xad25, 0x11d0, { 0x98, 0xa8, 0x08, 0x00, 0x36, 0x1b, 0x11, 0x03 } };
static const CLSID kCLSID_ControlPanel_  = { 0x21ec2020, 0x3aea, 0x1069, { 0xa2, 0xdd, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } };
static const CLSID kCLSID_NetworkPlaces_ = { 0x208d2c60, 0x3aea, 0x1069, { 0xa2, 0xd7, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } };
static const CLSID kCLSID_Printers_      = { 0x2227a280, 0x3aea, 0x1069, { 0xa2, 0xde, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } };
static const CLSID kCLSID_RecycleBin_    = { 0x645ff040, 0x5081, 0x101b, { 0x9f, 0x08, 0x00, 0xaa, 0x00, 0x2f, 0x95, 0x4e } };
static const CLSID kCLSID_ShellDesktop_  = { 0x00021400, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_shellfolder2_defaults(void)
{
    static const CLSID *const folders[] = {
        &kCLSID_MyComputer_, &kCLSID_MyDocuments_, &kCLSID_ControlPanel_,
        &kCLSID_NetworkPlaces_, &kCLSID_Printers_, &kCLSID_RecycleBin_,
        &kCLSID_ShellDesktop_,
    };
    HRESULT hr = CoInitialize(NULL);
    CHECK(SUCCEEDED(hr), "CoInitialize hr=0x%08lx", (unsigned long)hr);

    for (size_t i = 0; i < sizeof(folders) / sizeof(folders[0]); i++) {
        IShellFolder2 *sf2 = NULL;
        hr = CoCreateInstance(folders[i], NULL, CLSCTX_INPROC_SERVER, &IID_IShellFolder2, (void **)&sf2);
        CHECK(hr == S_OK && sf2 != NULL, "CoCreate folder[%Iu] hr=0x%08lx", i, (unsigned long)hr);
        if (!sf2) continue;

        CHECK(IShellFolder2_GetDefaultColumn(sf2, 0, NULL, NULL) == E_NOTIMPL, "folder[%Iu] GDC(NULL,NULL)", i);
        ULONG sort = 123, disp = 123;
        hr = IShellFolder2_GetDefaultColumn(sf2, 0, &sort, &disp);
        CHECK(hr == E_NOTIMPL && sort == 123 && disp == 123, "folder[%Iu] GDC(both) hr=0x%08lx %lu %lu", i, (unsigned long)hr, sort, disp);
        disp = 123;
        hr = IShellFolder2_GetDefaultColumn(sf2, 0, NULL, &disp);
        CHECK(hr == E_NOTIMPL && disp == 123, "folder[%Iu] GDC(NULL,disp) hr=0x%08lx %lu", i, (unsigned long)hr, disp);
        sort = 123;
        hr = IShellFolder2_GetDefaultColumn(sf2, 0, &sort, NULL);
        CHECK(hr == E_NOTIMPL && sort == 123, "folder[%Iu] GDC(sort,NULL) hr=0x%08lx %lu", i, (unsigned long)hr, sort);

        GUID guid = kCLSID_MyComputer_;
        hr = IShellFolder2_GetDefaultSearchGUID(sf2, &guid);
        CHECK(hr == E_NOTIMPL && memcmp(&guid, &kCLSID_MyComputer_, sizeof(GUID)) == 0,
              "folder[%Iu] GetDefaultSearchGUID hr=0x%08lx", i, (unsigned long)hr);

        IShellFolder2_Release(sf2);
    }

    CoUninitialize();
}

/* ---- 3. WoW64 LOAD_DLL_DEBUG_EVENT & dbghelp module paths ---- */

#define SYMOPT_INCLUDE_32BIT_MODULES_ 0x00002000u

typedef struct _IMAGEHLP_MODULEW64_MIN {
    DWORD SizeOfStruct;
    DWORD64 BaseOfImage;
    DWORD ImageSize;
    DWORD TimeDateStamp;
    DWORD CheckSum;
    DWORD NumSyms;
    DWORD SymType;
    WCHAR ModuleName[32];
    WCHAR ImageName[256];
    WCHAR LoadedImageName[256];
    WCHAR LoadedPdbName[256];
    DWORD CVSig;
    WCHAR CVData[MAX_PATH * 3];
    DWORD PdbSig;
    GUID PdbSig70;
    DWORD PdbAge;
    BOOL PdbUnmatched;
    BOOL DbgUnmatched;
    BOOL LineNumbers;
    BOOL GlobalSymbols;
    BOOL TypeInfo;
    BOOL SourceIndexed;
    BOOL Publics;
    DWORD MachineType;
    DWORD Reserved;
} IMAGEHLP_MODULEW64_MIN;

typedef BOOL (CALLBACK *penum_mod_w64_cb)(PCWSTR, DWORD64, ULONG, PVOID);
typedef BOOL (CALLBACK *psym_enum_mod_w64_cb)(PCWSTR, DWORD64, PVOID);
typedef DWORD (WINAPI *fn_sym_get_opt_t)(void);
typedef DWORD (WINAPI *fn_sym_set_opt_t)(DWORD);
typedef BOOL (WINAPI *fn_sym_init_t)(HANDLE, PCSTR, BOOL);
typedef BOOL (WINAPI *fn_sym_cleanup_t)(HANDLE);
typedef BOOL (WINAPI *fn_enum_loaded_w64_t)(HANDLE, penum_mod_w64_cb, PVOID);
typedef BOOL (WINAPI *fn_sym_enum_w64_t)(HANDLE, psym_enum_mod_w64_cb, PVOID);
typedef BOOL (WINAPI *fn_sym_get_modinfo_w64_t)(HANDLE, DWORD64, IMAGEHLP_MODULEW64_MIN *);

struct path_counts {
    HANDLE proc;
    fn_sym_get_modinfo_w64_t get_info;
    unsigned sys32;
    unsigned wow64;
    unsigned total;
};

static void classify_path(struct path_counts *c, const WCHAR *p)
{
    if (!p || !p[0]) return;
    c->total++;
    WCHAR low[MAX_PATH];
    size_t i = 0;
    for (; p[i] && i + 1 < MAX_PATH; i++)
        low[i] = (p[i] >= L'A' && p[i] <= L'Z') ? (WCHAR)(p[i] + 32) : p[i];
    low[i] = 0;
    if (wcsstr(low, L"\\windows\\system32\\")) c->sys32++;
    else if (wcsstr(low, L"\\windows\\syswow64\\")) c->wow64++;
}

static BOOL CALLBACK on_enum_mod(PCWSTR name, DWORD64 base, ULONG size, PVOID ctx)
{
    (void)base; (void)size;
    classify_path((struct path_counts *)ctx, name);
    return TRUE;
}

static BOOL CALLBACK on_sym_mod(PCWSTR name, DWORD64 base, PVOID ctx)
{
    struct path_counts *c = (struct path_counts *)ctx;
    IMAGEHLP_MODULEW64_MIN mi;
    memset(&mi, 0, sizeof mi);
    mi.SizeOfStruct = sizeof mi;
    if (c->get_info && c->get_info(c->proc, base, &mi) && mi.LoadedImageName[0])
        classify_path(c, mi.LoadedImageName);
    else
        classify_path(c, name);
    return TRUE;
}

static void test_wow64_dbghelp_and_debug_events(void)
{
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "LoadLibrary(dbghelp.dll)");
    if (!hdbg) return;

    fn_sym_get_opt_t pSymGetOptions = (fn_sym_get_opt_t)(void *)GetProcAddress(hdbg, "SymGetOptions");
    fn_sym_set_opt_t pSymSetOptions = (fn_sym_set_opt_t)(void *)GetProcAddress(hdbg, "SymSetOptions");
    fn_sym_init_t pSymInitialize = (fn_sym_init_t)(void *)GetProcAddress(hdbg, "SymInitialize");
    fn_sym_cleanup_t pSymCleanup = (fn_sym_cleanup_t)(void *)GetProcAddress(hdbg, "SymCleanup");
    fn_enum_loaded_w64_t pEnumLoaded = (fn_enum_loaded_w64_t)(void *)GetProcAddress(hdbg, "EnumerateLoadedModulesW64");
    fn_sym_enum_w64_t pSymEnum = (fn_sym_enum_w64_t)(void *)GetProcAddress(hdbg, "SymEnumerateModulesW64");
    fn_sym_get_modinfo_w64_t pSymGetModInfo = (fn_sym_get_modinfo_w64_t)(void *)GetProcAddress(hdbg, "SymGetModuleInfoW64");
    CHECK(pSymGetOptions && pSymSetOptions && pSymInitialize && pSymCleanup && pEnumLoaded && pSymEnum && pSymGetModInfo, "dbghelp procs");
    if (!pSymGetOptions || !pSymSetOptions || !pSymInitialize || !pSymCleanup || !pEnumLoaded || !pSymEnum || !pSymGetModInfo) return;

    WCHAR cmd[MAX_PATH];
#ifdef _WIN64
    UINT n = GetSystemWow64DirectoryW(cmd, MAX_PATH);
#else
    UINT n = GetSystemDirectoryW(cmd, MAX_PATH);
#endif
    CHECK(n > 0 && n + 16 < MAX_PATH, "sysdir len=%u", n);
    if (!n) return;
    wcscat(cmd, L"\\msinfo32.exe");

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, DEBUG_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW(%ls) err=%lu", cmd, GetLastError());
    if (!ok) return;

    struct path_counts ev_cnt = { pi.hProcess, pSymGetModInfo, 0, 0, 0 };
    DEBUG_EVENT de;
    BOOL saw_bp = FALSE;
    for (int iters = 0; iters < 300; iters++) {
        if (!WaitForDebugEvent(&de, saw_bp ? 500 : 5000)) break;
        if (de.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            DWORD p32 = 0;
            SIZE_T r = 0;
            WCHAR name[MAX_PATH] = { 0 };
            if (de.u.CreateProcessInfo.lpImageName &&
                ReadProcessMemory(pi.hProcess, de.u.CreateProcessInfo.lpImageName, &p32, 4, &r) && r == 4 && p32) {
                if (ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)p32, name, sizeof(name) - sizeof(WCHAR), &r))
                    classify_path(&ev_cnt, name);
            }
            if (de.u.CreateProcessInfo.hFile) CloseHandle(de.u.CreateProcessInfo.hFile);
        } else if (de.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            DWORD p32 = 0;
            SIZE_T r = 0;
            WCHAR name[MAX_PATH] = { 0 };
            if (de.u.LoadDll.lpImageName &&
                ReadProcessMemory(pi.hProcess, de.u.LoadDll.lpImageName, &p32, 4, &r) && r == 4 && p32) {
                if (ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)p32, name, sizeof(name) - sizeof(WCHAR), &r))
                    classify_path(&ev_cnt, name);
            }
            if (de.u.LoadDll.hFile) CloseHandle(de.u.LoadDll.hFile);
        } else if (de.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                   de.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
            saw_bp = TRUE;
        }
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE);
    }

    CHECK(saw_bp, "saw initial debug breakpoint");
    CHECK(ev_cnt.wow64 >= 5, "LOAD_DLL wow64 count=%u (sys32=%u, total=%u)", ev_cnt.wow64, ev_cnt.sys32, ev_cnt.total);
#ifndef _WIN64
    CHECK(ev_cnt.sys32 == 0, "i386 LOAD_DLL sys32 count=%u (expected 0)", ev_cnt.sys32);
#endif

    DWORD old_opt = pSymGetOptions();
    pSymSetOptions(old_opt | SYMOPT_INCLUDE_32BIT_MODULES_);

    struct path_counts enum_cnt = { pi.hProcess, pSymGetModInfo, 0, 0, 0 };
    CHECK(pEnumLoaded(pi.hProcess, on_enum_mod, &enum_cnt), "EnumerateLoadedModulesW64 err=%lu", GetLastError());
    CHECK(pSymInitialize(pi.hProcess, NULL, TRUE), "SymInitialize err=%lu", GetLastError());
    struct path_counts sym_cnt = { pi.hProcess, pSymGetModInfo, 0, 0, 0 };
    CHECK(pSymEnum(pi.hProcess, on_sym_mod, &sym_cnt), "SymEnumerateModulesW64 err=%lu", GetLastError());
    pSymCleanup(pi.hProcess);
    pSymSetOptions(old_opt);

#ifdef _WIN64
    /* x64 +32bit on WoW64 child: 64-bit host DLLs in system32 (>=4), 32-bit DLLs + exe in SysWOW64 (>=6). */
    CHECK(enum_cnt.sys32 >= 4 && enum_cnt.wow64 >= 6, "x64 enum sys32=%u wow64=%u", enum_cnt.sys32, enum_cnt.wow64);
    CHECK(sym_cnt.sys32 >= 4 && sym_cnt.wow64 >= 6, "x64 sym sys32=%u wow64=%u", sym_cnt.sys32, sym_cnt.wow64);
#else
    /* i386 on WoW64 child: non-exe DLLs in system32 (>=5), main exe in SysWOW64 (==1). */
    CHECK(enum_cnt.sys32 >= 5 && enum_cnt.wow64 == 1, "i386 enum sys32=%u wow64=%u", enum_cnt.sys32, enum_cnt.wow64);
    CHECK(sym_cnt.sys32 >= 5 && sym_cnt.wow64 == 1, "i386 sym sys32=%u wow64=%u", sym_cnt.sys32, sym_cnt.wow64);
#endif

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ---- 4. DebugActiveProcess while child holds HeapLock(GetProcessHeap()) ---- */

static int run_heaplock_child(const char *ready_name, const char *unlock_name, const char *stop_name)
{
    HANDLE hready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
    HANDLE hunlock = OpenEventA(SYNCHRONIZE, FALSE, unlock_name);
    HANDLE hstop = OpenEventA(SYNCHRONIZE, FALSE, stop_name);
    if (!hready || !hunlock || !hstop) return 2;
    HANDLE heap = GetProcessHeap();
    if (!HeapLock(heap)) return 3;
    SetEvent(hready);
    /* Hold HeapLock while parent attaches and drains all initial LOAD_DLL_DEBUG_EVENTs. */
    DWORD wr1 = WaitForSingleObject(hunlock, 15000);
    HeapUnlock(heap);
    DWORD wr2 = WaitForSingleObject(hstop, 15000);
    CloseHandle(hready);
    CloseHandle(hunlock);
    CloseHandle(hstop);
    return (wr1 == WAIT_OBJECT_0 && wr2 == WAIT_OBJECT_0) ? 0 : 4;
}

static void test_attach_under_heaplock(void)
{
    DWORD pid = GetCurrentProcessId();
    char ready_name[64], unlock_name[64], stop_name[64];
    snprintf(ready_name, sizeof ready_name, "tt_p2_conf_reg_hl_r_%lu", (unsigned long)pid);
    snprintf(unlock_name, sizeof unlock_name, "tt_p2_conf_reg_hl_u_%lu", (unsigned long)pid);
    snprintf(stop_name, sizeof stop_name, "tt_p2_conf_reg_hl_s_%lu", (unsigned long)pid);

    HANDLE hready = CreateEventA(NULL, TRUE, FALSE, ready_name);
    HANDLE hunlock = CreateEventA(NULL, TRUE, FALSE, unlock_name);
    HANDLE hstop = CreateEventA(NULL, TRUE, FALSE, stop_name);
    CHECK(hready != NULL && hunlock != NULL && hstop != NULL, "CreateEvent for heaplock attach");
    if (!hready || !hunlock || !hstop) return;

    char self[MAX_PATH];
    DWORD slen = GetModuleFileNameA(NULL, self, sizeof self);
    CHECK(slen > 0 && slen < sizeof self, "GetModuleFileNameA");
    if (!slen) { CloseHandle(hready); CloseHandle(hunlock); CloseHandle(hstop); return; }

    char cmd[MAX_PATH + 256];
    snprintf(cmd, sizeof cmd, "\"%s\" --heaplock-child %s %s %s", self, ready_name, unlock_name, stop_name);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(--heaplock-child) err=%lu", GetLastError());
    if (!ok) { CloseHandle(hready); CloseHandle(hunlock); CloseHandle(hstop); return; }

    DWORD wr = WaitForSingleObject(hready, 10000);
    CHECK(wr == WAIT_OBJECT_0, "child HeapLock ready wait=%lu", wr);
    if (wr == WAIT_OBJECT_0) {
        BOOL attached = DebugActiveProcess(pi.dwProcessId);
        CHECK(attached, "DebugActiveProcess under HeapLock err=%lu", GetLastError());
        if (attached) {
            DebugSetProcessKillOnExit(FALSE);
            struct path_counts ev_cnt = { pi.hProcess, NULL, 0, 0, 0 };
            DEBUG_EVENT de;
            BOOL saw_cp = FALSE, saw_bp = FALSE, unlocked = FALSE;
            for (int iters = 0; iters < 300 && !saw_bp; iters++) {
                if (!WaitForDebugEvent(&de, unlocked ? 5000 : 300)) {
                    if (!unlocked) {
                        /* All initial attach events drained while HeapLock was held; now unlock so break-in can run. */
                        SetEvent(hunlock);
                        unlocked = TRUE;
                        continue;
                    }
                    break;
                }
                if (de.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
                    void *ptr = NULL;
                    SIZE_T r = 0;
                    WCHAR name[MAX_PATH];
                    memset(name, 0, sizeof name);
                    if (de.u.LoadDll.lpImageName &&
                        ReadProcessMemory(pi.hProcess, de.u.LoadDll.lpImageName, &ptr, sizeof(void *), &r) &&
                        r == sizeof(void *) && ptr) {
                        /* Fixed-size MAX_PATH*sizeof(WCHAR) read verifies bump page readable slack. */
                        BOOL rpm_ok = ReadProcessMemory(pi.hProcess, ptr, name, MAX_PATH * sizeof(WCHAR), &r);
                        CHECK(rpm_ok && r == MAX_PATH * sizeof(WCHAR),
                              "fixed MAX_PATH ReadProcessMemory failed err=%lu r=%Iu", GetLastError(), r);
                        if (rpm_ok) {
                            name[MAX_PATH - 1] = 0;
                            classify_path(&ev_cnt, name);
                        }
                    }
                    if (de.u.LoadDll.hFile) CloseHandle(de.u.LoadDll.hFile);
                } else if (de.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
                    saw_cp = TRUE;
                    if (de.u.CreateProcessInfo.hFile) CloseHandle(de.u.CreateProcessInfo.hFile);
                } else if (de.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                           de.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
                    saw_bp = TRUE;
                }
                ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE);
            }
            CHECK(saw_cp, "attach under HeapLock received CREATE_PROCESS_DEBUG_EVENT");
            CHECK(saw_bp, "attach under HeapLock reached break-in without deadlocking");
#ifdef _WIN64
            CHECK(ev_cnt.sys32 >= 2, "x64 attach LOAD_DLL sys32=%u", ev_cnt.sys32);
#else
            CHECK(ev_cnt.wow64 >= 3 && ev_cnt.sys32 == 0,
                  "i386 attach LOAD_DLL wow64=%u sys32=%u", ev_cnt.wow64, ev_cnt.sys32);
#endif
            CHECK(DebugActiveProcessStop(pi.dwProcessId), "DebugActiveProcessStop err=%lu", GetLastError());
        }
    }

    SetEvent(hunlock);
    SetEvent(hstop);
    DWORD exit_wait = WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 99;
    CHECK(exit_wait == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &ec) && ec == 0,
          "heaplock child exit wait=%lu ec=%lu", exit_wait, ec);
    if (exit_wait != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hready);
    CloseHandle(hunlock);
    CloseHandle(hstop);
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "--heaplock-child") == 0)
        return run_heaplock_child(argv[2], argv[3], argv[4]);
    test_gdi_dib_virtualquery();
    test_shellfolder2_defaults();
    test_wow64_dbghelp_and_debug_events();
    test_attach_under_heaplock();
    if (g_fail) {
        fprintf(stderr, "TEST_P2_CONF_REG_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_CONF_REG_1440 OK\n");
    return 0;
}

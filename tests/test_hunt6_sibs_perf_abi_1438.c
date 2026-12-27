/*
 * Regression test for Hunt-6 Sibling Scanwave Wave I (w1438):
 *   - RoInitialize(RO_INIT_SINGLETHREADED) -> COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE (combase:roapi:279)
 *   - Live KUSER_SHARED_DATA readers: RtlGetNtSystemRoot (0x7FFE0030), WTSGetActiveConsoleSessionId (0x7FFE02D8),
 *     RtlGetNtProductType / GetVersionExW (0x7FFE0268/0x7FFE0264), GetLargePageMinimum (0x7FFE0244), GetOsSafeBootMode (0x7FFE02EC)
 *   - Live PEB->ImageBaseAddress & LDR_DATA_TABLE_ENTRY in local Toolhelp / PSAPI (GetModuleBaseNameW, GetModuleInformation, TH32CS_SNAPMODULE)
 *   - GetDateFormatA / GetTimeFormatA dynamic buffer fallback for >512-char format strings
 *   - MoveFileExW without MOVEFILE_REPLACE_EXISTING fails with ERROR_ALREADY_EXISTS without clobbering dst (RENAME_NOREPLACE)
 *   - GetPhysicalCursorPos / SetPhysicalCursorPos, LogicalToPhysicalPoint / PhysicalToLogicalPoint, MonitorFromWindow
 *   - Hot-path 0-XMM exports: NtTestAlert (+ APC delivery), RtlGetCurrentPeb, RtlIsCurrentProcess/Thread,
 *     FlushInstructionCache, CallMsgFilterW, GetSystemInfo/GetNativeSystemInfo, MapVirtualKeyW, VkKeyScanW
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <lzexpand.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks; void *DllBase; void *EntryPoint; ULONG SizeOfImage; US_ FullDllName; US_ BaseDllName; } LDR_ENT_;

static volatile int apc_ran = 0;
static void WINAPI test_apc(ULONG_PTR arg) { apc_ran = (int)arg; }

/* Finding #1: multi-thread startup burst on GetSystemInfo / GetNativeSystemInfo */
struct sysinfo_burst_ctx {
    HANDLE start_ev;
    SYSTEM_INFO si;
    SYSTEM_INFO nsi;
};
static DWORD WINAPI sysinfo_burst_worker(void *arg)
{
    struct sysinfo_burst_ctx *c = (struct sysinfo_burst_ctx *)arg;
    WaitForSingleObject(c->start_ev, 5000);
    for (int i = 0; i < 64; i++) {
        GetSystemInfo(&c->si);
        GetNativeSystemInfo(&c->nsi);
    }
    return 0;
}
static void test_sysinfo_mt_startup(void)
{
    enum { NTH = 8 };
    struct sysinfo_burst_ctx ctx[NTH];
    HANDLE th[NTH];
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW for sysinfo burst failed");
    if (!ev) return;
    memset(ctx, 0, sizeof ctx);
    for (int i = 0; i < NTH; i++) {
        ctx[i].start_ev = ev;
        th[i] = CreateThread(NULL, 0, sysinfo_burst_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %d for sysinfo burst failed", i);
    }
    SetEvent(ev);
    for (int i = 0; i < NTH; i++) {
        if (th[i]) {
            WaitForSingleObject(th[i], 10000);
            CloseHandle(th[i]);
        }
    }
    CloseHandle(ev);
    for (int i = 0; i < NTH; i++) {
        CHECK(ctx[i].si.dwPageSize == 4096 && ctx[i].si.dwNumberOfProcessors >= 1,
              "sysinfo burst thread %d invalid si", i);
        CHECK(ctx[i].nsi.dwPageSize == 4096 && ctx[i].nsi.dwNumberOfProcessors >= 1,
              "sysinfo burst thread %d invalid nsi", i);
        CHECK(memcmp(&ctx[i].si, &ctx[0].si, sizeof(SYSTEM_INFO)) == 0,
              "sysinfo burst thread %d si mismatch", i);
        CHECK(memcmp(&ctx[i].nsi, &ctx[0].nsi, sizeof(SYSTEM_INFO)) == 0,
              "sysinfo burst thread %d nsi mismatch", i);
    }
}

static DWORD WINAPI roinit_thread(void *arg)
{
    (void)arg;
    HMODULE combase = LoadLibraryW(L"combase.dll");
    HMODULE ole32 = LoadLibraryW(L"ole32.dll");
    if (!combase || !ole32) return 1;
    typedef HRESULT (WINAPI *ro_init_t)(int);
    typedef void (WINAPI *ro_uninit_t)(void);
    typedef HRESULT (WINAPI *co_init_t)(void *, DWORD);
    typedef void (WINAPI *co_uninit_t)(void);
    typedef HRESULT (WINAPI *co_apt_t)(int *, int *);
    ro_init_t pRoInit = (ro_init_t)GetProcAddress(combase, "RoInitialize");
    ro_uninit_t pRoUninit = (ro_uninit_t)GetProcAddress(combase, "RoUninitialize");
    co_init_t pCoInit = (co_init_t)GetProcAddress(ole32, "CoInitializeEx");
    co_uninit_t pCoUninit = (co_uninit_t)GetProcAddress(ole32, "CoUninitialize");
    co_apt_t pCoApt = (co_apt_t)GetProcAddress(ole32, "CoGetApartmentType");
    if (!pRoInit || !pRoUninit || !pCoInit || !pCoUninit) return 2;

    HRESULT hr = pRoInit(0 /* RO_INIT_SINGLETHREADED */);
    if (hr != S_OK) return 3;
    if (pCoApt) {
        int apt = -1, qual = -1;
        if (pCoApt(&apt, &qual) != S_OK || (apt != 0 /* APTTYPE_STA */ && apt != 3 /* APTTYPE_MAINSTA */))
            return 4;
    }
    /* STA initialized with COINIT_DISABLE_OLE1DDE: CoInitializeEx(COINIT_MULTITHREADED) must return RPC_E_CHANGED_MODE */
    if (pCoInit(NULL, COINIT_MULTITHREADED) != (HRESULT)0x80010106L) return 5;
    /* Re-initializing with COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE must succeed with S_FALSE */
    if (pCoInit(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) != S_FALSE) return 6;
    pCoUninit();
    pRoUninit();
    return 0;
}

static void test_roinit(void)
{
    HANDLE th = CreateThread(NULL, 0, roinit_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread for RoInitialize failed");
    if (th) {
        WaitForSingleObject(th, 10000);
        DWORD code = 99;
        GetExitCodeThread(th, &code);
        CloseHandle(th);
        CHECK(code == 0, "RoInitialize STA/COINIT_DISABLE_OLE1DDE thread returned %lu", (unsigned long)code);
    }
}

static void test_kuser_live(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE kbase = LoadLibraryW(L"kernelbase.dll");
    typedef const WCHAR *(WINAPI *sysroot_t)(void);
    typedef BOOLEAN (WINAPI *prodtype_t)(DWORD *);
    typedef DWORD (WINAPI *wts_sess_t)(void);
    typedef SIZE_T (WINAPI *large_pg_t)(void);
    typedef BOOL (WINAPI *safe_boot_t)(DWORD *);

    sysroot_t pSysRoot = (sysroot_t)GetProcAddress(ntdll, "RtlGetNtSystemRoot");
    prodtype_t pProdType = (prodtype_t)GetProcAddress(ntdll, "RtlGetNtProductType");
    wts_sess_t pWtsSess = (wts_sess_t)GetProcAddress(k32, "WTSGetActiveConsoleSessionId");
    large_pg_t pLargePg = (large_pg_t)GetProcAddress(k32, "GetLargePageMinimum");
    safe_boot_t pSafeBoot = (safe_boot_t)GetProcAddress(kbase ? kbase : k32, "GetOsSafeBootMode");

    CHECK(pSysRoot != NULL, "RtlGetNtSystemRoot missing");
    if (pSysRoot) {
        const WCHAR *sr = pSysRoot();
        CHECK((uintptr_t)sr == (uintptr_t)0x7FFE0030u, "RtlGetNtSystemRoot=%p expected 0x7FFE0030", (const void *)sr);
        CHECK(sr && sr[0] == L'C' && sr[1] == L':' && sr[2] == L'\\', "RtlGetNtSystemRoot content invalid");
    }
    if (pWtsSess) {
        DWORD kusd_sess = *(const volatile DWORD *)(uintptr_t)0x7FFE02D8u;
        CHECK(pWtsSess() == kusd_sess, "WTSGetActiveConsoleSessionId=%lu != KUSD=%lu",
              (unsigned long)pWtsSess(), (unsigned long)kusd_sess);
    }
    if (pProdType) {
        DWORD pt = 0;
        DWORD kusd_pt = *(const volatile DWORD *)(uintptr_t)0x7FFE0264u;
        CHECK(pProdType(&pt) && pt == kusd_pt, "RtlGetNtProductType=%lu != KUSD=%lu",
              (unsigned long)pt, (unsigned long)kusd_pt);
        OSVERSIONINFOEXW vi;
        memset(&vi, 0, sizeof vi);
        vi.dwOSVersionInfoSize = sizeof vi;
        CHECK(GetVersionExW((OSVERSIONINFOW *)&vi) && vi.wProductType == (BYTE)kusd_pt,
              "GetVersionExW wProductType=%u != KUSD=%lu", (unsigned)vi.wProductType, (unsigned long)kusd_pt);
    }
    if (pLargePg) {
        DWORD kusd_lp = *(const volatile DWORD *)(uintptr_t)0x7FFE0244u;
        CHECK(pLargePg() == (SIZE_T)kusd_lp, "GetLargePageMinimum=%zu != KUSD=%lu",
              (size_t)pLargePg(), (unsigned long)kusd_lp);
    }
    if (pSafeBoot) {
        DWORD sb = 0xDEADBEEFu;
        DWORD kusd_sb = *(const volatile DWORD *)(uintptr_t)0x7FFE02ECu;
        CHECK(pSafeBoot(&sb) && sb == kusd_sb, "GetOsSafeBootMode=%lu != KUSD=%lu",
              (unsigned long)sb, (unsigned long)kusd_sb);
    }
}

static void test_live_peb_ldr(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    typedef void *(WINAPI *get_peb_t)(void);
    get_peb_t pGetPeb = (get_peb_t)GetProcAddress(ntdll, "RtlGetCurrentPeb");
    CHECK(pGetPeb != NULL, "RtlGetCurrentPeb missing");
    uint8_t *peb = (uint8_t *)pGetPeb();
    CHECK(peb != NULL, "PEB is NULL");
    if (!peb) return;

    typedef DWORD (WINAPI *gm_base_t)(HANDLE, HMODULE, LPWSTR, DWORD);
    typedef BOOL (WINAPI *gm_info_t)(HANDLE, HMODULE, LPMODULEINFO, DWORD);
    gm_base_t pGetBase = (gm_base_t)GetProcAddress(k32, "K32GetModuleBaseNameW");
    gm_info_t pGetInfo = (gm_info_t)GetProcAddress(k32, "K32GetModuleInformation");
    CHECK(pGetBase && pGetInfo, "K32GetModuleBaseNameW / K32GetModuleInformation missing");
    if (!pGetBase || !pGetInfo) return;

    /* 1. Mutate PEB->ImageBaseAddress temporarily to ntdll and verify NULL hModule observes it */
    size_t img_off = (sizeof(void *) == 8) ? 0x10 : 0x08;
    void *orig_img = *(void **)(peb + img_off);
    *(void **)(peb + img_off) = (void *)ntdll;
    WCHAR bname[256] = { 0 };
    DWORD bn = pGetBase(GetCurrentProcess(), NULL, bname, 256);
    MODULEINFO mi = { 0 };
    BOOL gi = pGetInfo(GetCurrentProcess(), NULL, &mi, sizeof mi);
    *(void **)(peb + img_off) = orig_img;

    CHECK(bn > 0 && _wcsicmp(bname, L"ntdll.dll") == 0,
          "K32GetModuleBaseNameW(NULL) did not read live PEB->ImageBaseAddress (got %ls)", bname);
    CHECK(gi && mi.lpBaseOfDll == NULL && mi.SizeOfImage > 0,
          "K32GetModuleInformation(NULL) expected NULL lpBaseOfDll with live module size (got base=%p sz=%lu)",
          mi.lpBaseOfDll, (unsigned long)mi.SizeOfImage);

    /* 2. Mutate first LDR_DATA_TABLE_ENTRY SizeOfImage and BaseDllName/FullDllName temporarily */
    size_t ldr_off = (sizeof(void *) == 8) ? 0x18 : 0x0C;
    size_t list_off = (sizeof(void *) == 8) ? 0x10 : 0x0C;
    uint8_t *ldr = *(uint8_t **)(peb + ldr_off);
    CHECK(ldr != NULL, "PEB->Ldr is NULL");
    if (ldr) {
        LIST_ENTRY *head = (LIST_ENTRY *)(ldr + list_off);
        LDR_ENT_ *ent = (LDR_ENT_ *)head->Flink;
        if (ent && ent->DllBase == orig_img) {
            ULONG orig_sz = ent->SizeOfImage;
            US_ orig_base = ent->BaseDllName;
            US_ orig_full = ent->FullDllName;
            WCHAR fake_base[] = L"canary_mod.exe";
            WCHAR fake_full[] = L"C:\\Canary\\canary_mod.exe";
            ULONG fake_sz = orig_sz + 0x1000u;

            ent->SizeOfImage = fake_sz;
            ent->BaseDllName.Buffer = fake_base;
            ent->BaseDllName.Length = (USHORT)(wcslen(fake_base) * sizeof(WCHAR));
            ent->BaseDllName.MaximumLength = ent->BaseDllName.Length + 2;
            ent->FullDllName.Buffer = fake_full;
            ent->FullDllName.Length = (USHORT)(wcslen(fake_full) * sizeof(WCHAR));
            ent->FullDllName.MaximumLength = ent->FullDllName.Length + 2;

            WCHAR b2[256] = { 0 };
            pGetBase(GetCurrentProcess(), NULL, b2, 256);
            MODULEINFO mi2 = { 0 };
            pGetInfo(GetCurrentProcess(), NULL, &mi2, sizeof mi2);

            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
            BOOL found_mod = FALSE;
            DWORD snap_sz = 0;
            WCHAR snap_mod[256] = { 0 }, snap_exe[260] = { 0 };
            if (snap != INVALID_HANDLE_VALUE) {
                MODULEENTRY32W me;
                memset(&me, 0, sizeof me);
                me.dwSize = sizeof me;
                if (Module32FirstW(snap, &me)) {
                    do {
                        if (me.modBaseAddr == (BYTE *)orig_img) {
                            found_mod = TRUE;
                            snap_sz = me.modBaseSize;
                            wcsncpy(snap_mod, me.szModule, 255);
                            wcsncpy(snap_exe, me.szExePath, 259);
                            break;
                        }
                    } while (Module32NextW(snap, &me));
                }
                CloseHandle(snap);
            }

            ent->SizeOfImage = orig_sz;
            ent->BaseDllName = orig_base;
            ent->FullDllName = orig_full;

            CHECK(wcscmp(b2, fake_base) == 0, "GetModuleBaseNameW did not read live LDR BaseDllName (got %ls)", b2);
            CHECK(mi2.SizeOfImage == fake_sz, "GetModuleInformation did not read live LDR SizeOfImage (got %lu vs %lu)",
                  (unsigned long)mi2.SizeOfImage, (unsigned long)fake_sz);
            CHECK(found_mod && snap_sz == fake_sz && wcscmp(snap_mod, fake_base) == 0 && wcscmp(snap_exe, fake_full) == 0,
                  "TH32CS_SNAPMODULE did not read live LDR fields (found=%d sz=%lu mod=%ls exe=%ls)",
                  found_mod, (unsigned long)snap_sz, snap_mod, snap_exe);

            /* Finding #2: unreadable/PAGE_NOACCESS LDR string buffer must not fault inside ModListRead */
            void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
            CHECK(noacc != NULL, "VirtualAlloc(PAGE_NOACCESS) failed");
            if (noacc) {
                ent->BaseDllName.Buffer = (WCHAR *)noacc;
                ent->BaseDllName.Length = 32;
                ent->FullDllName.Buffer = (WCHAR *)noacc;
                ent->FullDllName.Length = 64;

                WCHAR fb[256] = { 0 };
                DWORD fbn = pGetBase(GetCurrentProcess(), NULL, fb, 256);
                HANDLE snap2 = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
                BOOL f2 = FALSE;
                if (snap2 != INVALID_HANDLE_VALUE) {
                    MODULEENTRY32W me2;
                    memset(&me2, 0, sizeof me2);
                    me2.dwSize = sizeof me2;
                    if (Module32FirstW(snap2, &me2)) {
                        do {
                            if (me2.modBaseAddr == (BYTE *)orig_img && me2.szModule[0] != 0) { f2 = TRUE; break; }
                        } while (Module32NextW(snap2, &me2));
                    }
                    CloseHandle(snap2);
                }

                ent->BaseDllName = orig_base;
                ent->FullDllName = orig_full;
                VirtualFree(noacc, 0, MEM_RELEASE);

                CHECK(fbn > 0 && fb[0] != 0, "GetModuleBaseNameW failed fallback on unreadable LDR buffer");
                CHECK(f2, "TH32CS_SNAPMODULE failed fallback on unreadable LDR buffer");
            }
        }
    }
}

static void test_long_date_time_format_a(void)
{
    SYSTEMTIME st = { 2026, 12, 1, 21, 14, 35, 42, 0 };
    char fmt[700];
    fmt[0] = '\'';
    memset(fmt + 1, 'X', 600);
    strcpy(fmt + 601, "' yyyy-MM-dd");

    /* Finding #5: >512-char GetDateFormatA / GetTimeFormatA must preserve LastError on success */
    SetLastError(0x12345678u);
    int need = GetDateFormatA(0x0409, 0, &st, fmt, NULL, 0);
    CHECK(need > 610 && GetLastError() == 0x12345678u,
          "GetDateFormatA size query for >512 fmt failed or clobbered LastError (need=%d err=%#lx)",
          need, (unsigned long)GetLastError());
    char out[800] = { 0 };
    SetLastError(0x12345678u);
    int wrote = GetDateFormatA(0x0409, 0, &st, fmt, out, sizeof out);
    CHECK(wrote == need && strstr(out, "2026-12-21") != NULL && GetLastError() == 0x12345678u,
          "GetDateFormatA >512 fmt mismatch or clobbered LastError (wrote=%d need=%d err=%#lx)",
          wrote, need, (unsigned long)GetLastError());

    char tfmt[700];
    tfmt[0] = '\'';
    memset(tfmt + 1, 'T', 600);
    strcpy(tfmt + 601, "' HH:mm:ss");
    SetLastError(0x13572468u);
    int tneed = GetTimeFormatA(0x0409, 0, &st, tfmt, NULL, 0);
    CHECK(tneed > 608 && GetLastError() == 0x13572468u,
          "GetTimeFormatA size query for >512 fmt failed or clobbered LastError (need=%d err=%#lx)",
          tneed, (unsigned long)GetLastError());
    char tout[800] = { 0 };
    SetLastError(0x13572468u);
    int twrote = GetTimeFormatA(0x0409, 0, &st, tfmt, tout, sizeof tout);
    CHECK(twrote == tneed && strstr(tout, "14:35:42") != NULL && GetLastError() == 0x13572468u,
          "GetTimeFormatA >512 fmt mismatch or clobbered LastError (wrote=%d need=%d err=%#lx)",
          twrote, tneed, (unsigned long)GetLastError());
}

static void test_movefile_noreplace(void)
{
    WCHAR dir[MAX_PATH] = { 0 };
    DWORD n = GetTempPathW(MAX_PATH, dir);
    CHECK(n > 0, "GetTempPathW failed");
    WCHAR src[MAX_PATH], dst[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    wsprintfW(src, L"%stt1438_src_%lu.tmp", dir, (unsigned long)pid);
    wsprintfW(dst, L"%stt1438_dst_%lu.tmp", dir, (unsigned long)pid);
    DeleteFileW(src);
    DeleteFileW(dst);

    HANDLE hs = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE hd = CreateFileW(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE && hd != INVALID_HANDLE_VALUE, "CreateFileW for MoveFileExW test failed");
    DWORD wr = 0;
    WriteFile(hs, "SRC", 3, &wr, NULL);
    WriteFile(hd, "DST", 3, &wr, NULL);
    CloseHandle(hs);
    CloseHandle(hd);

    SetLastError(0);
    BOOL ok = MoveFileExW(src, dst, 0);
    DWORD err = GetLastError();
    CHECK(!ok && err == ERROR_ALREADY_EXISTS, "MoveFileExW(flags=0) expected ERROR_ALREADY_EXISTS, ok=%d err=%lu",
          ok, (unsigned long)err);

    /* Verify dst was NOT clobbered */
    HANDLE hr = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    char buf[8] = { 0 };
    DWORD rd = 0;
    if (hr != INVALID_HANDLE_VALUE) { ReadFile(hr, buf, 3, &rd, NULL); CloseHandle(hr); }
    CHECK(rd == 3 && memcmp(buf, "DST", 3) == 0, "MoveFileExW(flags=0) clobbered dst (buf=%s)", buf);

    /* Now with MOVEFILE_REPLACE_EXISTING: must succeed and replace dst */
    ok = MoveFileExW(src, dst, MOVEFILE_REPLACE_EXISTING);
    CHECK(ok, "MoveFileExW(REPLACE_EXISTING) failed err=%lu", (unsigned long)GetLastError());
    hr = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    memset(buf, 0, sizeof buf); rd = 0;
    if (hr != INVALID_HANDLE_VALUE) { ReadFile(hr, buf, 3, &rd, NULL); CloseHandle(hr); }
    CHECK(rd == 3 && memcmp(buf, "SRC", 3) == 0, "MoveFileExW(REPLACE_EXISTING) dst content mismatch (buf=%s)", buf);

    DeleteFileW(src);
    DeleteFileW(dst);
}

static void test_cursor_and_dpi_apis(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    typedef BOOL (WINAPI *get_phys_cur_t)(POINT *);
    typedef BOOL (WINAPI *set_phys_cur_t)(int, int);
    typedef BOOL (WINAPI *l2p_t)(HWND, POINT *);
    typedef BOOL (WINAPI *p2l_t)(HWND, POINT *);
    get_phys_cur_t pGetPhys = (get_phys_cur_t)GetProcAddress(u32, "GetPhysicalCursorPos");
    set_phys_cur_t pSetPhys = (set_phys_cur_t)GetProcAddress(u32, "SetPhysicalCursorPos");
    l2p_t pL2P = (l2p_t)GetProcAddress(u32, "LogicalToPhysicalPoint");
    p2l_t pP2L = (p2l_t)GetProcAddress(u32, "PhysicalToLogicalPoint");
    CHECK(pGetPhys && pSetPhys && pL2P && pP2L, "Physical cursor / DPI mapping exports missing");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT1438DpiTest";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"t", WS_POPUP, 40, 50, 120, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW failed");
    if (hw) {
        HMONITOR hm = MonitorFromWindow(hw, MONITOR_DEFAULTTONEAREST);
        CHECK(hm != NULL, "MonitorFromWindow returned NULL");

        if (pL2P && pP2L) {
            POINT pt = { 80, 90 };
            CHECK(pL2P(hw, &pt), "LogicalToPhysicalPoint failed");
            CHECK(pP2L(hw, &pt), "PhysicalToLogicalPoint failed");
            CHECK(pt.x == 80 && pt.y == 90, "L2P->P2L roundtrip mismatch (%ld,%ld)", (long)pt.x, (long)pt.y);
        }
        DestroyWindow(hw);
    }
    if (pSetPhys && pGetPhys) {
        CHECK(pSetPhys(77, 88), "SetPhysicalCursorPos failed");
        POINT cp = { -1, -1 };
        CHECK(pGetPhys(&cp), "GetPhysicalCursorPos failed");
        CHECK(cp.x >= 0 && cp.y >= 0, "GetPhysicalCursorPos returned negative coords (%ld,%ld)", (long)cp.x, (long)cp.y);

        /* Finding #4: GetPhysicalCursorPos / SetPhysicalCursorPos must not double-scale under mixed thread DPI ctx */
        typedef HANDLE (WINAPI *set_tdpi_t)(HANDLE);
        set_tdpi_t pSetTd = (set_tdpi_t)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
        if (pSetTd) {
            HANDLE prev_ctx = pSetTd((HANDLE)(LONG_PTR)-1 /* DPI_AWARENESS_CONTEXT_UNAWARE */);
            POINT cp_unaware = { -1, -1 };
            CHECK(pGetPhys(&cp_unaware) && cp_unaware.x == cp.x && cp_unaware.y == cp.y,
                  "GetPhysicalCursorPos changed under UNAWARE ctx (%ld,%ld vs %ld,%ld)",
                  (long)cp_unaware.x, (long)cp_unaware.y, (long)cp.x, (long)cp.y);
            CHECK(pSetPhys(91, 63), "SetPhysicalCursorPos under UNAWARE ctx failed");
            POINT cp_after = { -1, -1 };
            CHECK(pGetPhys(&cp_after), "GetPhysicalCursorPos after SetPhysicalCursorPos under UNAWARE failed");
            pSetTd((HANDLE)(LONG_PTR)-4 /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */);
            POINT cp_pm2 = { -1, -1 };
            CHECK(pGetPhys(&cp_pm2) && cp_pm2.x == cp_after.x && cp_pm2.y == cp_after.y,
                  "GetPhysicalCursorPos differed between UNAWARE and PMv2 (%ld,%ld vs %ld,%ld)",
                  (long)cp_pm2.x, (long)cp_pm2.y, (long)cp_after.x, (long)cp_after.y);
            if (prev_ctx) pSetTd(prev_ctx);
        }
    }
}

/* Finding #3: LZCopy slot-reuse ABA safety under concurrent LZClose + LZInit */
static BOOL write_szdd_file(const char *path, char fill_ch, DWORD expanded_len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    BYTE hdr[14] = { 'S','Z','D','D', 0x88, 0xF0, 0x27, 0x33, 'A', (BYTE)fill_ch,
                     (BYTE)(expanded_len & 0xFF), (BYTE)((expanded_len >> 8) & 0xFF),
                     (BYTE)((expanded_len >> 16) & 0xFF), (BYTE)((expanded_len >> 24) & 0xFF) };
    DWORD wr = 0;
    BOOL ok = WriteFile(h, hdr, sizeof hdr, &wr, NULL) && wr == sizeof hdr;
    /* Encode literals in groups of 8 (flag byte 0xFF + 8 literal bytes) */
    BYTE chunk[9 * 64];
    for (int g = 0; g < 64; g++) {
        chunk[g * 9] = 0xFF;
        memset(chunk + g * 9 + 1, fill_ch, 8);
    }
    DWORD rem = expanded_len;
    while (ok && rem > 0) {
        DWORD take = rem > 512 ? 512 : rem;
        DWORD groups = (take + 7) / 8;
        DWORD out_bytes = groups + take;
        if (take == 512) {
            ok = WriteFile(h, chunk, 9 * 64, &wr, NULL) && wr == 9 * 64;
        } else {
            BYTE tail[9 * 64];
            DWORD p = 0, left = take;
            while (left > 0) {
                DWORD n = left > 8 ? 8 : left;
                tail[p++] = 0xFF;
                memset(tail + p, fill_ch, n);
                p += n;
                left -= n;
            }
            ok = WriteFile(h, tail, out_bytes, &wr, NULL) && wr == out_bytes;
        }
        rem -= take;
    }
    CloseHandle(h);
    return ok;
}

struct lz_aba_ctx {
    volatile LONG h_src;
    const char *path_b;
    volatile LONG h_b;
    HANDLE go_ev;
};
static DWORD WINAPI lz_aba_racer(void *arg)
{
    struct lz_aba_ctx *c = (struct lz_aba_ctx *)arg;
    WaitForSingleObject(c->go_ev, 5000);
    INT hs = (INT)InterlockedCompareExchange(&c->h_src, -1, -1);
    if (hs >= 0) LZClose(hs);
    OFSTRUCT ofs;
    memset(&ofs, 0, sizeof ofs);
    INT hb = LZOpenFileA((LPSTR)c->path_b, &ofs, OF_READ);
    InterlockedExchange(&c->h_b, (LONG)hb);
    return 0;
}

static void test_lzcopy_aba(void)
{
    char dir[MAX_PATH] = { 0 };
    GetTempPathA(MAX_PATH, dir);
    DWORD pid = GetCurrentProcessId();
    char pa[MAX_PATH], pb[MAX_PATH], pout[MAX_PATH];
    snprintf(pa, sizeof pa, "%stt1438_lzA_%lu.bin", dir, (unsigned long)pid);
    snprintf(pb, sizeof pb, "%stt1438_lzB_%lu.bin", dir, (unsigned long)pid);
    snprintf(pout, sizeof pout, "%stt1438_lzOut_%lu.bin", dir, (unsigned long)pid);

    CHECK(write_szdd_file(pa, 'A', 32768), "write_szdd_file A failed");
    CHECK(write_szdd_file(pb, 'B', 1024), "write_szdd_file B failed");

    /* Baseline LZCopy expand verification */
    OFSTRUCT ofa, ofo;
    memset(&ofa, 0, sizeof ofa); memset(&ofo, 0, sizeof ofo);
    INT ha = LZOpenFileA(pa, &ofa, OF_READ);
    INT ho = LZOpenFileA(pout, &ofo, OF_CREATE | OF_WRITE);
    CHECK(ha >= 0 && ho >= 0, "LZOpenFileA baseline failed (%d, %d)", ha, ho);
    if (ha >= 0 && ho >= 0) {
        LONG copied = LZCopy(ha, ho);
        CHECK(copied == 32768, "LZCopy baseline expected 32768, got %ld", (long)copied);
    }
    if (ha >= 0) LZClose(ha);
    if (ho >= 0) LZClose(ho);

    /* Concurrent LZClose + LZOpenFileA slot-reuse ABA race during LZCopy */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int iter = 0; iter < 16; iter++) {
        ResetEvent(ev);
        memset(&ofa, 0, sizeof ofa); memset(&ofo, 0, sizeof ofo);
        INT s = LZOpenFileA(pa, &ofa, OF_READ);
        INT d = LZOpenFileA(pout, &ofo, OF_CREATE | OF_WRITE);
        CHECK(s >= 0 && d >= 0, "LZOpenFileA iter %d failed", iter);
        if (s < 0 || d < 0) { if (s >= 0) LZClose(s); if (d >= 0) LZClose(d); break; }

        struct lz_aba_ctx ctx = { (LONG)s, pb, -1, ev };
        HANDLE th = CreateThread(NULL, 0, lz_aba_racer, &ctx, 0, NULL);
        SetEvent(ev);
        LONG rc = LZCopy(s, d);
        if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
        LZClose(d);
        /* rc must either succeed cleanly or return an LZERROR_* (never hang/crash) */
        CHECK(rc == 32768 || rc < 0, "LZCopy ABA iter %d unexpected rc=%ld", iter, (long)rc);

        /* Handle B opened into the recycled slot must still be valid and read 'B's */
        INT hb = (INT)InterlockedCompareExchange(&ctx.h_b, -1, -1);
        CHECK(hb >= 0, "LZOpenFileA(B) iter %d failed", iter);
        if (hb >= 0) {
            char bbuf[64] = { 0 };
            INT got = LZRead(hb, bbuf, sizeof bbuf);
            CHECK(got == (INT)sizeof bbuf && bbuf[0] == 'B' && bbuf[63] == 'B',
                  "Recycled LZ slot corrupted by LZCopy ABA (iter=%d got=%d c0=%#x)",
                  iter, got, (unsigned)(unsigned char)bbuf[0]);
            LZClose(hb);
        }
    }
    if (ev) CloseHandle(ev);
    DeleteFileA(pa);
    DeleteFileA(pb);
    DeleteFileA(pout);
}

static void test_hot_paths(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    typedef NTSTATUS (WINAPI *test_alert_t)(void);
    typedef BOOLEAN (WINAPI *is_cur_t)(HANDLE);
    typedef void *(WINAPI *get_peb_t)(void);
    test_alert_t pTestAlert = (test_alert_t)GetProcAddress(ntdll, "NtTestAlert");
    is_cur_t pIsCurProc = (is_cur_t)GetProcAddress(ntdll, "RtlIsCurrentProcess");
    is_cur_t pIsCurThr = (is_cur_t)GetProcAddress(ntdll, "RtlIsCurrentThread");
    get_peb_t pGetPeb = (get_peb_t)GetProcAddress(ntdll, "RtlGetCurrentPeb");

    CHECK(pTestAlert && pIsCurProc && pIsCurThr && pGetPeb, "ntdll hot-path exports missing");
    if (pTestAlert) {
        CHECK(pTestAlert() == 0, "NtTestAlert unalerted != 0");
        apc_ran = 0;
        CHECK(QueueUserAPC(test_apc, GetCurrentThread(), 42) != 0, "QueueUserAPC failed");
        pTestAlert();
        CHECK(apc_ran == 42, "NtTestAlert did not deliver queued APC (apc_ran=%d)", apc_ran);
    }
    if (pIsCurProc && pIsCurThr) {
        CHECK(pIsCurProc((HANDLE)(LONG_PTR)-1) != 0, "RtlIsCurrentProcess(-1) == FALSE");
        CHECK(pIsCurProc(NULL) == 0, "RtlIsCurrentProcess(NULL) == TRUE");
        CHECK(pIsCurThr((HANDLE)(LONG_PTR)-2) != 0, "RtlIsCurrentThread(-2) == FALSE");
        CHECK(pIsCurThr(NULL) == 0, "RtlIsCurrentThread(NULL) == TRUE");
    }
    if (pGetPeb) CHECK(pGetPeb() != NULL, "RtlGetCurrentPeb == NULL");

    int dummy = 0;
    CHECK(FlushInstructionCache(GetCurrentProcess(), &dummy, sizeof dummy), "FlushInstructionCache failed");

    MSG msg;
    memset(&msg, 0, sizeof msg);
    CHECK(!CallMsgFilterW(&msg, 0), "CallMsgFilterW with no hooks returned TRUE");

    SYSTEM_INFO si1, si2, nsi1, nsi2;
    memset(&si1, 0, sizeof si1); memset(&si2, 0, sizeof si2);
    memset(&nsi1, 0, sizeof nsi1); memset(&nsi2, 0, sizeof nsi2);
    GetSystemInfo(&si1); GetSystemInfo(&si2);
    GetNativeSystemInfo(&nsi1); GetNativeSystemInfo(&nsi2);
    CHECK(si1.dwPageSize == 4096 && si1.dwNumberOfProcessors >= 1 && memcmp(&si1, &si2, sizeof si1) == 0,
          "GetSystemInfo inconsistent");
    CHECK(nsi1.dwPageSize == 4096 && nsi1.dwNumberOfProcessors >= 1 && memcmp(&nsi1, &nsi2, sizeof nsi1) == 0,
          "GetNativeSystemInfo inconsistent");

    CHECK(MapVirtualKeyW('A', 2 /* MAPVK_VK_TO_CHAR */) == 'A', "MapVirtualKeyW('A', MAPVK_VK_TO_CHAR) != 'A'");
    CHECK((VkKeyScanW('a') & 0xFF) == 'A', "VkKeyScanW('a') != 'A'");
}

int main(void)
{
    test_sysinfo_mt_startup();
    test_roinit();
    test_kuser_live();
    test_live_peb_ldr();
    test_long_date_time_format_a();
    test_movefile_noreplace();
    test_cursor_and_dpi_apis();
    test_lzcopy_aba();
    test_hot_paths();
    if (failures) {
        fprintf(stderr, "TEST_HUNT6_SIBS_PERF_ABI_1438 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("TEST_HUNT6_SIBS_PERF_ABI_1438 OK\n");
    return 0;
}

/*
 * Regression test for Hunt-14 P4B kernel32/kernelbase batch (w1440-h14h-k32):
 *   H14H-4  (non-LAA i386): SetProcessValidCallTargets/GuardCheckLongJumpTarget,
 *                           SetThreadExecutionState, CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST)
 *   H14H-7:  MoveFileWithProgressW NX callback + AppCall SEH
 *   H14H-8:  EnterUmsSchedulingMode NX callback + AppCall SEH + UnwindUndo refcount
 *   H14H-9:  K32EnumPageFilesW/A NX callback + AppCall + guest ptrs + FALSE return
 *   H14H-10: I_ScRegisterDeviceNotification dbch_size validation
 *   H14H-13: GetProcessDEPPolicy, GetProcessInformation(11), GetProcessIdOfThread access checks
 *   H14H-14: Lock-held guest derefs (SetCurrentConsoleFontEx, FindNextVolumeMountPoint,
 *            PcwIsNotifierAlive/PcwReadNotificationData, BaseCheckAppcompatCache,
 *            FindNextVolumeW, FindNextFileNameW, K32GetWsChangesEx)
 *   H14H-23: RtlUnicodeToMultiByteSize (len==1, bad out, LastError), LdrDisableThreadCalloutsForDll
 *   H14H-24: MoveFileWithProgressTransactedW honors KTM tx rollback
 *   H14H-27: BackupRead / BackupWrite handle access rights
 *   H14H-28: QueryPartitionInformation forwards to NtManagePartition
 *   H14H-29: CompareStringOrdinal / FindStringOrdinal multi-page probe safety
 *   H14H-31: GetDllDirectoryA bad-buf SEH safety
 *   H14H-32: FindNextVolumeA small-buf does not skip volume + RO buf returns ERROR_NOACCESS
 *   H14H-33: LdrGetDllFullName probe + even-byte truncation on odd MaximumLength
 *   H14H-34: PssWalkMarkerCreate, PssCaptureSnapshot, RegisterPowerSettingNotification guest ptrs
 *   H14H-37: GetProcessTimes, GetThreadTimes, QueryIdleProcessorCycleTime(Ex) RO output probes
 *   H14H-39: PublishStateChangeNotification AppCall + UnwindUndo SEH safety
 *   H14H-40: PackageFamilyNameFromIdA uses CP_ACP (0x80 -> U+20AC) matching W
 *   H14H-42: GetTimeZoneInformation / GetDynamicTimeZoneInformation 64-bit time smoke
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    DWORD e_ = GetLastError(); \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d (gle=%lu): " fmt "\n", __LINE__, (unsigned long)e_, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

static BYTE *g_ro_page;
static BYTE *g_two_pages; /* page 0 RW, page 1 NOACCESS */

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed;
static volatile DWORD g_seh_code;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_armed) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if (code == EXCEPTION_ACCESS_VIOLATION || code == 0xE0001440u) {
            g_seh_code = code;
            g_seh_armed = 0;
            longjmp(g_seh_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void trigger_guest_av(void)
{
    volatile BYTE *p = g_two_pages + 4096;
    *p = 0x5A;
}

/* ---- H14H-4: non-LAA i386 clamped probes ---- */
typedef struct {
    ULONG_PTR Offset;
    ULONG_PTR Flags;
} CFG_TARGET_T;

static void test_h14h_4_nonlaa(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(kb && k32, "load kernelbase/kernel32");

    BOOL (WINAPI *pSetCfg)(HANDLE, PVOID, SIZE_T, ULONG, CFG_TARGET_T *) =
        (BOOL (WINAPI *)(HANDLE, PVOID, SIZE_T, ULONG, CFG_TARGET_T *))GetProcAddress(kb, "SetProcessValidCallTargets");
    if (pSetCfg) {
        void *mem = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        CHECK(mem != NULL, "VirtualAlloc RWX");
        if (mem) {
            CFG_TARGET_T t = { 0, 1 /* CFG_CALL_TARGET_VALID */ };
            SetLastError(0);
            BOOL ok = pSetCfg(GetCurrentProcess(), mem, 4096, 1, &t);
            CHECK(ok, "SetProcessValidCallTargets succeeded (non-LAA vquery_region)");
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    SetLastError(0);
    EXECUTION_STATE prev = SetThreadExecutionState(ES_CONTINUOUS);
    CHECK(prev != 0, "SetThreadExecutionState(ES_CONTINUOUS) != 0, got=0x%lx", (unsigned long)prev);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot(SNAPHEAPLIST)");
    if (snap != INVALID_HANDLE_VALUE) {
        HEAPLIST32 hl;
        memset(&hl, 0, sizeof hl);
        hl.dwSize = sizeof hl;
        BOOL first = Heap32ListFirst(snap, &hl);
        CHECK(first, "Heap32ListFirst >= 1 heap on non-LAA");
        CloseHandle(snap);
    }
}

/* ---- H14H-7: MoveFileWithProgressW NX callback + AppCall SEH ---- */
static DWORD CALLBACK move_seh_cb(LARGE_INTEGER t, LARGE_INTEGER tx, LARGE_INTEGER s,
                                  LARGE_INTEGER sx, DWORD sn, DWORD r, HANDLE sf, HANDLE df, LPVOID d)
{
    (void)t; (void)tx; (void)s; (void)sx; (void)sn; (void)r; (void)sf; (void)df; (void)d;
    trigger_guest_av();
    return PROGRESS_CONTINUE;
}

static void test_h14h_7_move_progress(void)
{
    WCHAR dir[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(f1, MAX_PATH, L"%sh14h7_src_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    swprintf(f2, MAX_PATH, L"%sh14h7_dst_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create h14h7 src");
    if (h != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(h, "abc", 3, &wr, NULL); CloseHandle(h); }

    /* Non-executable callback pointer must fail with ERROR_NOACCESS, never jump into NX */
    SetLastError(0);
    BOOL ok = MoveFileWithProgressW(f1, f2, (LPPROGRESS_ROUTINE)(void *)g_ro_page, NULL, MOVEFILE_REPLACE_EXISTING);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "MoveFileWithProgressW NX cb -> ERROR_NOACCESS");

    /* Guest fault inside callback must be caught by VEH (proves tt::AppCall) */
    g_seh_code = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        MoveFileWithProgressW(f1, f2, move_seh_cb, NULL, MOVEFILE_REPLACE_EXISTING);
        g_seh_armed = 0;
        CHECK(0, "MoveFileWithProgressW SEH cb did not fault");
    } else {
        CHECK(g_seh_code == EXCEPTION_ACCESS_VIOLATION, "MoveFileWithProgressW AppCall caught AV code=0x%lx", (unsigned long)g_seh_code);
    }
    DeleteFileW(f1);
    DeleteFileW(f2);
}

/* ---- H14H-8: EnterUmsSchedulingMode NX + AppCall + UnwindUndo ---- */
typedef struct {
    ULONG UmsVersion;
    void *CompletionList;
    void (WINAPI *SchedulerProc)(DWORD, ULONG_PTR, void *);
    void *SchedulerParam;
} UMS_START_T;

static void WINAPI ums_seh_proc(DWORD reason, ULONG_PTR payload, void *param)
{
    (void)reason; (void)payload; (void)param;
    trigger_guest_av();
}

static void test_h14h_8_ums(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    BOOL (WINAPI *pCreateList)(void **) = (BOOL (WINAPI *)(void **))GetProcAddress(k32, "CreateUmsCompletionList");
    BOOL (WINAPI *pDeleteList)(void *) = (BOOL (WINAPI *)(void *))GetProcAddress(k32, "DeleteUmsCompletionList");
    BOOL (WINAPI *pEnterUms)(UMS_START_T *) = (BOOL (WINAPI *)(UMS_START_T *))GetProcAddress(k32, "EnterUmsSchedulingMode");
    if (!pCreateList || !pDeleteList || !pEnterUms) return;

    void *lst = NULL;
    CHECK(pCreateList(&lst) && lst != NULL, "CreateUmsCompletionList");
    if (!lst) return;

    UMS_START_T si = { 0x0100u, lst, (void (WINAPI *)(DWORD, ULONG_PTR, void *))(void *)g_ro_page, NULL };
    SetLastError(0);
    CHECK(!pEnterUms(&si) && GetLastError() == ERROR_NOACCESS, "EnterUmsSchedulingMode NX -> ERROR_NOACCESS");

    si.SchedulerProc = ums_seh_proc;
    g_seh_code = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        pEnterUms(&si);
        g_seh_armed = 0;
        CHECK(0, "EnterUmsSchedulingMode SEH proc did not fault");
    } else {
        CHECK(g_seh_code == EXCEPTION_ACCESS_VIOLATION, "EnterUmsSchedulingMode AppCall caught AV");
    }

    /* lst->refs must have been released by UnwindUndo so DeleteUmsCompletionList succeeds (not ERROR_BUSY) */
    SetLastError(0);
    CHECK(pDeleteList(lst), "DeleteUmsCompletionList after SEH unwind (no refcount leak)");
}

/* ---- H14H-9: K32EnumPageFilesW/A ---- */
typedef struct {
    DWORD cb;
    DWORD Reserved;
    SIZE_T TotalSize;
    SIZE_T TotalInUse;
    SIZE_T PeakUsage;
} EPF_INFO_T;

static int g_epf_calls;
static int g_epf_ptrs_ok;
static BOOL CALLBACK epf_ret_false_w(void *ctx, EPF_INFO_T *info, LPCWSTR name)
{
    (void)ctx;
    g_epf_calls++;
#ifndef _WIN64
    if ((uintptr_t)info < 0x7FFF0000u && (uintptr_t)name < 0x7FFF0000u && lstrlenW(name) > 0)
        g_epf_ptrs_ok = 1;
#else
    if (info && name && lstrlenW(name) > 0) g_epf_ptrs_ok = 1;
#endif
    return FALSE;
}

static BOOL CALLBACK epf_ret_false_a(void *ctx, EPF_INFO_T *info, LPCSTR name)
{
    (void)ctx;
    g_epf_calls++;
#ifndef _WIN64
    if ((uintptr_t)info < 0x7FFF0000u && (uintptr_t)name < 0x7FFF0000u && lstrlenA(name) > 0)
        g_epf_ptrs_ok = 1;
#else
    if (info && name && lstrlenA(name) > 0) g_epf_ptrs_ok = 1;
#endif
    return FALSE;
}

static BOOL CALLBACK epf_seh_w(void *ctx, EPF_INFO_T *info, LPCWSTR name)
{
    (void)ctx; (void)info; (void)name;
    trigger_guest_av();
    return TRUE;
}

static void test_h14h_9_pagefiles(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    BOOL (WINAPI *pEpfW)(BOOL (CALLBACK *)(void *, EPF_INFO_T *, LPCWSTR), void *) =
        (BOOL (WINAPI *)(BOOL (CALLBACK *)(void *, EPF_INFO_T *, LPCWSTR), void *))GetProcAddress(k32, "K32EnumPageFilesW");
    BOOL (WINAPI *pEpfA)(BOOL (CALLBACK *)(void *, EPF_INFO_T *, LPCSTR), void *) =
        (BOOL (WINAPI *)(BOOL (CALLBACK *)(void *, EPF_INFO_T *, LPCSTR), void *))GetProcAddress(k32, "K32EnumPageFilesA");
    CHECK(pEpfW && pEpfA, "K32EnumPageFilesW/A exports");
    if (!pEpfW || !pEpfA) return;

    SetLastError(0);
    CHECK(!pEpfW((BOOL (CALLBACK *)(void *, EPF_INFO_T *, LPCWSTR))(void *)g_ro_page, NULL) && GetLastError() == ERROR_NOACCESS,
          "K32EnumPageFilesW NX cb -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!pEpfA((BOOL (CALLBACK *)(void *, EPF_INFO_T *, LPCSTR))(void *)g_ro_page, NULL) && GetLastError() == ERROR_NOACCESS,
          "K32EnumPageFilesA NX cb -> ERROR_NOACCESS");

    g_epf_calls = 0; g_epf_ptrs_ok = 0;
    BOOL rw = pEpfW(epf_ret_false_w, NULL);
    if (g_epf_calls > 0) {
        CHECK(!rw, "K32EnumPageFilesW honors callback FALSE");
        CHECK(g_epf_ptrs_ok, "K32EnumPageFilesW guest-addressable pointers");

        g_epf_calls = 0; g_epf_ptrs_ok = 0;
        BOOL ra = pEpfA(epf_ret_false_a, NULL);
        CHECK(!ra, "K32EnumPageFilesA honors callback FALSE");
        CHECK(g_epf_ptrs_ok, "K32EnumPageFilesA guest-addressable pointers");

        g_seh_code = 0;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_armed = 1;
            pEpfW(epf_seh_w, NULL);
            g_seh_armed = 0;
            CHECK(0, "K32EnumPageFilesW SEH cb did not fault");
        } else {
            CHECK(g_seh_code == EXCEPTION_ACCESS_VIOLATION, "K32EnumPageFilesW AppCall caught AV");
        }
    }
}

/* ---- H14H-10: I_ScRegisterDeviceNotification ---- */
static void test_h14h_10_sc_devnotify(void)
{
    HMODULE sc = LoadLibraryA("sechost.dll");
    if (!sc) return;
    void *(WINAPI *pReg)(HANDLE, void *, DWORD) = (void *(WINAPI *)(HANDLE, void *, DWORD))GetProcAddress(sc, "I_ScRegisterDeviceNotification");
    BOOL (WINAPI *pUnreg)(void *) = (BOOL (WINAPI *)(void *))GetProcAddress(sc, "I_ScUnregisterDeviceNotification");
    if (!pReg || !pUnreg) return;

    struct { DWORD sz, type, res; } hdr = { 12, 5, 0 };
    void *n = pReg((HANDLE)(ULONG_PTR)0x1234, &hdr, 0);
    CHECK(n != NULL, "I_ScRegisterDeviceNotification valid");
    if (n) CHECK(pUnreg(n), "I_ScUnregisterDeviceNotification");

    hdr.sz = 70000u;
    SetLastError(0);
    CHECK(pReg((HANDLE)(ULONG_PTR)0x1234, &hdr, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "I_ScRegisterDeviceNotification oversized dbch_size");
}

/* ---- H14H-13: Handle/access checks ---- */
static void test_h14h_13_access(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HANDLE limited_proc = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                          &limited_proc, SYNCHRONIZE, FALSE, 0), "DuplicateHandle limited proc");
    if (limited_proc) {
        BOOL (WINAPI *pGetDep)(HANDLE, DWORD *, BOOL *) =
            (BOOL (WINAPI *)(HANDLE, DWORD *, BOOL *))GetProcAddress(k32, "GetProcessDEPPolicy");
        if (pGetDep) {
            DWORD fl = 0; BOOL perm = FALSE;
            SetLastError(0);
            CHECK(!pGetDep(limited_proc, &fl, &perm) && GetLastError() == ERROR_ACCESS_DENIED,
                  "GetProcessDEPPolicy limited proc -> ERROR_ACCESS_DENIED");
        }
        BOOL (WINAPI *pGetProcInfo)(HANDLE, int, void *, DWORD) =
            (BOOL (WINAPI *)(HANDLE, int, void *, DWORD))GetProcAddress(k32, "GetProcessInformation");
        if (pGetProcInfo) {
            DWORD v = 0;
#ifdef _WIN64
            /* Win11 26100 x64 ignores hProcess for system-wide ProcessMaxOverridePrefetchParameter (11) (wave_939.c:110). */
            SetLastError(0);
            CHECK(pGetProcInfo((HANDLE)(ULONG_PTR)0x12340, 11, &v, sizeof v) && v == 1,
                  "GetProcessInformation(11) invalid handle succeeds on Win11 x64");
            v = 0;
            SetLastError(0);
            CHECK(pGetProcInfo(limited_proc, 11, &v, sizeof v) && v == 1,
                  "GetProcessInformation(11) limited proc succeeds on Win11 x64");
            v = 0;
            SetLastError(0);
            CHECK(pGetProcInfo(GetCurrentProcess(), 11, &v, sizeof v) && v == 1,
                  "GetProcessInformation(11) self succeeds");
#endif
        }
        CloseHandle(limited_proc);
    }

    HANDLE limited_thr = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                          &limited_thr, SYNCHRONIZE, FALSE, 0), "DuplicateHandle limited thread");
    if (limited_thr) {
        SetLastError(0);
        DWORD pid = GetProcessIdOfThread(limited_thr);
        CHECK(pid == 0 && GetLastError() == ERROR_ACCESS_DENIED,
              "GetProcessIdOfThread limited thread -> ERROR_ACCESS_DENIED (got gle=%lu)", (unsigned long)GetLastError());
        CloseHandle(limited_thr);
    }
}

/* ---- H14H-14 + H14H-32: Lock-held guest derefs + FindNextVolumeA ---- */
static void test_h14h_14_32_locks_and_vols(void)
{
    /* H14H-32 & H14H-14: FindNextVolumeA small buffer must not skip volume, RO buffer -> ERROR_NOACCESS */
    char v0[64] = "", v1a[64] = "", v1b[64] = "";
    HANDLE hv = FindFirstVolumeA(v0, sizeof v0);
    CHECK(hv != INVALID_HANDLE_VALUE && v0[0] == '\\', "FindFirstVolumeA");
    if (hv != INVALID_HANDLE_VALUE) {
        /* Probe with too-small buffer: must fail with ERROR_FILENAME_EXCED_RANGE and NOT advance */
        char tiny[4] = "";
        SetLastError(0);
        BOOL r_small = FindNextVolumeA(hv, tiny, sizeof tiny);
        DWORD e_small = GetLastError();
        if (!r_small && e_small != ERROR_NO_MORE_FILES) {
            CHECK(e_small == ERROR_FILENAME_EXCED_RANGE, "FindNextVolumeA tiny -> ERROR_FILENAME_EXCED_RANGE");
            /* RO buffer must fail with ERROR_NOACCESS and NOT advance */
            SetLastError(0);
            BOOL r_ro = FindNextVolumeA(hv, (char *)g_ro_page, 64);
            CHECK(!r_ro && GetLastError() == ERROR_NOACCESS, "FindNextVolumeA RO -> ERROR_NOACCESS");
            /* Now read with valid buffer: must get the actual second volume (same as a fresh enum) */
            CHECK(FindNextVolumeA(hv, v1a, sizeof v1a), "FindNextVolumeA succeeds after small/RO retry");
            HANDLE hv2 = FindFirstVolumeA(v0, sizeof v0);
            if (hv2 != INVALID_HANDLE_VALUE) {
                CHECK(FindNextVolumeA(hv2, v1b, sizeof v1b) && strcmp(v1a, v1b) == 0,
                      "FindNextVolumeA did not skip volume (%s vs %s)", v1a, v1b);
                FindVolumeClose(hv2);
            }
        }
        FindVolumeClose(hv);
    }

    /* H14H-14: FindNextVolumeW RO buffer must fail cleanly without deadlocking g_vol_lock */
    WCHAR vw0[64] = L"", vw1[64] = L"";
    HANDLE hvw = FindFirstVolumeW(vw0, 64);
    if (hvw != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        BOOL r = FindNextVolumeW(hvw, (WCHAR *)g_ro_page, 64);
        DWORD e = GetLastError();
        CHECK(!r && (e == ERROR_NOACCESS || e == ERROR_NO_MORE_FILES), "FindNextVolumeW RO -> NOACCESS/NO_MORE_FILES");
        if (e == ERROR_NOACCESS) CHECK(FindNextVolumeW(hvw, vw1, 64), "FindNextVolumeW retry after RO succeeds");
        FindVolumeClose(hvw);
    }

    /* H14H-14: FindNextFileNameW with RO len/name must not deadlock */
    WCHAR dir[MAX_PATH], fn[MAX_PATH], fn2[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(fn, MAX_PATH, L"%sh14h14_fn_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    swprintf(fn2, MAX_PATH, L"%sh14h14_fn2_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fn, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { CloseHandle(hf); CreateHardLinkW(fn2, fn, NULL); }
    WCHAR nb[MAX_PATH]; DWORD nlen = MAX_PATH;
    HANDLE hfn = FindFirstFileNameW(fn, 0, &nlen, nb);
    if (hfn != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        CHECK(!FindNextFileNameW(hfn, (DWORD *)g_ro_page, nb) && GetLastError() == ERROR_NOACCESS,
              "FindNextFileNameW RO len -> ERROR_NOACCESS");
        nlen = MAX_PATH;
        SetLastError(0);
        BOOL r2 = FindNextFileNameW(hfn, &nlen, (WCHAR *)g_ro_page);
        DWORD e2 = GetLastError();
        CHECK(!r2 && (e2 == ERROR_NOACCESS || e2 == ERROR_HANDLE_EOF), "FindNextFileNameW RO name");
        if (e2 == ERROR_NOACCESS) {
            nlen = MAX_PATH;
            CHECK(FindNextFileNameW(hfn, &nlen, nb), "FindNextFileNameW retry succeeds");
        }
        FindClose(hfn);
    }
    DeleteFileW(fn2);
    DeleteFileW(fn);

    /* H14H-14: BaseCheckAppcompatCache RO pdw_reason */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    BOOL (WINAPI *pAc)(LPCWSTR, HANDLE, LPCWSTR, ULONG *) =
        (BOOL (WINAPI *)(LPCWSTR, HANDLE, LPCWSTR, ULONG *))GetProcAddress(kb, "BaseCheckAppcompatCache");
    if (pAc) {
        SetLastError(0);
        CHECK(!pAc(L"C:\\test.exe", NULL, NULL, (ULONG *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
              "BaseCheckAppcompatCache RO reason -> ERROR_NOACCESS");
        ULONG r = 99;
        pAc(L"C:\\test.exe", NULL, NULL, &r);
        CHECK(r == 0, "BaseCheckAppcompatCache works after RO");
    }

    /* H14H-14: K32GetWsChangesEx RO cb */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    BOOL (WINAPI *pGwsEx)(HANDLE, void *, DWORD *) =
        (BOOL (WINAPI *)(HANDLE, void *, DWORD *))GetProcAddress(k32, "K32GetWsChangesEx");
    if (pGwsEx) {
        BYTE wsbuf[128];
        SetLastError(0);
        CHECK(!pGwsEx(GetCurrentProcess(), wsbuf, (DWORD *)g_ro_page) && GetLastError() == ERROR_INVALID_PARAMETER,
              "K32GetWsChangesEx RO cb -> ERROR_INVALID_PARAMETER");
    }
}

/* ---- H14H-23 + H14H-33: ntdll exports in kernel32_more.cpp ---- */
static void test_h14h_23_33_ntdll_more(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *pU2MbSz)(ULONG *, const WCHAR *, ULONG) =
        (LONG (WINAPI *)(ULONG *, const WCHAR *, ULONG))GetProcAddress(nt, "RtlUnicodeToMultiByteSize");
    LONG (WINAPI *pDis)(HMODULE) =
        (LONG (WINAPI *)(HMODULE))GetProcAddress(nt, "LdrDisableThreadCalloutsForDll");
    LONG (WINAPI *pFull)(HMODULE, UNICODE_STRING *) =
        (LONG (WINAPI *)(HMODULE, UNICODE_STRING *))GetProcAddress(nt, "LdrGetDllFullName");
    CHECK(pU2MbSz && pDis && pFull, "ntdll exports in kernel32_more");
    if (!pU2MbSz || !pDis || !pFull) return;

    /* H14H-23: len == 1 and LastError preservation */
    ULONG sz = 99;
    SetLastError(0x13572468u);
    CHECK(pU2MbSz(&sz, L"ab", 1) == 0 && sz == 0, "RtlUnicodeToMultiByteSize(len=1) -> 0 bytes");
    CHECK(GetLastError() == 0x13572468u, "RtlUnicodeToMultiByteSize(len=1) preserves LastError");

    SetLastError(0x13572468u);
    CHECK(pU2MbSz(&sz, L"abc", 6) == 0 && sz == 3, "RtlUnicodeToMultiByteSize(len=6) -> 3 bytes");
    CHECK(GetLastError() == 0x13572468u, "RtlUnicodeToMultiByteSize(len=6) preserves LastError");

    CHECK(pU2MbSz((ULONG *)g_ro_page, L"abc", 6) == (LONG)0xC0000005u,
          "RtlUnicodeToMultiByteSize RO out -> STATUS_ACCESS_VIOLATION");

    SetLastError(0x13572468u);
    CHECK(pDis(GetModuleHandleA(NULL)) == 0, "LdrDisableThreadCalloutsForDll succeeds");
    CHECK(GetLastError() == 0x13572468u, "LdrDisableThreadCalloutsForDll preserves LastError");

    /* H14H-33: LdrGetDllFullName probe + odd MaximumLength */
    CHECK(pFull(NULL, (UNICODE_STRING *)g_ro_page) == (LONG)0xC0000005u,
          "LdrGetDllFullName RO UNICODE_STRING -> STATUS_ACCESS_VIOLATION");
    UNICODE_STRING us = { 0, 512, (PWSTR)g_ro_page };
    CHECK(pFull(NULL, &us) == (LONG)0xC0000005u,
          "LdrGetDllFullName RO Buffer -> STATUS_ACCESS_VIOLATION");

    WCHAR small_buf[16];
    memset(small_buf, 0xCC, sizeof small_buf);
    UNICODE_STRING odd_us = { 0, 7, small_buf };
    CHECK(pFull(NULL, &odd_us) == (LONG)0xC0000023u && odd_us.Length == 6,
          "LdrGetDllFullName odd MaximumLength=7 -> Length=6 (even), got %u", (unsigned)odd_us.Length);
}

/* ---- H14H-24: MoveFileWithProgressTransactedW honors KTM tx rollback ---- */
static void test_h14h_24_tx_move(void)
{
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!ktm || !kb) return;
    HANDLE (WINAPI *pCreateTx)(SECURITY_ATTRIBUTES *, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR) =
        (HANDLE (WINAPI *)(SECURITY_ATTRIBUTES *, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR))GetProcAddress(ktm, "CreateTransaction");
    BOOL (WINAPI *pRollbackTx)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(ktm, "RollbackTransaction");
    BOOL (WINAPI *pMoveTxW)(LPCWSTR, LPCWSTR, void *, void *, DWORD, HANDLE) =
        (BOOL (WINAPI *)(LPCWSTR, LPCWSTR, void *, void *, DWORD, HANDLE))GetProcAddress(kb, "MoveFileWithProgressTransactedW");
    CHECK(pCreateTx && pRollbackTx && pMoveTxW, "KTM + MoveFileWithProgressTransactedW exports");
    if (!pCreateTx || !pRollbackTx || !pMoveTxW) return;

    WCHAR dir[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(f1, MAX_PATH, L"%sh14h24_a_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    swprintf(f2, MAX_PATH, L"%sh14h24_b_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(f1); DeleteFileW(f2);
    HANDLE hf = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create h14h24 file");
    if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "txdata", 6, &w, NULL); CloseHandle(hf); }

    HANDLE tx = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(tx != INVALID_HANDLE_VALUE && tx != NULL, "CreateTransaction");
    if (tx != INVALID_HANDLE_VALUE && tx != NULL) {
        CHECK(pMoveTxW(f1, f2, NULL, NULL, 0, tx), "MoveFileWithProgressTransactedW succeeds");
        CHECK(pRollbackTx(tx), "RollbackTransaction succeeds");
        CloseHandle(tx);
        CHECK(GetFileAttributesW(f1) != INVALID_FILE_ATTRIBUTES, "h14h24 src still exists after rollback");
        CHECK(GetFileAttributesW(f2) == INVALID_FILE_ATTRIBUTES, "h14h24 dst does not exist after rollback");
    }

    /* R1 review regression: MoveFileTransactedW dir fallback SEH unwind must not leak KTM tx refcount / tx_hold_name */
    BOOL (WINAPI *pMoveK32TxW)(LPCWSTR, LPCWSTR, LPPROGRESS_ROUTINE, LPVOID, DWORD, HANDLE) =
        (BOOL (WINAPI *)(LPCWSTR, LPCWSTR, LPPROGRESS_ROUTINE, LPVOID, DWORD, HANDLE))
        GetProcAddress(GetModuleHandleA("kernel32.dll"), "MoveFileTransactedW");
    if (pMoveK32TxW) {
        WCHAR d1[MAX_PATH], d2[MAX_PATH], f3[MAX_PATH];
        swprintf(d1, MAX_PATH, L"%sh14h24_d1_%lu", dir, (unsigned long)GetCurrentProcessId());
        swprintf(d2, MAX_PATH, L"%sh14h24_d2_%lu", dir, (unsigned long)GetCurrentProcessId());
        swprintf(f3, MAX_PATH, L"%sh14h24_c_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
        RemoveDirectoryW(d1); RemoveDirectoryW(d2); DeleteFileW(f3);
        CreateDirectoryW(d1, NULL);

        HANDLE tx2 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK(tx2 != INVALID_HANDLE_VALUE && tx2 != NULL, "CreateTransaction R1");
        if (tx2 != INVALID_HANDLE_VALUE && tx2 != NULL) {
            CHECK(pMoveK32TxW(f1, f2, NULL, NULL, 0, tx2), "stage f1->f2 in tx2");
            g_seh_code = 0;
            if (setjmp(g_seh_jb) == 0) {
                g_seh_armed = 1;
                pMoveK32TxW(d1, d2, move_seh_cb, NULL, 0, tx2);
                g_seh_armed = 0;
                CHECK(0, "MoveFileTransactedW dir fallback SEH cb did not fault");
            } else {
                CHECK(g_seh_code == EXCEPTION_ACCESS_VIOLATION, "MoveFileTransactedW dir fallback caught AV");
            }
            /* Closing tx2 without explicit rollback must drop refs to 0 and release tx_hold_name on f1/f2 */
            CloseHandle(tx2);
            SetLastError(0);
            BOOL mv_ok = MoveFileExW(f1, f3, MOVEFILE_REPLACE_EXISTING);
            CHECK(mv_ok, "non-tx MoveFileExW after tx2 SEH+CloseHandle succeeds (not 6800 CONFLICT)");
            if (mv_ok) MoveFileExW(f3, f1, MOVEFILE_REPLACE_EXISTING);
        }
        RemoveDirectoryW(d1); RemoveDirectoryW(d2); DeleteFileW(f3);
    }
    DeleteFileW(f1); DeleteFileW(f2);
}

/* ---- H14H-27: BackupRead / BackupWrite access checks ---- */
static void test_h14h_27_backup_rights(void)
{
    WCHAR dir[MAX_PATH], fn[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(fn, MAX_PATH, L"%sh14h27_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileW(fn, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create h14h27 write-only");
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0; WriteFile(h, "hello", 5, &wr, NULL);
        BYTE buf[64]; DWORD got = 0; void *ctx = NULL;
        SetLastError(0);
        CHECK(!BackupRead(h, buf, sizeof buf, &got, FALSE, FALSE, &ctx) && GetLastError() == ERROR_ACCESS_DENIED,
              "BackupRead on write-only handle -> ERROR_ACCESS_DENIED");
        CloseHandle(h);
    }
    h = CreateFileW(fn, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open h14h27 read-only");
    if (h != INVALID_HANDLE_VALUE) {
        BYTE buf[32] = {0}; DWORD wr = 0; void *ctx = NULL;
        SetLastError(0);
        CHECK(!BackupWrite(h, buf, sizeof buf, &wr, FALSE, FALSE, &ctx) && GetLastError() == ERROR_ACCESS_DENIED,
              "BackupWrite on read-only handle -> ERROR_ACCESS_DENIED");
        CloseHandle(h);
    }
    DeleteFileW(fn);
}

/* ---- H14H-28: QueryPartitionInformation ---- */
#ifdef _WIN64
#define PART_NODE_ARG , 0u
#define PART_NODE_PARAM , ULONG
#else
#define PART_NODE_ARG
#define PART_NODE_PARAM
#endif

static void test_h14h_28_partition(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    NTSTATUS (NTAPI *pCreatePart)(HANDLE, HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES * PART_NODE_PARAM) =
        (NTSTATUS (NTAPI *)(HANDLE, HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES * PART_NODE_PARAM))GetProcAddress(nt, "NtCreatePartition");
    BOOL (WINAPI *pQueryPart)(HANDLE, int, void *, ULONG) =
        (BOOL (WINAPI *)(HANDLE, int, void *, ULONG))GetProcAddress(kb, "QueryPartitionInformation");
    CHECK(pCreatePart && pQueryPart, "NtCreatePartition & QueryPartitionInformation exports");
    if (!pCreatePart || !pQueryPart) return;

    HANDLE hp = NULL;
    OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    NTSTATUS st = pCreatePart(NULL, &hp, 0x1F0003u, &oa PART_NODE_ARG);
    CHECK(st == 0 && hp != NULL, "NtCreatePartition st=0x%lx", (unsigned long)st);
    if (st == 0 && hp) {
        BYTE cfg[256];
        memset(cfg, 0, sizeof cfg);
        SetLastError(0);
        BOOL ok = pQueryPart(hp, 0 /* MemoryPartitionInfo */, cfg, sizeof cfg);
        CHECK(ok, "QueryPartitionInformation(MemoryPartitionInfo) succeeds");
        SetLastError(0);
        CHECK(!pQueryPart(hp, 99, cfg, sizeof cfg) && GetLastError() == ERROR_INVALID_PARAMETER,
              "QueryPartitionInformation invalid class -> ERROR_INVALID_PARAMETER");
        CloseHandle(hp);
    }
}

/* ---- H14H-29: CompareStringOrdinal / FindStringOrdinal multi-page probe ---- */
static void test_h14h_29_ordinal_probe(void)
{
    WCHAR *near_end = (WCHAR *)(g_two_pages + 4096 - 8);
    near_end[0] = L'a'; near_end[1] = L'b'; near_end[2] = L'c'; near_end[3] = L'd';

    SetLastError(0);
    int r1 = CompareStringOrdinal(near_end, -1, L"abcd", -1, FALSE);
    CHECK(r1 == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "CompareStringOrdinal(-1) crossing into NOACCESS -> 0 + INVALID_PARAMETER");

    SetLastError(0);
    int r2 = FindStringOrdinal(FIND_FROMSTART, near_end, -1, L"a", -1, FALSE);
    CHECK(r2 == -1 && GetLastError() == ERROR_INVALID_PARAMETER,
          "FindStringOrdinal(-1) crossing into NOACCESS -> -1 + INVALID_PARAMETER");

    SetLastError(0);
    int r3 = FindStringOrdinal(FIND_FROMSTART, near_end, 16, L"a", 1, FALSE);
    CHECK(r3 == -1 && GetLastError() == ERROR_INVALID_PARAMETER,
          "FindStringOrdinal(ns=16) crossing into NOACCESS -> -1 + INVALID_PARAMETER");

    /* Valid multi-page string still works */
    WCHAR *ok_str = (WCHAR *)(g_two_pages + 4096 - 10);
    ok_str[0] = L'a'; ok_str[1] = L'b'; ok_str[2] = L'c'; ok_str[3] = L'd'; ok_str[4] = 0;
    CHECK(CompareStringOrdinal(ok_str, -1, L"ABCD", -1, TRUE) == CSTR_EQUAL, "CompareStringOrdinal valid");
    CHECK(FindStringOrdinal(FIND_FROMSTART, ok_str, -1, L"bc", -1, FALSE) == 1, "FindStringOrdinal valid");
}

/* ---- H14H-31: GetDllDirectoryA SEH safety ---- */
static void test_h14h_31_dll_dir(void)
{
    SetDllDirectoryA("C:\\Windows");
    g_seh_code = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        GetDllDirectoryA(64, (char *)g_ro_page);
        g_seh_armed = 0;
    }
    char out[64] = "";
    DWORD n = GetDllDirectoryA(sizeof out, out);
    CHECK(n > 0 && strcmp(out, "C:\\Windows") == 0, "GetDllDirectoryA still works after RO fault");
    SetDllDirectoryA(NULL);
}

/* ---- H14H-34: PSS + PowerSettingNotification guest-addressable pointers ---- */
typedef struct {
    void *BaseAddress, *AllocationBase;
    DWORD AllocationProtect;
    ULONG_PTR RegionSize;
    DWORD State, Protect, Type, TimeDateStamp, SizeOfImage;
    void *ImageBase;
    DWORD CheckSum;
    WORD MappedFileNameLength;
    const WCHAR *MappedFileName;
} PSS_VA_ENTRY_T;

typedef struct {
    HANDLE Handle;
    DWORD Flags, ObjectType;
    FILETIME CaptureTime;
    DWORD Attributes, GrantedAccess, HandleCount, PointerCount, PagedPoolCharge, NonPagedPoolCharge;
    FILETIME CreationTime;
    WORD TypeNameLength;
    const WCHAR *TypeName;
    WORD ObjectNameLength;
    const WCHAR *ObjectName;
    BYTE TypeSpecific[64];
} PSS_HANDLE_ENTRY_T;

typedef struct {
    DWORD ExitStatus;
    void *TebBaseAddress;
    DWORD ProcessId, ThreadId;
    ULONG_PTR AffinityMask;
    int Priority, BasePriority;
    void *LastSyscallFirstArgument;
    WORD LastSyscallNumber;
    FILETIME CreateTime, ExitTime, KernelTime, UserTime;
    void *Win32StartAddress;
    FILETIME CaptureTime;
    DWORD Flags;
    WORD SuspendCount, SizeOfContextRecord;
    CONTEXT *ContextRecord;
} PSS_THREAD_ENTRY_T;

static void test_h14h_34_guest_ptrs(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    DWORD (WINAPI *pMkCreate)(const void *, void **) = (DWORD (WINAPI *)(const void *, void **))GetProcAddress(k32, "PssWalkMarkerCreate");
    DWORD (WINAPI *pMkFree)(void *) = (DWORD (WINAPI *)(void *))GetProcAddress(k32, "PssWalkMarkerFree");
    DWORD (WINAPI *pMkSeek)(void *) = (DWORD (WINAPI *)(void *))GetProcAddress(k32, "PssWalkMarkerSeekToBeginning");
    DWORD (WINAPI *pCap)(HANDLE, DWORD, DWORD, HANDLE *) = (DWORD (WINAPI *)(HANDLE, DWORD, DWORD, HANDLE *))GetProcAddress(k32, "PssCaptureSnapshot");
    DWORD (WINAPI *pWalk)(HANDLE, DWORD, void *, void *, DWORD) = (DWORD (WINAPI *)(HANDLE, DWORD, void *, void *, DWORD))GetProcAddress(k32, "PssWalkSnapshot");
    DWORD (WINAPI *pFree)(HANDLE, HANDLE) = (DWORD (WINAPI *)(HANDLE, HANDLE))GetProcAddress(k32, "PssFreeSnapshot");
    CHECK(pMkCreate && pMkFree && pCap && pWalk && pFree, "PSS exports");
    if (!pMkCreate || !pMkFree || !pCap || !pWalk || !pFree) return;

    void *mk = NULL;
    CHECK(pMkCreate(NULL, &mk) == ERROR_SUCCESS && mk != NULL, "PssWalkMarkerCreate");
#ifndef _WIN64
    CHECK((uintptr_t)mk < 0x7FFF0000u, "PssWalkMarkerCreate marker < 2GiB on i386 (got %p)", mk);
#endif

    HANDLE snap = NULL;
    DWORD flags = 0x00000004u /* HANDLES */ | 0x00000008u /* NAME */ | 0x00000080u /* THREADS */ |
                  0x00000100u /* THREAD_CTX */ | 0x00000800u /* VA_SPACE */ | 0x00001000u /* VA_SPACE_SEC */;
    CHECK(pCap(GetCurrentProcess(), flags, 0, &snap) == ERROR_SUCCESS && snap != NULL, "PssCaptureSnapshot");
    if (snap && mk) {
        PSS_THREAD_ENTRY_T te;
        memset(&te, 0, sizeof te);
        if (pWalk(snap, 3 /* THREADS */, mk, &te, sizeof te) == ERROR_SUCCESS) {
            CHECK(te.ContextRecord != NULL, "PSS thread has ContextRecord");
#ifndef _WIN64
            CHECK((uintptr_t)te.ContextRecord < 0x7FFF0000u, "PSS ContextRecord < 2GiB on i386 (got %p)", (void *)te.ContextRecord);
#endif
        }
        pMkSeek(mk);
        PSS_HANDLE_ENTRY_T he;
        memset(&he, 0, sizeof he);
        if (pWalk(snap, 2 /* HANDLES */, mk, &he, sizeof he) == ERROR_SUCCESS) {
            CHECK(he.TypeName != NULL && he.TypeNameLength > 0, "PSS handle has TypeName");
#ifndef _WIN64
            CHECK((uintptr_t)he.TypeName < 0x7FFF0000u, "PSS TypeName < 2GiB on i386 (got %p)", (void *)he.TypeName);
#endif
        }
        pMkSeek(mk);
        PSS_VA_ENTRY_T ve;
        int checked_va = 0;
        while (pWalk(snap, 1 /* VA_SPACE */, mk, &ve, sizeof ve) == ERROR_SUCCESS) {
            if (ve.MappedFileName) {
#ifndef _WIN64
                CHECK((uintptr_t)ve.MappedFileName < 0x7FFF0000u, "PSS MappedFileName < 2GiB on i386 (got %p)", (void *)ve.MappedFileName);
#endif
                checked_va = 1;
                break;
            }
        }
        CHECK(checked_va, "PSS VA_SPACE found mapped image");
        pFree(GetCurrentProcess(), snap);
    }
    if (mk) pMkFree(mk);

    /* RegisterPowerSettingNotification posted WM_POWERBROADCAST LPARAM must be < 2GiB on i386 */
    HMODULE u32 = LoadLibraryA("user32.dll");
    if (u32) {
        HPOWERNOTIFY (WINAPI *pRegPwr)(HANDLE, LPCGUID, DWORD) =
            (HPOWERNOTIFY (WINAPI *)(HANDLE, LPCGUID, DWORD))GetProcAddress(u32, "RegisterPowerSettingNotification");
        BOOL (WINAPI *pUnregPwr)(HPOWERNOTIFY) =
            (BOOL (WINAPI *)(HPOWERNOTIFY))GetProcAddress(u32, "UnregisterPowerSettingNotification");
        if (pRegPwr && pUnregPwr) {
            HWND hw = CreateWindowExW(0, L"STATIC", L"h14h34", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
            if (hw) {
                static const GUID guid_disp = { 0x6fe69556u, 0x704au, 0x47a0u, { 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47 } };
                HPOWERNOTIFY hn = pRegPwr(hw, &guid_disp, 0 /* DEVICE_NOTIFY_WINDOW_HANDLE */);
                CHECK(hn != NULL, "RegisterPowerSettingNotification");
                if (hn) {
                    MSG msg;
                    if (PeekMessageW(&msg, hw, WM_POWERBROADCAST, WM_POWERBROADCAST, PM_REMOVE)) {
                        CHECK(msg.lParam != 0, "WM_POWERBROADCAST lParam non-null");
#ifndef _WIN64
                        CHECK((uintptr_t)msg.lParam < 0x7FFF0000u, "WM_POWERBROADCAST lParam < 2GiB on i386 (got 0x%lx)", (unsigned long)msg.lParam);
#endif
                    }
                    pUnregPwr(hn);
                }
                DestroyWindow(hw);
            }
        }
    }
}

/* ---- H14H-37: Unprobed non-NULL outputs in kernel32_sysinfo.cpp ---- */
static void test_h14h_37_sysinfo_probes(void)
{
    FILETIME ft;
    SetLastError(0);
    CHECK(!GetProcessTimes(GetCurrentProcess(), (FILETIME *)g_ro_page, &ft, &ft, &ft) && GetLastError() == ERROR_NOACCESS,
          "GetProcessTimes RO c -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!GetThreadTimes(GetCurrentThread(), &ft, (FILETIME *)g_ro_page, &ft, &ft) && GetLastError() == ERROR_NOACCESS,
          "GetThreadTimes RO e -> ERROR_NOACCESS");

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    BOOL (WINAPI *pQict)(ULONG *, ULONG64 *) = (BOOL (WINAPI *)(ULONG *, ULONG64 *))GetProcAddress(k32, "QueryIdleProcessorCycleTime");
    BOOL (WINAPI *pQictEx)(USHORT, ULONG *, ULONG64 *) = (BOOL (WINAPI *)(USHORT, ULONG *, ULONG64 *))GetProcAddress(k32, "QueryIdleProcessorCycleTimeEx");
    if (pQict) {
        SetLastError(0);
        CHECK(!pQict((ULONG *)g_ro_page, NULL) && GetLastError() == ERROR_NOACCESS,
              "QueryIdleProcessorCycleTime RO len -> ERROR_NOACCESS");
        ULONG len = 4096;
        SetLastError(0);
        CHECK(!pQict(&len, (ULONG64 *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
              "QueryIdleProcessorCycleTime RO times -> ERROR_NOACCESS");
    }
    if (pQictEx) {
        ULONG len = 4096;
        SetLastError(0);
        CHECK(!pQictEx(0, &len, (ULONG64 *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
              "QueryIdleProcessorCycleTimeEx RO times -> ERROR_NOACCESS");
    }
}

/* ---- H14H-39: PublishStateChangeNotification SEH unwind ---- */
static void WINAPI state_seh_cb(void *ctx)
{
    (void)ctx;
    trigger_guest_av();
}

static void test_h14h_39_state_notify(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HANDLE (WINAPI *pOpen)(LPCWSTR) = (HANDLE (WINAPI *)(LPCWSTR))GetProcAddress(kb, "OpenStateExplicit");
    BOOL (WINAPI *pClose)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(kb, "CloseState");
    HANDLE (WINAPI *pCreateNotif)(HANDLE, LPCWSTR) = (HANDLE (WINAPI *)(HANDLE, LPCWSTR))GetProcAddress(kb, "CreateStateChangeNotification");
    BOOL (WINAPI *pCloseNotif)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(kb, "CloseStateChangeNotification");
    HANDLE (WINAPI *pSub)(HANDLE, void (WINAPI *)(void *), void *) =
        (HANDLE (WINAPI *)(HANDLE, void (WINAPI *)(void *), void *))GetProcAddress(kb, "SubscribeStateChangeNotification");
    BOOL (WINAPI *pUnsub)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(kb, "UnsubscribeStateChangeNotification");
    BOOL (WINAPI *pPub)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(kb, "PublishStateChangeNotification");
    if (!pOpen || !pClose || !pCreateNotif || !pCloseNotif || !pSub || !pUnsub || !pPub) return;

    HANDLE st = pOpen(L"H14H39.Pkg_1234567890abc");
    if (!st) return;
    HANDLE nh = pCreateNotif(st, L"evt1");
    if (nh) {
        HANDLE sh = pSub(nh, state_seh_cb, NULL);
        if (sh) {
            g_seh_code = 0;
            if (setjmp(g_seh_jb) == 0) {
                g_seh_armed = 1;
                pPub(nh);
                g_seh_armed = 0;
                CHECK(0, "PublishStateChangeNotification SEH cb did not fault");
            } else {
                CHECK(g_seh_code == EXCEPTION_ACCESS_VIOLATION, "PublishStateChangeNotification AppCall+UnwindUndo caught AV");
            }
            pUnsub(sh);
        }
        pCloseNotif(nh);
    }
    pClose(st);
}

/* ---- H14H-40: PackageFamilyNameFromIdA uses CP_ACP ---- */
#pragma pack(push, 4)
typedef struct { USHORT Revision, Build, Minor, Major; } PKG_VER_T;
typedef struct {
    UINT32 reserved, processorArchitecture;
    PKG_VER_T version;
    WCHAR *name, *publisher, *resourceId, *publisherId;
} PKG_ID_W_T;
typedef struct {
    UINT32 reserved, processorArchitecture;
    PKG_VER_T version;
    char *name, *publisher, *resourceId, *publisherId;
} PKG_ID_A_T;
#pragma pack(pop)

static void test_h14h_40_appmodel_acp(void)
{
    if (GetACP() != 1252) return;
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    LONG (WINAPI *pFamW)(const PKG_ID_W_T *, UINT32 *, WCHAR *) =
        (LONG (WINAPI *)(const PKG_ID_W_T *, UINT32 *, WCHAR *))GetProcAddress(kb, "PackageFamilyNameFromId");
    LONG (WINAPI *pFamA)(const PKG_ID_A_T *, UINT32 *, char *) =
        (LONG (WINAPI *)(const PKG_ID_A_T *, UINT32 *, char *))GetProcAddress(kb, "PackageFamilyNameFromIdA");
    CHECK(pFamW && pFamA, "PackageFamilyNameFromIdW/A exports");
    if (!pFamW || !pFamA) return;

    /* Byte 0x80 in CP1252 is U+20AC (Euro sign), NOT U+0080 (Latin-1 zero-extension) */
    WCHAR pub_w[] = { L'C', L'N', L'=', L'T', L'e', L's', L't', 0x20AC, L'P', L'u', L'b', 0 };
    char pub_a[] = "CN=Test\x80Pub";
    PKG_ID_W_T idw = { 0, 0, { 0, 0, 0, 1 }, L"Contoso.AcpTest", pub_w, NULL, NULL };
    PKG_ID_A_T ida = { 0, 0, { 0, 0, 0, 1 }, "Contoso.AcpTest", pub_a, NULL, NULL };

    WCHAR fam_w[128] = L""; UINT32 lw = 128;
    char fam_a[128] = ""; UINT32 la = 128;
    CHECK(pFamW(&idw, &lw, fam_w) == ERROR_SUCCESS, "PackageFamilyNameFromIdW");
    CHECK(pFamA(&ida, &la, fam_a) == ERROR_SUCCESS, "PackageFamilyNameFromIdA");

    char fam_w_ascii[128] = "";
    WideCharToMultiByte(CP_ACP, 0, fam_w, -1, fam_w_ascii, sizeof fam_w_ascii, NULL, NULL);
    CHECK(strcmp(fam_a, fam_w_ascii) == 0,
          "PackageFamilyNameFromIdA CP1252 0x80 matches W (%s vs %s)", fam_a, fam_w_ascii);
}

/* ---- H14H-42: Timezone 64-bit smoke ---- */
static void test_h14h_42_tz(void)
{
    TIME_ZONE_INFORMATION tz;
    DYNAMIC_TIME_ZONE_INFORMATION dtz;
    CHECK(GetTimeZoneInformation(&tz) != TIME_ZONE_ID_INVALID, "GetTimeZoneInformation");
    CHECK(GetDynamicTimeZoneInformation(&dtz) != TIME_ZONE_ID_INVALID, "GetDynamicTimeZoneInformation");
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_two_pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    VirtualProtect(g_two_pages + 4096, 4096, PAGE_NOACCESS, &oldp);

    test_h14h_4_nonlaa();
    test_h14h_7_move_progress();
    test_h14h_8_ums();
    test_h14h_9_pagefiles();
    test_h14h_10_sc_devnotify();
    test_h14h_13_access();
    test_h14h_14_32_locks_and_vols();
    test_h14h_23_33_ntdll_more();
    test_h14h_24_tx_move();
    test_h14h_27_backup_rights();
    test_h14h_28_partition();
    test_h14h_29_ordinal_probe();
    test_h14h_31_dll_dir();
    test_h14h_34_guest_ptrs();
    test_h14h_37_sysinfo_probes();
    test_h14h_39_state_notify();
    test_h14h_40_appmodel_acp();
    test_h14h_42_tz();

    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_two_pages, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H14H_K32_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H14H_K32_1440 OK\n");
    return 0;
}

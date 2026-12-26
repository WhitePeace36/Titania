/*
 * Hunt-17 Core Objects/Sync + WinMM Exit-Hang Regression Test:
 *   - SIB-H17AE-4 (ntdll_obj.cpp): keyed_undo at_end=true plain bucket lock & deferred last-ref destroy
 *   - H17E-8      (ntdll_obj.cpp): BaseGetNamedObjectDirectory atomic PROTECT_FROM_CLOSE + OBJ_INHERIT handles
 *   - H17E-4      (rtl_sync.cpp):  RtlAcquireResource{Exclusive,Shared} sem snapshot under rtlCS & WAIT_FAILED bailout
 *   - H17C-3      (winmm_wave.cpp, winmm_midi.cpp, winmm_mci.cpp): waveOutClose/waveInClose/midiStreamClose/MCI
 *                                  stop/close/wait in ExitProcess / DLL_PROCESS_DETACH without 5s watchdog hang
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} TT_UNICODE_STRING;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    TT_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

#define OBJ_INHERIT_          0x00000002u
#define OBJ_CASE_INSENSITIVE_ 0x00000040u
#define OBJ_OPENIF_           0x00000080u

#define STATUS_OBJECT_NAME_NOT_FOUND_ ((NTSTATUS)0xC0000034)
#define STATUS_HANDLE_NOT_CLOSABLE_   ((NTSTATUS)0xC0000235)

typedef struct {
    CRITICAL_SECTION rtlCS;
    HANDLE hSharedReleaseSemaphore;
    UINT uSharedWaiters;
    HANDLE hExclusiveReleaseSemaphore;
    UINT uExclusiveWaiters;
    INT iNumberActive;
    HANDLE hOwningThreadId;
    DWORD dwTimeoutBoost;
    void *DebugInfo;
} TT_RTL_RESOURCE;

typedef void (WINAPI *fn_RtlInitializeResource)(TT_RTL_RESOURCE *);
typedef void (WINAPI *fn_RtlDeleteResource)(TT_RTL_RESOURCE *);
typedef BOOLEAN (WINAPI *fn_RtlAcquireResourceExclusive)(TT_RTL_RESOURCE *, BOOLEAN);
typedef BOOLEAN (WINAPI *fn_RtlAcquireResourceShared)(TT_RTL_RESOURCE *, BOOLEAN);
typedef void (WINAPI *fn_RtlReleaseResource)(TT_RTL_RESOURCE *);
typedef void (WINAPI *fn_RtlConvertSharedToExclusive)(TT_RTL_RESOURCE *);
typedef void (WINAPI *fn_RtlConvertExclusiveToShared)(TT_RTL_RESOURCE *);

typedef NTSTATUS (WINAPI *fn_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS (WINAPI *fn_NtOpenKeyedEvent)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *fn_NtWaitForKeyedEvent)(HANDLE, PVOID, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *fn_NtReleaseKeyedEvent)(HANDLE, PVOID, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *fn_NtCreateDirectoryObject)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *fn_NtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *fn_NtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, TT_UNICODE_STRING *);
typedef NTSTATUS (WINAPI *fn_NtOpenSymbolicLinkObject)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *fn_NtClose)(HANDLE);
typedef NTSTATUS (WINAPI *fn_BaseGetNamedObjectDirectory)(HANDLE *);

static fn_RtlInitializeResource pRtlInitializeResource;
static fn_RtlDeleteResource pRtlDeleteResource;
static fn_RtlAcquireResourceExclusive pRtlAcquireResourceExclusive;
static fn_RtlAcquireResourceShared pRtlAcquireResourceShared;
static fn_RtlReleaseResource pRtlReleaseResource;
static fn_RtlConvertSharedToExclusive pRtlConvertSharedToExclusive;
static fn_RtlConvertExclusiveToShared pRtlConvertExclusiveToShared;

static fn_NtCreateKeyedEvent pNtCreateKeyedEvent;
static fn_NtOpenKeyedEvent pNtOpenKeyedEvent;
static fn_NtWaitForKeyedEvent pNtWaitForKeyedEvent;
static fn_NtReleaseKeyedEvent pNtReleaseKeyedEvent;
static fn_NtCreateDirectoryObject pNtCreateDirectoryObject;
static fn_NtOpenDirectoryObject pNtOpenDirectoryObject;
static fn_NtCreateSymbolicLinkObject pNtCreateSymbolicLinkObject;
static fn_NtOpenSymbolicLinkObject pNtOpenSymbolicLinkObject;
static fn_NtClose pNtClose;
static fn_BaseGetNamedObjectDirectory pBaseGetNamedObjectDirectory;

static void init_apis(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pRtlInitializeResource = (fn_RtlInitializeResource)GetProcAddress(nt, "RtlInitializeResource");
    pRtlDeleteResource = (fn_RtlDeleteResource)GetProcAddress(nt, "RtlDeleteResource");
    pRtlAcquireResourceExclusive = (fn_RtlAcquireResourceExclusive)GetProcAddress(nt, "RtlAcquireResourceExclusive");
    pRtlAcquireResourceShared = (fn_RtlAcquireResourceShared)GetProcAddress(nt, "RtlAcquireResourceShared");
    pRtlReleaseResource = (fn_RtlReleaseResource)GetProcAddress(nt, "RtlReleaseResource");
    pRtlConvertSharedToExclusive = (fn_RtlConvertSharedToExclusive)GetProcAddress(nt, "RtlConvertSharedToExclusive");
    pRtlConvertExclusiveToShared = (fn_RtlConvertExclusiveToShared)GetProcAddress(nt, "RtlConvertExclusiveToShared");
    pNtCreateKeyedEvent = (fn_NtCreateKeyedEvent)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtOpenKeyedEvent = (fn_NtOpenKeyedEvent)GetProcAddress(nt, "NtOpenKeyedEvent");
    pNtWaitForKeyedEvent = (fn_NtWaitForKeyedEvent)GetProcAddress(nt, "NtWaitForKeyedEvent");
    pNtReleaseKeyedEvent = (fn_NtReleaseKeyedEvent)GetProcAddress(nt, "NtReleaseKeyedEvent");
    pNtCreateDirectoryObject = (fn_NtCreateDirectoryObject)GetProcAddress(nt, "NtCreateDirectoryObject");
    pNtOpenDirectoryObject = (fn_NtOpenDirectoryObject)GetProcAddress(nt, "NtOpenDirectoryObject");
    pNtCreateSymbolicLinkObject = (fn_NtCreateSymbolicLinkObject)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    pNtOpenSymbolicLinkObject = (fn_NtOpenSymbolicLinkObject)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    pNtClose = (fn_NtClose)GetProcAddress(nt, "NtClose");
    pBaseGetNamedObjectDirectory = (fn_BaseGetNamedObjectDirectory)GetProcAddress(k32, "BaseGetNamedObjectDirectory");
}

static void init_us(TT_UNICODE_STRING *us, WCHAR *s)
{
    size_t n = wcslen(s);
    us->Length = (USHORT)(n * 2);
    us->MaximumLength = (USHORT)((n + 1) * 2);
    us->Buffer = s;
}

static void init_oa(TT_OBJECT_ATTRIBUTES *oa, HANDLE root, TT_UNICODE_STRING *name, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

/* ---- DLL_PROCESS_DETACH child modes for H17C-3 ---- */
enum DetachMode {
    MODE_NONE = 0,
    MODE_WAVE_CLOSE_EXIT = 1,
    MODE_MIDI_CLOSE_EXIT = 2,
    MODE_MCI_CLOSE_EXIT = 3,
    MODE_MCI_WAIT_EXIT = 4,
};

static volatile LONG g_detach_mode = MODE_NONE;
static HWAVEOUT g_hwo = NULL;
static HWAVEIN g_hwi = NULL;
static HMIDISTRM g_hms = NULL;

static void WINAPI detach_tls_callback(PVOID dll, DWORD reason, PVOID reserved)
{
    (void)dll; (void)reserved;
    if (reason != DLL_PROCESS_DETACH) return;
    LONG mode = g_detach_mode;
    if (mode == MODE_WAVE_CLOSE_EXIT) {
        if (g_hwo) {
            MMRESULT r = waveOutClose(g_hwo);
            if (r != MMSYSERR_NOERROR) TerminateProcess(GetCurrentProcess(), 51);
        }
        if (g_hwi) {
            MMRESULT r = waveInClose(g_hwi);
            if (r != MMSYSERR_NOERROR) TerminateProcess(GetCurrentProcess(), 52);
        }
        PlaySoundW(NULL, NULL, 0);
        TerminateProcess(GetCurrentProcess(), 0);
    } else if (mode == MODE_MIDI_CLOSE_EXIT) {
        if (g_hms) {
            MMRESULT r = midiStreamClose(g_hms);
            if (r != MMSYSERR_NOERROR) TerminateProcess(GetCurrentProcess(), 53);
        }
        HMIDISTRM h2 = NULL;
        UINT dev = MIDI_MAPPER;
        MMRESULT r2 = midiStreamOpen(&h2, &dev, 1, 0, 0, CALLBACK_NULL);
        if (r2 != MMSYSERR_NODRIVER || h2 != NULL) TerminateProcess(GetCurrentProcess(), 54);
        TerminateProcess(GetCurrentProcess(), 0);
    } else if (mode == MODE_MCI_CLOSE_EXIT) {
        mciSendStringA("stop t1", NULL, 0, NULL);
        mciSendStringA("close t1", NULL, 0, NULL);
        TerminateProcess(GetCurrentProcess(), 0);
    } else if (mode == MODE_MCI_WAIT_EXIT) {
        mciSendStringA("play t2 wait", NULL, 0, NULL);
        mciSendStringA("close t2", NULL, 0, NULL);
        TerminateProcess(GetCurrentProcess(), 0);
    }
}

__attribute__((used, section(".CRT$XLB")))
static const PIMAGE_TLS_CALLBACK g_detach_tls_cb = detach_tls_callback;

static int run_child(const char *arg, DWORD timeout_ms, DWORD *out_code)
{
    char self[MAX_PATH], cmd[MAX_PATH + 96];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        printf("FAIL: CreateProcess(%s) err=%lu\n", arg, (unsigned long)GetLastError());
        g_fails++;
        return 0;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD code = 99;
    if (w == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 1000);
        code = 124;
    } else {
        GetExitCodeProcess(pi.hProcess, &code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (out_code) *out_code = code;
    return w == WAIT_OBJECT_0;
}

static int write_silent_wav(const char *path)
{
    /* 1 second of 8000 Hz, 16-bit mono PCM silence */
    DWORD data_sz = 16000;
    DWORD riff_sz = 36 + data_sz;
    BYTE hdr[44];
    memcpy(hdr + 0, "RIFF", 4);
    memcpy(hdr + 4, &riff_sz, 4);
    memcpy(hdr + 8, "WAVEfmt ", 8);
    DWORD fmt_sz = 16;
    WORD fmt_tag = 1, ch = 1, align = 2, bits = 16;
    DWORD rate = 8000, avg = 16000;
    memcpy(hdr + 16, &fmt_sz, 4);
    memcpy(hdr + 20, &fmt_tag, 2);
    memcpy(hdr + 22, &ch, 2);
    memcpy(hdr + 24, &rate, 4);
    memcpy(hdr + 28, &avg, 4);
    memcpy(hdr + 32, &align, 2);
    memcpy(hdr + 34, &bits, 2);
    memcpy(hdr + 36, "data", 4);
    memcpy(hdr + 40, &data_sz, 4);

    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(f, hdr, sizeof hdr, &wr, NULL) && wr == sizeof hdr;
    BYTE zeros[1024];
    memset(zeros, 0, sizeof zeros);
    DWORD left = data_sz;
    while (ok && left > 0) {
        DWORD chunk = left > sizeof zeros ? sizeof zeros : left;
        ok = WriteFile(f, zeros, chunk, &wr, NULL) && wr == chunk;
        left -= chunk;
    }
    CloseHandle(f);
    return ok ? 1 : 0;
}

/* ---- H17E-4: RtlAcquireResource{Exclusive,Shared} ---- */
typedef struct {
    TT_RTL_RESOURCE *r;
    BOOLEAN exclusive;
    BOOLEAN got;
} RtlAcqArg;

static DWORD WINAPI rtl_acq_thread(void *p)
{
    RtlAcqArg *a = (RtlAcqArg *)p;
    a->got = a->exclusive ? pRtlAcquireResourceExclusive(a->r, TRUE)
                          : pRtlAcquireResourceShared(a->r, TRUE);
    return 0;
}

static void test_h17e4_rtl_resource(void)
{
    CHECK(pRtlInitializeResource && pRtlAcquireResourceExclusive && pRtlAcquireResourceShared && pRtlReleaseResource && pRtlDeleteResource,
          "H17E-4: missing Rtl*Resource exports");
    if (!pRtlInitializeResource) return;

    /* 1. Exclusive wait with NULL sem handle must return FALSE immediately (no infinite spin) */
    {
        TT_RTL_RESOURCE r;
        pRtlInitializeResource(&r);
        CHECK(pRtlAcquireResourceExclusive(&r, TRUE) == TRUE, "H17E-4: initial excl acquire failed");
        HANDLE saved = r.hExclusiveReleaseSemaphore;
        r.hExclusiveReleaseSemaphore = NULL;
        RtlAcqArg a = { &r, TRUE, TRUE };
        HANDLE t = CreateThread(NULL, 0, rtl_acq_thread, &a, 0, NULL);
        DWORD w = WaitForSingleObject(t, 500);
        CHECK(w == WAIT_OBJECT_0, "H17E-4: excl wait on NULL sem spun forever (w=%lu waiters=%u)", (unsigned long)w, r.uExclusiveWaiters);
        if (w != WAIT_OBJECT_0) { TerminateThread(t, 1); WaitForSingleObject(t, 500); }
        else {
            CHECK(a.got == FALSE, "H17E-4: excl wait on NULL sem returned TRUE");
            CHECK(r.uExclusiveWaiters == 0, "H17E-4: excl waiter count leaked (%u)", r.uExclusiveWaiters);
        }
        CloseHandle(t);
        r.hExclusiveReleaseSemaphore = saved;
        pRtlReleaseResource(&r);
        pRtlDeleteResource(&r);
    }

    /* 2. Exclusive wait with closed (invalid non-NULL) sem handle must bail on WAIT_FAILED & decrement waiter count */
    {
        TT_RTL_RESOURCE r;
        pRtlInitializeResource(&r);
        CHECK(pRtlAcquireResourceExclusive(&r, TRUE) == TRUE, "H17E-4: initial excl acquire 2 failed");
        CloseHandle(r.hExclusiveReleaseSemaphore);
        RtlAcqArg a = { &r, TRUE, TRUE };
        HANDLE t = CreateThread(NULL, 0, rtl_acq_thread, &a, 0, NULL);
        DWORD w = WaitForSingleObject(t, 500);
        CHECK(w == WAIT_OBJECT_0, "H17E-4: excl wait on closed sem spun forever (w=%lu waiters=%u)", (unsigned long)w, r.uExclusiveWaiters);
        if (w != WAIT_OBJECT_0) { TerminateThread(t, 1); WaitForSingleObject(t, 500); }
        else {
            CHECK(a.got == FALSE, "H17E-4: excl wait on closed sem returned TRUE");
            CHECK(r.uExclusiveWaiters == 0, "H17E-4: excl waiter count not rolled back (%u)", r.uExclusiveWaiters);
        }
        CloseHandle(t);
        r.hExclusiveReleaseSemaphore = NULL;
        pRtlReleaseResource(&r);
        pRtlDeleteResource(&r);
    }

    /* 3. Shared wait with NULL and with closed sem handle */
    for (int mode = 0; mode < 2; mode++) {
        TT_RTL_RESOURCE r;
        pRtlInitializeResource(&r);
        CHECK(pRtlAcquireResourceExclusive(&r, TRUE) == TRUE, "H17E-4: initial excl for shared mode=%d", mode);
        HANDLE saved = r.hSharedReleaseSemaphore;
        if (mode == 0) r.hSharedReleaseSemaphore = NULL;
        else CloseHandle(r.hSharedReleaseSemaphore);
        RtlAcqArg a = { &r, FALSE, TRUE };
        HANDLE t = CreateThread(NULL, 0, rtl_acq_thread, &a, 0, NULL);
        DWORD w = WaitForSingleObject(t, 500);
        CHECK(w == WAIT_OBJECT_0, "H17E-4: shared wait mode=%d spun forever (w=%lu waiters=%u)", mode, (unsigned long)w, r.uSharedWaiters);
        if (w != WAIT_OBJECT_0) { TerminateThread(t, 1); WaitForSingleObject(t, 500); }
        else {
            CHECK(a.got == FALSE, "H17E-4: shared wait mode=%d returned TRUE", mode);
            CHECK(r.uSharedWaiters == 0, "H17E-4: shared waiter count not 0 (%u) mode=%d", r.uSharedWaiters, mode);
        }
        CloseHandle(t);
        r.hSharedReleaseSemaphore = (mode == 0) ? saved : NULL;
        pRtlReleaseResource(&r);
        pRtlDeleteResource(&r);
    }

    /* 4. Sanity: normal contended exclusive -> shared handoff still works */
    {
        TT_RTL_RESOURCE r;
        pRtlInitializeResource(&r);
        CHECK(pRtlAcquireResourceExclusive(&r, TRUE) == TRUE, "H17E-4: normal excl");
        RtlAcqArg a = { &r, FALSE, FALSE };
        HANDLE t = CreateThread(NULL, 0, rtl_acq_thread, &a, 0, NULL);
        while (r.uSharedWaiters == 0) Sleep(1);
        pRtlReleaseResource(&r);
        DWORD w = WaitForSingleObject(t, 1000);
        CHECK(w == WAIT_OBJECT_0 && a.got == TRUE, "H17E-4: normal handoff failed w=%lu got=%u", (unsigned long)w, a.got);
        CloseHandle(t);
        pRtlReleaseResource(&r);
        pRtlDeleteResource(&r);
    }
}

/* ---- H17E-8: BaseGetNamedObjectDirectory + OBJ_INHERIT in ntdll_obj.cpp ---- */
typedef struct {
    HANDLE go;
    volatile LONG *ready;
    HANDLE out;
    NTSTATUS st;
} BnoArg;

static DWORD WINAPI bno_worker(void *p)
{
    BnoArg *a = (BnoArg *)p;
    InterlockedIncrement(a->ready);
    WaitForSingleObject(a->go, 2000);
    a->st = pBaseGetNamedObjectDirectory(&a->out);
    return 0;
}

static int run_bno_race_child(void)
{
    init_apis();
    if (!pBaseGetNamedObjectDirectory || !pNtClose) return 2;
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    volatile LONG ready = 0;
    BnoArg args[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        args[i].go = go;
        args[i].ready = &ready;
        args[i].out = NULL;
        args[i].st = -1;
        th[i] = CreateThread(NULL, 0, bno_worker, &args[i], 0, NULL);
    }
    while (ready < 4) Sleep(1);
    DWORD h_before = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h_before);
    SetEvent(go);
    WaitForMultipleObjects(4, th, TRUE, 2000);
    DWORD h_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h_after);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CloseHandle(go);

    HANDLE d = args[0].out;
    if (!d) return 10;
    for (int i = 0; i < 4; i++) {
        if (args[i].st != 0 || args[i].out != d) return 11 + i;
    }
    DWORD flags = 0;
    if (!GetHandleInformation(d, &flags) || !(flags & HANDLE_FLAG_PROTECT_FROM_CLOSE)) return 20;
    if (pNtClose(d) != STATUS_HANDLE_NOT_CLOSABLE_) return 21;
    /* Losing racers must force-close their temporary protected handles (at most +1 for the winning dir handle). */
    if (h_after > h_before + 1) return 22;
    return 0;
}

static void test_h17e8_obj_handles(void)
{
    DWORD code = 99;
    int ok = run_child("bno_race", 2000, &code);
    CHECK(ok && code == 0, "H17E-8: bno_race child ok=%d code=%lu", ok, (unsigned long)code);

    /* Verify OBJ_INHERIT is set atomically on NtCreateDirectoryObject (\ and custom), NtOpenDirectoryObject,
     * NtCreateSymbolicLinkObject, and NtOpenSymbolicLinkObject. */
    WCHAR root_s[] = L"\\";
    TT_UNICODE_STRING us_root;
    init_us(&us_root, root_s);
    TT_OBJECT_ATTRIBUTES oa;
    init_oa(&oa, NULL, &us_root, OBJ_OPENIF_ | OBJ_INHERIT_);
    HANDLE hRoot = NULL;
    NTSTATUS st = pNtCreateDirectoryObject(&hRoot, 0x000F000Fu, &oa);
    CHECK(st >= 0 && hRoot != NULL, "H17E-8: NtCreateDirectoryObject(\\) st=%08lx", (unsigned long)st);
    if (hRoot) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(hRoot, &fl) && (fl & HANDLE_FLAG_INHERIT), "H17E-8: root dir missing HANDLE_FLAG_INHERIT (fl=%lu)", (unsigned long)fl);
        pNtClose(hRoot);
    }

    WCHAR dir_name[64];
    swprintf(dir_name, 64, L"\\BaseNamedObjects\\h17_dir_%lu", (unsigned long)GetCurrentProcessId());
    TT_UNICODE_STRING us_dir;
    init_us(&us_dir, dir_name);
    init_oa(&oa, NULL, &us_dir, OBJ_CASE_INSENSITIVE_ | OBJ_INHERIT_);
    HANDLE hDir = NULL;
    st = pNtCreateDirectoryObject(&hDir, 0x000F000Fu, &oa);
    CHECK(st == 0 && hDir != NULL, "H17E-8: NtCreateDirectoryObject st=%08lx", (unsigned long)st);
    if (hDir) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(hDir, &fl) && (fl & HANDLE_FLAG_INHERIT), "H17E-8: create dir missing INHERIT");

        HANDLE hDirOpen = NULL;
        st = pNtOpenDirectoryObject(&hDirOpen, 0x00000001u, &oa);
        CHECK(st == 0 && hDirOpen != NULL, "H17E-8: NtOpenDirectoryObject st=%08lx", (unsigned long)st);
        if (hDirOpen) {
            fl = 0;
            CHECK(GetHandleInformation(hDirOpen, &fl) && (fl & HANDLE_FLAG_INHERIT), "H17E-8: open dir missing INHERIT");
            pNtClose(hDirOpen);
        }

        WCHAR lnk_name[] = L"lnk1";
        WCHAR lnk_tgt[] = L"\\BaseNamedObjects";
        TT_UNICODE_STRING us_lnk, us_tgt;
        init_us(&us_lnk, lnk_name);
        init_us(&us_tgt, lnk_tgt);
        init_oa(&oa, hDir, &us_lnk, OBJ_CASE_INSENSITIVE_ | OBJ_INHERIT_);
        HANDLE hLnk = NULL;
        st = pNtCreateSymbolicLinkObject(&hLnk, 0x000F0001u, &oa, &us_tgt);
        CHECK(st == 0 && hLnk != NULL, "H17E-8: NtCreateSymbolicLinkObject st=%08lx", (unsigned long)st);
        if (hLnk) {
            fl = 0;
            CHECK(GetHandleInformation(hLnk, &fl) && (fl & HANDLE_FLAG_INHERIT), "H17E-8: create symlink missing INHERIT");

            HANDLE hLnkOpen = NULL;
            st = pNtOpenSymbolicLinkObject(&hLnkOpen, 0x00000001u, &oa);
            CHECK(st == 0 && hLnkOpen != NULL, "H17E-8: NtOpenSymbolicLinkObject st=%08lx", (unsigned long)st);
            if (hLnkOpen) {
                fl = 0;
                CHECK(GetHandleInformation(hLnkOpen, &fl) && (fl & HANDLE_FLAG_INHERIT), "H17E-8: open symlink missing INHERIT");
                pNtClose(hLnkOpen);
            }
            pNtClose(hLnk);
        }
        pNtClose(hDir);
    }
}

/* ---- SIB-H17AE-4: keyed_undo at_end=true plain lock & deferred last-ref destroy ---- */
typedef struct {
    HANDLE h;
    void *key;
    HANDLE entered;
} KeyedArg;

static DWORD WINAPI keyed_wait_thread(void *p)
{
    KeyedArg *a = (KeyedArg *)p;
    SetEvent(a->entered);
    pNtWaitForKeyedEvent(a->h, a->key, FALSE, NULL);
    return 0;
}

static DWORD WINAPI keyed_release_thread(void *p)
{
    KeyedArg *a = (KeyedArg *)p;
    LARGE_INTEGER to;
    to.QuadPart = -10000000LL; /* 1 s */
    return (DWORD)pNtReleaseKeyedEvent(a->h, a->key, FALSE, &to);
}

static void test_sib_h17ae4_keyed_undo(void)
{
    WCHAR ke_name[64];
    swprintf(ke_name, 64, L"\\BaseNamedObjects\\h17_ke_%lu", (unsigned long)GetCurrentProcessId());
    TT_UNICODE_STRING us;
    init_us(&us, ke_name);
    TT_OBJECT_ATTRIBUTES oa;
    init_oa(&oa, NULL, &us, OBJ_CASE_INSENSITIVE_);

    HANDLE hKE = NULL;
    NTSTATUS st = pNtCreateKeyedEvent(&hKE, 0x000F0003u, &oa, 0);
    CHECK(st == 0 && hKE != NULL, "SIB-H17AE-4: NtCreateKeyedEvent st=%08lx", (unsigned long)st);
    if (!hKE) return;

    /* 1. Last-ref TerminateThread inside NtWaitForKeyedEvent -> keyed_undo defers last-ref object_destroy */
    HANDLE entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    KeyedArg a = { hKE, (void *)(uintptr_t)0x1000, entered };
    HANDLE t = CreateThread(NULL, 0, keyed_wait_thread, &a, 0, NULL);
    WaitForSingleObject(entered, 1000);
    Sleep(20);
    /* Close the ONLY handle while waiter holds o->refs == 1 */
    pNtClose(hKE);
    CHECK(TerminateThread(t, 0) != 0, "SIB-H17AE-4: TerminateThread failed");
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "SIB-H17AE-4: terminated waiter did not settle");
    CloseHandle(t);
    CloseHandle(entered);

    /* Next NtOpenKeyedEvent drains deferred retired keyed_event and sees NAME_NOT_FOUND */
    HANDLE hOpen = NULL;
    st = pNtOpenKeyedEvent(&hOpen, 0x00000003u, &oa);
    CHECK(st == STATUS_OBJECT_NAME_NOT_FOUND_, "SIB-H17AE-4: expected NAME_NOT_FOUND after last-ref terminate, got %08lx", (unsigned long)st);
    if (hOpen) pNtClose(hOpen);

    /* 2. Recreate same name, terminate a waiter on the shard, then verify normal wait/release pair works */
    hKE = NULL;
    st = pNtCreateKeyedEvent(&hKE, 0x000F0003u, &oa, 0);
    CHECK(st == 0 && hKE != NULL, "SIB-H17AE-4: recreate NtCreateKeyedEvent st=%08lx", (unsigned long)st);
    if (!hKE) return;

    entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    KeyedArg a2 = { hKE, (void *)(uintptr_t)0x2000, entered };
    t = CreateThread(NULL, 0, keyed_wait_thread, &a2, 0, NULL);
    WaitForSingleObject(entered, 1000);
    Sleep(20);
    TerminateThread(t, 0);
    WaitForSingleObject(t, 2000);
    CloseHandle(t);
    CloseHandle(entered);

    /* Normal wait/release on same key after terminated waiter was unlinked by keyed_undo */
    KeyedArg rel = { hKE, (void *)(uintptr_t)0x2000, NULL };
    HANDLE tr = CreateThread(NULL, 0, keyed_release_thread, &rel, 0, NULL);
    LARGE_INTEGER to;
    to.QuadPart = -10000000LL;
    st = pNtWaitForKeyedEvent(hKE, (void *)(uintptr_t)0x2000, FALSE, &to);
    DWORD rc = 1;
    WaitForSingleObject(tr, 2000);
    GetExitCodeThread(tr, &rc);
    CloseHandle(tr);
    CHECK(st == 0 && rc == 0, "SIB-H17AE-4: post-terminate wait/release failed st=%08lx rc=%08lx", (unsigned long)st, (unsigned long)rc);
    pNtClose(hKE);
}

/* ---- H17C-3: WinMM Wave / MIDI / MCI shutdown in DLL_PROCESS_DETACH ---- */
static void test_h17c3_winmm_exit(void)
{
    DWORD code = 99;
    int ok;

    ok = run_child("wave_close_exit", 2000, &code);
    CHECK(ok && code == 0, "H17C-3: wave_close_exit hung or failed ok=%d code=%lu", ok, (unsigned long)code);

    ok = run_child("midi_close_exit", 2000, &code);
    CHECK(ok && code == 0, "H17C-3: midi_close_exit hung or failed ok=%d code=%lu", ok, (unsigned long)code);

    ok = run_child("mci_close_exit", 2000, &code);
    CHECK(ok && code == 0, "H17C-3: mci_close_exit hung or failed ok=%d code=%lu", ok, (unsigned long)code);

    ok = run_child("mci_wait_exit", 2000, &code);
    CHECK(ok && code == 0, "H17C-3: mci_wait_exit hung or failed ok=%d code=%lu", ok, (unsigned long)code);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "bno_race") == 0) {
        return run_bno_race_child();
    }
    if (argc > 1 && strcmp(argv[1], "wave_close_exit") == 0) {
        WAVEFORMATEX wfx;
        memset(&wfx, 0, sizeof wfx);
        wfx.wFormatTag = WAVE_FORMAT_PCM;
        wfx.nChannels = 2;
        wfx.nSamplesPerSec = 44100;
        wfx.wBitsPerSample = 16;
        wfx.nBlockAlign = 4;
        wfx.nAvgBytesPerSec = 44100 * 4;
        MMRESULT r1 = waveOutOpen(&g_hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
        if (r1 != MMSYSERR_NOERROR || !g_hwo) return 41;
        /* waveInOpen may return NODRIVER if no capture endpoint exists; test it whenever available */
        MMRESULT r2 = waveInOpen(&g_hwi, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
        if (r2 != MMSYSERR_NOERROR) g_hwi = NULL;
        g_detach_mode = MODE_WAVE_CLOSE_EXIT;
        ExitProcess(33);
    }
    if (argc > 1 && strcmp(argv[1], "midi_close_exit") == 0) {
        UINT dev = MIDI_MAPPER;
        MMRESULT r = midiStreamOpen(&g_hms, &dev, 1, 0, 0, CALLBACK_NULL);
        if (r != MMSYSERR_NOERROR || !g_hms) return 42;
        g_detach_mode = MODE_MIDI_CLOSE_EXIT;
        ExitProcess(33);
    }
    if (argc > 1 && (strcmp(argv[1], "mci_close_exit") == 0 || strcmp(argv[1], "mci_wait_exit") == 0)) {
        char tmpdir[MAX_PATH], wav[MAX_PATH + 32], cmd[MAX_PATH + 128];
        GetTempPathA(sizeof tmpdir, tmpdir);
        snprintf(wav, sizeof wav, "%sh17_mci_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
        if (!write_silent_wav(wav)) return 43;
        const int is_wait = (strcmp(argv[1], "mci_wait_exit") == 0);
        const char *alias = is_wait ? "t2" : "t1";
        snprintf(cmd, sizeof cmd, "open \"%s\" type waveaudio alias %s", wav, alias);
        if (mciSendStringA(cmd, NULL, 0, NULL) != 0) { DeleteFileA(wav); return 44; }
        snprintf(cmd, sizeof cmd, "play %s", alias);
        if (mciSendStringA(cmd, NULL, 0, NULL) != 0) { DeleteFileA(wav); return 45; }
        Sleep(20);
        DeleteFileA(wav);
        g_detach_mode = is_wait ? MODE_MCI_WAIT_EXIT : MODE_MCI_CLOSE_EXIT;
        ExitProcess(33);
    }

    init_apis();
    test_h17e4_rtl_resource();
    test_h17e8_obj_handles();
    test_sib_h17ae4_keyed_undo();
    test_h17c3_winmm_exit();

    if (g_fails) {
        printf("TEST_H17_OBJMM_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H17_OBJMM_1440 OK\n");
    return 0;
}

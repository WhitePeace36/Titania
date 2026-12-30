/* Regression test for Bug Hunt 54 Mega Core XMM6-15 Spill Elimination Wave:
 * H54-PRF-01 (ReadFile/WriteFile/Ex/Scatter/Gather, RetireObjPin, tt_handle_close_if),
 * H54-PRF-02 (tt_peek_cstr_u8/u16, tt_peek_guest_wstr),
 * H54-PRF-03 (gdi_lock/gdi_unlock/gdi_get_dc + 21 gdi_dc setters),
 * H54-PRF-04 & H52-PRF-01 (tt_nt_ref_rights, tt_obj_lock/unlock, tt_alert_thread,
 *   tt_timer_cancel, tt_object_new, tt_object_handle_unpin, tt_com_builtin_class_object,
 *   tt_mb_to_utf16, tt_utf16_to_mb),
 * H54-PRF-11 (tt::ScopedLock WINAPI tt_mutex_lock_ms/tt_mutex_unlock_ms).
 * Verifies exact Win32/NT/GDI/COM parity AND x64 XMM6-15 callee-saved preservation. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s (gle=%lu)\n", __LINE__, msg, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct { USHORT Length, MaximumLength; PSTR Buffer; } ANSI_STRING_;
typedef NTSTATUS (WINAPI *pNtCancelTimer)(HANDLE, BOOLEAN *);
typedef NTSTATUS (WINAPI *pNtAlertThread)(HANDLE);
typedef NTSTATUS (WINAPI *pNtDelayExecution)(BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtQueryEvent)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pRtlAnsiStringToUnicodeString)(UNICODE_STRING_ *, const ANSI_STRING_ *, BOOLEAN);
typedef NTSTATUS (WINAPI *pRtlUnicodeStringToAnsiString)(ANSI_STRING_ *, const UNICODE_STRING_ *, BOOLEAN);
typedef void (WINAPI *pRtlFreeUnicodeString)(UNICODE_STRING_ *);
typedef void (WINAPI *pRtlFreeAnsiString)(ANSI_STRING_ *);

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static xmm128_t g_xmm_expect[10];

static void init_xmm_expect(void)
{
    for (int i = 0; i < 10; i++) {
        g_xmm_expect[i].lo = 0x1122334455667700ULL + (uint64_t)i;
        g_xmm_expect[i].hi = 0xAABBCCDDEEFF0010ULL + (uint64_t)i * 0x101ULL;
    }
}

/* Load sentinel values into XMM6-15, run fn(ctx), capture XMM6-15 right after. */
__attribute__((noinline))
static void check_xmm_across(void (*fn)(void *), void *ctx, const char *label)
{
    xmm128_t got[10];
    memset(got, 0, sizeof got);
    __asm__ volatile(
        "movups   0(%0), %%xmm6\n\t"
        "movups  16(%0), %%xmm7\n\t"
        "movups  32(%0), %%xmm8\n\t"
        "movups  48(%0), %%xmm9\n\t"
        "movups  64(%0), %%xmm10\n\t"
        "movups  80(%0), %%xmm11\n\t"
        "movups  96(%0), %%xmm12\n\t"
        "movups 112(%0), %%xmm13\n\t"
        "movups 128(%0), %%xmm14\n\t"
        "movups 144(%0), %%xmm15\n\t"
        : : "r"(g_xmm_expect) : "memory");
    fn(ctx);
    __asm__ volatile(
        "movups %%xmm6,    0(%0)\n\t"
        "movups %%xmm7,   16(%0)\n\t"
        "movups %%xmm8,   32(%0)\n\t"
        "movups %%xmm9,   48(%0)\n\t"
        "movups %%xmm10,  64(%0)\n\t"
        "movups %%xmm11,  80(%0)\n\t"
        "movups %%xmm12,  96(%0)\n\t"
        "movups %%xmm13, 112(%0)\n\t"
        "movups %%xmm14, 128(%0)\n\t"
        "movups %%xmm15, 144(%0)\n\t"
        : : "r"(got) : "memory");
    for (int i = 0; i < 10; i++) {
        if (got[i].lo != g_xmm_expect[i].lo || got[i].hi != g_xmm_expect[i].hi) {
            fprintf(stderr, "FAIL XMM%d clobbered during %s!\n", 6 + i, label);
            g_fail++;
            break;
        }
    }
}
#else
static void init_xmm_expect(void) {}
static void check_xmm_across(void (*fn)(void *), void *ctx, const char *label) { (void)label; fn(ctx); }
#endif

static volatile DWORD g_ex_err = 0xDEADBEEF;
static volatile DWORD g_ex_bytes = 0;
static volatile int g_ex_called = 0;

static void WINAPI io_ex_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    g_ex_err = err;
    g_ex_bytes = bytes;
    g_ex_called++;
}

static void test_file_io(void *unused)
{
    (void)unused;
    char tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(MAX_PATH, tmpdir) > 0, "GetTempPathA");
    CHECK(GetTempFileNameA(tmpdir, "h54", 0, path) != 0, "GetTempFileNameA");

    /* 1. Fast-path ReadFile / WriteFile + 0-byte + invalid buffer */
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileA sync");
    if (h != INVALID_HANDLE_VALUE) {
        const char msg[] = "H54-PRF-01-fast-path-payload";
        DWORD wr = 0, rd = 0;
        CHECK(WriteFile(h, msg, (DWORD)sizeof(msg), &wr, NULL) && wr == sizeof(msg), "WriteFile fast");
        CHECK(WriteFile(h, msg, 0, &wr, NULL) && wr == 0, "WriteFile 0 bytes");
        CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "SetFilePointer 0");
        char buf[64] = {0};
        CHECK(ReadFile(h, buf, (DWORD)sizeof(msg), &rd, NULL) && rd == sizeof(msg), "ReadFile fast");
        CHECK(memcmp(buf, msg, sizeof(msg)) == 0, "ReadFile payload match");
        CHECK(ReadFile(h, buf, 0, &rd, NULL) && rd == 0, "ReadFile 0 bytes");

        /* Unmapped buffer error parity */
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
        if (noacc) {
            SetLastError(0);
            CHECK(!ReadFile(h, noacc, 16, &rd, NULL) && GetLastError() == ERROR_NOACCESS, "ReadFile PAGE_NOACCESS");
            SetLastError(0);
            CHECK(!WriteFile(h, noacc, 16, &wr, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER, "WriteFile PAGE_NOACCESS");
            VirtualFree(noacc, 0, MEM_RELEASE);
        }

        /* 2. ReadFileEx / WriteFileEx (file_io_ex WINAPI) */
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.Offset = 0;
        g_ex_called = 0; g_ex_err = 0xDEADBEEF; g_ex_bytes = 0;
        const char ex_msg[] = "EX-WINAPI-OK!";
        CHECK(WriteFileEx(h, ex_msg, (DWORD)sizeof(ex_msg), &ov, io_ex_cb), "WriteFileEx");
        DWORD w = SleepEx(1000, TRUE);
        CHECK(w == WAIT_IO_COMPLETION && g_ex_called == 1 && g_ex_err == 0 && g_ex_bytes == sizeof(ex_msg), "WriteFileEx APC");

        memset(&ov, 0, sizeof ov);
        ov.Offset = 0;
        memset(buf, 0, sizeof buf);
        g_ex_called = 0; g_ex_err = 0xDEADBEEF; g_ex_bytes = 0;
        CHECK(ReadFileEx(h, buf, (DWORD)sizeof(ex_msg), &ov, io_ex_cb), "ReadFileEx");
        w = SleepEx(1000, TRUE);
        CHECK(w == WAIT_IO_COMPLETION && g_ex_called == 1 && g_ex_err == 0 && g_ex_bytes == sizeof(ex_msg), "ReadFileEx APC");
        CHECK(memcmp(buf, ex_msg, sizeof(ex_msg)) == 0, "ReadFileEx payload match");

        CloseHandle(h);
    }

    /* 3. ReadFileScatter / WriteFileGather (scatter_gather WINAPI) */
    HANDLE hu = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hu != INVALID_HANDLE_VALUE, "CreateFileA unbuffered+overlapped");
    if (hu != INVALID_HANDLE_VALUE) {
        BYTE *p1 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *p2 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *r1 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *r2 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(p1 && p2 && r1 && r2, "VirtualAlloc scatter/gather pages");
        if (p1 && p2 && r1 && r2) {
            memset(p1, 0xA5, 4096);
            memset(p2, 0x5A, 4096);
            FILE_SEGMENT_ELEMENT wseg[3];
            memset(wseg, 0, sizeof wseg);
            wseg[0].Buffer = (PVOID64)(uintptr_t)p1;
            wseg[1].Buffer = (PVOID64)(uintptr_t)p2;
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            BOOL ok = WriteFileGather(hu, wseg, 8192, NULL, &ov);
            CHECK(ok || GetLastError() == ERROR_IO_PENDING, "WriteFileGather submit");
            DWORD done = 0;
            CHECK(GetOverlappedResult(hu, &ov, &done, TRUE) && done == 8192, "WriteFileGather result");

            FILE_SEGMENT_ELEMENT rseg[3];
            memset(rseg, 0, sizeof rseg);
            rseg[0].Buffer = (PVOID64)(uintptr_t)r1;
            rseg[1].Buffer = (PVOID64)(uintptr_t)r2;
            ResetEvent(ov.hEvent);
            ov.Offset = 0; ov.OffsetHigh = 0;
            ok = ReadFileScatter(hu, rseg, 8192, NULL, &ov);
            CHECK(ok || GetLastError() == ERROR_IO_PENDING, "ReadFileScatter submit");
            done = 0;
            CHECK(GetOverlappedResult(hu, &ov, &done, TRUE) && done == 8192, "ReadFileScatter result");
            CHECK(memcmp(r1, p1, 4096) == 0 && memcmp(r2, p2, 4096) == 0, "ReadFileScatter data match");

            /* Misaligned segment rejected */
            rseg[0].Buffer = (PVOID64)((uintptr_t)r1 + 16);
            SetLastError(0);
            CHECK(!ReadFileScatter(hu, rseg, 4096, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER, "ReadFileScatter misaligned");
            CloseHandle(ov.hEvent);
        }
        if (p1) VirtualFree(p1, 0, MEM_RELEASE);
        if (p2) VirtualFree(p2, 0, MEM_RELEASE);
        if (r1) VirtualFree(r1, 0, MEM_RELEASE);
        if (r2) VirtualFree(r2, 0, MEM_RELEASE);
        CloseHandle(hu);
    }
    DeleteFileA(path);
}

static void test_gdi_setters(void *unused)
{
    (void)unused;
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    if (!hdc) return;

    CHECK(SetPolyFillMode(hdc, WINDING) == ALTERNATE, "SetPolyFillMode WINDING");
    CHECK(GetPolyFillMode(hdc) == WINDING, "GetPolyFillMode");

    CHECK(SetArcDirection(hdc, AD_CLOCKWISE) == AD_COUNTERCLOCKWISE, "SetArcDirection CW");
    CHECK(GetArcDirection(hdc) == AD_CLOCKWISE, "GetArcDirection");
    CHECK(SetArcDirection(hdc, 99) == 0, "SetArcDirection bad");

    typedef int (WINAPI *pSetRelAbs)(HDC, int);
    typedef int (WINAPI *pGetRelAbs)(HDC, DWORD);
    HMODULE gdi32 = GetModuleHandleA("gdi32.dll");
    pSetRelAbs fnSetRelAbs = gdi32 ? (pSetRelAbs)GetProcAddress(gdi32, "SetRelAbs") : NULL;
    pGetRelAbs fnGetRelAbs = gdi32 ? (pGetRelAbs)GetProcAddress(gdi32, "GetRelAbs") : NULL;
    CHECK(fnSetRelAbs && fnGetRelAbs, "SetRelAbs/GetRelAbs exports");
    if (fnSetRelAbs && fnGetRelAbs) {
        CHECK(fnSetRelAbs(hdc, 2) == 1, "SetRelAbs");
        CHECK(fnGetRelAbs(hdc, 0) == 2, "GetRelAbs");
    }

    CHECK(SetTextJustification(hdc, 12, 3), "SetTextJustification");
    CHECK(SetTextCharacterExtra(hdc, 4) == 0, "SetTextCharacterExtra");
    CHECK(GetTextCharacterExtra(hdc) == 4, "GetTextCharacterExtra");

    CHECK(SetDCBrushColor(hdc, RGB(0x11, 0x22, 0x33)) == 0xFFFFFFu, "SetDCBrushColor");
    CHECK(GetDCBrushColor(hdc) == RGB(0x11, 0x22, 0x33), "GetDCBrushColor");
    CHECK(SetDCPenColor(hdc, RGB(0x44, 0x55, 0x66)) == 0u, "SetDCPenColor");
    CHECK(GetDCPenColor(hdc) == RGB(0x44, 0x55, 0x66), "GetDCPenColor");

    float old_miter = 0.0f, cur_miter = 0.0f;
    CHECK(SetMiterLimit(hdc, 5.5f, &old_miter) && old_miter == 10.0f, "SetMiterLimit 5.5");
    CHECK(GetMiterLimit(hdc, &cur_miter) && cur_miter == 5.5f, "GetMiterLimit 5.5");
    CHECK(!SetMiterLimit(hdc, 0.5f, NULL), "SetMiterLimit <1 rejected");

    CHECK(SetMapMode(hdc, MM_ANISOTROPIC) == MM_TEXT, "SetMapMode MM_ANISOTROPIC");
    CHECK(GetMapMode(hdc) == MM_ANISOTROPIC, "GetMapMode");
    SIZE old_sz = {0, 0};
    CHECK(SetWindowExtEx(hdc, 100, 200, &old_sz), "SetWindowExtEx");
    CHECK(SetViewportExtEx(hdc, 100, 200, &old_sz), "SetViewportExtEx");
    CHECK(ScaleWindowExtEx(hdc, 2, 1, 3, 2, &old_sz) && old_sz.cx == 100 && old_sz.cy == 200, "ScaleWindowExtEx");
    CHECK(ScaleViewportExtEx(hdc, 3, 1, 1, 2, &old_sz) && old_sz.cx == 100 && old_sz.cy == 200, "ScaleViewportExtEx");

    CHECK(SetGraphicsMode(hdc, GM_ADVANCED) == GM_COMPATIBLE, "SetGraphicsMode GM_ADVANCED");
    CHECK(GetGraphicsMode(hdc) == GM_ADVANCED, "GetGraphicsMode");
    XFORM xf = { 2.0f, 0.0f, 0.0f, 3.0f, 10.0f, 20.0f };
    XFORM out_xf;
    CHECK(SetWorldTransform(hdc, &xf), "SetWorldTransform");
    CHECK(GetWorldTransform(hdc, &out_xf) && out_xf.eM11 == 2.0f && out_xf.eM22 == 3.0f && out_xf.eDx == 10.0f, "GetWorldTransform");
    XFORM mul_xf = { 1.0f, 0.0f, 0.0f, 1.0f, 5.0f, -5.0f };
    CHECK(ModifyWorldTransform(hdc, &mul_xf, MWT_RIGHTMULTIPLY), "ModifyWorldTransform RIGHT");
    CHECK(GetWorldTransform(hdc, &out_xf) && out_xf.eDx == 15.0f && out_xf.eDy == 15.0f, "GetWorldTransform after MWT");
    CHECK(ModifyWorldTransform(hdc, NULL, MWT_IDENTITY), "ModifyWorldTransform IDENTITY");
    CHECK(GetWorldTransform(hdc, &out_xf) && out_xf.eM11 == 1.0f && out_xf.eDx == 0.0f, "GetWorldTransform identity");

    CHECK(SetLayout(hdc, LAYOUT_RTL) == 0u, "SetLayout RTL");
    CHECK(GetLayout(hdc) == LAYOUT_RTL, "GetLayout RTL");
    CHECK(SetLayout(hdc, 0u) == LAYOUT_RTL, "SetLayout 0");

    /* Invalid HDC rejected */
    CHECK(SetPolyFillMode((HDC)(uintptr_t)0xBADF00D, WINDING) == 0, "SetPolyFillMode bad HDC");
    CHECK(SetMapMode((HDC)(uintptr_t)0xBADF00D, MM_TEXT) == 0, "SetMapMode bad HDC");

    DeleteDC(hdc);
}

static HANDLE g_alert_ready = NULL;
static volatile NTSTATUS g_alert_st = -1;
static pNtDelayExecution g_fnDelayExec = NULL;

static DWORD WINAPI alert_worker(void *unused)
{
    (void)unused;
    LARGE_INTEGER rel;
    rel.QuadPart = -50000000LL; /* 5s relative */
    SetEvent(g_alert_ready);
    g_alert_st = g_fnDelayExec ? g_fnDelayExec(TRUE, &rel) : -1;
    return 0;
}

static void test_nt_strings_com(void *unused)
{
    (void)unused;
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA ntdll");
    pNtCancelTimer fnCancelTimer = (pNtCancelTimer)GetProcAddress(ntdll, "NtCancelTimer");
    pNtAlertThread fnAlertThread = (pNtAlertThread)GetProcAddress(ntdll, "NtAlertThread");
    g_fnDelayExec = (pNtDelayExecution)GetProcAddress(ntdll, "NtDelayExecution");
    pNtQueryEvent fnQueryEvent = (pNtQueryEvent)GetProcAddress(ntdll, "NtQueryEvent");
    pRtlAnsiStringToUnicodeString fnA2U = (pRtlAnsiStringToUnicodeString)GetProcAddress(ntdll, "RtlAnsiStringToUnicodeString");
    pRtlUnicodeStringToAnsiString fnU2A = (pRtlUnicodeStringToAnsiString)GetProcAddress(ntdll, "RtlUnicodeStringToAnsiString");
    pRtlFreeUnicodeString fnFreeU = (pRtlFreeUnicodeString)GetProcAddress(ntdll, "RtlFreeUnicodeString");
    pRtlFreeAnsiString fnFreeA = (pRtlFreeAnsiString)GetProcAddress(ntdll, "RtlFreeAnsiString");
    CHECK(fnCancelTimer && fnAlertThread && fnQueryEvent && fnA2U && fnU2A && fnFreeU && fnFreeA, "ntdll exports");

    /* tt_timer_cancel + tt_nt_ref_rights */
    HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(tm != NULL, "CreateWaitableTimerW");
    if (tm && fnCancelTimer) {
        LARGE_INTEGER due; due.QuadPart = -100000000LL; /* 10s */
        CHECK(SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer");
        BOOLEAN prev = 1;
        NTSTATUS st = fnCancelTimer(tm, &prev);
        CHECK(st == 0 && prev == 0, "NtCancelTimer unsignaled");
        CloseHandle(tm);
    }

    /* tt_obj_lock/unlock + tt_nt_ref_rights via NtQueryEvent */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    if (ev && fnQueryEvent) {
        struct { ULONG type; LONG state; } info = {99, 99};
        ULONG retl = 0;
        NTSTATUS st = fnQueryEvent(ev, 0, &info, sizeof info, &retl);
        CHECK(st == 0 && info.type == 0 && info.state == 1 && retl == sizeof info, "NtQueryEvent signaled");
        CloseHandle(ev);
    }

    /* tt_alert_thread */
    g_alert_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_alert_st = -1;
    HANDLE th = CreateThread(NULL, 0, alert_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread alert_worker");
    if (th && g_alert_ready && fnAlertThread && g_fnDelayExec) {
        WaitForSingleObject(g_alert_ready, 2000);
        Sleep(20);
        CHECK(fnAlertThread(th) == 0, "NtAlertThread");
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "alert_worker joined");
        CHECK(g_alert_st == 0x00000101 /* STATUS_ALERTED */, "alert_worker woke STATUS_ALERTED");
        CloseHandle(th);
    }
    if (g_alert_ready) CloseHandle(g_alert_ready);

    /* tt_mb_to_utf16 / tt_utf16_to_mb via RtlAnsi<->UnicodeString & MultiByteToWideChar */
    if (fnA2U && fnU2A && fnFreeU && fnFreeA) {
        const char *src = "Titania-H54-UTF";
        ANSI_STRING_ as = { (USHORT)strlen(src), (USHORT)(strlen(src) + 1), (PSTR)src };
        UNICODE_STRING_ us = {0, 0, NULL};
        CHECK(fnA2U(&us, &as, TRUE) == 0 && us.Buffer && us.Length == strlen(src) * 2, "RtlAnsiStringToUnicodeString");
        ANSI_STRING_ back = {0, 0, NULL};
        CHECK(fnU2A(&back, &us, TRUE) == 0 && back.Buffer && back.Length == strlen(src) && memcmp(back.Buffer, src, strlen(src)) == 0, "RtlUnicodeStringToAnsiString");
        fnFreeA(&back);
        fnFreeU(&us);
    }
    WCHAR wbuf[32] = {0};
    char abuf[32] = {0};
    int wn = MultiByteToWideChar(CP_UTF8, 0, "Hello\xC3\xA9", -1, wbuf, 32);
    CHECK(wn == 7 && wbuf[5] == 0x00E9, "MultiByteToWideChar UTF-8");
    int an = WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, abuf, 32, NULL, NULL);
    CHECK(an == 8 && strcmp(abuf, "Hello\xC3\xA9") == 0, "WideCharToMultiByte UTF-8");

    /* H54-PRF-02: guest-string probes on valid + PAGE_NOACCESS pointers (RegOpenKeyExW/A use tt_peek_cstr_u16/u8) */
    void *bad_str = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad_str != NULL, "VirtualAlloc bad_str");
    if (bad_str) {
        HKEY hk = NULL;
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, (LPCWSTR)bad_str, 0, KEY_READ, &hk) == ERROR_NOACCESS && hk == NULL, "RegOpenKeyExW PAGE_NOACCESS");
        CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, (LPCSTR)bad_str, 0, KEY_READ, &hk) == ERROR_NOACCESS && hk == NULL, "RegOpenKeyExA PAGE_NOACCESS");
        VirtualFree(bad_str, 0, MEM_RELEASE);
    }

    /* tt_com_builtin_class_object via CoGetClassObject(CLSID_StdGlobalInterfaceTable) */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");
    static const GUID CLSID_GIT = { 0x00000323, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const GUID IID_ICF   = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    IClassFactory *cf = NULL;
    hr = CoGetClassObject(&CLSID_GIT, CLSCTX_INPROC_SERVER, NULL, &IID_ICF, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "CoGetClassObject builtin GIT");
    if (cf) {
        IUnknown *unk = NULL;
        static const GUID IID_IUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        hr = cf->lpVtbl->CreateInstance(cf, NULL, &IID_IUnk, (void **)&unk);
        CHECK(SUCCEEDED(hr) && unk != NULL, "IClassFactory::CreateInstance GIT");
        if (unk) unk->lpVtbl->Release(unk);
        cf->lpVtbl->Release(cf);
    }
    CoUninitialize();
}

/* Multi-threaded ScopedLock / handle / GDI contention check */
static DWORD WINAPI stress_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    HDC hdc = CreateCompatibleDC(NULL);
    for (int i = 0; i < 120; i++) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (ev) { SetEvent(ev); CloseHandle(ev); }
        if (hdc) {
            SetPolyFillMode(hdc, (i & 1) ? WINDING : ALTERNATE);
            SetDCBrushColor(hdc, RGB(id * 30, i & 255, 0x80));
        }
    }
    if (hdc) DeleteDC(hdc);
    return 0;
}

int main(void)
{
    init_xmm_expect();
    check_xmm_across(test_file_io, NULL, "test_file_io");
    check_xmm_across(test_gdi_setters, NULL, "test_gdi_setters");
    check_xmm_across(test_nt_strings_com, NULL, "test_nt_strings_com");

    HANDLE ws[4];
    for (int i = 0; i < 4; i++) ws[i] = CreateThread(NULL, 0, stress_worker, (void *)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(4, ws, TRUE, 10000);
    for (int i = 0; i < 4; i++) if (ws[i]) CloseHandle(ws[i]);

    if (g_fail) {
        fprintf(stderr, "TEST_H54_P1_PRF_MEGA_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H54_P1_PRF_MEGA_1440 OK\n");
    return 0;
}

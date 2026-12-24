/*
 * Wave 1406 regression test (Hunt-4B/C/D/E):
 * - Kernel32 / NTDLL 0-XMM hot paths + IsDebuggerPresent raw guest byte + Rtl* string/SRW/FLS/PEB/LastError parity
 * - CRT 0-XMM tolower/toupper/memcpy_s/memmove_s/wmemcpy_s/wmemmove_s/strcpy_s/wcscpy_s/strcat_s/wcscat_s/strncpy_s/wcsncpy_s/_lock_file
 * - Winsock WSACreateEvent/Set/Reset/WaitForMultipleEvents
 * - DirectInput GetDeviceData empty-queue fast path + invalid params + non-buffered
 * - WASAPI audio volume/mute + session churn bounded LRU cap
 * - Concurrent multi-document MSXML parse/XPath/cloneNode/bin.hex + cross-doc importNode/transformNode
 * - Concurrent NCrypt + Crypt32 + CertGetCertificateChain
 * - WinINet cache commits (delta append + compaction + off-lock stat retrieve) + HTTP cookies + url_pct crack/create
 * - ScriptDispatchObj property add/delete tombstone compaction (JScript)
 * - USP10 SSA_TAB prefix sums
 * - Concurrent OLE32 GIT lookups
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <wininet.h>
#include <usp10.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>

static int g_fails = 0;
#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "FAIL %s:%d: %s (gle=%lu)\n", __FILE__, __LINE__, #expr, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ANSI_STRING_;

static volatile LONG g_ip_hits = 0;
static void __cdecl test_ip_handler(const wchar_t *e, const wchar_t *f, const wchar_t *fl, unsigned l, uintptr_t r)
{
    (void)e; (void)f; (void)fl; (void)l; (void)r;
    InterlockedIncrement(&g_ip_hits);
}

/* ---- 1. Kernel32 / NTDLL 0-XMM + parity ---- */
static void test_k32_ntdll(void)
{
    /* Live guest PEB.BeingDebugged raw zero-extended byte (no booleanization) */
    BYTE *peb = NULL;
#if defined(__x86_64__)
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
#endif
    CHECK(peb != NULL);
    if (peb) {
        BYTE orig = peb[2];
        peb[2] = 0x1D;
        CHECK(IsDebuggerPresent() == 0x1D);
        peb[2] = 0xA5;
        CHECK(IsDebuggerPresent() == 0xA5);
        peb[2] = 0;
        CHECK(IsDebuggerPresent() == 0);
        peb[2] = orig;
    }

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL);
    void (WINAPI *pRtlInitUnicodeString)(UNICODE_STRING_ *, LPCWSTR) =
        (void (WINAPI *)(UNICODE_STRING_ *, LPCWSTR))GetProcAddress(ntdll, "RtlInitUnicodeString");
    void (WINAPI *pRtlInitAnsiString)(ANSI_STRING_ *, LPCSTR) =
        (void (WINAPI *)(ANSI_STRING_ *, LPCSTR))GetProcAddress(ntdll, "RtlInitAnsiString");
    BOOLEAN (WINAPI *pRtlCreateUnicodeString)(UNICODE_STRING_ *, LPCWSTR) =
        (BOOLEAN (WINAPI *)(UNICODE_STRING_ *, LPCWSTR))GetProcAddress(ntdll, "RtlCreateUnicodeString");
    void (WINAPI *pRtlFreeUnicodeString)(UNICODE_STRING_ *) =
        (void (WINAPI *)(UNICODE_STRING_ *))GetProcAddress(ntdll, "RtlFreeUnicodeString");
    void (WINAPI *pRtlFreeAnsiString)(ANSI_STRING_ *) =
        (void (WINAPI *)(ANSI_STRING_ *))GetProcAddress(ntdll, "RtlFreeAnsiString");
    ULONG (WINAPI *pRtlGetCurrentProcessorNumber)(void) =
        (ULONG (WINAPI *)(void))GetProcAddress(ntdll, "RtlGetCurrentProcessorNumber");
    void *(WINAPI *pRtlFlsGetValue2)(ULONG) =
        (void *(WINAPI *)(ULONG))GetProcAddress(ntdll, "RtlFlsGetValue2");
    void (WINAPI *pRtlConvertExclToShared)(SRWLOCK *) =
        (void (WINAPI *)(SRWLOCK *))GetProcAddress(ntdll, "RtlConvertSRWLockExclusiveToShared");
    BOOLEAN (WINAPI *pRtlTryConvertSharedToExcl)(SRWLOCK *) =
        (BOOLEAN (WINAPI *)(SRWLOCK *))GetProcAddress(ntdll, "RtlTryConvertSRWLockSharedToExclusiveOrRelease");
    BOOLEAN (WINAPI *pRtlTryAcquirePebLock)(void) =
        (BOOLEAN (WINAPI *)(void))GetProcAddress(ntdll, "RtlTryAcquirePebLock");
    void (WINAPI *pRtlReleasePebLock)(void) =
        (void (WINAPI *)(void))GetProcAddress(ntdll, "RtlReleasePebLock");
    ULONG (WINAPI *pRtlSetLastErrFromNt)(LONG) =
        (ULONG (WINAPI *)(LONG))GetProcAddress(ntdll, "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");
    LONG (WINAPI *pRtlGetLastNtStatus)(void) =
        (LONG (WINAPI *)(void))GetProcAddress(ntdll, "RtlGetLastNtStatus");

    CHECK(pRtlInitUnicodeString && pRtlInitAnsiString && pRtlCreateUnicodeString &&
          pRtlFreeUnicodeString && pRtlFreeAnsiString && pRtlGetCurrentProcessorNumber &&
          pRtlFlsGetValue2 && pRtlConvertExclToShared && pRtlTryConvertSharedToExcl &&
          pRtlTryAcquirePebLock && pRtlReleasePebLock && pRtlSetLastErrFromNt && pRtlGetLastNtStatus);

    UNICODE_STRING_ us;
    pRtlInitUnicodeString(&us, L"Hello1406");
    CHECK(us.Length == 18 && us.MaximumLength == 20 && us.Buffer != NULL);
    pRtlInitUnicodeString(&us, NULL);
    CHECK(us.Length == 0 && us.MaximumLength == 0 && us.Buffer == NULL);

    ANSI_STRING_ as;
    pRtlInitAnsiString(&as, "Ansi1406");
    CHECK(as.Length == 8 && as.MaximumLength == 9 && as.Buffer != NULL);
    pRtlInitAnsiString(&as, NULL);
    CHECK(as.Length == 0 && as.MaximumLength == 0 && as.Buffer == NULL);

    CHECK(pRtlCreateUnicodeString(&us, L"HeapAllocStr"));
    CHECK(us.Buffer != NULL && us.Length == 24);
    pRtlFreeUnicodeString(&us);
    CHECK(us.Buffer == NULL && us.Length == 0 && us.MaximumLength == 0);

    /* FileTimeToSystemTime / SystemTimeToFileTime / CompareFileTime */
    SYSTEMTIME st_in = { 2024, 2, 0, 29, 13, 45, 56, 789 }, st_out = { 0 };
    FILETIME ft1 = { 0 }, ft2 = { 0 };
    CHECK(SystemTimeToFileTime(&st_in, &ft1));
    CHECK(FileTimeToSystemTime(&ft1, &st_out));
    CHECK(st_out.wYear == 2024 && st_out.wMonth == 2 && st_out.wDay == 29 &&
          st_out.wHour == 13 && st_out.wMinute == 45 && st_out.wSecond == 56 &&
          st_out.wMilliseconds == 789 && st_out.wDayOfWeek == 4);
    ft2 = ft1;
    ft2.dwLowDateTime += 10000;
    CHECK(CompareFileTime(&ft1, &ft2) == -1 && CompareFileTime(&ft2, &ft1) == 1 && CompareFileTime(&ft1, &ft1) == 0);
    SYSTEMTIME st_bad = { 2023, 2, 0, 29, 0, 0, 0, 0 };
    SetLastError(0);
    CHECK(!SystemTimeToFileTime(&st_bad, &ft1) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!FileTimeToSystemTime(NULL, &st_out) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* CompareStringOrdinal & lstr* (short + >64B long) */
    CHECK(CompareStringOrdinal(L"AbC", -1, L"aBc", -1, TRUE) == CSTR_EQUAL);
    CHECK(CompareStringOrdinal(L"_", 1, L"a", 1, TRUE) == CSTR_GREATER_THAN);
    CHECK(CompareStringOrdinal(NULL, -1, L"a", -1, FALSE) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

    char abuf[256], along[140];
    memset(along, 'X', 130); along[130] = 0;
    CHECK(lstrcpyA(abuf, "hi") == abuf && lstrlenA(abuf) == 2);
    CHECK(lstrcatA(abuf, "!") == abuf && strcmp(abuf, "hi!") == 0);
    CHECK(lstrcpyA(abuf, along) == abuf && lstrlenA(abuf) == 130);
    CHECK(lstrcpynA(abuf, "abcdef", 4) == abuf && strcmp(abuf, "abc") == 0);
    WCHAR wbuf[256], wlong[100];
    for (int i = 0; i < 90; i++) wlong[i] = L'Q';
    wlong[90] = 0;
    CHECK(lstrcpyW(wbuf, wlong) == wbuf && lstrlenW(wbuf) == 90);
    CHECK(lstrcpynW(wbuf, L"WXYZ", 3) == wbuf && wcscmp(wbuf, L"WX") == 0);

    /* RtlGetCurrentProcessorNumber, RtlFlsGetValue2 (preserves LastError) */
    ULONG cpu = pRtlGetCurrentProcessorNumber();
    CHECK(cpu < 4096);
    DWORD fls = FlsAlloc(NULL);
    CHECK(fls != FLS_OUT_OF_INDEXES);
    CHECK(FlsSetValue(fls, (void *)(uintptr_t)0x1406BEEF));
    SetLastError(0x13572468);
    CHECK(pRtlFlsGetValue2(fls) == (void *)(uintptr_t)0x1406BEEF);
    CHECK(GetLastError() == 0x13572468);
    FlsFree(fls);

    /* SRW lock conversions */
    SRWLOCK srw = SRWLOCK_INIT;
    AcquireSRWLockExclusive(&srw);
    pRtlConvertExclToShared(&srw);
    CHECK(pRtlTryConvertSharedToExcl(&srw) == TRUE);
    pRtlConvertExclToShared(&srw);
    AcquireSRWLockShared(&srw); /* 2 shared holders */
    CHECK(pRtlTryConvertSharedToExcl(&srw) == FALSE); /* released 1 shared holder */
    ReleaseSRWLockShared(&srw); /* release remaining shared holder */
    CHECK(TryAcquireSRWLockExclusive(&srw));
    ReleaseSRWLockExclusive(&srw);

    /* RtlTryAcquirePebLock */
    CHECK(pRtlTryAcquirePebLock() == TRUE);
    CHECK(pRtlTryAcquirePebLock() == TRUE); /* recursive */
    pRtlReleasePebLock();
    pRtlReleasePebLock();

    /* RtlSetLastWin32ErrorAndNtStatusFromNtStatus */
    ULONG dos = pRtlSetLastErrFromNt((LONG)0xC0000022L /* STATUS_ACCESS_DENIED */);
    CHECK(dos == ERROR_ACCESS_DENIED && GetLastError() == ERROR_ACCESS_DENIED && pRtlGetLastNtStatus() == (LONG)0xC0000022L);
}

/* ---- 2. CRT 0-XMM ---- */
static void test_crt(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(crt != NULL && ntdll != NULL);

    int (__cdecl *p_tolower)(int) = (int (__cdecl *)(int))GetProcAddress(crt, "tolower");
    int (__cdecl *p_toupper)(int) = (int (__cdecl *)(int))GetProcAddress(crt, "toupper");
    int (__cdecl *p_nt_toupper)(int) = (int (__cdecl *)(int))GetProcAddress(ntdll, "toupper");
    int (__cdecl *p_memcpy_s)(void *, size_t, const void *, size_t) =
        (int (__cdecl *)(void *, size_t, const void *, size_t))GetProcAddress(crt, "memcpy_s");
    int (__cdecl *p_memmove_s)(void *, size_t, const void *, size_t) =
        (int (__cdecl *)(void *, size_t, const void *, size_t))GetProcAddress(crt, "memmove_s");
    int (__cdecl *p_strcpy_s)(char *, size_t, const char *) =
        (int (__cdecl *)(char *, size_t, const char *))GetProcAddress(crt, "strcpy_s");
    int (__cdecl *p_wcscpy_s)(WCHAR *, size_t, const WCHAR *) =
        (int (__cdecl *)(WCHAR *, size_t, const WCHAR *))GetProcAddress(crt, "wcscpy_s");
    int (__cdecl *p_strcat_s)(char *, size_t, const char *) =
        (int (__cdecl *)(char *, size_t, const char *))GetProcAddress(crt, "strcat_s");
    int (__cdecl *p_strncpy_s)(char *, size_t, const char *, size_t) =
        (int (__cdecl *)(char *, size_t, const char *, size_t))GetProcAddress(crt, "strncpy_s");
    int (__cdecl *p_wmemcpy_s)(WCHAR *, size_t, const WCHAR *, size_t) =
        (int (__cdecl *)(WCHAR *, size_t, const WCHAR *, size_t))GetProcAddress(crt, "wmemcpy_s");
    int (__cdecl *p_wmemmove_s)(WCHAR *, size_t, const WCHAR *, size_t) =
        (int (__cdecl *)(WCHAR *, size_t, const WCHAR *, size_t))GetProcAddress(crt, "wmemmove_s");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    void *(__cdecl *p_set_ip)(void *) =
        (void *(__cdecl *)(void *))GetProcAddress(ucrt ? ucrt : crt, "_set_invalid_parameter_handler");
    void (__cdecl *p_lock_file)(void *) = (void (__cdecl *)(void *))GetProcAddress(crt, "_lock_file");
    void (__cdecl *p_unlock_file)(void *) = (void (__cdecl *)(void *))GetProcAddress(crt, "_unlock_file");
    void *(__cdecl *p_tmpfile)(void) = (void *(__cdecl *)(void))GetProcAddress(crt, "tmpfile");
    int (__cdecl *p_fclose)(void *) = (int (__cdecl *)(void *))GetProcAddress(crt, "fclose");

    CHECK(p_tolower && p_toupper && p_nt_toupper && p_memcpy_s && p_memmove_s &&
          p_strcpy_s && p_wcscpy_s && p_strcat_s && p_strncpy_s);

    CHECK(p_tolower('Z') == 'z' && p_tolower('a') == 'a' && p_tolower(-1) == -1);
    CHECK(p_toupper('a') == 'A' && p_toupper('Z') == 'Z' && p_toupper(-1) == -1);
    CHECK(p_nt_toupper('m') == 'M' && p_nt_toupper('1') == '1');

    void *old_ip = p_set_ip ? p_set_ip((void *)test_ip_handler) : NULL;
    if (p_set_ip) {                                          /* the handler is there: ucrtbase.dll calls it */
        int (__cdecl *u_strcpy_s)(char *, size_t, const char *) = (void *)GetProcAddress(GetModuleHandleA("ucrtbase.dll"), "strcpy_s");
        char d[4];
        g_ip_hits = 0;
        CHECK(u_strcpy_s && u_strcpy_s(NULL, 4, "a") == EINVAL && u_strcpy_s(d, 4, "a") == 0 && g_ip_hits == 1);
    }
    g_ip_hits = 0;

    char dst[160], src[160];
    for (int i = 0; i < 150; i++) src[i] = (char)('A' + (i % 26));
    src[150] = 0;
    CHECK(p_memcpy_s(dst, sizeof dst, src, 12) == 0 && memcmp(dst, src, 12) == 0);
    CHECK(p_memcpy_s(dst, sizeof dst, src, 150) == 0 && memcmp(dst, src, 150) == 0);
    CHECK(p_memmove_s(dst + 4, sizeof dst - 4, dst, 40) == 0 && memcmp(dst + 4, src, 40) == 0);
    /* Invalid-param cases */
    memset(dst, 0x5A, 16);
    CHECK(p_memcpy_s(dst, 8, src, 16) == ERANGE && dst[0] == 0 && dst[7] == 0);
    CHECK(p_memcpy_s(NULL, 8, src, 4) == EINVAL);
    CHECK(p_memmove_s(dst, 4, src, 8) == ERANGE);

    CHECK(p_strcpy_s(dst, 16, "hello") == 0 && strcmp(dst, "hello") == 0);
    CHECK(p_strcat_s(dst, 16, "_world") == 0 && strcmp(dst, "hello_world") == 0);
    CHECK(p_strcpy_s(dst, 4, "toolong") == ERANGE && dst[0] == 0);
    CHECK(p_strncpy_s(dst, 4, "abcdef", (size_t)-1) == 80 /* STRUNCATE */ && strcmp(dst, "abc") == 0);

    WCHAR wdst[64], wsrc[64];
    for (int i = 0; i < 50; i++) wsrc[i] = (WCHAR)(L'a' + (i % 26));
    wsrc[50] = 0;
    CHECK(p_wcscpy_s(wdst, 64, wsrc) == 0 && wcscmp(wdst, wsrc) == 0);
    CHECK(p_wcscpy_s(wdst, 4, L"abcdef") == ERANGE && wdst[0] == 0);
    if (p_wmemcpy_s) {
        CHECK(p_wmemcpy_s(wdst, 64, wsrc, 10) == 0 && memcmp(wdst, wsrc, 20) == 0);
        CHECK(p_wmemcpy_s(wdst, 64, wsrc, 50) == 0 && memcmp(wdst, wsrc, 100) == 0);
        CHECK(p_wmemcpy_s(wdst, 4, wsrc, 10) == ERANGE && wdst[0] == 0);
    }
    if (p_wmemmove_s) {
        CHECK(p_wmemmove_s(wdst + 2, 62, wdst, 10) == 0);
        CHECK(p_wmemmove_s(wdst, 4, wsrc, 10) == ERANGE);
    }
    CHECK(g_ip_hits == 0);   /* msvcrt.dll never calls the handler set in ucrtbase.dll (sweep324 p3.memcpy_s short and dNULL, p3.memmove_s, strcpy_s, wcscpy_s short) */
    if (p_set_ip) p_set_ip(old_ip);

    if (p_lock_file && p_unlock_file && p_tmpfile && p_fclose) {
        void *f = p_tmpfile();
        if (f) {
            p_lock_file(f);
            p_unlock_file(f);
            p_fclose(f);
        }
    }
}

/* ---- 3. Winsock events ---- */
static void test_wsa_events(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    WSAEVENT ev1 = WSACreateEvent(), ev2 = WSACreateEvent();
    CHECK(ev1 != WSA_INVALID_EVENT && ev2 != WSA_INVALID_EVENT);
    WSAEVENT evs[2] = { ev1, ev2 };
    CHECK(WSAWaitForMultipleEvents(2, evs, FALSE, 0, FALSE) == WSA_WAIT_TIMEOUT);
    CHECK(WSASetEvent(ev2));
    CHECK(WSAWaitForMultipleEvents(2, evs, FALSE, 0, FALSE) == WSA_WAIT_EVENT_0 + 1);
    CHECK(WSAWaitForMultipleEvents(2, evs, TRUE, 0, FALSE) == WSA_WAIT_TIMEOUT);
    CHECK(WSASetEvent(ev1));
    CHECK(WSAWaitForMultipleEvents(2, evs, TRUE, 0, FALSE) == WSA_WAIT_EVENT_0);
    CHECK(WSAResetEvent(ev1));
    CHECK(WSAWaitForMultipleEvents(1, &ev1, FALSE, 0, FALSE) == WSA_WAIT_TIMEOUT);
    CHECK(WSACloseEvent(ev1) && WSACloseEvent(ev2));
    WSACleanup();
}

/* ---- 4. DirectInput GetDeviceData ---- */
static const GUID IID_IDirectInput8W_ = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID GUID_SysKeyboard_ = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID GUID_Key_ = { 0x55728220, 0xD33C, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
typedef struct { const GUID *pguid; DWORD dwOfs, dwType, dwFlags; } DIOBJECTDATAFORMAT_;
typedef struct { DWORD dwSize, dwObjSize, dwFlags, dwDataSize, dwNumObjs; DIOBJECTDATAFORMAT_ *rgodf; } DIDATAFORMAT_;
typedef struct { DWORD dwSize, dwHeaderSize, dwObj, dwHow; } DIPROPHEADER_;
typedef struct { DIPROPHEADER_ diph; DWORD dwData; } DIPROPDWORD_;
typedef struct { DWORD dwOfs, dwData, dwTimeStamp, dwSequence; UINT_PTR uAppData; } DIDEVICEOBJECTDATA_;

typedef struct IDI8W IDI8W;
typedef struct IDIDev8W IDIDev8W;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDI8W *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IDI8W *);
    ULONG (WINAPI *Release)(IDI8W *);
    HRESULT (WINAPI *CreateDevice)(IDI8W *, const GUID *, IDIDev8W **, IUnknown *);
} IDI8WVtbl;
struct IDI8W { IDI8WVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDIDev8W *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IDIDev8W *);
    ULONG (WINAPI *Release)(IDIDev8W *);
    void *s3, *s4, *s5;
    HRESULT (WINAPI *SetProperty)(IDIDev8W *, const GUID *, const DIPROPHEADER_ *);
    HRESULT (WINAPI *Acquire)(IDIDev8W *);
    HRESULT (WINAPI *Unacquire)(IDIDev8W *);
    HRESULT (WINAPI *GetDeviceState)(IDIDev8W *, DWORD, void *);
    HRESULT (WINAPI *GetDeviceData)(IDIDev8W *, DWORD, DIDEVICEOBJECTDATA_ *, DWORD *, DWORD);
    HRESULT (WINAPI *SetDataFormat)(IDIDev8W *, const DIDATAFORMAT_ *);
    void *s12;
    HRESULT (WINAPI *SetCooperativeLevel)(IDIDev8W *, HWND, DWORD);
} IDIDev8WVtbl;
struct IDIDev8W { IDIDev8WVtbl *lpVtbl; };

static void test_dinput(void)
{
    HMODULE di = LoadLibraryA("dinput8.dll");
    CHECK(di != NULL);
    if (!di) return;
    HRESULT (WINAPI *pCreate)(HINSTANCE, DWORD, const GUID *, void **, IUnknown *) =
        (HRESULT (WINAPI *)(HINSTANCE, DWORD, const GUID *, void **, IUnknown *))GetProcAddress(di, "DirectInput8Create");
    CHECK(pCreate != NULL);
    IDI8W *d = NULL;
    CHECK(SUCCEEDED(pCreate(GetModuleHandleA(NULL), 0x0800, &IID_IDirectInput8W_, (void **)&d, NULL)) && d);
    IDIDev8W *kbd = NULL;
    CHECK(SUCCEEDED(d->lpVtbl->CreateDevice(d, &GUID_SysKeyboard_, &kbd, NULL)) && kbd);
    if (kbd) {
        DIOBJECTDATAFORMAT_ odf[256];
        for (DWORD i = 0; i < 256; i++) {
            odf[i].pguid = &GUID_Key_;
            odf[i].dwOfs = i;
            odf[i].dwType = 0x80000004u | (i << 8); /* DIDFT_OPTIONAL | DIDFT_BUTTON | DIDFT_MAKEINSTANCE(i) */
            odf[i].dwFlags = 0;
        }
        DIDATAFORMAT_ df = { sizeof(DIDATAFORMAT_), sizeof(DIOBJECTDATAFORMAT_), 2 /* DIDF_RELAXIS */, 256, 256, odf };
        CHECK(SUCCEEDED(kbd->lpVtbl->SetDataFormat(kbd, &df)));
        CHECK(SUCCEEDED(kbd->lpVtbl->SetCooperativeLevel(kbd, NULL, 0x08 | 0x02 /* BACKGROUND | NONEXCLUSIVE */)));

        /* Unbuffered returns DIERR_NOTBUFFERED */
        CHECK(SUCCEEDED(kbd->lpVtbl->Acquire(kbd)));
        DIDEVICEOBJECTDATA_ buf[8];
        DWORD cnt = 8;
        CHECK(kbd->lpVtbl->GetDeviceData(kbd, sizeof(DIDEVICEOBJECTDATA_), buf, &cnt, 0) == (HRESULT)0x80040207L);
        CHECK(SUCCEEDED(kbd->lpVtbl->Unacquire(kbd)));

        /* Buffered empty-queue 0-XMM fast path + validation */
        DIPROPDWORD_ dp = { { sizeof(DIPROPDWORD_), sizeof(DIPROPHEADER_), 0, 0 }, 16 };
        CHECK(SUCCEEDED(kbd->lpVtbl->SetProperty(kbd, (const GUID *)(uintptr_t)1 /* DIPROP_BUFFERSIZE */, &dp.diph)));
        CHECK(SUCCEEDED(kbd->lpVtbl->Acquire(kbd)));
        for (int i = 0; i < 100; i++) {
            cnt = 8;
            CHECK(kbd->lpVtbl->GetDeviceData(kbd, sizeof(DIDEVICEOBJECTDATA_), buf, &cnt, 0) == S_OK && cnt == 0);
        }
        CHECK(kbd->lpVtbl->GetDeviceData(kbd, sizeof(DIDEVICEOBJECTDATA_), buf, NULL, 0) == E_INVALIDARG);
        cnt = 8;
        CHECK(kbd->lpVtbl->GetDeviceData(kbd, 12, buf, &cnt, 0) == E_INVALIDARG);
        CHECK(kbd->lpVtbl->GetDeviceData(kbd, sizeof(DIDEVICEOBJECTDATA_), buf, &cnt, 0xFF) == E_INVALIDARG);
        CHECK(SUCCEEDED(kbd->lpVtbl->Unacquire(kbd)));
        kbd->lpVtbl->Release(kbd);
    }
    if (d) d->lpVtbl->Release(d);
    FreeLibrary(di);
}

/* ---- 5. WASAPI Audio volume/mute + session churn ---- */
static const GUID CLSID_MMDeviceEnumerator_ = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
static const GUID IID_IMMDeviceEnumerator_  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
static const GUID IID_IAudioSessionManager2_ = { 0x77AA99A0, 0x1BD6, 0x484F, { 0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F } };
static const GUID IID_ISimpleAudioVolume_ = { 0x87CE5498, 0x68D6, 0x44E5, { 0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8 } };
static const GUID IID_IAudioClient_ = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 } };
static const GUID IID_IAudioRenderClient_ = { 0xF294ACFC, 0x3146, 0x4483, { 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2 } };

typedef struct IMMDevEnum IMMDevEnum;
typedef struct IMMDev IMMDev;
typedef struct IASMgr2 IASMgr2;
typedef struct ISimpleVol ISimpleVol;
typedef struct IAudCli IAudCli;
typedef struct IAudRen IAudRen;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMMDevEnum *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IMMDevEnum *);
    ULONG (WINAPI *Release)(IMMDevEnum *);
    void *EnumAudioEndpoints;
    HRESULT (WINAPI *GetDefaultAudioEndpoint)(IMMDevEnum *, int, int, IMMDev **);
} IMMDevEnumVtbl;
struct IMMDevEnum { IMMDevEnumVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMMDev *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IMMDev *);
    ULONG (WINAPI *Release)(IMMDev *);
    HRESULT (WINAPI *Activate)(IMMDev *, const GUID *, DWORD, void *, void **);
} IMMDevVtbl;
struct IMMDev { IMMDevVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IASMgr2 *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IASMgr2 *);
    ULONG (WINAPI *Release)(IASMgr2 *);
    HRESULT (WINAPI *GetAudioSessionControl)(IASMgr2 *, const GUID *, DWORD, void **);
    HRESULT (WINAPI *GetSimpleAudioVolume)(IASMgr2 *, const GUID *, DWORD, ISimpleVol **);
    HRESULT (WINAPI *GetSessionEnumerator)(IASMgr2 *, void **);
} IASMgr2Vtbl;
struct IASMgr2 { IASMgr2Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISimpleVol *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(ISimpleVol *);
    ULONG (WINAPI *Release)(ISimpleVol *);
    HRESULT (WINAPI *SetMasterVolume)(ISimpleVol *, float, const GUID *);
    HRESULT (WINAPI *GetMasterVolume)(ISimpleVol *, float *);
    HRESULT (WINAPI *SetMute)(ISimpleVol *, BOOL, const GUID *);
    HRESULT (WINAPI *GetMute)(ISimpleVol *, BOOL *);
} ISimpleVolVtbl;
struct ISimpleVol { ISimpleVolVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAudCli *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IAudCli *);
    ULONG (WINAPI *Release)(IAudCli *);
    HRESULT (WINAPI *Initialize)(IAudCli *, int, DWORD, LONGLONG, LONGLONG, const void *, const GUID *);
    HRESULT (WINAPI *GetBufferSize)(IAudCli *, UINT32 *);
    void *s5, *s6, *s7;
    HRESULT (WINAPI *GetMixFormat)(IAudCli *, void **);
    void *s9;
    HRESULT (WINAPI *Start)(IAudCli *);
    HRESULT (WINAPI *Stop)(IAudCli *);
    void *s12, *s13;
    HRESULT (WINAPI *GetService)(IAudCli *, const GUID *, void **);
} IAudCliVtbl;
struct IAudCli { IAudCliVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAudRen *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IAudRen *);
    ULONG (WINAPI *Release)(IAudRen *);
    HRESULT (WINAPI *GetBuffer)(IAudRen *, UINT32, BYTE **);
    HRESULT (WINAPI *ReleaseBuffer)(IAudRen *, UINT32, DWORD);
} IAudRenVtbl;
struct IAudRen { IAudRenVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, int *);
} ISessEnumVtbl;
typedef struct { ISessEnumVtbl *lpVtbl; } ISessEnum;

static void test_audio(void)
{
    IMMDevEnum *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator_, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator_, (void **)&en);
    CHECK(SUCCEEDED(hr) && en);
    if (!en) return;
    IMMDev *dev = NULL;
    hr = en->lpVtbl->GetDefaultAudioEndpoint(en, 0 /* eRender */, 0 /* eConsole */, &dev);
    CHECK(SUCCEEDED(hr) && dev);
    if (dev) {
        IASMgr2 *mgr = NULL;
        CHECK(SUCCEEDED(dev->lpVtbl->Activate(dev, &IID_IAudioSessionManager2_, CLSCTX_ALL, NULL, (void **)&mgr)) && mgr);
        if (mgr) {
            /* Set default session volume, then churn 320 unique GUID sessions to exercise LRU cap */
            ISimpleVol *defv = NULL;
            CHECK(SUCCEEDED(mgr->lpVtbl->GetSimpleAudioVolume(mgr, NULL, 0, &defv)) && defv);
            if (defv) {
                CHECK(SUCCEEDED(defv->lpVtbl->SetMasterVolume(defv, 0.5f, NULL)));
                CHECK(SUCCEEDED(defv->lpVtbl->SetMute(defv, TRUE, NULL)));
                BOOL m = FALSE; float fv = 0.0f;
                CHECK(SUCCEEDED(defv->lpVtbl->GetMasterVolume(defv, &fv)) && fv > 0.49f && fv < 0.51f);
                CHECK(SUCCEEDED(defv->lpVtbl->GetMute(defv, &m)) && m == TRUE);
                CHECK(SUCCEEDED(defv->lpVtbl->SetMute(defv, FALSE, NULL)));
            }
            for (int i = 0; i < 320; i++) {
                GUID g = { 0x14060000u + (DWORD)i, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0, 0, 0, (BYTE)(i & 0xFF) } };
                ISimpleVol *sv = NULL;
                CHECK(SUCCEEDED(mgr->lpVtbl->GetSimpleAudioVolume(mgr, &g, 0, &sv)) && sv);
                if (sv) {
                    sv->lpVtbl->SetMasterVolume(sv, 0.25f, NULL);
                    sv->lpVtbl->Release(sv);
                }
            }
            ISessEnum *se = NULL;
            if (SUCCEEDED(mgr->lpVtbl->GetSessionEnumerator(mgr, (void **)&se)) && se) {
                int cnt = 0;
                CHECK(SUCCEEDED(se->lpVtbl->GetCount(se, &cnt)) && cnt <= 260);
                se->lpVtbl->Release(se);
            }
            if (defv) {
                float fv = 0.0f;
                CHECK(SUCCEEDED(defv->lpVtbl->GetMasterVolume(defv, &fv)) && fv > 0.49f && fv < 0.51f);
                defv->lpVtbl->Release(defv);
            }
            mgr->lpVtbl->Release(mgr);
        }
        /* Render buffer + apply_volume fast path */
        IAudCli *cli = NULL;
        if (SUCCEEDED(dev->lpVtbl->Activate(dev, &IID_IAudioClient_, CLSCTX_ALL, NULL, (void **)&cli)) && cli) {
            void *wfx = NULL;
            if (SUCCEEDED(cli->lpVtbl->GetMixFormat(cli, &wfx)) && wfx) {
                if (SUCCEEDED(cli->lpVtbl->Initialize(cli, 0 /* SHARED */, 0, 200000, 0, wfx, NULL))) {
                    IAudRen *ren = NULL;
                    ISimpleVol *sv = NULL;
                    UINT32 bsz = 0;
                    CHECK(SUCCEEDED(cli->lpVtbl->GetBufferSize(cli, &bsz)) && bsz > 0);
                    CHECK(SUCCEEDED(cli->lpVtbl->GetService(cli, &IID_IAudioRenderClient_, (void **)&ren)) && ren);
                    CHECK(SUCCEEDED(cli->lpVtbl->GetService(cli, &IID_ISimpleAudioVolume_, (void **)&sv)) && sv);
                    if (ren && sv) {
                        BYTE *buf = NULL;
                        UINT32 n = bsz > 64 ? 64 : bsz;
                        sv->lpVtbl->SetMasterVolume(sv, 0.5f, NULL);
                        if (SUCCEEDED(ren->lpVtbl->GetBuffer(ren, n, &buf)) && buf) {
                            memset(buf, 0, n * 4);
                            CHECK(SUCCEEDED(ren->lpVtbl->ReleaseBuffer(ren, n, 0)));
                        }
                        sv->lpVtbl->SetMute(sv, TRUE, NULL);
                        if (SUCCEEDED(ren->lpVtbl->GetBuffer(ren, n, &buf)) && buf) {
                            CHECK(SUCCEEDED(ren->lpVtbl->ReleaseBuffer(ren, n, 0)));
                        }
                        sv->lpVtbl->SetMute(sv, FALSE, NULL);
                    }
                    if (sv) sv->lpVtbl->Release(sv);
                    if (ren) ren->lpVtbl->Release(ren);
                }
                CoTaskMemFree(wfx);
            }
            cli->lpVtbl->Release(cli);
        }
        dev->lpVtbl->Release(dev);
    }
    en->lpVtbl->Release(en);
}

/* ---- 6. Concurrent multi-doc MSXML + cross-doc importNode/transformNode ---- */
static const GUID CLSID_FTDOM60_ = { 0x88d96a06, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID IID_IXMLDOMDocument3_ = { 0x2933BF96, 0x7B36, 0x11D2, { 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60 } };

typedef struct IXmlNode IXmlNode;
typedef struct IXmlDoc3 IXmlDoc3;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlNode *, const GUID *, void **); /* 0 */
    ULONG (WINAPI *AddRef)(IXmlNode *);                                   /* 1 */
    ULONG (WINAPI *Release)(IXmlNode *);                                  /* 2 */
    void *s3, *s4, *s5, *s6;                                              /* IDispatch 3..6 */
    void *s7, *s8, *s9, *s10, *s11, *s12, *s13, *s14, *s15, *s16, *s17, *s18, *s19;
    HRESULT (WINAPI *removeChild)(IXmlNode *, IXmlNode *, IXmlNode **);   /* 20 */
    HRESULT (WINAPI *appendChild)(IXmlNode *, IXmlNode *, IXmlNode **);   /* 21 */
    void *s22, *s23;
    HRESULT (WINAPI *cloneNode)(IXmlNode *, VARIANT_BOOL, IXmlNode **);   /* 24 */
    void *s25, *s26, *s27, *s28, *s29;
    HRESULT (WINAPI *get_nodeTypedValue)(IXmlNode *, VARIANT *);          /* 30 */
    void *s31, *s32, *s33, *s34;
    HRESULT (WINAPI *transformNode)(IXmlNode *, IXmlNode *, BSTR *);      /* 35 */
    void *s36;
    HRESULT (WINAPI *selectSingleNode)(IXmlNode *, BSTR, IXmlNode **);    /* 37 */
    void *s38, *s39, *s40, *s41, *s42;                                    /* 38..42 */
} IXmlNodeVtbl;
struct IXmlNode { IXmlNodeVtbl *lpVtbl; };

typedef struct {
    IXmlNodeVtbl base;                                                    /* 0..42 */
    void *s43, *s44;                                                      /* doctype, implementation */
    HRESULT (WINAPI *get_documentElement)(IXmlDoc3 *, IXmlNode **);       /* 45 */
    void *s46;
    HRESULT (WINAPI *createElement)(IXmlDoc3 *, BSTR, IXmlNode **);       /* 47 */
    void *s48, *s49, *s50, *s51, *s52, *s53, *s54, *s55, *s56, *s57, *s58, *s59, *s60, *s61, *s62, *s63, *s64;
    HRESULT (WINAPI *loadXML)(IXmlDoc3 *, BSTR, VARIANT_BOOL *);          /* 65 */
    void *s66, *s67, *s68, *s69, *s70, *s71, *s72, *s73, *s74, *s75;      /* 66..75 */
    void *s76, *s77, *s78, *s79, *s80, *s81;                              /* IXMLDOMDocument2 76..81 */
    HRESULT (WINAPI *validateNode)(IXmlDoc3 *, IXmlNode *, IUnknown **);  /* 82 */
    HRESULT (WINAPI *importNode)(IXmlDoc3 *, IXmlNode *, VARIANT_BOOL, IXmlNode **); /* 83 */
} IXmlDoc3Vtbl;
struct IXmlDoc3 { IXmlDoc3Vtbl *lpVtbl; };

static DWORD WINAPI msxml_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int iter = 0; iter < 40; iter++) {
        IXmlDoc3 *doc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_FTDOM60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument3_, (void **)&doc);
        if (FAILED(hr) || !doc) { InterlockedIncrement((volatile LONG *)&g_fails); break; }
        BSTR xml = SysAllocString(L"<root xmlns:dt='urn:schemas-microsoft-com:datatypes'><h dt:dt='bin.hex'>deadBEEF01</h><v>42</v></root>");
        VARIANT_BOOL ok = VARIANT_FALSE;
        hr = doc->lpVtbl->loadXML(doc, xml, &ok);
        SysFreeString(xml);
        if (FAILED(hr) || ok != VARIANT_TRUE) InterlockedIncrement((volatile LONG *)&g_fails);
        BSTR xp = SysAllocString(L"/root/h");
        IXmlNode *hn = NULL;
        hr = doc->lpVtbl->base.selectSingleNode((IXmlNode *)doc, xp, &hn);
        SysFreeString(xp);
        if (hr == S_OK && hn) {
            VARIANT v; VariantInit(&v);
            if (SUCCEEDED(hn->lpVtbl->get_nodeTypedValue(hn, &v)) && v.vt == (VT_ARRAY | VT_UI1) && v.parray) {
                BYTE *p = NULL;
                if (SUCCEEDED(SafeArrayAccessData(v.parray, (void **)&p)) && p) {
                    if (p[0] != 0xDE || p[1] != 0xAD || p[2] != 0xBE || p[3] != 0xEF || p[4] != 0x01)
                        InterlockedIncrement((volatile LONG *)&g_fails);
                    SafeArrayUnaccessData(v.parray);
                }
            } else {
                InterlockedIncrement((volatile LONG *)&g_fails);
            }
            VariantClear(&v);
            IXmlNode *cl = NULL;
            if (SUCCEEDED(hn->lpVtbl->cloneNode(hn, VARIANT_TRUE, &cl)) && cl) cl->lpVtbl->Release(cl);
            hn->lpVtbl->Release(hn);
        } else {
            InterlockedIncrement((volatile LONG *)&g_fails);
        }
        doc->lpVtbl->base.Release((IXmlNode *)doc);
    }
    (void)id;
    CoUninitialize();
    return 0;
}

struct xdoc_pair { IXmlDoc3 *a, *b; IXmlDoc3 *xsl; };
static DWORD WINAPI msxml_cross_worker(void *arg)
{
    struct xdoc_pair *p = (struct xdoc_pair *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 40; i++) {
        IXmlNode *root_a = NULL, *root_b = NULL;
        p->a->lpVtbl->get_documentElement(p->a, &root_a);
        if (p->b->lpVtbl->get_documentElement(p->b, &root_b) == S_OK && root_b) {
            IXmlNode *imp = NULL;
            if (SUCCEEDED(p->a->lpVtbl->importNode(p->a, root_b, VARIANT_TRUE, &imp)) && imp)
                imp->lpVtbl->Release(imp);
            /* Cross-doc removeChild & validateNode must acquire DocMultiLock cleanly against concurrent mutations on p->b */
            IXmlNode *rem = NULL;
            if (root_a) {
                HRESULT rhr = root_a->lpVtbl->removeChild(root_a, root_b, &rem);
                if (rhr != E_INVALIDARG || rem != NULL) InterlockedIncrement((volatile LONG *)&g_fails);
            }
            IUnknown *perr = NULL;
            HRESULT vhr = p->a->lpVtbl->validateNode(p->a, root_b, &perr);
            if (vhr != E_FAIL) InterlockedIncrement((volatile LONG *)&g_fails);
            if (perr) perr->lpVtbl->Release(perr);
            root_b->lpVtbl->Release(root_b);
        }
        /* Mutate p->a's DOM concurrently while peer calls cross-doc removeChild/validateNode on p->a's root */
        if (root_a) {
            BSTR tag = SysAllocString(L"n");
            IXmlNode *el = NULL;
            if (SUCCEEDED(p->a->lpVtbl->createElement(p->a, tag, &el)) && el) {
                IXmlNode *app = NULL, *rm = NULL;
                if (SUCCEEDED(root_a->lpVtbl->appendChild(root_a, el, &app)) && app) {
                    app->lpVtbl->Release(app);
                    if (SUCCEEDED(root_a->lpVtbl->removeChild(root_a, el, &rm)) && rm)
                        rm->lpVtbl->Release(rm);
                }
                el->lpVtbl->Release(el);
            }
            SysFreeString(tag);
            root_a->lpVtbl->Release(root_a);
        }
        BSTR out = NULL;
        if (SUCCEEDED(p->a->lpVtbl->base.transformNode((IXmlNode *)p->a, (IXmlNode *)p->xsl, &out)) && out)
            SysFreeString(out);
    }
    CoUninitialize();
    return 0;
}

static DWORD WINAPI msxml_xslt_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IXmlDoc3 *doc = NULL, *xsl = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_FTDOM60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument3_, (void **)&doc)) &&
        SUCCEEDED(CoCreateInstance(&CLSID_FTDOM60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument3_, (void **)&xsl)) &&
        doc && xsl) {
        WCHAR xml_buf[128], expect_buf[64];
        swprintf(xml_buf, 128, L"<r><v>thr_%d</v></r>", id);
        swprintf(expect_buf, 64, L"thr_%d", id);
        BSTR bx = SysAllocString(xml_buf);
        BSTR bs = SysAllocString(L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'><xsl:template match='/'><o><xsl:value-of select='//v'/></o></xsl:template></xsl:stylesheet>");
        VARIANT_BOOL ok1 = VARIANT_FALSE, ok2 = VARIANT_FALSE;
        if (SUCCEEDED(doc->lpVtbl->loadXML(doc, bx, &ok1)) && ok1 == VARIANT_TRUE &&
            SUCCEEDED(xsl->lpVtbl->loadXML(xsl, bs, &ok2)) && ok2 == VARIANT_TRUE) {
            for (int i = 0; i < 40; i++) {
                BSTR out = NULL;
                HRESULT hr = doc->lpVtbl->base.transformNode((IXmlNode *)doc, (IXmlNode *)xsl, &out);
                if (FAILED(hr) || !out || !wcsstr(out, expect_buf))
                    InterlockedIncrement((volatile LONG *)&g_fails);
                if (out) SysFreeString(out);
            }
        } else {
            InterlockedIncrement((volatile LONG *)&g_fails);
        }
        SysFreeString(bx); SysFreeString(bs);
    } else {
        InterlockedIncrement((volatile LONG *)&g_fails);
    }
    if (doc) doc->lpVtbl->base.Release((IXmlNode *)doc);
    if (xsl) xsl->lpVtbl->base.Release((IXmlNode *)xsl);
    CoUninitialize();
    return 0;
}

static void test_msxml(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, msxml_worker, (void *)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    /* Opposite-order cross-document importNode + transformNode (verifies deadlock-free dual lock) */
    IXmlDoc3 *d1 = NULL, *d2 = NULL, *xsl = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_FTDOM60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument3_, (void **)&d1)));
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_FTDOM60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument3_, (void **)&d2)));
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_FTDOM60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument3_, (void **)&xsl)));
    if (d1 && d2 && xsl) {
        VARIANT_BOOL ok = VARIANT_FALSE;
        BSTR x1 = SysAllocString(L"<a id='1'><c>hello</c></a>");
        BSTR x2 = SysAllocString(L"<b id='2'><c>world</c></b>");
        BSTR xs = SysAllocString(L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'><xsl:template match='/'><r><xsl:value-of select='//c'/></r></xsl:template></xsl:stylesheet>");
        CHECK(SUCCEEDED(d1->lpVtbl->loadXML(d1, x1, &ok)) && ok == VARIANT_TRUE);
        CHECK(SUCCEEDED(d2->lpVtbl->loadXML(d2, x2, &ok)) && ok == VARIANT_TRUE);
        CHECK(SUCCEEDED(xsl->lpVtbl->loadXML(xsl, xs, &ok)) && ok == VARIANT_TRUE);
        SysFreeString(x1); SysFreeString(x2); SysFreeString(xs);
        struct xdoc_pair p1 = { d1, d2, xsl }, p2 = { d2, d1, xsl };
        HANDLE cth[2];
        cth[0] = CreateThread(NULL, 0, msxml_cross_worker, &p1, 0, NULL);
        cth[1] = CreateThread(NULL, 0, msxml_cross_worker, &p2, 0, NULL);
        CHECK(WaitForMultipleObjects(2, cth, TRUE, 30000) == WAIT_OBJECT_0);
        CloseHandle(cth[0]); CloseHandle(cth[1]);
    }
    if (d1) d1->lpVtbl->base.Release((IXmlNode *)d1);
    if (d2) d2->lpVtbl->base.Release((IXmlNode *)d2);
    if (xsl) xsl->lpVtbl->base.Release((IXmlNode *)xsl);

    /* Concurrent XSLT transforms on separate Documents (pins xslt_load pthread_once + __thread xslt_run) */
    HANDLE xth[4];
    for (int i = 0; i < 4; i++) xth[i] = CreateThread(NULL, 0, msxml_xslt_worker, (void *)(intptr_t)i, 0, NULL);
    CHECK(WaitForMultipleObjects(4, xth, TRUE, 30000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(xth[i]);

    /* Churn >256 Document lifetimes (pins no tt_mutex_region table leak on dynamic Document::mu) */
    for (int i = 0; i < 300; i++) {
        IXmlDoc3 *d = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_FTDOM60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument3_, (void **)&d);
        if (FAILED(hr) || !d) { CHECK(0); break; }
        d->lpVtbl->base.Release((IXmlNode *)d);
    }
}

/* ---- 7. Concurrent NCrypt / Crypt32 / CertGetCertificateChain ---- */
typedef ULONG_PTR NCRYPT_HANDLE_;
static DWORD WINAPI crypto_worker(void *arg)
{
    (void)arg;
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    LONG (WINAPI *pOpen)(NCRYPT_HANDLE_ *, LPCWSTR, DWORD) =
        nc ? (LONG (WINAPI *)(NCRYPT_HANDLE_ *, LPCWSTR, DWORD))GetProcAddress(nc, "NCryptOpenStorageProvider") : NULL;
    LONG (WINAPI *pCreateKey)(NCRYPT_HANDLE_, NCRYPT_HANDLE_ *, LPCWSTR, LPCWSTR, DWORD, DWORD) =
        nc ? (LONG (WINAPI *)(NCRYPT_HANDLE_, NCRYPT_HANDLE_ *, LPCWSTR, LPCWSTR, DWORD, DWORD))GetProcAddress(nc, "NCryptCreatePersistedKey") : NULL;
    LONG (WINAPI *pFree)(NCRYPT_HANDLE_) =
        nc ? (LONG (WINAPI *)(NCRYPT_HANDLE_))GetProcAddress(nc, "NCryptFreeObject") : NULL;
    for (int i = 0; i < 30; i++) {
        if (pOpen && pCreateKey && pFree) {
            NCRYPT_HANDLE_ prov = 0, key = 0;
            if (pOpen(&prov, L"Microsoft Software Key Storage Provider", 0) == 0 && prov) {
                if (pCreateKey(prov, &key, L"RSA", NULL, 0, 0) == 0 && key) pFree(key);
                pFree(prov);
            } else {
                InterlockedIncrement((volatile LONG *)&g_fails);
            }
        }
        HCERTSTORE st = CertOpenSystemStoreW(0, L"Root");
        if (st) {
            PCCERT_CONTEXT cc = CertEnumCertificatesInStore(st, NULL);
            if (cc) {
                CERT_CHAIN_PARA cp = { 0 };
                cp.cbSize = sizeof cp;
                PCCERT_CHAIN_CONTEXT ch = NULL;
                if (CertGetCertificateChain(NULL, cc, NULL, NULL, &cp, 0, NULL, &ch) && ch) {
                    PCCERT_CHAIN_CONTEXT dup = CertDuplicateCertificateChain(ch);
                    CertFreeCertificateChain(dup);
                    CertFreeCertificateChain(ch);
                }
                CertFreeCertificateContext(cc);
            }
            CertCloseStore(st, 0);
        } else {
            InterlockedIncrement((volatile LONG *)&g_fails);
        }
    }
    return 0;
}

static void test_crypto(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, crypto_worker, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 30000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
}

/* ---- 8. WinINet cache commits/retrieve + HTTP cookies + url_pct ---- */
static DWORD WINAPI wininet_cache_worker(void *arg)
{
    int tid = (int)(intptr_t)arg;
    FILETIME ft0 = { 0 };
    for (int i = 0; i < 24; i++) {
        WCHAR url[128], fname[MAX_PATH] = { 0 };
        swprintf(url, 128, L"http://w1406c.test/t%d_i%d", tid, i);
        if (!CreateUrlCacheEntryW(url, 8, L"txt", fname, 0)) {
            InterlockedIncrement((volatile LONG *)&g_fails); continue;
        }
        HANDLE fh = CreateFileW(fname, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(fh, "w1406ok!", 8, &wr, NULL);
            CloseHandle(fh);
        }
        if (!CommitUrlCacheEntryW(url, fname, ft0, ft0, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL))
            InterlockedIncrement((volatile LONG *)&g_fails);
        if ((i & 1) == 0) {
            if (!DeleteUrlCacheEntryW(url))
                InterlockedIncrement((volatile LONG *)&g_fails);
        }
    }
    return 0;
}

static int verify_wininet_cache_reload(void)
{
    int errs = 0;
    BYTE buf[4096];
    for (int t = 0; t < 4; t++) {
        for (int i = 0; i < 24; i++) {
            WCHAR url[128];
            swprintf(url, 128, L"http://w1406c.test/t%d_i%d", t, i);
            DWORD cb = sizeof buf;
            BOOL ok = GetUrlCacheEntryInfoW(url, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb);
            if (i & 1) {
                if (!ok) { fprintf(stderr, "reload missing t%d_i%d err=%lu\n", t, i, (unsigned long)GetLastError()); errs++; }
            } else {
                if (ok) { fprintf(stderr, "reload resurrected deleted t%d_i%d\n", t, i); errs++; }
            }
        }
    }
    return errs ? 1 : 0;
}

static DWORD WINAPI cookie_resync_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 40; i++) {
        if ((id & 1) == 0) {
            InternetSetCookieExA("http://cookie1406.example.com/race", "rc", "1; HttpOnly", INTERNET_COOKIE_HTTPONLY, 0);
            InternetSetCookieExA("http://cookie1406.example.com/race", "rc", "0; EXPIRES=Thu, 01 Jan 1970 00:00:01 GMT; HttpOnly", INTERNET_COOKIE_HTTPONLY, 0);
        } else {
            DWORD st = InternetSetCookieExA("http://cookie1406.example.com/race", "rc", "plain", 0, 0);
            if (st != 1 && st != 5) InterlockedIncrement((volatile LONG *)&g_fails);
        }
    }
    return 0;
}

static void test_wininet_http(void)
{
    /* URL crack/create exercising url_pct.h */
    WCHAR path[128] = { 0 }, host[64] = { 0 };
    URL_COMPONENTSW uc = { 0 };
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = host; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 128;
    CHECK(InternetCrackUrlW(L"https://example.com/a%20b%2Fc", 0, ICU_DECODE, &uc));
    CHECK(wcscmp(host, L"example.com") == 0 && wcscmp(path, L"/a b/c") == 0);

    URL_COMPONENTSW cu = { 0 };
    cu.dwStructSize = sizeof cu;
    cu.lpszScheme = L"https";
    cu.lpszHostName = L"example.com";
    cu.nPort = 443;
    cu.lpszUrlPath = L"/sp ace#frag";
    WCHAR out_url[128] = { 0 };
    DWORD out_len = 128;
    CHECK(InternetCreateUrlW(&cu, ICU_ESCAPE, out_url, &out_len));
    CHECK(wcscmp(out_url, L"https://example.com/sp%20ace%23frag") == 0);

    /* WinINet cache: 160 commits (exercises TTID delta + compaction at 128) + off-lock stat retrieve */
    FILETIME ft0 = { 0 };
    for (int i = 0; i < 160; i++) {
        WCHAR url[128], fname[MAX_PATH] = { 0 };
        swprintf(url, 128, L"http://w1406.test/item_%d", i);
        CHECK(CreateUrlCacheEntryW(url, 8, L"txt", fname, 0));
        HANDLE fh = CreateFileW(fname, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(fh, "w1406ok!", 8, &wr, NULL);
            CloseHandle(fh);
        }
        CHECK(CommitUrlCacheEntryW(url, fname, ft0, ft0, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL));
    }
    BYTE info_buf[4096];
    DWORD info_cb = sizeof info_buf;
    CHECK(RetrieveUrlCacheEntryFileW(L"http://w1406.test/item_159", (LPINTERNET_CACHE_ENTRY_INFOW)info_buf, &info_cb, 0));
    CHECK(UnlockUrlCacheEntryFileW(L"http://w1406.test/item_159", 0));
    for (int i = 0; i < 160; i++) {
        WCHAR url[128];
        swprintf(url, 128, L"http://w1406.test/item_%d", i);
        DeleteUrlCacheEntryW(url);
    }

    /* Concurrent CommitUrlCacheEntry + DeleteUrlCacheEntry + fresh-process index.dat reload (pins out-of-order TTID/TTIC flush) */
    {
        HANDLE cth[4];
        for (int t = 0; t < 4; t++) cth[t] = CreateThread(NULL, 0, wininet_cache_worker, (void *)(intptr_t)t, 0, NULL);
        CHECK(WaitForMultipleObjects(4, cth, TRUE, 30000) == WAIT_OBJECT_0);
        for (int t = 0; t < 4; t++) CloseHandle(cth[t]);

        char exe[MAX_PATH] = { 0 }, cmd[MAX_PATH + 64];
        GetModuleFileNameA(NULL, exe, sizeof exe);
        snprintf(cmd, sizeof cmd, "\"%s\" --verify-wininet-cache", exe);
        STARTUPINFOA si = { 0 }; si.cb = sizeof si;
        PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0);
            DWORD rc = 99;
            GetExitCodeProcess(pi.hProcess, &rc);
            CHECK(rc == 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        for (int t = 0; t < 4; t++)
            for (int i = 1; i < 24; i += 2) {
                WCHAR url[128];
                swprintf(url, 128, L"http://w1406c.test/t%d_i%d", t, i);
                DeleteUrlCacheEntryW(url);
            }
    }

    /* HTTP cookies: 200 cookies + HttpOnly protection, uppercase EXPIRES/MAX-AGE & non-HttpOnly overwrite via httponly_ok */
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "secret", "val; HttpOnly", INTERNET_COOKIE_HTTPONLY, 0) == 1 /* COOKIE_STATE_ACCEPT */);
    SetLastError(0);
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "secret", "hack", 0, 0) == 5 /* COOKIE_STATE_REJECT */ &&
          GetLastError() == 4317 /* ERROR_INVALID_OPERATION */);
    /* Uppercase EXPIRES= deletes HttpOnly cookie -> subsequent non-HttpOnly write must succeed */
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_exp", "v1; HttpOnly", INTERNET_COOKIE_HTTPONLY, 0) == 1);
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_exp", "x", 0, 0) == 5);
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_exp", "; EXPIRES=Thu, 01 Jan 1970 00:00:01 GMT; HttpOnly", INTERNET_COOKIE_HTTPONLY, 0) == 1);
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_exp", "plain1", 0, 0) == 1);
    /* Uppercase MAX-AGE=0 deletes HttpOnly cookie -> subsequent non-HttpOnly write must succeed */
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_max", "v2; HttpOnly", INTERNET_COOKIE_HTTPONLY, 0) == 1);
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_max", "x", 0, 0) == 5);
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_max", "; MAX-AGE=0; HttpOnly", INTERNET_COOKIE_HTTPONLY, 0) == 1);
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_max", "plain2", 0, 0) == 1);
    /* Overwriting HttpOnly cookie with non-HttpOnly value via INTERNET_COOKIE_HTTPONLY clears HttpOnly flag */
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_ow", "v3; HttpOnly", INTERNET_COOKIE_HTTPONLY, 0) == 1);
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_ow", "x", 0, 0) == 5);
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_ow", "nowplain", INTERNET_COOKIE_HTTPONLY, 0) == 1);
    CHECK(InternetSetCookieExA("http://cookie1406.example.com/app", "sec_ow", "plain3", 0, 0) == 1);
    /* Concurrent HttpOnly set/expire + non-HttpOnly probe (single-lock jar_mu resync) */
    {
        HANDLE rth[4];
        for (int i = 0; i < 4; i++) rth[i] = CreateThread(NULL, 0, cookie_resync_worker, (void *)(intptr_t)i, 0, NULL);
        CHECK(WaitForMultipleObjects(4, rth, TRUE, 30000) == WAIT_OBJECT_0);
        for (int i = 0; i < 4; i++) CloseHandle(rth[i]);
    }
    for (int i = 0; i < 200; i++) {
        char url[64], name[32], val[32];
        snprintf(url, sizeof url, "http://dom%d.com/app", i / 20);
        snprintf(name, sizeof name, "c%d", i);
        snprintf(val, sizeof val, "v%d", i);
        CHECK(InternetSetCookieExA(url, name, val, 0, 0) == 1);
    }
    char cbuf[8192] = { 0 };
    DWORD clen = sizeof cbuf;
    CHECK(InternetGetCookieExA("http://dom9.com/app", NULL, cbuf, &clen, 0, NULL));
    CHECK(strstr(cbuf, "c199=v199") != NULL && strstr(cbuf, "secret=") == NULL);
}

/* ---- 9. ScriptDispatchObj tombstone compaction (JScript) ---- */
static const GUID CLSID_JScript_ = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID IID_IActiveScript_ = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID IID_IActiveScriptParse_ = {
#if defined(__x86_64__)
    0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 }
#else
    0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 }
#endif
};
static const GUID IID_IActiveScriptSite_ = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };

typedef struct IScriptSite IScriptSite;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptSite *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IScriptSite *);
    ULONG (WINAPI *Release)(IScriptSite *);
    HRESULT (WINAPI *GetLCID)(IScriptSite *, LCID *);
    HRESULT (WINAPI *GetItemInfo)(IScriptSite *, LPCOLESTR, DWORD, IUnknown **, ITypeInfo **);
    HRESULT (WINAPI *GetDocVersionString)(IScriptSite *, BSTR *);
    HRESULT (WINAPI *OnScriptTerminate)(IScriptSite *, const VARIANT *, const EXCEPINFO *);
    HRESULT (WINAPI *OnStateChange)(IScriptSite *, DWORD);
    HRESULT (WINAPI *OnScriptError)(IScriptSite *, IUnknown *);
    HRESULT (WINAPI *OnEnterScript)(IScriptSite *);
    HRESULT (WINAPI *OnLeaveScript)(IScriptSite *);
} IScriptSiteVtbl;
struct IScriptSite { IScriptSiteVtbl *lpVtbl; };

static HRESULT WINAPI site_qi(IScriptSite *s, const GUID *riid, void **out) {
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IActiveScriptSite_)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI site_ar(IScriptSite *s) { (void)s; return 1; }
static HRESULT WINAPI site_lcid(IScriptSite *s, LCID *p) { (void)s; *p = 0x0409; return S_OK; }
static HRESULT WINAPI site_item(IScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)s;(void)n;(void)m;(void)u;(void)t; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI site_ver(IScriptSite *s, BSTR *b) { (void)s; *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI site_term(IScriptSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s;(void)v;(void)e; return S_OK; }
static HRESULT WINAPI site_state(IScriptSite *s, DWORD st) { (void)s;(void)st; return S_OK; }
static HRESULT WINAPI site_err(IScriptSite *s, IUnknown *e) { (void)s;(void)e; return S_OK; }
static HRESULT WINAPI site_ent(IScriptSite *s) { (void)s; return S_OK; }
static IScriptSiteVtbl g_site_vtbl = { site_qi, site_ar, site_ar, site_lcid, site_item, site_ver, site_term, site_state, site_err, site_ent, site_ent };
static IScriptSite g_site = { &g_site_vtbl };

typedef struct IActScr IActScr;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActScr *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IActScr *);
    ULONG (WINAPI *Release)(IActScr *);
    HRESULT (WINAPI *SetScriptSite)(IActScr *, IScriptSite *);
    void *s4;
    HRESULT (WINAPI *SetScriptState)(IActScr *, DWORD);
    void *s6;
    HRESULT (WINAPI *Close)(IActScr *);
} IActScrVtbl;
struct IActScr { IActScrVtbl *lpVtbl; };

typedef struct IActParse IActParse;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActParse *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IActParse *);
    ULONG (WINAPI *Release)(IActParse *);
    HRESULT (WINAPI *InitNew)(IActParse *);
    void *s4;
    HRESULT (WINAPI *ParseScriptText)(IActParse *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActParseVtbl;
struct IActParse { IActParseVtbl *lpVtbl; };

static void test_script_props(void)
{
    IActScr *as = NULL;
    if (FAILED(CoCreateInstance(&CLSID_JScript_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_, (void **)&as)) || !as) {
        CHECK(0);
        return;
    }
    IActParse *ap = NULL;
    CHECK(SUCCEEDED(as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_, (void **)&ap)) && ap);
    if (ap) {
        CHECK(SUCCEEDED(ap->lpVtbl->InitNew(ap)));
        CHECK(SUCCEEDED(as->lpVtbl->SetScriptSite(as, &g_site)));
        CHECK(SUCCEEDED(as->lpVtbl->SetScriptState(as, 2 /* SCRIPTSTATE_CONNECTED */)));
        VARIANT res; VariantInit(&res);
        EXCEPINFO ei = { 0 };
        LPCOLESTR code =
            L"(function(){ var o = {}; "
            L"for (var k = 0; k < 20; k++) o['keep_' + k] = k * 3; "
            L"for (var i = 0; i < 250; i++) { o['tmp_' + i] = i; delete o['tmp_' + i]; } "
            L"var sum = 0, cnt = 0; for (var p in o) { sum += o[p]; cnt++; } "
            L"return cnt * 10000 + sum; })()";
        CHECK(SUCCEEDED(ap->lpVtbl->ParseScriptText(ap, code, NULL, NULL, NULL, 0, 0, 0x20 /* SCRIPTTEXT_ISEXPRESSION */, &res, &ei)));
        /* cnt = 20, sum = 3 * (19*20/2) = 570 -> 200570 */
        CHECK(res.vt == VT_I4 && res.lVal == 200570);
        VariantClear(&res);
        ap->lpVtbl->Release(ap);
    }
    as->lpVtbl->Close(as);
    as->lpVtbl->Release(as);
}

/* ---- 10. USP10 SSA_TAB ---- */
static void test_usp10_tabs(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL);
    WCHAR txt[256];
    int pos = 0;
    for (int i = 0; i < 40; i++) {
        txt[pos++] = L'A';
        txt[pos++] = L'\t';
    }
    txt[pos++] = L'Z';
    txt[pos] = 0;

    int stops[3] = { 40, 100, 200 };
    SCRIPT_TABDEF td = { 3, 1, stops, 0 };
    SCRIPT_STRING_ANALYSIS ssa = NULL;
    HRESULT hr = ScriptStringAnalyse(hdc, txt, pos, pos * 2 + 16, -1, SSA_GLYPHS | SSA_TAB, 0, NULL, NULL, NULL, &td, NULL, &ssa);
    CHECK(SUCCEEDED(hr) && ssa != NULL);
    if (ssa) {
        const SIZE *sz = ScriptString_pSize(ssa);
        CHECK(sz != NULL && sz->cx > 200);
        CHECK(SUCCEEDED(ScriptStringFree(&ssa)));
    }
    /* Default tab stops too */
    ssa = NULL;
    hr = ScriptStringAnalyse(hdc, txt, pos, pos * 2 + 16, -1, SSA_GLYPHS | SSA_TAB, 0, NULL, NULL, NULL, NULL, NULL, &ssa);
    CHECK(SUCCEEDED(hr) && ssa != NULL);
    if (ssa) {
        const SIZE *sz = ScriptString_pSize(ssa);
        CHECK(sz != NULL && sz->cx > 100);
        CHECK(SUCCEEDED(ScriptStringFree(&ssa)));
    }
    DeleteDC(hdc);
}

/* ---- 11. Concurrent OLE32 GIT lookups ---- */
static const GUID CLSID_StdGlobalInterfaceTable_ = { 0x00000323, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IGlobalInterfaceTable_ = { 0x00000146, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
typedef struct IGIT IGIT;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IGIT *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IGIT *);
    ULONG (WINAPI *Release)(IGIT *);
    HRESULT (WINAPI *RegisterInterfaceInGlobal)(IGIT *, IUnknown *, const GUID *, DWORD *);
    HRESULT (WINAPI *RevokeInterfaceFromGlobal)(IGIT *, DWORD);
    HRESULT (WINAPI *GetInterfaceFromGlobal)(IGIT *, DWORD, const GUID *, void **);
} IGITVtbl;
struct IGIT { IGITVtbl *lpVtbl; };

struct git_arg { IGIT *git; DWORD cookie; };
static DWORD WINAPI git_worker(void *p)
{
    struct git_arg *a = (struct git_arg *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 150; i++) {
        IUnknown *u = NULL;
        if (SUCCEEDED(a->git->lpVtbl->GetInterfaceFromGlobal(a->git, a->cookie, &IID_IUnknown, (void **)&u)) && u)
            u->lpVtbl->Release(u);
        else
            InterlockedIncrement((volatile LONG *)&g_fails);
    }
    CoUninitialize();
    return 0;
}

static void test_ole32_git(void)
{
    IGIT *git = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_StdGlobalInterfaceTable_, NULL, CLSCTX_INPROC_SERVER, &IID_IGlobalInterfaceTable_, (void **)&git)) && git);
    if (!git) return;
    IUnknown *obj = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_FTDOM60_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&obj)) && obj);
    if (obj) {
        DWORD cookie = 0;
        CHECK(SUCCEEDED(git->lpVtbl->RegisterInterfaceInGlobal(git, obj, &IID_IUnknown, &cookie)) && cookie != 0);
        struct git_arg arg = { git, cookie };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, git_worker, &arg, 0, NULL);
        CHECK(WaitForMultipleObjects(4, th, TRUE, 30000) == WAIT_OBJECT_0);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CHECK(SUCCEEDED(git->lpVtbl->RevokeInterfaceFromGlobal(git, cookie)));
        IUnknown *u = NULL;
        CHECK(FAILED(git->lpVtbl->GetInterfaceFromGlobal(git, cookie, &IID_IUnknown, (void **)&u)));
        obj->lpVtbl->Release(obj);
    }
    git->lpVtbl->Release(git);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--verify-wininet-cache") == 0)
        return verify_wininet_cache_reload();
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    test_k32_ntdll();
    test_crt();
    test_wsa_events();
    test_dinput();
    test_audio();
    test_msxml();
    test_crypto();
    test_wininet_http();
    test_script_props();
    test_usp10_tabs();
    test_ole32_git();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "WAVE_1406_H4_K32_CRT_NET FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1406_H4_K32_CRT_NET OK\n");
    return 0;
}

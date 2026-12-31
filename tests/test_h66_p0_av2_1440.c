/*
 * Focused dual-arch regression test for Hunt 66 P0/P1 findings (H66-AV-01/02/03/LIM-01)
 * across 9 core files:
 *   1. ntdll.cpp      : RtlFormatCurrentUserKeyPath, NtSetInformationProcess TOCTOU & cls=41 rollback,
 *                       NtQueryInformationThread(ThreadDescriptorTableEntry on i386)
 *   2. ole32_ext.cpp  : CreateDataCache (bad pointers + aggregated Release() rollback)
 *   3. mfplat.cpp     : MFCreateMediaEvent, MFCreateEventQueue, PropVariantTo* >512-char strings
 *   4. misc.cpp       : CommandLineToArgvW (bad cl/argc, empty-line dynamic path, rollback)
 *   5. avifil32.cpp   : DllGetClassObject, AVIFileOpenW, CreateEditableStream
 *   6. shell32_pidl.cpp: SHELL32_SHLogILFromFSIL
 *   7. combase_ext.cpp: WindowsPreallocateStringBuffer
 *   8. d2d1_svg.cpp   : GetFactory/GetParent/GetFirstChild/GetLastChild/GetPreviousChild/GetNextChild/
 *                       GetElement/GetRoot/FindElementById/GetDocument/CreatePaint/SetTextValue/slot/InsertChildBefore
 *   9. shlwapi_com.cpp: SHPropertyBag_ReadLONG/DWORD/SHORT/POINTL/POINTS/RECTL & SHSimulateDrop post-callback faults
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleidl.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <wincodec.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])

typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_;

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static void init_bad_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc bad pages");
}

typedef struct {
    void *page;
    DWORD prot_a;
    DWORD prot_b;
    volatile LONG stop;
} FlipProtArg;

static DWORD WINAPI flip_prot_fn(void *arg)
{
    FlipProtArg *fa = (FlipProtArg *)arg;
    DWORD oldp = 0;
    int i = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        VirtualProtect(fa->page, 4096, (i++ & 1) ? fa->prot_a : fa->prot_b, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

typedef struct {
    volatile LONG *ptr;
    LONG val_a;
    LONG val_b;
    volatile LONG stop;
} FlipValArg;

static DWORD WINAPI flip_val_fn(void *arg)
{
    FlipValArg *fa = (FlipValArg *)arg;
    int i = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        InterlockedExchange(fa->ptr, (i++ & 1) ? fa->val_a : fa->val_b);
    }
    return 0;
}

/* ---- 1. ntdll.cpp ---- */

static void test_ntdll(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll)");
    if (!nt) return;

    typedef NTSTATUS (WINAPI *pRtlFmtCUKP)(US_ *);
    typedef void     (WINAPI *pRtlFreeUS)(US_ *);
    typedef NTSTATUS (WINAPI *pNtSetInfoProc)(HANDLE, ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *pNtQueryInfoThread)(HANDLE, ULONG, void *, ULONG, ULONG *);

    pRtlFmtCUKP fnFmt = (pRtlFmtCUKP)(void *)GetProcAddress(nt, "RtlFormatCurrentUserKeyPath");
    pRtlFreeUS  fnFree = (pRtlFreeUS)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    pNtSetInfoProc fnSetP = (pNtSetInfoProc)(void *)GetProcAddress(nt, "NtSetInformationProcess");
    pNtQueryInfoThread fnQThr = (pNtQueryInfoThread)(void *)GetProcAddress(nt, "NtQueryInformationThread");

    CHECK(fnFmt != NULL && fnFree != NULL && fnSetP != NULL, "ntdll exports present");
    if (fnFmt && fnFree) {
        CHECK(fnFmt(NULL) == (NTSTATUS)0xC000000D, "RtlFormatCurrentUserKeyPath(NULL)");
        CHECK(fnFmt((US_ *)g_ro_page) == (NTSTATUS)0xC0000005, "RtlFormatCurrentUserKeyPath(RO)");
        CHECK(fnFmt((US_ *)g_na_page) == (NTSTATUS)0xC0000005, "RtlFormatCurrentUserKeyPath(NA)");

        US_ us = { 0, 0, NULL };
        NTSTATUS st = fnFmt(&us);
        CHECK(st == 0 && us.Buffer != NULL && us.Length > 0 && wcsncmp(us.Buffer, L"\\REGISTRY\\USER\\", 15) == 0,
              "RtlFormatCurrentUserKeyPath(valid) st=0x%08lX", (unsigned long)st);
        if (st == 0) fnFree(&us);

        /* Concurrent PAGE_READWRITE/PAGE_READONLY flip */
        void *rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (rw) {
            FlipProtArg fa = { rw, PAGE_READWRITE, PAGE_READONLY, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_prot_fn, &fa, 0, NULL);
            int ok_cnt = 0, av_cnt = 0;
            for (int i = 0; i < 400; i++) {
                st = fnFmt((US_ *)rw);
                if (st == 0) {
                    ok_cnt++;
                    DWORD oldp = 0;
                    VirtualProtect(rw, 4096, PAGE_READWRITE, &oldp);
                    fnFree((US_ *)rw);
                } else if (st == (NTSTATUS)0xC0000005) {
                    av_cnt++;
                }
            }
            InterlockedExchange(&fa.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(ok_cnt + av_cnt == 400, "RtlFormatCurrentUserKeyPath flip ok=%d av=%d", ok_cnt, av_cnt);
            VirtualFree(rw, 0, MEM_RELEASE);
        }
    }

    if (fnSetP) {
        HANDLE self = (HANDLE)(LONG_PTR)-1;

        /* cls=5 (ProcessBasePriority): bad ptr, range validation, valid, TOCTOU mutation */
        CHECK(fnSetP(self, 5, g_na_page, 4) == (NTSTATUS)0xC0000005, "NtSetInfoProc(5, NA)");
        LONG bp = 0;
        CHECK(fnSetP(self, 5, &bp, 4) == (NTSTATUS)0xC000000D, "NtSetInfoProc(5, 0)");
        bp = 32;
        CHECK(fnSetP(self, 5, &bp, 4) == (NTSTATUS)0xC000000D, "NtSetInfoProc(5, 32)");
        bp = 8;
        CHECK(fnSetP(self, 5, &bp, 4) == 0, "NtSetInfoProc(5, 8)");

        volatile LONG race_v = 8;
        FlipValArg fva = { &race_v, 8, 99, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_val_fn, &fva, 0, NULL);
        int bad_st = 0;
        for (int i = 0; i < 1000; i++) {
            NTSTATUS st = fnSetP(self, 5, (void *)&race_v, 4);
            if (st != 0 && st != (NTSTATUS)0xC000000D) bad_st++;
        }
        InterlockedExchange(&fva.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(bad_st == 0, "NtSetInfoProc(5) TOCTOU unexpected status=%d", bad_st);

        /* cls=39 (ProcessPagePriority) */
        CHECK(fnSetP(self, 39, g_na_page, 4) == (NTSTATUS)0xC0000005, "NtSetInfoProc(39, NA)");
        ULONG pp = 0;
        CHECK(fnSetP(self, 39, &pp, 4) == (NTSTATUS)0xC000000D, "NtSetInfoProc(39, 0)");
        pp = 6;
        CHECK(fnSetP(self, 39, &pp, 4) == (NTSTATUS)0xC000000D, "NtSetInfoProc(39, 6)");
        pp = 5;
        CHECK(fnSetP(self, 39, &pp, 4) == 0, "NtSetInfoProc(39, 5)");

        /* cls=21 (ProcessAffinityMask) */
        CHECK(fnSetP(self, 21, g_na_page, sizeof(ULONG_PTR)) == (NTSTATUS)0xC0000005, "NtSetInfoProc(21, NA)");
        ULONG_PTR mask = 1;
        CHECK(fnSetP(self, 21, &mask, sizeof(mask)) == 0, "NtSetInfoProc(21, 1)");

        /* cls=12,31,52,77,97 NA probe */
        CHECK(fnSetP(self, 12, g_na_page, 4) == (NTSTATUS)0xC0000005, "NtSetInfoProc(12, NA)");
        CHECK(fnSetP(self, 31, g_na_page, 4) == (NTSTATUS)0xC0000005, "NtSetInfoProc(31, NA)");
        CHECK(fnSetP(self, 52, g_na_page, 8) == (NTSTATUS)0xC0000005, "NtSetInfoProc(52, NA)");
        CHECK(fnSetP(self, 77, g_na_page, 12) == (NTSTATUS)0xC0000005, "NtSetInfoProc(77, NA)");
        CHECK(fnSetP(self, 97, g_na_page, 8) == (NTSTATUS)0xC0000005, "NtSetInfoProc(97, NA)");

        /* cls=41 (ProcessThreadStackAllocation): RO fail, valid + MEM_RELEASE, concurrent flip */
        typedef struct { SIZE_T ReserveSize; SIZE_T ZeroBits; void *StackBase; } PSAI_;
        CHECK(fnSetP(self, 41, g_ro_page, sizeof(PSAI_)) == (NTSTATUS)0xC0000005, "NtSetInfoProc(41, RO)");
        PSAI_ ai = { 65536, 0, NULL };
        NTSTATUS st41 = fnSetP(self, 41, &ai, sizeof(ai));
        CHECK(st41 == 0 && ai.StackBase != NULL, "NtSetInfoProc(41, valid) st=0x%08lX base=%p", (unsigned long)st41, ai.StackBase);
        if (st41 == 0 && ai.StackBase) VirtualFree(ai.StackBase, 0, MEM_RELEASE);

        void *rw41 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (rw41) {
            PSAI_ *pai = (PSAI_ *)rw41;
            pai->ReserveSize = 65536;
            pai->ZeroBits = 0;
            pai->StackBase = NULL;
            FlipProtArg fa = { rw41, PAGE_READWRITE, PAGE_READONLY, 0 };
            HANDLE th41 = CreateThread(NULL, 0, flip_prot_fn, &fa, 0, NULL);
            int ok41 = 0, av41 = 0;
            for (int i = 0; i < 300; i++) {
                st41 = fnSetP(self, 41, rw41, sizeof(PSAI_));
                if (st41 == 0) {
                    ok41++;
                    void *sb = pai->StackBase;
                    if (sb) VirtualFree(sb, 0, MEM_RELEASE);
                } else if (st41 == (NTSTATUS)0xC0000005) {
                    av41++;
                }
            }
            InterlockedExchange(&fa.stop, 1);
            if (th41) { WaitForSingleObject(th41, 5000); CloseHandle(th41); }
            CHECK(ok41 + av41 == 300, "NtSetInfoProc(41) flip ok=%d av=%d", ok41, av41);
            VirtualFree(rw41, 0, MEM_RELEASE);
        }
    }

#if !defined(__x86_64__)
    if (fnQThr) {
        ULONG rl = 0;
        CHECK(fnQThr((HANDLE)(LONG_PTR)-2, 6, g_ro_page, 12, &rl) == (NTSTATUS)0xC0000005, "NtQueryInfoThread(6, RO)");
        CHECK(fnQThr((HANDLE)(LONG_PTR)-2, 6, g_na_page, 12, &rl) == (NTSTATUS)0xC0000005, "NtQueryInfoThread(6, NA)");
        struct { ULONG sel; BYTE entry[8]; } tdi;
        memset(&tdi, 0, sizeof tdi);
        tdi.sel = 0x3Bu;
        NTSTATUS qst = fnQThr((HANDLE)(LONG_PTR)-2, 6, &tdi, 12, &rl);
        CHECK(qst == 0 && rl == 8, "NtQueryInfoThread(6, 0x3B) st=0x%08lX rl=%lu", (unsigned long)qst, (unsigned long)rl);
    }
#else
    (void)fnQThr;
#endif
}

/* ---- 2. ole32_ext.cpp (CreateDataCache) ---- */

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyOuter;

static HRESULT WINAPI dummy_qi(IUnknown *this_, REFIID riid, void **ppv)
{
    (void)this_; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *this_)
{
    return (ULONG)InterlockedIncrement(&((DummyOuter *)this_)->refs);
}
static ULONG WINAPI dummy_release(IUnknown *this_)
{
    return (ULONG)InterlockedDecrement(&((DummyOuter *)this_)->refs);
}
static IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static void test_ole32_datacache(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibraryA(ole32)");
    if (!ole) return;
    typedef HRESULT (WINAPI *pCreateDataCache)(IUnknown *, const GUID *, const GUID *, void **);
    pCreateDataCache fn = (pCreateDataCache)(void *)GetProcAddress(ole, "CreateDataCache");
    CHECK(fn != NULL, "CreateDataCache export");
    if (!fn) return;

    void *obj = (void *)(ULONG_PTR)0xdeadbeef;
    CHECK(fn(NULL, NULL, &IID_IUnknown, NULL) == E_INVALIDARG, "CreateDataCache(NULL out)");
    CHECK(fn(NULL, NULL, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "CreateDataCache(RO out)");
    CHECK(fn(NULL, NULL, &IID_IUnknown, (void **)g_na_page) == E_POINTER, "CreateDataCache(NA out)");
    CHECK(fn(NULL, NULL, (const GUID *)g_na_page, &obj) == E_INVALIDARG && obj == NULL, "CreateDataCache(NA iid)");
    obj = (void *)(ULONG_PTR)0xdeadbeef;
    CHECK(fn(NULL, (const GUID *)g_na_page, &IID_IUnknown, &obj) == E_INVALIDARG && obj == NULL, "CreateDataCache(NA clsid)");

    obj = NULL;
    HRESULT hr = fn(NULL, NULL, &IID_IUnknown, &obj);
    CHECK(hr == S_OK && obj != NULL, "CreateDataCache(valid) hr=0x%08lX", (unsigned long)hr);
    if (hr == S_OK && obj) IUnknown_Release((IUnknown *)obj);

    /* Aggregated CreateDataCache */
    DummyOuter outer = { &g_dummy_vtbl, 1 };
    CHECK(fn((IUnknown *)&outer, NULL, &IID_IUnknown, (void **)g_ro_page) == E_POINTER && outer.refs == 1,
          "CreateDataCache(outer, RO out) refs=%ld", outer.refs);
    obj = NULL;
    hr = fn((IUnknown *)&outer, NULL, &IID_IUnknown, &obj);
    CHECK(hr == S_OK && obj != NULL && outer.refs == 1, "CreateDataCache(outer, valid) hr=0x%08lX refs=%ld", (unsigned long)hr, outer.refs);
    if (hr == S_OK && obj) {
        ULONG r = IUnknown_Release((IUnknown *)obj);
        CHECK(r == 0 && outer.refs == 1, "CreateDataCache(outer) inner release r=%lu outer.refs=%ld", (unsigned long)r, outer.refs);
    }
}

/* ---- 3. mfplat.cpp (MFCreateMediaEvent, MFCreateEventQueue, PropVariantTo* >512 chars) ---- */

static void test_mfplat(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "LoadLibraryA(mfplat)");
    if (mf) {
        typedef HRESULT (WINAPI *pMFCreateMediaEvent)(DWORD, const GUID *, HRESULT, const void *, void **);
        typedef HRESULT (WINAPI *pMFCreateEventQueue)(void **);
        pMFCreateMediaEvent fnEv = (pMFCreateMediaEvent)(void *)GetProcAddress(mf, "MFCreateMediaEvent");
        pMFCreateEventQueue fnQ  = (pMFCreateEventQueue)(void *)GetProcAddress(mf, "MFCreateEventQueue");
        CHECK(fnEv != NULL && fnQ != NULL, "mfplat event exports");
        if (fnEv) {
            void *ev = NULL;
            CHECK(fnEv(1, NULL, S_OK, NULL, NULL) == E_INVALIDARG, "MFCreateMediaEvent(NULL out)");
            CHECK(fnEv(1, NULL, S_OK, NULL, (void **)g_ro_page) == E_POINTER, "MFCreateMediaEvent(RO out)");
            CHECK(fnEv(1, NULL, S_OK, NULL, (void **)g_na_page) == E_POINTER, "MFCreateMediaEvent(NA out)");
            CHECK(fnEv(1, (const GUID *)g_na_page, S_OK, NULL, &ev) == E_POINTER && ev == NULL, "MFCreateMediaEvent(NA ext)");
            CHECK(fnEv(1, NULL, S_OK, g_na_page, &ev) == E_POINTER && ev == NULL, "MFCreateMediaEvent(NA value)");
            HRESULT hr = fnEv(1, NULL, S_OK, NULL, &ev);
            CHECK(hr == S_OK && ev != NULL, "MFCreateMediaEvent(valid) hr=0x%08lX", (unsigned long)hr);
            if (hr == S_OK && ev) IUnknown_Release((IUnknown *)ev);
        }
        if (fnQ) {
            void *q = NULL;
            CHECK(fnQ(NULL) == E_INVALIDARG, "MFCreateEventQueue(NULL)");
            CHECK(fnQ((void **)g_ro_page) == E_POINTER, "MFCreateEventQueue(RO)");
            CHECK(fnQ((void **)g_na_page) == E_POINTER, "MFCreateEventQueue(NA)");
            HRESULT hr = fnQ(&q);
            CHECK(hr == S_OK && q != NULL, "MFCreateEventQueue(valid) hr=0x%08lX", (unsigned long)hr);
            if (hr == S_OK && q) IUnknown_Release((IUnknown *)q);
        }
    }

    HMODULE ps = LoadLibraryA("propsys.dll");
    CHECK(ps != NULL, "LoadLibraryA(propsys)");
    if (ps) {
        typedef HRESULT (WINAPI *pPVToI64)(const PROPVARIANT *, LONGLONG *);
        typedef HRESULT (WINAPI *pPVToU64)(const PROPVARIANT *, ULONGLONG *);
        typedef HRESULT (WINAPI *pPVToDbl)(const PROPVARIANT *, double *);
        typedef HRESULT (WINAPI *pPVToBool)(const PROPVARIANT *, BOOL *);
        pPVToI64  fnI64  = (pPVToI64)(void *)GetProcAddress(ps, "PropVariantToInt64");
        pPVToU64  fnU64  = (pPVToU64)(void *)GetProcAddress(ps, "PropVariantToUInt64");
        pPVToDbl  fnDbl  = (pPVToDbl)(void *)GetProcAddress(ps, "PropVariantToDouble");
        pPVToBool fnBool = (pPVToBool)(void *)GetProcAddress(ps, "PropVariantToBoolean");
        CHECK(fnI64 && fnU64 && fnDbl && fnBool, "propsys PropVariantTo* exports");
        if (fnI64 && fnU64 && fnDbl && fnBool) {
            /* >512-char numeric and boolean strings (removed artificial 512-char cap) */
            WCHAR wlong[700];
            for (int i = 0; i < 600; i++) wlong[i] = L'0';
            wlong[600] = L'4'; wlong[601] = L'2'; wlong[602] = 0;

            PROPVARIANT pv;
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_LPWSTR;
            pv.pwszVal = wlong;

            LONGLONG i64 = 0;
            ULONGLONG u64 = 0;
            double dbl = 0.0;
            BOOL b = FALSE;
            CHECK(fnI64(&pv, &i64) == S_OK && i64 == 42, "PropVariantToInt64(>512w) = %lld", (long long)i64);
            CHECK(fnU64(&pv, &u64) == S_OK && u64 == 42, "PropVariantToUInt64(>512w) = %llu", (unsigned long long)u64);
            CHECK(fnDbl(&pv, &dbl) == S_OK && dbl == 42.0, "PropVariantToDouble(>512w) = %f", dbl);
            CHECK(fnBool(&pv, &b) == S_OK && b == TRUE, "PropVariantToBoolean(>512w) = %d", b);

            char along[700];
            memset(along, '0', 600);
            along[600] = '1'; along[601] = 0;
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_LPSTR;
            pv.pszVal = along;
            b = FALSE;
            CHECK(fnBool(&pv, &b) == S_OK && b == TRUE, "PropVariantToBoolean(>512a true) = %d", b);

            along[600] = '0';
            b = TRUE;
            CHECK(fnBool(&pv, &b) == S_OK && b == FALSE, "PropVariantToBoolean(>512a false) = %d", b);

            /* Unmapped string pointers must fail cleanly */
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_LPWSTR;
            pv.pwszVal = (LPWSTR)g_na_page;
            CHECK(FAILED(fnI64(&pv, &i64)), "PropVariantToInt64(NA wstr)");
            CHECK(FAILED(fnDbl(&pv, &dbl)), "PropVariantToDouble(NA wstr)");
            CHECK(FAILED(fnBool(&pv, &b)), "PropVariantToBoolean(NA wstr)");
            pv.vt = VT_LPSTR;
            pv.pszVal = (LPSTR)g_na_page;
            CHECK(FAILED(fnBool(&pv, &b)), "PropVariantToBoolean(NA astr)");
        }
    }
}

/* ---- 4. misc.cpp (CommandLineToArgvW) ---- */

static void test_misc_cmdline(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibraryA(shell32)");
    if (!sh) return;
    typedef LPWSTR *(WINAPI *pCmdToArgvW)(LPCWSTR, int *);
    pCmdToArgvW fn = (pCmdToArgvW)(void *)GetProcAddress(sh, "CommandLineToArgvW");
    CHECK(fn != NULL, "CommandLineToArgvW export");
    if (!fn) return;

    int argc = 0;
    SetLastError(0);
    CHECK(fn(L"foo", NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CommandLineToArgvW(NULL argc)");
    SetLastError(0);
    CHECK(fn(L"foo", (int *)g_ro_page) == NULL && GetLastError() == ERROR_NOACCESS, "CommandLineToArgvW(RO argc)");
    SetLastError(0);
    CHECK(fn(L"", (int *)g_ro_page) == NULL && GetLastError() == ERROR_NOACCESS, "CommandLineToArgvW(empty, RO argc)");
    SetLastError(0);
    CHECK(fn((LPCWSTR)g_na_page, &argc) == NULL && GetLastError() == ERROR_NOACCESS, "CommandLineToArgvW(NA cl)");

    LPWSTR *av = fn(L"", &argc);
    CHECK(av != NULL && argc == 1 && av[0] && av[0][0] != 0 && av[1] == NULL,
          "CommandLineToArgvW(empty) argc=%d", argc);
    if (av) LocalFree(av);

    av = fn(L"app.exe \"hello world\" 123", &argc);
    CHECK(av != NULL && argc == 3 && wcscmp(av[0], L"app.exe") == 0 &&
          wcscmp(av[1], L"hello world") == 0 && wcscmp(av[2], L"123") == 0,
          "CommandLineToArgvW(valid) argc=%d", argc);
    if (av) LocalFree(av);
}

/* ---- 5. avifil32.cpp ---- */

static const GUID kCLSID_AVIFile = { 0x00020000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_avifil32(void)
{
    HMODULE avi = LoadLibraryA("avifil32.dll");
    CHECK(avi != NULL, "LoadLibraryA(avifil32)");
    if (!avi) return;

    typedef HRESULT (WINAPI *pDGCO)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *pAVIFileOpenW)(void **, LPCWSTR, UINT, GUID *);
    typedef HRESULT (WINAPI *pCreateEd)(void **, void *);

    pDGCO fnDGCO = (pDGCO)(void *)GetProcAddress(avi, "DllGetClassObject");
    pAVIFileOpenW fnOpenW = (pAVIFileOpenW)(void *)GetProcAddress(avi, "AVIFileOpenW");
    pCreateEd fnEd = (pCreateEd)(void *)GetProcAddress(avi, "CreateEditableStream");
    CHECK(fnDGCO && fnOpenW && fnEd, "avifil32 exports");

    if (fnDGCO) {
        void *cf = NULL;
        CHECK(fnDGCO(&kCLSID_AVIFile, &IID_IClassFactory, NULL) == E_POINTER, "avifil32 DGCO(NULL ppv)");
        CHECK(fnDGCO(&kCLSID_AVIFile, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "avifil32 DGCO(RO ppv)");
        CHECK(fnDGCO((const GUID *)g_na_page, &IID_IClassFactory, &cf) == E_INVALIDARG && cf == NULL, "avifil32 DGCO(NA clsid)");
        CHECK(fnDGCO(&kCLSID_AVIFile, (const GUID *)g_na_page, &cf) == E_INVALIDARG && cf == NULL, "avifil32 DGCO(NA iid)");
        HRESULT hr = fnDGCO(&kCLSID_AVIFile, &IID_IClassFactory, &cf);
        CHECK(hr == S_OK && cf != NULL, "avifil32 DGCO(valid) hr=0x%08lX", (unsigned long)hr);
        if (hr == S_OK && cf) IUnknown_Release((IUnknown *)cf);
    }
    if (fnOpenW) {
        void *pf = NULL;
        CHECK(FAILED(fnOpenW(NULL, L"a.avi", OF_READ, NULL)), "AVIFileOpenW(NULL ppfile)");
        CHECK(FAILED(fnOpenW((void **)g_ro_page, L"a.avi", OF_READ, NULL)), "AVIFileOpenW(RO ppfile)");
        CHECK(fnOpenW(&pf, L"a.avi", OF_READ, (GUID *)g_na_page) == REGDB_E_CLASSNOTREG, "AVIFileOpenW(NA handler)");
        CHECK(FAILED(fnOpenW(&pf, (LPCWSTR)g_na_page, OF_READ, NULL)), "AVIFileOpenW(NA szFile)");
    }
    if (fnEd) {
        void *ed = NULL;
        CHECK(FAILED(fnEd(NULL, NULL)), "CreateEditableStream(NULL)");
        CHECK(FAILED(fnEd((void **)g_ro_page, NULL)), "CreateEditableStream(RO)");
        HRESULT hr = fnEd(&ed, NULL);
        CHECK(hr == S_OK && ed != NULL, "CreateEditableStream(valid) hr=0x%08lX", (unsigned long)hr);
        if (hr == S_OK && ed) IUnknown_Release((IUnknown *)ed);
    }
}

/* ---- 6. shell32_pidl.cpp (SHELL32_SHLogILFromFSIL) ---- */

static void test_shell32_pidl(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibraryA(shell32)");
    if (!sh) return;
    typedef HRESULT (WINAPI *pLogIL)(const void *, void **);
    pLogIL fn = (pLogIL)(void *)GetProcAddress(sh, "SHELL32_SHLogILFromFSIL");
    CHECK(fn != NULL, "SHELL32_SHLogILFromFSIL export");
    if (!fn) return;

    BYTE pidl[8] = { 6, 0, 0x1F, 0x50, 0xAA, 0xBB, 0, 0 };
    void *out = (void *)(ULONG_PTR)0xdeadbeef;
    CHECK(fn(pidl, NULL) == E_POINTER, "SHLogILFromFSIL(NULL out)");
    CHECK(fn(pidl, (void **)g_ro_page) == E_POINTER, "SHLogILFromFSIL(RO out)");
    CHECK(fn(g_na_page, &out) == E_INVALIDARG && out == NULL, "SHLogILFromFSIL(NA pidl)");
    out = (void *)(ULONG_PTR)0xdeadbeef;
    CHECK(fn(NULL, &out) == S_OK && out == NULL, "SHLogILFromFSIL(NULL pidl)");
    HRESULT hr = fn(pidl, &out);
    CHECK(hr == S_OK && out != NULL && memcmp(out, pidl, sizeof pidl) == 0,
          "SHLogILFromFSIL(valid) hr=0x%08lX", (unsigned long)hr);
    if (hr == S_OK && out) CoTaskMemFree(out);
}

/* ---- 7. combase_ext.cpp (WindowsPreallocateStringBuffer) ---- */

static void test_combase(void)
{
    HMODULE cb = LoadLibraryA("api-ms-win-core-winrt-string-l1-1-0.dll");
    if (!cb) cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibraryA(combase/winrt-string)");
    if (!cb) return;

    typedef HRESULT (WINAPI *pPrealloc)(UINT32, WCHAR **, void **);
    typedef HRESULT (WINAPI *pDelBuf)(void *);
    pPrealloc fnPre = (pPrealloc)(void *)GetProcAddress(cb, "WindowsPreallocateStringBuffer");
    pDelBuf   fnDel = (pDelBuf)(void *)GetProcAddress(cb, "WindowsDeleteStringBuffer");
    CHECK(fnPre != NULL && fnDel != NULL, "WindowsPreallocateStringBuffer exports");
    if (!fnPre || !fnDel) return;

    WCHAR *buf = NULL;
    void *bh = NULL;
    CHECK(fnPre(8, NULL, &bh) == E_POINTER, "WindowsPreallocateStringBuffer(NULL char_buf)");
    CHECK(fnPre(8, &buf, NULL) == E_POINTER, "WindowsPreallocateStringBuffer(NULL buf_handle)");
    CHECK(fnPre(8, (WCHAR **)g_ro_page, &bh) == E_POINTER, "WindowsPreallocateStringBuffer(RO char_buf)");
    CHECK(fnPre(8, &buf, (void **)g_ro_page) == E_POINTER, "WindowsPreallocateStringBuffer(RO buf_handle)");

    HRESULT hr = fnPre(16, &buf, &bh);
    CHECK(hr == S_OK && buf != NULL && bh != NULL, "WindowsPreallocateStringBuffer(valid) hr=0x%08lX", (unsigned long)hr);
    if (hr == S_OK && bh) {
        buf[0] = L'H'; buf[1] = L'i';
        CHECK(fnDel(bh) == S_OK, "WindowsDeleteStringBuffer");
    }
}

/* ---- 8. shlwapi_com.cpp (SHPropertyBag_Read* & SHSimulateDrop post-callback faults) ---- */

typedef struct {
    void **lpVtbl;
    LONG refs;
    void *protect_page;
    DWORD protect_mode;
    int arm;
} TrapBag;

static HRESULT WINAPI tb_qi(void *this_, REFIID riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = this_;
    InterlockedIncrement(&((TrapBag *)this_)->refs);
    return S_OK;
}
static ULONG WINAPI tb_addref(void *this_) { return (ULONG)InterlockedIncrement(&((TrapBag *)this_)->refs); }
static ULONG WINAPI tb_release(void *this_) { return (ULONG)InterlockedDecrement(&((TrapBag *)this_)->refs); }
static HRESULT WINAPI tb_read(void *this_, LPCWSTR name, VARIANT *v, void *errlog)
{
    TrapBag *b = (TrapBag *)this_;
    (void)name; (void)errlog;
    if (!v) return E_INVALIDARG;
    VARTYPE want = v->vt;
    if (want == VT_UI2) { v->uiVal = 1234; }
    else if (want == VT_UI4) { v->ulVal = 0x12345678u; }
    else { v->vt = VT_I4; v->lVal = 42; }
    if (b->arm && b->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(b->protect_page, 4096, b->protect_mode, &oldp);
    }
    return S_OK;
}
static HRESULT WINAPI tb_write(void *this_, LPCWSTR name, VARIANT *v) { (void)this_; (void)name; (void)v; return S_OK; }
static void *g_tb_vtbl[5] = { (void *)tb_qi, (void *)tb_addref, (void *)tb_release, (void *)tb_read, (void *)tb_write };

typedef struct {
    void **lpVtbl;
    LONG refs;
    void *protect_page;
    DWORD protect_mode;
    int arm;
    int drop_called;
    DWORD drop_eff;
} TrapDrop;

static HRESULT WINAPI td_qi(void *this_, REFIID riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = this_;
    InterlockedIncrement(&((TrapDrop *)this_)->refs);
    return S_OK;
}
static ULONG WINAPI td_addref(void *this_) { return (ULONG)InterlockedIncrement(&((TrapDrop *)this_)->refs); }
static ULONG WINAPI td_release(void *this_) { return (ULONG)InterlockedDecrement(&((TrapDrop *)this_)->refs); }
static HRESULT WINAPI td_drag_enter(void *this_, void *data, DWORD keys, POINTL pt, DWORD *eff)
{
    TrapDrop *d = (TrapDrop *)this_;
    (void)data; (void)keys; (void)pt;
    if (eff) *eff = 1;
    if (d->arm && d->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(d->protect_page, 4096, d->protect_mode, &oldp);
    }
    return S_OK;
}
static HRESULT WINAPI td_drag_over(void *this_, DWORD keys, POINTL pt, DWORD *eff) { (void)this_; (void)keys; (void)pt; (void)eff; return S_OK; }
static HRESULT WINAPI td_drag_leave(void *this_) { (void)this_; return S_OK; }
static HRESULT WINAPI td_drop(void *this_, void *data, DWORD keys, POINTL pt, DWORD *eff)
{
    TrapDrop *d = (TrapDrop *)this_;
    (void)data; (void)keys; (void)pt;
    d->drop_called++;
    d->drop_eff = eff ? *eff : 0;
    return S_OK;
}
static void *g_td_vtbl[7] = {
    (void *)td_qi, (void *)td_addref, (void *)td_release,
    (void *)td_drag_enter, (void *)td_drag_over, (void *)td_drag_leave, (void *)td_drop
};

static void test_shlwapi_com(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "LoadLibraryA(shlwapi)");
    if (!shl) return;

    typedef HRESULT (WINAPI *pReadLONG)(void *, LPCWSTR, LONG *);
    typedef HRESULT (WINAPI *pReadDWORD)(void *, LPCWSTR, DWORD *);
    typedef HRESULT (WINAPI *pReadSHORT)(void *, LPCWSTR, SHORT *);
    typedef HRESULT (WINAPI *pReadPOINTL)(void *, LPCWSTR, POINTL *);
    typedef HRESULT (WINAPI *pReadPOINTS)(void *, LPCWSTR, POINTS *);
    typedef HRESULT (WINAPI *pReadRECTL)(void *, LPCWSTR, RECTL *);
    typedef HRESULT (WINAPI *pSimDrop)(void *, void *, DWORD, const POINTL *, DWORD *);

    pReadLONG   fnRL   = (pReadLONG)(void *)GetProcAddress(shl, "SHPropertyBag_ReadLONG");
    pReadDWORD  fnRD   = (pReadDWORD)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)507);
    pReadSHORT  fnRS   = (pReadSHORT)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)527);
    pReadPOINTL fnRPL  = (pReadPOINTL)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)521);
    pReadPOINTS fnRPS  = (pReadPOINTS)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)525);
    pReadRECTL  fnRRC  = (pReadRECTL)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)523);
    pSimDrop    fnDrop = (pSimDrop)(void *)GetProcAddress(shl, "SHSimulateDrop");

    CHECK(fnRL && fnRD && fnRS && fnRPL && fnRPS && fnRRC && fnDrop, "shlwapi propertybag/drop exports");
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pg) return;
    DWORD oldp = 0;

    TrapBag bag = { g_tb_vtbl, 1, pg, PAGE_READONLY, 0 };
    if (fnRL && fnRD && fnRS && fnRPL && fnRPS && fnRRC) {
        /* Normal reads */
        LONG lv = 0; DWORD dv = 0; SHORT sv = 0;
        POINTL pl = { 0, 0 }; POINTS ps = { 0, 0 }; RECTL rc = { 0, 0, 0, 0 };
        CHECK(fnRL(&bag, L"v", &lv) == S_OK && lv == 42, "ReadLONG normal");
        CHECK(fnRD(&bag, L"v", &dv) == S_OK && dv == 0x12345678u, "ReadDWORD normal");
        CHECK(fnRS(&bag, L"v", &sv) == S_OK && sv == 1234, "ReadSHORT normal");
        CHECK(fnRPL(&bag, L"p", &pl) == S_OK && pl.x == 42 && pl.y == 42, "ReadPOINTL normal");
        CHECK(fnRPS(&bag, L"p", &ps) == S_OK && ps.x == 42 && ps.y == 42, "ReadPOINTS normal");
        CHECK(fnRRC(&bag, L"r", &rc) == S_OK && rc.left == 42 && rc.bottom == 42, "ReadRECTL normal");

        /* Post-callback VirtualProtect(PAGE_READONLY) must return failure without SIGSEGV */
        bag.arm = 1;
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
        CHECK(FAILED(fnRL(&bag, L"v", (LONG *)pg)), "ReadLONG post-cb RO");
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
        CHECK(FAILED(fnRD(&bag, L"v", (DWORD *)pg)), "ReadDWORD post-cb RO");
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
        CHECK(FAILED(fnRS(&bag, L"v", (SHORT *)pg)), "ReadSHORT post-cb RO");
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
        CHECK(FAILED(fnRPL(&bag, L"p", (POINTL *)pg)), "ReadPOINTL post-cb RO");
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
        CHECK(FAILED(fnRPS(&bag, L"p", (POINTS *)pg)), "ReadPOINTS post-cb RO");
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
        CHECK(FAILED(fnRRC(&bag, L"r", (RECTL *)pg)), "ReadRECTL post-cb RO");
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
    }

    if (fnDrop) {
        TrapDrop dt = { g_td_vtbl, 1, pg, PAGE_NOACCESS, 0, 0, 0 };
        POINTL pt = { 5, 7 };
        DWORD eff = 3;
        CHECK(fnDrop(&dt, NULL, 0, &pt, &eff) == S_OK && dt.drop_called == 1 && dt.drop_eff == 3,
              "SHSimulateDrop normal");

        /* Post-DragEnter PAGE_NOACCESS on effect */
        dt.arm = 1; dt.protect_mode = PAGE_NOACCESS; dt.drop_called = 0;
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
        *(DWORD *)pg = 3;
        CHECK(fnDrop(&dt, NULL, 0, &pt, (DWORD *)pg) == E_INVALIDARG && dt.drop_called == 0,
              "SHSimulateDrop post-cb NA");

        /* Post-DragEnter PAGE_READONLY on effect (readable, unwritable for *e = allowed) */
        dt.protect_mode = PAGE_READONLY; dt.drop_called = 0;
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
        *(DWORD *)pg = 3;
        CHECK(fnDrop(&dt, NULL, 0, &pt, (DWORD *)pg) == E_INVALIDARG && dt.drop_called == 0,
              "SHSimulateDrop post-cb RO");
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ---- 9. d2d1_svg.cpp ---- */

static const GUID kCLSID_WICFactory    = { 0xCACAF262, 0x9370, 0x4615, { 0xA1,0x3B,0x9F,0x55,0x39,0xDA,0x4C,0x0A } };
static const GUID kIID_IWICFactory     = { 0xEC5EC8A9, 0xC395, 0x4314, { 0x9C,0x77,0x54,0xD7,0xA9,0x35,0xFF,0x70 } };
static const GUID kGUID_WIC32PBGRA     = { 0x6FDDC324, 0x4E03, 0x4BFE, { 0xB1,0x85,0x3D,0x77,0x76,0x8D,0xC9,0x10 } };
static const GUID kIID_ID2D1Factory1   = { 0xBB12D362, 0xDAEE, 0x4B9A, { 0xAA,0x1D,0x14,0xBA,0x40,0x1C,0xFA,0x1F } };
static const GUID kIID_ID2D1DeviceCtx5 = { 0x7836D248, 0x68CC, 0x4DF6, { 0xB9,0xE8,0xDE,0x99,0x1B,0xF6,0x2E,0xB7 } };

#define DC1_BASE_SLOTS ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
enum {
    DC5_CREATE_SVG_ = DC1_BASE_SLOTS + 23,
    RES_GET_FACTORY_ = 3,
    DOC_GET_ROOT_ = 7, DOC_FIND_ = 8, DOC_CREATE_PAINT_ = 11,
    EL_GET_DOC_ = 4, EL_GET_PARENT_ = 8, EL_GET_FIRST_ = 10, EL_GET_LAST_ = 11,
    EL_GET_PREV_ = 12, EL_GET_NEXT_ = 13, EL_INSERT_ = 14, EL_CREATE_CHILD_ = 18,
    EL_SET_TEXT_ = 24, EL_GET_TEXT_ = 25, EL_SET_STR_ = 29,
    AT_GET_ELEM_ = 4
};

static void test_d2d1_svg(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1)");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *pD2DCreate)(DWORD, REFIID, const void *, void **);
    pD2DCreate fnD2D = (pD2DCreate)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(fnD2D != NULL, "D2D1CreateFactory export");
    if (!fnD2D) return;

    IWICImagingFactory *wic = NULL;
    IWICBitmap *wbmp = NULL;
    ID2D1Factory1 *d2f = NULL;
    ID2D1RenderTarget *rt = NULL;
    void *dc5 = NULL;

    HRESULT hr = CoCreateInstance(&kCLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICFactory, (void **)&wic);
    if (hr == S_OK && wic)
        hr = IWICImagingFactory_CreateBitmap(wic, 16, 16, &kGUID_WIC32PBGRA, WICBitmapCacheOnLoad, &wbmp);
    if (hr == S_OK && wbmp)
        hr = fnD2D(D2D1_FACTORY_TYPE_SINGLE_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&d2f);
    if (hr == S_OK && d2f) {
        D2D1_RENDER_TARGET_PROPERTIES rtp;
        memset(&rtp, 0, sizeof rtp);
        rtp.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
        rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        hr = ID2D1Factory_CreateWicBitmapRenderTarget((ID2D1Factory *)d2f, wbmp, &rtp, &rt);
    }
    if (hr == S_OK && rt)
        hr = IUnknown_QueryInterface((IUnknown *)rt, &kIID_ID2D1DeviceCtx5, &dc5);
    if (hr == (HRESULT)0x8899000Bu /* D2DERR_NO_HARDWARE_DEVICE: DXVK d3d11.dll absent */) {
        printf("skip d2d1_svg: no DXVK d3d11.dll on TITANIA_DLL_PATH\n");
    } else {
        CHECK(hr == S_OK && dc5 != NULL, "d2d1 setup dc5 hr=0x%08lX", (unsigned long)hr);
    }

    if (dc5) {
        typedef HRESULT (WINAPI *pCreateSvg)(void *, IStream *, D2D1_SIZE_F, void **);
        typedef void    (WINAPI *pVoidPP)(void *, void **);
        typedef HRESULT (WINAPI *pFind)(void *, LPCWSTR, void **);
        typedef HRESULT (WINAPI *pPaint)(void *, UINT32, const D2D1_COLOR_F *, LPCWSTR, void **);
        typedef HRESULT (WINAPI *pSibling)(void *, void *, void **);
        typedef HRESULT (WINAPI *pInsert)(void *, void *, void *);
        typedef HRESULT (WINAPI *pSetText)(void *, LPCWSTR, UINT32);
        typedef HRESULT (WINAPI *pGetText)(void *, LPWSTR, UINT32);
        typedef HRESULT (WINAPI *pSetStr)(void *, LPCWSTR, UINT32, LPCWSTR);

        D2D1_SIZE_F vp = { 16.0f, 16.0f };
        void *doc = NULL;
        hr = ((pCreateSvg)SLOT(dc5, DC5_CREATE_SVG_))(dc5, NULL, vp, &doc);
        CHECK(hr == S_OK && doc != NULL, "CreateSvgDocument hr=0x%08lX", (unsigned long)hr);

        if (doc) {
            void *root = NULL;
            ((pVoidPP)SLOT(doc, DOC_GET_ROOT_))(doc, &root);
            CHECK(root != NULL, "Doc::GetRoot");

            /* Bad output pointer tests (must not crash or leak refs) */
            ((pVoidPP)SLOT(doc, DOC_GET_ROOT_))(doc, (void **)g_ro_page);
            ((pVoidPP)SLOT(doc, DOC_GET_ROOT_))(doc, (void **)g_na_page);
            CHECK(((pFind)SLOT(doc, DOC_FIND_))(doc, L"r1", (void **)g_ro_page) == E_POINTER, "FindElementById(RO)");

            void *paint = NULL;
            D2D1_COLOR_F col = { 1.0f, 0.5f, 0.25f, 1.0f };
            CHECK(((pPaint)SLOT(doc, DOC_CREATE_PAINT_))(doc, 1, &col, NULL, (void **)g_ro_page) == E_POINTER, "CreatePaint(RO out)");
            CHECK(((pPaint)SLOT(doc, DOC_CREATE_PAINT_))(doc, 1, (const D2D1_COLOR_F *)g_na_page, NULL, &paint) == E_INVALIDARG && paint == NULL,
                  "CreatePaint(NA color)");
            hr = ((pPaint)SLOT(doc, DOC_CREATE_PAINT_))(doc, 1, &col, NULL, &paint);
            CHECK(hr == S_OK && paint != NULL, "CreatePaint(valid) hr=0x%08lX", (unsigned long)hr);
            if (paint) {
                ((pVoidPP)SLOT(paint, RES_GET_FACTORY_))(paint, (void **)g_ro_page);
                ((pVoidPP)SLOT(paint, AT_GET_ELEM_))(paint, (void **)g_ro_page);
                void *pfac = NULL;
                ((pVoidPP)SLOT(paint, RES_GET_FACTORY_))(paint, &pfac);
                CHECK(pfac != NULL, "AttrT::GetFactory(valid)");
                if (pfac) IUnknown_Release((IUnknown *)pfac);
                IUnknown_Release((IUnknown *)paint);
            }

            if (root) {
                void *c1 = NULL, *c2 = NULL, *txt = NULL;
                hr = ((pFind)SLOT(root, EL_CREATE_CHILD_))(root, L"rect", &c1);
                CHECK(hr == S_OK && c1 != NULL, "CreateChild(rect)");
                hr = ((pFind)SLOT(root, EL_CREATE_CHILD_))(root, L"g", &c2);
                CHECK(hr == S_OK && c2 != NULL, "CreateChild(g)");
                hr = ((pFind)SLOT(root, EL_CREATE_CHILD_))(root, L"title", &txt);
                CHECK(hr == S_OK && txt != NULL, "CreateChild(title)");

                if (c1 && c2) {
                    CHECK(((pSetStr)SLOT(c1, EL_SET_STR_))(c1, L"id", 1, L"r1") == S_OK, "SetAttributeStr(id)");
                    CHECK(((pInsert)SLOT(root, EL_INSERT_))(root, c2, c1) == S_OK, "InsertChildBefore");

                    ((pVoidPP)SLOT(c1, RES_GET_FACTORY_))(c1, (void **)g_ro_page);
                    ((pVoidPP)SLOT(c1, EL_GET_DOC_))(c1, (void **)g_ro_page);
                    ((pVoidPP)SLOT(c1, EL_GET_PARENT_))(c1, (void **)g_ro_page);
                    ((pVoidPP)SLOT(root, EL_GET_FIRST_))(root, (void **)g_ro_page);
                    ((pVoidPP)SLOT(root, EL_GET_LAST_))(root, (void **)g_ro_page);
                    CHECK(((pSibling)SLOT(root, EL_GET_PREV_))(root, c1, (void **)g_ro_page) == E_POINTER, "GetPreviousChild(RO)");
                    CHECK(((pSibling)SLOT(root, EL_GET_NEXT_))(root, c2, (void **)g_ro_page) == E_POINTER, "GetNextChild(RO)");

                    void *got = NULL;
                    CHECK(((pFind)SLOT(doc, DOC_FIND_))(doc, L"r1", &got) == S_OK && got == c1, "FindElementById(r1)");
                    if (got) IUnknown_Release((IUnknown *)got);
                    got = NULL;
                    CHECK(((pSibling)SLOT(root, EL_GET_PREV_))(root, c1, &got) == S_OK && got == c2, "GetPreviousChild(valid)");
                    if (got) IUnknown_Release((IUnknown *)got);
                }

                if (txt) {
                    CHECK(((pSetText)SLOT(txt, EL_SET_TEXT_))(txt, (LPCWSTR)g_na_page, 4) == E_INVALIDARG, "SetTextValue(NA)");
                    WCHAR msg[] = L"Hello SVG 66";
                    CHECK(((pSetText)SLOT(txt, EL_SET_TEXT_))(txt, msg, 12) == S_OK, "SetTextValue(valid)");
                    WCHAR rbuf[32] = { 0 };
                    CHECK(((pGetText)SLOT(txt, EL_GET_TEXT_))(txt, rbuf, 32) == S_OK && wcscmp(rbuf, msg) == 0,
                          "GetTextValue roundtrip");
                    IUnknown_Release((IUnknown *)txt);
                }
                if (c2) IUnknown_Release((IUnknown *)c2);
                if (c1) IUnknown_Release((IUnknown *)c1);
                IUnknown_Release((IUnknown *)root);
            }
            IUnknown_Release((IUnknown *)doc);
        }
        IUnknown_Release((IUnknown *)dc5);
    }
    if (rt) IUnknown_Release((IUnknown *)rt);
    if (d2f) {
        ULONG r = IUnknown_Release((IUnknown *)d2f);
        CHECK(r == 0, "D2D1 factory refcount leaked: %lu", (unsigned long)r);
    }
    if (wbmp) IUnknown_Release((IUnknown *)wbmp);
    if (wic) IUnknown_Release((IUnknown *)wic);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_bad_pages();

    test_ntdll();
    test_ole32_datacache();
    test_mfplat();
    test_misc_cmdline();
    test_avifil32();
    test_shell32_pidl();
    test_combase();
    test_shlwapi_com();
    test_d2d1_svg();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    printf("test_h66_p0_av2_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H66_P0_AV2_1440 OK\n");
    return g_fail ? 1 : 0;
}

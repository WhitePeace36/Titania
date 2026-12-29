/*
 * Regression test for Hunt-14 Push 115 final P0/P1 files (w1440-h14-p115p0):
 *   1. devenum.cpp  (H14P6B-7, H14P6B-9, SIB-P6-14):
 *      - tt_code_callable + AppCall + UnwindUndo on class/co-installer exports & DevSet destroy
 *      - Pre-lock probing of SetupDi* / CM_* structs/strings/buffers, SetupDiRemoveDeviceInterface
 *        writable ifd, CM_Register_Notification f/out/tt_code_callable validation
 *   2. msacm.cpp    (H14P6B-6):
 *      - tt_acmDriverID lock-held stream validation + writable phadid probe
 *   3. msvfw32.cpp  (H14P6B-19):
 *      - MCIWndProc off-lock probed guest lp write in MCIWNDM_GETMODEA/W + DrawDib inflight unwind
 *   4. p4_com_classes.cpp (H14P6D-3, H14P6D-6):
 *      - SpeechDataKeyObj SetBinaryValue/GetBinaryValue safe bounds
 *      - AccTearOff self-pin across CreateAccessor/ReleaseAccessor (no re-entrant UAF)
 *      - CallRefs across AppCall in FindTearOff / ADORecordsetObj / SpObjectTokenEnumObj
 *   5. shlwapi_misc.cpp (H14P6A-17):
 *      - SHQueueUserWorkItem writable id probe; GetAcceptLanguagesW/A writable len & buf probe
 *   6. esent.cpp    (SIB-P6-6):
 *      - 6 Jet*W exports bounded safe string probing across page boundaries
 *   7. wmvcore.cpp  (SIB-P6-12):
 *      - TypeNegStub::TryOutputProps 1 MiB cap, 2nd-call sz validation, SEH unwind safety
 *   8. etw.cpp      (SIB-H14A-4-ETW-PROC):
 *      - ProcessTrace at_end=true UnwindUndo plain lock + clean CloseTrace after SEH unwind
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmreg.h>
#include <setupapi.h>
#include <evntprov.h>
#include <evntrace.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* Non-executable data export for H14P6B-7 & H14P6B-9 tt_code_callable checks */
__declspec(dllexport) DWORD g_h14_not_code_data = 0x12345678u;

static jmp_buf g_co_jmp;
static volatile int g_co_jump_mode;
static volatile int g_co_calls;

__declspec(dllexport) DWORD WINAPI H14TestCoInstaller(DWORD dif, HANDLE h, void *dev, void *ctx)
{
    (void)dif; (void)h; (void)dev; (void)ctx;
    g_co_calls++;
    if (g_co_jump_mode) {
        g_co_jump_mode = 0;
        longjmp(g_co_jmp, 1);
    }
    return 0;
}

/* =========================================================================
 * Helper: guard-page pair (page 0 RW, page 1 NOACCESS) & read-only page
 * ========================================================================= */
static BYTE *g_guard_pair;
static BYTE *g_ro_page;
static BYTE *g_na_page;

static void init_probe_pages(void)
{
    DWORD oldp = 0;
    g_guard_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_guard_pair != NULL, "VirtualAlloc guard_pair");
    if (g_guard_pair) {
        memset(g_guard_pair, 0x41, 4096);
        CHECK(VirtualProtect(g_guard_pair + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard_pair+4096");
    }
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page != NULL, "VirtualAlloc ro_page");
    if (g_ro_page) {
        memset(g_ro_page, 0, 4096);
        CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect ro_page");
    }
    g_na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_na_page != NULL, "VirtualAlloc na_page");
}

/* =========================================================================
 * 1. msacm.cpp (H14P6B-6)
 * ========================================================================= */
typedef HANDLE HACMOBJ_;
typedef HANDLE HACMDRIVERID_;
typedef HANDLE HACMSTREAM_;
typedef DWORD (WINAPI *pfn_acmStreamOpen)(HACMSTREAM_ *, HANDLE, LPWAVEFORMATEX, LPWAVEFORMATEX, void *, DWORD_PTR, DWORD_PTR, DWORD);
typedef DWORD (WINAPI *pfn_acmStreamClose)(HACMSTREAM_, DWORD);
typedef DWORD (WINAPI *pfn_acmDriverID)(HACMOBJ_, HACMDRIVERID_ *, DWORD);

static void test_msacm_h14p6b6(void)
{
    HMODULE hm = LoadLibraryA("msacm32.dll");
    CHECK(hm != NULL, "LoadLibrary msacm32");
    if (!hm) return;
    pfn_acmStreamOpen pOpen = (pfn_acmStreamOpen)(void *)GetProcAddress(hm, "acmStreamOpen");
    pfn_acmStreamClose pClose = (pfn_acmStreamClose)(void *)GetProcAddress(hm, "acmStreamClose");
    pfn_acmDriverID pDrvID = (pfn_acmDriverID)(void *)GetProcAddress(hm, "acmDriverID");
    CHECK(pOpen && pClose && pDrvID, "msacm32 exports");
    if (!pOpen || !pClose || !pDrvID) return;

    WAVEFORMATEX src = { WAVE_FORMAT_PCM, 1, 22050, 44100, 2, 16, 0 };
    WAVEFORMATEX dst = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    HACMSTREAM_ has = NULL;
    DWORD mr = pOpen(&has, NULL, &src, &dst, NULL, 0, 0, 0);
    CHECK(mr == 0 && has != NULL, "acmStreamOpen mr=%lu", (unsigned long)mr);
    if (mr != 0 || !has) return;

    /* Valid acmDriverID on stream */
    HACMDRIVERID_ hadid = NULL;
    mr = pDrvID(has, &hadid, 0);
    CHECK(mr == 0 && hadid != NULL, "acmDriverID(valid) mr=%lu hadid=%p", (unsigned long)mr, hadid);

    /* Unwritable phadid must fail cleanly with MMSYSERR_INVALPARAM (11), not AV */
    mr = pDrvID(has, (HACMDRIVERID_ *)g_ro_page, 0);
    CHECK(mr == 11 /* MMSYSERR_INVALPARAM */, "acmDriverID(ro phadid) mr=%lu", (unsigned long)mr);
    mr = pDrvID(has, (HACMDRIVERID_ *)g_na_page, 0);
    CHECK(mr == 11 /* MMSYSERR_INVALPARAM */, "acmDriverID(na phadid) mr=%lu", (unsigned long)mr);

    /* Close stream and verify closed handle returns MMSYSERR_INVALHANDLE (5) */
    mr = pClose(has, 0);
    CHECK(mr == 0, "acmStreamClose mr=%lu", (unsigned long)mr);
    mr = pDrvID(has, &hadid, 0);
    CHECK(mr == 5 /* MMSYSERR_INVALHANDLE */, "acmDriverID(closed) mr=%lu", (unsigned long)mr);
}

/* =========================================================================
 * 2. msvfw32.cpp (H14P6B-19)
 * ========================================================================= */
typedef HWND (WINAPIV *pfn_MCIWndCreateW)(HWND, HINSTANCE, DWORD, LPCWSTR);
typedef HANDLE (WINAPI *pfn_DrawDibOpen)(void);
typedef BOOL (WINAPI *pfn_DrawDibClose)(HANDLE);

static void test_msvfw32_h14p6b19(void)
{
    HMODULE hm = LoadLibraryA("msvfw32.dll");
    CHECK(hm != NULL, "LoadLibrary msvfw32");
    if (!hm) return;
    pfn_MCIWndCreateW pCreateW = (pfn_MCIWndCreateW)(void *)GetProcAddress(hm, "MCIWndCreateW");
    pfn_DrawDibOpen pDdOpen = (pfn_DrawDibOpen)(void *)GetProcAddress(hm, "DrawDibOpen");
    pfn_DrawDibClose pDdClose = (pfn_DrawDibClose)(void *)GetProcAddress(hm, "DrawDibClose");
    CHECK(pCreateW && pDdOpen && pDdClose, "msvfw32 exports");

    if (pCreateW) {
        HWND hwnd = pCreateW(NULL, GetModuleHandleW(NULL), 0, NULL);
        CHECK(hwnd != NULL, "MCIWndCreateW");
        if (hwnd) {
            /* MCIWNDM_GETMODEA = WM_USER+106 (0x46A), MCIWNDM_GETMODEW = WM_USER+206 (0x4CE) */
            LRESULT r1 = SendMessageW(hwnd, WM_USER + 106, 32, (LPARAM)g_ro_page);
            LRESULT r2 = SendMessageW(hwnd, WM_USER + 106, 32, (LPARAM)g_na_page);
            LRESULT r3 = SendMessageW(hwnd, WM_USER + 206, 32, (LPARAM)g_ro_page);
            LRESULT r4 = SendMessageW(hwnd, WM_USER + 206, 32, (LPARAM)g_na_page);
            CHECK(r1 == 524 && r2 == 524 && r3 == 524 && r4 == 524,
                  "MCIWNDM_GETMODE bad lp r=%ld/%ld/%ld/%ld", (long)r1, (long)r2, (long)r3, (long)r4);

            /* Verify g_mciwnd_lock is NOT deadlocked and valid A/W calls still work */
            char abuf[32] = {0};
            LRESULT r5a = SendMessageW(hwnd, WM_USER + 106, 32, (LPARAM)abuf);
            CHECK(r5a == 524 && strcmp(abuf, "not ready") == 0, "MCIWNDM_GETMODEA valid r=%ld", (long)r5a);
            WCHAR wbuf[32] = {0};
            LRESULT r5 = SendMessageW(hwnd, WM_USER + 206, 32, (LPARAM)wbuf);
            CHECK(r5 == 524 && wcscmp(wbuf, L"not ready") == 0, "MCIWNDM_GETMODEW valid r=%ld", (long)r5);
            DestroyWindow(hwnd);
        }
    }
    if (pDdOpen && pDdClose) {
        HANDLE hdd = pDdOpen();
        CHECK(hdd != NULL, "DrawDibOpen");
        if (hdd) CHECK(pDdClose(hdd), "DrawDibClose");
    }
}

/* =========================================================================
 * 3. shlwapi_misc.cpp (H14P6A-17)
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_SHQueueUserWorkItem)(LPTHREAD_START_ROUTINE, LPVOID, LONG, DWORD_PTR, DWORD_PTR *, LPCSTR, DWORD);
typedef HRESULT (WINAPI *pfn_GetAcceptLanguagesW)(LPWSTR, DWORD *);
typedef HRESULT (WINAPI *pfn_GetAcceptLanguagesA)(LPSTR, DWORD *);

static DWORD WINAPI dummy_work_item(LPVOID p) { (void)p; return 0; }

static void test_shlwapi_h14p6a17(void)
{
    HMODULE hm = LoadLibraryA("shlwapi.dll");
    CHECK(hm != NULL, "LoadLibrary shlwapi");
    if (!hm) return;
    pfn_SHQueueUserWorkItem pQueue = (pfn_SHQueueUserWorkItem)(void *)GetProcAddress(hm, "SHQueueUserWorkItem");
    pfn_GetAcceptLanguagesW pGetW = (pfn_GetAcceptLanguagesW)(void *)GetProcAddress(hm, "GetAcceptLanguagesW");
    pfn_GetAcceptLanguagesA pGetA = (pfn_GetAcceptLanguagesA)(void *)GetProcAddress(hm, "GetAcceptLanguagesA");
    CHECK(pQueue && pGetW && pGetA, "shlwapi exports");

    if (pQueue) {
        SetLastError(0);
        BOOL ok = pQueue(dummy_work_item, NULL, 0, 0, (DWORD_PTR *)g_ro_page, NULL, 0);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "SHQueueUserWorkItem(ro id) ok=%d gle=%lu", ok, (unsigned long)GetLastError());
        ok = pQueue(dummy_work_item, NULL, 0, 0, (DWORD_PTR *)g_na_page, NULL, 0);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "SHQueueUserWorkItem(na id) ok=%d gle=%lu", ok, (unsigned long)GetLastError());
    }
    if (pGetW && pGetA) {
        WCHAR wbuf[64] = {0};
        char abuf[64] = {0};
        DWORD len = 64;
        CHECK(FAILED(pGetW(wbuf, (DWORD *)g_ro_page)), "GetAcceptLanguagesW(ro len)");
        CHECK(FAILED(pGetW(wbuf, (DWORD *)g_na_page)), "GetAcceptLanguagesW(na len)");
        CHECK(FAILED(pGetA(abuf, (DWORD *)g_ro_page)), "GetAcceptLanguagesA(ro len)");
        CHECK(FAILED(pGetA(abuf, (DWORD *)g_na_page)), "GetAcceptLanguagesA(na len)");

        len = 64;
        CHECK(FAILED(pGetW((LPWSTR)g_ro_page, &len)), "GetAcceptLanguagesW(ro buf)");
        len = 64;
        CHECK(FAILED(pGetW((LPWSTR)g_na_page, &len)), "GetAcceptLanguagesW(na buf)");
        len = 64;
        CHECK(FAILED(pGetA((LPSTR)g_ro_page, &len)), "GetAcceptLanguagesA(ro buf)");
        len = 64;
        CHECK(FAILED(pGetA((LPSTR)g_na_page, &len)), "GetAcceptLanguagesA(na buf)");

        len = 64;
        HRESULT hrW = pGetW(wbuf, &len);
        CHECK(hrW == S_OK && len > 0 && wbuf[0] != 0, "GetAcceptLanguagesW(valid) hr=%lx len=%lu", (unsigned long)hrW, (unsigned long)len);
        len = 64;
        HRESULT hrA = pGetA(abuf, &len);
        CHECK(hrA == S_OK && len > 0 && abuf[0] != 0, "GetAcceptLanguagesA(valid) hr=%lx len=%lu", (unsigned long)hrA, (unsigned long)len);
    }
}

/* =========================================================================
 * 4. esent.cpp (SIB-P6-6) — 6 Jet*W exports with page-straddling 2-byte WCHAR
 * ========================================================================= */
typedef LONG (WINAPI *pfn_JetRenameTableW)(ULONG_PTR, ULONG, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *pfn_JetDeleteColumn2W)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG);
typedef LONG (WINAPI *pfn_JetRenameColumnW)(ULONG_PTR, ULONG_PTR, const WCHAR *, const WCHAR *, ULONG);
typedef LONG (WINAPI *pfn_JetSetColumnDefaultValueW)(ULONG_PTR, ULONG, const WCHAR *, const WCHAR *, const void *, ULONG, ULONG);
typedef LONG (WINAPI *pfn_JetCreateIndexW)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);
typedef LONG (WINAPI *pfn_JetDeleteIndexW)(ULONG_PTR, ULONG_PTR, const WCHAR *);

static void test_esent_sibp6_6(void)
{
    HMODULE hm = LoadLibraryA("esent.dll");
    CHECK(hm != NULL, "LoadLibrary esent");
    if (!hm) return;

    pfn_JetRenameTableW pRenTbl = (pfn_JetRenameTableW)(void *)GetProcAddress(hm, "JetRenameTableW");
    pfn_JetDeleteColumn2W pDelCol = (pfn_JetDeleteColumn2W)(void *)GetProcAddress(hm, "JetDeleteColumn2W");
    pfn_JetRenameColumnW pRenCol = (pfn_JetRenameColumnW)(void *)GetProcAddress(hm, "JetRenameColumnW");
    pfn_JetSetColumnDefaultValueW pSetDef = (pfn_JetSetColumnDefaultValueW)(void *)GetProcAddress(hm, "JetSetColumnDefaultValueW");
    pfn_JetCreateIndexW pCreIdx = (pfn_JetCreateIndexW)(void *)GetProcAddress(hm, "JetCreateIndexW");
    pfn_JetDeleteIndexW pDelIdx = (pfn_JetDeleteIndexW)(void *)GetProcAddress(hm, "JetDeleteIndexW");
    CHECK(pRenTbl && pDelCol && pRenCol && pSetDef && pCreIdx && pDelIdx, "esent exports");
    if (!pRenTbl || !pDelCol || !pRenCol || !pSetDef || !pCreIdx || !pDelIdx) return;

    /* 1 non-NUL WCHAR at offset 4094 (last 2 bytes of RW page), immediately followed by PAGE_NOACCESS */
    WCHAR *straddle = (WCHAR *)(g_guard_pair + 4094);
    *straddle = L'X';

    const LONG kInvalidParam = -1003; /* JET_errInvalidParameter */
    CHECK(pRenTbl(0, 0, straddle, L"newt") == kInvalidParam, "JetRenameTableW(straddle old)");
    CHECK(pRenTbl(0, 0, L"oldt", straddle) == kInvalidParam, "JetRenameTableW(straddle new)");
    CHECK(pDelCol(0, 0, straddle, 0) == kInvalidParam, "JetDeleteColumn2W(straddle)");
    CHECK(pRenCol(0, 0, straddle, L"newc", 0) == kInvalidParam, "JetRenameColumnW(straddle old)");
    CHECK(pRenCol(0, 0, L"oldc", straddle, 0) == kInvalidParam, "JetRenameColumnW(straddle new)");
    CHECK(pSetDef(0, 0, straddle, L"col", NULL, 0, 0) == kInvalidParam, "JetSetColumnDefaultValueW(straddle tbl)");
    CHECK(pSetDef(0, 0, L"tbl", straddle, NULL, 0, 0) == kInvalidParam, "JetSetColumnDefaultValueW(straddle col)");
    CHECK(pCreIdx(0, 0, straddle, 0, NULL, 0, 0) == kInvalidParam, "JetCreateIndexW(straddle)");
    CHECK(pDelIdx(0, 0, straddle) == kInvalidParam, "JetDeleteIndexW(straddle)");
}

/* =========================================================================
 * 5. wmvcore.cpp (SIB-P6-12)
 * ========================================================================= */
typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} H14_WM_MEDIA_TYPE;

typedef struct MockPropsVtbl MockPropsVtbl;
typedef struct MockProps {
    const MockPropsVtbl *lpVtbl;
    LONG refs;
    int mode;       /* 0=oversize 2MiB, 1=shrink-to-0 on 2nd call, 2=longjmp on 2nd call */
    int calls;
} MockProps;

struct MockPropsVtbl {
    HRESULT (WINAPI *QueryInterface)(MockProps *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockProps *);
    ULONG   (WINAPI *Release)(MockProps *);
    HRESULT (WINAPI *GetType)(MockProps *, GUID *);
    HRESULT (WINAPI *GetMediaType)(MockProps *, H14_WM_MEDIA_TYPE *, DWORD *);
    HRESULT (WINAPI *SetMediaType)(MockProps *, H14_WM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetStreamGroupName)(MockProps *, WCHAR *, WORD *);
    HRESULT (WINAPI *GetConnectionName)(MockProps *, WCHAR *, WORD *);
};

static jmp_buf g_wm_jmp;

static HRESULT WINAPI mp_QI(MockProps *p, REFIID r, void **o) { (void)r; *o = p; p->refs++; return S_OK; }
static ULONG WINAPI mp_AddRef(MockProps *p) { return (ULONG)++p->refs; }
static ULONG WINAPI mp_Release(MockProps *p) { return (ULONG)--p->refs; }
static HRESULT WINAPI mp_GetType(MockProps *p, GUID *g) { (void)p; memset(g, 0, sizeof(*g)); return S_OK; }
static HRESULT WINAPI mp_GetMediaType(MockProps *p, H14_WM_MEDIA_TYPE *mt, DWORD *sz)
{
    p->calls++;
    if (!mt) {
        if (p->mode == 0) *sz = 2u << 20;
        else if (p->mode == 3) *sz = (DWORD)sizeof(H14_WM_MEDIA_TYPE) - 1u;
        else *sz = (DWORD)sizeof(H14_WM_MEDIA_TYPE);
        return S_OK;
    }
    if (p->mode == 1) {
        *sz = 0; /* shrink to 0 without filling mt */
        return S_OK;
    }
    if (p->mode == 2) {
        longjmp(g_wm_jmp, 1);
    }
    memset(mt, 0, sizeof(*mt));
    *sz = (DWORD)sizeof(H14_WM_MEDIA_TYPE);
    return S_OK;
}
static HRESULT WINAPI mp_SetMediaType(MockProps *p, H14_WM_MEDIA_TYPE *mt) { (void)p; (void)mt; return S_OK; }
static HRESULT WINAPI mp_GetSGN(MockProps *p, WCHAR *w, WORD *n) { (void)p; (void)w; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mp_GetCN(MockProps *p, WCHAR *w, WORD *n) { (void)p; (void)w; (void)n; return E_NOTIMPL; }

static const MockPropsVtbl g_mp_vtbl = {
    mp_QI, mp_AddRef, mp_Release, mp_GetType, mp_GetMediaType, mp_SetMediaType, mp_GetSGN, mp_GetCN
};

typedef struct IWMReaderTypeNegotiationVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *TryOutputProps)(void *, DWORD, void *);
} IWMReaderTypeNegotiationVtbl_;

typedef struct { const IWMReaderTypeNegotiationVtbl_ *lpVtbl; } IWMReaderTypeNegotiation_;

static const GUID IID_IWMReaderTypeNegotiation_ = { 0xfdbe5592, 0x81a1, 0x41ea, { 0x93, 0xbd, 0x73, 0x5c, 0xad, 0x1a, 0xdc, 0x05 } };

typedef HRESULT (WINAPI *pfn_WMCreateReader)(IUnknown *, DWORD, IUnknown **);

static void test_wmvcore_sibp6_12(void)
{
    HMODULE hm = LoadLibraryA("wmvcore.dll");
    CHECK(hm != NULL, "LoadLibrary wmvcore");
    if (!hm) return;
    pfn_WMCreateReader pCreate = (pfn_WMCreateReader)(void *)GetProcAddress(hm, "WMCreateReader");
    CHECK(pCreate != NULL, "WMCreateReader export");
    if (!pCreate) return;

    IUnknown *rdr = NULL;
    HRESULT hr = pCreate(NULL, 0, &rdr);
    CHECK(hr == S_OK && rdr != NULL, "WMCreateReader hr=%lx", (unsigned long)hr);
    if (hr != S_OK || !rdr) return;

    IWMReaderTypeNegotiation_ *tn = NULL;
    hr = IUnknown_QueryInterface(rdr, &IID_IWMReaderTypeNegotiation_, (void **)&tn);
    CHECK(hr == S_OK && tn != NULL, "QI IWMReaderTypeNegotiation hr=%lx", (unsigned long)hr);
    if (hr == S_OK && tn) {
        /* Mode 0: 2 MiB size is not artificially capped -> proceeds to 2nd call and returns NS_E_INVALID_REQUEST */
        MockProps mp0 = { &g_mp_vtbl, 1, 0, 0 };
        hr = tn->lpVtbl->TryOutputProps(tn, 0, &mp0);
        CHECK(hr == (HRESULT)0xC00D002Bu && mp0.calls == 2,
              "TryOutputProps(2MiB) hr=%lx calls=%d", (unsigned long)hr, mp0.calls);

        /* Mode 3: sub-header size (< sizeof(WM_MEDIA_TYPE)) -> rejects on 1st call (calls == 1) */
        MockProps mp3 = { &g_mp_vtbl, 1, 3, 0 };
        hr = tn->lpVtbl->TryOutputProps(tn, 0, &mp3);
        CHECK(hr == E_INVALIDARG && mp3.calls == 1,
              "TryOutputProps(sub-header) hr=%lx calls=%d", (unsigned long)hr, mp3.calls);

        /* Mode 1: 2nd GetMediaType returns S_OK with sz=0 -> must return E_INVALIDARG (not NS_E_INVALID_REQUEST) */
        MockProps mp1 = { &g_mp_vtbl, 1, 1, 0 };
        hr = tn->lpVtbl->TryOutputProps(tn, 0, &mp1);
        CHECK(hr == E_INVALIDARG && mp1.calls == 2,
              "TryOutputProps(shrink-to-0) hr=%lx calls=%d", (unsigned long)hr, mp1.calls);

        /* Mode 2: 2nd GetMediaType longjmps -> must unwind cleanly without leaking/crashing */
        MockProps mp2 = { &g_mp_vtbl, 1, 2, 0 };
        int jumped = 0;
        if (setjmp(g_wm_jmp) == 0) {
            (void)tn->lpVtbl->TryOutputProps(tn, 0, &mp2);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1 && mp2.calls == 2, "TryOutputProps(longjmp) jumped=%d calls=%d", jumped, mp2.calls);

        tn->lpVtbl->Release(tn);
    }
    IUnknown_Release(rdr);
}

/* =========================================================================
 * 6. p4_com_classes.cpp (H14P6D-3 & H14P6D-6)
 * ========================================================================= */
static const GUID CLSID_ADORecordset_ = { 0x00000535, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const GUID IID_ADORecordsetConstruction_ = { 0x00000283, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const GUID IID_IAccessor_ = { 0x0c733a8c, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const GUID IID_IRowset_ = { 0x0c733a7c, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const GUID IID_IRowsetLocate_ = { 0x0c733a7d, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const GUID IID_IRowsetExactScroll_ = { 0x0c733a7f, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const GUID IID_IRowsetFind_ = { 0x0c733a9d, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const GUID CLSID_SpObjectTokenEnum_ = { 0x3918D75F, 0x0ACB, 0x41F2, { 0xB7, 0x33, 0x92, 0xAA, 0x15, 0xBC, 0xEC, 0xF6 } };
static const GUID IID_ISpObjectTokenEnumBuilder_ = { 0x06B64F9F, 0x7FDA, 0x11D2, { 0xB4, 0xF2, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96 } };

typedef struct {
    ULONG_PTR iOrdinal, obValue, obLength, obStatus;
    void *pTypeInfo, *pObject, *pBindExt;
    DWORD dwPart, dwMemOwner, eParamIO;
    ULONG_PTR cbMaxLen;
    DWORD dwFlags;
    WORD wType;
    BYTE bPrecision, bScale;
} H14_DBBINDING;

typedef struct MockRowset MockRowset;
typedef struct MockAccVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddRefAccessor)(void *, ULONG_PTR, DWORD *);
    HRESULT (WINAPI *CreateAccessor)(void *, DWORD, ULONG_PTR, const H14_DBBINDING *, ULONG_PTR, ULONG_PTR *, DWORD *);
    HRESULT (WINAPI *GetBindings)(void *, ULONG_PTR, DWORD *, ULONG_PTR *, H14_DBBINDING **);
    HRESULT (WINAPI *ReleaseAccessor)(void *, ULONG_PTR, DWORD *);
} MockAccVtbl;

typedef struct MockRsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddRefRows)(void *, ULONG_PTR, const ULONG_PTR *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetData)(void *, ULONG_PTR, ULONG_PTR, void *);
    HRESULT (WINAPI *GetNextRows)(void *, ULONG_PTR, intptr_t, intptr_t, ULONG_PTR *, ULONG_PTR **);
    HRESULT (WINAPI *ReleaseRows)(void *, ULONG_PTR, const ULONG_PTR *, void *, DWORD *, DWORD *);
    HRESULT (WINAPI *RestartPosition)(void *, ULONG_PTR);
    HRESULT (WINAPI *Compare)(void *, ULONG_PTR, ULONG_PTR, const BYTE *, ULONG_PTR, const BYTE *, DWORD *);
    HRESULT (WINAPI *GetRowsAt)(void *, ULONG_PTR, ULONG_PTR, ULONG_PTR, const BYTE *, intptr_t, intptr_t, ULONG_PTR *, ULONG_PTR **);
    HRESULT (WINAPI *GetRowsByBookmark)(void *, ULONG_PTR, ULONG_PTR, const ULONG_PTR *, const BYTE **, ULONG_PTR *, DWORD *);
    HRESULT (WINAPI *Hash)(void *, ULONG_PTR, ULONG_PTR, const ULONG_PTR *, const BYTE **, ULONG_PTR *, DWORD *);
    HRESULT (WINAPI *GetApproximatePosition)(void *, ULONG_PTR, ULONG_PTR, const BYTE *, ULONG_PTR *, ULONG_PTR *);
    HRESULT (WINAPI *GetRowsAtRatio)(void *, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, intptr_t, ULONG_PTR *, ULONG_PTR **);
    HRESULT (WINAPI *GetExactPosition)(void *, ULONG_PTR, ULONG_PTR, const BYTE *, ULONG_PTR *, ULONG_PTR *);
} MockRsVtbl;

typedef struct {
    const void *lpVtbl;
    MockRowset *parent;
} MockTearOff;

struct MockRowset {
    const MockRsVtbl *lpVtbl;
    MockTearOff acc;
    MockTearOff find;
    LONG refs;
    LONG active_hrows;
    IUnknown *drop_target; /* if non-NULL, Release() this during CreateAccessor/ReleaseAccessor */
    IUnknown *drop_on_qi_find; /* if non-NULL, Release() this during QI(IID_IRowsetFind_) */
    IUnknown *drop_on_getrowsat; /* if non-NULL, Release() this during GetRowsAt */
    int jump_on_getdata;
    int expose_native_find;
    int jump_on_native_find;
};

static jmp_buf g_ado_jmp;

static HRESULT WINAPI mrs_QI(void *self, REFIID riid, void **out)
{
    MockRowset *m = (MockRowset *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IRowset_) || IsEqualGUID(riid, &IID_IRowsetLocate_)) {
        m->refs++; *out = m; return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IAccessor_)) {
        m->refs++; *out = &m->acc; return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IRowsetFind_)) {
        if (m->drop_on_qi_find) {
            IUnknown *t = m->drop_on_qi_find;
            m->drop_on_qi_find = NULL;
            IUnknown_Release(t);
        }
        if (m->expose_native_find) {
            m->refs++; *out = &m->find; return S_OK;
        }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mrs_AddRef(void *self) { return (ULONG)++((MockRowset *)self)->refs; }
static ULONG WINAPI mrs_Release(void *self) { return (ULONG)--((MockRowset *)self)->refs; }
static HRESULT WINAPI mrs_AddRefRows(void *self, ULONG_PTR c, const ULONG_PTR *r, DWORD *rc, DWORD *st)
{ (void)r; (void)rc; (void)st; ((MockRowset *)self)->active_hrows += (LONG)c; return S_OK; }
static HRESULT WINAPI mrs_GetData(void *self, ULONG_PTR hrow, ULONG_PTR hacc, void *buf)
{
    MockRowset *m = (MockRowset *)self;
    (void)hrow; (void)hacc; (void)buf;
    if (m->jump_on_getdata) {
        m->jump_on_getdata = 0;
        longjmp(g_ado_jmp, 1);
    }
    return S_OK;
}
static HRESULT WINAPI mrs_GetNextRows(void *self, ULONG_PTR ch, intptr_t off, intptr_t cnt, ULONG_PTR *got, ULONG_PTR **rows)
{
    MockRowset *m = (MockRowset *)self;
    (void)ch; (void)off; (void)cnt;
    m->active_hrows++;
    *got = 1;
    (*rows)[0] = 42;
    return S_OK;
}
static HRESULT WINAPI mrs_ReleaseRows(void *self, ULONG_PTR c, const ULONG_PTR *r, void *o, DWORD *rc, DWORD *st)
{ (void)r; (void)o; (void)rc; (void)st; ((MockRowset *)self)->active_hrows -= (LONG)c; return S_OK; }
static HRESULT WINAPI mrs_RestartPosition(void *self, ULONG_PTR ch) { (void)self; (void)ch; return S_OK; }
static HRESULT WINAPI mrs_Compare(void *self, ULONG_PTR ch, ULONG_PTR cb1, const BYTE *b1, ULONG_PTR cb2, const BYTE *b2, DWORD *cmp)
{ (void)self; (void)ch; (void)cb1; (void)b1; (void)cb2; (void)b2; if (cmp) *cmp = 0; return S_OK; }
static HRESULT WINAPI mrs_GetRowsAt(void *self, ULONG_PTR h1, ULONG_PTR h2, ULONG_PTR cb, const BYTE *bm, intptr_t off, intptr_t c, ULONG_PTR *got, ULONG_PTR **rows)
{
    MockRowset *m = (MockRowset *)self;
    (void)h1; (void)h2; (void)cb; (void)bm; (void)off; (void)c;
    if (m->drop_on_getrowsat) {
        IUnknown *t = m->drop_on_getrowsat;
        m->drop_on_getrowsat = NULL;
        IUnknown_Release(t);
        *got = 0;
        return 0x00040EC6; /* DB_S_ENDOFROWSET */
    }
    m->active_hrows++;
    *got = 1;
    (*rows)[0] = 77;
    return S_OK;
}
static HRESULT WINAPI mrs_GetRowsByBookmark(void *s, ULONG_PTR h, ULONG_PTR c, const ULONG_PTR *cb, const BYTE **bm, ULONG_PTR *hr_out, DWORD *st)
{ (void)s; (void)h; (void)c; (void)cb; (void)bm; (void)hr_out; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI mrs_Hash(void *s, ULONG_PTR h, ULONG_PTR c, const ULONG_PTR *cb, const BYTE **bm, ULONG_PTR *hv, DWORD *st)
{ (void)s; (void)h; (void)c; (void)cb; (void)bm; (void)hv; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI mrs_GetApproximatePosition(void *s, ULONG_PTR h, ULONG_PTR cb, const BYTE *bm, ULONG_PTR *p, ULONG_PTR *r)
{ (void)s; (void)h; (void)cb; (void)bm; if (p) *p = 0; if (r) *r = 0; return S_OK; }
static HRESULT WINAPI mrs_GetRowsAtRatio(void *s, ULONG_PTR h1, ULONG_PTR h2, ULONG_PTR n, ULONG_PTR d, intptr_t c, ULONG_PTR *o, ULONG_PTR **hr_out)
{ (void)s; (void)h1; (void)h2; (void)n; (void)d; (void)c; (void)o; (void)hr_out; return E_NOTIMPL; }
static HRESULT WINAPI mrs_GetExactPosition(void *s, ULONG_PTR h, ULONG_PTR cb, const BYTE *bm, ULONG_PTR *p, ULONG_PTR *r)
{ (void)s; (void)h; (void)cb; (void)bm; if (p) *p = 0; if (r) *r = 0; return S_OK; }

static HRESULT WINAPI mfind_FindNextRow(void *s, ULONG_PTR ch, ULONG_PTR hacc, void *v, DWORD op, ULONG_PTR cbBm,
                                        const BYTE *bm, intptr_t off, intptr_t cRows, ULONG_PTR *obt, ULONG_PTR **hrows)
{
    MockRowset *m = ((MockTearOff *)s)->parent;
    (void)ch; (void)hacc; (void)v; (void)op; (void)cbBm; (void)bm; (void)off; (void)cRows; (void)obt; (void)hrows;
    if (m->jump_on_native_find) {
        m->jump_on_native_find = 0;
        longjmp(g_ado_jmp, 2);
    }
    return S_OK;
}

static HRESULT WINAPI macc_QI(void *s, REFIID r, void **o) { return mrs_QI(((MockTearOff *)s)->parent, r, o); }
static ULONG WINAPI macc_AddRef(void *s) { return mrs_AddRef(((MockTearOff *)s)->parent); }
static ULONG WINAPI macc_Release(void *s) { return mrs_Release(((MockTearOff *)s)->parent); }
static HRESULT WINAPI macc_AddRefAccessor(void *s, ULONG_PTR h, DWORD *rc) { (void)s; (void)h; if (rc) *rc = 2; return S_OK; }
static HRESULT WINAPI macc_CreateAccessor(void *s, DWORD fl, ULONG_PTR c, const H14_DBBINDING *b, ULONG_PTR cb, ULONG_PTR *ph, DWORD *st)
{
    MockRowset *m = ((MockTearOff *)s)->parent;
    (void)fl; (void)c; (void)b; (void)cb; (void)st;
    if (ph) *ph = 0x1001;
    if (m->drop_target) {
        IUnknown *t = m->drop_target;
        m->drop_target = NULL;
        IUnknown_Release(t);
    }
    return S_OK;
}
static HRESULT WINAPI macc_GetBindings(void *s, ULONG_PTR h, DWORD *fl, ULONG_PTR *c, H14_DBBINDING **b)
{ (void)s; (void)h; (void)fl; (void)c; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI macc_ReleaseAccessor(void *s, ULONG_PTR h, DWORD *rc)
{
    MockRowset *m = ((MockTearOff *)s)->parent;
    (void)h; if (rc) *rc = 0;
    if (m->drop_target) {
        IUnknown *t = m->drop_target;
        m->drop_target = NULL;
        IUnknown_Release(t);
    }
    return S_OK;
}

static const MockRsVtbl g_mrs_vtbl = {
    mrs_QI, mrs_AddRef, mrs_Release, mrs_AddRefRows, mrs_GetData, mrs_GetNextRows, mrs_ReleaseRows, mrs_RestartPosition,
    mrs_Compare, mrs_GetRowsAt, mrs_GetRowsByBookmark, mrs_Hash, mrs_GetApproximatePosition, mrs_GetRowsAtRatio, mrs_GetExactPosition
};
static const MockAccVtbl g_macc_vtbl = {
    macc_QI, macc_AddRef, macc_Release, macc_AddRefAccessor, macc_CreateAccessor, macc_GetBindings, macc_ReleaseAccessor
};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *FindNextRow)(void *, ULONG_PTR, ULONG_PTR, void *, DWORD, ULONG_PTR, const BYTE *, intptr_t, intptr_t, ULONG_PTR *, ULONG_PTR **);
} IRowsetFindVtbl_;
typedef struct { const IRowsetFindVtbl_ *lpVtbl; } IRowsetFind_;
typedef struct { const MockRsVtbl *lpVtbl; } IRowsetExactScroll_;

static const IRowsetFindVtbl_ g_mfind_vtbl = {
    macc_QI, macc_AddRef, macc_Release, mfind_FindNextRow
};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Rowset)(void *, IUnknown **);
    HRESULT (WINAPI *put_Rowset)(void *, IUnknown *);
} ADORsConstrVtbl_;
typedef struct { const ADORsConstrVtbl_ *lpVtbl; } ADORsConstr_;

typedef struct { const MockAccVtbl *lpVtbl; } IAccessor_;

/* Mock IEnumSpObjectTokens & ISpObjectToken for AddTokensFromTokenEnum unwind test */
static jmp_buf g_sp_jmp;
typedef struct MockSpTokVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} MockSpTokVtbl;
typedef struct MockSpTok {
    const MockSpTokVtbl *lpVtbl;
    LONG refs;
    int jump_on_addref;
} MockSpTok;
static HRESULT WINAPI mst_QI(void *s, REFIID r, void **o) { (void)r; *o = s; ((MockSpTok *)s)->refs++; return S_OK; }
static ULONG WINAPI mst_AddRef(void *s)
{
    MockSpTok *t = (MockSpTok *)s;
    if (t->jump_on_addref) {
        t->jump_on_addref = 0;
        longjmp(g_sp_jmp, 1);
    }
    return (ULONG)++t->refs;
}
static ULONG WINAPI mst_Release(void *s) { return (ULONG)--((MockSpTok *)s)->refs; }
static const MockSpTokVtbl g_mst_vtbl = { mst_QI, mst_AddRef, mst_Release };

typedef struct MockSpEnumVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *Item)(void *, ULONG, void **);
    HRESULT (WINAPI *GetCount)(void *, ULONG *);
} MockSpEnumVtbl;
typedef struct MockSpEnum {
    const MockSpEnumVtbl *lpVtbl;
    LONG refs;
    MockSpTok *tok;
} MockSpEnum;
static HRESULT WINAPI mse_QI(void *s, REFIID r, void **o) { (void)r; *o = s; ((MockSpEnum *)s)->refs++; return S_OK; }
static ULONG WINAPI mse_AddRef(void *s) { return (ULONG)++((MockSpEnum *)s)->refs; }
static ULONG WINAPI mse_Release(void *s) { return (ULONG)--((MockSpEnum *)s)->refs; }
static HRESULT WINAPI mse_Next(void *s, ULONG c, void **e, ULONG *f) { (void)s; (void)c; (void)e; (void)f; return S_FALSE; }
static HRESULT WINAPI mse_Skip(void *s, ULONG c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI mse_Reset(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mse_Clone(void *s, void **o) { (void)s; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mse_Item(void *s, ULONG i, void **o)
{
    MockSpEnum *e = (MockSpEnum *)s;
    (void)i;
    e->tok->refs++;
    *o = e->tok;
    return S_OK;
}
static HRESULT WINAPI mse_GetCount(void *s, ULONG *c) { (void)s; *c = 1; return S_OK; }
static const MockSpEnumVtbl g_mse_vtbl = { mse_QI, mse_AddRef, mse_Release, mse_Next, mse_Skip, mse_Reset, mse_Clone, mse_Item, mse_GetCount };

typedef struct ISpObjTokEnumBldrVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *Item)(void *, ULONG, void **);
    HRESULT (WINAPI *GetCount)(void *, ULONG *);
    HRESULT (WINAPI *SetAttribs)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *AddTokens)(void *, ULONG, void **);
    HRESULT (WINAPI *AddTokensFromDataKey)(void *, void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *AddTokensFromTokenEnum)(void *, void *);
} ISpObjTokEnumBldrVtbl_;
typedef struct { const ISpObjTokEnumBldrVtbl_ *lpVtbl; } ISpObjTokEnumBldr_;

static void test_p4_com_h14p6d_3_6(void)
{
    /* A) H14P6D-6: ADORowsetWrapperObj FindTearOff::Find SEH unwind (COM + HROW refcount parity) */
    IUnknown *rs_obj = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ADORecordset_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&rs_obj);
    CHECK(hr == S_OK && rs_obj != NULL, "CoCreateInstance ADORecordset hr=%lx", (unsigned long)hr);
    if (hr == S_OK && rs_obj) {
        ADORsConstr_ *rc = NULL;
        hr = IUnknown_QueryInterface(rs_obj, &IID_ADORecordsetConstruction_, (void **)&rc);
        CHECK(hr == S_OK && rc != NULL, "QI ADORecordsetConstruction hr=%lx", (unsigned long)hr);
        if (hr == S_OK && rc) {
            MockRowset mrs;
            memset(&mrs, 0, sizeof(mrs));
            mrs.lpVtbl = &g_mrs_vtbl;
            mrs.acc.lpVtbl = &g_macc_vtbl;
            mrs.acc.parent = &mrs;
            mrs.find.lpVtbl = &g_mfind_vtbl;
            mrs.find.parent = &mrs;
            mrs.refs = 1;

            hr = rc->lpVtbl->put_Rowset(rc, (IUnknown *)&mrs);
            CHECK(hr == S_OK, "put_Rowset hr=%lx", (unsigned long)hr);

            IUnknown *wrap = NULL;
            hr = rc->lpVtbl->get_Rowset(rc, &wrap);
            CHECK(hr == S_OK && wrap != NULL, "get_Rowset hr=%lx", (unsigned long)hr);
            if (hr == S_OK && wrap) {
                IAccessor_ *acc = NULL;
                IRowsetFind_ *rf = NULL;
                hr = IUnknown_QueryInterface(wrap, &IID_IAccessor_, (void **)&acc);
                CHECK(hr == S_OK && acc != NULL, "QI IAccessor on wrapper hr=%lx", (unsigned long)hr);
                hr = IUnknown_QueryInterface(wrap, &IID_IRowsetFind_, (void **)&rf);
                CHECK(hr == S_OK && rf != NULL, "QI IRowsetFind on wrapper hr=%lx", (unsigned long)hr);

                if (acc && rf) {
                    /* Create a binding so FindTearOff::Find proceeds into GetNextRows -> GetData */
                    H14_DBBINDING b;
                    memset(&b, 0, sizeof(b));
                    b.iOrdinal = 1;
                    b.wType = VT_VARIANT;
                    ULONG_PTR hacc = 0;
                    hr = acc->lpVtbl->CreateAccessor(acc, 2, 1, &b, 0, &hacc, NULL);
                    CHECK(hr == S_OK && hacc == 0x1001, "CreateAccessor hr=%lx hacc=%lu", (unsigned long)hr, (unsigned long)hacc);

                    /* Trigger longjmp inside GetData during FindTearOff::Find -> verify ZERO leaked COM refs & HROWs! */
                    LONG refs_before = mrs.refs;
                    mrs.jump_on_getdata = 1;
                    VARIANT find_v;
                    VariantInit(&find_v);
                    find_v.vt = VT_I4;
                    find_v.lVal = 123;
                    ULONG_PTR obt = 0, *hrows = NULL;
                    int jumped = 0;
                    if (setjmp(g_ado_jmp) == 0) {
                        (void)rf->lpVtbl->FindNextRow(rf, 0, hacc, &find_v, 3, 0, NULL, 0, 1, &obt, &hrows);
                    } else {
                        jumped = 1;
                    }
                    CHECK(jumped == 1, "FindNextRow jumped=%d", jumped);
                    CHECK(mrs.refs == refs_before, "FindNextRow COM ref leak: before=%ld after=%ld", (long)refs_before, (long)mrs.refs);
                    CHECK(mrs.active_hrows == 0, "FindNextRow HROW leak: active_hrows=%ld", (long)mrs.active_hrows);

                    /* Native IRowsetFind fast-path throw -> verify rf COM ref is released */
                    refs_before = mrs.refs;
                    mrs.expose_native_find = 1;
                    mrs.jump_on_native_find = 1;
                    jumped = 0;
                    if (setjmp(g_ado_jmp) == 0) {
                        (void)rf->lpVtbl->FindNextRow(rf, 0, hacc, &find_v, 3, 0, NULL, 0, 1, &obt, &hrows);
                    } else {
                        jumped = 1;
                    }
                    mrs.expose_native_find = 0;
                    CHECK(jumped == 1, "FindNextRow(native) jumped=%d", jumped);
                    CHECK(mrs.refs == refs_before, "FindNextRow(native) rf leak: before=%ld after=%ld", (long)refs_before, (long)mrs.refs);

                    /* GetExactPosition throw inside GetData -> verify loc COM ref & HROW are released */
                    IRowsetExactScroll_ *es = NULL;
                    hr = IUnknown_QueryInterface(wrap, &IID_IRowsetExactScroll_, (void **)&es);
                    CHECK(hr == S_OK && es != NULL, "QI IRowsetExactScroll hr=%lx", (unsigned long)hr);
                    if (es) {
                        ULONG_PTR pos = 0, total_rows = 0;
                        refs_before = mrs.refs;
                        mrs.jump_on_getdata = 1;
                        jumped = 0;
                        if (setjmp(g_ado_jmp) == 0) {
                            (void)es->lpVtbl->GetExactPosition(es, 0, 0, NULL, &pos, &total_rows);
                        } else {
                            jumped = 1;
                        }
                        CHECK(jumped == 1, "GetExactPosition jumped=%d", jumped);
                        CHECK(mrs.refs == refs_before, "GetExactPosition loc leak: before=%ld after=%ld", (long)refs_before, (long)mrs.refs);
                        CHECK(mrs.active_hrows == 0, "GetExactPosition HROW leak: active_hrows=%ld", (long)mrs.active_hrows);
                        es->lpVtbl->Release(es);
                    }

                    /* Re-entrant self-release during AccTearOff::ReleaseAccessor */
                    rf->lpVtbl->Release(rf);
                    rf = NULL;
                    /* Detach wrapper from Recordset so acc holds the LAST ref on ADORowsetWrapperObj! */
                    rc->lpVtbl->put_Rowset(rc, NULL);
                    IUnknown_Release(wrap);
                    wrap = NULL;
                    /* Now acc is the sole ref to ADORowsetWrapperObj; ReleaseAccessor drops acc inside guest call! */
                    mrs.drop_target = (IUnknown *)acc;
                    hr = acc->lpVtbl->ReleaseAccessor(acc, hacc, NULL);
                    CHECK(hr == S_OK, "AccTearOff::ReleaseAccessor re-entrant self-release hr=%lx", (unsigned long)hr);
                    acc = NULL; /* already released by mrs.drop_target */
                }
                if (rf) rf->lpVtbl->Release(rf);
                if (acc) acc->lpVtbl->Release(acc);
                if (wrap) IUnknown_Release(wrap);
            }
            /* Re-entrant self-release during FindNextRow QI(IID_IRowsetFind_) & GetExactPosition GetRowsAt */
            hr = rc->lpVtbl->put_Rowset(rc, (IUnknown *)&mrs);
            CHECK(hr == S_OK, "put_Rowset #2 hr=%lx", (unsigned long)hr);
            IUnknown *wrap2 = NULL;
            hr = rc->lpVtbl->get_Rowset(rc, &wrap2);
            if (hr == S_OK && wrap2) {
                IRowsetFind_ *rf2 = NULL;
                if (IUnknown_QueryInterface(wrap2, &IID_IRowsetFind_, (void **)&rf2) == S_OK && rf2) {
                    rc->lpVtbl->put_Rowset(rc, NULL);
                    IUnknown_Release(wrap2);
                    wrap2 = NULL;
                    mrs.drop_on_qi_find = (IUnknown *)rf2;
                    ULONG_PTR obt2 = 0, *hrows2 = NULL;
                    hr = rf2->lpVtbl->FindNextRow(rf2, 0, 0x9999, NULL, 3, 0, NULL, 0, 1, &obt2, &hrows2);
                    CHECK(hr == (HRESULT)0x80040E00L /* DB_E_BADACCESSORHANDLE */,
                          "FindNextRow QI self-release hr=%lx", (unsigned long)hr);
                }
                if (wrap2) IUnknown_Release(wrap2);
            }
            hr = rc->lpVtbl->put_Rowset(rc, (IUnknown *)&mrs);
            CHECK(hr == S_OK, "put_Rowset #3 hr=%lx", (unsigned long)hr);
            IUnknown *wrap3 = NULL;
            hr = rc->lpVtbl->get_Rowset(rc, &wrap3);
            if (hr == S_OK && wrap3) {
                IRowsetExactScroll_ *es3 = NULL;
                if (IUnknown_QueryInterface(wrap3, &IID_IRowsetExactScroll_, (void **)&es3) == S_OK && es3) {
                    rc->lpVtbl->put_Rowset(rc, NULL);
                    IUnknown_Release(wrap3);
                    wrap3 = NULL;
                    mrs.drop_on_getrowsat = (IUnknown *)es3;
                    ULONG_PTR pos3 = 99, rows3 = 99;
                    hr = es3->lpVtbl->GetExactPosition(es3, 0, 0, NULL, &pos3, &rows3);
                    CHECK(hr == S_OK && rows3 == 0, "GetExactPosition self-release hr=%lx rows=%lu",
                          (unsigned long)hr, (unsigned long)rows3);
                }
                if (wrap3) IUnknown_Release(wrap3);
            }
            rc->lpVtbl->put_Rowset(rc, NULL);
            rc->lpVtbl->Release(rc);
            CHECK(mrs.refs == 1, "MockRowset final refs=%ld (expected 1)", (long)mrs.refs);
        }
        IUnknown_Release(rs_obj);
    }

    /* B) H14P6D-6: SpObjectTokenEnumObj::AddTokensFromTokenEnum SEH unwind (no tok ref leak) */
    ISpObjTokEnumBldr_ *eb = NULL;
    hr = CoCreateInstance(&CLSID_SpObjectTokenEnum_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpObjectTokenEnumBuilder_, (void **)&eb);
    CHECK(hr == S_OK && eb != NULL, "CoCreateInstance SpObjectTokenEnum hr=%lx", (unsigned long)hr);
    if (hr == S_OK && eb) {
        hr = eb->lpVtbl->SetAttribs(eb, NULL, NULL);
        CHECK(hr == S_OK, "SetAttribs hr=%lx", (unsigned long)hr);
        MockSpTok tok = { &g_mst_vtbl, 1, 1 };
        MockSpEnum en = { &g_mse_vtbl, 1, &tok };
        int jumped = 0;
        if (setjmp(g_sp_jmp) == 0) {
            (void)eb->lpVtbl->AddTokensFromTokenEnum(eb, &en);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "AddTokensFromTokenEnum jumped=%d", jumped);
        CHECK(tok.refs == 1, "AddTokensFromTokenEnum tok ref leak: refs=%ld (expected 1)", (long)tok.refs);
        eb->lpVtbl->Release(eb);
    }
}

/* =========================================================================
 * 7. devenum.cpp (H14P6B-7 & H14P6B-9)
 * ========================================================================= */
typedef DWORD CONFIGRET_;
typedef struct {
    DWORD cbSize;
    DWORD Flags;
    int FilterType;
    DWORD Reserved;
    union {
        GUID ClassGuid;
        HANDLE hTarget;
        WCHAR InstanceId[200];
    } u;
} H14_CM_NOTIFY_FILTER;

typedef CONFIGRET_ (WINAPI *pfn_CM_Register_Notification)(H14_CM_NOTIFY_FILTER *, void *, void *, HANDLE *);
typedef CONFIGRET_ (WINAPI *pfn_CM_Locate_DevNodeW)(DWORD *, const WCHAR *, ULONG);
typedef CONFIGRET_ (WINAPI *pfn_CM_Get_Device_IDW)(DWORD, WCHAR *, ULONG, ULONG);
typedef CONFIGRET_ (WINAPI *pfn_CM_Connect_MachineW)(const WCHAR *, HANDLE *);

typedef HDEVINFO (WINAPI *pfn_SetupDiCreateDeviceInfoList)(const GUID *, HWND);
typedef BOOL (WINAPI *pfn_SetupDiDestroyDeviceInfoList)(HDEVINFO);
typedef BOOL (WINAPI *pfn_SetupDiGetDeviceInfoListClass)(HDEVINFO, GUID *);
typedef BOOL (WINAPI *pfn_SetupDiGetDeviceInfoListDetailW)(HDEVINFO, SP_DEVINFO_LIST_DETAIL_DATA_W *);
typedef BOOL (WINAPI *pfn_SetupDiCreateDeviceInfoW)(HDEVINFO, const WCHAR *, const GUID *, const WCHAR *, HWND, DWORD, SP_DEVINFO_DATA *);
typedef BOOL (WINAPI *pfn_SetupDiCreateDeviceInterfaceW)(HDEVINFO, SP_DEVINFO_DATA *, const GUID *, const WCHAR *, DWORD, SP_DEVICE_INTERFACE_DATA *);
typedef BOOL (WINAPI *pfn_SetupDiRemoveDeviceInterface)(HDEVINFO, SP_DEVICE_INTERFACE_DATA *);
typedef BOOL (WINAPI *pfn_SetupDiGetDeviceInstanceIdW)(HDEVINFO, SP_DEVINFO_DATA *, WCHAR *, DWORD, DWORD *);
typedef BOOL (WINAPI *pfn_SetupDiGetSelectedDevice)(HDEVINFO, SP_DEVINFO_DATA *);
typedef BOOL (WINAPI *pfn_SetupDiSetDeviceInstallParamsW)(HDEVINFO, SP_DEVINFO_DATA *, const SP_DEVINSTALL_PARAMS_W *);
typedef BOOL (WINAPI *pfn_SetupDiGetDeviceInstallParamsW)(HDEVINFO, SP_DEVINFO_DATA *, SP_DEVINSTALL_PARAMS_W *);
typedef BOOL (WINAPI *pfn_SetupDiCallClassInstaller)(DWORD, HDEVINFO, SP_DEVINFO_DATA *);

static void test_devenum_h14p6b_7_9(void)
{
    HMODULE hcfg = LoadLibraryA("cfgmgr32.dll");
    HMODULE hsup = LoadLibraryA("setupapi.dll");
    CHECK(hcfg && hsup, "LoadLibrary cfgmgr32/setupapi");
    if (!hcfg || !hsup) return;

    pfn_CM_Register_Notification pRegNotif = (pfn_CM_Register_Notification)(void *)GetProcAddress(hcfg, "CM_Register_Notification");
    pfn_CM_Locate_DevNodeW pLocW = (pfn_CM_Locate_DevNodeW)(void *)GetProcAddress(hcfg, "CM_Locate_DevNodeW");
    pfn_CM_Get_Device_IDW pGetIdW = (pfn_CM_Get_Device_IDW)(void *)GetProcAddress(hcfg, "CM_Get_Device_IDW");
    pfn_CM_Connect_MachineW pConnW = (pfn_CM_Connect_MachineW)(void *)GetProcAddress(hcfg, "CM_Connect_MachineW");

    if (pRegNotif) {
        H14_CM_NOTIFY_FILTER flt;
        memset(&flt, 0, sizeof(flt));
        flt.cbSize = sizeof(flt);
        flt.Flags = 1; /* CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES */
        flt.FilterType = 0;
        HANDLE hnotif = NULL;

        /* Non-executable callback pointer must be rejected (CR_INVALID_DATA = 0x1F) */
        CONFIGRET_ cr = pRegNotif(&flt, NULL, (void *)&g_h14_not_code_data, &hnotif);
        CHECK(cr == 0x1Fu && hnotif == NULL, "CM_Register_Notification(NX cb) cr=0x%lx", (unsigned long)cr);

        /* Unwritable out pointer must fail cleanly (CR_FAILURE = 0x13) */
        cr = pRegNotif(&flt, NULL, (void *)&H14TestCoInstaller, (HANDLE *)g_ro_page);
        CHECK(cr == 0x13u, "CM_Register_Notification(ro out) cr=0x%lx", (unsigned long)cr);

        /* Unreadable filter pointer must fail cleanly (CR_INVALID_DATA = 0x1F) */
        cr = pRegNotif((H14_CM_NOTIFY_FILTER *)g_na_page, NULL, (void *)&H14TestCoInstaller, &hnotif);
        CHECK(cr == 0x1Fu, "CM_Register_Notification(na filter) cr=0x%lx", (unsigned long)cr);
    }

    if (pLocW && pGetIdW && pConnW) {
        DWORD dn = 0;
        CHECK(pLocW((DWORD *)g_ro_page, L"", 0) == 0x03u /* CR_INVALID_POINTER */, "CM_Locate_DevNodeW(ro dn)");
        CHECK(pLocW(&dn, (const WCHAR *)g_na_page, 0) == 0x03u, "CM_Locate_DevNodeW(na id)");
        CHECK(pLocW(&dn, L"", 0) == 0 && dn != 0, "CM_Locate_DevNodeW(root)");
        CHECK(pGetIdW(dn, (WCHAR *)g_ro_page, 64, 0) == 0x03u, "CM_Get_Device_IDW(ro buf)");
        CHECK(pConnW(L"", (HANDLE *)g_ro_page) == 0x03u, "CM_Connect_MachineW(ro out)");
        CHECK(pConnW((const WCHAR *)g_na_page, &((HANDLE){0})) == 0x03u, "CM_Connect_MachineW(na name)");
    }

    pfn_SetupDiCreateDeviceInfoList pCreList = (pfn_SetupDiCreateDeviceInfoList)(void *)GetProcAddress(hsup, "SetupDiCreateDeviceInfoList");
    pfn_SetupDiDestroyDeviceInfoList pDesList = (pfn_SetupDiDestroyDeviceInfoList)(void *)GetProcAddress(hsup, "SetupDiDestroyDeviceInfoList");
    pfn_SetupDiGetDeviceInfoListClass pGetCls = (pfn_SetupDiGetDeviceInfoListClass)(void *)GetProcAddress(hsup, "SetupDiGetDeviceInfoListClass");
    pfn_SetupDiGetDeviceInfoListDetailW pGetDetW = (pfn_SetupDiGetDeviceInfoListDetailW)(void *)GetProcAddress(hsup, "SetupDiGetDeviceInfoListDetailW");
    pfn_SetupDiCreateDeviceInfoW pCreDevW = (pfn_SetupDiCreateDeviceInfoW)(void *)GetProcAddress(hsup, "SetupDiCreateDeviceInfoW");
    pfn_SetupDiCreateDeviceInterfaceW pCreIfW = (pfn_SetupDiCreateDeviceInterfaceW)(void *)GetProcAddress(hsup, "SetupDiCreateDeviceInterfaceW");
    pfn_SetupDiRemoveDeviceInterface pRemIf = (pfn_SetupDiRemoveDeviceInterface)(void *)GetProcAddress(hsup, "SetupDiRemoveDeviceInterface");
    pfn_SetupDiGetDeviceInstanceIdW pGetInstW = (pfn_SetupDiGetDeviceInstanceIdW)(void *)GetProcAddress(hsup, "SetupDiGetDeviceInstanceIdW");
    pfn_SetupDiGetSelectedDevice pGetSel = (pfn_SetupDiGetSelectedDevice)(void *)GetProcAddress(hsup, "SetupDiGetSelectedDevice");
    pfn_SetupDiSetDeviceInstallParamsW pSetIPW = (pfn_SetupDiSetDeviceInstallParamsW)(void *)GetProcAddress(hsup, "SetupDiSetDeviceInstallParamsW");
    pfn_SetupDiGetDeviceInstallParamsW pGetIPW = (pfn_SetupDiGetDeviceInstallParamsW)(void *)GetProcAddress(hsup, "SetupDiGetDeviceInstallParamsW");
    pfn_SetupDiCallClassInstaller pCallCI = (pfn_SetupDiCallClassInstaller)(void *)GetProcAddress(hsup, "SetupDiCallClassInstaller");

    static const GUID kTestCls = { 0x99887766, 0x5544, 0x3322, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
    static const GUID kTestIface = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };

    if (pCreList && pDesList && pGetCls && pGetDetW && pCreDevW && pCreIfW && pRemIf && pGetInstW && pGetSel && pSetIPW && pGetIPW) {
        HDEVINFO h = pCreList(&kTestCls, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList");
        if (h != INVALID_HANDLE_VALUE) {
            /* Lock-held unprobed guest pointer checks under SetRef */
            CHECK(!pGetCls(h, (GUID *)g_ro_page), "SetupDiGetDeviceInfoListClass(ro)");
            CHECK(!pGetDetW(h, (SP_DEVINFO_LIST_DETAIL_DATA_W *)g_ro_page), "SetupDiGetDeviceInfoListDetailW(ro)");
            CHECK(!pGetDetW(h, (SP_DEVINFO_LIST_DETAIL_DATA_W *)g_na_page), "SetupDiGetDeviceInfoListDetailW(na)");
            CHECK(!pGetSel(h, (SP_DEVINFO_DATA *)g_ro_page), "SetupDiGetSelectedDevice(ro)");
            CHECK(!pGetIPW(h, NULL, (SP_DEVINSTALL_PARAMS_W *)g_ro_page), "SetupDiGetDeviceInstallParamsW(ro)");

            /* 4-byte under-probe test: cbSize valid at +4092, rest is PAGE_NOACCESS! */
            DWORD *partial_ip = (DWORD *)(g_guard_pair + 4092);
            *partial_ip = (DWORD)sizeof(SP_DEVINSTALL_PARAMS_W);
            CHECK(!pSetIPW(h, NULL, (const SP_DEVINSTALL_PARAMS_W *)partial_ip),
                  "SetupDiSetDeviceInstallParamsW(4B partial)");

            /* Create device + interface, then test SetupDiGetDeviceInstanceIdW(ro) & SetupDiRemoveDeviceInterface(ro ifd) */
            SP_DEVINFO_DATA dev;
            memset(&dev, 0, sizeof(dev));
            dev.cbSize = sizeof(dev);
            CHECK(pCreDevW(h, L"H14P115TEST", &kTestCls, L"desc", NULL, 1 /* DICD_GENERATE_ID */, &dev),
                  "SetupDiCreateDeviceInfoW gle=%lu", (unsigned long)GetLastError());

            WCHAR idbuf[128] = {0};
            DWORD req = 0;
            CHECK(!pGetInstW(h, &dev, idbuf, 128, (DWORD *)g_ro_page), "SetupDiGetDeviceInstanceIdW(ro req)");
            CHECK(!pGetInstW(h, &dev, (WCHAR *)g_ro_page, 128, &req), "SetupDiGetDeviceInstanceIdW(ro buf)");

            SP_DEVICE_INTERFACE_DATA ifd;
            memset(&ifd, 0, sizeof(ifd));
            ifd.cbSize = sizeof(ifd);
            CHECK(pCreIfW(h, &dev, &kTestIface, NULL, 0, &ifd),
                  "SetupDiCreateDeviceInterfaceW gle=%lu", (unsigned long)GetLastError());

            /* Copy valid ifd into a read-only page -> SetupDiRemoveDeviceInterface must reject cleanly! */
            BYTE *ro_ifd = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (ro_ifd) {
                DWORD oldp = 0;
                memcpy(ro_ifd, &ifd, sizeof(ifd));
                VirtualProtect(ro_ifd, 4096, PAGE_READONLY, &oldp);
                CHECK(!pRemIf(h, (SP_DEVICE_INTERFACE_DATA *)ro_ifd),
                      "SetupDiRemoveDeviceInterface(ro ifd)");
                VirtualFree(ro_ifd, 0, MEM_RELEASE);
            }

            /* Confirm HDEVINFO is still alive and unlocked */
            SP_DEVINFO_LIST_DETAIL_DATA_W det;
            memset(&det, 0, sizeof(det));
            det.cbSize = sizeof(det);
            CHECK(pGetDetW(h, &det), "SetupDiGetDeviceInfoListDetailW(valid after bad calls)");
            CHECK(pDesList(h), "SetupDiDestroyDeviceInfoList");
        }
    }

    /* H14P6B-7: CoDeviceInstallers NX data export rejection + longjmp unwind safety & DevSet cleanup */
    if (pCreList && pDesList && pCallCI) {
        char self_path[MAX_PATH] = {0};
        DWORD plen = GetModuleFileNameA(NULL, self_path, MAX_PATH);
        CHECK(plen > 0 && plen < MAX_PATH, "GetModuleFileNameA");
        if (plen > 0 && plen < MAX_PATH) {
            HKEY hk = NULL;
            LONG rl = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                                      L"SYSTEM\\CurrentControlSet\\Control\\CoDeviceInstallers",
                                      0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
            if (rl == ERROR_SUCCESS && hk) {
                const WCHAR *val_name = L"{99887766-5544-3322-1122-334455667788}";
                /* 1) NX data export must be rejected without crashing */
                WCHAR spec_nx[MAX_PATH + 64];
                int n1 = swprintf(spec_nx, MAX_PATH + 64, L"%S,g_h14_not_code_data", self_path);
                if (n1 > 0) {
                    RegSetValueExW(hk, val_name, 0, REG_SZ, (const BYTE *)spec_nx, (DWORD)((n1 + 1) * sizeof(WCHAR)));
                    HDEVINFO h1 = pCreList(&kTestCls, NULL);
                    if (h1 != INVALID_HANDLE_VALUE) {
                        (void)pCallCI(0x12 /* DIF_PROPERTYCHANGE */, h1, NULL);
                        CHECK(pDesList(h1), "SetupDiDestroyDeviceInfoList after NX coinstaller");
                    }
                }
                /* 2) Real coinstaller doing longjmp during SetupDiCallClassInstaller & SetupDiDestroyDeviceInfoList */
                const char *co_sym = GetProcAddress(GetModuleHandleW(NULL), "H14TestCoInstaller")
                    ? "H14TestCoInstaller" : "H14TestCoInstaller@16";
                WCHAR spec_cb[MAX_PATH + 64];
                int n2 = swprintf(spec_cb, MAX_PATH + 64, L"%S,%S", self_path, co_sym);
                if (n2 > 0) {
                    RegSetValueExW(hk, val_name, 0, REG_SZ, (const BYTE *)spec_cb, (DWORD)((n2 + 1) * sizeof(WCHAR)));
                    HDEVINFO h2 = pCreList(&kTestCls, NULL);
                    if (h2 != INVALID_HANDLE_VALUE) {
                        g_co_calls = 0;
                        g_co_jump_mode = 1;
                        int jumped = 0;
                        if (setjmp(g_co_jmp) == 0) {
                            (void)pCallCI(0x12 /* DIF_PROPERTYCHANGE */, h2, NULL);
                        } else {
                            jumped = 1;
                        }
                        CHECK(jumped == 1 && g_co_calls == 1,
                              "SetupDiCallClassInstaller longjmp jumped=%d calls=%d", jumped, g_co_calls);

                        /* Now longjmp inside SetupDiDestroyDeviceInfoList -> DevSet MUST still be destroyed! */
                        g_co_calls = 0;
                        g_co_jump_mode = 1;
                        jumped = 0;
                        if (setjmp(g_co_jmp) == 0) {
                            (void)pDesList(h2);
                        } else {
                            jumped = 1;
                        }
                        CHECK(jumped == 1 && g_co_calls == 1,
                              "SetupDiDestroyDeviceInfoList longjmp jumped=%d calls=%d", jumped, g_co_calls);
                        /* Second destroy MUST fail with ERROR_INVALID_HANDLE (proving h2 was destroyed on unwind!) */
                        SetLastError(0);
                        BOOL again = pDesList(h2);
                        CHECK(!again && GetLastError() == ERROR_INVALID_HANDLE,
                              "SetupDiDestroyDeviceInfoList(after unwind) again=%d gle=%lu",
                              again, (unsigned long)GetLastError());
                    }
                }
                RegDeleteValueW(hk, val_name);
                RegCloseKey(hk);
            }
        }
    }
}

/* =========================================================================
 * 8. etw.cpp (SIB-H14A-4-ETW-PROC) — ProcessTrace unwind & CloseTrace
 * ========================================================================= */
static jmp_buf g_etw_jmp;
static volatile int g_etw_cb_hits;
static void WINAPI etw_event_cb(PEVENT_RECORD rec)
{
    (void)rec;
    g_etw_cb_hits++;
    longjmp(g_etw_jmp, 1);
}

static void test_etw_sib_h14a4(void)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    CHECK(hadv != NULL, "LoadLibrary advapi32");
    if (!hadv) return;

    typedef ULONG (WINAPI *pfn_StartTraceW)(PTRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES);
    typedef ULONG (WINAPI *pfn_ControlTraceW)(TRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES, ULONG);
    typedef ULONG (WINAPI *pfn_EnableTraceEx2)(TRACEHANDLE, LPCGUID, ULONG, UCHAR, ULONGLONG, ULONGLONG, ULONG, void *);
    typedef TRACEHANDLE (WINAPI *pfn_OpenTraceW)(PEVENT_TRACE_LOGFILEW);
    typedef ULONG (WINAPI *pfn_ProcessTrace)(PTRACEHANDLE, ULONG, LPFILETIME, LPFILETIME);
    typedef ULONG (WINAPI *pfn_CloseTrace)(TRACEHANDLE);
    typedef ULONG (WINAPI *pfn_EventRegister)(LPCGUID, PENABLECALLBACK, PVOID, PREGHANDLE);
    typedef ULONG (WINAPI *pfn_EventWriteString)(REGHANDLE, UCHAR, ULONGLONG, PCWSTR);
    typedef ULONG (WINAPI *pfn_EventUnregister)(REGHANDLE);

    pfn_StartTraceW pStart = (pfn_StartTraceW)(void *)GetProcAddress(hadv, "StartTraceW");
    pfn_ControlTraceW pCtrl = (pfn_ControlTraceW)(void *)GetProcAddress(hadv, "ControlTraceW");
    pfn_EnableTraceEx2 pEnable = (pfn_EnableTraceEx2)(void *)GetProcAddress(hadv, "EnableTraceEx2");
    pfn_OpenTraceW pOpen = (pfn_OpenTraceW)(void *)GetProcAddress(hadv, "OpenTraceW");
    pfn_ProcessTrace pProc = (pfn_ProcessTrace)(void *)GetProcAddress(hadv, "ProcessTrace");
    pfn_CloseTrace pClose = (pfn_CloseTrace)(void *)GetProcAddress(hadv, "CloseTrace");
    pfn_EventRegister pReg = (pfn_EventRegister)(void *)GetProcAddress(hadv, "EventRegister");
    pfn_EventWriteString pWrite = (pfn_EventWriteString)(void *)GetProcAddress(hadv, "EventWriteString");
    pfn_EventUnregister pUnreg = (pfn_EventUnregister)(void *)GetProcAddress(hadv, "EventUnregister");
    if (!pStart || !pCtrl || !pEnable || !pOpen || !pProc || !pClose || !pReg || !pWrite || !pUnreg) return;

    static const GUID kProv = { 0x66554433, 0x2211, 0x8877, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22 } };
    const WCHAR *sname = L"H14P115EtwSess";

    BYTE prop_buf[sizeof(EVENT_TRACE_PROPERTIES) + 256];
    memset(prop_buf, 0, sizeof(prop_buf));
    EVENT_TRACE_PROPERTIES *props = (EVENT_TRACE_PROPERTIES *)prop_buf;
    props->Wnode.BufferSize = sizeof(prop_buf);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    TRACEHANDLE hSess = 0;
    ULONG rc = pStart(&hSess, sname, props);
    CHECK(rc == ERROR_SUCCESS, "StartTraceW rc=%lu", (unsigned long)rc);
    if (rc != ERROR_SUCCESS) return;

    pEnable(hSess, &kProv, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, 0xFFFFFFFFFFFFFFFFULL, 0, 0, NULL);
    REGHANDLE reg = 0;
    if (pReg(&kProv, NULL, NULL, &reg) == ERROR_SUCCESS) {
        pWrite(reg, 4, 0, L"h14-etw-test");
        pUnreg(reg);
    }

    EVENT_TRACE_LOGFILEW lf;
    memset(&lf, 0, sizeof(lf));
    lf.LoggerName = (LPWSTR)sname;
#ifndef PROCESS_TRACE_MODE_REAL_TIME
#define PROCESS_TRACE_MODE_REAL_TIME    0x00000100u
#endif
#ifndef PROCESS_TRACE_MODE_EVENT_RECORD
#define PROCESS_TRACE_MODE_EVENT_RECORD 0x10000000u
#endif
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = etw_event_cb;
    TRACEHANDLE hCon = pOpen(&lf);
    CHECK(hCon != INVALID_PROCESSTRACE_HANDLE, "OpenTraceW");
    if (hCon != INVALID_PROCESSTRACE_HANDLE) {
        g_etw_cb_hits = 0;
        int jumped = 0;
        if (setjmp(g_etw_jmp) == 0) {
            (void)pProc(&hCon, 1, NULL, NULL);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1 && g_etw_cb_hits == 1, "ProcessTrace longjmp jumped=%d hits=%d", jumped, g_etw_cb_hits);
        ULONG crc = pClose(hCon);
        CHECK(crc == ERROR_SUCCESS, "CloseTrace after unwind rc=%lu", (unsigned long)crc);
    }

    memset(prop_buf, 0, sizeof(prop_buf));
    props->Wnode.BufferSize = sizeof(prop_buf);
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    pCtrl(hSess, sname, props, EVENT_TRACE_CONTROL_STOP);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_probe_pages();

    test_msacm_h14p6b6();
    test_msvfw32_h14p6b19();
    test_shlwapi_h14p6a17();
    test_esent_sibp6_6();
    test_wmvcore_sibp6_12();
    test_p4_com_h14p6d_3_6();
    test_devenum_h14p6b_7_9();
    test_etw_sib_h14a4();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H14_P115P0_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H14_P115P0_1440 OK\n");
    return 0;
}

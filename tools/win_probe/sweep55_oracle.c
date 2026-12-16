/*
 * sweep55_oracle.c - Sweep Pack 55: Multi-Step Core & Satellite Library Fuzzer #21
 *
 * Covers DDEML, clipboard/OLE clipboard, winspool/comdlg32, EMF/paths and shader/ddraw/GL
 * entry points (200 x 5 = 1,000 steps):
 *   1. fuzz.dde       (200 steps): user32 DDEML (DdeInitializeW, DdeCreateStringHandleW,
 *                                  DdeQueryStringW, DdeCmpStringHandles, DdeKeepStringHandle,
 *                                  DdeFreeStringHandle, DdeCreateDataHandle, DdeAddData,
 *                                  DdeAccessData/DdeUnaccessData, DdeGetData, DdeFreeDataHandle,
 *                                  DdeGetLastError, DdeUninitialize)
 *   2. fuzz.clip_ole  (200 steps): user32 clipboard (Open/Empty/Set/Get/IsFormatAvailable/Count/
 *                                  Enum/RegisterFormat/GetFormatName/Close/GetOwner) + ole32
 *                                  (OleInitialize, OleSetClipboard, OleGetClipboard,
 *                                  OleFlushClipboard, OleIsCurrentClipboard) + HGLOBAL round trips
 *   3. fuzz.print_dlg (200 steps): winspool.drv (OpenPrinterW, ClosePrinter, GetDefaultPrinterW,
 *                                  GetPrinterDriverDirectoryW, EnumMonitorsW, AddFormW) + comdlg32
 *                                  (CommDlgExtendedError, ChooseColorW, GetOpenFileNameW,
 *                                  GetSaveFileNameW, PageSetupDlgW, PrintDlgW, PrintDlgExW) with
 *                                  invalid struct sizes only, so no modal dialog can ever open
 *   4. fuzz.gdi_meta  (200 steps): gdi32 paths on a 64x64 DIB (BeginPath, MoveToEx, LineTo,
 *                                  PolyBezierTo, Rectangle, Ellipse, EndPath, CloseFigure,
 *                                  FlattenPath, WidenPath, GetPath, StrokeAndFillPath, AbortPath)
 *                                  + EMF (CreateEnhMetaFileW, CloseEnhMetaFile, GetEnhMetaFileBits,
 *                                  SetEnhMetaFileBits, GetEnhMetaFileHeader, PlayEnhMetaFile,
 *                                  CopyEnhMetaFileW, DeleteEnhMetaFile)
 *   5. fuzz.d3d_comp  (200 steps): d3dcompiler_47.dll (D3DCreateBlob, D3DPreprocess, D3DCompile,
 *                                  D3DReflect, D3DDisassemble, D3DStripShader) + ddraw.dll
 *                                  (DirectDrawCreate/Ex invalid args) + gdi32/opengl32
 *                                  (ChoosePixelFormat/DescribePixelFormat/wglCreateContext invalid)
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress).
 * All rng_u32() calls explicitly sequenced. Each domain seeds g_rng independently. A missing DLL
 * or export logs "noapi" rows so every pack always emits exactly 1,000 rows. Only deterministic
 * fields are logged: status codes, GLE, invariants and content hashes (no pointers, PIDs, names
 * or machine-specific counts; EMF headers skip the reference-device metrics).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <ddeml.h>
#include <commdlg.h>
#include <winspool.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x544954414E494155ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static void emit_gle(const char *key, const char *val, DWORD gle)
{
    char e[16];
    snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
    emit(key, val, e, "-");
}

/* Per-step guard: an exception the API leaves unhandled (AV, SXS early deactivation, ...) becomes an
 * "exc:<code>" row instead of ending the pack, so every run still logs all 1,000 rows. Only
 * error-severity system codes are caught (not debug/C++/RPC codes). MSVC (the Windows CI build) uses
 * SEH, so it sees only exceptions the API did not handle itself; MinGW uses a first-chance VEH +
 * longjmp. The inner one-pass loop keeps `continue` in step bodies working. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c)) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

typedef void (*VFN)(void);
static VFN gp(HMODULE m, const char *n) { return m ? (VFN)GetProcAddress(m, n) : NULL; }

static uint32_t fnv(const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    uint32_t h = 2166136261u;
    while (n--) { h ^= *b++; h *= 16777619u; }
    return h;
}

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

#define BOGUS_HANDLE ((HANDLE)(ULONG_PTR)0xDEAD0u)

/* =========================================================================
 * DOMAIN 1: DDEML string & data handles (user32.dll) (200 steps)
 * ========================================================================= */
static HDDEDATA CALLBACK dde_cb(UINT t, UINT f, HCONV c, HSZ a, HSZ b, HDDEDATA d, ULONG_PTR x, ULONG_PTR y)
{
    (void)t; (void)f; (void)c; (void)a; (void)b; (void)d; (void)x; (void)y;
    return NULL;
}

static void fuzz_dde(void)
{
    g_rng = 0x4444454D4C353531ULL;
    HMODULE u = LoadLibraryA("user32.dll");
    typedef UINT     (WINAPI *PFN_Init)(DWORD *, PFNCALLBACK, DWORD, DWORD);
    typedef BOOL     (WINAPI *PFN_Uninit)(DWORD);
    typedef HSZ      (WINAPI *PFN_CrStr)(DWORD, LPCWSTR, int);
    typedef DWORD    (WINAPI *PFN_QStr)(DWORD, HSZ, LPWSTR, DWORD, int);
    typedef int      (WINAPI *PFN_Cmp)(HSZ, HSZ);
    typedef BOOL     (WINAPI *PFN_StrOp)(DWORD, HSZ);
    typedef HDDEDATA (WINAPI *PFN_CrData)(DWORD, LPBYTE, DWORD, DWORD, HSZ, UINT, UINT);
    typedef HDDEDATA (WINAPI *PFN_Add)(HDDEDATA, LPBYTE, DWORD, DWORD);
    typedef LPBYTE   (WINAPI *PFN_Acc)(HDDEDATA, LPDWORD);
    typedef DWORD    (WINAPI *PFN_Get)(HDDEDATA, LPBYTE, DWORD, DWORD);
    typedef BOOL     (WINAPI *PFN_DOp)(HDDEDATA);
    typedef UINT     (WINAPI *PFN_Gle)(DWORD);
    PFN_Init   pInit   = (PFN_Init)gp(u, "DdeInitializeW");
    PFN_Uninit pUninit = (PFN_Uninit)gp(u, "DdeUninitialize");
    PFN_CrStr  pCrStr  = (PFN_CrStr)gp(u, "DdeCreateStringHandleW");
    PFN_QStr   pQStr   = (PFN_QStr)gp(u, "DdeQueryStringW");
    PFN_Cmp    pCmp    = (PFN_Cmp)gp(u, "DdeCmpStringHandles");
    PFN_StrOp  pKeep   = (PFN_StrOp)gp(u, "DdeKeepStringHandle");
    PFN_StrOp  pFreeS  = (PFN_StrOp)gp(u, "DdeFreeStringHandle");
    PFN_CrData pCrData = (PFN_CrData)gp(u, "DdeCreateDataHandle");
    PFN_Add    pAdd    = (PFN_Add)gp(u, "DdeAddData");
    PFN_Acc    pAcc    = (PFN_Acc)gp(u, "DdeAccessData");
    PFN_Get    pGet    = (PFN_Get)gp(u, "DdeGetData");
    PFN_DOp    pUnacc  = (PFN_DOp)gp(u, "DdeUnaccessData");
    PFN_DOp    pFreeD  = (PFN_DOp)gp(u, "DdeFreeDataHandle");
    PFN_Gle    pGle    = (PFN_Gle)gp(u, "DdeGetLastError");
    int ok = pInit && pUninit && pCrStr && pQStr && pCmp && pKeep && pFreeS && pCrData &&
             pAdd && pAcc && pGet && pUnacc && pFreeD && pGle;

    /* Global atoms are case-insensitive: slots 0/1 must compare equal. */
    static const WCHAR *const kS[6] = { L"TitaniaDde", L"titaniadde", L"Topic_A", L"Item.42", L"x", L"SW55_SYSTEM" };
    HSZ hsz[6] = { 0 };
    int ref[6] = { 0 };
    HDDEDATA dat[4] = { 0 };
    DWORD dlen[4] = { 0 };
    DWORD inst = 0;
    if (ok) pInit(&inst, dde_cb, APPCMD_CLIENTONLY, 0);

    for (int step = 0; step < 200; step++) {
        char k[40], val[128];
        snprintf(k, sizeof(k), "fuzz.dde.%03d", step);
        STEP_TRY
        uint32_t op = rng_u32(13);
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }

        if (op == 0) {
            uint32_t slot = rng_u32(6);
            uint32_t si = rng_u32(6);
            while (ref[slot] > 0) { pFreeS(inst, hsz[slot]); ref[slot]--; }
            hsz[slot] = pCrStr(inst, kS[si], CP_WINUNICODE);
            ref[slot] = hsz[slot] ? 1 : 0;
            UINT e = pGle(inst);
            snprintf(val, sizeof(val), "cs:%u:%u:%d", slot, si, hsz[slot] != 0);
            emit_gle(k, val, e);
        } else if (op == 1) {
            uint32_t slot = rng_u32(6);
            uint32_t mode = rng_u32(3);
            static const DWORD kCch[3] = { 0, 4, 64 };
            WCHAR buf[64];
            memset(buf, 0xCC, sizeof(buf));
            DWORD r = pQStr(inst, hsz[slot], mode ? buf : NULL, kCch[mode], CP_WINUNICODE);
            uint32_t h = mode ? fnv(buf, kCch[mode] * sizeof(WCHAR)) : 0;
            snprintf(val, sizeof(val), "qs:%u:%u:%lu:%08X", slot, mode, (unsigned long)r, (unsigned)h);
            emit_gle(k, val, pGle(inst));
        } else if (op == 2) {
            uint32_t a = rng_u32(6);
            uint32_t b = rng_u32(6);
            int r = pCmp(hsz[a], hsz[b]);
            /* Non-zero handles order by atom value (machine-specific): log only equality for them. */
            int shown = (r == 0) ? 0 : ((!hsz[a] || !hsz[b]) ? r : 9);
            snprintf(val, sizeof(val), "cmp:%u:%u:%d", a, b, shown);
            emit(k, val, "0", "-");
        } else if (op == 3) {
            uint32_t slot = rng_u32(6);
            BOOL r = pKeep(inst, hsz[slot]);
            if (r && hsz[slot]) ref[slot]++;
            snprintf(val, sizeof(val), "keep:%u:%d:%d", slot, (int)r, ref[slot]);
            emit_gle(k, val, pGle(inst));
        } else if (op == 4) {
            uint32_t slot = rng_u32(6);
            BOOL r = pFreeS(inst, hsz[slot]);
            if (r && hsz[slot] && --ref[slot] == 0) hsz[slot] = 0;
            snprintf(val, sizeof(val), "frees:%u:%d:%d", slot, (int)r, ref[slot]);
            emit_gle(k, val, pGle(inst));
        } else if (op == 5) {
            uint32_t ds = rng_u32(4);
            uint32_t len = rng_u32(48);
            uint32_t fmt = rng_u32(2) ? CF_TEXT : CF_UNICODETEXT;
            uint32_t own = rng_u32(2);
            uint32_t item = rng_u32(7);
            BYTE buf[48];
            for (uint32_t i = 0; i < len; i++) { uint32_t v = rng_u32(256); buf[i] = (BYTE)v; }
            if (dat[ds]) pFreeD(dat[ds]);
            dat[ds] = pCrData(inst, buf, len, 0, item < 6 ? hsz[item] : 0, fmt, own ? HDATA_APPOWNED : 0);
            dlen[ds] = dat[ds] ? len : 0;
            snprintf(val, sizeof(val), "cd:%u:%u:%u:%u:%d", ds, len, fmt, own, dat[ds] != 0);
            emit_gle(k, val, pGle(inst));
        } else if (op == 6) {
            /* Offsets stay inside the written range so no uninitialised gap is ever hashed. */
            uint32_t ds = rng_u32(4);
            uint32_t off = rng_u32(dlen[ds] + 1);
            uint32_t n = rng_u32(32) + 1;
            BYTE buf[32];
            for (uint32_t i = 0; i < n; i++) { uint32_t v = rng_u32(256); buf[i] = (BYTE)v; }
            HDDEDATA r = pAdd(dat[ds], buf, n, off);
            if (r) { dat[ds] = r; if (off + n > dlen[ds]) dlen[ds] = off + n; }
            snprintf(val, sizeof(val), "add:%u:%u:%u:%d:%lu", ds, off, n, r != 0, (unsigned long)dlen[ds]);
            emit_gle(k, val, pGle(inst));
        } else if (op == 7) {
            uint32_t ds = rng_u32(4);
            DWORD cb = 0;
            LPBYTE p = pAcc(dat[ds], &cb);
            uint32_t h = p ? fnv(p, cb < dlen[ds] ? cb : dlen[ds]) : 0;
            BOOL ur = p ? pUnacc(dat[ds]) : FALSE;
            snprintf(val, sizeof(val), "acc:%u:%d:%lu:%08X:%d", ds, p != NULL, (unsigned long)cb, (unsigned)h, (int)ur);
            emit_gle(k, val, pGle(inst));
        } else if (op == 8) {
            uint32_t ds = rng_u32(4);
            uint32_t mode = rng_u32(3);
            uint32_t off = rng_u32(8);
            BYTE buf[16];
            memset(buf, 0, sizeof(buf));
            DWORD r = pGet(dat[ds], mode ? buf : NULL, mode == 2 ? 4u : 16u, off);
            uint32_t h = (mode && r <= sizeof(buf)) ? fnv(buf, r) : 0;
            snprintf(val, sizeof(val), "get:%u:%u:%u:%lu:%08X", ds, mode, off, (unsigned long)r, (unsigned)h);
            emit_gle(k, val, pGle(inst));
        } else if (op == 9) {
            uint32_t ds = rng_u32(4);
            BOOL r = pFreeD(dat[ds]);
            dat[ds] = 0;
            dlen[ds] = 0;
            snprintf(val, sizeof(val), "freed:%u:%d", ds, (int)r);
            emit_gle(k, val, pGle(inst));
        } else if (op == 10) {
            UINT e1 = pGle(inst);
            UINT e2 = pGle(inst);
            snprintf(val, sizeof(val), "gle:%X:%X", e1, e2);
            emit(k, val, "0", "-");
        } else if (op == 11) {
            uint32_t v = rng_u32(3);
            DWORD bad = 0x0BAD0BADu;
            if (v == 0) {
                HSZ h = pCrStr(bad, L"q", CP_WINUNICODE);
                snprintf(val, sizeof(val), "bad_cs:%d", h != 0);
                emit_gle(k, val, pGle(bad));
            } else if (v == 1) {
                DWORD id = 0;
                UINT r = pInit(&id, NULL, APPCMD_CLIENTONLY, 0);
                if (r == DMLERR_NO_ERROR && id) pUninit(id);
                snprintf(val, sizeof(val), "bad_init:%X", r);
                emit(k, val, "0", "-");
            } else {
                BOOL r = pUninit(bad);
                snprintf(val, sizeof(val), "bad_uninit:%d", (int)r);
                emit(k, val, "0", "-");
            }
        } else {
            uint32_t re = rng_u32(4);
            if (re == 0) {
                /* Uninitialize frees every string/data handle of the instance. */
                BOOL r = pUninit(inst);
                memset(hsz, 0, sizeof(hsz)); memset(ref, 0, sizeof(ref));
                memset(dat, 0, sizeof(dat)); memset(dlen, 0, sizeof(dlen));
                inst = 0;
                UINT ir = pInit(&inst, dde_cb, APPCMD_CLIENTONLY, 0);
                snprintf(val, sizeof(val), "reinit:%d:%X", (int)r, ir);
            } else {
                UINT e = pGle(inst);
                snprintf(val, sizeof(val), "gle2:%X", e);
            }
            emit(k, val, "0", "-");
        }
        STEP_END(k)
    }
    if (ok) {
        for (int i = 0; i < 4; i++) if (dat[i]) pFreeD(dat[i]);
        pUninit(inst);
    }
}

/* =========================================================================
 * DOMAIN 2: Clipboard + OLE clipboard + HGLOBAL (user32/ole32/shell32) (200 steps)
 * ========================================================================= */
static const GUID SW_IID_IUnknown    = { 0x00000000u, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID SW_IID_IDataObject = { 0x0000010Eu, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

typedef HRESULT (WINAPI *PFN_StdEnumFmt)(UINT, const FORMATETC *, IEnumFORMATETC **);
static PFN_StdEnumFmt g_std_enum_fmt;
static WCHAR g_do_text[32] = L"OleSourceText";
static LONG g_do_ref = 1;

/* Minimal static IDataObject offering exactly CF_UNICODETEXT/TYMED_HGLOBAL. */
static HRESULT STDMETHODCALLTYPE do_QueryInterface(IDataObject *t, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (!memcmp(riid, &SW_IID_IUnknown, sizeof(GUID)) || !memcmp(riid, &SW_IID_IDataObject, sizeof(GUID))) {
        *ppv = t;
        InterlockedIncrement(&g_do_ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE do_AddRef(IDataObject *t) { (void)t; return (ULONG)InterlockedIncrement(&g_do_ref); }
static ULONG STDMETHODCALLTYPE do_Release(IDataObject *t) { (void)t; return (ULONG)InterlockedDecrement(&g_do_ref); }
static HRESULT STDMETHODCALLTYPE do_GetData(IDataObject *t, FORMATETC *f, STGMEDIUM *m)
{
    (void)t;
    if (!f || !m) return E_INVALIDARG;
    if (f->cfFormat != CF_UNICODETEXT) return DV_E_FORMATETC;
    if (!(f->tymed & TYMED_HGLOBAL)) return DV_E_TYMED;
    size_t n = (wcslen(g_do_text) + 1) * sizeof(WCHAR);
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, n);
    void *p = g ? GlobalLock(g) : NULL;
    if (!p) { if (g) GlobalFree(g); return E_OUTOFMEMORY; }
    memcpy(p, g_do_text, n);
    GlobalUnlock(g);
    m->tymed = TYMED_HGLOBAL;
    m->hGlobal = g;
    m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE do_GetDataHere(IDataObject *t, FORMATETC *f, STGMEDIUM *m) { (void)t; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE do_QueryGetData(IDataObject *t, FORMATETC *f)
{
    (void)t;
    if (!f) return E_INVALIDARG;
    return (f->cfFormat == CF_UNICODETEXT && (f->tymed & TYMED_HGLOBAL)) ? S_OK : DV_E_FORMATETC;
}
static HRESULT STDMETHODCALLTYPE do_GetCanon(IDataObject *t, FORMATETC *a, FORMATETC *b) { (void)t; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE do_SetData(IDataObject *t, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)t; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE do_EnumFmt(IDataObject *t, DWORD dir, IEnumFORMATETC **pp)
{
    static const FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    (void)t;
    if (!pp) return E_INVALIDARG;
    *pp = NULL;
    if (dir != DATADIR_GET) return E_NOTIMPL;
    return g_std_enum_fmt ? g_std_enum_fmt(1, &fe, pp) : E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE do_DAdvise(IDataObject *t, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)t; (void)f; (void)a; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE do_DUnadvise(IDataObject *t, DWORD c) { (void)t; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE do_EnumDAdvise(IDataObject *t, IEnumSTATDATA **e) { (void)t; (void)e; return OLE_E_ADVISENOTSUPPORTED; }

static IDataObjectVtbl g_do_vtbl = {
    do_QueryInterface, do_AddRef, do_Release, do_GetData, do_GetDataHere, do_QueryGetData,
    do_GetCanon, do_SetData, do_EnumFmt, do_DAdvise, do_DUnadvise, do_EnumDAdvise
};
static IDataObject g_dobj = { &g_do_vtbl };

typedef BOOL    (WINAPI *PFN_HwndB)(HWND);
typedef BOOL    (WINAPI *PFN_VoidB)(void);
typedef BOOL    (WINAPI *PFN_Peek)(MSG *, HWND, UINT, UINT, UINT);
typedef LRESULT (WINAPI *PFN_Disp)(const MSG *);
typedef HRESULT (WINAPI *PFN_OleDo)(IDataObject *);
typedef HRESULT (WINAPI *PFN_OleVoid)(void);
static PFN_HwndB   c_Open;
static PFN_Peek    c_Peek;
static PFN_Disp    c_Disp;

/* Another process (e.g. clipboard history) may hold the clipboard for a moment: pump and retry. */
static void clip_pump(void)
{
    MSG m;
    while (c_Peek && c_Peek(&m, NULL, 0, 0, PM_REMOVE)) if (c_Disp) c_Disp(&m);
}

static BOOL clip_open_retry(HWND h)
{
    for (int i = 0; i < 50; i++) {
        SetLastError(0);
        if (c_Open(h)) return TRUE;
        if (GetLastError() != ERROR_ACCESS_DENIED) return FALSE;
        clip_pump();
        Sleep(2);
    }
    return FALSE;
}

static HRESULT ole_retry(PFN_OleDo f, IDataObject *o, PFN_OleVoid fv)
{
    HRESULT hr = E_FAIL;
    for (int i = 0; i < 50; i++) {
        hr = f ? f(o) : fv();
        if (hr != CLIPBRD_E_CANT_OPEN) break;
        clip_pump();
        Sleep(2);
    }
    return hr;
}

static void fuzz_clip_ole(void)
{
    g_rng = 0x434C49504F4C4535ULL;
    HMODULE u = LoadLibraryA("user32.dll");
    HMODULE o = LoadLibraryA("ole32.dll");
    HMODULE s = LoadLibraryA("shell32.dll");
    typedef BOOL   (WINAPI *PFN_Empty)(void);
    typedef HANDLE (WINAPI *PFN_Set)(UINT, HANDLE);
    typedef HANDLE (WINAPI *PFN_Get)(UINT);
    typedef BOOL   (WINAPI *PFN_Avail)(UINT);
    typedef int    (WINAPI *PFN_Count)(void);
    typedef UINT   (WINAPI *PFN_Enum)(UINT);
    typedef UINT   (WINAPI *PFN_Reg)(LPCWSTR);
    typedef int    (WINAPI *PFN_Name)(UINT, LPWSTR, int);
    typedef HWND   (WINAPI *PFN_Owner)(void);
    typedef HWND   (WINAPI *PFN_CrWnd)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    typedef HRESULT (WINAPI *PFN_OleInit)(LPVOID);
    typedef void    (WINAPI *PFN_OleUninit)(void);
    typedef HRESULT (WINAPI *PFN_OleGet)(IDataObject **);
    typedef void    (WINAPI *PFN_RelStg)(STGMEDIUM *);
    c_Open = (PFN_HwndB)gp(u, "OpenClipboard");
    c_Peek = (PFN_Peek)gp(u, "PeekMessageW");
    c_Disp = (PFN_Disp)gp(u, "DispatchMessageW");
    PFN_VoidB pClose  = (PFN_VoidB)gp(u, "CloseClipboard");
    PFN_Empty pEmpty  = (PFN_Empty)gp(u, "EmptyClipboard");
    PFN_Set   pSet    = (PFN_Set)gp(u, "SetClipboardData");
    PFN_Get   pGet    = (PFN_Get)gp(u, "GetClipboardData");
    PFN_Avail pAvail  = (PFN_Avail)gp(u, "IsClipboardFormatAvailable");
    PFN_Count pCount  = (PFN_Count)gp(u, "CountClipboardFormats");
    PFN_Enum  pEnum   = (PFN_Enum)gp(u, "EnumClipboardFormats");
    PFN_Reg   pReg    = (PFN_Reg)gp(u, "RegisterClipboardFormatW");
    PFN_Name  pName   = (PFN_Name)gp(u, "GetClipboardFormatNameW");
    PFN_Owner pOwner  = (PFN_Owner)gp(u, "GetClipboardOwner");
    PFN_CrWnd pCrWnd  = (PFN_CrWnd)gp(u, "CreateWindowExW");
    PFN_HwndB pDestroy = (PFN_HwndB)gp(u, "DestroyWindow");
    PFN_OleInit   pOleInit   = (PFN_OleInit)gp(o, "OleInitialize");
    PFN_OleUninit pOleUninit = (PFN_OleUninit)gp(o, "OleUninitialize");
    PFN_OleDo     pOleSet    = (PFN_OleDo)gp(o, "OleSetClipboard");
    PFN_OleGet    pOleGet    = (PFN_OleGet)gp(o, "OleGetClipboard");
    PFN_OleVoid   pOleFlush  = (PFN_OleVoid)gp(o, "OleFlushClipboard");
    PFN_OleDo     pOleIsCur  = (PFN_OleDo)gp(o, "OleIsCurrentClipboard");
    PFN_RelStg    pRelStg    = (PFN_RelStg)gp(o, "ReleaseStgMedium");
    g_std_enum_fmt = (PFN_StdEnumFmt)gp(s, "SHCreateStdEnumFmtEtc");
    int ok = c_Open && pClose && pEmpty && pSet && pGet && pAvail && pCount && pEnum && pReg && pName &&
             pOwner && pCrWnd && pDestroy;
    int ole_ok = pOleInit && pOleUninit && pOleSet && pOleGet && pOleFlush && pOleIsCur && pRelStg && g_std_enum_fmt;

    HRESULT ole_init = ole_ok ? pOleInit(NULL) : E_FAIL;
    HWND hwnd = ok ? pCrWnd(0, L"STATIC", L"sw55clip", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL) : NULL;
    UINT reg = ok ? pReg(L"Titania.Sweep55.Fmt") : 0;
    int is_open = 0;
    /* Start from an empty clipboard owned by us so foreign contents never leak into the log. */
    if (ok && hwnd && clip_open_retry(hwnd)) { pEmpty(); pClose(); }

    static const char *const kTxt[4] = { "Hello", "Titania clipboard 55", "", "x\ty\r\nz" };
    for (int step = 0; step < 200; step++) {
        char k[40], val[160];
        snprintf(k, sizeof(k), "fuzz.clip_ole.%03d", step);
        STEP_TRY
        uint32_t op = rng_u32(14);
        if (!ok || !hwnd) { emit(k, "noapi", "0", "-"); continue; }

        if (op == 0) {
            uint32_t which = rng_u32(4);
            HWND h = which == 3 ? (HWND)BOGUS_HANDLE : hwnd;
            BOOL r;
            if (!is_open && h == hwnd) r = clip_open_retry(h);
            else { SetLastError(0); r = c_Open(h); }
            DWORD e = r ? 0 : GetLastError();
            if (r) is_open = 1;
            snprintf(val, sizeof(val), "open:%u:%d", which == 3, (int)r);
            emit_gle(k, val, e);
        } else if (op == 1) {
            SetLastError(0);
            BOOL r = pEmpty();
            snprintf(val, sizeof(val), "empty:%d", (int)r);
            emit_gle(k, val, r ? 0 : GetLastError());
        } else if (op == 2) {
            uint32_t fi = rng_u32(3);
            uint32_t ti = rng_u32(4);
            UINT fmt = fi == 0 ? CF_UNICODETEXT : (fi == 1 ? CF_TEXT : reg);
            const char *t = kTxt[ti];
            size_t n = strlen(t) + 1;
            size_t bytes = fmt == CF_UNICODETEXT ? n * sizeof(WCHAR) : n;
            HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, bytes);
            BYTE *p = g ? (BYTE *)GlobalLock(g) : NULL;
            if (p) {
                if (fmt == CF_UNICODETEXT) { for (size_t i = 0; i < n; i++) { WCHAR w = (WCHAR)(unsigned char)t[i]; memcpy(p + i * 2, &w, 2); } }
                else memcpy(p, t, n);
                GlobalUnlock(g);
            }
            SetLastError(0);
            HANDLE r = p ? pSet(fmt, g) : NULL;
            DWORD e = r ? 0 : GetLastError();
            if (!r && g) GlobalFree(g);
            snprintf(val, sizeof(val), "set:%u:%u:%d", fi, ti, r != NULL);
            emit_gle(k, val, e);
        } else if (op == 3 || op == 4) {
            static const UINT kF[5] = { CF_UNICODETEXT, CF_TEXT, CF_OEMTEXT, 0, CF_BITMAP };
            uint32_t fi = rng_u32(5);
            UINT fmt = fi == 3 ? reg : kF[fi];
            if (op == 4) {
                BOOL r = pAvail(fmt);
                snprintf(val, sizeof(val), "avail:%u:%d", fi, (int)r);
                emit(k, val, "0", "-");
            } else {
                SetLastError(0);
                HANDLE h = pGet(fmt);
                DWORD e = h ? 0 : GetLastError();
                SIZE_T sz = 0;
                uint32_t hh = 0;
                if (h && fmt != CF_BITMAP) {
                    sz = GlobalSize(h);
                    const BYTE *p = (const BYTE *)GlobalLock(h);
                    if (p) {
                        /* Hash text up to its terminator (synthesized buffers may be over-allocated). */
                        size_t n = 0;
                        if (fmt == CF_UNICODETEXT) { while (n + 1 < sz && (p[n] | p[n + 1])) n += 2; }
                        else { while (n < sz && p[n]) n++; }
                        hh = fnv(p, n);
                        GlobalUnlock(h);
                    }
                }
                snprintf(val, sizeof(val), "get:%u:%d:%08X", fi, h != NULL, (unsigned)hh);
                emit_gle(k, val, e);
            }
        } else if (op == 5) {
            int c = pCount();
            snprintf(val, sizeof(val), "count:%d", c);
            emit(k, val, "0", "-");
        } else if (op == 6) {
            char list[96];
            size_t pos = 0;
            list[0] = 0;
            SetLastError(0);
            UINT f = 0;
            for (int i = 0; i < 24; i++) {
                f = pEnum(f);
                if (!f) break;
                int w = f >= 0xC000u ? snprintf(list + pos, sizeof(list) - pos, "R,") : snprintf(list + pos, sizeof(list) - pos, "%u,", f);
                if (w > 0 && (size_t)w < sizeof(list) - pos) pos += (size_t)w;
            }
            DWORD e = GetLastError();
            snprintf(val, sizeof(val), "enum:%s", list[0] ? list : "-");
            emit_gle(k, val, e);
        } else if (op == 7) {
            static const WCHAR *const kN[3] = { L"Titania.Sweep55.Fmt", L"titania.sweep55.fmt", L"Sw55.Other" };
            uint32_t ni = rng_u32(3);
            uint32_t sub = rng_u32(3);
            UINT f = pReg(kN[ni]);
            WCHAR buf[64];
            memset(buf, 0, sizeof(buf));
            int cch = sub == 0 ? 4 : 64;
            SetLastError(0);
            int n = pName(sub == 2 ? CF_TEXT : f, buf, cch);
            DWORD e = GetLastError();
            snprintf(val, sizeof(val), "reg:%u:%u:%d:%d:%d:%08X", ni, sub, f >= 0xC000u, f == reg, n,
                     (unsigned)fnv(buf, sizeof(buf)));
            emit_gle(k, val, e);
        } else if (op == 8) {
            SetLastError(0);
            BOOL r = pClose();
            DWORD e = r ? 0 : GetLastError();
            is_open = 0;
            snprintf(val, sizeof(val), "close:%d", (int)r);
            emit_gle(k, val, e);
        } else if (op == 9) {
            HWND w = pOwner();
            snprintf(val, sizeof(val), "owner:%d", w == NULL ? 0 : (w == hwnd ? 1 : 2));
            emit(k, val, "0", "-");
        } else if (op == 10) {
            uint32_t v = rng_u32(3);
            uint32_t ti = rng_u32(4);
            if (!ole_ok) { emit(k, "noapi", "0", "-"); continue; }
            HRESULT hr;
            if (v == 0) {
                MultiByteToWideChar(CP_ACP, 0, kTxt[ti], -1, g_do_text, 32);
                hr = is_open ? pOleSet(&g_dobj) : ole_retry(pOleSet, &g_dobj, NULL);
            } else if (v == 1) {
                hr = is_open ? pOleSet(NULL) : ole_retry(pOleSet, NULL, NULL);
            } else {
                hr = pOleIsCur(&g_dobj);
            }
            snprintf(val, sizeof(val), "oleset:%u:%u:%08X", v, v == 0 ? ti : 0, (unsigned)hr);
            emit(k, val, "0", "-");
        } else if (op == 11) {
            if (!ole_ok) { emit(k, "noapi", "0", "-"); continue; }
            IDataObject *d = NULL;
            HRESULT hr = pOleGet(&d);
            HRESULT q = E_FAIL, g = E_FAIL;
            uint32_t hh = 0;
            if (SUCCEEDED(hr) && d) {
                FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                STGMEDIUM m;
                memset(&m, 0, sizeof(m));
                q = IDataObject_QueryGetData(d, &fe);
                for (int i = 0; i < 50; i++) {
                    g = IDataObject_GetData(d, &fe, &m);
                    if (g != CLIPBRD_E_CANT_OPEN || is_open) break;
                    clip_pump();
                    Sleep(2);
                }
                if (SUCCEEDED(g) && m.tymed == TYMED_HGLOBAL && m.hGlobal) {
                    SIZE_T sz = GlobalSize(m.hGlobal);
                    const BYTE *p = (const BYTE *)GlobalLock(m.hGlobal);
                    if (p) {
                        size_t n = 0;
                        while (n + 1 < sz && (p[n] | p[n + 1])) n += 2;
                        hh = fnv(p, n);
                        GlobalUnlock(m.hGlobal);
                    }
                }
                if (SUCCEEDED(g)) pRelStg(&m);
                IDataObject_Release(d);
            }
            snprintf(val, sizeof(val), "oleget:%08X:%08X:%08X:%08X", (unsigned)hr, (unsigned)q, (unsigned)g, (unsigned)hh);
            emit(k, val, "0", "-");
        } else if (op == 12) {
            if (!ole_ok) { emit(k, "noapi", "0", "-"); continue; }
            HRESULT hr = is_open ? pOleFlush() : ole_retry(NULL, NULL, pOleFlush);
            snprintf(val, sizeof(val), "oleflush:%08X", (unsigned)hr);
            emit(k, val, "0", "-");
        } else {
            static const UINT kGf[3] = { GMEM_FIXED, GMEM_MOVEABLE, GHND };
            uint32_t fi = rng_u32(3);
            uint32_t size = rng_u32(300);
            uint32_t grow = rng_u32(64) + 1;
            uint32_t seed = rng_u32(256);
            HGLOBAL g = GlobalAlloc(kGf[fi], size);
            SIZE_T sz = g ? GlobalSize(g) : 0;
            BYTE *p = g ? (BYTE *)GlobalLock(g) : NULL;
            UINT lc = 0;
            uint32_t h1 = 0, h2 = 0;
            int pre = 0;
            if (p) {
                for (uint32_t i = 0; i < size; i++) p[i] = (BYTE)(seed + i * 7u);
                h1 = fnv(p, size);
                lc = GlobalFlags(g) & GMEM_LOCKCOUNT;
                GlobalUnlock(g);
                HGLOBAL g2 = GlobalReAlloc(g, size + grow, GMEM_MOVEABLE);
                if (g2) {
                    g = g2;
                    BYTE *q = (BYTE *)GlobalLock(g);
                    if (q) { h2 = fnv(q, size); pre = GlobalSize(g) >= size + grow; GlobalUnlock(g); }
                }
            }
            HGLOBAL fr = g ? GlobalFree(g) : NULL;
            snprintf(val, sizeof(val), "glob:%u:%u:%lu:%d:%u:%08X:%d:%d:%d", fi, size, (unsigned long)sz,
                     p != NULL, lc, (unsigned)h1, h1 == h2, pre, fr == NULL);
            emit(k, val, "0", "-");
        }
        STEP_END(k)
    }
    if (ok && hwnd) {
        if (ole_ok && pOleIsCur(&g_dobj) == S_OK) pOleSet(NULL);
        if (is_open) pClose();
        if (clip_open_retry(hwnd)) { pEmpty(); pClose(); }
        pDestroy(hwnd);
    }
    if (SUCCEEDED(ole_init)) pOleUninit();
}

/* =========================================================================
 * DOMAIN 3: winspool.drv + comdlg32.dll error paths (200 steps)
 * ========================================================================= */
static void fuzz_print_dlg(void)
{
    g_rng = 0x5052494E54444C47ULL;
    HMODULE w = LoadLibraryA("winspool.drv");
    HMODULE c = LoadLibraryA("comdlg32.dll");
    typedef BOOL  (WINAPI *PFN_Open)(LPWSTR, LPHANDLE, LPPRINTER_DEFAULTSW);
    typedef BOOL  (WINAPI *PFN_Close)(HANDLE);
    typedef BOOL  (WINAPI *PFN_Def)(LPWSTR, LPDWORD);
    typedef BOOL  (WINAPI *PFN_DrvDir)(LPWSTR, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD);
    typedef BOOL  (WINAPI *PFN_EnumMon)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    typedef BOOL  (WINAPI *PFN_AddForm)(HANDLE, DWORD, LPBYTE);
    typedef DWORD (WINAPI *PFN_CdErr)(void);
    typedef BOOL  (WINAPI *PFN_Dlg)(void *);
    typedef HRESULT (WINAPI *PFN_DlgEx)(void *);
    PFN_Open    pOpen    = (PFN_Open)gp(w, "OpenPrinterW");
    PFN_Close   pClose   = (PFN_Close)gp(w, "ClosePrinter");
    PFN_Def     pDef     = (PFN_Def)gp(w, "GetDefaultPrinterW");
    PFN_DrvDir  pDrvDir  = (PFN_DrvDir)gp(w, "GetPrinterDriverDirectoryW");
    PFN_EnumMon pEnumMon = (PFN_EnumMon)gp(w, "EnumMonitorsW");
    PFN_AddForm pAddForm = (PFN_AddForm)gp(w, "AddFormW");
    PFN_CdErr   pCdErr   = (PFN_CdErr)gp(c, "CommDlgExtendedError");
    PFN_Dlg     pColor   = (PFN_Dlg)gp(c, "ChooseColorW");
    PFN_Dlg     pOpenFn  = (PFN_Dlg)gp(c, "GetOpenFileNameW");
    PFN_Dlg     pSaveFn  = (PFN_Dlg)gp(c, "GetSaveFileNameW");
    PFN_Dlg     pPage    = (PFN_Dlg)gp(c, "PageSetupDlgW");
    PFN_Dlg     pPrint   = (PFN_Dlg)gp(c, "PrintDlgW");
    PFN_DlgEx   pPrintEx = (PFN_DlgEx)gp(c, "PrintDlgExW");

    for (int step = 0; step < 200; step++) {
        char k[40], val[160];
        snprintf(k, sizeof(k), "fuzz.print_dlg.%03d", step);
        STEP_TRY
        uint32_t op = rng_u32(11);
        uint32_t v = rng_u32(4);
        uint32_t w = rng_u32(2); /* drawn every step: a missing export must not shift the stream */

        if (op == 0 && pOpen && pClose) {
            /* NULL name = local print server handle; never open with admin access. */
            static WCHAR kNoSuch[] = L"Titania No Such Printer 55";
            static WCHAR kEmpty[] = L"";
            HANDLE h = NULL;
            SetLastError(0);
            BOOL r = pOpen(v == 0 ? NULL : (v == 1 ? kNoSuch : kEmpty), &h, NULL);
            DWORD e = r ? 0 : GetLastError();
            if (r && h) pClose(h);
            snprintf(val, sizeof(val), "open:%u:%d", v > 2 ? 2 : v, (int)r);
            emit_gle(k, val, e);
        } else if (op == 1 && pClose) {
            SetLastError(0);
            BOOL r = pClose(v & 1 ? BOGUS_HANDLE : NULL);
            snprintf(val, sizeof(val), "close:%u:%d", v & 1, (int)r);
            emit_gle(k, val, r ? 0 : GetLastError());
        } else if (op == 2 && pDef) {
            DWORD cch = 0;
            SetLastError(0);
            BOOL r = (v & 1) ? pDef(NULL, &cch) : pDef(NULL, NULL);
            DWORD e = r ? 0 : GetLastError();
            /* Whether a default printer exists is machine-specific: log only the size-query invariant. */
            int inv = (v & 1) ? ((e == ERROR_INSUFFICIENT_BUFFER && cch > 0) || e == ERROR_FILE_NOT_FOUND) : 0;
            snprintf(val, sizeof(val), "def:%u:%d:%d", v & 1, (int)r, inv);
            emit_gle(k, val, (v & 1) ? 0 : e);
        } else if (op == 3 && pDrvDir) {
            static WCHAR kBogusEnv[] = L"Bogus Env";
            WCHAR buf[MAX_PATH];
            DWORD need = 0;
            memset(buf, 0, sizeof(buf));
            SetLastError(0);
            BOOL r;
            if (v == 0) r = pDrvDir(NULL, NULL, 1, NULL, 0, &need);
            else if (v == 1) r = pDrvDir(NULL, NULL, 1, (LPBYTE)buf, sizeof(buf), &need);
            else if (v == 2) r = pDrvDir(NULL, NULL, 2, (LPBYTE)buf, sizeof(buf), &need);
            else r = pDrvDir(NULL, kBogusEnv, 1, (LPBYTE)buf, sizeof(buf), &need);
            DWORD e = r ? 0 : GetLastError();
            /* Only the architecture directory name (x64/w32x86) is machine-independent. */
            char leaf[24] = "-";
            if (r) {
                const WCHAR *bs = wcsrchr(buf, L'\\');
                const WCHAR *src = bs ? bs + 1 : buf;
                size_t i = 0;
                for (; src[i] && i < sizeof(leaf) - 1; i++) {
                    WCHAR ch = src[i];
                    leaf[i] = (char)((ch >= L'A' && ch <= L'Z') ? ch + 32 : (ch < 128 ? ch : '?'));
                }
                leaf[i] = 0;
            }
            snprintf(val, sizeof(val), "drvdir:%u:%d:%d:%s", v, (int)r, need > 0, leaf);
            emit_gle(k, val, e);
        } else if (op == 4 && pEnumMon) {
            static BYTE big[8192];
            DWORD need = 0, cnt = 0;
            SetLastError(0);
            BOOL r;
            if (v == 0) r = pEnumMon(NULL, 1, NULL, 0, &need, &cnt);
            else if (v == 1) r = pEnumMon(NULL, 3, big, sizeof(big), &need, &cnt);
            else r = pEnumMon(NULL, v == 2 ? 1 : 2, big, sizeof(big), &need, &cnt);
            DWORD e = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "enummon:%u:%d:%d:%d", v, (int)r, need > 0, cnt > 0);
            emit_gle(k, val, e);
        } else if (op == 5 && pAddForm) {
            /* Invalid handles only: a real server handle would change system state. */
            FORM_INFO_1W fi;
            memset(&fi, 0, sizeof(fi));
            fi.pName = L"Sw55Form";
            fi.Size.cx = 100000; fi.Size.cy = 100000;
            fi.ImageableArea.right = 100000; fi.ImageableArea.bottom = 100000;
            SetLastError(0);
            BOOL r = pAddForm((v & 1) ? BOGUS_HANDLE : NULL, v >= 2 ? 9 : 1, (LPBYTE)&fi);
            snprintf(val, sizeof(val), "addform:%u:%d", v, (int)r);
            emit_gle(k, val, r ? 0 : GetLastError());
        } else if (op == 6 && pCdErr) {
            DWORD e = pCdErr();
            snprintf(val, sizeof(val), "cderr:%lX", (unsigned long)e);
            emit(k, val, "0", "-");
        } else if (op == 7 && pColor && pCdErr) {
            static COLORREF cust[16];
            CHOOSECOLORW cc;
            static const int kD[4] = { -1000, -4, 4, 1 };
            memset(&cc, 0, sizeof(cc));
            cc.lStructSize = v == 0 ? 0 : (DWORD)((int)sizeof(cc) + kD[v]);
            cc.lpCustColors = cust;
            BOOL r = pColor(&cc);
            snprintf(val, sizeof(val), "color:%u:%d:%lX", v, (int)r, (unsigned long)pCdErr());
            emit(k, val, "0", "-");
        } else if (op == 8 && pOpenFn && pSaveFn && pCdErr) {
            /* Sizes never equal sizeof(OPENFILENAMEW) or OPENFILENAME_SIZE_VERSION_400W. */
            WCHAR file[MAX_PATH] = L"";
            OPENFILENAMEW of;
            uint32_t save = w;
            static const int kD[4] = { 0, 1, -4, 8 };
            memset(&of, 0, sizeof(of));
            of.lStructSize = v <= 1 ? (DWORD)kD[v] : (DWORD)((int)sizeof(of) + kD[v]);
            of.lpstrFile = file;
            of.nMaxFile = MAX_PATH;
            BOOL r = save ? pSaveFn(&of) : pOpenFn(&of);
            snprintf(val, sizeof(val), "ofn:%u:%u:%d:%lX", save, v, (int)r, (unsigned long)pCdErr());
            emit(k, val, "0", "-");
        } else if (op == 9 && pPage && pPrint && pCdErr) {
            uint32_t which = w;
            static const int kD[4] = { 0, 1, -4, 4 };
            BOOL r;
            if (which) {
                PAGESETUPDLGW ps;
                memset(&ps, 0, sizeof(ps));
                ps.lStructSize = v <= 1 ? (DWORD)kD[v] : (DWORD)((int)sizeof(ps) + kD[v]);
                r = pPage(&ps);
            } else {
                PRINTDLGW pd;
                memset(&pd, 0, sizeof(pd));
                pd.lStructSize = v <= 1 ? (DWORD)kD[v] : (DWORD)((int)sizeof(pd) + kD[v]);
                pd.Flags = PD_RETURNDEFAULT;
                r = pPrint(&pd);
            }
            snprintf(val, sizeof(val), "pg:%u:%u:%d:%lX", which, v, (int)r, (unsigned long)pCdErr());
            emit(k, val, "0", "-");
        } else if (op == 10 && pPrintEx && pCdErr) {
            PRINTDLGEXW pd;
            memset(&pd, 0, sizeof(pd));
            pd.lStructSize = v == 1 ? 0 : (DWORD)sizeof(pd) + (v == 2 ? 4u : 8u);
            pd.nStartPage = START_PAGE_GENERAL;
            HRESULT hr = pPrintEx(v == 0 ? NULL : &pd);
            snprintf(val, sizeof(val), "pdex:%u:%08X:%lX", v, (unsigned)hr, (unsigned long)pCdErr());
            emit(k, val, "0", "-");
        } else {
            emit(k, "noapi", "0", "-");
        }
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 4: GDI paths + Enhanced Metafiles (gdi32.dll) (200 steps)
 * ========================================================================= */
static void fuzz_gdi_meta(void)
{
    g_rng = 0x4744494D45544135ULL;
    HMODULE g = LoadLibraryA("gdi32.dll");
    typedef HDC     (WINAPI *PFN_CrCDC)(HDC);
    typedef HBITMAP (WINAPI *PFN_CrDIB)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
    typedef HGDIOBJ (WINAPI *PFN_Sel)(HDC, HGDIOBJ);
    typedef BOOL    (WINAPI *PFN_DelO)(HGDIOBJ);
    typedef BOOL    (WINAPI *PFN_Dc)(HDC);
    typedef BOOL    (WINAPI *PFN_MoveTo)(HDC, int, int, POINT *);
    typedef BOOL    (WINAPI *PFN_LineTo)(HDC, int, int);
    typedef BOOL    (WINAPI *PFN_PBT)(HDC, const POINT *, DWORD);
    typedef BOOL    (WINAPI *PFN_Rect)(HDC, int, int, int, int);
    typedef int     (WINAPI *PFN_GetPath)(HDC, POINT *, BYTE *, int);
    typedef HDC     (WINAPI *PFN_CrEmf)(HDC, LPCWSTR, const RECT *, LPCWSTR);
    typedef HENHMETAFILE (WINAPI *PFN_CloseEmf)(HDC);
    typedef UINT    (WINAPI *PFN_GetBits)(HENHMETAFILE, UINT, BYTE *);
    typedef HENHMETAFILE (WINAPI *PFN_SetBits)(UINT, const BYTE *);
    typedef UINT    (WINAPI *PFN_GetHdr)(HENHMETAFILE, UINT, ENHMETAHEADER *);
    typedef BOOL    (WINAPI *PFN_Play)(HDC, HENHMETAFILE, const RECT *);
    typedef HENHMETAFILE (WINAPI *PFN_CopyEmf)(HENHMETAFILE, LPCWSTR);
    typedef BOOL    (WINAPI *PFN_DelEmf)(HENHMETAFILE);
    typedef HPEN    (WINAPI *PFN_CrPen)(int, int, COLORREF);
    typedef HGDIOBJ (WINAPI *PFN_Stock)(int);
    typedef BOOL    (WINAPI *PFN_Flush)(void);
    PFN_CrCDC  pCrCDC  = (PFN_CrCDC)gp(g, "CreateCompatibleDC");
    PFN_CrDIB  pCrDIB  = (PFN_CrDIB)gp(g, "CreateDIBSection");
    PFN_Sel    pSel    = (PFN_Sel)gp(g, "SelectObject");
    PFN_DelO   pDelO   = (PFN_DelO)gp(g, "DeleteObject");
    PFN_Dc     pDelDC  = (PFN_Dc)gp(g, "DeleteDC");
    PFN_Dc     pBegin  = (PFN_Dc)gp(g, "BeginPath");
    PFN_Dc     pEnd    = (PFN_Dc)gp(g, "EndPath");
    PFN_Dc     pAbort  = (PFN_Dc)gp(g, "AbortPath");
    PFN_Dc     pCloseF = (PFN_Dc)gp(g, "CloseFigure");
    PFN_Dc     pFlat   = (PFN_Dc)gp(g, "FlattenPath");
    PFN_Dc     pWiden  = (PFN_Dc)gp(g, "WidenPath");
    PFN_Dc     pSaf    = (PFN_Dc)gp(g, "StrokeAndFillPath");
    PFN_MoveTo pMove   = (PFN_MoveTo)gp(g, "MoveToEx");
    PFN_LineTo pLine   = (PFN_LineTo)gp(g, "LineTo");
    PFN_PBT    pPbt    = (PFN_PBT)gp(g, "PolyBezierTo");
    PFN_Rect   pRect   = (PFN_Rect)gp(g, "Rectangle");
    PFN_Rect   pEll    = (PFN_Rect)gp(g, "Ellipse");
    PFN_GetPath pGetPath = (PFN_GetPath)gp(g, "GetPath");
    PFN_CrEmf  pCrEmf  = (PFN_CrEmf)gp(g, "CreateEnhMetaFileW");
    PFN_CloseEmf pCloseEmf = (PFN_CloseEmf)gp(g, "CloseEnhMetaFile");
    PFN_GetBits pGetBits = (PFN_GetBits)gp(g, "GetEnhMetaFileBits");
    PFN_SetBits pSetBits = (PFN_SetBits)gp(g, "SetEnhMetaFileBits");
    PFN_GetHdr pGetHdr = (PFN_GetHdr)gp(g, "GetEnhMetaFileHeader");
    PFN_Play   pPlay   = (PFN_Play)gp(g, "PlayEnhMetaFile");
    PFN_CopyEmf pCopy  = (PFN_CopyEmf)gp(g, "CopyEnhMetaFileW");
    PFN_DelEmf pDelEmf = (PFN_DelEmf)gp(g, "DeleteEnhMetaFile");
    PFN_CrPen  pCrPen  = (PFN_CrPen)gp(g, "CreatePen");
    PFN_Stock  pStock  = (PFN_Stock)gp(g, "GetStockObject");
    PFN_Flush  pFlush  = (PFN_Flush)gp(g, "GdiFlush");
    int ok = pCrCDC && pCrDIB && pSel && pDelO && pDelDC && pBegin && pEnd && pAbort && pCloseF && pFlat &&
             pWiden && pSaf && pMove && pLine && pPbt && pRect && pEll && pGetPath && pCrEmf && pCloseEmf &&
             pGetBits && pSetBits && pGetHdr && pPlay && pCopy && pDelEmf && pCrPen && pStock && pFlush;

    HDC mem = NULL;
    HBITMAP bmp = NULL, oldbmp = NULL;
    void *bits = NULL;
    HPEN pens[3] = { NULL, NULL, NULL };
    if (ok) {
        BITMAPINFO bi;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = 64;
        bi.bmiHeader.biHeight = -64;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        mem = pCrCDC(NULL);
        bmp = pCrDIB(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
        if (mem && bmp) oldbmp = (HBITMAP)pSel(mem, bmp);
        pens[0] = pCrPen(PS_SOLID, 1, RGB(255, 0, 0));
        pens[1] = pCrPen(PS_SOLID, 3, RGB(0, 255, 0));
        pens[2] = pCrPen(PS_SOLID, 7, RGB(0, 0, 255));
        if (mem) pSel(mem, pStock(GRAY_BRUSH));
        if (!mem || !bmp || !bits) ok = 0;
    }
    HDC emf = NULL;
    HENHMETAFILE henh[3] = { NULL, NULL, NULL };
    static const RECT kFrame = { 0, 0, 2000, 2000 };

    for (int step = 0; step < 200; step++) {
        char k[40], val[192];
        snprintf(k, sizeof(k), "fuzz.gdi_meta.%03d", step);
        STEP_TRY
        uint32_t op = rng_u32(16);
        uint32_t t = rng_u32(2);
        uint32_t x1 = rng_u32(64);
        uint32_t y1 = rng_u32(64);
        uint32_t x2 = rng_u32(64);
        uint32_t y2 = rng_u32(64);
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        int on_emf = (t && emf) ? 1 : 0;
        HDC dc = on_emf ? emf : mem;
        SetLastError(0);

        if (op <= 8 && op != 1 && op != 2 && op != 3) {
            /* 0 BeginPath, 4 Rectangle, 5 Ellipse, 6 EndPath, 7 CloseFigure, 8 FlattenPath */
            BOOL r;
            if (op == 0) r = pBegin(dc);
            else if (op == 4) r = pRect(dc, (int)x1, (int)y1, (int)x2, (int)y2);
            else if (op == 5) r = pEll(dc, (int)x1, (int)y1, (int)x2, (int)y2);
            else if (op == 6) r = pEnd(dc);
            else if (op == 7) r = pCloseF(dc);
            else r = pFlat(dc);
            snprintf(val, sizeof(val), "p%u:%d:%d", op, on_emf, (int)r);
            emit_gle(k, val, r ? 0 : GetLastError());
        } else if (op == 1) {
            POINT old = { -1, -1 };
            BOOL r = pMove(dc, (int)x1, (int)y1, &old);
            snprintf(val, sizeof(val), "move:%d:%d:%ld,%ld", on_emf, (int)r, (long)old.x, (long)old.y);
            emit(k, val, "0", "-");
        } else if (op == 2) {
            BOOL r = pLine(dc, (int)x2, (int)y2);
            snprintf(val, sizeof(val), "line:%d:%d", on_emf, (int)r);
            emit(k, val, "0", "-");
        } else if (op == 3) {
            /* Counts 2 and 4 are not multiples of 3 (invalid). */
            static const DWORD kN[4] = { 3, 6, 2, 4 };
            uint32_t ni = rng_u32(4);
            POINT pts[6];
            for (int i = 0; i < 6; i++) { uint32_t px = rng_u32(64); uint32_t py = rng_u32(64); pts[i].x = (LONG)px; pts[i].y = (LONG)py; }
            BOOL r = pPbt(dc, pts, kN[ni]);
            snprintf(val, sizeof(val), "pbt:%d:%lu:%d", on_emf, (unsigned long)kN[ni], (int)r);
            emit_gle(k, val, r ? 0 : GetLastError());
        } else if (op == 9) {
            uint32_t pi = rng_u32(3);
            pSel(dc, pens[pi]);
            BOOL r = pWiden(dc);
            snprintf(val, sizeof(val), "widen:%d:%u:%d", on_emf, pi, (int)r);
            emit_gle(k, val, r ? 0 : GetLastError());
        } else if (op == 10) {
            int n = pGetPath(dc, NULL, NULL, 0);
            DWORD e = n < 0 ? GetLastError() : 0;
            int n2 = -2;
            uint32_t h = 0;
            if (n > 0 && n <= 512) {
                POINT pts[512];
                BYTE ty[512];
                n2 = pGetPath(dc, pts, ty, n);
                if (n2 == n) h = fnv(pts, (size_t)n * sizeof(POINT)) ^ fnv(ty, (size_t)n);
            }
            snprintf(val, sizeof(val), "getpath:%d:%d:%d:%08X", on_emf, n, n2, (unsigned)h);
            emit_gle(k, val, e);
        } else if (op == 11) {
            BOOL r = pSaf(dc);
            DWORD e = r ? 0 : GetLastError();
            pFlush();
            uint32_t h = on_emf ? 0 : fnv(bits, 64 * 64 * 4);
            snprintf(val, sizeof(val), "saf:%d:%d:%08X", on_emf, (int)r, (unsigned)h);
            emit_gle(k, val, e);
        } else if (op == 12) {
            BOOL r = pAbort(dc);
            snprintf(val, sizeof(val), "abort:%d:%d", on_emf, (int)r);
            emit_gle(k, val, r ? 0 : GetLastError());
        } else if (op == 13) {
            uint32_t slot = rng_u32(3);
            uint32_t bad = rng_u32(4);
            DWORD e;
            if (!emf) {
                if (bad == 0) {
                    HDC d = pCrEmf((HDC)BOGUS_HANDLE, NULL, &kFrame, NULL);
                    e = d ? 0 : GetLastError();
                    if (d) { HENHMETAFILE x = pCloseEmf(d); if (x) pDelEmf(x); }
                    snprintf(val, sizeof(val), "emfbad:%d", d != NULL);
                } else {
                    emf = pCrEmf(NULL, NULL, &kFrame, L"Sw55\0Emf\0\0");
                    e = emf ? 0 : GetLastError();
                    if (emf) pSel(emf, pStock(GRAY_BRUSH));
                    snprintf(val, sizeof(val), "emfnew:%d", emf != NULL);
                }
            } else {
                if (henh[slot]) pDelEmf(henh[slot]);
                henh[slot] = pCloseEmf(emf);
                e = henh[slot] ? 0 : GetLastError();
                emf = NULL;
                snprintf(val, sizeof(val), "emfclose:%u:%d", slot, henh[slot] != NULL);
            }
            emit_gle(k, val, e);
        } else if (op == 14) {
            uint32_t slot = rng_u32(3);
            HENHMETAFILE h = henh[slot];
            UINT n = pGetBits(h, 0, NULL);
            DWORD e = n ? 0 : GetLastError();
            ENHMETAHEADER hd;
            memset(&hd, 0, sizeof(hd));
            UINT hn = pGetHdr(h, sizeof(hd), &hd);
            uint32_t rh = 0;
            int rt = -1;
            if (n >= sizeof(ENHMETAHEADER) && n < (1u << 20)) {
                BYTE *buf = (BYTE *)malloc(n);
                if (buf && pGetBits(h, n, buf) == n) {
                    DWORD hsz;
                    memcpy(&hsz, buf + 4, 4);
                    /* Header record holds reference-device metrics: hash the records after it only. */
                    if (hsz <= n) rh = fnv(buf + hsz, n - hsz);
                    HENHMETAFILE h2 = pSetBits(n, buf);
                    if (h2) {
                        BYTE *b2 = (BYTE *)malloc(n);
                        rt = b2 && pGetBits(h2, n, b2) == n && !memcmp(buf, b2, n);
                        free(b2);
                        pDelEmf(h2);
                    } else rt = 0;
                }
                free(buf);
            }
            snprintf(val, sizeof(val), "emfq:%u:%d:%u:%lu:%lu:%ld,%ld,%ld,%ld:%lu:%lu:%08X:%d", slot, n > 0, hn,
                     (unsigned long)hd.nRecords, (unsigned long)hd.nHandles,
                     (long)hd.rclBounds.left, (long)hd.rclBounds.top, (long)hd.rclBounds.right, (long)hd.rclBounds.bottom,
                     (unsigned long)hd.nDescription, (unsigned long)(hd.nBytes >= hd.nSize ? hd.nBytes - hd.nSize : 0),
                     (unsigned)rh, rt);
            emit_gle(k, val, e);
        } else {
            uint32_t slot = rng_u32(3);
            uint32_t v = rng_u32(3);
            HENHMETAFILE h = henh[slot];
            if (v == 0) {
                static const RECT dst = { 0, 0, 64, 64 };
                pFlush();
                uint32_t before = fnv(bits, 64 * 64 * 4);
                BOOL r = pPlay(mem, h, &dst);
                pFlush();
                uint32_t after = fnv(bits, 64 * 64 * 4);
                snprintf(val, sizeof(val), "play:%u:%d:%d", slot, (int)r, before != after);
                emit_gle(k, val, r ? 0 : GetLastError());
            } else if (v == 1) {
                HENHMETAFILE c = pCopy(h, NULL);
                UINT n1 = pGetBits(h, 0, NULL);
                UINT n2 = c ? pGetBits(c, 0, NULL) : 0;
                if (c) pDelEmf(c);
                snprintf(val, sizeof(val), "copy:%u:%d:%d", slot, c != NULL, n1 == n2);
                emit_gle(k, val, c ? 0 : GetLastError());
            } else {
                BOOL r = pDelEmf(h);
                henh[slot] = NULL;
                snprintf(val, sizeof(val), "del:%u:%d", slot, (int)r);
                emit_gle(k, val, r ? 0 : GetLastError());
            }
        }
        STEP_END(k)
    }
    if (pDelEmf && pCloseEmf) {
        if (emf) { HENHMETAFILE x = pCloseEmf(emf); if (x) pDelEmf(x); }
        for (int i = 0; i < 3; i++) if (henh[i]) pDelEmf(henh[i]);
    }
    if (mem) {
        pSel(mem, pStock(BLACK_PEN));
        if (oldbmp) pSel(mem, oldbmp);
        pDelDC(mem);
    }
    if (pDelO) {
        if (bmp) pDelO(bmp);
        for (int i = 0; i < 3; i++) if (pens[i]) pDelO(pens[i]);
    }
}

/* =========================================================================
 * DOMAIN 5: d3dcompiler_47 + ddraw + pixel-format error paths (200 steps)
 * ========================================================================= */
static const GUID SW_IID_ID3D11ShaderReflection =
    { 0x8D536CA1u, 0x0CCAu, 0x4956u, { 0xA8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84 } };
static const GUID SW_IID_IDirectDraw =
    { 0x6C14DB80u, 0xA733u, 0x11CEu, { 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60 } };
static const GUID SW_BOGUS_GUID =
    { 0x5EEB5555u, 0x1234u, 0x5678u, { 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44 } };

typedef struct { const char *Name; const char *Definition; } SW_MACRO;
typedef struct {
    UINT Version; const char *Creator; UINT Flags; UINT ConstantBuffers; UINT BoundResources;
    UINT InputParameters; UINT OutputParameters; UINT rest[48];
} SW_SHDESC;

static void fuzz_d3d_comp(void)
{
    g_rng = 0x443344434F4D5035ULL;
    HMODULE dc = LoadLibraryA("d3dcompiler_47.dll");
    HMODULE dd = LoadLibraryA("ddraw.dll");
    HMODULE gd = LoadLibraryA("gdi32.dll");
    HMODULE gl = LoadLibraryA("opengl32.dll");
    typedef HRESULT (WINAPI *PFN_CrBlob)(SIZE_T, void **);
    typedef HRESULT (WINAPI *PFN_Pre)(const void *, SIZE_T, const char *, const void *, void *, void **, void **);
    typedef HRESULT (WINAPI *PFN_Comp)(const void *, SIZE_T, const char *, const void *, void *, const char *,
                                       const char *, UINT, UINT, void **, void **);
    typedef HRESULT (WINAPI *PFN_Refl)(const void *, SIZE_T, const GUID *, void **);
    typedef HRESULT (WINAPI *PFN_Dis)(const void *, SIZE_T, UINT, const char *, void **);
    typedef HRESULT (WINAPI *PFN_Strip)(const void *, SIZE_T, UINT, void **);
    typedef void *(STDMETHODCALLTYPE *PFN_BPtr)(void *);
    typedef SIZE_T (STDMETHODCALLTYPE *PFN_BSize)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetDesc)(void *, SW_SHDESC *);
    typedef HRESULT (WINAPI *PFN_DDC)(GUID *, void **, void *);
    typedef HRESULT (WINAPI *PFN_DDCEx)(GUID *, void **, const GUID *, void *);
    typedef int  (WINAPI *PFN_Choose)(HDC, const PIXELFORMATDESCRIPTOR *);
    typedef int  (WINAPI *PFN_Describe)(HDC, int, UINT, PIXELFORMATDESCRIPTOR *);
    typedef HGLRC (WINAPI *PFN_WglCr)(HDC);
    typedef HGLRC (WINAPI *PFN_WglCur)(void);
    PFN_CrBlob pCrBlob = (PFN_CrBlob)gp(dc, "D3DCreateBlob");
    PFN_Pre    pPre    = (PFN_Pre)gp(dc, "D3DPreprocess");
    PFN_Comp   pComp   = (PFN_Comp)gp(dc, "D3DCompile");
    PFN_Refl   pRefl   = (PFN_Refl)gp(dc, "D3DReflect");
    PFN_Dis    pDis    = (PFN_Dis)gp(dc, "D3DDisassemble");
    PFN_Strip  pStrip  = (PFN_Strip)gp(dc, "D3DStripShader");
    PFN_DDC    pDDC    = (PFN_DDC)gp(dd, "DirectDrawCreate");
    PFN_DDCEx  pDDCEx  = (PFN_DDCEx)gp(dd, "DirectDrawCreateEx");
    PFN_Choose pChoose = (PFN_Choose)gp(gd, "ChoosePixelFormat");
    PFN_Describe pDescribe = (PFN_Describe)gp(gd, "DescribePixelFormat");
    PFN_WglCr  pWglCr  = (PFN_WglCr)gp(gl, "wglCreateContext");
    PFN_WglCur pWglCur = (PFN_WglCur)gp(gl, "wglGetCurrentContext");
    int dok = pCrBlob && pPre && pComp && pRefl && pDis && pStrip;

    static const char *const kSrc[4] = {
        "float4 K;\nfloat4 main(float4 p : POSITION) : SV_Position { return p * K; }\n",
        "float4 main(float4 p : POSITION) : SV_Position { return p * SCALE; }\n",
        "Texture2D t : register(t0);\nSamplerState s : register(s0);\n"
        "float4 main(float2 uv : TEXCOORD0) : SV_Target { return t.Sample(s, uv); }\n",
        "float4 main( : SV_Target { return 0; }\n",
    };
    static const char *const kTgt[4] = { "vs_5_0", "ps_5_0", "vs_4_0", "zz_9_9" };
    static const SW_MACRO kDefs[2] = { { "SCALE", "2.5" }, { NULL, NULL } };
    static const BYTE kGarbage[32] = { 'D', 'X', 'B', 'C', 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                                       13, 14, 15, 16, 1, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0 };
    void *blob[3] = { NULL, NULL, NULL };
    uint32_t btgt[3] = { 0, 0, 0 };

    for (int step = 0; step < 200; step++) {
        char k[40], val[192];
        snprintf(k, sizeof(k), "fuzz.d3d_comp.%03d", step);
        STEP_TRY
        uint32_t op = rng_u32(9);
        uint32_t a = rng_u32(4);
        uint32_t b = rng_u32(4);
        uint32_t slot = rng_u32(3);
        uint32_t defs = rng_u32(2); /* drawn every step: a missing export must not shift the stream */
        uint32_t fl = rng_u32(8);

        if (op == 0 && dok) {
            void *code = NULL, *err = NULL;
            HRESULT hr = pComp(kSrc[a], strlen(kSrc[a]), "sw55.hlsl", defs ? (const void *)kDefs : NULL, NULL,
                               "main", kTgt[b], 0, 0, &code, &err);
            int hc = code != NULL, he = err != NULL;
            com_rel(err);
            if (SUCCEEDED(hr) && code) { com_rel(blob[slot]); blob[slot] = code; btgt[slot] = b; }
            else com_rel(code);
            snprintf(val, sizeof(val), "comp:%u:%u:%u:%u:%08X:%d:%d", a, b, defs, slot, (unsigned)hr, hc, he);
            emit(k, val, "0", "-");
        } else if (op == 1 && dok) {
            void *out = NULL, *err = NULL;
            HRESULT hr = pPre(kSrc[a], strlen(kSrc[a]), "sw55.hlsl", defs ? (const void *)kDefs : NULL, NULL, &out, &err);
            int expanded = -1;
            if (out) {
                const char *p = (const char *)VCALL(out, 3, PFN_BPtr)(out);
                SIZE_T n = VCALL(out, 4, PFN_BSize)(out);
                expanded = 0;
                for (SIZE_T i = 0; p && i + 3 <= n; i++) if (!memcmp(p + i, "2.5", 3)) { expanded = 1; break; }
            }
            int he = err != NULL;
            com_rel(out);
            com_rel(err);
            snprintf(val, sizeof(val), "pre:%u:%u:%08X:%d:%d", a, defs, (unsigned)hr, expanded, he);
            emit(k, val, "0", "-");
        } else if (op == 2 && dok) {
            void *r = NULL;
            const void *p = blob[slot] ? VCALL(blob[slot], 3, PFN_BPtr)(blob[slot]) : kGarbage;
            SIZE_T n = blob[slot] ? VCALL(blob[slot], 4, PFN_BSize)(blob[slot]) : sizeof(kGarbage);
            HRESULT hr = pRefl(p, n, &SW_IID_ID3D11ShaderReflection, &r);
            SW_SHDESC d;
            memset(&d, 0, sizeof(d));
            HRESULT hd = r ? VCALL(r, 3, PFN_GetDesc)(r, &d) : E_FAIL;
            com_rel(r);
            snprintf(val, sizeof(val), "refl:%u:%d:%08X:%08X:%X:%u:%u:%u:%u", slot, blob[slot] != NULL, (unsigned)hr,
                     (unsigned)hd, d.Version, d.ConstantBuffers, d.BoundResources, d.InputParameters, d.OutputParameters);
            emit(k, val, "0", "-");
        } else if (op == 3 && dok) {
            void *t = NULL;
            const void *p = blob[slot] ? VCALL(blob[slot], 3, PFN_BPtr)(blob[slot]) : kGarbage;
            SIZE_T n = blob[slot] ? VCALL(blob[slot], 4, PFN_BSize)(blob[slot]) : sizeof(kGarbage);
            HRESULT hr = pDis(p, n, 0, NULL, &t);
            int found = -1;
            if (t) {
                const char *s = (const char *)VCALL(t, 3, PFN_BPtr)(t);
                SIZE_T tn = VCALL(t, 4, PFN_BSize)(t);
                const char *want = kTgt[btgt[slot]];
                size_t wl = strlen(want);
                found = 0;
                for (SIZE_T i = 0; s && i + wl <= tn; i++) if (!memcmp(s + i, want, wl)) { found = 1; break; }
            }
            com_rel(t);
            snprintf(val, sizeof(val), "dis:%u:%d:%08X:%d", slot, blob[slot] != NULL, (unsigned)hr, found);
            emit(k, val, "0", "-");
        } else if (op == 4 && dok) {
            void *s = NULL;
            const void *p = blob[slot] ? VCALL(blob[slot], 3, PFN_BPtr)(blob[slot]) : kGarbage;
            SIZE_T n = blob[slot] ? VCALL(blob[slot], 4, PFN_BSize)(blob[slot]) : sizeof(kGarbage);
            HRESULT hr = pStrip(p, n, fl, &s);
            int smaller = s ? (VCALL(s, 4, PFN_BSize)(s) <= n) : -1;
            com_rel(s);
            snprintf(val, sizeof(val), "strip:%u:%d:%u:%08X:%d", slot, blob[slot] != NULL, fl, (unsigned)hr, smaller);
            emit(k, val, "0", "-");
        } else if (op == 5 && dok) {
            static const SIZE_T kSz[4] = { 0, 1, 17, 4096 };
            void *bl = NULL;
            HRESULT hr = pCrBlob(kSz[a], &bl);
            int szok = -1, rt = -1;
            if (bl) {
                BYTE *p = (BYTE *)VCALL(bl, 3, PFN_BPtr)(bl);
                SIZE_T n = VCALL(bl, 4, PFN_BSize)(bl);
                szok = n == kSz[a];
                if (p && n == kSz[a]) {
                    for (SIZE_T i = 0; i < n; i++) p[i] = (BYTE)(i * 13u + b);
                    rt = 1;
                    for (SIZE_T i = 0; i < n; i++) if (p[i] != (BYTE)(i * 13u + b)) { rt = 0; break; }
                }
            }
            com_rel(bl);
            snprintf(val, sizeof(val), "blob:%u:%08X:%d:%d", a, (unsigned)hr, szok, rt);
            emit(k, val, "0", "-");
        } else if (op == 6 && pDDC && pDDCEx) {
            /* Invalid arguments only: never creates a real DirectDraw device. */
            void *dd7 = NULL;
            GUID bogus = SW_BOGUS_GUID;
            HRESULT hr;
            if (a == 0) hr = pDDC(&bogus, &dd7, NULL);
            else if (a == 1) hr = pDDC(&bogus, &dd7, &g_dobj);
            else if (a == 2) hr = pDDCEx(NULL, &dd7, &SW_IID_IDirectDraw, NULL);
            else hr = pDDC(NULL, &dd7, &g_dobj);
            int got = dd7 != NULL;
            com_rel(dd7);
            snprintf(val, sizeof(val), "ddraw:%u:%08X:%d", a, (unsigned)hr, got);
            emit(k, val, "0", "-");
        } else if (op == 7 && pChoose && pDescribe && pWglCr && pWglCur) {
            PIXELFORMATDESCRIPTOR pfd;
            memset(&pfd, 0, sizeof(pfd));
            pfd.nSize = sizeof(pfd);
            pfd.nVersion = 1;
            pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
            pfd.cColorBits = 32;
            HDC bad = b & 1 ? (HDC)BOGUS_HANDLE : NULL;
            SetLastError(0);
            long r;
            if (a == 0) r = pChoose(bad, &pfd);
            else if (a == 1) r = pDescribe(bad, 1, sizeof(pfd), &pfd);
            else if (a == 2) r = pWglCr(bad) != NULL;
            else r = pWglCur() != NULL;
            DWORD e = a == 3 ? 0 : GetLastError();
            snprintf(val, sizeof(val), "pf:%u:%u:%ld", a, b & 1, r);
            emit_gle(k, val, e);
        } else if (op == 8 && dok) {
            /* Empty source / missing entry point / wrong-stage target. */
            void *code = NULL, *err = NULL;
            HRESULT hr;
            if (a == 0) hr = pComp("", 0, NULL, NULL, NULL, "main", "vs_5_0", 0, 0, &code, &err);
            else if (a == 1) hr = pComp(kSrc[0], strlen(kSrc[0]), NULL, NULL, NULL, "nomain", "vs_5_0", 0, 0, &code, &err);
            else if (a == 2) hr = pComp(kSrc[2], strlen(kSrc[2]), NULL, NULL, NULL, "main", "vs_5_0", 0, 0, &code, &err);
            else hr = pComp(kSrc[0], strlen(kSrc[0]), NULL, NULL, NULL, "main", "vs_5_0", 0, 0, &code, NULL);
            int hc = code != NULL, he = err != NULL;
            com_rel(code);
            com_rel(err);
            snprintf(val, sizeof(val), "compbad:%u:%08X:%d:%d", a, (unsigned)hr, hc, he);
            emit(k, val, "0", "-");
        } else {
            emit(k, "noapi", "0", "-");
        }
        STEP_END(k)
    }
    for (int i = 0; i < 3; i++) com_rel(blob[i]);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep55_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_dde();
    fuzz_clip_ole();
    fuzz_print_dlg();
    fuzz_gdi_meta();
    fuzz_d3d_comp();
    fflush(stdout);
    return 0;
}

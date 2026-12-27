/* Dual-arch Win11 26100 contract & regression test for Sweep 150 tail + NH-35:
 *   1. S150-OPEN-1 (user32_ui_ext.cpp): EnterMoveSizeLoop hidden HTRIGHT -> FALSE (0/0),
 *      visible HTRIGHT -> TRUE (1/1), HTCAPTION clears GLE to 0.
 *   2. S150-OPEN-2 (user32_misc.cpp): SetThreadDesktop checks thread-has-windows ERROR_BUSY (170)
 *      before handle access rights ERROR_ACCESS_DENIED (5).
 *   3. S150-OPEN-3 (imm.cpp): ImmGetImeInfoEx & ImmLoadLayout match active system HKL (0x04090409)
 *      and installed IMEs while rejecting nonexistent bogus 0xE0990409.
 *   4. S150-OPEN-4 (imm.cpp): CtfImmIsGuidMapEnable -> FALSE and CtfImmGetGuidAtom -> E_FAIL (atom=0)
 *      on plain ImmCreateContext() even after ITfThreadMgr::Activate.
 *   5. S150-OPEN-9 (oleclip.cpp): ClipData::SetData delegates only to owner IDataObject::SetData
 *      without injecting synthetic SetClipboardData entries (GetData -> DV_E_FORMATETC unless owner serves it).
 *   6. S150-OPEN-18 (mfreader.cpp): Sync IMFSourceReader::ReadSample(stream, 0, &act, &sf, &ts, NULL)
 *      returns E_POINTER while MF_SOURCE_READER_CONTROLF_DRAIN + NULL and async callback mode stay S_OK.
 *   7. NH-35 (mfreader.cpp): Same-subtype PCM->PCM (22050 mono -> 48000 stereo) and PCM->Float resampling
 *      across BOTH MFCreateSourceReaderFromByteStream and MFCreateSourceReaderFromMediaSource.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <ole2.h>
#include <shlwapi.h>
#include <imm.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>

static const GUID kGuidNull = { 0 };

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* =========================================================================
 * 1. S150-OPEN-1: EnterMoveSizeLoop hidden HTRIGHT + HTCAPTION GLE=0
 * ========================================================================= */
static volatile int g_ms_enter = 0, g_ms_exit = 0;
static LRESULT CALLBACK s150_ms_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ENTERSIZEMOVE) {
        g_ms_enter++;
        PostMessageW(h, WM_LBUTTONUP, 0, 0);
        return 0;
    }
    if (m == WM_EXITSIZEMOVE) {
        g_ms_exit++;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_s150_open1_enter_move_size_loop(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *emsl_t)(HWND, POINT, UINT);
    emsl_t pEmsl = u32 ? (emsl_t)(void *)GetProcAddress(u32, "EnterMoveSizeLoop") : NULL;
    CHECK(pEmsl != NULL, "EnterMoveSizeLoop export missing");
    if (!pEmsl) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = s150_ms_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S150TailMoveSizeCls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, L"S150TailMoveSizeCls", L"s150", WS_OVERLAPPEDWINDOW,
                              40, 40, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW failed");
    if (!hw) return;

    POINT pt = { 50, 50 };
    SetLastError(0);
    CHECK(!pEmsl(NULL, pt, HTCAPTION) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "EnterMoveSizeLoop(NULL) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pEmsl(hw, pt, 99) && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnterMoveSizeLoop(bad hitTest) gle=%lu", GetLastError());

    /* Hidden window: HTCAPTION succeeds and clears LastError to 0; HTRIGHT returns FALSE without entering loop */
    g_ms_enter = 0; g_ms_exit = 0;
    SetLastError(0x12345);
    CHECK(pEmsl(hw, pt, HTCAPTION) == TRUE && GetLastError() == 0,
          "EnterMoveSizeLoop(hidden, HTCAPTION) gle=%lu", GetLastError());
    CHECK(g_ms_enter == 1 && g_ms_exit == 1,
          "EnterMoveSizeLoop(hidden, HTCAPTION) enter/exit=%d/%d", g_ms_enter, g_ms_exit);

    g_ms_enter = 0; g_ms_exit = 0;
    CHECK(pEmsl(hw, pt, HTRIGHT) == FALSE && g_ms_enter == 0 && g_ms_exit == 0,
          "EnterMoveSizeLoop(hidden, HTRIGHT) must return FALSE (0/0), got %d/%d", g_ms_enter, g_ms_exit);

    /* Visible window: HTRIGHT succeeds, clears LastError to 0, and enters/exits move-size loop */
    ShowWindow(hw, SW_SHOW);
    g_ms_enter = 0; g_ms_exit = 0;
    SetLastError(0x12345);
    CHECK(pEmsl(hw, pt, HTRIGHT) == TRUE && GetLastError() == 0,
          "EnterMoveSizeLoop(visible, HTRIGHT) gle=%lu", GetLastError());
    CHECK(g_ms_enter == 1 && g_ms_exit == 1,
          "EnterMoveSizeLoop(visible, HTRIGHT) enter/exit=%d/%d", g_ms_enter, g_ms_exit);

    /* Visible non-thickframe window: HTRIGHT still fails FALSE, HTCAPTION succeeds */
    HWND hp = CreateWindowExW(0, L"S150TailMoveSizeCls", L"pop", WS_POPUP | WS_VISIBLE,
                              40, 40, 120, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(hp != NULL, "CreateWindowExW(WS_POPUP) failed");
    if (hp) {
        g_ms_enter = 0; g_ms_exit = 0;
        CHECK(pEmsl(hp, pt, HTRIGHT) == FALSE && g_ms_enter == 0 && g_ms_exit == 0,
              "EnterMoveSizeLoop(WS_POPUP no thickframe, HTRIGHT) must fail");
        g_ms_enter = 0; g_ms_exit = 0;
        SetLastError(0x54321);
        CHECK(pEmsl(hp, pt, HTCAPTION) == TRUE && GetLastError() == 0 && g_ms_enter == 1 && g_ms_exit == 1,
              "EnterMoveSizeLoop(WS_POPUP, HTCAPTION) failed");
        DestroyWindow(hp);
    }
    DestroyWindow(hw);
}

/* =========================================================================
 * 2. S150-OPEN-2: SetThreadDesktop ERROR_BUSY (170) before ERROR_ACCESS_DENIED (5)
 * ========================================================================= */
static DWORD WINAPI s150_desk_worker(void *param)
{
    (void)param;
    HDESK orig = GetThreadDesktop(GetCurrentThreadId());
    CHECK(orig != NULL, "GetThreadDesktop failed");
    HDESK d_full = CreateDesktopW(L"S150TailDesk", NULL, NULL, 0, GENERIC_ALL, NULL);
    CHECK(d_full != NULL, "CreateDesktopW failed gle=%lu", GetLastError());
    if (!d_full) return 1;

    HDESK d_narrow = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), d_full, GetCurrentProcess(),
                          (HANDLE *)&d_narrow, READ_CONTROL, FALSE, 0) && d_narrow != NULL,
          "DuplicateHandle(READ_CONTROL) failed");

    /* Without windows: invalid -> 6, narrow -> 5 (ERROR_ACCESS_DENIED), full -> TRUE */
    SetLastError(0);
    CHECK(!SetThreadDesktop(NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "SetThreadDesktop(NULL, no wnd) gle=%lu", GetLastError());
    if (d_narrow) {
        SetLastError(0);
        CHECK(!SetThreadDesktop(d_narrow) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetThreadDesktop(narrow, no wnd) gle=%lu (want 5)", GetLastError());
    }
    CHECK(SetThreadDesktop(d_full) == TRUE, "SetThreadDesktop(d_full, no wnd) gle=%lu", GetLastError());
    CHECK(SetThreadDesktop(orig) == TRUE, "SetThreadDesktop(orig, no wnd) gle=%lu", GetLastError());

    /* With a live window on this thread: invalid -> 6, narrow & full -> ERROR_BUSY (170), orig -> TRUE */
    HWND hw = CreateWindowExW(0, L"STATIC", L"desk", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW in desk worker failed");
    if (hw) {
        SetLastError(0);
        CHECK(!SetThreadDesktop(NULL) && GetLastError() == ERROR_INVALID_HANDLE,
              "SetThreadDesktop(NULL, with wnd) gle=%lu", GetLastError());
        if (d_narrow) {
            SetLastError(0);
            CHECK(!SetThreadDesktop(d_narrow) && GetLastError() == ERROR_BUSY,
                  "SetThreadDesktop(narrow, with wnd) gle=%lu (want ERROR_BUSY=170)", GetLastError());
        }
        SetLastError(0);
        CHECK(!SetThreadDesktop(d_full) && GetLastError() == ERROR_BUSY,
              "SetThreadDesktop(d_full, with wnd) gle=%lu (want ERROR_BUSY=170)", GetLastError());
        CHECK(SetThreadDesktop(orig) == TRUE, "SetThreadDesktop(orig, with wnd) gle=%lu", GetLastError());
        DestroyWindow(hw);
    }

    /* After destroying window: narrow returns ERROR_ACCESS_DENIED (5) again, full succeeds */
    if (d_narrow) {
        SetLastError(0);
        CHECK(!SetThreadDesktop(d_narrow) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetThreadDesktop(narrow, post-destroy) gle=%lu (want 5)", GetLastError());
        CloseDesktop(d_narrow);
    }
    CHECK(SetThreadDesktop(d_full) == TRUE, "SetThreadDesktop(d_full, post-destroy)");
    CHECK(SetThreadDesktop(orig) == TRUE, "SetThreadDesktop(orig, post-destroy)");
    CloseDesktop(d_full);
    return 0;
}

static void test_s150_open2_set_thread_desktop(void)
{
    HANDLE th = CreateThread(NULL, 0, s150_desk_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread desk worker failed");
    if (th) {
        CHECK(WaitForSingleObject(th, 4000) == WAIT_OBJECT_0, "desk worker timeout");
        CloseHandle(th);
    }
}

/* =========================================================================
 * 3 & 4. S150-OPEN-3 & S150-OPEN-4: IMM32 ImmGetImeInfoEx / ImmLoadLayout / CtfImm*
 * ========================================================================= */
typedef struct {
    DWORD dwPrivateDataSize;
    DWORD fdwProperty;
    DWORD fdwConversionCaps;
    DWORD fdwSentenceCaps;
    DWORD fdwUICaps;
    DWORD fdwSCSCaps;
    DWORD fdwSelectCaps;
} S150_IMEINFO;

typedef struct {
    HKL hkl;
    S150_IMEINFO ImeInfo;
    WCHAR wszUIClass[16];
    DWORD fdwInitConvMode;
    BOOL fInitOpen;
    BOOL fLoadFlag;
    DWORD dwProdVersion;
    DWORD dwImeWinVersion;
    WCHAR wszImeDescription[50];
    WCHAR wszImeFile[80];
    DWORD fFlags;
} S150_IMEINFOEX;

static void test_s150_open3_open4_imm(void)
{
    HMODULE himm = LoadLibraryA("imm32.dll");
    HMODULE hctf = LoadLibraryA("msctf.dll");
    CHECK(himm != NULL && hctf != NULL, "load imm32/msctf");
    if (!himm || !hctf) return;

    typedef BOOL (WINAPI *giie_t)(S150_IMEINFOEX *, DWORD, const void *);
    typedef BOOL (WINAPI *ill_t)(HKL, S150_IMEINFOEX *);
    typedef LONG (WINAPI *ga_t)(HIMC, BYTE, DWORD *);
    typedef BOOL (WINAPI *gme_t)(HIMC);
    giie_t pGiie = (giie_t)(void *)GetProcAddress(himm, "ImmGetImeInfoEx");
    ill_t pIll = (ill_t)(void *)GetProcAddress(himm, "ImmLoadLayout");
    ga_t pGa = (ga_t)(void *)GetProcAddress(himm, "CtfImmGetGuidAtom");
    gme_t pGme = (gme_t)(void *)GetProcAddress(himm, "CtfImmIsGuidMapEnable");
    CHECK(pGiie && pIll && pGa && pGme, "imm32 exports present");
    if (!pGiie || !pIll || !pGa || !pGme) return;

    /* S150-OPEN-3: active system layout (0x04090409) returns TRUE; bogus 0xE0990409 returns FALSE */
    HKL active = GetKeyboardLayout(0);
    HKL bogus = (HKL)(uintptr_t)0xE0990409u;
    S150_IMEINFOEX ex;

    memset(&ex, 0, sizeof ex);
    CHECK(pGiie(&ex, 0, &active) == TRUE && ex.hkl == active,
          "ImmGetImeInfoEx(active=%p) failed ex.hkl=%p", (void *)active, (void *)ex.hkl);
    memset(&ex, 0, sizeof ex);
    CHECK(pGiie(&ex, 1, &active) == TRUE && ex.hkl == active,
          "ImmGetImeInfoEx(TFS, active=%p) failed", (void *)active);
    memset(&ex, 0, sizeof ex);
    CHECK(pIll(active, &ex) == TRUE && ex.hkl == active,
          "ImmLoadLayout(active=%p) failed", (void *)active);

    memset(&ex, 0, sizeof ex);
    CHECK(pGiie(&ex, 0, &bogus) == FALSE && ex.hkl == NULL,
          "ImmGetImeInfoEx(bogus=0xE0990409) must return FALSE");
    memset(&ex, 0, sizeof ex);
    CHECK(pIll(bogus, &ex) == FALSE && ex.hkl == NULL,
          "ImmLoadLayout(bogus=0xE0990409) must return FALSE");

    /* Installed IME still succeeds in both ImmGetImeInfoEx (HKL & filename) and ImmLoadLayout */
    HKL inst = ImmInstallIMEW(L"s150tail.ime", L"S150 Tail IME");
    CHECK(inst != NULL, "ImmInstallIMEW failed");
    if (inst) {
        memset(&ex, 0, sizeof ex);
        CHECK(pGiie(&ex, 0, &inst) == TRUE && ex.hkl == inst &&
              wcscmp(ex.wszImeFile, L"S150TAIL.IME") == 0 &&
              wcscmp(ex.wszImeDescription, L"S150 Tail IME") == 0,
              "ImmGetImeInfoEx(installed HKL) mismatch");
        memset(&ex, 0, sizeof ex);
        CHECK(pGiie(&ex, 3, L"s150tail.ime") == TRUE && ex.hkl == inst,
              "ImmGetImeInfoEx(installed filename) mismatch");
        memset(&ex, 0, sizeof ex);
        CHECK(pIll(inst, &ex) == TRUE && ex.hkl == inst,
              "ImmLoadLayout(installed HKL) mismatch");
    }

    /* S150-OPEN-4: plain ImmCreateContext() -> CtfImmIsGuidMapEnable=FALSE, CtfImmGetGuidAtom=E_FAIL (pre & post Activate) */
    HIMC himc = ImmCreateContext();
    CHECK(himc != NULL, "ImmCreateContext failed");
    if (himc) {
        DWORD atom = 0x11223344u;
        CHECK(pGme(NULL) == FALSE, "CtfImmIsGuidMapEnable(NULL) -> FALSE");
        CHECK(pGa(NULL, 1, &atom) == E_FAIL && atom == 0, "CtfImmGetGuidAtom(NULL) -> E_FAIL, atom=0");
        CHECK(pGa(himc, 1, NULL) == E_INVALIDARG, "CtfImmGetGuidAtom(NULL out) -> E_INVALIDARG");

        atom = 0x55667788u;
        CHECK(pGme(himc) == FALSE, "CtfImmIsGuidMapEnable(pre-Activate) -> FALSE");
        CHECK(pGa(himc, 1, &atom) == E_FAIL && atom == 0, "CtfImmGetGuidAtom(pre-Activate) -> E_FAIL, atom=0");

        typedef HRESULT (WINAPI *ctm_t)(void **);
        typedef struct {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *Activate)(void *, DWORD *);
            HRESULT (WINAPI *Deactivate)(void *);
        } S150_TmVtbl;
        ctm_t pCtm = (ctm_t)(void *)GetProcAddress(hctf, "TF_CreateThreadMgr");
        struct { const S150_TmVtbl *lpVtbl; } *tm = NULL;
        if (pCtm && SUCCEEDED(pCtm((void **)&tm)) && tm) {
            DWORD tid = 0;
            CHECK(tm->lpVtbl->Activate(tm, &tid) == S_OK, "ITfThreadMgr::Activate");
            atom = 0x99AABBCCu;
            CHECK(pGme(himc) == FALSE, "CtfImmIsGuidMapEnable(post-Activate) -> FALSE");
            CHECK(pGa(himc, 1, &atom) == E_FAIL && atom == 0,
                  "CtfImmGetGuidAtom(post-Activate) -> E_FAIL, atom=%lu", (unsigned long)atom);
            tm->lpVtbl->Deactivate(tm);
            tm->lpVtbl->Release(tm);
        }
        ImmDestroyContext(himc);
    }
}

/* =========================================================================
 * 5. S150-OPEN-9: oleclip ClipData::SetData no synthetic SetClipboardData
 * ========================================================================= */
typedef struct {
    IDataObject iface;
    LONG refs;
    HRESULT set_hr;
    int set_calls;
    int store_data;
    CLIPFORMAT stored_cf;
    char stored_buf[64];
    size_t stored_len;
} S150ClipOwner;

static HRESULT WINAPI sco_qi(IDataObject *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) {
        *out = t;
        InterlockedIncrement(&((S150ClipOwner *)t)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sco_ar(IDataObject *t) { return (ULONG)InterlockedIncrement(&((S150ClipOwner *)t)->refs); }
static ULONG WINAPI sco_rel(IDataObject *t) { return (ULONG)InterlockedDecrement(&((S150ClipOwner *)t)->refs); }
static HRESULT WINAPI sco_gd(IDataObject *t, FORMATETC *f, STGMEDIUM *m)
{
    S150ClipOwner *o = (S150ClipOwner *)t;
    if (!o->store_data || !o->stored_len || !f || f->cfFormat != o->stored_cf || !(f->tymed & TYMED_HGLOBAL))
        return DV_E_FORMATETC;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, o->stored_len);
    if (!hg) return E_OUTOFMEMORY;
    void *p = GlobalLock(hg);
    memcpy(p, o->stored_buf, o->stored_len);
    GlobalUnlock(hg);
    memset(m, 0, sizeof *m);
    m->tymed = TYMED_HGLOBAL;
    m->hGlobal = hg;
    return S_OK;
}
static HRESULT WINAPI sco_gdh(IDataObject *t, FORMATETC *f, STGMEDIUM *m) { (void)t; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI sco_qgd(IDataObject *t, FORMATETC *f)
{
    S150ClipOwner *o = (S150ClipOwner *)t;
    return (o->store_data && o->stored_len && f && f->cfFormat == o->stored_cf) ? S_OK : DV_E_FORMATETC;
}
static HRESULT WINAPI sco_gcf(IDataObject *t, FORMATETC *i, FORMATETC *o) { (void)t; (void)i; (void)o; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI sco_sd(IDataObject *t, FORMATETC *f, STGMEDIUM *m, BOOL rel)
{
    S150ClipOwner *o = (S150ClipOwner *)t;
    o->set_calls++;
    if (SUCCEEDED(o->set_hr) && o->store_data && f && m && m->tymed == TYMED_HGLOBAL && m->hGlobal) {
        SIZE_T sz = GlobalSize(m->hGlobal);
        if (sz > sizeof o->stored_buf) sz = sizeof o->stored_buf;
        void *p = GlobalLock(m->hGlobal);
        if (p) {
            memcpy(o->stored_buf, p, sz);
            o->stored_len = (size_t)sz;
            o->stored_cf = f->cfFormat;
            GlobalUnlock(m->hGlobal);
        }
    }
    if (SUCCEEDED(o->set_hr) && rel && m) ReleaseStgMedium(m);
    return o->set_hr;
}
static HRESULT WINAPI sco_ef(IDataObject *t, DWORD d, IEnumFORMATETC **o) { (void)t; (void)d; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sco_da(IDataObject *t, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)t; (void)f; (void)a; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI sco_du(IDataObject *t, DWORD c) { (void)t; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI sco_ea(IDataObject *t, IEnumSTATDATA **o) { (void)t; if (o) *o = NULL; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl g_sco_vtbl = {
    sco_qi, sco_ar, sco_rel, sco_gd, sco_gdh, sco_qgd, sco_gcf, sco_sd, sco_ef, sco_da, sco_du, sco_ea
};

static void test_s150_open9_oleclip(void)
{
    CLIPFORMAT cf = (CLIPFORMAT)RegisterClipboardFormatW(L"TitaniaS150ClipNoInject");
    FORMATETC fe = { cf, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };

    /* 1. Accepting owner that does NOT serve GetData: SetData -> S_OK, GetData -> DV_E_FORMATETC (no synthetic clipboard entry) */
    S150ClipOwner acc;
    memset(&acc, 0, sizeof acc);
    acc.iface.lpVtbl = &g_sco_vtbl;
    acc.refs = 1;
    acc.set_hr = S_OK;
    CHECK(OleSetClipboard(&acc.iface) == E_NOTIMPL, "OleSetClipboard(acc) expected E_NOTIMPL");
    IDataObject *clip = NULL;
    CHECK(OleGetClipboard(&clip) == S_OK && clip != NULL, "OleGetClipboard(acc)");
    if (clip) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 12);
        memcpy(GlobalLock(hg), "S150Clip!", 10);
        GlobalUnlock(hg);
        STGMEDIUM sm;
        memset(&sm, 0, sizeof sm);
        sm.tymed = TYMED_HGLOBAL;
        sm.hGlobal = hg;
        CHECK(IDataObject_SetData(clip, &fe, &sm, TRUE) == S_OK, "ClipData::SetData(acc) -> S_OK");
        CHECK(acc.set_calls == 1, "ClipData::SetData delegated once (%d)", acc.set_calls);
        CHECK(!IsClipboardFormatAvailable(cf), "Win32 clipboard must NOT have synthetic format %u", (unsigned)cf);
        STGMEDIUM mg;
        memset(&mg, 0, sizeof mg);
        CHECK(IDataObject_GetData(clip, &fe, &mg) == DV_E_FORMATETC,
              "ClipData::GetData(acc) must return DV_E_FORMATETC");
        IDataObject_Release(clip);
        clip = NULL;
    }

    /* 2. Storing owner contract: SetData stores in owner -> GetData retrieves exact payload via owner */
    S150ClipOwner store;
    memset(&store, 0, sizeof store);
    store.iface.lpVtbl = &g_sco_vtbl;
    store.refs = 1;
    store.set_hr = S_OK;
    store.store_data = 1;
    CHECK(OleSetClipboard(&store.iface) == E_NOTIMPL, "OleSetClipboard(store)");
    CHECK(OleGetClipboard(&clip) == S_OK && clip != NULL, "OleGetClipboard(store)");
    if (clip) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 12);
        memcpy(GlobalLock(hg), "RoundTrip", 10);
        GlobalUnlock(hg);
        STGMEDIUM sm;
        memset(&sm, 0, sizeof sm);
        sm.tymed = TYMED_HGLOBAL;
        sm.hGlobal = hg;
        CHECK(IDataObject_SetData(clip, &fe, &sm, FALSE) == S_OK && store.set_calls == 1,
              "ClipData::SetData(store) -> S_OK");
        GlobalFree(hg);
        CHECK(!IsClipboardFormatAvailable(cf), "Win32 clipboard still must NOT have synthetic format");
        STGMEDIUM mg;
        memset(&mg, 0, sizeof mg);
        CHECK(IDataObject_GetData(clip, &fe, &mg) == S_OK && mg.tymed == TYMED_HGLOBAL && mg.hGlobal != NULL,
              "ClipData::GetData(store) -> S_OK");
        if (mg.hGlobal) {
            void *p = GlobalLock(mg.hGlobal);
            CHECK(p && memcmp(p, "RoundTrip", 10) == 0, "ClipData::GetData(store) payload mismatch");
            GlobalUnlock(mg.hGlobal);
            ReleaseStgMedium(&mg);
        }
        IDataObject_Release(clip);
    }
    OleSetClipboard(NULL);
}

/* =========================================================================
 * 6 & 7. S150-OPEN-18 & NH-35: IMFSourceReader ReadSample(NULL) + PCM/Float resampling
 * ========================================================================= */
#define NATIVE_RATE 22050u
#define NATIVE_CH   1u
#define NATIVE_BITS 16u
#define NATIVE_FRAMES 22050u
#define NATIVE_BYTES (NATIVE_FRAMES * 2u)
#define TONE_HZ 440.0

static void build_sine_wav(BYTE **out_wav, DWORD *out_wav_len, int16_t **out_pcm)
{
    DWORD wav_len = 44u + NATIVE_BYTES;
    BYTE *wav = (BYTE *)calloc(1, wav_len);
    int16_t *pcm = (int16_t *)calloc(NATIVE_FRAMES, sizeof(int16_t));
    for (DWORD i = 0; i < NATIVE_FRAMES; i++) {
        double v = 0.75 * sin(2.0 * 3.14159265358979323846 * TONE_HZ * (double)i / (double)NATIVE_RATE);
        pcm[i] = (int16_t)(v * 32767.0);
    }
    memcpy(wav + 0, "RIFF", 4);
    DWORD riff_sz = wav_len - 8u;
    memcpy(wav + 4, &riff_sz, 4);
    memcpy(wav + 8, "WAVEfmt ", 8);
    DWORD fmt_sz = 16u;
    WORD tag = 1u, ch = (WORD)NATIVE_CH, ba = 2u, bits = (WORD)NATIVE_BITS;
    DWORD rate = NATIVE_RATE, avg = NATIVE_RATE * 2u;
    memcpy(wav + 16, &fmt_sz, 4);
    memcpy(wav + 20, &tag, 2);
    memcpy(wav + 22, &ch, 2);
    memcpy(wav + 24, &rate, 4);
    memcpy(wav + 28, &avg, 4);
    memcpy(wav + 32, &ba, 2);
    memcpy(wav + 34, &bits, 2);
    memcpy(wav + 36, "data", 4);
    DWORD data_sz = NATIVE_BYTES;
    memcpy(wav + 40, &data_sz, 4);
    memcpy(wav + 44, pcm, NATIVE_BYTES);
    *out_wav = wav;
    *out_wav_len = wav_len;
    *out_pcm = pcm;
}

static IMFMediaType *make_audio_mt(const GUID *sub, UINT32 rate, UINT32 ch, UINT32 bits)
{
    IMFMediaType *mt = NULL;
    if (FAILED(MFCreateMediaType(&mt)) || !mt) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, sub);
    if (rate) IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
    if (ch) IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, ch);
    if (bits) IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
    if (rate && ch && bits) {
        UINT32 ba = ch * (bits / 8u);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, ba);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, ba * rate);
    }
    return mt;
}

/* Custom in-memory PCM IMFMediaSource + IMFMediaStream to exercise GenericSourceReader */
typedef struct S150PcmSource S150PcmSource;
typedef struct {
    IMFMediaStream iface;
    LONG refs;
    S150PcmSource *parent;
    IMFMediaEventQueue *q;
    IMFStreamDescriptor *sd;
    DWORD byte_pos;
} S150PcmStream;

struct S150PcmSource {
    IMFMediaSource iface;
    LONG refs;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    S150PcmStream *stream;
    const BYTE *pcm;
    DWORD pcm_len;
    DWORD chunk_sz;
    int sync_eos;
    int req_calls;
    int is_video;
    DWORD video_frames;
};

static HRESULT WINAPI ps_qi(IMFMediaStream *t, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaStream)) {
        *o = t; InterlockedIncrement(&((S150PcmStream *)t)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ps_ar(IMFMediaStream *t) { return (ULONG)InterlockedIncrement(&((S150PcmStream *)t)->refs); }
static ULONG WINAPI ps_rel(IMFMediaStream *t)
{
    S150PcmStream *s = (S150PcmStream *)t;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (!r) {
        if (s->q) { IMFMediaEventQueue_Shutdown(s->q); IMFMediaEventQueue_Release(s->q); }
        if (s->sd) IMFStreamDescriptor_Release(s->sd);
        free(s);
    }
    return r;
}
static HRESULT WINAPI ps_ge(IMFMediaStream *t, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((S150PcmStream *)t)->q, f, e); }
static HRESULT WINAPI ps_bge(IMFMediaStream *t, IMFAsyncCallback *c, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((S150PcmStream *)t)->q, c, st); }
static HRESULT WINAPI ps_ege(IMFMediaStream *t, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((S150PcmStream *)t)->q, r, e); }
static HRESULT WINAPI ps_qe(IMFMediaStream *t, MediaEventType m, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((S150PcmStream *)t)->q, m, g, hr, v); }
static HRESULT WINAPI ps_gms(IMFMediaStream *t, IMFMediaSource **o)
{
    S150PcmStream *s = (S150PcmStream *)t;
    *o = &s->parent->iface;
    IMFMediaSource_AddRef(*o);
    return S_OK;
}
static HRESULT WINAPI ps_gsd(IMFMediaStream *t, IMFStreamDescriptor **o)
{
    S150PcmStream *s = (S150PcmStream *)t;
    *o = s->sd;
    IMFStreamDescriptor_AddRef(*o);
    return S_OK;
}
static HRESULT WINAPI ps_req(IMFMediaStream *t, IUnknown *tok)
{
    (void)tok;
    S150PcmStream *s = (S150PcmStream *)t;
    s->parent->req_calls++;
    if (s->parent->is_video) {
        if (s->byte_pos >= s->parent->video_frames) {
            if (s->parent->sync_eos) return MF_E_END_OF_STREAM;
            PROPVARIANT empty; memset(&empty, 0, sizeof empty);
            return IMFMediaEventQueue_QueueEventParamVar(s->q, MEEndOfStream, &kGuidNull, S_OK, &empty);
        }
        IMFSample *smp = NULL;
        IMFMediaBuffer *mb = NULL;
        if (FAILED(MFCreateSample(&smp)) || FAILED(MFCreateMemoryBuffer(s->parent->pcm_len, &mb))) {
            if (smp) IMFSample_Release(smp);
            return E_OUTOFMEMORY;
        }
        BYTE *dst = NULL;
        if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &dst, NULL, NULL))) {
            memcpy(dst, s->parent->pcm, s->parent->pcm_len);
            IMFMediaBuffer_Unlock(mb);
            IMFMediaBuffer_SetCurrentLength(mb, s->parent->pcm_len);
        }
        LONGLONG ts = (LONGLONG)s->byte_pos * 1000000ll;
        s->byte_pos++;
        IMFSample_AddBuffer(smp, mb);
        IMFMediaBuffer_Release(mb);
        IMFSample_SetSampleTime(smp, ts);
        IMFSample_SetSampleDuration(smp, 1000000ll);
        IMFSample_SetUINT32(smp, &MFSampleExtension_CleanPoint, 1);
        HRESULT hr = IMFMediaEventQueue_QueueEventParamUnk(s->q, MEMediaSample, &kGuidNull, S_OK, (IUnknown *)smp);
        IMFSample_Release(smp);
        return hr;
    }
    if (s->byte_pos >= s->parent->pcm_len) {
        if (s->parent->sync_eos) return MF_E_END_OF_STREAM;
        PROPVARIANT empty; memset(&empty, 0, sizeof empty);
        return IMFMediaEventQueue_QueueEventParamVar(s->q, MEEndOfStream, &kGuidNull, S_OK, &empty);
    }
    DWORD chunk = s->parent->chunk_sz ? s->parent->chunk_sz : 4410u; /* default 0.1s per sample */
    if (chunk > s->parent->pcm_len - s->byte_pos) chunk = s->parent->pcm_len - s->byte_pos;
    IMFSample *smp = NULL;
    IMFMediaBuffer *mb = NULL;
    if (FAILED(MFCreateSample(&smp)) || FAILED(MFCreateMemoryBuffer(chunk, &mb))) {
        if (smp) IMFSample_Release(smp);
        return E_OUTOFMEMORY;
    }
    BYTE *dst = NULL;
    if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &dst, NULL, NULL))) {
        memcpy(dst, s->parent->pcm + s->byte_pos, chunk);
        IMFMediaBuffer_Unlock(mb);
        IMFMediaBuffer_SetCurrentLength(mb, chunk);
    }
    LONGLONG ts = (LONGLONG)((uint64_t)s->byte_pos * 10000000ull / (NATIVE_RATE * 2u));
    LONGLONG dur = (LONGLONG)((uint64_t)chunk * 10000000ull / (NATIVE_RATE * 2u));
    s->byte_pos += chunk;
    IMFSample_AddBuffer(smp, mb);
    IMFMediaBuffer_Release(mb);
    IMFSample_SetSampleTime(smp, ts);
    IMFSample_SetSampleDuration(smp, dur);
    HRESULT hr = IMFMediaEventQueue_QueueEventParamUnk(s->q, MEMediaSample, &kGuidNull, S_OK, (IUnknown *)smp);
    IMFSample_Release(smp);
    return hr;
}
static IMFMediaStreamVtbl g_ps_vtbl = { ps_qi, ps_ar, ps_rel, ps_ge, ps_bge, ps_ege, ps_qe, ps_gms, ps_gsd, ps_req };

static HRESULT WINAPI psrc_qi(IMFMediaSource *t, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaSource)) {
        *o = t; InterlockedIncrement(&((S150PcmSource *)t)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI psrc_ar(IMFMediaSource *t) { return (ULONG)InterlockedIncrement(&((S150PcmSource *)t)->refs); }
static ULONG WINAPI psrc_rel(IMFMediaSource *t)
{
    S150PcmSource *s = (S150PcmSource *)t;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (!r) {
        if (s->q) { IMFMediaEventQueue_Shutdown(s->q); IMFMediaEventQueue_Release(s->q); }
        if (s->pd) IMFPresentationDescriptor_Release(s->pd);
        if (s->stream) IMFMediaStream_Release(&s->stream->iface);
        free(s);
    }
    return r;
}
static HRESULT WINAPI psrc_ge(IMFMediaSource *t, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((S150PcmSource *)t)->q, f, e); }
static HRESULT WINAPI psrc_bge(IMFMediaSource *t, IMFAsyncCallback *c, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((S150PcmSource *)t)->q, c, st); }
static HRESULT WINAPI psrc_ege(IMFMediaSource *t, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((S150PcmSource *)t)->q, r, e); }
static HRESULT WINAPI psrc_qe(IMFMediaSource *t, MediaEventType m, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((S150PcmSource *)t)->q, m, g, hr, v); }
static HRESULT WINAPI psrc_gc(IMFMediaSource *t, DWORD *c) { (void)t; *c = MFMEDIASOURCE_CAN_SEEK | MFMEDIASOURCE_CAN_PAUSE; return S_OK; }
static HRESULT WINAPI psrc_cpd(IMFMediaSource *t, IMFPresentationDescriptor **o) { return IMFPresentationDescriptor_Clone(((S150PcmSource *)t)->pd, o); }
static HRESULT WINAPI psrc_start(IMFMediaSource *t, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    (void)pd; (void)fmt;
    S150PcmSource *s = (S150PcmSource *)t;
    if (pos && pos->vt == VT_I8 && pos->hVal.QuadPart == 0) s->stream->byte_pos = 0;
    else s->stream->byte_pos = 0;
    IMFMediaEventQueue_QueueEventParamUnk(s->q, MENewStream, &kGuidNull, S_OK, (IUnknown *)&s->stream->iface);
    PROPVARIANT empty; memset(&empty, 0, sizeof empty);
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStarted, &kGuidNull, S_OK, &empty);
    return S_OK;
}
static HRESULT WINAPI psrc_stop(IMFMediaSource *t) { (void)t; return S_OK; }
static HRESULT WINAPI psrc_pause(IMFMediaSource *t) { (void)t; return S_OK; }
static HRESULT WINAPI psrc_shut(IMFMediaSource *t) { (void)t; return S_OK; }
static IMFMediaSourceVtbl g_psrc_vtbl = {
    psrc_qi, psrc_ar, psrc_rel, psrc_ge, psrc_bge, psrc_ege, psrc_qe, psrc_gc, psrc_cpd, psrc_start, psrc_stop, psrc_pause, psrc_shut
};

static S150PcmSource *create_pcm_source(const BYTE *pcm, DWORD pcm_len)
{
    S150PcmSource *src = (S150PcmSource *)calloc(1, sizeof *src);
    S150PcmStream *st = (S150PcmStream *)calloc(1, sizeof *st);
    src->iface.lpVtbl = &g_psrc_vtbl;
    src->refs = 1;
    src->pcm = pcm;
    src->pcm_len = pcm_len;
    src->stream = st;
    st->iface.lpVtbl = &g_ps_vtbl;
    st->refs = 1;
    st->parent = src;
    MFCreateEventQueue(&src->q);
    MFCreateEventQueue(&st->q);

    IMFMediaType *mt = make_audio_mt(&MFAudioFormat_PCM, NATIVE_RATE, NATIVE_CH, NATIVE_BITS);
    IMFStreamDescriptor *sd = NULL;
    MFCreateStreamDescriptor(0, 1, &mt, &sd);
    IMFMediaTypeHandler *mth = NULL;
    if (sd && SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth)) && mth) {
        IMFMediaTypeHandler_SetCurrentMediaType(mth, mt);
        IMFMediaTypeHandler_Release(mth);
    }
    st->sd = sd;
    MFCreatePresentationDescriptor(1, &sd, &src->pd);
    IMFPresentationDescriptor_SelectStream(src->pd, 0);
    IMFMediaType_Release(mt);
    return src;
}

static S150PcmSource *create_h264_source(const BYTE *au, DWORD au_len, DWORD nframes)
{
    S150PcmSource *src = (S150PcmSource *)calloc(1, sizeof *src);
    S150PcmStream *st = (S150PcmStream *)calloc(1, sizeof *st);
    src->iface.lpVtbl = &g_psrc_vtbl;
    src->refs = 1;
    src->pcm = au;
    src->pcm_len = au_len;
    src->is_video = 1;
    src->video_frames = nframes;
    src->stream = st;
    st->iface.lpVtbl = &g_ps_vtbl;
    st->refs = 1;
    st->parent = src;
    MFCreateEventQueue(&src->q);
    MFCreateEventQueue(&st->q);

    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)32u << 32) | 32u);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_RATE, ((UINT64)10u << 32) | 1u);
    IMFMediaType_SetUINT32(mt, &MF_MT_INTERLACE_MODE, 2);

    IMFStreamDescriptor *sd = NULL;
    MFCreateStreamDescriptor(0, 1, &mt, &sd);
    IMFMediaTypeHandler *mth = NULL;
    if (sd && SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth)) && mth) {
        IMFMediaTypeHandler_SetCurrentMediaType(mth, mt);
        IMFMediaTypeHandler_Release(mth);
    }
    st->sd = sd;
    MFCreatePresentationDescriptor(1, &sd, &src->pd);
    IMFPresentationDescriptor_SelectStream(src->pd, 0);
    IMFMediaType_Release(mt);
    return src;
}

typedef struct {
    IMFSourceReaderCallback iface;
    LONG refs;
    HANDLE ev;
    HANDLE flush_ev;
    HRESULT last_hr;
    DWORD last_flags;
    DWORD last_bytes;
    int got_sample;
} S150AsyncCb;

static HRESULT WINAPI acb_qi(IMFSourceReaderCallback *t, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFSourceReaderCallback)) {
        *o = t; InterlockedIncrement(&((S150AsyncCb *)t)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI acb_ar(IMFSourceReaderCallback *t) { return (ULONG)InterlockedIncrement(&((S150AsyncCb *)t)->refs); }
static ULONG WINAPI acb_rel(IMFSourceReaderCallback *t) { return (ULONG)InterlockedDecrement(&((S150AsyncCb *)t)->refs); }
static HRESULT WINAPI acb_rs(IMFSourceReaderCallback *t, HRESULT hr, DWORD si, DWORD sf, LONGLONG ts, IMFSample *smp)
{
    (void)si; (void)ts;
    S150AsyncCb *c = (S150AsyncCb *)t;
    c->last_hr = hr;
    c->last_flags = sf;
    c->last_bytes = 0;
    if (smp) {
        c->got_sample = 1;
        DWORD tot = 0;
        if (SUCCEEDED(IMFSample_GetTotalLength(smp, &tot))) c->last_bytes = tot;
    }
    SetEvent(c->ev);
    return S_OK;
}
static HRESULT WINAPI acb_fl(IMFSourceReaderCallback *t, DWORD si)
{
    (void)si;
    S150AsyncCb *c = (S150AsyncCb *)t;
    if (c->flush_ev) SetEvent(c->flush_ev);
    return S_OK;
}
static HRESULT WINAPI acb_ev(IMFSourceReaderCallback *t, DWORD si, IMFMediaEvent *e) { (void)t; (void)si; (void)e; return S_OK; }
static IMFSourceReaderCallbackVtbl g_acb_vtbl = { acb_qi, acb_ar, acb_rel, acb_rs, acb_fl, acb_ev };

static BYTE *drain_all_audio(IMFSourceReader *r, DWORD *out_len)
{
    size_t cap = 65536, len = 0;
    BYTE *buf = (BYTE *)malloc(cap);
    for (int iter = 0; iter < 512; iter++) {
        DWORD act = 0, sf = 0;
        LONGLONG ts = 0;
        IMFSample *smp = NULL;
        HRESULT hr = IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &act, &sf, &ts, &smp);
        if (FAILED(hr)) { free(buf); *out_len = 0; return NULL; }
        if (smp) {
            IMFMediaBuffer *mb = NULL;
            if (SUCCEEDED(IMFSample_ConvertToContiguousBuffer(smp, &mb)) && mb) {
                BYTE *p = NULL;
                DWORD cb = 0;
                if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, NULL, &cb)) && cb > 0) {
                    if (len + cb > cap) {
                        while (len + cb > cap) cap *= 2;
                        buf = (BYTE *)realloc(buf, cap);
                    }
                    memcpy(buf + len, p, cb);
                    len += cb;
                    IMFMediaBuffer_Unlock(mb);
                }
                IMFMediaBuffer_Release(mb);
            }
            IMFSample_Release(smp);
        }
        if (sf & MF_SOURCE_READERF_ENDOFSTREAM) break;
    }
    *out_len = (DWORD)len;
    return buf;
}

static double dft_mag_s16_ch0(const int16_t *stereo, DWORD frames, double freq_hz, double sr)
{
    double re = 0.0, im = 0.0;
    DWORD n = frames > 16384u ? 16384u : frames;
    DWORD start = frames > 2000u ? 1000u : 0u; /* skip initial filter transient */
    if (start + n > frames) n = frames - start;
    for (DWORD i = 0; i < n; i++) {
        double s = (double)stereo[(start + i) * 2u] / 32768.0;
        double ang = 2.0 * 3.14159265358979323846 * freq_hz * (double)i / sr;
        re += s * cos(ang);
        im -= s * sin(ang);
    }
    return sqrt(re * re + im * im) / (double)(n ? n : 1);
}

static void verify_reader_contract(const char *tag, IMFSourceReader *r, const int16_t *orig_pcm, int test_resample_seek)
{
    /* S150-OPEN-18: sync ReadSample(flags=0, ppSample=NULL) -> E_POINTER without consuming data */
    DWORD act = 99, sf = 0;
    LONGLONG ts = -1;
    IMFSample *dummy = NULL;
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &act, NULL, &ts, &dummy) == E_POINTER,
          "%s: ReadSample(sflags=NULL) -> E_POINTER", tag);
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &act, &sf, &ts, NULL) == E_POINTER,
          "%s: sync ReadSample(flags=0, ppSample=NULL) -> E_POINTER", tag);

    /* 1. Native passthrough: exact 44100 bytes matching original 22050 Hz mono 16-bit PCM */
    IMFMediaType *nat = make_audio_mt(&MFAudioFormat_PCM, NATIVE_RATE, NATIVE_CH, NATIVE_BITS);
    CHECK(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, nat) == S_OK,
          "%s: SetCurrentMediaType(native)", tag);
    IMFMediaType_Release(nat);

    DWORD got_len = 0;
    BYTE *got = drain_all_audio(r, &got_len);
    CHECK(got != NULL && got_len == NATIVE_BYTES, "%s: native passthrough bytes=%lu (want %lu)",
          tag, (unsigned long)got_len, (unsigned long)NATIVE_BYTES);
    if (got && got_len == NATIVE_BYTES) {
        CHECK(memcmp(got, orig_pcm, NATIVE_BYTES) == 0, "%s: native passthrough byte-exact mismatch", tag);
    }
    free(got);

    /* S150-OPEN-18: DRAIN with ppSample=NULL returns S_OK */
    act = 99; sf = 0; ts = -1;
    CHECK(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, MF_SOURCE_READER_CONTROLF_DRAIN,
                                     &act, &sf, &ts, NULL) == S_OK,
          "%s: DRAIN ReadSample(NULL) -> S_OK", tag);

    /* 2. NH-35 same-subtype PCM->PCM resampling: 22050 Hz mono 16-bit -> 48000 Hz stereo 16-bit */
    PROPVARIANT zpos;
    memset(&zpos, 0, sizeof zpos);
    zpos.vt = VT_I8;
    zpos.hVal.QuadPart = 0;
    CHECK(IMFSourceReader_SetCurrentPosition(r, &kGuidNull, &zpos) == S_OK, "%s: seek 0 before PCM->PCM", tag);

    IMFMediaType *pcm48 = make_audio_mt(&MFAudioFormat_PCM, 48000u, 2u, 16u);
    HRESULT hr = IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, pcm48);
    IMFMediaType_Release(pcm48);
    CHECK(hr == S_OK, "%s: SetCurrentMediaType(48k stereo PCM) hr=0x%08lx", tag, (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IMFMediaType *cur = NULL;
        CHECK(IMFSourceReader_GetCurrentMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, &cur) == S_OK && cur != NULL,
              "%s: GetCurrentMediaType(48k stereo PCM)", tag);
        if (cur) {
            UINT32 sr = 0, ch = 0, bps = 0;
            IMFMediaType_GetUINT32(cur, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &sr);
            IMFMediaType_GetUINT32(cur, &MF_MT_AUDIO_NUM_CHANNELS, &ch);
            IMFMediaType_GetUINT32(cur, &MF_MT_AUDIO_BITS_PER_SAMPLE, &bps);
            CHECK(sr == 48000u && ch == 2u && bps == 16u, "%s: cur MT=%u/%u/%u", tag, sr, ch, bps);
            IMFMediaType_Release(cur);
        }
        DWORD res_len = 0;
        BYTE *res = drain_all_audio(r, &res_len);
        DWORD exp_bytes = 48000u * 4u; /* 192000 */
        CHECK(res != NULL && (res_len % 4u) == 0 && res_len >= exp_bytes - 4096u && res_len <= exp_bytes + 4096u,
              "%s: 48k stereo PCM bytes=%lu (want ~%lu)", tag, (unsigned long)res_len, (unsigned long)exp_bytes);
        if (res && res_len >= 16384u * 4u) {
            const int16_t *s16 = (const int16_t *)res;
            DWORD frames = res_len / 4u;
            double sum_l2 = 0.0, sum_r2 = 0.0, sum_lr = 0.0;
            for (DWORD i = 1000u; i < frames - 1000u; i++) {
                double l = (double)s16[i * 2u] / 32768.0;
                double rv = (double)s16[i * 2u + 1u] / 32768.0;
                sum_l2 += l * l; sum_r2 += rv * rv; sum_lr += l * rv;
            }
            double corr = (sum_l2 > 0 && sum_r2 > 0) ? sum_lr / sqrt(sum_l2 * sum_r2) : 0.0;
            double m440 = dft_mag_s16_ch0(s16, frames, 440.0, 48000.0);
            double m958 = dft_mag_s16_ch0(s16, frames, 958.0, 48000.0);
            CHECK(corr > 0.99, "%s: 48k stereo L/R correlation=%.4f (want >0.99)", tag, corr);
            CHECK(m440 > 0.25 && m440 > m958 * 8.0,
                  "%s: 48k stereo DFT 440Hz=%.4f vs unresampled 958Hz=%.4f", tag, m440, m958);
        }
        free(res);
    }

    /* 3. NH-35 PCM->Float conversion: 22050 Hz mono 16-bit -> 48000 Hz stereo 32-bit float */
    if (test_resample_seek) {
        CHECK(IMFSourceReader_Flush(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM) == S_OK, "%s: Flush before Float", tag);
        CHECK(IMFSourceReader_SetCurrentPosition(r, &kGuidNull, &zpos) == S_OK, "%s: seek 0 before Float", tag);
        IMFMediaType *flt48 = make_audio_mt(&MFAudioFormat_Float, 48000u, 2u, 32u);
        hr = IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, flt48);
        IMFMediaType_Release(flt48);
        CHECK(hr == S_OK, "%s: SetCurrentMediaType(48k stereo Float) hr=0x%08lx", tag, (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            DWORD flt_len = 0;
            BYTE *flt = drain_all_audio(r, &flt_len);
            DWORD exp_flt = 48000u * 8u; /* 384000 */
            CHECK(flt != NULL && (flt_len % 8u) == 0 && flt_len >= exp_flt - 8192u && flt_len <= exp_flt + 8192u,
                  "%s: 48k stereo Float bytes=%lu (want ~%lu)", tag, (unsigned long)flt_len, (unsigned long)exp_flt);
            if (flt && flt_len >= 8000u) {
                const float *fp = (const float *)flt;
                DWORD n = flt_len / 4u;
                int bad = 0;
                float peak = 0.0f;
                for (DWORD i = 0; i < n; i++) {
                    float v = fp[i];
                    if (!isfinite(v) || v < -1.05f || v > 1.05f) { bad++; break; }
                    float av = v < 0 ? -v : v;
                    if (av > peak) peak = av;
                }
                CHECK(bad == 0 && peak > 0.35f && peak <= 1.05f,
                      "%s: Float samples bad=%d peak=%.4f", tag, bad, peak);
            }
            free(flt);
        }
    }
}

static void test_s150_open18_and_nh35_mfreader(void)
{
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    BYTE *wav = NULL;
    DWORD wav_len = 0;
    int16_t *orig_pcm = NULL;
    build_sine_wav(&wav, &wav_len, &orig_pcm);

    /* Path A: MFCreateSourceReaderFromByteStream (SourceReader) */
    typedef HRESULT (WINAPI *bs_on_stm_t)(IStream *, IMFByteStream **);
    HMODULE hMfp = GetModuleHandleA("mfplat.dll");
    bs_on_stm_t pBsOnStm = hMfp ? (bs_on_stm_t)(void *)GetProcAddress(hMfp, "MFCreateMFByteStreamOnStream") : NULL;
    IStream *mem = SHCreateMemStream(wav, wav_len);
    IMFByteStream *bs = NULL;
    CHECK(pBsOnStm != NULL && mem != NULL && pBsOnStm(mem, &bs) == S_OK && bs != NULL, "MFCreateMFByteStreamOnStream");
    if (bs) {
        IMFSourceReader *r = NULL;
        HRESULT hr = MFCreateSourceReaderFromByteStream(bs, NULL, &r);
        CHECK(hr == S_OK && r != NULL, "MFCreateSourceReaderFromByteStream hr=0x%08lx", (unsigned long)hr);
        if (r) {
            verify_reader_contract("ByteStream", r, orig_pcm, 1);
            IMFSourceReader_Release(r);
        }

        /* Async callback mode on ByteStream: ReadSample(NULL, NULL, NULL, NULL) stays S_OK */
        QWORD pos0 = 0;
        IMFByteStream_SetCurrentPosition(bs, pos0);
        S150AsyncCb cb;
        memset(&cb, 0, sizeof cb);
        cb.iface.lpVtbl = &g_acb_vtbl;
        cb.refs = 1;
        cb.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        IMFAttributes *a = NULL;
        if (SUCCEEDED(MFCreateAttributes(&a, 1)) && a) {
            IMFAttributes_SetUnknown(a, &MF_SOURCE_READER_ASYNC_CALLBACK, (IUnknown *)&cb.iface);
            IMFSourceReader *ar = NULL;
            if (SUCCEEDED(MFCreateSourceReaderFromByteStream(bs, a, &ar)) && ar) {
                CHECK(IMFSourceReader_ReadSample(ar, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK,
                      "ByteStream async ReadSample(NULL) -> S_OK");
                CHECK(WaitForSingleObject(cb.ev, 4000) == WAIT_OBJECT_0 && cb.last_hr == S_OK && cb.got_sample == 1,
                      "ByteStream async OnReadSample hr=0x%08lx got=%d", (unsigned long)cb.last_hr, cb.got_sample);
                IMFSourceReader_Release(ar);
            }
            IMFAttributes_Release(a);
        }
        CloseHandle(cb.ev);
        IMFByteStream_Release(bs);
    }
    if (mem) IStream_Release(mem);

    /* Path B: MFCreateSourceReaderFromMediaSource (GenericSourceReader + CLSID_CResamplerMediaObject) */
    S150PcmSource *psrc = create_pcm_source((const BYTE *)orig_pcm, NATIVE_BYTES);
    IMFSourceReader *gr = NULL;
    HRESULT ghr = MFCreateSourceReaderFromMediaSource(&psrc->iface, NULL, &gr);
    CHECK(ghr == S_OK && gr != NULL, "MFCreateSourceReaderFromMediaSource hr=0x%08lx", (unsigned long)ghr);
    if (gr) {
        verify_reader_contract("MediaSource", gr, orig_pcm, 1);
        IMFSourceReader_Release(gr);
    }
    IMFMediaSource_Release(&psrc->iface);

    /* Async callback mode on MediaSource + R1 Finding 2 regression:
     * resampler EOS -> async Flush() -> SetCurrentPosition(0) -> async ReadSample() must stay resampled */
    S150PcmSource *psrc2 = create_pcm_source((const BYTE *)orig_pcm, NATIVE_BYTES);
    S150AsyncCb cb2;
    memset(&cb2, 0, sizeof cb2);
    cb2.iface.lpVtbl = &g_acb_vtbl;
    cb2.refs = 1;
    cb2.ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    cb2.flush_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    IMFAttributes *a2 = NULL;
    if (SUCCEEDED(MFCreateAttributes(&a2, 1)) && a2) {
        IMFAttributes_SetUnknown(a2, &MF_SOURCE_READER_ASYNC_CALLBACK, (IUnknown *)&cb2.iface);
        IMFSourceReader *gar = NULL;
        if (SUCCEEDED(MFCreateSourceReaderFromMediaSource(&psrc2->iface, a2, &gar)) && gar) {
            IMFMediaType *pcm48 = make_audio_mt(&MFAudioFormat_PCM, 48000u, 2u, 16u);
            CHECK(IMFSourceReader_SetCurrentMediaType(gar, MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, pcm48) == S_OK,
                  "MediaSource async SetCurrentMediaType(48k stereo PCM)");
            IMFMediaType_Release(pcm48);
            for (int pass = 0; pass < 2; pass++) {
                DWORD total_bytes = 0;
                int saw_eos = 0;
                for (int iter = 0; iter < 64; iter++) {
                    cb2.last_hr = E_FAIL; cb2.last_flags = 0; cb2.last_bytes = 0; cb2.got_sample = 0;
                    CHECK(IMFSourceReader_ReadSample(gar, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK,
                          "MediaSource async pass=%d ReadSample(NULL) -> S_OK", pass);
                    CHECK(WaitForSingleObject(cb2.ev, 4000) == WAIT_OBJECT_0 && cb2.last_hr == S_OK,
                          "MediaSource async pass=%d OnReadSample hr=0x%08lx", pass, (unsigned long)cb2.last_hr);
                    total_bytes += cb2.last_bytes;
                    if (cb2.last_flags & MF_SOURCE_READERF_ENDOFSTREAM) { saw_eos = 1; break; }
                }
                CHECK(saw_eos == 1 && total_bytes >= 192000u - 4096u && total_bytes <= 192000u + 4096u,
                      "MediaSource async pass=%d resampled bytes=%lu (want ~192000)", pass, (unsigned long)total_bytes);
                if (pass == 0) {
                    CHECK(IMFSourceReader_Flush(gar, MF_SOURCE_READER_FIRST_AUDIO_STREAM) == S_OK,
                          "MediaSource async Flush");
                    CHECK(WaitForSingleObject(cb2.flush_ev, 4000) == WAIT_OBJECT_0,
                          "MediaSource async OnFlush timeout");
                    PROPVARIANT zp; memset(&zp, 0, sizeof zp); zp.vt = VT_I8; zp.hVal.QuadPart = 0;
                    CHECK(IMFSourceReader_SetCurrentPosition(gar, &kGuidNull, &zp) == S_OK,
                          "MediaSource async SetCurrentPosition(0) after Flush");
                }
            }
            IMFSourceReader_Release(gar);
        }
        IMFAttributes_Release(a2);
    }
    CloseHandle(cb2.ev);
    CloseHandle(cb2.flush_ev);
    IMFMediaSource_Release(&psrc2->iface);

    /* R1 Finding 3 regression: short 60-frame (120B) clip (< 64-tap resampler prime) where
     * first ProcessOutput returns MF_E_TRANSFORM_NEED_MORE_INPUT (g1=0) and second RequestSample inside
     * need_more returns synchronous MF_E_END_OF_STREAM -> must drain resampler instead of dropping audio */
    {
        S150PcmSource *psrc_short = create_pcm_source((const BYTE *)orig_pcm, 120u /* 60 frames */);
        psrc_short->chunk_sz = 120u;
        psrc_short->sync_eos = 1;
        IMFSourceReader *sr_short = NULL;
        CHECK(MFCreateSourceReaderFromMediaSource(&psrc_short->iface, NULL, &sr_short) == S_OK && sr_short != NULL,
              "R1-F3 create short sync-EOS MediaSource reader");
        if (sr_short) {
            IMFMediaType *pcm48 = make_audio_mt(&MFAudioFormat_PCM, 48000u, 2u, 16u);
            CHECK(IMFSourceReader_SetCurrentMediaType(sr_short, MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, pcm48) == S_OK,
                  "R1-F3 SetCurrentMediaType(48k stereo PCM)");
            IMFMediaType_Release(pcm48);
            DWORD act = 0, sf = 0, first_len = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
            HRESULT rhr = IMFSourceReader_ReadSample(sr_short, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &act, &sf, &ts, &smp);
            if (smp) { IMFSample_GetTotalLength(smp, &first_len); IMFSample_Release(smp); }
            CHECK(rhr == S_OK && psrc_short->req_calls == 2 && first_len >= 200u && (first_len % 4u) == 0,
                  "R1-F3 sync MF_E_END_OF_STREAM in need_more: hr=0x%08lx req_calls=%d len=%lu (want req=2, len>=200)",
                  (unsigned long)rhr, psrc_short->req_calls, (unsigned long)first_len);
            /* Next ReadSample must report EOS cleanly */
            act = 0; sf = 0; ts = 0; smp = NULL;
            rhr = IMFSourceReader_ReadSample(sr_short, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &act, &sf, &ts, &smp);
            if (smp) IMFSample_Release(smp);
            CHECK(rhr == S_OK && (sf & MF_SOURCE_READERF_ENDOFSTREAM),
                  "R1-F3 post-drain EOS hr=0x%08lx sf=0x%lx", (unsigned long)rhr, (unsigned long)sf);
            IMFSourceReader_Release(sr_short);
        }
        IMFMediaSource_Release(&psrc_short->iface);
    }

    /* R1 Finding 1 regression: chained video dec_mft (H264) + vp_mft (RGB32) on GenericSourceReader
     * must never bypass vp_mft via try_pull_mft_only */
    {
        static const BYTE kH264Au[59] = {
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xc0, 0x0a, 0xda, 0x25, 0xb0, 0x11, 0x00, 0x00, 0x03, 0x00,
            0x01, 0x00, 0x00, 0x03, 0x00, 0x14, 0x0f, 0x12, 0x26, 0xa0, 0x00, 0x00, 0x00, 0x01, 0x68, 0xce,
            0x0f, 0xc8, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x3a, 0x11, 0x8a, 0x00, 0x02, 0x18, 0xf1,
            0xc0, 0x00, 0x40, 0xf6, 0x38, 0x00, 0x08, 0x79, 0x49, 0xd7, 0x5e
        };
        S150PcmSource *vsrc = create_h264_source(kH264Au, sizeof kH264Au, 3u);
        IMFAttributes *va = NULL;
        IMFSourceReader *vr = NULL;
        if (SUCCEEDED(MFCreateAttributes(&va, 1)) && va) {
            IMFAttributes_SetUINT32(va, &MF_SOURCE_READER_ENABLE_ADVANCED_VIDEO_PROCESSING, 1u);
            HRESULT vhr = MFCreateSourceReaderFromMediaSource(&vsrc->iface, va, &vr);
            CHECK(vhr == S_OK && vr != NULL, "R1-F1 create H264 GenericSourceReader hr=0x%08lx", (unsigned long)vhr);
            if (vr) {
                IMFMediaType *rgb = NULL;
                MFCreateMediaType(&rgb);
                IMFMediaType_SetGUID(rgb, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
                IMFMediaType_SetGUID(rgb, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
                IMFMediaType_SetUINT64(rgb, &MF_MT_FRAME_SIZE, ((UINT64)32u << 32) | 32u);
                CHECK(IMFSourceReader_SetCurrentMediaType(vr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, rgb) == S_OK,
                      "R1-F1 SetCurrentMediaType(RGB32) on H264 GenericSourceReader");
                IMFMediaType_Release(rgb);

                /* Verify dec_mft (0) + vp_mft (1) are both chained */
                IMFSourceReaderEx *vrex = NULL;
                if (SUCCEEDED(IMFSourceReader_QueryInterface(vr, &IID_IMFSourceReaderEx, (void **)&vrex)) && vrex) {
                    GUID c0, c1; IMFTransform *t0 = NULL, *t1 = NULL;
                    CHECK(IMFSourceReaderEx_GetTransformForStream(vrex, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &c0, &t0) == S_OK && t0 != NULL,
                          "R1-F1 dec_mft transform[0] present");
                    CHECK(IMFSourceReaderEx_GetTransformForStream(vrex, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 1, &c1, &t1) == S_OK && t1 != NULL,
                          "R1-F1 vp_mft transform[1] present");
                    if (t0) IMFTransform_Release(t0);
                    if (t1) IMFTransform_Release(t1);
                    IMFSourceReaderEx_Release(vrex);
                }

                int got_rgb = 0;
                for (int iter = 0; iter < 16; iter++) {
                    DWORD act = 0, sf = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
                    HRESULT rhr = IMFSourceReader_ReadSample(vr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &act, &sf, &ts, &smp);
                    CHECK(rhr == S_OK, "R1-F1 video ReadSample iter=%d hr=0x%08lx", iter, (unsigned long)rhr);
                    if (smp) {
                        DWORD len = 0;
                        IMFSample_GetTotalLength(smp, &len);
                        /* 32x32 RGB32 == 4096 bytes (NOT raw NV12 1536 bytes from bypassed dec_mft!) */
                        CHECK(len == 32u * 32u * 4u, "R1-F1 video sample len=%lu (want 4096 RGB32)", (unsigned long)len);
                        got_rgb++;
                        IMFSample_Release(smp);
                    }
                    if (sf & MF_SOURCE_READERF_ENDOFSTREAM) break;
                }
                CHECK(got_rgb >= 2, "R1-F1 expected >=2 RGB32 video frames, got %d", got_rgb);
                IMFSourceReader_Release(vr);
            }
            IMFAttributes_Release(va);
        }
        IMFMediaSource_Release(&vsrc->iface);
    }

    free(wav);
    free(orig_pcm);
    MFShutdown();
}

int main(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)), "OleInitialize");
    test_s150_open1_enter_move_size_loop();
    test_s150_open2_set_thread_desktop();
    test_s150_open3_open4_imm();
    test_s150_open9_oleclip();
    test_s150_open18_and_nh35_mfreader();
    OleUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_S150_TAIL_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_S150_TAIL_1440 OK\n");
    return 0;
}

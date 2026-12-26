/*
 * Regression test for Hunt-14 Push 113 sibling tail (w1440-h14-p113t):
 *   - SIB-H14B-7:  src/imm.cpp non-LAA i386 GuestScratch for ImmProcessKey / ImmTranslateMessage
 *                  (GetKeyboardState / ToUnicodeEx) + unwind safety
 *   - SIB-H14B-11: src/gdiplus.cpp JPEG EncoderQuality via GuestScratch on non-LAA i386
 *   - H14L-43-SIB-OLEAUT: src/snap_enum.h + src/oleaut32_ext.cpp OleFont EnumConnections /
 *                  EnumConnectionPoints probed out-ptrs, safe guest COM AddRef/Release (NX vtable),
 *                  re-entrant Skip/Release, and SEH/longjmp rollback in Next and Release
 *   - SIB-H14A-4:  at_end=true UnwindUndo callbacks using plain mutexes (no ScopedLock/TEB calls)
 *                  across etw, iphlpapi, imm, cfgmgr32_ext, wlanapi
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <olectl.h>
#include <ocidl.h>
#include <imm.h>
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

/* =========================================================================
 * 1. Self-IME exports for SIB-H14B-7 (ImmProcessKey / ImmTranslateMessage)
 * ========================================================================= */
typedef struct {
    DWORD dwPrivateDataSize;
    DWORD fdwProperty;
    DWORD fdwConversionCaps;
    DWORD fdwSentenceCaps;
    DWORD fdwUICaps;
    DWORD fdwSCSCaps;
    DWORD fdwSelectCaps;
} H14_IMEINFO;

typedef struct {
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
} H14_TRANSMSG;

typedef struct {
    UINT uMsgCount;
    H14_TRANSMSG TransMsg[1];
} H14_TRANSMSGLIST;

static volatile int g_ime_proc_called;
static volatile BYTE g_ime_proc_a;
static volatile BYTE g_ime_proc_shift;
static volatile uintptr_t g_ime_proc_ptr;
static volatile int g_ime_trans_called;
static volatile UINT g_ime_trans_vkey;
static volatile BYTE g_ime_trans_a;
static volatile uintptr_t g_ime_trans_kstate_ptr;
static volatile uintptr_t g_ime_trans_list_ptr;
static volatile int g_ime_jump_mode; /* 1 = jump in ImeProcessKey, 2 = jump in ImeToAsciiEx */
static jmp_buf g_ime_jmp;

__declspec(dllexport) BOOL WINAPI ImeInquire(H14_IMEINFO *info, LPWSTR ui_cls, DWORD opt)
{
    (void)opt;
    if (info) {
        memset(info, 0, sizeof(*info));
        info->dwPrivateDataSize = 16;
        info->fdwProperty = 0x00000002u /* IME_PROP_KBD_CHAR_FIRST */ | 0x00080000u /* IME_PROP_UNICODE */;
    }
    if (ui_cls) lstrcpyW(ui_cls, L"STATIC");
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI ImeSelect(HIMC himc, BOOL sel)
{
    (void)himc; (void)sel;
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI ImeDestroy(UINT force)
{
    (void)force;
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI ImeProcessKey(HIMC himc, UINT vKey, LPARAM lKeyData, const BYTE *kstate)
{
    (void)himc; (void)vKey; (void)lKeyData;
    g_ime_proc_called++;
    g_ime_proc_ptr = (uintptr_t)kstate;
    if (kstate) {
        g_ime_proc_a = kstate['A'];
        g_ime_proc_shift = kstate[VK_SHIFT];
    }
    if (g_ime_jump_mode == 1) {
        g_ime_jump_mode = 0;
        longjmp(g_ime_jmp, 1);
    }
    return TRUE;
}

__declspec(dllexport) UINT WINAPI ImeToAsciiEx(UINT vKey, UINT vsc, const BYTE *kstate,
                                               H14_TRANSMSGLIST *list, UINT state, HIMC himc)
{
    (void)vsc; (void)state; (void)himc;
    g_ime_trans_called++;
    g_ime_trans_vkey = vKey;
    g_ime_trans_kstate_ptr = (uintptr_t)kstate;
    g_ime_trans_list_ptr = (uintptr_t)list;
    if (kstate) g_ime_trans_a = kstate['A'];
    if (g_ime_jump_mode == 2) {
        g_ime_jump_mode = 0;
        longjmp(g_ime_jmp, 2);
    }
    if (list && list->uMsgCount >= 1) {
        list->TransMsg[0].message = WM_USER + 7;
        list->TransMsg[0].wParam = vKey;
        list->TransMsg[0].lParam = 0;
        return 1;
    }
    return 0;
}

static void test_sib_h14b_7_imm(void)
{
    HMODULE himm = LoadLibraryA("imm32.dll");
    CHECK(himm != NULL, "LoadLibrary imm32");
    if (!himm) return;

    typedef BOOL (WINAPI *fn_ImmProcessKey)(HWND, HKL, UINT, LPARAM, DWORD);
    typedef BOOL (WINAPI *fn_ImmTranslateMessage)(HWND, UINT, WPARAM, LPARAM);
    fn_ImmProcessKey pProc = (fn_ImmProcessKey)(void *)GetProcAddress(himm, "ImmProcessKey");
    fn_ImmTranslateMessage pTrans = (fn_ImmTranslateMessage)(void *)GetProcAddress(himm, "ImmTranslateMessage");
    CHECK(pProc != NULL && pTrans != NULL, "ImmProcessKey/ImmTranslateMessage exports");
    if (!pProc || !pTrans) return;

    WCHAR self_path[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    HKL hkl = ImmInstallIMEW(self_path, L"H14P113T_IME");
    CHECK(hkl != NULL, "ImmInstallIMEW gle=%lu", GetLastError());
    if (!hkl) return;

    HKL old_hkl = ActivateKeyboardLayout(hkl, 0);
    HWND hwnd = CreateWindowExW(0, L"STATIC", L"h14_imm", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW for imm");
    if (!hwnd) { ActivateKeyboardLayout(old_hkl, 0); return; }

    BYTE ks[256];
    memset(ks, 0, sizeof(ks));
    ks['A'] = 0x80;
    ks[VK_SHIFT] = 0x80;
    CHECK(SetKeyboardState(ks), "SetKeyboardState gle=%lu", GetLastError());

    g_ime_proc_called = 0; g_ime_proc_a = 0; g_ime_proc_shift = 0; g_ime_proc_ptr = 0;
    BOOL pr = pProc(hwnd, hkl, 'A', 0x001E0001, 0);
    CHECK(pr == 2 && g_ime_proc_called == 1, "ImmProcessKey ret=%d called=%d", pr, g_ime_proc_called);
    CHECK((g_ime_proc_a & 0x80) != 0 && (g_ime_proc_shift & 0x80) != 0,
          "SIB-H14B-7: ImmProcessKey kstate['A']=0x%02x SHIFT=0x%02x (non-LAA GetKeyboardState failed!)",
          g_ime_proc_a, g_ime_proc_shift);
#if defined(_M_IX86) || defined(__i386__)
    CHECK(g_ime_proc_ptr != 0 && g_ime_proc_ptr <= 0x7FFEFFFFu,
          "SIB-H14B-7: i386 ImmProcessKey kstate ptr=0x%08lx > 2GiB", (unsigned long)g_ime_proc_ptr);
#endif

    g_ime_trans_called = 0; g_ime_trans_vkey = 0; g_ime_trans_a = 0;
    g_ime_trans_kstate_ptr = 0; g_ime_trans_list_ptr = 0;
    BOOL tr = pTrans(hwnd, WM_KEYDOWN, VK_PROCESSKEY, 0x001E0001);
    CHECK(tr == TRUE && g_ime_trans_called == 1, "ImmTranslateMessage ret=%d called=%d", tr, g_ime_trans_called);
    CHECK((g_ime_trans_a & 0x80) != 0,
          "SIB-H14B-7: ImmTranslateMessage kstate['A']=0x%02x", g_ime_trans_a);
    CHECK((g_ime_trans_vkey >> 16) == 'A',
          "SIB-H14B-7: ImmTranslateMessage ToUnicodeEx char=0x%04x want 'A' (vkey=0x%08x)",
          (unsigned)(g_ime_trans_vkey >> 16), g_ime_trans_vkey);
#if defined(_M_IX86) || defined(__i386__)
    CHECK(g_ime_trans_kstate_ptr != 0 && g_ime_trans_kstate_ptr <= 0x7FFEFFFFu,
          "SIB-H14B-7: i386 ImmTranslateMessage kstate ptr=0x%08lx > 2GiB", (unsigned long)g_ime_trans_kstate_ptr);
    CHECK(g_ime_trans_list_ptr != 0 && g_ime_trans_list_ptr <= 0x7FFEFFFFu,
          "SIB-H14B-7: i386 ImmTranslateMessage list ptr=0x%08lx > 2GiB", (unsigned long)g_ime_trans_list_ptr);
#endif

    /* Unwind safety: longjmp out of ImeProcessKey and ImeToAsciiEx must not leak GuestScratch or wedge imm_lock */
    g_ime_jump_mode = 1;
    int jumped = setjmp(g_ime_jmp);
    if (jumped == 0) {
        pProc(hwnd, hkl, 'A', 0x001E0001, 0);
    }
    CHECK(jumped == 1, "longjmp out of ImeProcessKey jumped=%d", jumped);

    pr = pProc(hwnd, hkl, 'A', 0x001E0001, 0);
    CHECK(pr == 2, "ImmProcessKey after longjmp ret=%d", pr);

    g_ime_jump_mode = 2;
    jumped = setjmp(g_ime_jmp);
    if (jumped == 0) {
        pTrans(hwnd, WM_KEYDOWN, VK_PROCESSKEY, 0x001E0001);
    }
    CHECK(jumped == 2, "longjmp out of ImeToAsciiEx jumped=%d", jumped);

    /* Normal call after unwind still works */
    pr = pProc(hwnd, hkl, 'A', 0x001E0001, 0);
    CHECK(pr == 2, "ImmProcessKey after ImeToAsciiEx longjmp ret=%d", pr);

    DestroyWindow(hwnd);
    ActivateKeyboardLayout(old_hkl, 0);
}

/* =========================================================================
 * 2. SIB-H14B-11: GDI+ JPEG EncoderQuality via GuestScratch
 * ========================================================================= */
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} H14_GDIP_STARTUP;

typedef struct {
    GUID Guid;
    ULONG NumberOfValues;
    ULONG Type;
    void *Value;
} H14_ENC_PARAM;

typedef struct {
    UINT Count;
    H14_ENC_PARAM Parameter[1];
} H14_ENC_PARAMS;

static const GUID H14_CLSID_JPEG = { 0x557cf401, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID H14_ENC_QUALITY = { 0x1d5be4b5, 0xfa4a, 0x452d, { 0x9c, 0xdd, 0x5d, 0xb3, 0x51, 0x05, 0xe7, 0xeb } };

static void test_sib_h14b_11_gdiplus(void)
{
    HMODULE hg = LoadLibraryA("gdiplus.dll");
    CHECK(hg != NULL, "LoadLibrary gdiplus");
    if (!hg) return;

    typedef int (WINAPI *fn_Startup)(ULONG_PTR *, const H14_GDIP_STARTUP *, void *);
    typedef void (WINAPI *fn_Shutdown)(ULONG_PTR);
    typedef int (WINAPI *fn_CreateBmp)(int, int, int, int, BYTE *, void **);
    typedef int (WINAPI *fn_SaveStream)(void *, IStream *, const GUID *, const H14_ENC_PARAMS *);
    typedef int (WINAPI *fn_Dispose)(void *);

    fn_Startup pStartup = (fn_Startup)(void *)GetProcAddress(hg, "GdiplusStartup");
    fn_Shutdown pShutdown = (fn_Shutdown)(void *)GetProcAddress(hg, "GdiplusShutdown");
    fn_CreateBmp pCreate = (fn_CreateBmp)(void *)GetProcAddress(hg, "GdipCreateBitmapFromScan0");
    fn_SaveStream pSave = (fn_SaveStream)(void *)GetProcAddress(hg, "GdipSaveImageToStream");
    fn_Dispose pDispose = (fn_Dispose)(void *)GetProcAddress(hg, "GdipDisposeImage");
    CHECK(pStartup && pShutdown && pCreate && pSave && pDispose, "gdiplus exports");
    if (!pStartup || !pShutdown || !pCreate || !pSave || !pDispose) return;

    ULONG_PTR tok = 0;
    H14_GDIP_STARTUP si = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &si, NULL) == 0, "GdiplusStartup");

    BYTE *px = (BYTE *)calloc(64 * 64, 4);
    CHECK(px != NULL, "alloc bitmap pixels");
    if (px) {
        uint32_t rng = 0x12345678u;
        for (int y = 0; y < 64; y++) {
            for (int x = 0; x < 64; x++) {
                rng = rng * 1664525u + 1013904223u;
                BYTE *p = px + (y * 64 + x) * 4;
                p[0] = (BYTE)((x * 4 + (rng >> 24)) & 0xFF);
                p[1] = (BYTE)((y * 4 + (rng >> 16)) & 0xFF);
                p[2] = (BYTE)(((x ^ y) * 4 + (rng >> 8)) & 0xFF);
                p[3] = 255;
            }
        }
        void *bmp = NULL;
        CHECK(pCreate(64, 64, 64 * 4, 0x26200A /* PixelFormat32bppARGB */, px, &bmp) == 0 && bmp, "GdipCreateBitmapFromScan0");
        if (bmp) {
            IStream *s10 = NULL, *s95 = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s10) == S_OK && s10, "CreateStream s10");
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s95) == S_OK && s95, "CreateStream s95");
            if (s10 && s95) {
                ULONG q10 = 10, q95 = 95;
                H14_ENC_PARAMS ep10 = { 1, { { H14_ENC_QUALITY, 1, 4 /* EncoderParameterValueTypeLong */, &q10 } } };
                H14_ENC_PARAMS ep95 = { 1, { { H14_ENC_QUALITY, 1, 4 /* EncoderParameterValueTypeLong */, &q95 } } };
                CHECK(pSave(bmp, s10, &H14_CLSID_JPEG, &ep10) == 0, "GdipSaveImageToStream JPEG q=10");
                CHECK(pSave(bmp, s95, &H14_CLSID_JPEG, &ep95) == 0, "GdipSaveImageToStream JPEG q=95");
                STATSTG st10 = { 0 }, st95 = { 0 };
                IStream_Stat(s10, &st10, STATFLAG_NONAME);
                IStream_Stat(s95, &st95, STATFLAG_NONAME);
                CHECK(st10.cbSize.QuadPart > 100 && st95.cbSize.QuadPart > st10.cbSize.QuadPart,
                      "SIB-H14B-11: JPEG quality ignored: q10=%llu q95=%llu",
                      (unsigned long long)st10.cbSize.QuadPart, (unsigned long long)st95.cbSize.QuadPart);
            }
            if (s10) IStream_Release(s10);
            if (s95) IStream_Release(s95);
            pDispose(bmp);
        }
        free(px);
    }
    pShutdown(tok);
}

/* =========================================================================
 * 3. H14L-43-SIB-OLEAUT: OleFont EnumConnections / SnapEnum hardening
 * ========================================================================= */
static const GUID H14_IID_IFontEventsDisp = { 0x4EF6100A, 0xAF88, 0x11D0, { 0x98, 0x46, 0x00, 0xC0, 0x4F, 0xC2, 0x99, 0x93 } };

typedef struct {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    IEnumConnections *reenter_ec;
    int reenter_mode; /* 0 = none, 1 = Skip(2), 2 = Release(), 3 = longjmp in AddRef, 4 = longjmp in Release */
} FontSink;

static jmp_buf g_enum_jmp;

static HRESULT WINAPI fs_qi(IDispatch *self, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch) || IsEqualGUID(riid, &H14_IID_IFontEventsDisp)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI fs_addref(IDispatch *self)
{
    FontSink *s = (FontSink *)self;
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (s->reenter_mode == 3) {
        s->reenter_mode = 0;
        InterlockedDecrement(&s->refs); /* pretend AddRef threw before taking ref */
        longjmp(g_enum_jmp, 3);
    }
    if (s->reenter_ec && s->reenter_mode) {
        IEnumConnections *ec = s->reenter_ec;
        int mode = s->reenter_mode;
        s->reenter_ec = NULL;
        s->reenter_mode = 0;
        if (mode == 1) IEnumConnections_Skip(ec, 2);
        else if (mode == 2) IEnumConnections_Release(ec);
    }
    return r;
}

static ULONG WINAPI fs_release(IDispatch *self)
{
    FontSink *s = (FontSink *)self;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (s->reenter_mode == 4) {
        s->reenter_mode = 0;
        longjmp(g_enum_jmp, 4);
    }
    return r;
}

static HRESULT WINAPI fs_gtc(IDispatch *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI fs_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fs_gids(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI fs_inv(IDispatch *s, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a) { (void)s; (void)d; (void)r; (void)l; (void)w; (void)p; (void)res; (void)e; (void)a; return S_OK; }

static void test_h14l_43_oleaut(void *nx_page, void *bad_page)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    FONTDESC fd;
    memset(&fd, 0, sizeof(fd));
    fd.cbSizeofstruct = sizeof(fd);
    fd.lpstrName = (LPOLESTR)L"Arial";
    fd.cySize.int64 = 100000;
    fd.sWeight = 400;

    IConnectionPointContainer *cpc = NULL;
    hr = OleCreateFontIndirect(&fd, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(SUCCEEDED(hr) && cpc != NULL, "OleCreateFontIndirect CPC hr=0x%08lx", (unsigned long)hr);
    if (!cpc) { CoUninitialize(); return; }

    /* Probed out-pointers on EnumConnectionPoints */
    CHECK(IConnectionPointContainer_EnumConnectionPoints(cpc, NULL) == E_POINTER, "EnumConnectionPoints(NULL)");
    CHECK(IConnectionPointContainer_EnumConnectionPoints(cpc, (IEnumConnectionPoints **)bad_page) == E_POINTER,
          "EnumConnectionPoints(bad_page)");

    IEnumConnectionPoints *ecp = NULL;
    CHECK(IConnectionPointContainer_EnumConnectionPoints(cpc, &ecp) == S_OK && ecp, "EnumConnectionPoints ok");
    if (ecp) {
        IConnectionPoint *pts[2] = { NULL, NULL };
        ULONG got = 0;
        CHECK(IEnumConnectionPoints_Next(ecp, 2, pts, &got) == S_OK && got == 2, "EnumConnectionPoints Next got=%lu", (unsigned long)got);
        for (ULONG i = 0; i < got; i++) if (pts[i]) IConnectionPoint_Release(pts[i]);
        IEnumConnectionPoints_Release(ecp);
    }

    IConnectionPoint *cp = NULL;
    hr = IConnectionPointContainer_FindConnectionPoint(cpc, &H14_IID_IFontEventsDisp, &cp);
    CHECK(SUCCEEDED(hr) && cp != NULL, "FindConnectionPoint hr=0x%08lx", (unsigned long)hr);
    if (cp) {
        /* Probed out-pointers on EnumConnections & GetConnectionPointContainer */
        CHECK(IConnectionPoint_EnumConnections(cp, NULL) == E_POINTER, "EnumConnections(NULL)");
        CHECK(IConnectionPoint_EnumConnections(cp, (IEnumConnections **)bad_page) == E_POINTER,
              "H14L-43-SIB: EnumConnections(bad_page) must return E_POINTER");
        CHECK(IConnectionPoint_GetConnectionPointContainer(cp, (IConnectionPointContainer **)bad_page) == E_POINTER,
              "GetConnectionPointContainer(bad_page) must return E_POINTER");

        IDispatchVtbl vt1 = { fs_qi, fs_addref, fs_release, fs_gtc, fs_gti, fs_gids, fs_inv };
        IDispatchVtbl vt2 = vt1;
        FontSink s1 = { &vt1, 1, NULL, 0 };
        FontSink s2 = { &vt2, 1, NULL, 0 };
        DWORD ck1 = 0, ck2 = 0;
        CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&s1, &ck1) == S_OK && ck1 != 0, "Advise s1");
        CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&s2, &ck2) == S_OK && ck2 != 0, "Advise s2");

        /* Normal EnumConnections + Clone + Next + Reset + Skip + Release */
        IEnumConnections *ec = NULL, *ec2 = NULL;
        CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK && ec != NULL, "EnumConnections normal");
        if (ec) {
            CONNECTDATA cd[2];
            ULONG got = 0;
            CHECK(IEnumConnections_Clone(ec, &ec2) == S_OK && ec2 != NULL, "Clone normal");
            CHECK(IEnumConnections_Next(ec, 2, cd, &got) == S_OK && got == 2, "Next(2) got=%lu", (unsigned long)got);
            for (ULONG i = 0; i < got; i++) if (cd[i].pUnk) IUnknown_Release(cd[i].pUnk);
            CHECK(IEnumConnections_Skip(ec2, 1) == S_OK && IEnumConnections_Skip(ec2, 2) == S_FALSE, "Skip");
            CHECK(IEnumConnections_Reset(ec2) == S_OK, "Reset");
            if (ec2) IEnumConnections_Release(ec2);
            IEnumConnections_Release(ec);
        }
        CHECK(s1.refs == 2 && s2.refs == 2, "refs after normal enum: s1=%ld s2=%ld", (long)s1.refs, (long)s2.refs);

        /* Re-entrant Skip(2) during Next(2) */
        ec = NULL;
        CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK && ec, "EnumConnections reenter-skip");
        if (ec) {
            CONNECTDATA cd[2];
            ULONG got = 0;
            s1.reenter_ec = ec; s1.reenter_mode = 1;
            HRESULT nhr = IEnumConnections_Next(ec, 2, cd, &got);
            CHECK(nhr == S_OK && got == 2, "reenter-skip Next hr=0x%08lx got=%lu", (unsigned long)nhr, (unsigned long)got);
            for (ULONG i = 0; i < got; i++) if (cd[i].pUnk) IUnknown_Release(cd[i].pUnk);
            ULONG got2 = 99;
            CHECK(IEnumConnections_Next(ec, 1, cd, &got2) == S_FALSE && got2 == 0, "after reenter-skip got=%lu", (unsigned long)got2);
            IEnumConnections_Release(ec);
        }

        /* Re-entrant Release() dropping last ref of ec during Next(1) */
        ec = NULL;
        CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK && ec, "EnumConnections reenter-release");
        if (ec) {
            CONNECTDATA cd[1];
            ULONG got = 0;
            s1.reenter_ec = ec; s1.reenter_mode = 2;
            HRESULT nhr = IEnumConnections_Next(ec, 1, cd, &got);
            CHECK(nhr == S_OK && got == 1, "reenter-release Next hr=0x%08lx got=%lu", (unsigned long)nhr, (unsigned long)got);
            if (got == 1 && cd[0].pUnk) IUnknown_Release(cd[0].pUnk);
        }
        CHECK(s1.refs == 2 && s2.refs == 2, "refs after reenter tests: s1=%ld s2=%ld", (long)s1.refs, (long)s2.refs);

        /* NX AddRef on sink2: EnumConnections must NOT touch guest vtable, Next(2) must fail cleanly AND roll back s1 */
        vt2.AddRef = (ULONG (WINAPI *)(IDispatch *))nx_page;
        ec = NULL;
        hr = IConnectionPoint_EnumConnections(cp, &ec);
        CHECK(hr == S_OK && ec != NULL, "H14L-43-SIB: EnumConnections with NX sink2 hr=0x%08lx", (unsigned long)hr);
        if (ec) {
            CONNECTDATA cd[2];
            ULONG got = 99;
            HRESULT nhr = IEnumConnections_Next(ec, 2, cd, &got);
            CHECK(FAILED(nhr) && got == 0, "H14L-43-SIB: Next(2) with NX sink2 hr=0x%08lx got=%lu",
                  (unsigned long)nhr, (unsigned long)got);
            IEnumConnections_Release(ec);
        }
        vt2.AddRef = fs_addref;
        CHECK(s1.refs == 2 && s2.refs == 2, "H14L-43-SIB: refs after NX rollback s1=%ld s2=%ld", (long)s1.refs, (long)s2.refs);

        /* longjmp out of s2.AddRef during Next(2): s1 ref MUST be rolled back */
        ec = NULL;
        CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK && ec, "EnumConnections longjmp Next");
        if (ec) {
            CONNECTDATA cd[2];
            ULONG got = 0;
            s2.reenter_mode = 3;
            int j = setjmp(g_enum_jmp);
            if (j == 0) {
                IEnumConnections_Next(ec, 2, cd, &got);
            }
            CHECK(j == 3, "longjmp in Next s2.AddRef j=%d", j);
            IEnumConnections_Release(ec);
        }
        CHECK(s1.refs == 2 && s2.refs == 2, "H14L-43-SIB: Next longjmp leaked ref s1=%ld s2=%ld", (long)s1.refs, (long)s2.refs);

        /* longjmp out of s1.Release during ec->Release() (when ec holds the last ref to both s1 and s2):
         * s2.Release MUST still run (no ref leak)! */
        ec = NULL;
        CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK && ec, "EnumConnections longjmp Release");
        CHECK(IConnectionPoint_Unadvise(cp, ck1) == S_OK, "Unadvise ck1");
        CHECK(IConnectionPoint_Unadvise(cp, ck2) == S_OK, "Unadvise ck2");
        CHECK(s1.refs == 2 && s2.refs == 2, "refs held by ec after Unadvise s1=%ld s2=%ld", (long)s1.refs, (long)s2.refs);
        if (ec) {
            s1.reenter_mode = 4;
            int j = setjmp(g_enum_jmp);
            if (j == 0) {
                IEnumConnections_Release(ec);
            }
            CHECK(j == 4, "longjmp in Release s1.Release j=%d", j);
        }
        CHECK(s1.refs == 1 && s2.refs == 1, "H14L-43-SIB: Release longjmp leaked s2 ref: s1=%ld s2=%ld",
              (long)s1.refs, (long)s2.refs);

        IConnectionPoint_Release(cp);
    }
    IConnectionPointContainer_Release(cpc);
    CoUninitialize();
}

/* =========================================================================
 * 4. SIB-H14A-4: at_end=true plain lock & ExitThread safety
 * ========================================================================= */
/* 4a. ETW */
static REGHANDLE g_etw_reg;
static volatile int g_etw_cb_ran;
static void WINAPI etw_exit_cb(LPCGUID src, ULONG ctrl, UCHAR lvl, ULONGLONG any, ULONGLONG all,
                               PEVENT_FILTER_DESCRIPTOR fd, PVOID ctx)
{
    (void)src; (void)ctrl; (void)lvl; (void)any; (void)all; (void)fd; (void)ctx;
    if (ctrl == EVENT_CONTROL_CODE_ENABLE_PROVIDER) {
        g_etw_cb_ran = 1;
        ExitThread(0);
    }
}
static DWORD WINAPI etw_enabler_thread(void *arg)
{
    TRACEHANDLE sess = *(TRACEHANDLE *)arg;
    static const GUID prov = { 0x1440113a, 0x2201, 0x4001, { 0x91, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 } };
    EnableTraceEx2(sess, &prov, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0, 0, 0, NULL);
    return 0;
}

static void test_sib_h14a_4_etw(void)
{
    static const GUID prov = { 0x1440113a, 0x2201, 0x4001, { 0x91, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 } };
    ULONG er = EventRegister(&prov, etw_exit_cb, NULL, &g_etw_reg);
    CHECK(er == ERROR_SUCCESS, "EventRegister er=%lu", (unsigned long)er);
    if (er != ERROR_SUCCESS) return;

    struct {
        EVENT_TRACE_PROPERTIES props;
        WCHAR name[64];
    } sess_buf;
    memset(&sess_buf, 0, sizeof(sess_buf));
    sess_buf.props.Wnode.BufferSize = sizeof(sess_buf);
    sess_buf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    sess_buf.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    sess_buf.props.LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    TRACEHANDLE sess = 0;
    ULONG sr = StartTraceW(&sess, L"H14P113T_ETW_SESS", &sess_buf.props);
    CHECK(sr == ERROR_SUCCESS, "StartTraceW sr=%lu", (unsigned long)sr);
    if (sr == ERROR_SUCCESS) {
        g_etw_cb_ran = 0;
        HANDLE th = CreateThread(NULL, 0, etw_enabler_thread, &sess, 0, NULL);
        CHECK(th != NULL, "CreateThread etw_enabler");
        if (th) {
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "etw_enabler joined");
            CloseHandle(th);
        }
        CHECK(g_etw_cb_ran == 1, "etw callback ran and exited thread");
        /* Must NOT deadlock: slot_unwind (at_end=true) dropped cb_active with plain lock */
        ULONG ur = EventUnregister(g_etw_reg);
        CHECK(ur == ERROR_SUCCESS, "EventUnregister after ExitThread in cb ur=%lu", (unsigned long)ur);
        ControlTraceW(sess, NULL, &sess_buf.props, EVENT_TRACE_CONTROL_STOP);
    } else {
        EventUnregister(g_etw_reg);
    }
}

/* 4b. iphlpapi */
static volatile HANDLE g_ip_notify_h;
static volatile int g_ip_cb_ran;
static void WINAPI ip_exit_cb(void *ctx, void *row, DWORD type)
{
    (void)ctx; (void)row; (void)type;
    if (type == 3 /* MibInitialNotification */) {
        g_ip_cb_ran = 1;
        ExitThread(0);
    }
}
static DWORD WINAPI ip_sub_thread(void *arg)
{
    typedef DWORD (WINAPI *fn_Notify)(USHORT, void *, void *, BOOLEAN, HANDLE *);
    fn_Notify pNotify = (fn_Notify)arg;
    pNotify(0 /* AF_UNSPEC */, (void *)ip_exit_cb, NULL, TRUE, (HANDLE *)&g_ip_notify_h);
    return 0;
}

static void test_sib_h14a_4_iphlpapi(void)
{
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    CHECK(hip != NULL, "LoadLibrary iphlpapi");
    if (!hip) return;
    typedef DWORD (WINAPI *fn_Notify)(USHORT, void *, void *, BOOLEAN, HANDLE *);
    typedef DWORD (WINAPI *fn_Cancel)(HANDLE);
    fn_Notify pNotify = (fn_Notify)(void *)GetProcAddress(hip, "NotifyIpInterfaceChange");
    fn_Cancel pCancel = (fn_Cancel)(void *)GetProcAddress(hip, "CancelMibChangeNotify2");
    CHECK(pNotify && pCancel, "iphlpapi notify exports");
    if (!pNotify || !pCancel) return;

    g_ip_notify_h = NULL;
    g_ip_cb_ran = 0;
    HANDLE th = CreateThread(NULL, 0, ip_sub_thread, (void *)pNotify, 0, NULL);
    if (th) {
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ip_sub_thread joined");
        CloseHandle(th);
    }
    CHECK(g_ip_cb_ran == 1 && g_ip_notify_h != NULL, "iphlpapi initial callback ran and exited thread");
    if (g_ip_notify_h) {
        CHECK(pCancel((HANDLE)g_ip_notify_h) == NO_ERROR, "CancelMibChangeNotify2 after ExitThread in cb");
    }
}

/* 4c. IMM at_end=true ExitThread in ImmEnumInputContext */
static volatile int g_imm_enum_ran;
static BOOL CALLBACK imm_enum_exit_cb(HIMC himc, LPARAM lp)
{
    (void)himc; (void)lp;
    g_imm_enum_ran = 1;
    ExitThread(0);
    return TRUE;
}
static DWORD WINAPI imm_enum_thread(void *arg)
{
    (void)arg;
    HIMC h = ImmCreateContext();
    ImmEnumInputContext(0, imm_enum_exit_cb, 0);
    if (h) ImmDestroyContext(h);
    return 0;
}

static void test_sib_h14a_4_imm(void)
{
    g_imm_enum_ran = 0;
    HANDLE th = CreateThread(NULL, 0, imm_enum_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread imm_enum_thread");
    if (th) {
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "imm_enum_thread joined");
        CloseHandle(th);
    }
    CHECK(g_imm_enum_ran == 1, "ImmEnumInputContext cb ran and exited thread");
    HIMC c = ImmCreateContext();
    CHECK(c != NULL, "ImmCreateContext after ExitThread in ImmEnumInputContext");
    if (c) CHECK(ImmDestroyContext(c), "ImmDestroyContext after ExitThread");
}

/* 4d. CfgMgr32 DevCreateObjectQuery worker ExitThread */
static HANDLE g_dq_ev;
static void WINAPI dq_exit_cb(HANDLE h, void *ctx, const void *act)
{
    (void)h; (void)ctx; (void)act;
    SetEvent(g_dq_ev);
    ExitThread(0);
}

static void test_sib_h14a_4_cfgmgr32(void)
{
    HMODULE hcm = LoadLibraryA("cfgmgr32.dll");
    CHECK(hcm != NULL, "LoadLibrary cfgmgr32");
    if (!hcm) return;
    typedef HRESULT (WINAPI *fn_Create)(DWORD, ULONG, ULONG, const void *, ULONG, const void *, void *, void *, HANDLE *);
    typedef void (WINAPI *fn_Close)(HANDLE);
    fn_Create pCreate = (fn_Create)(void *)GetProcAddress(hcm, "DevCreateObjectQuery");
    fn_Close pClose = (fn_Close)(void *)GetProcAddress(hcm, "DevCloseObjectQuery");
    CHECK(pCreate && pClose, "DevCreateObjectQuery/DevCloseObjectQuery exports");
    if (!pCreate || !pClose) return;

    g_dq_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE dq = NULL;
    HRESULT hr = pCreate(1 /* DevObjectTypeDeviceInterface */, 0, 0, NULL, 0, NULL, (void *)dq_exit_cb, NULL, &dq);
    CHECK(SUCCEEDED(hr) && dq != NULL, "DevCreateObjectQuery hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dq) {
        CHECK(WaitForSingleObject(g_dq_ev, 3000) == WAIT_OBJECT_0, "dq_exit_cb ran");
        /* Must NOT deadlock: dq_worker_unwind (at_end=true) signalled worker_done via plain lock */
        pClose(dq);
    }
    if (g_dq_ev) CloseHandle(g_dq_ev);
}

int main(void)
{
    void *nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *bad_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(nx_page != NULL && bad_page != NULL, "VirtualAlloc test pages");
    if (!nx_page || !bad_page) return 1;

    test_sib_h14b_7_imm();
    test_sib_h14b_11_gdiplus();
    test_h14l_43_oleaut(nx_page, bad_page);
    test_sib_h14a_4_etw();
    test_sib_h14a_4_iphlpapi();
    test_sib_h14a_4_imm();
    test_sib_h14a_4_cfgmgr32();

    VirtualFree(nx_page, 0, MEM_RELEASE);
    VirtualFree(bad_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H14_P113T_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H14_P113T_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}

/*
 * Hunt-14 Priority #5B regression test — IME & WinUI (9 files):
 *   - H14K-9  (imm.cpp): 1-byte OOB NUL write in ImmGetIMEFileNameA / ImmGetDescriptionA
 *             when n == len, and uncapped cross-charset overflow in ImmEscapeA/W.
 *   - H14K-10 (clipboard/dialog/nonclient/scrollbar/menu): non-LAA i386 host-stack
 *             VirtualQuery / DispatchMessageW clamping (SetClipboardData PAGE_NOACCESS).
 *   - H14K-11 (cursoricon.cpp): unprobed guest name under icons_lock.
 *   - H14K-46 (imm.cpp): SEH/longjmp unwind leaks (creating_ime_tids, lock_imc_impl).
 *   - H14K-47 (imm.cpp): ImmGenerateMessage uncapped dwNumMsgBuf / unprobed IMCC.
 *   - H14K-48 (msctf.cpp): residual AppCall SEH/longjmp unwind COM refcount leaks
 *             (ThreadMgrImpl::notify_*, LangBarItemMgrImpl::GetItem, DocumentMgrImpl::Push).
 *   - H14K-49 (clipboard.cpp): GetClipboardFormatNameA/W unwritable buf clean AV & truncation.
 *   - H14K-50 (cursoricon.cpp): LookupIconIdFromDirectoryEx & GetIconInfoExA ACP.
 *   - H14K-51 (dialog.cpp): modal dialog SEH unwind re-enables owner & cleans up.
 *   - H14K-52 (scrollbar.cpp): track_bar SEH unwind clears capture & global track state.
 *   - H14K-53 (nonclient.cpp, menu.cpp): tt_nc_mouse capture unwind; menu_aborted/MenuRef unwind.
 *   - H14K-54 (kbdlayout.cpp): concurrent MapVirtualKeyW/VkKeyScanW init_base safety.
 *   - H14K-66 (cursoricon.cpp): CreateIconFromResourceEx bad bits probe.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <imm.h>
#include <objbase.h>
#include <msctf.h>
#include <textstor.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: %s -- ", __FILE__, __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

static jmp_buf g_jmp;
static volatile int g_veh_active;
static volatile DWORD g_veh_code;

static LONG CALLBACK veh_catch(EXCEPTION_POINTERS *ep)
{
    if (g_veh_active) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        g_veh_active = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * Self-exported Unicode IME entry points (for H14K-9 & H14K-46)
 * ========================================================================= */
typedef struct {
    DWORD dwPrivateDataSize, fdwProperty, fdwConversionCaps, fdwSentenceCaps;
    DWORD fdwUICaps, fdwSCSCaps, fdwSelectCaps;
} H14K_IMEINFO;

#ifdef __i386__
#define EXP_SYM(n) "_" n
#else
#define EXP_SYM(n) n
#endif

static volatile int g_ime_select_jump;
static jmp_buf g_ime_select_env;

BOOL WINAPI h14k_ImeInquire(H14K_IMEINFO *info, WCHAR *cls, DWORD flags) __asm__(EXP_SYM("ImeInquire"));
BOOL WINAPI h14k_ImeDestroy(UINT force) __asm__(EXP_SYM("ImeDestroy"));
LRESULT WINAPI h14k_ImeEscape(HIMC himc, UINT esc, void *data) __asm__(EXP_SYM("ImeEscape"));
BOOL WINAPI h14k_ImeSelect(HIMC himc, BOOL sel) __asm__(EXP_SYM("ImeSelect"));

__asm__(
    ".section .drectve\n"
    ".ascii \" -export:ImeInquire -export:ImeDestroy -export:ImeEscape -export:ImeSelect\"\n"
    ".text\n"
);

BOOL WINAPI h14k_ImeInquire(H14K_IMEINFO *info, WCHAR *cls, DWORD flags)
{
    (void)flags;
    memset(info, 0, sizeof *info);
    info->fdwProperty = 0x00080000u /* IME_PROP_UNICODE */;
    wcscpy(cls, L"H14kImeUI");
    return TRUE;
}

BOOL WINAPI h14k_ImeDestroy(UINT force) { (void)force; return TRUE; }

BOOL WINAPI h14k_ImeSelect(HIMC himc, BOOL sel)
{
    (void)himc; (void)sel;
    if (g_ime_select_jump) {
        g_ime_select_jump = 0;
        longjmp(g_ime_select_env, 1);
    }
    return TRUE;
}

LRESULT WINAPI h14k_ImeEscape(HIMC himc, UINT esc, void *data)
{
    (void)himc;
    if (!data) return 0;
    if (esc == 0x1006u /* IME_ESC_IME_NAME */ ||
        esc == 0x1003u /* IME_ESC_GET_EUDC_DICTIONARY */ ||
        esc == 0x100bu /* IME_ESC_GETHELPFILENAME */) {
        WCHAR *w = (WCHAR *)data;
        int n = (esc == 0x100bu) ? 320 : 120;
        for (int i = 0; i < n; i++) w[i] = L'A' + (i % 26);
        w[n] = 0;
        return 1;
    }
    return 1;
}

typedef LPVOID (WINAPI *pfn_ImmLockIMC)(HIMC);
typedef BOOL   (WINAPI *pfn_ImmUnlockIMC)(HIMC);
typedef DWORD  (WINAPI *pfn_ImmGetIMCLockCount)(HIMC);
typedef BOOL   (WINAPI *pfn_ImmGenerateMessage)(HIMC);
typedef HIMCC  (WINAPI *pfn_ImmCreateIMCC)(DWORD);
typedef HIMCC  (WINAPI *pfn_ImmDestroyIMCC)(HIMCC);
typedef LPVOID (WINAPI *pfn_ImmLockIMCC)(HIMCC);
typedef BOOL   (WINAPI *pfn_ImmUnlockIMCC)(HIMCC);
typedef DWORD  (WINAPI *pfn_ImmGetIMCCLockCount)(HIMCC);

/* Minimal INPUTCONTEXT prefix up to hMsgBuf / dwNumMsgBuf */
typedef struct {
    HWND hWnd;
    BOOL fOpen;
    POINT ptStatusWndPos;
    POINT ptSoftKbdPos;
    DWORD fdwConversion;
    DWORD fdwSentence;
    union { LOGFONTA A; LOGFONTW W; } lfFont;
    COMPOSITIONFORM cfCompForm;
    CANDIDATEFORM cfCandForm[4];
    HIMCC hCompStr;
    HIMCC hCandInfo;
    HIMCC hGuideLine;
    HIMCC hPrivate;
    DWORD dwNumMsgBuf;
    HIMCC hMsgBuf;
} H14K_INPUTCONTEXT;

/* =========================================================================
 * 1. H14K-9 & H14K-46 & H14K-47: imm.cpp
 * ========================================================================= */
static volatile int g_cbt_jump;
static jmp_buf g_cbt_env;

static LRESULT CALLBACK cbt_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && g_cbt_jump) {
        g_cbt_jump = 0;
        longjmp(g_cbt_env, 1);
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static void test_imm(void)
{
    HMODULE himm = LoadLibraryA("imm32.dll");
    CHECK(himm != NULL, "LoadLibrary imm32");
    if (!himm) return;

    WCHAR self_path[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    HKL hkl = ImmInstallIMEW(self_path, L"H14KTestDesc1234");
    CHECK(hkl != NULL, "ImmInstallIMEW failed gle=%lu", GetLastError());

    if (hkl) {
        /* H14K-9a: ImmGetDescriptionA exact-length n == len must NOT write buf[n] */
        UINT dlen = ImmGetDescriptionA(hkl, NULL, 0);
        CHECK(dlen == 16, "ImmGetDescriptionA query len=%u", dlen);
        if (dlen > 0 && dlen < 64) {
            char buf[80];
            memset(buf, 0xA5, sizeof buf);
            UINT r = ImmGetDescriptionA(hkl, buf, dlen);
            CHECK((unsigned char)buf[dlen] == 0xA5,
                  "H14K-9: ImmGetDescriptionA clobbered canary buf[%u]=0x%02x (r=%u)",
                  dlen, (unsigned char)buf[dlen], r);
            CHECK(r < dlen && buf[r] == '\0',
                  "H14K-9: ImmGetDescriptionA r=%u dlen=%u nul=0x%02x",
                  r, dlen, (unsigned char)buf[r < sizeof(buf) ? r : 0]);
        }

        /* H14K-9b: ImmGetIMEFileNameA exact-length n == len must NOT write buf[n] */
        UINT flen = ImmGetIMEFileNameA(hkl, NULL, 0);
        CHECK(flen > 0 && flen < 260, "ImmGetIMEFileNameA query len=%u", flen);
        if (flen > 0 && flen < 260) {
            char fbuf[300];
            memset(fbuf, 0xA5, sizeof fbuf);
            UINT r = ImmGetIMEFileNameA(hkl, fbuf, flen);
            CHECK((unsigned char)fbuf[flen] == 0xA5,
                  "H14K-9: ImmGetIMEFileNameA clobbered canary fbuf[%u]=0x%02x (r=%u)",
                  flen, (unsigned char)fbuf[flen], r);
            CHECK(r < flen && fbuf[r] == '\0',
                  "H14K-9: ImmGetIMEFileNameA r=%u flen=%u", r, flen);
        }

        /* H14K-9c: call_ime_escape must enforce per-escape caps (64 / 80 / MAX_PATH) */
        HIMC himc = ImmCreateContext();
        CHECK(himc != NULL, "ImmCreateContext");
        if (himc) {
            char name_buf[160];
            memset(name_buf, 0xA5, sizeof name_buf);
            LRESULT er = ImmEscapeA(hkl, himc, 0x1006u /* IME_ESC_IME_NAME */, name_buf);
            CHECK(er == 1, "ImmEscapeA IME_ESC_IME_NAME ret=%ld", (long)er);
            CHECK((unsigned char)name_buf[64] == 0xA5,
                  "H14K-9: IME_ESC_IME_NAME overflowed 64-byte buffer: byte[64]=0x%02x",
                  (unsigned char)name_buf[64]);
            CHECK(name_buf[63] == '\0', "IME_ESC_IME_NAME NUL within 64");

            char eudc_buf[160];
            memset(eudc_buf, 0xA5, sizeof eudc_buf);
            er = ImmEscapeA(hkl, himc, 0x1003u /* IME_ESC_GET_EUDC_DICTIONARY */, eudc_buf);
            CHECK(er == 1, "ImmEscapeA IME_ESC_GET_EUDC_DICTIONARY ret=%ld", (long)er);
            CHECK((unsigned char)eudc_buf[80] == 0xA5,
                  "H14K-9: IME_ESC_GET_EUDC_DICTIONARY overflowed 80-byte buffer: byte[80]=0x%02x",
                  (unsigned char)eudc_buf[80]);
            CHECK(eudc_buf[79] == '\0', "IME_ESC_GET_EUDC_DICTIONARY NUL within 80");

            char help_buf[360];
            memset(help_buf, 0xA5, sizeof help_buf);
            er = ImmEscapeA(hkl, himc, 0x100bu /* IME_ESC_GETHELPFILENAME */, help_buf);
            CHECK(er == 1, "ImmEscapeA IME_ESC_GETHELPFILENAME ret=%ld", (long)er);
            CHECK((unsigned char)help_buf[260] == 0xA5,
                  "H14K-9: IME_ESC_GETHELPFILENAME overflowed MAX_PATH buffer: byte[260]=0x%02x",
                  (unsigned char)help_buf[260]);
            CHECK(help_buf[259] == '\0', "IME_ESC_GETHELPFILENAME NUL within MAX_PATH");

            /* H14K-46b: ImeSelect longjmp unwind in ImmLockIMC must NOT leak lock_count */
            pfn_ImmLockIMC pLock = (pfn_ImmLockIMC)GetProcAddress(himm, "ImmLockIMC");
            pfn_ImmUnlockIMC pUnlock = (pfn_ImmUnlockIMC)GetProcAddress(himm, "ImmUnlockIMC");
            pfn_ImmGetIMCLockCount pCount = (pfn_ImmGetIMCLockCount)GetProcAddress(himm, "ImmGetIMCLockCount");
            pfn_ImmGenerateMessage pGen = (pfn_ImmGenerateMessage)GetProcAddress(himm, "ImmGenerateMessage");
            pfn_ImmGetIMCCLockCount pImccCnt = (pfn_ImmGetIMCCLockCount)GetProcAddress(himm, "ImmGetIMCCLockCount");

            HWND hw = CreateWindowExW(0, L"STATIC", L"imm", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            CHECK(hw != NULL, "CreateWindowExW for imm");
            if (hw && pLock && pUnlock && pCount) {
                HKL prev_hkl = ActivateKeyboardLayout(hkl, 0);
                HIMC c2 = ImmCreateContext();
                if (c2) {
                    if (setjmp(g_ime_select_env) == 0) {
                        g_ime_select_jump = 1;
                        (void)pLock(c2);
                        g_ime_select_jump = 0;
                    }
                    DWORD lc = pCount(c2);
                    CHECK(lc == 0, "H14K-46: ImmLockIMC leaked lock_count=%lu on ImeSelect unwind", lc);
                    ImmDestroyContext(c2);
                }
                if (prev_hkl) ActivateKeyboardLayout(prev_hkl, 0);

                /* H14K-47: ImmGenerateMessage with huge dwNumMsgBuf must cap & unlock IMCC */
                if (pGen && pImccCnt) {
                    H14K_INPUTCONTEXT *ic = (H14K_INPUTCONTEXT *)pLock(himc);
                    if (ic) {
                        ic->hWnd = hw;
                        ic->dwNumMsgBuf = 0x7FFFFFFFu;
                        HIMCC hm = ic->hMsgBuf;
                        pUnlock(himc);
                        BOOL gr = pGen(himc);
                        CHECK(gr == TRUE, "H14K-47: ImmGenerateMessage failed");
                        if (hm) {
                            DWORD mc = pImccCnt(hm);
                            CHECK(mc == 0, "H14K-47: hMsgBuf IMCC lock_count=%lu", mc);
                        }
                    }
                }
                DestroyWindow(hw);
            }
            ImmDestroyContext(himc);
        }
    }
}

/* Worker thread for H14K-46a so the thread has no default IME window yet */
static DWORD WINAPI cbt_imm_thread(LPVOID arg)
{
    (void)arg;
    HHOOK hk = SetWindowsHookExW(WH_CBT, cbt_hook_proc, NULL, GetCurrentThreadId());
    CHECK(hk != NULL, "SetWindowsHookExW WH_CBT");
    if (!hk) return 1;

    HWND w = CreateWindowExW(0, L"STATIC", L"cbt", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    /* Force create_default_ime_wnd_for_current_thread to jump out on HCBT_CREATEWND */
    if (setjmp(g_cbt_env) == 0) {
        g_cbt_jump = 1;
        (void)ImmGetDefaultIMEWnd(w);
        g_cbt_jump = 0;
    }
    UnhookWindowsHookEx(hk);

    /* H14K-46a: creating_ime_tids must have been cleared on unwind so creation works now */
    HWND def_ime = ImmGetDefaultIMEWnd(w);
    CHECK(def_ime != NULL, "H14K-46: creating_ime_tids permanently wedged after HCBT_CREATEWND unwind");
    if (w) DestroyWindow(w);
    return 0;
}

static void test_imm_cbt_unwind(void)
{
    HANDLE th = CreateThread(NULL, 0, cbt_imm_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread cbt_imm_thread");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
}

/* =========================================================================
 * 2. H14K-48: msctf.cpp SEH/longjmp unwind COM refcount leaks
 * ========================================================================= */
typedef struct {
    ITfThreadMgrEventSink iface;
    LONG refs;
    int jump_on_init;
    int jump_on_focus;
    jmp_buf *env;
} MockTmSink;

static HRESULT WINAPI tms_QI(ITfThreadMgrEventSink *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfThreadMgrEventSink)) {
        ITfThreadMgrEventSink_AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tms_AddRef(ITfThreadMgrEventSink *s)
{ return (ULONG)InterlockedIncrement(&((MockTmSink *)s)->refs); }
static ULONG WINAPI tms_Release(ITfThreadMgrEventSink *s)
{ return (ULONG)InterlockedDecrement(&((MockTmSink *)s)->refs); }
static HRESULT WINAPI tms_OnInitDM(ITfThreadMgrEventSink *s, ITfDocumentMgr *dm)
{
    (void)dm;
    MockTmSink *m = (MockTmSink *)s;
    if (m->jump_on_init) { m->jump_on_init = 0; longjmp(*m->env, 1); }
    return S_OK;
}
static HRESULT WINAPI tms_OnUninitDM(ITfThreadMgrEventSink *s, ITfDocumentMgr *dm) { (void)s; (void)dm; return S_OK; }
static HRESULT WINAPI tms_OnSetFocus(ITfThreadMgrEventSink *s, ITfDocumentMgr *n, ITfDocumentMgr *p)
{
    (void)n; (void)p;
    MockTmSink *m = (MockTmSink *)s;
    if (m->jump_on_focus) { m->jump_on_focus = 0; longjmp(*m->env, 1); }
    return S_OK;
}
static HRESULT WINAPI tms_OnPushCtx(ITfThreadMgrEventSink *s, ITfContext *c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI tms_OnPopCtx(ITfThreadMgrEventSink *s, ITfContext *c) { (void)s; (void)c; return S_OK; }

static ITfThreadMgrEventSinkVtbl g_tms_vtbl = {
    tms_QI, tms_AddRef, tms_Release,
    tms_OnInitDM, tms_OnUninitDM, tms_OnSetFocus, tms_OnPushCtx, tms_OnPopCtx
};

typedef struct {
    ITfLangBarItem iface;
    LONG refs;
    int jump_on_info;
    jmp_buf *env;
} MockLbi;

static HRESULT WINAPI lbi_QI(ITfLangBarItem *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfLangBarItem)) {
        ITfLangBarItem_AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI lbi_AddRef(ITfLangBarItem *s)
{ return (ULONG)InterlockedIncrement(&((MockLbi *)s)->refs); }
static ULONG WINAPI lbi_Release(ITfLangBarItem *s)
{ return (ULONG)InterlockedDecrement(&((MockLbi *)s)->refs); }
static HRESULT WINAPI lbi_GetInfo(ITfLangBarItem *s, TF_LANGBARITEMINFO *info)
{
    MockLbi *m = (MockLbi *)s;
    if (info) memset(info, 0, sizeof *info);
    if (m->jump_on_info) { m->jump_on_info = 0; longjmp(*m->env, 1); }
    return S_OK;
}
static HRESULT WINAPI lbi_GetStatus(ITfLangBarItem *s, DWORD *st) { (void)s; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI lbi_Show(ITfLangBarItem *s, BOOL f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI lbi_GetTooltip(ITfLangBarItem *s, BSTR *b) { (void)s; if (b) *b = NULL; return E_NOTIMPL; }

static ITfLangBarItemVtbl g_lbi_vtbl = {
    lbi_QI, lbi_AddRef, lbi_Release, lbi_GetInfo, lbi_GetStatus, lbi_Show, lbi_GetTooltip
};

static const GUID GUID_H14K_LBI =
    { 0x14404801, 0x1440, 0x4800, { 0x80, 0x48, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };
static const CLSID CLSID_TF_LangBarItemMgr_L =
    { 0xb9931692, 0xa2b3, 0x4fab, { 0xbf, 0x33, 0x9e, 0xc6, 0xf9, 0xfb, 0x96, 0xac } };

/* R1 #2 mock: ITextStoreACP whose GetSelection longjmps to pin ContextImpl::GetSelection unwind */
typedef struct {
    ITextStoreACP iface;
    LONG refs;
    ITextStoreACPSink *sink;
    int jump_on_getsel;
    jmp_buf *env;
} MockAcpR1;

static HRESULT WINAPI r1_acp_QI(ITextStoreACP *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITextStoreACP)) {
        ITextStoreACP_AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI r1_acp_AddRef(ITextStoreACP *s) { return (ULONG)InterlockedIncrement(&((MockAcpR1 *)s)->refs); }
static ULONG WINAPI r1_acp_Release(ITextStoreACP *s) { return (ULONG)InterlockedDecrement(&((MockAcpR1 *)s)->refs); }
static HRESULT WINAPI r1_acp_AdviseSink(ITextStoreACP *s, REFIID riid, IUnknown *punk, DWORD m)
{
    MockAcpR1 *a = (MockAcpR1 *)s; (void)m;
    if (!punk || !IsEqualIID(riid, &IID_ITextStoreACPSink)) return E_INVALIDARG;
    void *q = NULL;
    if (FAILED(IUnknown_QueryInterface(punk, &IID_ITextStoreACPSink, &q)) || !q) return E_INVALIDARG;
    a->sink = (ITextStoreACPSink *)q;
    return S_OK;
}
static HRESULT WINAPI r1_acp_UnadviseSink(ITextStoreACP *s, IUnknown *punk)
{
    MockAcpR1 *a = (MockAcpR1 *)s; (void)punk;
    if (a->sink) { ITextStoreACPSink_Release(a->sink); a->sink = NULL; }
    return S_OK;
}
static HRESULT WINAPI r1_acp_RequestLock(ITextStoreACP *s, DWORD f, HRESULT *phr)
{
    MockAcpR1 *a = (MockAcpR1 *)s;
    if (!phr) return E_INVALIDARG;
    *phr = a->sink ? ITextStoreACPSink_OnLockGranted(a->sink, f) : E_FAIL;
    return S_OK;
}
static HRESULT WINAPI r1_acp_GetStatus(ITextStoreACP *s, TS_STATUS *p) { (void)s; if (p) memset(p, 0, sizeof *p); return S_OK; }
static HRESULT WINAPI r1_acp_QueryInsert(ITextStoreACP *s, LONG a, LONG b, ULONG c, LONG *d, LONG *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_GetSelection(ITextStoreACP *s, ULONG i, ULONG c, TS_SELECTION_ACP *p, ULONG *f)
{
    MockAcpR1 *a = (MockAcpR1 *)s; (void)i;(void)c;(void)p;
    if (f) *f = 0;
    if (a->jump_on_getsel && a->env) { a->jump_on_getsel = 0; longjmp(*a->env, 1); }
    return S_OK;
}
static HRESULT WINAPI r1_acp_SetSelection(ITextStoreACP *s, ULONG a, const TS_SELECTION_ACP *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_GetText(ITextStoreACP *s, LONG a, LONG b, WCHAR *c, ULONG d, ULONG *e, TS_RUNINFO *f, ULONG g, ULONG *h, LONG *i) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_SetText(ITextStoreACP *s, DWORD a, LONG b, LONG c, const WCHAR *d, ULONG e, TS_TEXTCHANGE *f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_GetFormattedText(ITextStoreACP *s, LONG a, LONG b, IDataObject **c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_GetEmbedded(ITextStoreACP *s, LONG a, REFGUID b, REFIID c, IUnknown **d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_QueryInsertEmbedded(ITextStoreACP *s, const GUID *a, const FORMATETC *b, BOOL *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_InsertEmbedded(ITextStoreACP *s, DWORD a, LONG b, LONG c, IDataObject *d, TS_TEXTCHANGE *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_InsertTextAtSelection(ITextStoreACP *s, DWORD a, const WCHAR *b, ULONG c, LONG *d, LONG *e, TS_TEXTCHANGE *f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_InsertEmbeddedAtSelection(ITextStoreACP *s, DWORD a, IDataObject *b, LONG *c, LONG *d, TS_TEXTCHANGE *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_RequestSupportedAttrs(ITextStoreACP *s, DWORD a, ULONG b, const TS_ATTRID *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_RequestAttrsAtPosition(ITextStoreACP *s, LONG a, ULONG b, const TS_ATTRID *c, DWORD d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_RequestAttrsTransitioningAtPosition(ITextStoreACP *s, LONG a, ULONG b, const TS_ATTRID *c, DWORD d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_FindNextAttrTransition(ITextStoreACP *s, LONG a, LONG b, ULONG c, const TS_ATTRID *d, DWORD e, LONG *f, BOOL *g, LONG *h) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_RetrieveRequestedAttrs(ITextStoreACP *s, ULONG a, TS_ATTRVAL *b, ULONG *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_GetEndACP(ITextStoreACP *s, LONG *a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_GetActiveView(ITextStoreACP *s, TsViewCookie *a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_GetACPFromPoint(ITextStoreACP *s, TsViewCookie a, const POINT *b, DWORD c, LONG *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_GetTextExt(ITextStoreACP *s, TsViewCookie a, LONG b, LONG c, RECT *d, BOOL *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_GetScreenExt(ITextStoreACP *s, TsViewCookie a, RECT *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI r1_acp_GetWnd(ITextStoreACP *s, TsViewCookie a, HWND *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }

static ITextStoreACPVtbl g_r1_acp_vtbl = {
    r1_acp_QI, r1_acp_AddRef, r1_acp_Release,
    r1_acp_AdviseSink, r1_acp_UnadviseSink, r1_acp_RequestLock, r1_acp_GetStatus,
    r1_acp_QueryInsert, r1_acp_GetSelection, r1_acp_SetSelection, r1_acp_GetText, r1_acp_SetText,
    r1_acp_GetFormattedText, r1_acp_GetEmbedded, r1_acp_QueryInsertEmbedded, r1_acp_InsertEmbedded,
    r1_acp_InsertTextAtSelection, r1_acp_InsertEmbeddedAtSelection,
    r1_acp_RequestSupportedAttrs, r1_acp_RequestAttrsAtPosition,
    r1_acp_RequestAttrsTransitioningAtPosition, r1_acp_FindNextAttrTransition,
    r1_acp_RetrieveRequestedAttrs, r1_acp_GetEndACP, r1_acp_GetActiveView,
    r1_acp_GetACPFromPoint, r1_acp_GetTextExt, r1_acp_GetScreenExt, r1_acp_GetWnd
};

typedef struct {
    ITfEditSession iface;
    LONG refs;
    ITfContext *ctx;
} MockEsR1;

static HRESULT WINAPI r1_es_QI(ITfEditSession *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfEditSession)) {
        ITfEditSession_AddRef(s); *out = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI r1_es_AddRef(ITfEditSession *s) { return (ULONG)InterlockedIncrement(&((MockEsR1 *)s)->refs); }
static ULONG WINAPI r1_es_Release(ITfEditSession *s) { return (ULONG)InterlockedDecrement(&((MockEsR1 *)s)->refs); }
static HRESULT WINAPI r1_es_Do(ITfEditSession *s, TfEditCookie ec)
{
    MockEsR1 *e = (MockEsR1 *)s;
    TF_SELECTION sel[2];
    ULONG got = 0;
    memset(sel, 0, sizeof sel);
    return ITfContext_GetSelection(e->ctx, ec, TF_DEFAULT_SELECTION, 2, sel, &got);
}
static ITfEditSessionVtbl g_r1_es_vtbl = { r1_es_QI, r1_es_AddRef, r1_es_Release, r1_es_Do };

/* R1 #3 mock: guest ITfDocumentMgr whose Release() longjmps to pin LIFO UnwindUndo in SetFocus */
typedef struct {
    ITfDocumentMgr iface;
    LONG refs;
    int jump_on_release;
    jmp_buf *env;
} MockDmR1;

static HRESULT WINAPI r1_dm_QI(ITfDocumentMgr *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfDocumentMgr)) {
        ITfDocumentMgr_AddRef(s); *out = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI r1_dm_AddRef(ITfDocumentMgr *s) { return (ULONG)InterlockedIncrement(&((MockDmR1 *)s)->refs); }
static ULONG WINAPI r1_dm_Release(ITfDocumentMgr *s)
{
    MockDmR1 *m = (MockDmR1 *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->jump_on_release && m->env) {
        m->jump_on_release = 0;
        longjmp(*m->env, 1);
    }
    return r;
}
static HRESULT WINAPI r1_dm_CreateContext(ITfDocumentMgr *s, TfClientId a, DWORD b, IUnknown *c, ITfContext **d, TfEditCookie *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI r1_dm_Push(ITfDocumentMgr *s, ITfContext *a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI r1_dm_Pop(ITfDocumentMgr *s, DWORD a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI r1_dm_GetTop(ITfDocumentMgr *s, ITfContext **a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI r1_dm_GetBase(ITfDocumentMgr *s, ITfContext **a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI r1_dm_EnumContexts(ITfDocumentMgr *s, IEnumTfContexts **a) { (void)s;(void)a; return E_NOTIMPL; }
static ITfDocumentMgrVtbl g_r1_dm_vtbl = {
    r1_dm_QI, r1_dm_AddRef, r1_dm_Release,
    r1_dm_CreateContext, r1_dm_Push, r1_dm_Pop, r1_dm_GetTop, r1_dm_GetBase, r1_dm_EnumContexts
};

static void test_msctf_unwind(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    ITfThreadMgr *tm = NULL;
    hr = CoCreateInstance(&CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgr, (void **)&tm);
    CHECK(SUCCEEDED(hr) && tm, "CoCreateInstance TF_ThreadMgr hr=0x%08lx", (unsigned long)hr);
    if (tm) {
        TfClientId cid = 0;
        ITfThreadMgr_Activate(tm, &cid);

        ITfSource *src = NULL;
        hr = ITfThreadMgr_QueryInterface(tm, &IID_ITfSource, (void **)&src);
        CHECK(SUCCEEDED(hr) && src, "QI ITfSource");
        if (src) {
            jmp_buf env;
            MockTmSink sink = { { &g_tms_vtbl }, 1, 0, 0, &env };
            DWORD cookie = TF_INVALID_COOKIE;
            hr = ITfSource_AdviseSink(src, &IID_ITfThreadMgrEventSink, (IUnknown *)&sink, &cookie);
            CHECK(SUCCEEDED(hr), "AdviseSink hr=0x%08lx", (unsigned long)hr);
            LONG base_refs = sink.refs;

            /* SetFocus -> notify_set_focus unwind must NOT leak sink ref */
            ITfDocumentMgr *dm = NULL;
            hr = ITfThreadMgr_CreateDocumentMgr(tm, &dm);
            CHECK(SUCCEEDED(hr) && dm, "CreateDocumentMgr");
            if (dm) {
                if (setjmp(env) == 0) {
                    sink.jump_on_focus = 1;
                    ITfThreadMgr_SetFocus(tm, dm);
                    sink.jump_on_focus = 0;
                }
                CHECK(sink.refs == base_refs,
                      "H14K-48: notify_set_focus leaked sink refs: got %ld want %ld", sink.refs, base_refs);

                /* Push -> notify_init_dm unwind must NOT leak sink ref */
                ITfContext *ctx = NULL;
                TfEditCookie ec = 0;
                hr = ITfDocumentMgr_CreateContext(dm, cid, 0, NULL, &ctx, &ec);
                CHECK(SUCCEEDED(hr) && ctx, "CreateContext");
                if (ctx) {
                    if (setjmp(env) == 0) {
                        sink.jump_on_init = 1;
                        ITfDocumentMgr_Push(dm, ctx);
                        sink.jump_on_init = 0;
                    }
                    CHECK(sink.refs == base_refs,
                          "H14K-48: notify_init_dm leaked sink refs: got %ld want %ld", sink.refs, base_refs);
                    ITfContext_Release(ctx);
                }
                ITfDocumentMgr_Pop(dm, TF_POPF_ALL);
                ITfThreadMgr_SetFocus(tm, NULL);
                ITfDocumentMgr_Release(dm);
            }
            ITfSource_UnadviseSink(src, cookie);
            CHECK(sink.refs == 1, "H14K-48: sink final refs=%ld want 1", sink.refs);
            ITfSource_Release(src);
        }

        /* R1 #2: ContextImpl::GetSelection unwind inside guest ITextStoreACP::GetSelection must NOT leak ACP ref */
        {
            jmp_buf env;
            MockAcpR1 acp = { { &g_r1_acp_vtbl }, 1, NULL, 0, &env };
            ITfDocumentMgr *dm2 = NULL;
            hr = ITfThreadMgr_CreateDocumentMgr(tm, &dm2);
            CHECK(SUCCEEDED(hr) && dm2, "R1#2 CreateDocumentMgr");
            if (dm2) {
                ITfContext *ctx2 = NULL;
                TfEditCookie ec2 = 0;
                hr = ITfDocumentMgr_CreateContext(dm2, cid, 0, (IUnknown *)&acp.iface, &ctx2, &ec2);
                CHECK(SUCCEEDED(hr) && ctx2, "R1#2 CreateContext with ACP");
                if (ctx2) {
                    hr = ITfDocumentMgr_Push(dm2, ctx2);
                    CHECK(SUCCEEDED(hr), "R1#2 Push");
                    LONG acp_base = acp.refs;
                    MockEsR1 es = { { &g_r1_es_vtbl }, 1, ctx2 };
                    HRESULT sess_hr = E_FAIL;
                    if (setjmp(env) == 0) {
                        acp.jump_on_getsel = 1;
                        ITfContext_RequestEditSession(ctx2, cid, &es.iface, TF_ES_SYNC | TF_ES_READ, &sess_hr);
                        acp.jump_on_getsel = 0;
                    }
                    CHECK(acp.refs == acp_base,
                          "H14K-48 R1#2: GetSelection unwind leaked ACP refs: got %ld want %ld", acp.refs, acp_base);
                    ITfDocumentMgr_Pop(dm2, TF_POPF_ALL);
                    ITfContext_Release(ctx2);
                }
                ITfDocumentMgr_Release(dm2);
            }
            CHECK(acp.refs == 1, "H14K-48 R1#2: ACP final refs=%ld want 1", acp.refs);
        }

        /* R1 #3: ThreadMgrImpl::SetFocus unwind inside prev->Release() must NOT leak next ref */
        {
            jmp_buf env;
            MockDmR1 dm_prev = { { &g_r1_dm_vtbl }, 1, 0, &env };
            MockDmR1 dm_next = { { &g_r1_dm_vtbl }, 1, 0, &env };
            ITfThreadMgr_SetFocus(tm, &dm_prev.iface);
            if (setjmp(env) == 0) {
                dm_prev.jump_on_release = 1;
                ITfThreadMgr_SetFocus(tm, &dm_next.iface);
                dm_prev.jump_on_release = 0;
            }
            /* focus_ holds 1 ref on dm_next; local nh in SetFocus must have been released by outer n_guard */
            CHECK(dm_next.refs == 2,
                  "H14K-48 R1#3: SetFocus unwind in prev->Release leaked next ref: got %ld want 2", dm_next.refs);
            ITfThreadMgr_SetFocus(tm, NULL);
            CHECK(dm_next.refs == 1, "H14K-48 R1#3: dm_next final refs=%ld want 1", dm_next.refs);
            CHECK(dm_prev.refs == 1, "H14K-48 R1#3: dm_prev final refs=%ld want 1", dm_prev.refs);
        }

        ITfThreadMgr_Deactivate(tm);
        ITfThreadMgr_Release(tm);
    }

    /* LangBarItemMgr::GetItem unwind must NOT leak item refs */
    ITfLangBarItemMgr *lbm = NULL;
    hr = CoCreateInstance(&CLSID_TF_LangBarItemMgr_L, NULL, CLSCTX_INPROC_SERVER, &IID_ITfLangBarItemMgr, (void **)&lbm);
    if (SUCCEEDED(hr) && lbm) {
        jmp_buf env;
        MockLbi item = { { &g_lbi_vtbl }, 1, 0, &env };
        hr = ITfLangBarItemMgr_AddItem(lbm, &item.iface);
        CHECK(SUCCEEDED(hr), "LangBar AddItem hr=0x%08lx", (unsigned long)hr);
        LONG base_refs = item.refs;
        if (setjmp(env) == 0) {
            item.jump_on_info = 1;
            ITfLangBarItem *out = NULL;
            ITfLangBarItemMgr_GetItem(lbm, &GUID_H14K_LBI, &out);
            item.jump_on_info = 0;
        }
        CHECK(item.refs == base_refs,
              "H14K-48: LangBarItemMgr::GetItem leaked item refs: got %ld want %ld", item.refs, base_refs);
        ITfLangBarItemMgr_RemoveItem(lbm, &item.iface);
        CHECK(item.refs == 1, "H14K-48: LangBar item final refs=%ld want 1", item.refs);
        ITfLangBarItemMgr_Release(lbm);
    }

    CoUninitialize();
}

/* =========================================================================
 * 3. H14K-51: dialog.cpp modal owner re-enable on SEH/longjmp unwind
 * ========================================================================= */
static jmp_buf g_dlg_env;
static INT_PTR CALLBACK dlg_unwind_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    if (m == WM_INITDIALOG) longjmp(g_dlg_env, 1);
    return FALSE;
}

static void test_dialog_unwind(void)
{
    HWND owner = CreateWindowExW(0, L"STATIC", L"owner", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(owner != NULL && IsWindowEnabled(owner), "owner window");
    if (!owner) return;

    #pragma pack(push, 2)
    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } tpl;
    #pragma pack(pop)
    memset(&tpl, 0, sizeof tpl);
    tpl.dt.style = WS_POPUP | WS_CAPTION;
    tpl.dt.cx = 80;
    tpl.dt.cy = 40;

    if (setjmp(g_dlg_env) == 0) {
        DialogBoxIndirectParamW(GetModuleHandleW(NULL), &tpl.dt, owner, dlg_unwind_proc, 0);
    }
    CHECK(IsWindowEnabled(owner) == TRUE,
          "H14K-51: modal owner stayed permanently disabled after WM_INITDIALOG unwind");
    DestroyWindow(owner);
}

/* =========================================================================
 * 4. H14K-52: scrollbar.cpp track_bar SEH/longjmp unwind
 * ========================================================================= */
static jmp_buf g_sb_env;
static volatile int g_sb_jump;

static LRESULT CALLBACK sb_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_VSCROLL && g_sb_jump) {
        g_sb_jump = 0;
        longjmp(g_sb_env, 1);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_scrollbar_unwind(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = sb_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H14kSbParent";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"H14kSbParent", L"p", WS_POPUP | WS_VISIBLE, 0, 0, 120, 200, NULL, NULL, wc.hInstance, NULL);
    HWND sb = CreateWindowExW(0, L"SCROLLBAR", L"", WS_CHILD | WS_VISIBLE | SBS_VERT, 0, 0, 20, 160, par, NULL, wc.hInstance, NULL);
    CHECK(par && sb, "scrollbar parent/child");
    if (par && sb) {
        SCROLLINFO si = { sizeof si, SIF_ALL, 0, 100, 10, 0, 0 };
        SetScrollInfo(sb, SB_CTL, &si, TRUE);

        if (setjmp(g_sb_env) == 0) {
            g_sb_jump = 1;
            /* Click top arrow at (10, 5) to enter track_bar -> WM_VSCROLL */
            SendMessageW(sb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(10, 5));
            g_sb_jump = 0;
        }
        CHECK(GetCapture() == NULL, "H14K-52: track_bar leaked capture=%p on unwind", (void *)GetCapture());
        SCROLLBARINFO sbi;
        memset(&sbi, 0, sizeof sbi);
        sbi.cbSize = sizeof sbi;
        BOOL ok = GetScrollBarInfo(sb, OBJID_CLIENT, &sbi);
        CHECK(ok && !(sbi.rgstate[1] & STATE_SYSTEM_PRESSED),
              "H14K-52: track_bar left global track wedged (rgstate[1]=0x%lx)", (unsigned long)sbi.rgstate[1]);
    }
    if (par) DestroyWindow(par);
    UnregisterClassW(L"H14kSbParent", wc.hInstance);
}

/* =========================================================================
 * 5. H14K-53: nonclient.cpp (capture unwind) & menu.cpp (menu_aborted unwind)
 * ========================================================================= */
static jmp_buf g_nc_env;
static volatile int g_nc_jump;

static LRESULT CALLBACK nc_test_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 53 && g_nc_jump) {
        g_nc_jump = 0;
        longjmp(g_nc_env, 1);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static jmp_buf g_menu_env;
static volatile int g_menu_jump;

static LRESULT CALLBACK menu_test_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MEASUREITEM && g_menu_jump) {
        g_menu_jump = 0;
        longjmp(g_menu_env, 1);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_nc_and_menu_unwind(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = nc_test_proc;
    wc.hInstance = hi;
    wc.lpszClassName = L"H14kNcTest";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"H14kNcTest", L"nc", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 200, 120, NULL, NULL, hi, NULL);
    CHECK(h != NULL, "nc test window");
    if (h) {
        PostMessageW(h, WM_APP + 53, 0, 0);
        if (setjmp(g_nc_env) == 0) {
            g_nc_jump = 1;
            SendMessageW(h, WM_NCRBUTTONDOWN, HTCAPTION, MAKELPARAM(20, 15));
            g_nc_jump = 0;
        }
        CHECK(GetCapture() == NULL, "H14K-53: tt_nc_mouse leaked capture=%p on unwind", (void *)GetCapture());
        DestroyWindow(h);
    }
    UnregisterClassW(L"H14kNcTest", hi);

    /* Menu unwind test: owner-drawn bar item unwinds during GetMenuItemRect */
    WNDCLASSW mwc = { 0 };
    mwc.lpfnWndProc = menu_test_proc;
    mwc.hInstance = hi;
    mwc.lpszClassName = L"H14kMenuTest";
    RegisterClassW(&mwc);

    HMENU hm_od = CreateMenu();
    AppendMenuW(hm_od, MF_OWNERDRAW, 101, NULL);
    HWND mw = CreateWindowExW(0, L"H14kMenuTest", L"m", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 200, 120, NULL, hm_od, hi, NULL);
    CHECK(mw != NULL, "menu test window");
    if (mw) {
        RECT rc = { 0 };
        if (setjmp(g_menu_env) == 0) {
            g_menu_jump = 1;
            GetMenuItemRect(mw, hm_od, 0, &rc);
            g_menu_jump = 0;
        }
        /* Subsequent GetMenuItemRect on normal menu must succeed (menu_aborted not stuck) */
        HMENU hm_ok = CreateMenu();
        AppendMenuW(hm_ok, MF_STRING, 102, L"File");
        SetMenu(mw, hm_ok);
        memset(&rc, 0, sizeof rc);
        BOOL ok = GetMenuItemRect(mw, hm_ok, 0, &rc);
        CHECK(ok == TRUE && rc.right > rc.left,
              "H14K-53: GetMenuItemRect failed after WM_MEASUREITEM unwind (ok=%d w=%ld)",
              (int)ok, (long)(rc.right - rc.left));
        DestroyWindow(mw);
        DestroyMenu(hm_od);
    }
    UnregisterClassW(L"H14kMenuTest", hi);
}

/* =========================================================================
 * 6. H14K-49 & H14K-10: clipboard.cpp
 * ========================================================================= */
static void test_clipboard(void)
{
    UINT cf = RegisterClipboardFormatA("H14K_ClipFmt_1440");
    CHECK(cf >= 0xC000, "RegisterClipboardFormatA cf=0x%x", cf);
    if (!cf) return;

    /* Truncation in GetClipboardFormatNameA must not write past buf[n-1] */
    char small_buf[16];
    memset(small_buf, 0xA5, sizeof small_buf);
    int got = GetClipboardFormatNameA(cf, small_buf, 5);
    CHECK(got == 4 && strcmp(small_buf, "H14K") == 0 && (unsigned char)small_buf[5] == 0xA5,
          "H14K-49: GetClipboardFormatNameA trunc got=%d '%s' canary=0x%02x",
          got, small_buf, (unsigned char)small_buf[5]);

    /* Unwritable buf raises clean SEH AV (matching L5b-1), no host abort */
    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (bad) {
        PVOID veh = AddVectoredExceptionHandler(1, veh_catch);
        g_veh_code = 0;
        if (setjmp(g_jmp) == 0) {
            g_veh_active = 1;
            (void)GetClipboardFormatNameA(cf, (LPSTR)bad, 64);
            g_veh_active = 0;
        }
        RemoveVectoredExceptionHandler(veh);
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION,
              "H14K-49: GetClipboardFormatNameA bad buf code=0x%08lx", (unsigned long)g_veh_code);

        /* H14K-10: SetClipboardData with PAGE_NOACCESS GMEM_FIXED block (uses tt_virtual_query) */
        if (OpenClipboard(NULL)) {
            EmptyClipboard();
            HANDLE sh = SetClipboardData(cf, bad);
            CHECK(sh == bad, "H14K-10: SetClipboardData PAGE_NOACCESS GMEM_FIXED failed gle=%lu", GetLastError());
            EmptyClipboard();
            CloseClipboard();
        }
        VirtualFree(bad, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 7. H14K-11, H14K-50, H14K-66: cursoricon.cpp
 * ========================================================================= */
static void test_cursoricon(void)
{
    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc bad for cursoricon");
    if (!bad) return;

    /* H14K-11: unprobed LPCWSTR name in LoadImageW must return NULL cleanly (no crash/deadlock) */
    HANDLE h1 = LoadImageW(NULL, (LPCWSTR)bad, IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
    CHECK(h1 == NULL, "H14K-11: LoadImageW LR_LOADFROMFILE bad name returned %p", h1);
    HANDLE h2 = LoadImageW(GetModuleHandleW(NULL), (LPCWSTR)bad, IMAGE_ICON, 0, 0, LR_SHARED);
    CHECK(h2 == NULL, "H14K-11: LoadImageW LR_SHARED bad name returned %p", h2);

    /* H14K-66: CreateIconFromResourceEx bad bits returns NULL cleanly */
    HICON h3 = CreateIconFromResourceEx((PBYTE)bad, 16, TRUE, 0x00030000, 0, 0, 0);
    CHECK(h3 == NULL, "H14K-66: CreateIconFromResourceEx bad bits returned %p", (void *)h3);

    /* H14K-50: LookupIconIdFromDirectoryEx valid & truncated directory */
    #pragma pack(push, 1)
    struct {
        WORD res, type, cnt;
        BYTE w, h, colors, rsv;
        WORD planes, bpp;
        DWORD bytes;
        WORD id;
    } dir;
    #pragma pack(pop)
    memset(&dir, 0, sizeof dir);
    dir.type = 1; dir.cnt = 1; dir.w = 32; dir.h = 32; dir.bpp = 32; dir.bytes = 128; dir.id = 77;
    int id = LookupIconIdFromDirectoryEx((PBYTE)&dir, TRUE, 32, 32, 0);
    CHECK(id == 77, "H14K-50: LookupIconIdFromDirectoryEx id=%d", id);

    /* H14K-50: GetIconInfoExA on stock icon fills valid ACP szModName */
    HICON stock = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
    CHECK(stock != NULL, "LoadIconW IDI_APPLICATION");
    if (stock) {
        ICONINFOEXA iie;
        memset(&iie, 0, sizeof iie);
        iie.cbSize = sizeof iie;
        BOOL ok = GetIconInfoExA(stock, &iie);
        CHECK(ok && iie.szModName[0] != '\0', "H14K-50: GetIconInfoExA ok=%d mod='%s'", (int)ok, iie.szModName);
        if (iie.hbmMask) DeleteObject(iie.hbmMask);
        if (iie.hbmColor) DeleteObject(iie.hbmColor);
    }

    VirtualFree(bad, 0, MEM_RELEASE);
}

/* =========================================================================
 * 8. H14K-54: kbdlayout.cpp concurrent MapVirtualKeyW
 * ========================================================================= */
static DWORD WINAPI kbd_worker(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 200; i++) {
        UINT sc = MapVirtualKeyW('A', MAPVK_VK_TO_VSC);
        if (sc != 0x1E) return 1;
        UINT vk = MapVirtualKeyW(0x1E, MAPVK_VSC_TO_VK);
        if (vk != 'A') return 2;
    }
    return 0;
}

static void test_kbdlayout(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, kbd_worker, NULL, 0, NULL);
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            WaitForSingleObject(th[i], 5000);
            DWORD ec = 99;
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0, "H14K-54: kbd_worker[%d] ec=%lu", i, ec);
            CloseHandle(th[i]);
        }
    }
}

int main(void)
{
    test_imm();
    test_imm_cbt_unwind();
    test_msctf_unwind();
    test_dialog_unwind();
    test_scrollbar_unwind();
    test_nc_and_menu_unwind();
    test_clipboard();
    test_cursoricon();
    test_kbdlayout();

    if (fails) {
        printf("TEST_H14K_IMEUI_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H14K_IMEUI_1440 OK\n");
    return 0;
}

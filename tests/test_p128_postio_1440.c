/*
 * Regression test for Hunt-16 sibling scans (p128 post-AppCall & host-pointer probes):
 *   - SIB-H16P-4  : winspool.cpp tt_printer_devmode host-heap &s->c.dm from PageSetupDlgW (i386 non-LAA)
 *   - SIB-H16P-8  : odbc32.cpp odbccp32 unclamped output probes (SQLInstall/Remove Driver/Translator)
 *   - SIB-H16P-9  : listview.cpp & toolbar.cpp WM_MOUSEMOVE TrackMouseEvent GuestScratch
 *   - SIB-H16IO-18: combase_internal_ext.cpp & combase_winrt_co_ext.cpp post-AppCall raw writes + rollback
 *   - SIB-H16IO-22: explorer.cpp ShellWindows::Item & SwEnumVar::Next post-AppCall writes + ref rollback
 *   - SIB-H16IO-28: mapi32.cpp ScDupPropset post-AppCall *lppNewProps + MAPI buffer free on rollback
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>
#include <winspool.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static const GUID kIID_IUnknown   = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatch  = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMarshal   = { 0x00000003, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IEnumVAR   = { 0x00020404, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_ShellWin = { 0x9BA05972, 0xF6A8, 0x11CF, { 0xA4,0x42,0x00,0xA0,0xC9,0x0A,0x8F,0x39 } };
static const GUID kIID_IShellWin  = { 0x85CB6900, 0x4D95, 0x11CF, { 0x96,0x0C,0x00,0x80,0xC7,0xF4,0xEE,0x85 } };
static const GUID kIID_IRestrictedErr = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7,0xBC,0x16,0xDD,0x93,0xFE,0xB6,0x7E } };

/* ================================================================ 1. SIB-H16P-4: winspool.cpp */

static LONG g_ps_init_cnt = -1;
static LONG g_ps_after_cnt = -1;
static int  g_ps_hook_ran = 0;

static UINT_PTR CALLBACK pagesetup_hook(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        PostMessageW(dlg, WM_APP + 1, 0, 0);
        return 0;
    }
    if (msg == WM_APP + 1) {
        g_ps_hook_ran = 1;
        HWND h_cmb2 = GetDlgItem(dlg, 0x471 /* cmb2: paper size */);
        if (h_cmb2) {
            g_ps_init_cnt = (LONG)SendMessageW(h_cmb2, CB_GETCOUNT, 0, 0);
            SendMessageW(h_cmb2, CB_RESETCONTENT, 0, 0);
            /* Trigger setup_proc cmb1 CBN_SELCHANGE -> tt_printer_devmode(p, &s->c.dm, true, &dm) */
            SendMessageW(dlg, WM_COMMAND, MAKEWPARAM(0x470 /* cmb1 */, 1 /* CBN_SELCHANGE */), 0);
            g_ps_after_cnt = (LONG)SendMessageW(h_cmb2, CB_GETCOUNT, 0, 0);
        }
        EndDialog(dlg, IDCANCEL);
        return 1;
    }
    return 0;
}

static void test_sib_h16p4_winspool(void)
{
    PAGESETUPDLGW psd;
    memset(&psd, 0, sizeof(psd));
    psd.lStructSize = sizeof(psd);
    psd.Flags = PSD_ENABLEPAGESETUPHOOK;
    psd.lpfnPageSetupHook = pagesetup_hook;
    g_ps_init_cnt = -1;
    g_ps_after_cnt = -1;
    g_ps_hook_ran = 0;
    BOOL ok = PageSetupDlgW(&psd);
    (void)ok;
    CHECK(g_ps_hook_ran == 1, "PageSetupDlgW hook did not run (err=0x%lx)", (unsigned long)CommDlgExtendedError());
    CHECK(g_ps_init_cnt > 0, "PageSetupDlgW initial paper list empty (%ld)", (long)g_ps_init_cnt);
    CHECK(g_ps_after_cnt > 0, "SIB-H16P-4: PageSetupDlgW printer select failed to repopulate papers (after=%ld)", (long)g_ps_after_cnt);

    /* Ensure guest probing is still enforced for unmapped/noaccess DEVMODE pointers */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (noacc) {
        DEVMODEW out_dm;
        memset(&out_dm, 0, sizeof(out_dm));
        SetLastError(0);
        LONG dp = DocumentPropertiesW(NULL, NULL, L"Microsoft Print to PDF", &out_dm, (PDEVMODEW)noacc, DM_IN_BUFFER | DM_OUT_BUFFER);
        CHECK(dp < 0 && GetLastError() == ERROR_INVALID_PARAMETER, "DocumentPropertiesW bad DM dp=%ld err=%lu", (long)dp, (unsigned long)GetLastError());

        SetLastError(0);
        DWORD dc = DeviceCapabilitiesW(L"Microsoft Print to PDF", NULL, DC_PAPERS, NULL, (const DEVMODEW *)noacc);
        CHECK(dc == (DWORD)-1 && GetLastError() == ERROR_INVALID_PARAMETER, "DeviceCapabilitiesW bad DM dc=%lu err=%lu", (unsigned long)dc, (unsigned long)GetLastError());

        HDC hdc = CreateDCW(L"WINSPOOL", L"Microsoft Print to PDF", NULL, (const DEVMODEW *)noacc);
        CHECK(hdc == NULL, "CreateDCW bad DM should fail");
        if (hdc) DeleteDC(hdc);

        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

/* ================================================================ 2. SIB-H16P-8: odbc32.cpp */

typedef BOOL (WINAPI *pfn_SQLInstallDriverExW)(LPCWSTR, LPCWSTR, LPWSTR, WORD, WORD *, WORD, DWORD *);
typedef BOOL (WINAPI *pfn_SQLInstallDriverW)(LPCWSTR, LPCWSTR, LPWSTR, WORD, WORD *);
typedef BOOL (WINAPI *pfn_SQLRemoveDriverW)(LPCWSTR, BOOL, DWORD *);
typedef BOOL (WINAPI *pfn_SQLInstallTranslatorExW)(LPCWSTR, LPCWSTR, LPWSTR, WORD, WORD *, WORD, DWORD *);
typedef BOOL (WINAPI *pfn_SQLRemoveTranslatorW)(LPCWSTR, DWORD *);

static void test_sib_h16p8_odbc(void)
{
    HMODULE hcp = LoadLibraryA("odbccp32.dll");
    CHECK(hcp != NULL, "LoadLibrary odbccp32.dll");
    if (!hcp) return;

    pfn_SQLInstallDriverExW pInstDrvExW = (pfn_SQLInstallDriverExW)(void *)GetProcAddress(hcp, "SQLInstallDriverExW");
    pfn_SQLInstallDriverW   pInstDrvW   = (pfn_SQLInstallDriverW)(void *)GetProcAddress(hcp, "SQLInstallDriverW");
    pfn_SQLRemoveDriverW    pRemDrvW    = (pfn_SQLRemoveDriverW)(void *)GetProcAddress(hcp, "SQLRemoveDriverW");
    pfn_SQLInstallTranslatorExW pInstTrExW = (pfn_SQLInstallTranslatorExW)(void *)GetProcAddress(hcp, "SQLInstallTranslatorExW");
    pfn_SQLRemoveTranslatorW    pRemTrW    = (pfn_SQLRemoveTranslatorW)(void *)GetProcAddress(hcp, "SQLRemoveTranslatorW");
    CHECK(pInstDrvExW && pInstDrvW && pRemDrvW && pInstTrExW && pRemTrW, "odbccp32 exports missing");
    if (!pInstDrvExW || !pInstDrvW || !pRemDrvW || !pInstTrExW || !pRemTrW) return;

    const WCHAR drv_spec[] = L"TitaniaP128Drv\0Driver=p128drv.dll\0Setup=p128drv.dll\0";
    const WCHAR tr_spec[]  = L"TitaniaP128Tr\0Translator=p128tr.dll\0Setup=p128tr.dll\0";
    WCHAR out[MAX_PATH];
    WORD out_len = 0;
    DWORD usage = 0;

    memset(out, 0, sizeof(out));
    CHECK(pInstDrvExW(drv_spec, NULL, out, MAX_PATH, &out_len, 2, &usage) == TRUE && out_len > 0 && usage >= 1,
          "SQLInstallDriverExW ok=%d len=%u usage=%lu", 0, (unsigned)out_len, (unsigned long)usage);
    out_len = 0;
    CHECK(pInstDrvW(NULL, drv_spec, out, MAX_PATH, &out_len) == TRUE && out_len > 0, "SQLInstallDriverW failed");
    CHECK(pRemDrvW(L"TitaniaP128Drv", FALSE, &usage) == TRUE, "SQLRemoveDriverW #1");
    CHECK(pRemDrvW(L"TitaniaP128Drv", FALSE, &usage) == TRUE && usage == 0, "SQLRemoveDriverW #2 usage=%lu", (unsigned long)usage);

    out_len = 0; usage = 0;
    CHECK(pInstTrExW(tr_spec, NULL, out, MAX_PATH, &out_len, 2, &usage) == TRUE && out_len > 0 && usage == 1,
          "SQLInstallTranslatorExW failed len=%u usage=%lu", (unsigned)out_len, (unsigned long)usage);
    CHECK(pRemTrW(L"TitaniaP128Tr", &usage) == TRUE && usage == 0, "SQLRemoveTranslatorW failed usage=%lu", (unsigned long)usage);

    /* Unmapped output pointer must fail safely without crashing */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (noacc) {
        CHECK(pInstDrvExW(drv_spec, NULL, (LPWSTR)noacc, MAX_PATH, (WORD *)noacc, 2, (DWORD *)noacc) == FALSE,
              "SQLInstallDriverExW bad out must fail");
        CHECK(pRemDrvW(L"TitaniaP128Drv", FALSE, (DWORD *)noacc) == TRUE, "SQLRemoveDriverW bad usage ptr safe");
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

/* ================================================================ 3. SIB-H16P-9: listview & toolbar */

#define P128_SEH_CODE 0xE0001280u
struct p128_seh_ctx { DWORD code; };
#ifdef __x86_64__
extern int p128_seh_call(void (*fn)(void *), void *arg, struct p128_seh_ctx *ctx);
extern char p128_seh_land[];
__asm__(
    ".text\n.globl p128_seh_call\n.def p128_seh_call; .scl 2; .type 32; .endef\n.seh_proc p128_seh_call\np128_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler p128_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl p128_seh_land\np128_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION p128_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct p128_seh_ctx *ctx = *(struct p128_seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, p128_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct p128_seh_frame32 {
    struct p128_seh_frame32 *prev;
    void *handler;
    struct p128_seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl p128_seh_handler(
    EXCEPTION_RECORD *r, struct p128_seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int p128_seh_call(void (*fn)(void *), void *arg, struct p128_seh_ctx *ctx)
{
    struct p128_seh_frame32 f;
    int caught = 0;
    f.handler = (void *)p128_seh_handler;
    f.ctx = ctx;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    if (setjmp(f.jb) == 0) fn(arg);
    else caught = 1;
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.prev) : "memory");
    return caught;
}
#endif

static int g_tb_hot_notify = 0;
static LRESULT CALLBACK tb_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NOTIFY) {
        const NMHDR *nm = (const NMHDR *)lp;
        if (nm && nm->code == (UINT)TBN_HOTITEMCHANGE) {
            g_tb_hot_notify++;
            RaiseException(P128_SEH_CODE, 0, 0, NULL);
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
static void send_tb_mousemove(void *arg)
{
    SendMessageW((HWND)arg, WM_MOUSEMOVE, 0, MAKELPARAM(8, 8));
}

static void test_sib_h16p9_controls(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);

    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(lv != NULL, "CreateWindowExW ListView");
    if (lv) {
        SendMessageW(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_TRACKSELECT, LVS_EX_TRACKSELECT);
        SetLastError(0);
        SendMessageW(lv, WM_MOUSEMOVE, 0, MAKELPARAM(10, 10));
        CHECK(GetLastError() != ERROR_NOACCESS, "ListView WM_MOUSEMOVE TrackMouseEvent ERROR_NOACCESS");
        DestroyWindow(lv);
    }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = tb_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"P128TbParent";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, L"P128TbParent", L"", WS_POPUP, 0, 0, 120, 40, NULL, NULL, wc.hInstance, NULL);
    HWND tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_CHILD | TBSTYLE_FLAT, 0, 0, 100, 30, parent, (HMENU)(UINT_PTR)1, wc.hInstance, NULL);
    CHECK(parent != NULL && tb != NULL, "CreateWindowExW Toolbar + parent");
    if (tb) {
        SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        TBBUTTON btn;
        memset(&btn, 0, sizeof(btn));
        btn.idCommand = 101;
        btn.fsState = TBSTATE_ENABLED;
        btn.fsStyle = BTNS_BUTTON;
        SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)&btn);
        g_tb_hot_notify = 0;
        struct p128_seh_ctx sctx = { 0 };
        SetLastError(0);
        int caught = p128_seh_call(send_tb_mousemove, tb, &sctx);
        CHECK(GetLastError() != ERROR_NOACCESS, "Toolbar WM_MOUSEMOVE TrackMouseEvent ERROR_NOACCESS");
        CHECK(caught == 1 && sctx.code == P128_SEH_CODE && g_tb_hot_notify == 1,
              "Toolbar TBN_HOTITEMCHANGE SEH unwind caught=%d code=0x%lx notify=%d", caught, (unsigned long)sctx.code, g_tb_hot_notify);
        DestroyWindow(tb);
    }
    if (parent) DestroyWindow(parent);
}

/* ================================================================ 4. SIB-H16IO-18: combase_internal_ext & combase_winrt_co_ext */

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    void *protect_page1;
    void *protect_page2;
    int armed;
} EvilOuterUnk;

static HRESULT WINAPI eou_qi(IUnknown *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &kIID_IUnknown)) {
        InterlockedIncrement(&((EvilOuterUnk *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI eou_addref(IUnknown *s)
{
    EvilOuterUnk *e = (EvilOuterUnk *)s;
    ULONG r = (ULONG)InterlockedIncrement(&e->refs);
    if (e->armed) {
        e->armed = 0;
        DWORD old = 0;
        if (e->protect_page1) VirtualProtect(e->protect_page1, 4096, PAGE_NOACCESS, &old);
        if (e->protect_page2) VirtualProtect(e->protect_page2, 4096, PAGE_NOACCESS, &old);
    }
    return r;
}
static ULONG WINAPI eou_release(IUnknown *s)
{
    return (ULONG)InterlockedDecrement(&((EvilOuterUnk *)s)->refs);
}
static IUnknownVtbl g_eou_vtbl = { eou_qi, eou_addref, eou_release };

static void WINAPI dummy_disconnect_cb(void *ctx) { (void)ctx; }

/* Custom IRestrictedErrorInfo whose GetErrorDetails unmaps out_page */
typedef struct EvilRei EvilRei;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(EvilRei *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(EvilRei *);
    ULONG   (WINAPI *Release)(EvilRei *);
    HRESULT (WINAPI *GetErrorDetails)(EvilRei *, BSTR *, HRESULT *, BSTR *, BSTR *);
    HRESULT (WINAPI *GetReference)(EvilRei *, BSTR *);
} EvilReiVtbl;
struct EvilRei {
    const EvilReiVtbl *vt;
    LONG refs;
    HRESULT match_hr;
    void *protect_page;
    int armed;
};
static HRESULT WINAPI erei_qi(EvilRei *s, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (memcmp(riid, &kIID_IUnknown, 16) == 0 || memcmp(riid, &kIID_IRestrictedErr, 16) == 0) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI erei_addref(EvilRei *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI erei_release(EvilRei *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI erei_details(EvilRei *s, BSTR *desc, HRESULT *err, BSTR *rdesc, BSTR *sid)
{
    if (desc) *desc = NULL;
    if (rdesc) *rdesc = NULL;
    if (sid) *sid = NULL;
    if (err) *err = s->match_hr;
    if (s->armed) {
        s->armed = 0;
        DWORD old = 0;
        if (s->protect_page) VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &old);
    }
    return S_OK;
}
static HRESULT WINAPI erei_ref(EvilRei *s, BSTR *ref) { (void)s; if (ref) *ref = NULL; return S_OK; }
static const EvilReiVtbl g_erei_vtbl = { erei_qi, erei_addref, erei_release, erei_details, erei_ref };

/* Inspect callbacks */
struct inspect_ctx {
    int mode; /* 0 = stack backtrace, 1 = thread err info, 2 = HSTRING */
    int calls;
    void *protect_page;
    uint32_t hstr_len;
    uint64_t hstr_buf;
};

static HRESULT WINAPI inspect_cb1(void *ctx_p, UINT_PTR addr, UINT32 len, BYTE *buf)
{
    (void)addr;
    struct inspect_ctx *c = (struct inspect_ctx *)ctx_p;
    c->calls++;
    memset(buf, 0, len);
    if (c->mode == 0 && len >= 32) {
        uint32_t magic = 0x524F4543u; /* 'ROEC' */
        uint32_t fcnt = 2;
        uint64_t faddr = 0x12340000u;
        memcpy(buf + 0, &magic, 4);
        memcpy(buf + 12, &fcnt, 4);
        memcpy(buf + 24, &faddr, 8);
        DWORD old = 0;
        if (c->protect_page) VirtualProtect(c->protect_page, 4096, PAGE_NOACCESS, &old);
    } else if (c->mode == 1) {
        if (c->calls == 2 && len >= 4) {
            uint32_t magic = 0x524F4543u;
            memcpy(buf, &magic, 4);
            DWORD old = 0;
            if (c->protect_page) VirtualProtect(c->protect_page, 4096, PAGE_NOACCESS, &old);
        }
    } else if (c->mode == 2 && len >= 20) {
        memcpy(buf + 4, &c->hstr_len, 4);
        if (len >= 24) memcpy(buf + 16, &c->hstr_buf, 8);
        else { uint32_t b32 = (uint32_t)c->hstr_buf; memcpy(buf + 16, &b32, 4); }
        DWORD old = 0;
        if (c->protect_page) VirtualProtect(c->protect_page, 4096, PAGE_NOACCESS, &old);
    }
    return S_OK;
}

static HRESULT WINAPI inspect_cb2(void *ctx_p, uint64_t addr, UINT32 len, BYTE *buf)
{
    return inspect_cb1(ctx_p, (UINT_PTR)addr, len, buf);
}

/* Mock ITypeInfo for ReleaseFuncDescs post-AppCall read */
typedef struct EvilTypeInfo EvilTypeInfo;
typedef struct {
    void *slots[22];
} EvilTypeInfoVtbl;
struct EvilTypeInfo {
    const EvilTypeInfoVtbl *vt;
    LONG refs;
    void *protect_page;
    int rel_calls;
    TYPEATTR ta;
};
static HRESULT WINAPI eti_stub(void) { return E_NOTIMPL; }
static ULONG WINAPI eti_addref(EvilTypeInfo *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI eti_release(EvilTypeInfo *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI eti_get_ta(EvilTypeInfo *s, TYPEATTR **pp) { *pp = &s->ta; return S_OK; }
static void WINAPI eti_rel_ta(EvilTypeInfo *s, TYPEATTR *p) { (void)s; (void)p; }
static void WINAPI eti_rel_fd(EvilTypeInfo *s, FUNCDESC *p)
{
    (void)p;
    s->rel_calls++;
    if (s->rel_calls == 1 && s->protect_page) {
        DWORD old = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &old);
    }
}

static void test_sib_h16io18_combase(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary combase.dll");
    if (!hcb) return;

    typedef HRESULT (WINAPI *pfn_CreateIdH)(IUnknown *, DWORD, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_CreateAggId)(const GUID *, DWORD, IUnknown *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_RegDisc)(const GUID *, DWORD, IUnknown *, void *, void *, void **);
    typedef HRESULT (WINAPI *pfn_GetStdMEx)(IUnknown *, DWORD, IUnknown **);
    typedef HRESULT (WINAPI *pfn_SetREI)(void *);
    typedef HRESULT (WINAPI *pfn_RoGetMatchREI)(HRESULT, void **);
    typedef HRESULT (WINAPI *pfn_RoCapErr)(HRESULT);
    typedef HRESULT (WINAPI *pfn_RoInspStack)(UINT_PTR, USHORT, void *, void *, UINT32 *, UINT_PTR *);
    typedef HRESULT (WINAPI *pfn_RoInspThread)(UINT_PTR, USHORT, void *, void *, UINT_PTR *);
    typedef HRESULT (WINAPI *pfn_WinInspStr)(UINT_PTR, USHORT, void *, void *, UINT32 *, UINT_PTR *);
    typedef HRESULT (WINAPI *pfn_WinInspStr2)(uint64_t, USHORT, void *, void *, UINT32 *, uint64_t *);
    typedef HRESULT (WINAPI *pfn_RelFDs)(void *, FUNCDESC **);

    pfn_CreateIdH     pCreateIdH   = (pfn_CreateIdH)(void *)GetProcAddress(hcb, "InternalCreateIdentityHandler");
    pfn_CreateAggId   pCreateAggId = (pfn_CreateAggId)(void *)GetProcAddress(hcb, "InternalCreateCAggId");
    pfn_RegDisc       pRegDisc     = (pfn_RegDisc)(void *)GetProcAddress(hcb, "InternalCoRegisterDisconnectCallback");
    pfn_GetStdMEx     pGetStdMEx   = (pfn_GetStdMEx)(void *)GetProcAddress(hcb, "CoGetStdMarshalEx");
    pfn_SetREI        pSetREI      = (pfn_SetREI)(void *)GetProcAddress(hcb, "SetRestrictedErrorInfo");
    pfn_RoGetMatchREI pRoGetMatch  = (pfn_RoGetMatchREI)(void *)GetProcAddress(hcb, "RoGetMatchingRestrictedErrorInfo");
    pfn_RoCapErr      pRoCapErr    = (pfn_RoCapErr)(void *)GetProcAddress(hcb, "RoCaptureErrorContext");
    pfn_RoInspStack   pRoInspStack = (pfn_RoInspStack)(void *)GetProcAddress(hcb, "RoInspectCapturedStackBackTrace");
    pfn_RoInspThread  pRoInspThr   = (pfn_RoInspThread)(void *)GetProcAddress(hcb, "RoInspectThreadErrorInfo");
    pfn_WinInspStr    pWinInsp1    = (pfn_WinInspStr)(void *)GetProcAddress(hcb, "WindowsInspectString");
    pfn_WinInspStr2   pWinInsp2    = (pfn_WinInspStr2)(void *)GetProcAddress(hcb, "WindowsInspectString2");
    pfn_RelFDs        pRelFDs      = (pfn_RelFDs)(void *)GetProcAddress(hcb, "ReleaseFuncDescs");

    void *p1 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *p2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p1 && p2, "VirtualAlloc scratch pages");
    if (!p1 || !p2) return;
    DWORD old = 0;

    /* 4a: StdIdentityHandler::QueryInterface post-AppCall raw write + *piid re-read + rollback */
    if (pCreateIdH) {
        EvilOuterUnk outer = { &g_eou_vtbl, 1, p1, p2, 0 };
        IUnknown *inner = NULL;
        HRESULT hr = pCreateIdH((IUnknown *)&outer, 0, NULL, 0, &kIID_IUnknown, (void **)&inner);
        CHECK(hr == S_OK && inner != NULL, "InternalCreateIdentityHandler hr=0x%lx", (unsigned long)hr);
        if (inner) {
            VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
            VirtualProtect(p2, 4096, PAGE_READWRITE, &old);
            memcpy(p2, &kIID_IMarshal, sizeof(GUID));
            LONG refs_before = outer.refs;
            outer.armed = 1;
            hr = IUnknown_QueryInterface(inner, (const GUID *)p2, (void **)p1);
            CHECK(hr == E_POINTER, "StdIdentityHandler::QI post-AppCall unmap hr=0x%lx", (unsigned long)hr);
            CHECK(outer.refs == refs_before, "StdIdentityHandler::QI leaked outer ref (%ld != %ld)", (long)outer.refs, (long)refs_before);
            IUnknown_Release(inner);
        }
    }

    /* 4b: AggIdHandler::QueryInterface post-AppCall raw write + *piid re-read + rollback */
    if (pCreateAggId) {
        EvilOuterUnk outer = { &g_eou_vtbl, 1, p1, p2, 0 };
        IUnknown *inner = NULL;
        HRESULT hr = pCreateAggId(&kIID_IUnknown, 0, (IUnknown *)&outer, &kIID_IUnknown, (void **)&inner);
        CHECK(hr == S_OK && inner != NULL, "InternalCreateCAggId hr=0x%lx", (unsigned long)hr);
        if (inner) {
            VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
            VirtualProtect(p2, 4096, PAGE_READWRITE, &old);
            memcpy(p2, &kIID_IMarshal, sizeof(GUID));
            LONG refs_before = outer.refs;
            outer.armed = 1;
            hr = IUnknown_QueryInterface(inner, (const GUID *)p2, (void **)p1);
            CHECK(hr == E_POINTER, "AggIdHandler::QI post-AppCall unmap hr=0x%lx", (unsigned long)hr);
            CHECK(outer.refs == refs_before, "AggIdHandler::QI leaked outer ref (%ld != %ld)", (long)outer.refs, (long)refs_before);
            IUnknown_Release(inner);
        }
    }

    /* 4c: InternalCoRegisterDisconnectCallback post-AppCall *ppvCookie + rollback */
    if (pRegDisc) {
        VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
        EvilOuterUnk cb_unk = { &g_eou_vtbl, 1, p1, NULL, 1 };
        HRESULT hr = pRegDisc(&kIID_IUnknown, 0, (IUnknown *)&cb_unk, (void *)dummy_disconnect_cb, NULL, (void **)p1);
        CHECK(hr == E_POINTER, "InternalCoRegisterDisconnectCallback post-AppCall unmap hr=0x%lx", (unsigned long)hr);
        CHECK(cb_unk.refs == 1, "InternalCoRegisterDisconnectCallback leaked ref (%ld)", (long)cb_unk.refs);
    }

    /* 4d: AggStdMarshalInner::QueryInterface post-AppCall *out + rollback */
    if (pGetStdMEx) {
        EvilOuterUnk outer = { &g_eou_vtbl, 1, p1, NULL, 0 };
        IUnknown *inner = NULL;
        HRESULT hr = pGetStdMEx((IUnknown *)&outer, 1 /* SMEXF_SERVER */, &inner);
        CHECK(hr == S_OK && inner != NULL, "CoGetStdMarshalEx hr=0x%lx", (unsigned long)hr);
        if (inner) {
            VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
            LONG refs_before = outer.refs;
            outer.armed = 1;
            hr = IUnknown_QueryInterface(inner, &kIID_IMarshal, (void **)p1);
            CHECK(hr == E_POINTER, "AggStdMarshalInner::QI post-AppCall unmap hr=0x%lx", (unsigned long)hr);
            CHECK(outer.refs == refs_before, "AggStdMarshalInner::QI leaked outer ref (%ld != %ld)", (long)outer.refs, (long)refs_before);
            IUnknown_Release(inner);
        }
    }

    /* 4e: RoGetMatchingRestrictedErrorInfo post-AppCall *ppRestrictedErrorInfo + ref rollback */
    if (pSetREI && pRoGetMatch) {
        VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
        EvilRei rei = { &g_erei_vtbl, 1, E_ABORT, p1, 1 };
        HRESULT hr = pSetREI(&rei);
        CHECK(hr == S_OK, "SetRestrictedErrorInfo hr=0x%lx", (unsigned long)hr);
        hr = pRoGetMatch(E_ABORT, (void **)p1);
        CHECK(hr == E_POINTER, "RoGetMatchingRestrictedErrorInfo post-AppCall unmap hr=0x%lx", (unsigned long)hr);
        pSetREI(NULL);
        CHECK(rei.refs == 1, "RoGetMatchingRestrictedErrorInfo leaked ref (%ld)", (long)rei.refs);
    }

    const USHORT mach = (sizeof(void *) == 8) ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;

    /* 4f: RoInspectCapturedStackBackTrace post-AppCall writes */
    if (pRoInspStack) {
        VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
        VirtualProtect(p2, 4096, PAGE_READWRITE, &old);
        struct inspect_ctx ic = { 0, 0, p1, 0, 0 };
        HRESULT hr = pRoInspStack(0x1000, mach, (void *)inspect_cb1, &ic, (UINT32 *)p1, (UINT_PTR *)p2);
        CHECK(hr == E_INVALIDARG, "RoInspectCapturedStackBackTrace #1 hr=0x%lx", (unsigned long)hr);

        VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
        VirtualProtect(p2, 4096, PAGE_READWRITE, &old);
        *(UINT32 *)p1 = 99;
        struct inspect_ctx ic2 = { 0, 0, p2, 0, 0 };
        hr = pRoInspStack(0x1000, mach, (void *)inspect_cb1, &ic2, (UINT32 *)p1, (UINT_PTR *)p2);
        CHECK(hr == E_INVALIDARG && *(UINT32 *)p1 == 0, "RoInspectCapturedStackBackTrace #2 hr=0x%lx cnt=%u", (unsigned long)hr, *(UINT32 *)p1);
    }

    /* 4g: RoInspectThreadErrorInfo post-AppCall write */
    if (pRoCapErr && pRoInspThr) {
        pRoCapErr(E_FAIL);
        VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
        struct inspect_ctx ic = { 1, 0, p1, 0, 0 };
        UINT_PTR teb = (UINT_PTR)NtCurrentTeb();
        HRESULT hr = pRoInspThr(teb, mach, (void *)inspect_cb1, &ic, (UINT_PTR *)p1);
        CHECK(hr == E_INVALIDARG, "RoInspectThreadErrorInfo post-AppCall unmap hr=0x%lx", (unsigned long)hr);
    }

    /* 4h: WindowsInspectString & WindowsInspectString2 post-AppCall writes */
    if (pWinInsp1) {
        VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
        VirtualProtect(p2, 4096, PAGE_READWRITE, &old);
        struct inspect_ctx ic = { 2, 0, p2, 5, 0x12340000u };
        HRESULT hr = pWinInsp1(0x1000, mach, (void *)inspect_cb1, &ic, (UINT32 *)p1, (UINT_PTR *)p2);
        CHECK(hr == E_INVALIDARG && *(UINT32 *)p1 == 0, "WindowsInspectString post-AppCall unmap hr=0x%lx len=%u", (unsigned long)hr, *(UINT32 *)p1);
    }
    if (pWinInsp2) {
        VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
        VirtualProtect(p2, 4096, PAGE_READWRITE, &old);
        struct inspect_ctx ic = { 2, 0, p2, 7, 0x12340000u };
        HRESULT hr = pWinInsp2(0x1000, mach, (void *)inspect_cb2, &ic, (UINT32 *)p1, (uint64_t *)p2);
        CHECK(hr == E_INVALIDARG && *(UINT32 *)p1 == 0, "WindowsInspectString2 post-AppCall unmap hr=0x%lx len=%u", (unsigned long)hr, *(UINT32 *)p1);
    }

    /* 4i: ReleaseFuncDescs post-AppCall read of ppFuncDescs[i] */
    if (pRelFDs) {
        VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
        FUNCDESC **arr = (FUNCDESC **)p1;
        arr[0] = (FUNCDESC *)(uintptr_t)0x1111;
        arr[1] = (FUNCDESC *)(uintptr_t)0x2222;
        EvilTypeInfoVtbl vtbl;
        for (int i = 0; i < 22; i++) vtbl.slots[i] = (void *)eti_stub;
        vtbl.slots[1] = (void *)eti_addref;
        vtbl.slots[2] = (void *)eti_release;
        vtbl.slots[3] = (void *)eti_get_ta;
        vtbl.slots[19] = (void *)eti_rel_ta;
        vtbl.slots[20] = (void *)eti_rel_fd;
        EvilTypeInfo eti;
        memset(&eti, 0, sizeof(eti));
        eti.vt = &vtbl;
        eti.refs = 1;
        eti.protect_page = p1;
        eti.ta.cFuncs = 2;
        HRESULT hr = pRelFDs(&eti, arr);
        CHECK(hr == E_INVALIDARG && eti.rel_calls == 1, "ReleaseFuncDescs post-AppCall unmap hr=0x%lx calls=%d", (unsigned long)hr, eti.rel_calls);
    }

    VirtualFree(p1, 0, MEM_RELEASE);
    VirtualFree(p2, 0, MEM_RELEASE);
}

/* ================================================================ 5. SIB-H16IO-22: explorer.cpp */

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, DWORD, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, WCHAR **, UINT, DWORD, LONG *);
    HRESULT (WINAPI *Invoke)(void *, LONG, const GUID *, DWORD, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *Item)(void *, VARIANT, void **);
    HRESULT (WINAPI *_NewEnum)(void *, void **);
    HRESULT (WINAPI *Register)(void *, void *, LONG, int, LONG *);
    HRESULT (WINAPI *RegisterPending)(void *, LONG, VARIANT *, VARIANT *, int, LONG *);
    HRESULT (WINAPI *Revoke)(void *, LONG);
    HRESULT (WINAPI *OnNavigate)(void *, LONG, VARIANT *);
    HRESULT (WINAPI *OnActivated)(void *, LONG, short);
    HRESULT (WINAPI *FindWindowSW)(void *, VARIANT *, VARIANT *, int, LONG *, int, void **);
} IShellWindowsVtbl_;
typedef struct { const IShellWindowsVtbl_ *vt; } IShellWindows_;

typedef struct {
    const void *vt;
    LONG refs;
} MockSwDisp;
static HRESULT WINAPI msd_qi(void *s, const GUID *r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (memcmp(r, &kIID_IUnknown, 16) == 0 || memcmp(r, &kIID_IDispatch, 16) == 0) {
        InterlockedIncrement(&((MockSwDisp *)s)->refs);
        *o = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msd_addref(void *s)  { return (ULONG)InterlockedIncrement(&((MockSwDisp *)s)->refs); }
static ULONG WINAPI msd_release(void *s) { return (ULONG)InterlockedDecrement(&((MockSwDisp *)s)->refs); }
static HRESULT WINAPI msd_gtic(void *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI msd_gti(void *s, UINT i, DWORD l, void **t) { (void)s; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msd_gid(void *s, const GUID *r, WCHAR **nm, UINT c, DWORD l, LONG *id) { (void)s; (void)r; (void)nm; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI msd_inv(void *s, LONG d, const GUID *r, DWORD l, WORD f, void *p, VARIANT *res, void *e, UINT *a) { (void)s; (void)d; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)a; return DISP_E_MEMBERNOTFOUND; }
static const struct {
    void *qi, *ar, *rel, *gtic, *gti, *gid, *inv;
} g_msd_vtbl = { (void *)msd_qi, (void *)msd_addref, (void *)msd_release, (void *)msd_gtic, (void *)msd_gti, (void *)msd_gid, (void *)msd_inv };

static void test_sib_h16io22_explorer(void)
{
    IShellWindows_ *sw = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ShellWin, NULL, CLSCTX_LOCAL_SERVER, &kIID_IShellWin, (void **)&sw);
    CHECK(hr == S_OK && sw != NULL, "CoCreateInstance(ShellWindows) hr=0x%lx", (unsigned long)hr);
    if (!sw) return;

    MockSwDisp d1 = { &g_msd_vtbl, 1 };
    MockSwDisp d2 = { &g_msd_vtbl, 1 };
    LONG c1 = 0, c2 = 0;
    hr = sw->vt->Register(sw, &d1, 0x2001, 0, &c1);
    CHECK(hr == S_OK && c1 > 0, "ShellWindows::Register #1 hr=0x%lx", (unsigned long)hr);
    hr = sw->vt->Register(sw, &d2, 0x2002, 0, &c2);
    CHECK(hr == S_OK && c2 > 0, "ShellWindows::Register #2 hr=0x%lx", (unsigned long)hr);

    VARIANT idx;
    VariantInit(&idx);
    idx.vt = VT_I4;
    idx.lVal = 0;
    IUnknown *got = NULL;
    hr = sw->vt->Item(sw, idx, (void **)&got);
    CHECK(hr == S_OK && got != NULL, "ShellWindows::Item(0) hr=0x%lx", (unsigned long)hr);
    if (got) IUnknown_Release(got);

    IUnknown *enum_unk = NULL;
    hr = sw->vt->_NewEnum(sw, (void **)&enum_unk);
    CHECK(hr == S_OK && enum_unk != NULL, "ShellWindows::_NewEnum hr=0x%lx", (unsigned long)hr);
    if (enum_unk) {
        IEnumVARIANT *ev = NULL;
        hr = IUnknown_QueryInterface(enum_unk, &kIID_IEnumVAR, (void **)&ev);
        CHECK(hr == S_OK && ev != NULL, "QI IEnumVARIANT hr=0x%lx", (unsigned long)hr);
        if (ev) {
            VARIANT vars[2];
            VariantInit(&vars[0]);
            VariantInit(&vars[1]);
            ULONG fetched = 0;
            hr = IEnumVARIANT_Next(ev, 2, vars, &fetched);
            CHECK(hr == S_OK && fetched == 2 && vars[0].vt == VT_DISPATCH && vars[1].vt == VT_DISPATCH,
                  "ShellWindowsEnum::Next hr=0x%lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
            VariantClear(&vars[0]);
            VariantClear(&vars[1]);
            IEnumVARIANT_Release(ev);
        }
        IUnknown_Release(enum_unk);
    }

    if (c1 > 0) CHECK(sw->vt->Revoke(sw, c1) == S_OK, "ShellWindows::Revoke #1");
    if (c2 > 0) CHECK(sw->vt->Revoke(sw, c2) == S_OK, "ShellWindows::Revoke #2");
    sw->vt->Release(sw);
}

/* ================================================================ 6. SIB-H16IO-28: mapi32.cpp */

typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union {
        LONG l;
        LONGLONG li;
        struct { ULONG cb; BYTE *lpb; } bin;
    } Value;
} SPropValue_T;

typedef SCODE (WINAPI *pfn_MAPIAllocateBuffer)(ULONG, LPVOID *);
typedef ULONG (WINAPI *pfn_MAPIFreeBuffer)(LPVOID);
typedef SCODE (WINAPI *pfn_ScDupPropset)(INT, SPropValue_T *, pfn_MAPIAllocateBuffer, SPropValue_T **);

static pfn_MAPIAllocateBuffer g_real_mapi_alloc = NULL;
static void *g_mapi_protect_page = NULL;
static LPVOID g_mapi_last_dst = NULL;

static SCODE WINAPI evil_mapi_alloc(ULONG cb, LPVOID *lppBuf)
{
    SCODE sc = g_real_mapi_alloc(cb, lppBuf);
    g_mapi_last_dst = *lppBuf;
    if (g_mapi_protect_page) {
        DWORD old = 0;
        VirtualProtect(g_mapi_protect_page, 4096, PAGE_NOACCESS, &old);
    }
    return sc;
}

static void test_sib_h16io28_mapi(void)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    CHECK(hm != NULL, "LoadLibrary mapi32.dll");
    if (!hm) return;

    g_real_mapi_alloc = (pfn_MAPIAllocateBuffer)(void *)GetProcAddress(hm, "MAPIAllocateBuffer");
    pfn_MAPIFreeBuffer pFree = (pfn_MAPIFreeBuffer)(void *)GetProcAddress(hm, "MAPIFreeBuffer");
    pfn_ScDupPropset pDup = (pfn_ScDupPropset)(void *)GetProcAddress(hm, "ScDupPropset@16");
    if (!pDup) pDup = (pfn_ScDupPropset)(void *)GetProcAddress(hm, "ScDupPropset");
    CHECK(g_real_mapi_alloc && pFree && pDup, "mapi32 exports missing");
    if (!g_real_mapi_alloc || !pFree || !pDup) return;

    SPropValue_T prop;
    memset(&prop, 0, sizeof(prop));
    prop.ulPropTag = 0x00010003u; /* PT_LONG */
    prop.Value.l = 0x12345678;

    /* Normal path */
    SPropValue_T *dup = NULL;
    SCODE sc = pDup(1, &prop, g_real_mapi_alloc, &dup);
    CHECK(sc == S_OK && dup != NULL && dup[0].Value.l == 0x12345678, "ScDupPropset normal sc=0x%lx", (unsigned long)sc);
    if (dup) CHECK(pFree(dup) == S_OK, "MAPIFreeBuffer(dup)");

    /* Post-AppCall unmap of lppNewProps + rollback free of dst */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc mapi page");
    if (page) {
        g_mapi_protect_page = page;
        g_mapi_last_dst = NULL;
        sc = pDup(1, &prop, evil_mapi_alloc, (SPropValue_T **)page);
        CHECK(sc == (SCODE)0x80070057u /* MAPI_E_INVALID_PARAMETER */, "ScDupPropset post-AppCall unmap sc=0x%lx", (unsigned long)sc);
        CHECK(g_mapi_last_dst != NULL, "evil_mapi_alloc did not allocate");
        if (g_mapi_last_dst) {
            /* If ScDupPropset properly freed dst on poke failure, freeing it again returns MAPI_E_INVALID_PARAMETER */
            ULONG fr = pFree(g_mapi_last_dst);
            CHECK(fr == 0x80070057u, "ScDupPropset leaked dst on poke failure (MAPIFreeBuffer=0x%lx)", (unsigned long)fr);
        }
        g_mapi_protect_page = NULL;
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_sib_h16p4_winspool();
    test_sib_h16p8_odbc();
    test_sib_h16p9_controls();
    test_sib_h16io18_combase();
    test_sib_h16io22_explorer();
    test_sib_h16io28_mapi();

    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_P128_POSTIO_1440 OK (%ld passed)\n", (long)g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_P128_POSTIO_1440 FAILED (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
    return 1;
}

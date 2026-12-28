/* Bug Hunt 29 regression tests:
 *  - H29-WGUI-05 #1: ComboBoxEx CBEN_ENDEDITW/A SEH unwind (no stack std::u16string leak)
 *  - H29-WGUI-06: DirectWrite CreateTextLayout / CreateGdiCompatibleTextLayout unreadable s/t,
 *                 all 3 Factory::CreateGlyphRunAnalysis overloads with RO/NOACCESS/NULL a
 *  - H29-WGUI-07: Removed artificial caps in GetDesktopID (>256 desktops), LockWindowStation (>256 winstas),
 *                 cross-process WM_DDE_EXECUTE (>256 concurrent in-flight commands),
 *                 IDirect3DRMMeshBuilder3::AddFacesIndexed (>0x100000 indices + probing + sanity)
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <commctrl.h>
#include <dde.h>
#include <dwrite_3.h>
#include <d3drm.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define H29_SEH_CODE 0xE0002940u

/* Dual-arch SEH helper without compiler __try/__except */
struct seh_node {
    volatile DWORD code;
};
#ifdef __x86_64__
int h29_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h29_seh_land[];
__asm__(
    ".text\n.globl h29_seh_call\n.def h29_seh_call; .scl 2; .type 32; .endef\n.seh_proc h29_seh_call\nh29_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h29_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h29_seh_land\nh29_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h29_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (r->ExceptionCode != H29_SEH_CODE) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, h29_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h29_frame { struct h29_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl h29_seh_handler(
    EXCEPTION_RECORD *r, struct h29_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (r->ExceptionCode != H29_SEH_CODE) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h29_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct h29_frame f;
    f.prev = (struct h29_frame *)__readfsdword(0);
    f.handler = h29_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ============================================================================
 * 1. DirectWrite CreateTextLayout / CreateGdiCompatibleTextLayout &
 *    all 3 Factory::CreateGlyphRunAnalysis overloads (H29-WGUI-06)
 * ============================================================================ */
static void test_dwrite_probes(BYTE *ro_page, BYTE *na_page)
{
    IDWriteFactory3 *f3 = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&f3);
    CHECK(hr == S_OK && f3 != NULL, "DWriteCreateFactory3 hr=0x%lx", (unsigned long)hr);
    if (!f3) return;

    IDWriteFactory *f1 = NULL;
    IDWriteFactory2 *f2 = NULL;
    CHECK(IDWriteFactory3_QueryInterface(f3, &IID_IDWriteFactory, (void **)&f1) == S_OK && f1, "QI IDWriteFactory");
    CHECK(IDWriteFactory3_QueryInterface(f3, &IID_IDWriteFactory2, (void **)&f2) == S_OK && f2, "QI IDWriteFactory2");

    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(f1, L"Arial", NULL, DWRITE_FONT_WEIGHT_REGULAR,
                                         DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                         16.0f, L"en-us", &fmt);
    CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat hr=0x%lx", (unsigned long)hr);

    if (fmt) {
        IDWriteTextLayout *lay = (IDWriteTextLayout *)(ULONG_PTR)0xdeadbeef;
        /* Unreadable s */
        hr = IDWriteFactory_CreateTextLayout(f1, (const WCHAR *)na_page, 8, fmt, 100.0f, 100.0f, &lay);
        CHECK(hr == E_INVALIDARG && lay == NULL, "CreateTextLayout(noaccess s) hr=0x%lx lay=%p", (unsigned long)hr, (void *)lay);

        /* Partially unreadable s crossing RO -> NOACCESS boundary */
        lay = (IDWriteTextLayout *)(ULONG_PTR)0xdeadbeef;
        hr = IDWriteFactory_CreateTextLayout(f1, (const WCHAR *)(ro_page + 4094), 4, fmt, 100.0f, 100.0f, &lay);
        CHECK(hr == E_INVALIDARG && lay == NULL, "CreateTextLayout(straddle s) hr=0x%lx", (unsigned long)hr);

        /* Overflowing / huge len * sizeof(WCHAR) */
        lay = (IDWriteTextLayout *)(ULONG_PTR)0xdeadbeef;
        hr = IDWriteFactory_CreateTextLayout(f1, L"hi", 0xFFFFFFFFu, fmt, 100.0f, 100.0f, &lay);
        CHECK((hr == E_INVALIDARG || hr == E_OUTOFMEMORY) && lay == NULL,
              "CreateTextLayout(overflow len) hr=0x%lx", (unsigned long)hr);

        /* Valid CreateTextLayout */
        lay = NULL;
        hr = IDWriteFactory_CreateTextLayout(f1, L"Hello", 5, fmt, 100.0f, 100.0f, &lay);
        CHECK(hr == S_OK && lay != NULL, "CreateTextLayout(valid) hr=0x%lx", (unsigned long)hr);
        if (lay) IDWriteTextLayout_Release(lay);

        /* CreateGdiCompatibleTextLayout unreadable s and unreadable / straddling t */
        lay = (IDWriteTextLayout *)(ULONG_PTR)0xdeadbeef;
        hr = IDWriteFactory_CreateGdiCompatibleTextLayout(f1, (const WCHAR *)na_page, 4, fmt, 100.0f, 100.0f, 1.0f, NULL, FALSE, &lay);
        CHECK(hr == E_INVALIDARG && lay == NULL, "CreateGdiCompatibleTextLayout(noaccess s) hr=0x%lx", (unsigned long)hr);

        lay = (IDWriteTextLayout *)(ULONG_PTR)0xdeadbeef;
        hr = IDWriteFactory_CreateGdiCompatibleTextLayout(f1, L"Hello", 5, fmt, 100.0f, 100.0f, 1.0f,
                                                          (const DWRITE_MATRIX *)na_page, FALSE, &lay);
        CHECK(hr == E_INVALIDARG && lay == NULL, "CreateGdiCompatibleTextLayout(noaccess t) hr=0x%lx", (unsigned long)hr);

        lay = (IDWriteTextLayout *)(ULONG_PTR)0xdeadbeef;
        hr = IDWriteFactory_CreateGdiCompatibleTextLayout(f1, L"Hello", 5, fmt, 100.0f, 100.0f, 1.0f,
                                                          (const DWRITE_MATRIX *)(ro_page + 4092), FALSE, &lay);
        CHECK(hr == E_INVALIDARG && lay == NULL, "CreateGdiCompatibleTextLayout(straddle t) hr=0x%lx", (unsigned long)hr);

        DWRITE_MATRIX id_m = { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
        lay = NULL;
        hr = IDWriteFactory_CreateGdiCompatibleTextLayout(f1, L"Hello", 5, fmt, 100.0f, 100.0f, 1.0f, &id_m, TRUE, &lay);
        CHECK(hr == S_OK && lay != NULL, "CreateGdiCompatibleTextLayout(valid) hr=0x%lx", (unsigned long)hr);
        if (lay) IDWriteTextLayout_Release(lay);

        IDWriteTextFormat_Release(fmt);
    }

    /* Obtain a real IDWriteFontFace for CreateGlyphRunAnalysis */
    IDWriteFontCollection *coll = NULL;
    IDWriteFontFace *face = NULL;
    if (IDWriteFactory_GetSystemFontCollection(f1, &coll, FALSE) == S_OK && coll) {
        UINT32 cnt = IDWriteFontCollection_GetFontFamilyCount(coll);
        if (cnt > 0) {
            IDWriteFontFamily *fam = NULL;
            if (IDWriteFontCollection_GetFontFamily(coll, 0, &fam) == S_OK && fam) {
                IDWriteFont *fnt = NULL;
                if (IDWriteFontFamily_GetFont(fam, 0, &fnt) == S_OK && fnt) {
                    IDWriteFont_CreateFontFace(fnt, &face);
                    IDWriteFont_Release(fnt);
                }
                IDWriteFontFamily_Release(fam);
            }
        }
        IDWriteFontCollection_Release(coll);
    }
    CHECK(face != NULL, "got system IDWriteFontFace");

    if (face) {
        UINT16 gid = 0;
        UINT32 cp = 'A';
        IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &gid);
        DWRITE_GLYPH_RUN run;
        memset(&run, 0, sizeof run);
        run.fontFace = face;
        run.fontEmSize = 16.0f;
        run.glyphCount = 1;
        run.glyphIndices = &gid;

        IDWriteGlyphRunAnalysis **ro_out = (IDWriteGlyphRunAnalysis **)ro_page;
        IDWriteGlyphRunAnalysis **na_out = (IDWriteGlyphRunAnalysis **)na_page;
        IDWriteGlyphRunAnalysis **st_out = (IDWriteGlyphRunAnalysis **)(ro_page + 4094);
        IDWriteGlyphRunAnalysis *ga = NULL;

        /* Overload 1: IDWriteFactory::CreateGlyphRunAnalysis */
        CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f1, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                    DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, NULL) == E_INVALIDARG,
              "Factory1 CreateGlyphRunAnalysis(NULL)");
        CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f1, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                    DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, ro_out) == E_INVALIDARG,
              "Factory1 CreateGlyphRunAnalysis(RO)");
        CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f1, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                    DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, na_out) == E_INVALIDARG,
              "Factory1 CreateGlyphRunAnalysis(NOACCESS)");
        CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f1, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                    DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, st_out) == E_INVALIDARG,
              "Factory1 CreateGlyphRunAnalysis(straddle)");
        ga = NULL;
        CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f1, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                    DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, &ga) == S_OK && ga != NULL,
              "Factory1 CreateGlyphRunAnalysis(valid)");
        if (ga) IDWriteGlyphRunAnalysis_Release(ga);

        /* Overload 2: IDWriteFactory2::CreateGlyphRunAnalysis */
        if (f2) {
            CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f2, &run, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                         DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                         DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, NULL) == E_INVALIDARG,
                  "Factory2 CreateGlyphRunAnalysis(NULL)");
            CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f2, &run, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                         DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                         DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, ro_out) == E_INVALIDARG,
                  "Factory2 CreateGlyphRunAnalysis(RO)");
            CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f2, &run, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                         DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                         DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, na_out) == E_INVALIDARG,
                  "Factory2 CreateGlyphRunAnalysis(NOACCESS)");
            CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f2, &run, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                         DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                         DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, st_out) == E_INVALIDARG,
                  "Factory2 CreateGlyphRunAnalysis(straddle)");
            ga = NULL;
            CHECK(IDWriteFactory2_CreateGlyphRunAnalysis(f2, &run, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                         DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                         DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, &ga) == S_OK && ga != NULL,
                  "Factory2 CreateGlyphRunAnalysis(valid)");
            if (ga) IDWriteGlyphRunAnalysis_Release(ga);
        }

        /* Overload 3: IDWriteFactory3::CreateGlyphRunAnalysis */
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &run, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                                                     DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                     DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, NULL) == E_INVALIDARG,
              "Factory3 CreateGlyphRunAnalysis(NULL)");
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &run, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                                                     DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                     DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, ro_out) == E_INVALIDARG,
              "Factory3 CreateGlyphRunAnalysis(RO)");
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &run, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                                                     DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                     DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, na_out) == E_INVALIDARG,
              "Factory3 CreateGlyphRunAnalysis(NOACCESS)");
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &run, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                                                     DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                     DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, st_out) == E_INVALIDARG,
              "Factory3 CreateGlyphRunAnalysis(straddle)");
        ga = NULL;
        CHECK(IDWriteFactory3_CreateGlyphRunAnalysis(f3, &run, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                                                     DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT,
                                                     DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, &ga) == S_OK && ga != NULL,
              "Factory3 CreateGlyphRunAnalysis(valid)");
        if (ga) IDWriteGlyphRunAnalysis_Release(ga);

        IDWriteFontFace_Release(face);
    }

    if (f2) IDWriteFactory2_Release(f2);
    if (f1) IDWriteFactory_Release(f1);
    IDWriteFactory3_Release(f3);
}

/* ============================================================================
 * 2. ComboBoxEx CBEN_ENDEDITW / CBEN_ENDEDITA SEH unwind (H29-WGUI-05 #1)
 * ============================================================================ */
static int g_cbe_throw = 0;
static int g_cbe_w_hits = 0;
static int g_cbe_a_hits = 0;
static WCHAR g_cbe_last_w[260];
static char g_cbe_last_a[260];

static LRESULT CALLBACK cbe_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && lp) {
        const NMHDR *hdr = (const NMHDR *)lp;
        if (hdr->code == CBEN_ENDEDITW) {
            const NMCBEENDEDITW *nm = (const NMCBEENDEDITW *)lp;
            g_cbe_w_hits++;
            lstrcpynW(g_cbe_last_w, nm->szText, 260);
            if (g_cbe_throw) RaiseException(H29_SEH_CODE, 0, 0, NULL);
            return 0;
        }
        if (hdr->code == CBEN_ENDEDITA) {
            const NMCBEENDEDITA *nm = (const NMCBEENDEDITA *)lp;
            g_cbe_a_hits++;
            lstrcpynA(g_cbe_last_a, nm->szText, 260);
            if (g_cbe_throw) RaiseException(H29_SEH_CODE, 0, 0, NULL);
            return 0;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

struct cbe_closeup_ctx {
    HWND cbe;
    HWND combo;
};

static void send_cbe_closeup(void *p)
{
    struct cbe_closeup_ctx *c = (struct cbe_closeup_ctx *)p;
    SendMessageW(c->cbe, WM_COMMAND, MAKEWPARAM(0, CBN_CLOSEUP), (LPARAM)c->combo);
}

static void test_comboex_endedit_seh(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_USEREX_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = cbe_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H29CbeParentCls";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"H29CbeParentCls", L"", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "ComboBoxEx parent window");
    if (!par) return;

    HWND cbe = CreateWindowExW(0, WC_COMBOBOXEXW, L"", WS_CHILD | CBS_DROPDOWN,
                               0, 0, 200, 120, par, (HMENU)(UINT_PTR)101, wc.hInstance, NULL);
    CHECK(cbe != NULL, "ComboBoxEx32 create");
    if (cbe) {
        HWND combo = (HWND)SendMessageW(cbe, CBEM_GETCOMBOCONTROL, 0, 0);
        CHECK(combo != NULL, "CBEM_GETCOMBOCONTROL");
        static const WCHAR kLongItem[] =
            L"ComboBoxEx_Long_Heap_String_Beyond_SSO_Threshold_For_SEH_Unwind_Test_1234567890";
        COMBOBOXEXITEMW item;
        memset(&item, 0, sizeof item);
        item.mask = CBEIF_TEXT;
        item.iItem = 0;
        item.pszText = (LPWSTR)kLongItem;
        CHECK(SendMessageW(cbe, CBEM_INSERTITEMW, 0, (LPARAM)&item) == 0, "CBEM_INSERTITEMW");
        SendMessageW(cbe, CB_SETCURSEL, 0, 0);

        struct cbe_closeup_ctx ctx = { cbe, combo };
        struct seh_node sn = { 0 };

        /* Unicode CBEN_ENDEDITW SEH unwind + clean recovery */
        SendMessageW(cbe, CCM_SETUNICODEFORMAT, TRUE, 0);
        g_cbe_throw = 1;
        g_cbe_w_hits = 0;
        CHECK(h29_seh_call(send_cbe_closeup, &ctx, &sn) == 1 && sn.code == H29_SEH_CODE,
              "CBEN_ENDEDITW SEH caught");
        g_cbe_throw = 0;
        g_cbe_last_w[0] = 0;
        SendMessageW(cbe, WM_COMMAND, MAKEWPARAM(0, CBN_CLOSEUP), (LPARAM)combo);
        CHECK(g_cbe_w_hits == 2 && wcscmp(g_cbe_last_w, kLongItem) == 0,
              "CBEN_ENDEDITW recovery text matches (hits=%d)", g_cbe_w_hits);

        /* ANSI CBEN_ENDEDITA SEH unwind + clean recovery */
        SendMessageW(cbe, CCM_SETUNICODEFORMAT, FALSE, 0);
        g_cbe_throw = 1;
        g_cbe_a_hits = 0;
        sn.code = 0;
        CHECK(h29_seh_call(send_cbe_closeup, &ctx, &sn) == 1 && sn.code == H29_SEH_CODE,
              "CBEN_ENDEDITA SEH caught");
        g_cbe_throw = 0;
        g_cbe_last_a[0] = 0;
        SendMessageW(cbe, WM_COMMAND, MAKEWPARAM(0, CBN_CLOSEUP), (LPARAM)combo);
        CHECK(g_cbe_a_hits == 2 &&
              strcmp(g_cbe_last_a, "ComboBoxEx_Long_Heap_String_Beyond_SSO_Threshold_For_SEH_Unwind_Test_1234567890") == 0,
              "CBEN_ENDEDITA recovery text matches (hits=%d)", g_cbe_a_hits);

        DestroyWindow(cbe);
    }
    DestroyWindow(par);
}

/* ============================================================================
 * 3. GetDesktopID (>256 desktops) & LockWindowStation (>256 winstas) (H29-WGUI-07)
 * ============================================================================ */
static void test_desk_winsta_uncapped(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    typedef BOOL (WINAPI *pfn_GetDesktopID)(HDESK, ULONG_PTR *);
    typedef BOOL (WINAPI *pfn_LockWindowStation)(HWINSTA);
    typedef BOOL (WINAPI *pfn_UnlockWindowStation)(HWINSTA);
    typedef BOOL (WINAPI *pfn_GetWinStationInfo)(void *);
    pfn_GetDesktopID pGetDesktopID = (pfn_GetDesktopID)(void *)GetProcAddress(u32, "GetDesktopID");
    pfn_LockWindowStation pLockWS = (pfn_LockWindowStation)(void *)GetProcAddress(u32, "LockWindowStation");
    pfn_UnlockWindowStation pUnlockWS = (pfn_UnlockWindowStation)(void *)GetProcAddress(u32, "UnlockWindowStation");
    pfn_GetWinStationInfo pGetWSInfo = (pfn_GetWinStationInfo)(void *)GetProcAddress(u32, "GetWinStationInfo");
    CHECK(pGetDesktopID && pLockWS && pUnlockWS && pGetWSInfo, "resolved desktop/winsta exports");
    if (!pGetDesktopID || !pLockWS || !pUnlockWS || !pGetWSInfo) return;

    enum { N_DESK = 270, N_WS = 270 };

    /* 3a. >256 desktops with stable GetDesktopID (impersonate NT AUTHORITY\System for SeTcbPrivilege) */
    HANDLE sys_tok = NULL;
    BOOL logon_ok = LogonUserW(L"System", L"NT AUTHORITY", L"", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &sys_tok);
    CHECK(logon_ok && sys_tok != NULL, "LogonUserW(System) err=%lu", (unsigned long)GetLastError());
    if (logon_ok && sys_tok) {
        BOOL imp_ok = ImpersonateLoggedOnUser(sys_tok);
        CHECK(imp_ok, "ImpersonateLoggedOnUser err=%lu", (unsigned long)GetLastError());
        if (imp_ok) {
            HDESK desks[N_DESK];
            ULONG_PTR ids[N_DESK];
            memset(desks, 0, sizeof desks);
            memset(ids, 0, sizeof ids);
            int created = 0, stable_ok = 1;
            for (int i = 0; i < N_DESK; i++) {
                WCHAR name[64];
                swprintf(name, 64, L"H29_Desk_%d", i);
                desks[i] = CreateDesktopW(name, NULL, NULL, 0, GENERIC_ALL, NULL);
                if (!desks[i]) break;
                created++;
                if (!pGetDesktopID(desks[i], &ids[i]) || ids[i] == 0) {
                    stable_ok = 0;
                    break;
                }
            }
            CHECK(created == N_DESK, "created %d/%d desktops", created, N_DESK);
            if (created == N_DESK) {
                /* Re-query past the old 256 cap; every desktop must retain its exact ID */
                for (int i = 250; i < N_DESK; i++) {
                    ULONG_PTR id2 = 0;
                    if (!pGetDesktopID(desks[i], &id2) || id2 != ids[i]) {
                        stable_ok = 0;
                        CHECK(0, "GetDesktopID stability failed at %d: first=%Iu second=%Iu",
                              i, (size_t)ids[i], (size_t)id2);
                        break;
                    }
                }
                CHECK(stable_ok, "GetDesktopID stable past 256 desktops");
            }
            for (int i = 0; i < N_DESK; i++) {
                if (desks[i]) CloseDesktop(desks[i]);
            }
            RevertToSelf();
        }
        CloseHandle(sys_tok);
    }

    /* 3b. >256 locked WindowStations + erase on unlock */
    HWINSTA orig_ws = GetProcessWindowStation();
    HWINSTA winstas[N_WS];
    memset(winstas, 0, sizeof winstas);
    int ws_created = 0, lock_ok = 1;
    for (int i = 0; i < N_WS; i++) {
        WCHAR name[64];
        swprintf(name, 64, L"H29_WS_%d", i);
        winstas[i] = CreateWindowStationW(name, 0, WINSTA_ALL_ACCESS, NULL);
        if (!winstas[i]) break;
        ws_created++;
        if (!pLockWS(winstas[i])) { lock_ok = 0; break; }
    }
    CHECK(ws_created == N_WS && lock_ok, "created & locked %d/%d winstas", ws_created, N_WS);
    if (ws_created == N_WS && orig_ws) {
        /* Inspect window station #265 (well past old 256 cap) */
        CHECK(SetProcessWindowStation(winstas[265]), "SetProcessWindowStation(265)");
        DWORD flags = 0;
        CHECK(pGetWSInfo(&flags) && (flags & 2u) != 0,
              "GetWinStationInfo(ws[265]) must report WSF_LOCKED (flags=0x%lx)", (unsigned long)flags);
        CHECK(pUnlockWS(winstas[265]), "UnlockWindowStation(265)");
        flags = 0;
        CHECK(pGetWSInfo(&flags) && (flags & 2u) == 0,
              "GetWinStationInfo(ws[265]) cleared after unlock (flags=0x%lx)", (unsigned long)flags);
        CHECK(SetProcessWindowStation(orig_ws), "restore process winsta");
    }
    for (int i = 0; i < N_WS; i++) {
        if (winstas[i]) {
            if (i != 265) pUnlockWS(winstas[i]);
            CloseWindowStation(winstas[i]);
        }
    }
}

/* ============================================================================
 * 4. Cross-process WM_DDE_EXECUTE >256 concurrent in-flight entries (H29-WGUI-07)
 * ============================================================================ */
enum {
    DDE_BATCH = 280,
    MSG_DDE_CHILD_READY = WM_APP + 201,
    MSG_DDE_FLUSH_ACKS  = WM_APP + 202,
    MSG_DDE_CHILD_QUIT  = WM_APP + 203,
};

struct dde_pending_item {
    HWND client;
    LPARAM local_hg;
};

static struct dde_pending_item g_child_pending[DDE_BATCH + 16];
static int g_child_count = 0;

static LRESULT CALLBACK dde_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DDE_EXECUTE) {
        if (g_child_count < DDE_BATCH + 16) {
            g_child_pending[g_child_count].client = (HWND)wp;
            g_child_pending[g_child_count].local_hg = lp;
            g_child_count++;
        }
        return 0;
    }
    if (m == MSG_DDE_FLUSH_ACKS) {
        for (int i = 0; i < g_child_count; i++) {
            LPARAM ack_lp = PackDDElParam(WM_DDE_ACK, 0x8000u, (UINT_PTR)g_child_pending[i].local_hg);
            PostMessageW(g_child_pending[i].client, WM_DDE_ACK, (WPARAM)h, ack_lp);
        }
        g_child_count = 0;
        return 0;
    }
    if (m == MSG_DDE_CHILD_QUIT) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_dde_child(HWND parent)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = dde_child_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H29DdeChildCls";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"H29DdeChildCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    if (!h) return 2;
    PostMessageW(parent, MSG_DDE_CHILD_READY, (WPARAM)h, 0);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyWindow(h);
    return 0;
}

static HWND g_dde_child_hwnd = NULL;
static HGLOBAL g_dde_sent[DDE_BATCH];
static int g_dde_matched[DDE_BATCH];
static int g_dde_ack_count = 0;
static int g_dde_ack_mismatch = 0;

static LRESULT CALLBACK dde_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == MSG_DDE_CHILD_READY) {
        g_dde_child_hwnd = (HWND)wp;
        return 0;
    }
    if (m == WM_DDE_ACK) {
        UINT_PTR lo = 0, hi = 0;
        if (UnpackDDElParam(WM_DDE_ACK, lp, &lo, &hi)) {
            int found = 0;
            for (int i = 0; i < DDE_BATCH; i++) {
                if ((UINT_PTR)g_dde_sent[i] == hi) {
                    g_dde_matched[i]++;
                    found = 1;
                    break;
                }
            }
            if (!found) g_dde_ack_mismatch++;
            g_dde_ack_count++;
            FreeDDElParam(WM_DDE_ACK, lp);
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_dde_execute_uncapped(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = dde_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H29DdeParentCls";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"H29DdeParentCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "DDE parent hwnd");
    if (!par) return;

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    CHECK(GetModuleFileNameW(NULL, exe, MAX_PATH) > 0, "GetModuleFileNameW");
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" dde_child %Ix", exe, (size_t)(uintptr_t)par);

    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn dde_child");
    if (!pi.hProcess) { DestroyWindow(par); return; }

    DWORD t0 = GetTickCount();
    while (!g_dde_child_hwnd && GetTickCount() - t0 < 5000) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        if (!g_dde_child_hwnd) MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 50, QS_ALLINPUT);
    }
    CHECK(g_dde_child_hwnd != NULL, "dde_child ready");

    if (g_dde_child_hwnd) {
        memset(g_dde_sent, 0, sizeof g_dde_sent);
        memset(g_dde_matched, 0, sizeof g_dde_matched);
        g_dde_ack_count = 0;
        g_dde_ack_mismatch = 0;

        int posted = 0;
        for (int i = 0; i < DDE_BATCH; i++) {
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
            if (!hg) break;
            char *p = (char *)GlobalLock(hg);
            if (p) { snprintf(p, 16, "[cmd%d]", i); GlobalUnlock(hg); }
            g_dde_sent[i] = hg;
            if (!PostMessageW(g_dde_child_hwnd, WM_DDE_EXECUTE, (WPARAM)par, (LPARAM)hg)) break;
            posted++;
        }
        CHECK(posted == DDE_BATCH, "posted %d/%d WM_DDE_EXECUTE", posted, DDE_BATCH);

        /* Tell child to ACK all 280 queued WM_DDE_EXECUTE handles at once */
        PostMessageW(g_dde_child_hwnd, MSG_DDE_FLUSH_ACKS, 0, 0);

        t0 = GetTickCount();
        while (g_dde_ack_count < posted && GetTickCount() - t0 < 5000) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
            if (g_dde_ack_count < posted) MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 50, QS_ALLINPUT);
        }
        int all_exact = (g_dde_ack_count == DDE_BATCH && g_dde_ack_mismatch == 0);
        for (int i = 0; i < DDE_BATCH; i++) {
            if (g_dde_matched[i] != 1) { all_exact = 0; break; }
        }
        CHECK(all_exact, "WM_DDE_ACK restored all %d handles (got=%d mismatch=%d first_match=%d)",
              DDE_BATCH, g_dde_ack_count, g_dde_ack_mismatch, g_dde_matched[0]);

        for (int i = 0; i < DDE_BATCH; i++) {
            if (g_dde_sent[i]) GlobalFree(g_dde_sent[i]);
        }
        PostMessageW(g_dde_child_hwnd, MSG_DDE_CHILD_QUIT, 0, 0);
    }

    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    DestroyWindow(par);
}

/* ============================================================================
 * 5. IDirect3DRMMeshBuilder3::AddFacesIndexed (H29-WGUI-07)
 * ============================================================================ */
static const GUID kIID_IDirect3DRM3_local = { 0x4516ec83, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };

static void test_d3drm_add_faces_indexed(BYTE *na_page)
{
    HMODULE h = LoadLibraryW(L"d3drm.dll");
    CHECK(h != NULL, "LoadLibrary(d3drm.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_create)(IDirect3DRM **);
    fn_create pCreate = (fn_create)(void *)GetProcAddress(h, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate export");
    if (!pCreate) return;

    IDirect3DRM *rm1 = NULL;
    IDirect3DRM3 *rm3 = NULL;
    IDirect3DRMMeshBuilder3 *mb = NULL;
    CHECK(pCreate(&rm1) == S_OK && rm1 != NULL, "Direct3DRMCreate");
    if (rm1) {
        CHECK(IDirect3DRM_QueryInterface(rm1, &kIID_IDirect3DRM3_local, (void **)&rm3) == S_OK && rm3 != NULL, "QI IDirect3DRM3");
        if (rm3) {
            CHECK(IDirect3DRM3_CreateMeshBuilder(rm3, &mb) == D3DRM_OK && mb != NULL, "CreateMeshBuilder");
            if (mb) {
                IDirect3DRMMeshBuilder3_AddVertex(mb, 0.0f, 0.0f, 0.0f);
                IDirect3DRMMeshBuilder3_AddVertex(mb, 1.0f, 0.0f, 0.0f);
                IDirect3DRMMeshBuilder3_AddVertex(mb, 0.0f, 1.0f, 0.0f);

                DWORD first = 0, cnt = 5;
                DWORD small_idx[5] = { 3, 0, 1, 2, 0 };
                /* Bad pointer probes */
                CHECK(IDirect3DRMMeshBuilder3_AddFacesIndexed(mb, 0, NULL, &first, &cnt) == E_INVALIDARG,
                      "AddFacesIndexed(NULL indices)");
                CHECK(IDirect3DRMMeshBuilder3_AddFacesIndexed(mb, 0, (DWORD *)na_page, &first, &cnt) == E_INVALIDARG,
                      "AddFacesIndexed(NOACCESS indices)");
                CHECK(IDirect3DRMMeshBuilder3_AddFacesIndexed(mb, 0, small_idx, (DWORD *)na_page, &cnt) == E_INVALIDARG,
                      "AddFacesIndexed(NOACCESS idx_first)");
                CHECK(IDirect3DRMMeshBuilder3_AddFacesIndexed(mb, 0, small_idx, &first, (DWORD *)na_page) == E_INVALIDARG,
                      "AddFacesIndexed(NOACCESS cnt)");

                /* Overflow count */
                DWORD ovf_cnt = 0x40000001u;
                CHECK(IDirect3DRMMeshBuilder3_AddFacesIndexed(mb, 0, small_idx, &first, &ovf_cnt) == E_INVALIDARG,
                      "AddFacesIndexed(overflow cnt)");

                /* Truncated face -> D3DRMERR_BADVALUE */
                DWORD bad_idx[3] = { 5, 0, 1 };
                DWORD bad_cnt = 3;
                CHECK(IDirect3DRMMeshBuilder3_AddFacesIndexed(mb, 0, bad_idx, &first, &bad_cnt) == D3DRMERR_BADVALUE,
                      "AddFacesIndexed(truncated face)");

                /* Valid small batch */
                CHECK(IDirect3DRMMeshBuilder3_AddFacesIndexed(mb, 0, small_idx, &first, &cnt) == D3DRM_OK,
                      "AddFacesIndexed(valid small)");

                /* > 0x100000u index buffer (proves 1M cap is removed) */
                DWORD big_cnt = 0x100004u;
                DWORD *big_idx = (DWORD *)VirtualAlloc(NULL, (size_t)big_cnt * sizeof(DWORD),
                                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(big_idx != NULL, "VirtualAlloc >1M DWORDs");
                if (big_idx) {
                    big_idx[0] = 3; big_idx[1] = 0; big_idx[2] = 1; big_idx[3] = 2; big_idx[4] = 0;
                    HRESULT hr = IDirect3DRMMeshBuilder3_AddFacesIndexed(mb, 0, big_idx, &first, &big_cnt);
                    CHECK(hr == D3DRM_OK, "AddFacesIndexed(>0x100000u) hr=0x%lx", (unsigned long)hr);
                    VirtualFree(big_idx, 0, MEM_RELEASE);
                }

                /* Multi-face batch */
                DWORD multi_cnt = 2000u * 4u;
                DWORD *multi = (DWORD *)malloc((size_t)multi_cnt * sizeof(DWORD));
                CHECK(multi != NULL, "malloc 2000 faces");
                if (multi) {
                    for (DWORD i = 0; i < 2000u; i++) {
                        multi[i * 4 + 0] = 3;
                        multi[i * 4 + 1] = 0;
                        multi[i * 4 + 2] = 1;
                        multi[i * 4 + 3] = 2;
                    }
                    CHECK(IDirect3DRMMeshBuilder3_AddFacesIndexed(mb, 0, multi, &first, &multi_cnt) == D3DRM_OK,
                          "AddFacesIndexed(2000 faces)");
                    free(multi);
                }

                IDirect3DRMMeshBuilder3_Release(mb);
            }
            IDirect3DRM3_Release(rm3);
        }
        IDirect3DRM_Release(rm1);
    }
}

/* ============================================================================
 * 6. Display EnumDisplayDevicesW smoke check (exercises display.cpp TryBuf pipe/cache)
 * ============================================================================ */
static void test_display_vk_gpu_names(void)
{
    DISPLAY_DEVICEW dd;
    memset(&dd, 0, sizeof dd);
    dd.cb = sizeof dd;
    BOOL ok = EnumDisplayDevicesW(NULL, 0, &dd, 0);
    CHECK(ok && dd.DeviceName[0] != 0 && dd.DeviceString[0] != 0,
          "EnumDisplayDevicesW(0) ok=%d name='%ls' str='%ls'", (int)ok, dd.DeviceName, dd.DeviceString);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "dde_child") == 0) {
        size_t hv = 0;
        sscanf(argv[2], "%Ix", &hv);
        return run_dde_child((HWND)(uintptr_t)hv);
    }

    /* Two adjacent pages: page 0 = PAGE_READONLY, page 1 = PAGE_NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard pages");
    if (!pages) return 1;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(pages, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old_prot), "VirtualProtect NOACCESS");

    test_dwrite_probes(pages, pages + 4096);
    test_comboex_endedit_seh();
    test_desk_winsta_uncapped();
    test_dde_execute_uncapped();
    test_d3drm_add_faces_indexed(pages + 4096);
    test_display_vk_gpu_names();

    VirtualFree(pages, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H29_DWRITE_UI_CAPS_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H29_DWRITE_UI_CAPS_1440 OK\n");
    return 0;
}

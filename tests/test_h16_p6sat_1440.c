/*
 * Hunt-16 P6B Satellite & Sibling Regression Test (test_h16_p6sat_1440.c):
 *   1. comdlg_print.cpp (SIB-H16P-4): PageSetupDlgW CBN_SELCHANGE passes guest-safe DEVMODE on non-LAA i386
 *   2. user32_rawinput.cpp (SIB-H16P-9): TrackMouseEvent probes (unclamped valid ptrs, bad/RO rejection, ListView/Toolbar)
 *   3. difxapi.cpp (H16O-11): SetDifxLogCallback{A,W} / DIFXAPISetLogCallback{A,W} guest-range strings + SEH unwind
 *   4. stdctrls.cpp (H16O-11): Unicode/ANSI EDIT Ctrl+Right wordbreak callback guest-range buffer
 *   5. p3_com_sat.cpp (SIB-H16CB-18, SIB-H16CB-29, SIB-H16IO-20): RoPropertySetImpl Insert SelfPin + post-AppCall poke,
 *      Lookup SEH unwind InspBox release + post-AppCall poke
 *   6. p4_satellites.cpp (H16O-6, H16O-11, H16O-15, SIB-H16CB-18, SIB-H16IO-28):
 *      MimeBody::SetData SelfPin, GetData/EnumParts/MimeOleObjectFromMoniker/ReleaseObjects post-AppCall safety,
 *      CopyProps/CopyTo/MimeMessage::{Save,LoadOffsetTable,SaveOffsetTable,SaveBody} guest-range buffers
 *   7. p4_tail_w4.cpp (SIB-H16IO-28, SIB-H16CB2-17):
 *      MimeOleGetProp{A,W}/MimeOleGetBodyProp{A,W}/MimeOleGetRelatedSection/MimeOleStripHeaders/
 *      HrAttachDataFromBodyPart post-AppCall safety + guest-range strings;
 *      MimeOleConvertEnrichedToHTML, MimeHeaderTable::Save, ATMEnumFonts{A,W} guest-range buffers
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>
#include <ole2.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do {                                                      \
    if (!(cond)) {                                                                      \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__);  \
        g_fails++;                                                                      \
    }                                                                                   \
} while (0)

static int ptr_in_guest_range(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#else
    if ((uintptr_t)p >= 0x0000800000000000ULL) return 0;
#endif
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

/* ---- SEH / VEH trampoline for testing unwind safety ---- */
static jmp_buf g_veh_jb;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && ep->ExceptionRecord->ExceptionCode == 0xE0161440u) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        g_veh_armed = 0;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void make_noaccess(void *page)
{
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_NOACCESS, &old);
}

static void make_rw(void *page)
{
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
}

/* ============================================================================
 * 1. comdlg_print.cpp (SIB-H16P-4): PageSetupDlgW printer combo CBN_SELCHANGE
 * ============================================================================ */
static int g_ps_papers_after_selchange = -1;

static UINT_PTR CALLBACK pagesetup_hook(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        PostMessageW(dlg, WM_APP + 7, 0, 0);
        return TRUE;
    }
    if (msg == WM_APP + 7) {
        /* Clear paper combo (cmb2 = 0x471), then trigger printer CBN_SELCHANGE (cmb1 = 0x470, code = 1). */
        SendDlgItemMessageW(dlg, 0x471, CB_RESETCONTENT, 0, 0);
        LRESULT before = SendDlgItemMessageW(dlg, 0x471, CB_GETCOUNT, 0, 0);
        if (before == 0) {
            SendMessageW(dlg, WM_COMMAND, MAKEWPARAM(0x470, 1), 0);
            g_ps_papers_after_selchange = (int)SendDlgItemMessageW(dlg, 0x471, CB_GETCOUNT, 0, 0);
        }
        EndDialog(dlg, IDCANCEL);
        return TRUE;
    }
    return FALSE;
}

static void test_comdlg_pagesetup(void)
{
    HMODULE hcd = LoadLibraryA("comdlg32.dll");
    CHECK(hcd != NULL, "load comdlg32.dll");
    if (!hcd) return;
    typedef BOOL (WINAPI *pPageSetupDlgW)(LPPAGESETUPDLGW);
    pPageSetupDlgW fn = (pPageSetupDlgW)(void *)GetProcAddress(hcd, "PageSetupDlgW");
    CHECK(fn != NULL, "GetProcAddress PageSetupDlgW");
    if (!fn) return;

    PAGESETUPDLGW ps;
    memset(&ps, 0, sizeof(ps));
    ps.lStructSize = sizeof(ps);
    ps.Flags = PSD_ENABLEPAGESETUPHOOK;
    ps.lpfnPageSetupHook = pagesetup_hook;
    g_ps_papers_after_selchange = -1;
    BOOL r = fn(&ps);
    CHECK(!r, "PageSetupDlgW cancelled by hook");
    CHECK(g_ps_papers_after_selchange > 0,
          "SIB-H16P-4: PageSetupDlgW CBN_SELCHANGE repopulated papers (count=%d)",
          g_ps_papers_after_selchange);
    if (ps.hDevMode) GlobalFree(ps.hDevMode);
    if (ps.hDevNames) GlobalFree(ps.hDevNames);
}

/* ============================================================================
 * 2. user32_rawinput.cpp (SIB-H16P-9): TrackMouseEvent probes + common controls
 * ============================================================================ */
static void test_track_mouse_event(void)
{
    SetLastError(0);
    CHECK(!TrackMouseEvent(NULL) && GetLastError() == ERROR_NOACCESS,
          "TrackMouseEvent(NULL) -> ERROR_NOACCESS (err=%lu)", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!TrackMouseEvent((LPTRACKMOUSEEVENT)(uintptr_t)0x100) && GetLastError() == ERROR_NOACCESS,
          "TrackMouseEvent(0x100) -> ERROR_NOACCESS");

    TRACKMOUSEEVENT bad_sz = { 4, TME_QUERY, NULL, 0 };
    SetLastError(0);
    CHECK(!TrackMouseEvent(&bad_sz) && GetLastError() == ERROR_INVALID_PARAMETER,
          "TrackMouseEvent(bad cbSize) -> ERROR_INVALID_PARAMETER");

    void *ro = alloc_page();
    CHECK(ro != NULL, "alloc ro page");
    if (ro) {
        TRACKMOUSEEVENT *t = (TRACKMOUSEEVENT *)ro;
        t->cbSize = sizeof(*t);
        t->dwFlags = TME_QUERY;
        DWORD old = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &old);
        SetLastError(0);
        CHECK(!TrackMouseEvent(t) && GetLastError() == ERROR_NOACCESS,
              "TrackMouseEvent(RO TME_QUERY) -> ERROR_NOACCESS");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    TRACKMOUSEEVENT q = { sizeof(q), TME_QUERY, NULL, 0 };
    CHECK(TrackMouseEvent(&q), "TrackMouseEvent(valid TME_QUERY)");

    /* Exercise ListView & Toolbar WM_MOUSEMOVE internal TrackMouseEvent callers */
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    if (hcc) {
        typedef BOOL (WINAPI *pInitCCEx)(const INITCOMMONCONTROLSEX *);
        pInitCCEx pInit = (pInitCCEx)(void *)GetProcAddress(hcc, "InitCommonControlsEx");
        if (pInit) {
            INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES };
            pInit(&icc);
        }
        HWND host = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
        if (host) {
            HWND lv = CreateWindowExW(0, L"SysListView32", L"", WS_CHILD | WS_VISIBLE | LVS_REPORT,
                                      0, 0, 100, 100, host, NULL, NULL, NULL);
            HWND tb = CreateWindowExW(0, L"ToolbarWindow32", L"", WS_CHILD | WS_VISIBLE,
                                      100, 0, 100, 100, host, NULL, NULL, NULL);
            if (lv) SendMessageW(lv, WM_MOUSEMOVE, 0, MAKELPARAM(10, 10));
            if (tb) SendMessageW(tb, WM_MOUSEMOVE, 0, MAKELPARAM(10, 10));
            if (lv) DestroyWindow(lv);
            if (tb) DestroyWindow(tb);
            DestroyWindow(host);
        }
    }
}

/* ============================================================================
 * 3. difxapi.cpp (H16O-11): log callback guest-range pointers + SEH unwind
 * ============================================================================ */
static int g_difx_hits = 0;
static int g_difx_bad_ptr = 0;
static int g_difx_throw = 0;

static void CALLBACK difx_std_w(DWORD ev, DWORD err, LPCWSTR msg, void *ctx)
{
    (void)ev; (void)err; (void)ctx;
    g_difx_hits++;
    if (!ptr_in_guest_range(msg) || !msg[0]) g_difx_bad_ptr++;
    if (g_difx_throw) RaiseException(0xE0161440u, 0, 0, NULL);
}

static void CALLBACK difx_std_a(DWORD ev, DWORD err, LPCSTR msg, void *ctx)
{
    (void)ev; (void)err; (void)ctx;
    g_difx_hits++;
    if (!ptr_in_guest_range(msg) || !msg[0]) g_difx_bad_ptr++;
    if (g_difx_throw) RaiseException(0xE0161440u, 0, 0, NULL);
}

static void __cdecl difx_api_w(DWORD ev, DWORD err, LPCWSTR msg, void *ctx)
{
    (void)ev; (void)err; (void)ctx;
    g_difx_hits++;
    if (!ptr_in_guest_range(msg) || !msg[0]) g_difx_bad_ptr++;
}

static void __cdecl difx_api_a(DWORD ev, DWORD err, LPCSTR msg, void *ctx)
{
    (void)ev; (void)err; (void)ctx;
    g_difx_hits++;
    if (!ptr_in_guest_range(msg) || !msg[0]) g_difx_bad_ptr++;
}

static void test_difxapi(void)
{
    HMODULE hd = LoadLibraryA("difxapi.dll");
    CHECK(hd != NULL, "load difxapi.dll");
    if (!hd) return;
    typedef void (WINAPI *pSetStdW)(void *, void *);
    typedef void (WINAPI *pSetStdA)(void *, void *);
    typedef void (WINAPI *pSetApiW)(void *, void *);
    typedef void (WINAPI *pSetApiA)(void *, void *);
    typedef DWORD (WINAPI *pPreW)(LPCWSTR, DWORD);

    pSetStdW set_std_w = (pSetStdW)(void *)GetProcAddress(hd, "SetDifxLogCallbackW");
    pSetStdA set_std_a = (pSetStdA)(void *)GetProcAddress(hd, "SetDifxLogCallbackA");
    pSetApiW set_api_w = (pSetApiW)(void *)GetProcAddress(hd, "DIFXAPISetLogCallbackW");
    pSetApiA set_api_a = (pSetApiA)(void *)GetProcAddress(hd, "DIFXAPISetLogCallbackA");
    pPreW pre_w = (pPreW)(void *)GetProcAddress(hd, "DriverPackagePreinstallW");
    CHECK(set_std_w && set_std_a && set_api_w && set_api_a && pre_w, "difxapi exports");
    if (!set_std_w || !set_std_a || !set_api_w || !set_api_a || !pre_w) return;

    g_difx_hits = 0; g_difx_bad_ptr = 0; g_difx_throw = 0;
    set_std_w((void *)difx_std_w, NULL);
    pre_w(L"C:\\h16_missing_1440.inf", 0);
    set_std_a((void *)difx_std_a, NULL);
    pre_w(L"C:\\h16_missing_1440.inf", 0);
    set_api_w((void *)difx_api_w, NULL);
    pre_w(L"C:\\h16_missing_1440.inf", 0);
    set_api_a((void *)difx_api_a, NULL);
    pre_w(L"C:\\h16_missing_1440.inf", 0);

    CHECK(g_difx_hits == 4, "difxapi log callbacks invoked 4 times (got %d)", g_difx_hits);
    CHECK(g_difx_bad_ptr == 0, "H16O-11: difxapi log callback strings in guest range (bad=%d)", g_difx_bad_ptr);

    /* SEH unwind out of ANSI and Wide callbacks */
    g_difx_throw = 1;
    set_std_a((void *)difx_std_a, NULL);
    g_veh_code = 0; g_veh_armed = 1;
    if (setjmp(g_veh_jb) == 0) pre_w(L"C:\\h16_missing_1440.inf", 0);
    g_veh_armed = 0;
    CHECK(g_veh_code == 0xE0161440u, "difxapi ANSI SEH unwind caught");

    set_std_w((void *)difx_std_w, NULL);
    g_veh_code = 0; g_veh_armed = 1;
    if (setjmp(g_veh_jb) == 0) pre_w(L"C:\\h16_missing_1440.inf", 0);
    g_veh_armed = 0;
    CHECK(g_veh_code == 0xE0161440u, "difxapi Wide SEH unwind caught");

    g_difx_throw = 0;
    set_std_w(NULL, NULL);
}

/* ============================================================================
 * 4. stdctrls.cpp (H16O-11): Unicode & ANSI EDIT wordbreak callback buffer
 * ============================================================================ */
static int g_wb_w_hits = 0, g_wb_w_bad = 0;
static int g_wb_a_hits = 0, g_wb_a_bad = 0;

static int CALLBACK edit_wb_w(LPWSTR lpch, int ichCurrent, int cch, int code)
{
    (void)ichCurrent; (void)code;
    g_wb_w_hits++;
    if (!ptr_in_guest_range(lpch) || cch < 5 || lpch[0] != L'h') g_wb_w_bad++;
    return cch;
}

static int CALLBACK edit_wb_a(LPSTR lpch, int ichCurrent, int cch, int code)
{
    (void)ichCurrent; (void)code;
    g_wb_a_hits++;
    if (!ptr_in_guest_range(lpch) || cch < 5 || lpch[0] != 'h') g_wb_a_bad++;
    return cch;
}

static void test_stdctrls_wordbreak(void)
{
    BYTE ks[256], saved[256];
    GetKeyboardState(saved);
    memcpy(ks, saved, sizeof(ks));
    ks[VK_CONTROL] = 0x80;
    SetKeyboardState(ks);

    HWND ew = CreateWindowExW(0, L"EDIT", L"hello world", WS_POPUP, 0, 0, 120, 24, NULL, NULL, NULL, NULL);
    CHECK(ew != NULL, "CreateWindowExW EDIT");
    if (ew) {
        SendMessageW(ew, EM_SETWORDBREAKPROC, 0, (LPARAM)edit_wb_w);
        SendMessageW(ew, EM_SETSEL, 0, 0);
        SendMessageW(ew, WM_KEYDOWN, VK_RIGHT, 0);
        DestroyWindow(ew);
    }

    HWND ea = CreateWindowExA(0, "EDIT", "hello world", WS_POPUP, 0, 0, 120, 24, NULL, NULL, NULL, NULL);
    CHECK(ea != NULL, "CreateWindowExA EDIT");
    if (ea) {
        SendMessageA(ea, EM_SETWORDBREAKPROC, 0, (LPARAM)edit_wb_a);
        SendMessageA(ea, EM_SETSEL, 0, 0);
        SendMessageA(ea, WM_KEYDOWN, VK_RIGHT, 0);
        DestroyWindow(ea);
    }

    SetKeyboardState(saved);
    CHECK(g_wb_w_hits > 0 && g_wb_w_bad == 0,
          "H16O-11: EDIT W wordbreak guest-range ptr (hits=%d bad=%d)", g_wb_w_hits, g_wb_w_bad);
    CHECK(g_wb_a_hits > 0 && g_wb_a_bad == 0,
          "H16O-11: EDIT A wordbreak guest-range ptr (hits=%d bad=%d)", g_wb_a_hits, g_wb_a_bad);
}

/* ============================================================================
 * 5. p3_com_sat.cpp (SIB-H16CB-18, SIB-H16CB-29, SIB-H16IO-20): RoPropertySet
 * ============================================================================ */
typedef struct HSTRING__ *HSTRING_;
typedef struct IInspectable_t IInspectable_t;
typedef struct IMap_PropSet_t IMap_PropSet_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Lookup)(void *, HSTRING_, void **);
    HRESULT (WINAPI *get_Size)(void *, UINT32 *);
    HRESULT (WINAPI *HasKey)(void *, HSTRING_, BOOLEAN *);
    HRESULT (WINAPI *GetView)(void *, void **);
    HRESULT (WINAPI *Insert)(void *, HSTRING_, void *, BOOLEAN *);
    HRESULT (WINAPI *Remove)(void *, HSTRING_);
    HRESULT (WINAPI *Clear)(void *);
} IMap_PropSet_Vtbl;

struct IMap_PropSet_t { const IMap_PropSet_Vtbl *vtbl; };

typedef struct {
    const void *vtbl;
    LONG refs;
    void *page_to_unmap;
    IMap_PropSet_t *self_release_target;
    int throw_on_addref;
    int throw_on_release;
    int arm_action; /* 1 = active on AddRef */
} MockInsp;

static HRESULT WINAPI mock_insp_qi(void *self, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = self;
    ((MockInsp *)self)->refs++;
    return S_OK;
}
static ULONG WINAPI mock_insp_addref(void *self)
{
    MockInsp *m = (MockInsp *)self;
    LONG r = InterlockedIncrement(&m->refs);
    if (m->arm_action) {
        m->arm_action = 0;
        if (m->page_to_unmap) make_noaccess(m->page_to_unmap);
        if (m->self_release_target) {
            IMap_PropSet_t *t = m->self_release_target;
            m->self_release_target = NULL;
            t->vtbl->Release(t);
        }
        if (m->throw_on_addref) {
            m->throw_on_addref = 0;
            InterlockedDecrement(&m->refs);
            RaiseException(0xE0161440u, 0, 0, NULL);
        }
    }
    return (ULONG)r;
}
static ULONG WINAPI mock_insp_release(void *self)
{
    MockInsp *m = (MockInsp *)self;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(0xE0161440u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mock_insp_stub(void *self, ...) { (void)self; return E_NOTIMPL; }

static const void *kMockInspVtbl[] = {
    (const void *)mock_insp_qi,
    (const void *)mock_insp_addref,
    (const void *)mock_insp_release,
    (const void *)mock_insp_stub,
    (const void *)mock_insp_stub,
    (const void *)mock_insp_stub
};

static void test_ro_propertyset(void)
{
    HMODULE hwt = LoadLibraryA("wintypes.dll");
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hwt != NULL && hcb != NULL, "load wintypes & combase");
    if (!hwt || !hcb) return;

    typedef HRESULT (WINAPI *pCreatePS)(void **);
    typedef HRESULT (WINAPI *pWinCreateStr)(LPCWSTR, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *pWinDelStr)(HSTRING_);
    pCreatePS fn_ps = (pCreatePS)(void *)GetProcAddress(hwt, "RoCreateNonAgilePropertySet");
    pWinCreateStr fn_cs = (pWinCreateStr)(void *)GetProcAddress(hcb, "WindowsCreateString");
    pWinDelStr fn_ds = (pWinDelStr)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    CHECK(fn_ps && fn_cs && fn_ds, "wintypes/combase exports");
    if (!fn_ps || !fn_cs || !fn_ds) return;

    HSTRING_ hk = NULL;
    CHECK(fn_cs(L"k1", 2, &hk) == S_OK && hk != NULL, "WindowsCreateString");
    if (!hk) return;

    /* (a) Insert post-AppCall *replaced PAGE_NOACCESS (SIB-H16IO-20) */
    {
        IMap_PropSet_t *ps = NULL;
        CHECK(fn_ps((void **)&ps) == S_OK && ps, "RoCreateNonAgilePropertySet (a)");
        void *pg = alloc_page();
        if (ps && pg) {
            MockInsp mi = { kMockInspVtbl, 1, pg, NULL, 0, 0, 1 };
            HRESULT hr = ps->vtbl->Insert(ps, hk, &mi, (BOOLEAN *)pg);
            CHECK(hr == E_POINTER, "SIB-H16IO-20: Insert *replaced PAGE_NOACCESS -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            ps->vtbl->Release(ps);
            CHECK(mi.refs == 1, "Insert (a) balanced refs (refs=%ld)", (long)mi.refs);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* (b) Insert SelfPin across value->AddRef() (SIB-H16CB-18) */
    {
        IMap_PropSet_t *ps = NULL;
        CHECK(fn_ps((void **)&ps) == S_OK && ps, "RoCreateNonAgilePropertySet (b)");
        if (ps) {
            MockInsp mi = { kMockInspVtbl, 1, NULL, ps, 0, 0, 1 };
            BOOLEAN rep = 0;
            HRESULT hr = ps->vtbl->Insert(ps, hk, &mi, &rep);
            CHECK(hr == S_OK, "SIB-H16CB-18: Insert SelfPin survived self-release (hr=0x%08lx)", (unsigned long)hr);
            /* ps was already released inside AddRef, so ps destructor released mi */
            CHECK(mi.refs == 1, "SIB-H16CB-18: Insert SelfPin balanced refs (refs=%ld)", (long)mi.refs);
        }
    }

    /* (c) Lookup post-AppCall *value PAGE_NOACCESS + (d) Lookup SEH unwind InspBox leak (SIB-H16CB-29) */
    {
        IMap_PropSet_t *ps = NULL;
        CHECK(fn_ps((void **)&ps) == S_OK && ps, "RoCreateNonAgilePropertySet (c/d)");
        void *pg = alloc_page();
        if (ps && pg) {
            MockInsp mi = { kMockInspVtbl, 1, NULL, NULL, 0, 0, 0 };
            BOOLEAN rep = 0;
            CHECK(ps->vtbl->Insert(ps, hk, &mi, &rep) == S_OK, "Insert for Lookup test");
            CHECK(mi.refs == 2, "refs after Insert=%ld", (long)mi.refs);

            /* (c) PAGE_NOACCESS on *value during Lookup's com_addref_safe */
            mi.page_to_unmap = pg;
            mi.arm_action = 1;
            HRESULT hr = ps->vtbl->Lookup(ps, hk, (void **)pg);
            CHECK(hr == E_POINTER, "SIB-H16CB-29: Lookup *value PAGE_NOACCESS -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            CHECK(mi.refs == 2, "SIB-H16CB-29: Lookup rolled back AddRef on poke fault (refs=%ld)", (long)mi.refs);

            /* (d) SEH unwind inside Lookup's com_addref_safe must not leak InspBox */
            make_rw(pg);
            mi.page_to_unmap = NULL;
            mi.throw_on_addref = 1;
            mi.arm_action = 1;
            g_veh_code = 0; g_veh_armed = 1;
            if (setjmp(g_veh_jb) == 0) {
                ps->vtbl->Lookup(ps, hk, (void **)pg);
            }
            g_veh_armed = 0;
            CHECK(g_veh_code == 0xE0161440u, "Lookup SEH unwind caught");

            ps->vtbl->Release(ps);
            CHECK(mi.refs == 1, "SIB-H16CB-29: Lookup SEH unwind did not leak InspBox (refs=%ld)", (long)mi.refs);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* (e) Clear SEH unwind in one item's Release must still release the other item (R1 #1) */
    {
        IMap_PropSet_t *ps = NULL;
        HSTRING_ hk2 = NULL;
        CHECK(fn_ps((void **)&ps) == S_OK && ps, "RoCreateNonAgilePropertySet (e)");
        CHECK(fn_cs(L"k2", 2, &hk2) == S_OK && hk2 != NULL, "WindowsCreateString k2");
        if (ps && hk2) {
            MockInsp m1 = { kMockInspVtbl, 1, NULL, NULL, 0, 0, 0 };
            MockInsp m2 = { kMockInspVtbl, 1, NULL, NULL, 0, 0, 0 };
            BOOLEAN rep = 0;
            CHECK(ps->vtbl->Insert(ps, hk, &m1, &rep) == S_OK, "Insert m1 for Clear");
            CHECK(ps->vtbl->Insert(ps, hk2, &m2, &rep) == S_OK, "Insert m2 for Clear");
            /* CallRefs pops LIFO: k2 (m2) is released first; throwing SEH there must still release m1 */
            m2.throw_on_release = 1;
            g_veh_code = 0; g_veh_armed = 1;
            if (setjmp(g_veh_jb) == 0) ps->vtbl->Clear(ps);
            g_veh_armed = 0;
            CHECK(g_veh_code == 0xE0161440u, "Clear SEH unwind caught");
            CHECK(m1.refs == 1 && m2.refs == 1,
                  "R1#1: Clear SEH unwind released remaining item (m1=%ld m2=%ld)", (long)m1.refs, (long)m2.refs);
            ps->vtbl->Release(ps);
            fn_ds(hk2);
        }
    }

    /* (f) RoPropertySetViewImpl::Split post-AppCall PAGE_NOACCESS + SEH unwind in Release must not leak other view (R1 #2) */
    {
        typedef struct {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
            HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
            HRESULT (WINAPI *GetTrustLevel)(void *, int *);
            HRESULT (WINAPI *Lookup)(void *, HSTRING_, void **);
            HRESULT (WINAPI *get_Size)(void *, UINT32 *);
            HRESULT (WINAPI *HasKey)(void *, HSTRING_, BOOLEAN *);
            HRESULT (WINAPI *Split)(void *, void **, void **);
        } IMapView_Vtbl;
        typedef struct { const IMapView_Vtbl *vtbl; } IMapView_t;

        IMap_PropSet_t *ps = NULL;
        HSTRING_ hk2 = NULL;
        void *pg = alloc_page();
        CHECK(fn_ps((void **)&ps) == S_OK && ps, "RoCreateNonAgilePropertySet (f)");
        CHECK(fn_cs(L"k2", 2, &hk2) == S_OK && hk2 != NULL, "WindowsCreateString k2 (f)");
        if (ps && hk2 && pg) {
            MockInsp m1 = { kMockInspVtbl, 1, NULL, NULL, 0, 0, 0 };
            MockInsp m2 = { kMockInspVtbl, 1, NULL, NULL, 0, 0, 0 };
            BOOLEAN rep = 0;
            CHECK(ps->vtbl->Insert(ps, hk, &m1, &rep) == S_OK, "Insert m1 for Split");
            CHECK(ps->vtbl->Insert(ps, hk2, &m2, &rep) == S_OK, "Insert m2 for Split");
            IMapView_t *view = NULL;
            CHECK(ps->vtbl->GetView(ps, (void **)&view) == S_OK && view, "GetView for Split");
            if (view) {
                /* On Split, m1 goes into v1 and m2 into v2. Unmap *second during m2 AddRef,
                 * then throw SEH inside v2's m2 Release -> CallRefs must still release v1 (m1)! */
                m2.page_to_unmap = pg;
                m2.arm_action = 1;
                m2.throw_on_release = 1;
                void *out1 = NULL;
                g_veh_code = 0; g_veh_armed = 1;
                if (setjmp(g_veh_jb) == 0) view->vtbl->Split(view, &out1, (void **)pg);
                g_veh_armed = 0;
                CHECK(g_veh_code == 0xE0161440u, "Split SEH unwind caught");
                CHECK(out1 == NULL, "Split cleared *first on *second poke fault");
                view->vtbl->Release(view);
            }
            ps->vtbl->Release(ps);
            CHECK(m1.refs == 1 && m2.refs == 1,
                  "R1#2: Split poke-fail + SEH unwind released both views (m1=%ld m2=%ld)", (long)m1.refs, (long)m2.refs);
            fn_ds(hk2);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    fn_ds(hk);
}

/* ============================================================================
 * 6. p4_satellites.cpp & 7. p4_tail_w4.cpp COM mock helpers
 * ============================================================================ */
static const GUID kCLSID_IMimeBody     = { 0xfd853cdb, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kIID_IMimeBody       = { 0xc558834c, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kIID_IMimeMessage    = { 0xfd853cd5, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kIID_IStream_t       = { 0x0000000C, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct {
    WORD vt;
    WORD r1, r2, r3;
    union {
        LPSTR pszVal;
        LPWSTR pwszVal;
        DWORD ulVal;
        struct { ULONG cb; BYTE *p; } blob;
    };
} MIME_PV_T;

typedef struct {
    DWORD cbHeaderStart;
    DWORD cbBodyStart;
    DWORD cbBodyEnd;
    DWORD cbEnd;
} BODYOFFSETS_T;

/* Generic IUnknown mock for ReleaseObjects & EnumParts */
typedef struct {
    const void *vtbl;
    LONG refs;
    void *page_on_addref;
    void *page_on_release;
    int released_count;
} MockUnk;

static HRESULT WINAPI munk_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI munk_addref(void *s)
{
    MockUnk *u = (MockUnk *)s;
    if (u->page_on_addref) { void *p = u->page_on_addref; u->page_on_addref = NULL; make_noaccess(p); }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI munk_release(void *s)
{
    MockUnk *u = (MockUnk *)s;
    u->released_count++;
    if (u->page_on_release) { void *p = u->page_on_release; u->page_on_release = NULL; make_noaccess(p); }
    return (ULONG)InterlockedDecrement(&u->refs);
}
static const void *kMockUnkVtbl[] = { (const void *)munk_qi, (const void *)munk_addref, (const void *)munk_release };

/* Generic IStream mock */
typedef struct {
    const void *vtbl;
    LONG refs;
    IUnknown *release_on_addref;
    void *page_on_stat;
    int bad_write_ptr;
    int bad_read_ptr;
    int write_calls;
    int read_calls;
    const BYTE *read_data;
    ULONG read_len;
    ULONG read_pos;
} MockStream;

static HRESULT WINAPI mstm_qi(void *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s;
    InterlockedIncrement(&((MockStream *)s)->refs);
    return S_OK;
}
static ULONG WINAPI mstm_addref(void *s)
{
    MockStream *m = (MockStream *)s;
    LONG r = InterlockedIncrement(&m->refs);
    if (m->release_on_addref) {
        IUnknown *t = m->release_on_addref;
        m->release_on_addref = NULL;
        t->lpVtbl->Release(t);
    }
    return (ULONG)r;
}
static ULONG WINAPI mstm_release(void *s) { return (ULONG)InterlockedDecrement(&((MockStream *)s)->refs); }
static HRESULT WINAPI mstm_read(void *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockStream *m = (MockStream *)s;
    m->read_calls++;
    if (!ptr_in_guest_range(pv)) m->bad_read_ptr++;
    ULONG avail = m->read_pos < m->read_len ? (m->read_len - m->read_pos) : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n > 0 && m->read_data) memcpy(pv, m->read_data + m->read_pos, n);
    m->read_pos += n;
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI mstm_write(void *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockStream *m = (MockStream *)s;
    m->write_calls++;
    if (cb > 0 && !ptr_in_guest_range(pv)) m->bad_write_ptr++;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI mstm_seek(void *s, LARGE_INTEGER move, DWORD org, ULARGE_INTEGER *np)
{
    MockStream *m = (MockStream *)s;
    (void)move;
    if (org == 0) m->read_pos = 0;
    if (np) np->QuadPart = (org == 2) ? m->read_len : m->read_pos;
    return S_OK;
}
static HRESULT WINAPI mstm_stub(void *s, ...) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mstm_stat(void *s, STATSTG *st, DWORD flags)
{
    MockStream *m = (MockStream *)s;
    (void)flags;
    if (m->page_on_stat) { void *p = m->page_on_stat; m->page_on_stat = NULL; make_noaccess(p); }
    if (st) { memset(st, 0, sizeof(*st)); st->cbSize.QuadPart = m->read_len; }
    return S_OK;
}
static const void *kMockStreamVtbl[14] = {
    (const void *)mstm_qi, (const void *)mstm_addref, (const void *)mstm_release,
    (const void *)mstm_read, (const void *)mstm_write, (const void *)mstm_seek,
    (const void *)mstm_stub, (const void *)mstm_stub, (const void *)mstm_stub,
    (const void *)mstm_stub, (const void *)mstm_stub, (const void *)mstm_stub,
    (const void *)mstm_stat, (const void *)mstm_stub
};

/* Mock IMimeBody / IMimePropertySet (43 slots) */
typedef struct {
    const void *vtbl;
    LONG refs;
    int setprop_calls;
    int setprop_bad_ptr;
    int setdata_calls;
    int setdata_bad_ptr;
    void *page_on_getprop;
    void *page_on_getdata;
    MockStream *getdata_stream;
} MockMimeBody;

static HRESULT WINAPI mb_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mb_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMimeBody *)s)->refs); }
static ULONG WINAPI mb_release(void *s) { return (ULONG)InterlockedDecrement(&((MockMimeBody *)s)->refs); }
static HRESULT WINAPI mb_stub(void *s, ...) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mb_getprop(void *s, LPCSTR name, DWORD flags, void *pv)
{
    MockMimeBody *b = (MockMimeBody *)s;
    (void)name; (void)flags;
    MIME_PV_T *v = (MIME_PV_T *)pv;
    if (v->vt == 30) {
        char *p = (char *)CoTaskMemAlloc(6);
        if (p) memcpy(p, "hello", 6);
        v->pszVal = p;
    } else if (v->vt == 31) {
        WCHAR *p = (WCHAR *)CoTaskMemAlloc(12);
        if (p) memcpy(p, L"hello", 12);
        v->pwszVal = p;
    }
    if (b->page_on_getprop) { void *pg = b->page_on_getprop; b->page_on_getprop = NULL; make_noaccess(pg); }
    return S_OK;
}
static HRESULT WINAPI mb_setprop(void *s, LPCSTR name, DWORD flags, const void *pv)
{
    MockMimeBody *b = (MockMimeBody *)s;
    (void)flags;
    b->setprop_calls++;
    const MIME_PV_T *v = (const MIME_PV_T *)pv;
    if (!ptr_in_guest_range(name) || !ptr_in_guest_range(v) || (v->vt == 30 && !ptr_in_guest_range(v->pszVal)))
        b->setprop_bad_ptr++;
    return S_OK;
}
static HRESULT WINAPI mb_getdisp(void *s, LPSTR *out)
{
    (void)s;
    char *p = (char *)CoTaskMemAlloc(6);
    if (p) memcpy(p, "a.txt", 6);
    *out = p;
    return S_OK;
}
static HRESULT WINAPI mb_getdata(void *s, DWORD enc, void **pp)
{
    MockMimeBody *b = (MockMimeBody *)s;
    (void)enc;
    if (b->page_on_getdata) { void *pg = b->page_on_getdata; b->page_on_getdata = NULL; make_noaccess(pg); }
    if (b->getdata_stream) {
        InterlockedIncrement(&b->getdata_stream->refs);
        *pp = b->getdata_stream;
        return S_OK;
    }
    *pp = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mb_setdata(void *s, DWORD enc, LPCSTR pri, LPCSTR sub, REFIID riid, void *obj)
{
    MockMimeBody *b = (MockMimeBody *)s;
    (void)enc; (void)obj;
    b->setdata_calls++;
    if ((pri && !ptr_in_guest_range(pri)) || (sub && !ptr_in_guest_range(sub)) || !ptr_in_guest_range(riid))
        b->setdata_bad_ptr++;
    return S_OK;
}
static const void *kMockMimeBodyVtbl[43] = {
    (const void *)mb_qi, (const void *)mb_addref, (const void *)mb_release,
    (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub,
    (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub,
    (const void *)mb_getprop, (const void *)mb_setprop,
    (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub,
    (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub,
    (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub,
    (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub,
    (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_getdisp,
    (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub,
    (const void *)mb_stub, (const void *)mb_getdata, (const void *)mb_setdata,
    (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub, (const void *)mb_stub,
    (const void *)mb_stub
};

/* Mock IMimeMessageTree (38 slots) */
typedef struct {
    const void *vtbl;
    LONG refs;
    MockMimeBody *bind_body;
    void *page_on_bind;
    void *page_on_getbodyprop;
    void *page_on_isct;
    void *page_on_tomp;
    HRESULT isct_ret;
    int bad_rodata_ptr;
    int isct_calls;
    int tomp_calls;
} MockMimeTree;

static HRESULT WINAPI mt_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mt_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMimeTree *)s)->refs); }
static ULONG WINAPI mt_release(void *s) { return (ULONG)InterlockedDecrement(&((MockMimeTree *)s)->refs); }
static HRESULT WINAPI mt_stub(void *s, ...) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mt_bind(void *s, HANDLE h, REFIID r, void **ppv)
{
    MockMimeTree *t = (MockMimeTree *)s;
    (void)h;
    if (!ptr_in_guest_range(r)) t->bad_rodata_ptr++;
    if (t->page_on_bind) { void *pg = t->page_on_bind; t->page_on_bind = NULL; make_noaccess(pg); }
    if (t->bind_body) {
        InterlockedIncrement(&t->bind_body->refs);
        *ppv = t->bind_body;
        return S_OK;
    }
    *ppv = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mt_getbody(void *s, DWORD loc, HANDLE piv, HANDLE *ph)
{
    (void)s; (void)loc; (void)piv;
    *ph = (HANDLE)(uintptr_t)0x1234;
    return S_OK;
}
static HRESULT WINAPI mt_tomp(void *s, HANDLE h, LPCSTR sub, HANDLE *ph)
{
    MockMimeTree *t = (MockMimeTree *)s;
    (void)h;
    t->tomp_calls++;
    if (!ptr_in_guest_range(sub) || strcmp(sub, "related") != 0) t->bad_rodata_ptr++;
    if (t->page_on_tomp) { void *pg = t->page_on_tomp; t->page_on_tomp = NULL; make_noaccess(pg); }
    *ph = (HANDLE)(uintptr_t)0x5678;
    return S_OK;
}
static HRESULT WINAPI mt_isct(void *s, HANDLE h, LPCSTR pri, LPCSTR sub)
{
    MockMimeTree *t = (MockMimeTree *)s;
    (void)h;
    t->isct_calls++;
    if (!ptr_in_guest_range(pri) || !ptr_in_guest_range(sub) ||
        strcmp(pri, "multipart") != 0 || strcmp(sub, "related") != 0)
        t->bad_rodata_ptr++;
    if (t->page_on_isct) { void *pg = t->page_on_isct; t->page_on_isct = NULL; make_noaccess(pg); }
    return t->isct_ret;
}
static HRESULT WINAPI mt_getbodyprop(void *s, HANDLE h, LPCSTR name, DWORD flags, void *pv)
{
    MockMimeTree *t = (MockMimeTree *)s;
    (void)h; (void)name; (void)flags;
    MIME_PV_T *v = (MIME_PV_T *)pv;
    if (v->vt == 30) {
        char *p = (char *)CoTaskMemAlloc(6);
        if (p) memcpy(p, "world", 6);
        v->pszVal = p;
    } else if (v->vt == 31) {
        WCHAR *p = (WCHAR *)CoTaskMemAlloc(12);
        if (p) memcpy(p, L"world", 12);
        v->pwszVal = p;
    }
    if (t->page_on_getbodyprop) { void *pg = t->page_on_getbodyprop; t->page_on_getbodyprop = NULL; make_noaccess(pg); }
    return S_OK;
}
static const void *kMockMimeTreeVtbl[38] = {
    (const void *)mt_qi, (const void *)mt_addref, (const void *)mt_release,
    (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub,
    (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub,
    (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub,
    (const void *)mt_stub, (const void *)mt_bind, (const void *)mt_stub, (const void *)mt_stub,
    (const void *)mt_getbody, (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub,
    (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_tomp,
    (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub,
    (const void *)mt_isct, (const void *)mt_stub, (const void *)mt_getbodyprop,
    (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub, (const void *)mt_stub
};

/* Mock IMoniker (23 slots) for MimeOleObjectFromMoniker */
typedef struct {
    const void *vtbl;
    LONG refs;
    void *page_riid;
    void *page_out;
} MockMoniker;

static HRESULT WINAPI mmk_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mmk_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMoniker *)s)->refs); }
static ULONG WINAPI mmk_release(void *s) { return (ULONG)InterlockedDecrement(&((MockMoniker *)s)->refs); }
static HRESULT WINAPI mmk_stub(void *s, ...) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mmk_getdisp(void *s, void *pbc, void *pmkLeft, LPWSTR *ppszDisplayName)
{
    MockMoniker *m = (MockMoniker *)s;
    (void)pbc; (void)pmkLeft;
    WCHAR *w = (WCHAR *)CoTaskMemAlloc(24 * sizeof(WCHAR));
    if (!w) return E_OUTOFMEMORY;
    memcpy(w, L"http://example.invalid/", 24 * sizeof(WCHAR));
    *ppszDisplayName = w;
    if (m->page_riid) { void *p = m->page_riid; m->page_riid = NULL; make_noaccess(p); }
    if (m->page_out) { void *p = m->page_out; m->page_out = NULL; make_noaccess(p); }
    return S_OK;
}
static const void *kMockMonikerVtbl[23] = {
    (const void *)mmk_qi, (const void *)mmk_addref, (const void *)mmk_release,
    (const void *)mmk_stub, (const void *)mmk_stub, (const void *)mmk_stub, (const void *)mmk_stub,
    (const void *)mmk_stub, (const void *)mmk_stub, (const void *)mmk_stub, (const void *)mmk_stub,
    (const void *)mmk_stub, (const void *)mmk_stub, (const void *)mmk_stub, (const void *)mmk_stub,
    (const void *)mmk_stub, (const void *)mmk_stub, (const void *)mmk_stub, (const void *)mmk_stub,
    (const void *)mmk_stub, (const void *)mmk_getdisp, (const void *)mmk_stub, (const void *)mmk_stub
};

/* Helper to call vtable slot by index */
typedef void ***VObj;

static void test_p4_satellites(void)
{
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    CHECK(hic != NULL, "load inetcomm.dll");
    if (!hic) return;

    typedef HRESULT (WINAPI *pGetAlloc)(void **);
    typedef HRESULT (WINAPI *pCreateMsg)(void *, void **);
    typedef HRESULT (WINAPI *pCreateParts)(void **);
    typedef HRESULT (WINAPI *pObjFromMk)(DWORD, void *, void *, REFIID, void **, void **);
    typedef HRESULT (WINAPI *pDllGCO)(REFCLSID, REFIID, void **);

    pGetAlloc fn_alloc = (pGetAlloc)(void *)GetProcAddress(hic, "MimeOleGetAllocator");
    pCreateMsg fn_msg = (pCreateMsg)(void *)GetProcAddress(hic, "MimeOleCreateMessage");
    pCreateParts fn_parts = (pCreateParts)(void *)GetProcAddress(hic, "MimeOleCreateMessageParts");
    pObjFromMk fn_ofm = (pObjFromMk)(void *)GetProcAddress(hic, "MimeOleObjectFromMoniker");
    pDllGCO fn_gco = (pDllGCO)(void *)GetProcAddress(hic, "DllGetClassObject");
    CHECK(fn_alloc && fn_msg && fn_parts && fn_ofm && fn_gco, "inetcomm exports");
    if (!fn_alloc || !fn_msg || !fn_parts || !fn_ofm || !fn_gco) return;

    /* Helper to create IMimeBody via DllGetClassObject */
    IClassFactory *cf = NULL;
    CHECK(fn_gco(&kCLSID_IMimeBody, &IID_IClassFactory, (void **)&cf) == S_OK && cf, "DllGetClassObject IMimeBody");

    /* (1) H16O-6 / SIB-H16CB-18: MimeBody::SetData SelfPin across ComBox::retain(s) */
    if (cf) {
        VObj body = NULL;
        CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &kIID_IMimeBody, (void **)&body) == S_OK && body, "create IMimeBody (1)");
        if (body) {
            MockStream ms;
            memset(&ms, 0, sizeof(ms));
            ms.vtbl = kMockStreamVtbl;
            ms.refs = 1;
            ms.release_on_addref = (IUnknown *)body;
            typedef HRESULT (WINAPI *pSetData)(void *, DWORD, LPCSTR, LPCSTR, REFIID, void *);
            HRESULT hr = ((pSetData)body[0][37])(body, 4, "text", "plain", &kIID_IStream_t, &ms);
            CHECK(hr == S_OK, "H16O-6/SIB-H16CB-18: MimeBody::SetData SelfPin survived (hr=0x%08lx)", (unsigned long)hr);
            CHECK(ms.refs == 1, "MimeBody::SetData SelfPin balanced stream refs (refs=%ld)", (long)ms.refs);
        }
    }

    /* (2) H16O-6: MimeBody::GetData post-AppCall *pp PAGE_NOACCESS */
    if (cf) {
        VObj body = NULL;
        CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &kIID_IMimeBody, (void **)&body) == S_OK && body, "create IMimeBody (2)");
        void *pg = alloc_page();
        if (body && pg) {
            MockStream ms;
            memset(&ms, 0, sizeof(ms));
            ms.vtbl = kMockStreamVtbl;
            ms.refs = 1;
            ms.read_data = (const BYTE *)"abc";
            ms.read_len = 3;
            typedef HRESULT (WINAPI *pSetData)(void *, DWORD, LPCSTR, LPCSTR, REFIID, void *);
            typedef HRESULT (WINAPI *pGetData)(void *, DWORD, void **);
            CHECK(((pSetData)body[0][37])(body, 4, "text", "plain", &kIID_IStream_t, &ms) == S_OK, "SetData for GetData");
            ms.page_on_stat = pg;
            HRESULT hr = ((pGetData)body[0][36])(body, 10, (void **)pg);
            CHECK(hr == E_INVALIDARG, "H16O-6: MimeBody::GetData *pp PAGE_NOACCESS -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);
            ((IUnknown *)body)->lpVtbl->Release((IUnknown *)body);
            CHECK(ms.refs == 1, "MimeBody::GetData balanced stream refs (refs=%ld)", (long)ms.refs);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* (3) H16O-11: MimeBody::CopyProps & CopyTo pass guest-range pointers */
    if (cf) {
        VObj body = NULL;
        CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &kIID_IMimeBody, (void **)&body) == S_OK && body, "create IMimeBody (3)");
        if (body) {
            MockStream ms;
            memset(&ms, 0, sizeof(ms));
            ms.vtbl = kMockStreamVtbl;
            ms.refs = 1;
            ms.read_data = (const BYTE *)"xyz";
            ms.read_len = 3;
            typedef HRESULT (WINAPI *pSetData)(void *, DWORD, LPCSTR, LPCSTR, REFIID, void *);
            typedef HRESULT (WINAPI *pCopyProps)(void *, ULONG, LPCSTR *, void *);
            typedef HRESULT (WINAPI *pCopyTo)(void *, void *);
            CHECK(((pSetData)body[0][37])(body, 4, "text", "html", &kIID_IStream_t, &ms) == S_OK, "SetData for CopyTo");

            MockMimeBody dst;
            memset(&dst, 0, sizeof(dst));
            dst.vtbl = kMockMimeBodyVtbl;
            dst.refs = 1;
            CHECK(((pCopyProps)body[0][15])(body, 0, NULL, &dst) == S_OK, "MimeBody::CopyProps");
            CHECK(dst.setprop_calls > 0 && dst.setprop_bad_ptr == 0,
                  "H16O-11: MimeBody::CopyProps guest-range ptrs (calls=%d bad=%d)", dst.setprop_calls, dst.setprop_bad_ptr);
            CHECK(((pCopyTo)body[0][39])(body, &dst) == S_OK, "MimeBody::CopyTo");
            CHECK(dst.setdata_calls == 1 && dst.setdata_bad_ptr == 0,
                  "H16O-11: MimeBody::CopyTo guest-range ptrs (calls=%d bad=%d)", dst.setdata_calls, dst.setdata_bad_ptr);
            ((IUnknown *)body)->lpVtbl->Release((IUnknown *)body);
        }
    }
    if (cf) cf->lpVtbl->Release(cf);

    /* (4) H16O-6: MimeMessageParts::EnumParts post-AppCall *ppEnum PAGE_NOACCESS */
    {
        VObj parts = NULL;
        CHECK(fn_parts((void **)&parts) == S_OK && parts, "MimeOleCreateMessageParts");
        void *pg = alloc_page();
        if (parts && pg) {
            MockUnk u = { kMockUnkVtbl, 1, NULL, NULL, 0 };
            typedef HRESULT (WINAPI *pAddPart)(void *, void *);
            typedef HRESULT (WINAPI *pEnumParts)(void *, void **);
            CHECK(((pAddPart)parts[0][4])(parts, &u) == S_OK, "AddPart");
            u.page_on_addref = pg;
            HRESULT hr = ((pEnumParts)parts[0][7])(parts, (void **)pg);
            CHECK(hr == E_INVALIDARG, "H16O-6: EnumParts *ppEnum PAGE_NOACCESS -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);
            ((IUnknown *)parts)->lpVtbl->Release((IUnknown *)parts);
            CHECK(u.refs == 1, "EnumParts balanced refs (refs=%ld)", (long)u.refs);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* (5) H16O-6 / SIB-H16IO-28: MimeOleObjectFromMoniker *riid & *ppmkNew PAGE_NOACCESS */
    {
        void *pg_riid = alloc_page();
        void *pg_mk = alloc_page();
        if (pg_riid && pg_mk) {
            memcpy(pg_riid, &kIID_IMimeMessage, sizeof(GUID));
            MockMoniker mk = { kMockMonikerVtbl, 1, pg_riid, pg_mk };
            void *obj = NULL;
            HRESULT hr = fn_ofm(0, &mk, NULL, (REFIID)pg_riid, &obj, (void **)pg_mk);
            CHECK(hr == E_POINTER && obj == NULL,
                  "H16O-6/SIB-H16IO-28: MimeOleObjectFromMoniker post-AppCall PAGE_NOACCESS -> E_POINTER (hr=0x%08lx obj=%p)",
                  (unsigned long)hr, obj);
            VirtualFree(pg_riid, 0, MEM_RELEASE);
            VirtualFree(pg_mk, 0, MEM_RELEASE);
        }
    }

    /* (6) H16O-6: MimeAllocator::ReleaseObjects unmapped array during iteration 0 */
    {
        VObj ma = NULL;
        CHECK(fn_alloc((void **)&ma) == S_OK && ma, "MimeOleGetAllocator");
        void *pg = alloc_page();
        if (ma && pg) {
            MockUnk u0 = { kMockUnkVtbl, 2, NULL, pg, 0 };
            MockUnk u1 = { kMockUnkVtbl, 2, NULL, NULL, 0 };
            void **arr = (void **)pg;
            arr[0] = &u0;
            arr[1] = &u1;
            typedef HRESULT (WINAPI *pRelObjs)(void *, ULONG, void **, BYTE);
            HRESULT hr = ((pRelObjs)ma[0][12])(ma, 2, arr, 0);
            CHECK(hr == S_OK && u0.released_count == 1 && u1.released_count == 1,
                  "H16O-6: ReleaseObjects snapshotted array (hr=0x%08lx r0=%d r1=%d)",
                  (unsigned long)hr, u0.released_count, u1.released_count);
            ((IUnknown *)ma)->lpVtbl->Release((IUnknown *)ma);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* (7) H16O-11: MimeMessage::Save, LoadOffsetTable, SaveOffsetTable, SaveBody guest-range ptrs */
    {
        VObj msg = NULL;
        CHECK(fn_msg(NULL, (void **)&msg) == S_OK && msg, "MimeOleCreateMessage");
        if (msg) {
            static const char kRaw[] = "From: a@b\r\nSubject: test\r\n\r\nhello body\r\n";
            MockStream rd;
            memset(&rd, 0, sizeof(rd));
            rd.vtbl = kMockStreamVtbl;
            rd.refs = 1;
            rd.read_data = (const BYTE *)kRaw;
            rd.read_len = (ULONG)(sizeof(kRaw) - 1);
            typedef HRESULT (WINAPI *pLoad)(void *, void *);
            typedef HRESULT (WINAPI *pSave)(void *, void *, BOOL);
            typedef HRESULT (WINAPI *pLoadOff)(void *, void *);
            typedef HRESULT (WINAPI *pSaveOff)(void *, void *, DWORD);
            typedef HRESULT (WINAPI *pSaveBody)(void *, HANDLE, DWORD, void *);
            typedef HRESULT (WINAPI *pGetBody)(void *, DWORD, HANDLE, HANDLE *);

            CHECK(((pLoad)msg[0][5])(msg, &rd) == S_OK, "MimeMessage::Load");
            CHECK(rd.read_calls > 0 && rd.bad_read_ptr == 0,
                  "H16O-11: MimeMessage::Load guest-range buf (calls=%d bad=%d)", rd.read_calls, rd.bad_read_ptr);

            MockStream wr;
            memset(&wr, 0, sizeof(wr));
            wr.vtbl = kMockStreamVtbl;
            wr.refs = 1;
            CHECK(((pSave)msg[0][6])(msg, &wr, FALSE) == S_OK, "MimeMessage::Save");
            CHECK(wr.write_calls > 0 && wr.bad_write_ptr == 0,
                  "H16O-11: MimeMessage::Save guest-range buf (calls=%d bad=%d)", wr.write_calls, wr.bad_write_ptr);

            /* LoadOffsetTable + SaveOffsetTable */
            struct { DWORD cnt; BODYOFFSETS_T off; } off_pkt = { 1, { 0, 28, 38, 40 } };
            MockStream ord;
            memset(&ord, 0, sizeof(ord));
            ord.vtbl = kMockStreamVtbl;
            ord.refs = 1;
            ord.read_data = (const BYTE *)&off_pkt;
            ord.read_len = sizeof(off_pkt);
            CHECK(((pLoadOff)msg[0][11])(msg, &ord) == S_OK, "MimeMessage::LoadOffsetTable");
            CHECK(ord.read_calls >= 2 && ord.bad_read_ptr == 0,
                  "H16O-11: LoadOffsetTable guest-range buf (calls=%d bad=%d)", ord.read_calls, ord.bad_read_ptr);

            MockStream owr;
            memset(&owr, 0, sizeof(owr));
            owr.vtbl = kMockStreamVtbl;
            owr.refs = 1;
            CHECK(((pSaveOff)msg[0][12])(msg, &owr, 0) == S_OK, "MimeMessage::SaveOffsetTable");
            CHECK(owr.write_calls >= 2 && owr.bad_write_ptr == 0,
                  "H16O-11: SaveOffsetTable guest-range buf (calls=%d bad=%d)", owr.write_calls, owr.bad_write_ptr);

            /* SaveBody */
            HANDLE hroot = NULL;
            CHECK(((pGetBody)msg[0][19])(msg, 0, NULL, &hroot) == S_OK && hroot, "GetBody(root)");
            if (hroot) {
                MockStream bwr;
                memset(&bwr, 0, sizeof(bwr));
                bwr.vtbl = kMockStreamVtbl;
                bwr.refs = 1;
                CHECK(((pSaveBody)msg[0][17])(msg, hroot, 0, &bwr) == S_OK, "MimeMessage::SaveBody");
                CHECK(bwr.write_calls > 0 && bwr.bad_write_ptr == 0,
                      "H16O-11: SaveBody guest-range buf (calls=%d bad=%d)", bwr.write_calls, bwr.bad_write_ptr);
            }
            ((IUnknown *)msg)->lpVtbl->Release((IUnknown *)msg);
        }
    }
}

/* ============================================================================
 * 7. p4_tail_w4.cpp (SIB-H16IO-28, SIB-H16CB2-17): InetComm & ATM helpers
 * ============================================================================ */
static int g_atm_a_hits = 0, g_atm_a_bad = 0;
static int g_atm_w_hits = 0, g_atm_w_bad = 0;

static int WINAPI atm_cb_a(LPCSTR name, int style, LPARAM lp)
{
    (void)style; (void)lp;
    g_atm_a_hits++;
    if (!ptr_in_guest_range(name) || !name[0]) g_atm_a_bad++;
    return 1;
}

static int WINAPI atm_cb_w(LPCWSTR name, int style, LPARAM lp)
{
    (void)style; (void)lp;
    g_atm_w_hits++;
    if (!ptr_in_guest_range(name) || !name[0]) g_atm_w_bad++;
    return 1;
}

static void test_p4_tail_w4(void)
{
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    HMODULE hatm = LoadLibraryA("atmlib.dll");
    CHECK(hic != NULL && hatm != NULL, "load inetcomm & atmlib");
    if (!hic || !hatm) return;

    typedef HRESULT (WINAPI *pGetPropA)(void *, LPCSTR, DWORD, LPSTR *);
    typedef HRESULT (WINAPI *pGetPropW)(void *, LPCSTR, DWORD, LPWSTR *);
    typedef HRESULT (WINAPI *pGetBodyPropA)(void *, HANDLE, LPCSTR, DWORD, LPSTR *);
    typedef HRESULT (WINAPI *pGetBodyPropW)(void *, HANDLE, LPCSTR, DWORD, LPWSTR *);
    typedef HRESULT (WINAPI *pGetRelated)(void *, BYTE, HANDLE *, BYTE *);
    typedef HRESULT (WINAPI *pStripHeaders)(void *, HANDLE, LPCSTR, LPCSTR, void **);
    typedef HRESULT (WINAPI *pEnriched)(UINT, void *, void *);
    typedef HRESULT (WINAPI *pAttachBody)(void *, HANDLE, void **);
    typedef HRESULT (WINAPI *pCreateHdrTbl)(void **);

    pGetPropA fn_gpa = (pGetPropA)(void *)GetProcAddress(hic, "MimeOleGetPropA");
    pGetPropW fn_gpw = (pGetPropW)(void *)GetProcAddress(hic, "MimeOleGetPropW");
    pGetBodyPropA fn_gbpa = (pGetBodyPropA)(void *)GetProcAddress(hic, "MimeOleGetBodyPropA");
    pGetBodyPropW fn_gbpw = (pGetBodyPropW)(void *)GetProcAddress(hic, "MimeOleGetBodyPropW");
    pGetRelated fn_rel = (pGetRelated)(void *)GetProcAddress(hic, "MimeOleGetRelatedSection");
    pStripHeaders fn_strip = (pStripHeaders)(void *)GetProcAddress(hic, "MimeOleStripHeaders");
    pEnriched fn_enr = (pEnriched)(void *)GetProcAddress(hic, "MimeOleConvertEnrichedToHTML");
    pAttachBody fn_att = (pAttachBody)(void *)GetProcAddress(hic, "HrAttachDataFromBodyPart");
    pCreateHdrTbl fn_ht = (pCreateHdrTbl)(void *)GetProcAddress(hic, "MimeOleCreateHeaderTable");
    CHECK(fn_gpa && fn_gpw && fn_gbpa && fn_gbpw && fn_rel && fn_strip && fn_enr && fn_att && fn_ht,
          "inetcomm w4 exports");
    if (!fn_gpa || !fn_gpw || !fn_gbpa || !fn_gbpw || !fn_rel || !fn_strip || !fn_enr || !fn_att || !fn_ht) return;

    void *pg = alloc_page();
    CHECK(pg != NULL, "alloc page for w4");
    if (pg) {
        /* MimeOleGetPropA/W post-AppCall PAGE_NOACCESS */
        MockMimeBody mb;
        memset(&mb, 0, sizeof(mb));
        mb.vtbl = kMockMimeBodyVtbl;
        mb.refs = 1;

        mb.page_on_getprop = pg;
        CHECK(fn_gpa(&mb, "Subject", 0, (LPSTR *)pg) == E_POINTER, "SIB-H16IO-28: MimeOleGetPropA PAGE_NOACCESS -> E_POINTER");
        make_rw(pg);
        mb.page_on_getprop = pg;
        CHECK(fn_gpw(&mb, "Subject", 0, (LPWSTR *)pg) == E_POINTER, "SIB-H16IO-28: MimeOleGetPropW PAGE_NOACCESS -> E_POINTER");

        /* MimeOleGetBodyPropA/W post-AppCall PAGE_NOACCESS */
        MockMimeTree mt;
        memset(&mt, 0, sizeof(mt));
        mt.vtbl = kMockMimeTreeVtbl;
        mt.refs = 1;

        make_rw(pg);
        mt.page_on_getbodyprop = pg;
        CHECK(fn_gbpa(&mt, (HANDLE)(uintptr_t)1, "Subject", 0, (LPSTR *)pg) == E_POINTER,
              "SIB-H16IO-28: MimeOleGetBodyPropA PAGE_NOACCESS -> E_POINTER");
        make_rw(pg);
        mt.page_on_getbodyprop = pg;
        CHECK(fn_gbpw(&mt, (HANDLE)(uintptr_t)1, "Subject", 0, (LPWSTR *)pg) == E_POINTER,
              "SIB-H16IO-28: MimeOleGetBodyPropW PAGE_NOACCESS -> E_POINTER");

        /* MimeOleGetRelatedSection: IsContentType & ToMultipart guest-range strings + PAGE_NOACCESS */
        make_rw(pg);
        mt.isct_ret = S_OK;
        mt.page_on_isct = pg;
        CHECK(fn_rel(&mt, 0, (HANDLE *)pg, NULL) == E_POINTER,
              "SIB-H16IO-28: MimeOleGetRelatedSection(is_rel) PAGE_NOACCESS -> E_POINTER");

        make_rw(pg);
        mt.isct_ret = S_FALSE;
        mt.page_on_isct = NULL;
        mt.page_on_tomp = pg;
        CHECK(fn_rel(&mt, 1, (HANDLE *)pg, NULL) == E_POINTER,
              "SIB-H16IO-28: MimeOleGetRelatedSection(ToMultipart) PAGE_NOACCESS -> E_POINTER");
        CHECK(mt.isct_calls >= 2 && mt.tomp_calls == 1 && mt.bad_rodata_ptr == 0,
              "SIB-H16CB2-17: MimeOleGetRelatedSection guest-range strings (isct=%d tomp=%d bad=%d)",
              mt.isct_calls, mt.tomp_calls, mt.bad_rodata_ptr);

        /* MimeOleStripHeaders post-AppCall *ppStream PAGE_NOACCESS */
        make_rw(pg);
        MockStream ms;
        memset(&ms, 0, sizeof(ms));
        ms.vtbl = kMockStreamVtbl;
        ms.refs = 1;
        mb.getdata_stream = &ms;
        mb.page_on_getdata = pg;
        mt.bind_body = &mb;
        CHECK(fn_strip(&mt, (HANDLE)(uintptr_t)1, NULL, NULL, (void **)pg) == E_POINTER,
              "SIB-H16IO-28: MimeOleStripHeaders PAGE_NOACCESS -> E_POINTER");
        CHECK(ms.refs == 1, "MimeOleStripHeaders released stream on poke fault (refs=%ld)", (long)ms.refs);

        /* HrAttachDataFromBodyPart post-AppCall *ppAttach PAGE_NOACCESS */
        make_rw(pg);
        mb.page_on_getdata = NULL;
        mt.page_on_bind = pg;
        CHECK(fn_att(&mt, (HANDLE)(uintptr_t)1, (void **)pg) == E_POINTER,
              "SIB-H16IO-28: HrAttachDataFromBodyPart PAGE_NOACCESS -> E_POINTER");
        CHECK(ms.refs == 1, "HrAttachDataFromBodyPart released attach stream on poke fault (refs=%ld)", (long)ms.refs);
        CHECK(mt.bad_rodata_ptr == 0, "R1#3: BindToObject REFIID in guest range (bad=%d)", mt.bad_rodata_ptr);

        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* MimeOleConvertEnrichedToHTML guest-range output buffer */
    {
        static const char kEnr[] = "<bold>hi</bold>";
        MockStream in_s, out_s;
        memset(&in_s, 0, sizeof(in_s));
        memset(&out_s, 0, sizeof(out_s));
        in_s.vtbl = kMockStreamVtbl; in_s.refs = 1;
        in_s.read_data = (const BYTE *)kEnr; in_s.read_len = (ULONG)(sizeof(kEnr) - 1);
        out_s.vtbl = kMockStreamVtbl; out_s.refs = 1;
        CHECK(fn_enr(0, &in_s, &out_s) == S_OK, "MimeOleConvertEnrichedToHTML");
        CHECK(out_s.write_calls > 0 && out_s.bad_write_ptr == 0,
              "SIB-H16CB2-17: MimeOleConvertEnrichedToHTML guest-range buf (calls=%d bad=%d)",
              out_s.write_calls, out_s.bad_write_ptr);
    }

    /* MimeHeaderTable::Save guest-range output buffer */
    {
        VObj ht = NULL;
        CHECK(fn_ht((void **)&ht) == S_OK && ht, "MimeOleCreateHeaderTable");
        if (ht) {
            typedef HRESULT (WINAPI *pAppendRow)(void *, LPCSTR, DWORD, LPCSTR, ULONG, HANDLE *);
            typedef HRESULT (WINAPI *pSave)(void *, void *, BOOL);
            HANDLE hrw = NULL;
            CHECK(((pAppendRow)ht[0][11])(ht, "X-Test", 0, "val", 3, &hrw) == S_OK, "AppendRow");
            MockStream out_s;
            memset(&out_s, 0, sizeof(out_s));
            out_s.vtbl = kMockStreamVtbl; out_s.refs = 1;
            CHECK(((pSave)ht[0][6])(ht, &out_s, TRUE) == S_OK, "MimeHeaderTable::Save");
            CHECK(out_s.write_calls > 0 && out_s.bad_write_ptr == 0,
                  "SIB-H16CB2-17: MimeHeaderTable::Save guest-range buf (calls=%d bad=%d)",
                  out_s.write_calls, out_s.bad_write_ptr);
            ((IUnknown *)ht)->lpVtbl->Release((IUnknown *)ht);
        }
    }

    /* ATMEnumFontsA / ATMEnumFontsW guest-range callback strings */
    {
        typedef int (WINAPI *pAddA)(LPCSTR, LPCSTR, int);
        typedef int (WINAPI *pEnumA)(void *, LPARAM);
        typedef int (WINAPI *pEnumW)(void *, LPARAM);
        pAddA fn_add = (pAddA)(void *)GetProcAddress(hatm, "ATMAddFontA");
        pEnumA fn_ea = (pEnumA)(void *)GetProcAddress(hatm, "ATMEnumFontsA");
        pEnumW fn_ew = (pEnumW)(void *)GetProcAddress(hatm, "ATMEnumFontsW");
        CHECK(fn_add && fn_ea && fn_ew, "atmlib exports");
        if (fn_add && fn_ea && fn_ew) {
            CHECK(fn_add("C:\\h16font.pfm", "C:\\h16font.pfb", 0) == 0, "ATMAddFontA");
            g_atm_a_hits = g_atm_a_bad = g_atm_w_hits = g_atm_w_bad = 0;
            fn_ea((void *)atm_cb_a, 0);
            fn_ew((void *)atm_cb_w, 0);
            CHECK(g_atm_a_hits > 0 && g_atm_a_bad == 0,
                  "SIB-H16CB2-17: ATMEnumFontsA guest-range ptr (hits=%d bad=%d)", g_atm_a_hits, g_atm_a_bad);
            CHECK(g_atm_w_hits > 0 && g_atm_w_bad == 0,
                  "SIB-H16CB2-17: ATMEnumFontsW guest-range ptr (hits=%d bad=%d)", g_atm_w_hits, g_atm_w_bad);
        }
    }
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_comdlg_pagesetup();
    test_track_mouse_event();
    test_difxapi();
    test_stdctrls_wordbreak();
    test_ro_propertyset();
    test_p4_satellites();
    test_p4_tail_w4();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H16_P6SAT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_P6SAT_1440 OK\n");
    return 0;
}

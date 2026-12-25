/* Wave 1412: regression pins for pre-existing test failures, runtime fixes, and direct PropVariantClear/Copy paths. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pfn_NtQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef HRESULT (WINAPI *pfn_OleCreateLinkFromDataEx)(IDataObject *, REFIID, DWORD, DWORD, ULONG, DWORD *, FORMATETC *, IAdviseSink *, DWORD *, IOleClientSite *, IStorage *, void **);
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateAttributes)(IMFAttributes **, UINT32);
typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(IMFMediaType **);
typedef HRESULT (WINAPI *pfn_MFSerializeAttributesToStream)(IMFAttributes *, DWORD, IStream *);
typedef HRESULT (WINAPI *pfn_MFDeserializeAttributesFromStream)(IMFAttributes *, DWORD, IStream *);

/* ---------------- 1. ProcessExecuteFlags (0x1 | 0x8 == 9) ---------------- */
static void test_execute_flags(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pfn_NtQIP qip = (pfn_NtQIP)GetProcAddress(nt, "NtQueryInformationProcess");
    CHECK(qip != NULL, "NtQueryInformationProcess resolved");
    if (!qip) return;
    ULONG ef = 0, rl = 0;
#ifdef _WIN64
    const ULONG want_ef = 0x1u | 0x4u | 0x8u;
#else
    const ULONG want_ef = 0x1u | 0x8u;
#endif
    NTSTATUS_ st = qip(GetCurrentProcess(), 34 /* ProcessExecuteFlags */, &ef, sizeof ef, &rl);
    CHECK(st == 0 && ef == want_ef,
          "ProcessExecuteFlags st=%#lx ef=%#lx want=%#lx",
          (unsigned long)st, (unsigned long)ef, (unsigned long)want_ef);
    DWORD depf = 0; BOOL perm = FALSE;
    /* Win11 26100 i386 /NXCOMPAT binaries report PROCESS_DEP_ENABLE | PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION (3)
     * (recorded: run28/p66_sweep441_win26100_x86.tsv:58-77 "dep=3,1", own-tests/classified.tsv:21599, tests/threads.c:894). */
    const DWORD want_depf = sizeof(void *) == 8 ? PROCESS_DEP_ENABLE : (PROCESS_DEP_ENABLE | PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION);
    CHECK(GetProcessDEPPolicy(GetCurrentProcess(), &depf, &perm) && depf == want_depf && perm == TRUE,
          "GetProcessDEPPolicy depf=%#lx want=%#lx perm=%d", (unsigned long)depf, (unsigned long)want_depf, perm);
}

/* ---------------- 2. OleCreateLinkFromData(Ex) vs OleCreateFromData ---------------- */
static void test_ole_link_from_data(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize %#lx", (unsigned long)hr);
    HMODULE ole32 = GetModuleHandleW(L"ole32.dll");
    pfn_OleCreateLinkFromDataEx pLinkEx = (pfn_OleCreateLinkFromDataEx)GetProcAddress(ole32, "OleCreateLinkFromDataEx");
    CHECK(pLinkEx != NULL, "OleCreateLinkFromDataEx resolved");

    IStorage *stg = NULL;
    IMoniker *mk = NULL;
    CHECK(StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg) == S_OK && stg, "StgCreateDocfile");
    CHECK(CreateFileMoniker(L"c:\\dir\\w1412.txt", &mk) == S_OK && mk, "CreateFileMoniker");
    if (!stg || !mk) { if (mk) IMoniker_Release(mk); if (stg) IStorage_Release(stg); OleUninitialize(); return; }

    IDataObject *src = NULL;
    hr = OleCreateLink(mk, &IID_IDataObject, OLERENDER_NONE, NULL, NULL, stg, (void **)&src);
    CHECK(hr == S_OK && src, "OleCreateLink -> IDataObject: %#lx", (unsigned long)hr);
    if (src) {
        /* OleCreateFromData MUST still reject a non-embedding IDataObject with DV_E_FORMATETC */
        void *emb = (void *)1;
        hr = OleCreateFromData(src, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, stg, &emb);
        CHECK(hr == DV_E_FORMATETC && emb == NULL, "OleCreateFromData non-embed hr=%#lx out=%p", (unsigned long)hr, emb);

        /* OleCreateLinkFromData MUST succeed without embed formats */
        void *lnk = NULL;
        hr = OleCreateLinkFromData(src, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, stg, &lnk);
        CHECK(hr == S_OK && lnk != NULL, "OleCreateLinkFromData hr=%#lx lnk=%p", (unsigned long)hr, lnk);
        if (lnk) IUnknown_Release((IUnknown *)lnk);

        /* OleCreateLinkFromDataEx with a cached format MUST succeed too */
        if (pLinkEx) {
            FORMATETC fmt = { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            DWORD advf = 0;
            void *lnk2 = NULL;
            hr = pLinkEx(src, &IID_IOleObject, 0, OLERENDER_FORMAT, 1, &advf, &fmt, NULL, NULL, NULL, stg, &lnk2);
            CHECK(hr == S_OK && lnk2 != NULL, "OleCreateLinkFromDataEx hr=%#lx lnk2=%p", (unsigned long)hr, lnk2);
            if (lnk2) IUnknown_Release((IUnknown *)lnk2);
        }

        /* Invalid-arg checks on OleCreateLinkFromData */
        void *bad = (void *)1;
        CHECK(OleCreateLinkFromData(NULL, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, stg, &bad) == E_INVALIDARG && bad == NULL,
              "OleCreateLinkFromData(NULL src) clears out");
        bad = (void *)1;
        CHECK(OleCreateLinkFromData(src, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, NULL, &bad) == E_INVALIDARG && bad == NULL,
              "OleCreateLinkFromData(NULL stg) clears out");
        CHECK(OleCreateLinkFromData(src, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, stg, NULL) == E_INVALIDARG,
              "OleCreateLinkFromData(NULL out)");

        IDataObject_Release(src);
    }
    IMoniker_Release(mk);
    IStorage_Release(stg);
    OleUninitialize();
}

/* ---------------- 3. WM_MOUSEACTIVATE on child of active top-level + GR_USEROBJECTS_PEAK ---------------- */
static int g_child_ma = 0, g_parent_ma = 0, g_child_down = 0, g_child_sc = 0, g_top_ma = 0;
static LRESULT g_child_ma_ret = 0;
static HWND g_mt = NULL, g_child = NULL;

static LRESULT CALLBACK ma_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MOUSEACTIVATE) {
        if (h == g_child) {
            g_child_ma++;
            if (g_child_ma_ret) return g_child_ma_ret;
        } else if (h == g_mt) {
            if (g_child_ma) g_parent_ma++;
            else g_top_ma++;
        }
    } else if (m == WM_LBUTTONDOWN && h == g_child) {
        g_child_down++;
    } else if (m == WM_SETCURSOR && h == g_child && HIWORD(lp) == WM_LBUTTONDOWN) {
        g_child_sc++;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void click_pt(int x, int y)
{
    SetCursorPos(x, y);
    INPUT in[2];
    memset(in, 0, sizeof in);
    in[0].type = INPUT_MOUSE; in[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    in[1].type = INPUT_MOUSE; in[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    SendInput(2, in, sizeof in[0]);
}

static void test_mouseactivate_and_user_peak(void)
{
    HANDLE me = GetCurrentProcess();
    DWORD u0 = GetGuiResources(me, GR_USEROBJECTS);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = ma_proc;
    wc.lpszClassName = L"W1412MouseAct";
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    RegisterClassW(&wc);

    g_mt = CreateWindowExW(0, L"W1412MouseAct", L"top", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 240, 180, NULL, NULL, NULL, NULL);
    g_child = CreateWindowExW(0, L"W1412MouseAct", L"", WS_CHILD | WS_VISIBLE, 20, 20, 80, 60, g_mt, (HMENU)1, NULL, NULL);
    pump();

    DWORD u_live = GetGuiResources(me, GR_USEROBJECTS);
    DWORD u_peak = GetGuiResources(me, GR_USEROBJECTS_PEAK);
    CHECK(g_mt && g_child && u_live >= u0 + 2 && u_peak >= u_live,
          "GR_USEROBJECTS live=%lu peak=%lu base=%lu", (unsigned long)u_live, (unsigned long)u_peak, (unsigned long)u0);
    CHECK(GetActiveWindow() == g_mt, "top-level window is active");

    /* Clicking child of ALREADY ACTIVE top-level MUST send WM_MOUSEACTIVATE to child (and bubble to parent) */
    POINT p = { 10, 10 };
    ClientToScreen(g_child, &p);
    g_child_ma = g_parent_ma = g_child_down = g_child_sc = g_top_ma = 0;
    g_child_ma_ret = 0;
    click_pt(p.x, p.y);
    pump();
    CHECK(g_child_ma == 1 && g_parent_ma == 1 && g_child_sc >= 1 && g_child_down == 1,
          "active-parent child click: child_ma=%d parent_ma=%d sc=%d down=%d",
          g_child_ma, g_parent_ma, g_child_sc, g_child_down);

    /* MA_NOACTIVATEANDEAT on child of active top-level MUST eat WM_LBUTTONDOWN while still sending WM_SETCURSOR */
    g_child_ma = g_parent_ma = g_child_down = g_child_sc = 0;
    g_child_ma_ret = MA_NOACTIVATEANDEAT;
    click_pt(p.x, p.y);
    pump();
    CHECK(g_child_ma == 1 && g_child_sc >= 1 && g_child_down == 0,
          "MA_NOACTIVATEANDEAT on active-parent child: child_ma=%d sc=%d down=%d",
          g_child_ma, g_child_sc, g_child_down);

    /* Clicking active top-level client area directly MUST NOT send WM_MOUSEACTIVATE */
    POINT pt_top = { 160, 100 };
    ClientToScreen(g_mt, &pt_top);
    g_child_ma = g_parent_ma = g_top_ma = 0;
    g_child_ma_ret = 0;
    click_pt(pt_top.x, pt_top.y);
    pump();
    CHECK(g_top_ma == 0, "active top-level click must not send WM_MOUSEACTIVATE (got %d)", g_top_ma);

    DestroyWindow(g_child);
    DestroyWindow(g_mt);
    g_child = g_mt = NULL;

    /* GR_USEROBJECTS_PEAK MUST NOT drop after DestroyWindow */
    DWORD u_after = GetGuiResources(me, GR_USEROBJECTS);
    DWORD u_peak_after = GetGuiResources(me, GR_USEROBJECTS_PEAK);
    CHECK(u_after == u0 && u_peak_after >= u_live,
          "GR_USEROBJECTS_PEAK persisted after destroy: after=%lu base=%lu peak=%lu want>=%lu",
          (unsigned long)u_after, (unsigned long)u0, (unsigned long)u_peak_after, (unsigned long)u_live);
}

/* ---------------- 4. Direct tt_PropVariantClear / tt_PropVariantCopy paths (mf_attr / mfplat) ---------------- */
static void test_propvariant_direct_paths(void)
{
    /* Direct PropVariantCopy / PropVariantClear on VT_LPWSTR & VT_BLOB */
    PROPVARIANT src, dst;
    memset(&src, 0, sizeof src);
    memset(&dst, 0, sizeof dst);
    const WCHAR *msg = L"wave_1412_direct_propvariant";
    size_t cb = (wcslen(msg) + 1) * sizeof(WCHAR);
    src.vt = VT_LPWSTR;
    src.pwszVal = (LPWSTR)CoTaskMemAlloc(cb);
    memcpy(src.pwszVal, msg, cb);
    CHECK(PropVariantCopy(&dst, &src) == S_OK && dst.vt == VT_LPWSTR && dst.pwszVal != src.pwszVal && !wcscmp(dst.pwszVal, msg),
          "PropVariantCopy VT_LPWSTR");
    CHECK(PropVariantClear(&src) == S_OK && src.vt == VT_EMPTY, "PropVariantClear src");
    CHECK(PropVariantClear(&dst) == S_OK && dst.vt == VT_EMPTY, "PropVariantClear dst");

    /* MF attributes: Compare, CopyAllItems, MFSerializeAttributesToStream, MFCreateMediaType::IsEqual */
    HMODULE mf = LoadLibraryW(L"mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary(mfplat.dll)");
    if (!mf) return;
    pfn_MFStartup pStartup = (pfn_MFStartup)GetProcAddress(mf, "MFStartup");
    pfn_MFShutdown pShutdown = (pfn_MFShutdown)GetProcAddress(mf, "MFShutdown");
    pfn_MFCreateAttributes pCreateAttr = (pfn_MFCreateAttributes)GetProcAddress(mf, "MFCreateAttributes");
    pfn_MFCreateMediaType pCreateMT = (pfn_MFCreateMediaType)GetProcAddress(mf, "MFCreateMediaType");
    pfn_MFSerializeAttributesToStream pSer = (pfn_MFSerializeAttributesToStream)GetProcAddress(mf, "MFSerializeAttributesToStream");
    pfn_MFDeserializeAttributesFromStream pDeser = (pfn_MFDeserializeAttributesFromStream)GetProcAddress(mf, "MFDeserializeAttributesFromStream");
    CHECK(pStartup && pShutdown && pCreateAttr && pCreateMT && pSer && pDeser, "mfplat exports resolved");
    if (pStartup && pShutdown && pCreateAttr && pCreateMT && pSer && pDeser) {
        CHECK(pStartup(MF_VERSION, MFSTARTUP_NOSOCKET) == S_OK, "MFStartup");
        static const GUID k1 = { 0x14120001, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        static const GUID k2 = { 0x14120002, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        IMFAttributes *a = NULL, *b = NULL, *c = NULL;
        CHECK(pCreateAttr(&a, 4) == S_OK && pCreateAttr(&b, 4) == S_OK && pCreateAttr(&c, 4) == S_OK, "MFCreateAttributes");
        if (a && b && c) {
            BYTE blob[6] = { 10, 20, 30, 40, 50, 60 };
            CHECK(IMFAttributes_SetString(a, &k1, L"hello-1412") == S_OK, "SetString");
            CHECK(IMFAttributes_SetBlob(a, &k2, blob, sizeof blob) == S_OK, "SetBlob");
            CHECK(IMFAttributes_CopyAllItems(a, b) == S_OK, "CopyAllItems");
            BOOL eq = FALSE;
            CHECK(IMFAttributes_Compare(a, b, MF_ATTRIBUTES_MATCH_ALL_ITEMS, &eq) == S_OK && eq == TRUE, "Compare ALL_ITEMS");
            eq = FALSE;
            CHECK(IMFAttributes_Compare(a, b, MF_ATTRIBUTES_MATCH_INTERSECTION, &eq) == S_OK && eq == TRUE, "Compare INTERSECTION");

            IStream *stm = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
            if (stm) {
                CHECK(pSer(a, 0, stm) == S_OK, "MFSerializeAttributesToStream");
                LARGE_INTEGER zero = { { 0, 0 } };
                IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                CHECK(pDeser(c, 0, stm) == S_OK, "MFDeserializeAttributesFromStream");
                eq = FALSE;
                CHECK(IMFAttributes_Compare(a, c, MF_ATTRIBUTES_MATCH_ALL_ITEMS, &eq) == S_OK && eq == TRUE, "Round-trip serialized attrs equal");
                IStream_Release(stm);
            }
        }
        if (a) IMFAttributes_Release(a);
        if (b) IMFAttributes_Release(b);
        if (c) IMFAttributes_Release(c);

        /* IMFMediaType::IsEqual exercises mfplat.cpp data_match -> tt_PropVariantClear */
        static const GUID g_MF_MT_MAJOR_TYPE = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
        static const GUID g_MFMediaType_Video = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        IMFMediaType *mt1 = NULL, *mt2 = NULL;
        CHECK(pCreateMT(&mt1) == S_OK && pCreateMT(&mt2) == S_OK, "MFCreateMediaType");
        if (mt1 && mt2) {
            IMFMediaType_SetGUID(mt1, &g_MF_MT_MAJOR_TYPE, &g_MFMediaType_Video);
            IMFMediaType_SetGUID(mt2, &g_MF_MT_MAJOR_TYPE, &g_MFMediaType_Video);
            IMFMediaType_SetString(mt1, &k1, L"fmt");
            IMFMediaType_SetString(mt2, &k1, L"fmt");
            DWORD fl = 0;
            CHECK(IMFMediaType_IsEqual(mt1, mt2, &fl) == S_OK && (fl & 5) == 5, "IMFMediaType::IsEqual fl=%#lx", (unsigned long)fl);
        }
        if (mt1) IMFMediaType_Release(mt1);
        if (mt2) IMFMediaType_Release(mt2);
        pShutdown();
    }
    FreeLibrary(mf);
}

/* ---------------- 5. SafeArrayGetElement / PutElement (oleaut32 i386 fix) ---------------- */
static void test_safearray_2d(void)
{
    SAFEARRAYBOUND bounds[2] = { { 3, 1 }, { 4, -2 } };
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 2, bounds);
    CHECK(sa != NULL, "SafeArrayCreate 2D");
    if (!sa) return;
    LONG idx[2] = { 3, 1 };
    LONG val = 0x1412, out = 0;
    CHECK(SafeArrayPutElement(sa, idx, &val) == S_OK, "SafeArrayPutElement");
    CHECK(SafeArrayGetElement(sa, idx, &out) == S_OK && out == 0x1412, "SafeArrayGetElement out=%#lx", (unsigned long)out);
    SafeArrayDestroy(sa);
}

int main(void)
{
    test_execute_flags();
    test_ole_link_from_data();
    test_mouseactivate_and_user_peak();
    test_propvariant_direct_paths();
    test_safearray_2d();
    if (g_fail) {
        printf("WAVE_1412_PREEXIST_FIXES FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1412_PREEXIST_FIXES OK\n");
    return 0;
}

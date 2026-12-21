/*
 * Wave L (1439) regression test: Hunt-6 & sibling hardening.
 * Pins:
 *  1. richedit: cbSize boundary / unmapped buffer rejection, bad guest COM pointers in
 *     CreateTextServices (unmapped host, NULL/bad lpVtbl, bad outer, bogus TxGetCharFormat),
 *     and post-WM_NCDESTROY suppression of spurious EN_CHANGE / EN_SELCHANGE / EN_REQUESTRESIZE
 *     when parent destroys the RichEdit control during EN_UPDATE.
 *  2. oleaut32: SysAllocStringByteLen / SysFreeString (0-XMM fast path, empty/odd/cached/large
 *     sizes & reuse cycles) and SafeArrayLock/Unlock/AccessData/UnaccessData/GetLBound/GetUBound/
 *     PtrOfIndex (valid, bad index, NULL & unmapped pointer rejection).
 *  3. p2_launcher_ui_classes: HwndIdentityWire & HmenuIdentityWire cross-arch 24-byte wire layout
 *     via IAccPropServices::Compose*IdentityString / Decompose*IdentityString, plus deferred
 *     UIAnimationTransitionImpl publish in CreateDiscreteTransition/CreateLinearTransitionFromSpeed/
 *     CreateSinusoidalTransitionFromRange.
 *  4. mftransform: WMV Decoder MFT with extreme MF_MT_FRAME_SIZE does not wrap 32-bit stride/sample
 *     size on GetOutputAvailableType.
 *  5. dinput: DirectInput8Create rejects bad outer IUnknown pointer with DIERR_INVALIDPARAM cleanly.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <richedit.h>
#include <mfapi.h>
#include <mftransform.h>
#include <pdh.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. richedit: cbSize boundary, bad guest COM, post-WM_NCDESTROY ---- */
static int g_en_update = 0;
static int g_en_change = 0;
static int g_en_selchange = 0;
static int g_en_reqresize = 0;
static HWND g_re_destroy_target = NULL;

static LRESULT CALLBACK re_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND && (HWND)lp == g_re_destroy_target) {
        WORD code = HIWORD(wp);
        if (code == EN_UPDATE) {
            g_en_update++;
            HWND dead = g_re_destroy_target;
            g_re_destroy_target = NULL;
            DestroyWindow(dead);
            return 0;
        }
        if (code == EN_CHANGE) {
            g_en_change++;
            return 0;
        }
    } else if (m == WM_NOTIFY && lp) {
        const NMHDR *nh = (const NMHDR *)lp;
        if (nh->code == EN_SELCHANGE) g_en_selchange++;
        else if (nh->code == EN_REQUESTRESIZE) g_en_reqresize++;
    }
    return DefWindowProcW(h, m, wp, lp);
}

typedef struct BadHostVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad[40];
} BadHostVtbl;

typedef struct BadHost {
    const BadHostVtbl *lpVtbl;
} BadHost;

static HRESULT WINAPI bh_qi(void *p, REFIID r, void **o) { (void)p; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI bh_ar(void *p) { (void)p; return 1; }
static ULONG   WINAPI bh_rl(void *p) { (void)p; return 1; }

static const GUID MY_IID_IRichEditOle =
    { 0x00020d00, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_ITextDocument =
    { 0x8cc497c0, 0xa1df, 0x11ce, { 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d } };

typedef struct HostileOuterVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} HostileOuterVtbl;

typedef struct HostileOuter {
    const HostileOuterVtbl *lpVtbl;
    LONG refs;
} HostileOuter;

static HRESULT WINAPI ho_qi(void *p, REFIID r, void **o) { (void)p; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI ho_ar(void *p) { return (ULONG)InterlockedIncrement(&((HostileOuter *)p)->refs); }
static ULONG   WINAPI ho_rl(void *p) { return (ULONG)InterlockedDecrement(&((HostileOuter *)p)->refs); }

static void test_richedit_hardening(void)
{
    HMODULE re = LoadLibraryA("riched20.dll");
    CHECK(re != NULL, "LoadLibraryA(riched20.dll) failed");
    if (!re) return;

    /* 1a. CreateTextServices bad guest COM pointers + hostile outer aggregation */
    typedef HRESULT (WINAPI *fn_CreateTextServices)(IUnknown *, void *, IUnknown **);
    fn_CreateTextServices pCTS = (fn_CreateTextServices)GetProcAddress(re, "CreateTextServices");
    CHECK(pCTS != NULL, "GetProcAddress(CreateTextServices) failed");
    if (pCTS) {
        IUnknown *unk = (IUnknown *)(uintptr_t)0xdeadbeef;
        HRESULT hr = pCTS(NULL, (void *)(uintptr_t)0x1000, &unk);
        CHECK(FAILED(hr) && unk == NULL, "CreateTextServices(bad host) hr=0x%08lx unk=%p", (unsigned long)hr, (void *)unk);

        BadHost null_vtbl = { NULL };
        hr = pCTS(NULL, &null_vtbl, &unk);
        CHECK(FAILED(hr) && unk == NULL, "CreateTextServices(null vtbl) hr=0x%08lx", (unsigned long)hr);

        BadHost bad_vtbl = { (const BadHostVtbl *)(uintptr_t)0x1000 };
        hr = pCTS(NULL, &bad_vtbl, &unk);
        CHECK(FAILED(hr) && unk == NULL, "CreateTextServices(bad vtbl) hr=0x%08lx", (unsigned long)hr);

        BadHostVtbl ok_vtbl;
        memset(&ok_vtbl, 0, sizeof(ok_vtbl));
        ok_vtbl.QueryInterface = bh_qi;
        ok_vtbl.AddRef = bh_ar;
        ok_vtbl.Release = bh_rl;
        BadHost ok_host = { &ok_vtbl };
        hr = pCTS((IUnknown *)(uintptr_t)0x1000, &ok_host, &unk);
        CHECK(FAILED(hr) && unk == NULL, "CreateTextServices(bad outer) hr=0x%08lx", (unsigned long)hr);

        hr = pCTS(NULL, &ok_host, &unk);
        CHECK(SUCCEEDED(hr) && unk != NULL, "CreateTextServices(valid host) failed hr=0x%08lx", (unsigned long)hr);
        if (unk) IUnknown_Release(unk);

        /* Aggregated CreateTextServices with NULL outer AddRef: QI must fail E_UNEXPECTED and zero *out */
        HostileOuterVtbl null_addref_vtbl = { ho_qi, NULL, ho_rl };
        HostileOuter null_addref_outer = { &null_addref_vtbl, 1 };
        unk = NULL;
        hr = pCTS((IUnknown *)&null_addref_outer, &ok_host, &unk);
        CHECK(SUCCEEDED(hr) && unk != NULL, "CreateTextServices(null-addref outer) failed hr=0x%08lx", (unsigned long)hr);
        if (unk) {
            void *p = (void *)(uintptr_t)0xdeadbeef;
            hr = IUnknown_QueryInterface(unk, &MY_IID_IRichEditOle, &p);
            CHECK(hr == E_UNEXPECTED && p == NULL, "QI(IRichEditOle, null outer AddRef) hr=0x%08lx p=%p", (unsigned long)hr, p);
            p = (void *)(uintptr_t)0xdeadbeef;
            hr = IUnknown_QueryInterface(unk, &MY_IID_ITextDocument, &p);
            CHECK(hr == E_UNEXPECTED && p == NULL, "QI(ITextDocument, null outer AddRef) hr=0x%08lx p=%p", (unsigned long)hr, p);
            IUnknown_Release(unk);
        }

        /* Aggregated IRichEditOle & ITextDocument delegating to outer whose slots become NULL */
        HostileOuterVtbl dyn_vtbl = { ho_qi, ho_ar, ho_rl };
        HostileOuter dyn_outer = { &dyn_vtbl, 1 };
        unk = NULL;
        hr = pCTS((IUnknown *)&dyn_outer, &ok_host, &unk);
        CHECK(SUCCEEDED(hr) && unk != NULL, "CreateTextServices(dyn outer) failed hr=0x%08lx", (unsigned long)hr);
        if (unk) {
            IUnknown *reo = NULL, *doc = NULL;
            CHECK(IUnknown_QueryInterface(unk, &MY_IID_IRichEditOle, (void **)&reo) == S_OK && reo != NULL, "QI(IRichEditOle) failed");
            CHECK(IUnknown_QueryInterface(unk, &MY_IID_ITextDocument, (void **)&doc) == S_OK && doc != NULL, "QI(ITextDocument) failed");
            CHECK(dyn_outer.refs == 3, "outer refs expected 3, got %ld", (long)dyn_outer.refs);

            dyn_vtbl.QueryInterface = NULL;
            dyn_vtbl.AddRef = NULL;
            dyn_vtbl.Release = NULL;
            if (reo) {
                void *q = (void *)(uintptr_t)0xdeadbeef;
                CHECK(IUnknown_QueryInterface(reo, &IID_IUnknown, &q) == E_UNEXPECTED && q == NULL, "ole_qi(null slot) failed");
                CHECK(IUnknown_AddRef(reo) == 0, "ole_addref(null slot) expected 0");
                CHECK(IUnknown_Release(reo) == 0, "ole_release(null slot) expected 0");
            }
            if (doc) {
                void *q = (void *)(uintptr_t)0xdeadbeef;
                CHECK(IUnknown_QueryInterface(doc, &IID_IUnknown, &q) == E_UNEXPECTED && q == NULL, "TomDoc QI(null slot) failed");
                CHECK(IUnknown_AddRef(doc) == 0, "TomDoc AddRef(null slot) expected 0");
                CHECK(IUnknown_Release(doc) == 0, "TomDoc Release(null slot) expected 0");
            }
            IUnknown_Release(unk);
        }
    }

    /* 1b. cbSize boundary validation on CHARFORMAT/PARAFORMAT */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = re_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveL_REParent_1439";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"WaveL_REParent_1439", L"", WS_POPUP | WS_VISIBLE,
                                  0, 0, 240, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowExW(parent) failed");
    if (parent) {
        HWND edit = CreateWindowExW(0, L"RichEdit20W", L"", WS_CHILD | WS_VISIBLE | ES_MULTILINE,
                                    0, 0, 200, 80, parent, (HMENU)(UINT_PTR)101, wc.hInstance, NULL);
        CHECK(edit != NULL, "CreateWindowExW(RichEdit20W) failed");
        if (edit) {
            CHARFORMAT2W cf;
            memset(&cf, 0, sizeof(cf));
            cf.cbSize = 12; /* bogus cbSize */
            CHECK(SendMessageW(edit, EM_GETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf) == 0, "EM_GETCHARFORMAT bogus cbSize should fail");
            CHECK(SendMessageW(edit, EM_SETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf) == 0, "EM_SETCHARFORMAT bogus cbSize should fail");
            CHECK(SendMessageW(edit, EM_GETCHARFORMAT, SCF_DEFAULT, (LPARAM)0x1000) == 0, "EM_GETCHARFORMAT bad ptr should fail");

            cf.cbSize = sizeof(CHARFORMAT2W);
            cf.dwMask = CFM_BOLD | CFM_SIZE;
            cf.dwEffects = CFE_BOLD;
            cf.yHeight = 240;
            CHECK(SendMessageW(edit, EM_SETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf) != 0, "EM_SETCHARFORMAT valid failed");
            CHARFORMAT2W cf_out;
            memset(&cf_out, 0, sizeof(cf_out));
            cf_out.cbSize = sizeof(CHARFORMAT2W);
            LRESULT mask = SendMessageW(edit, EM_GETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf_out);
            CHECK((mask & CFM_BOLD) && (cf_out.dwEffects & CFE_BOLD) && cf_out.yHeight == 240,
                  "EM_GETCHARFORMAT round-trip mismatch mask=0x%lx eff=0x%lx h=%ld",
                  (unsigned long)mask, (unsigned long)cf_out.dwEffects, (long)cf_out.yHeight);

            PARAFORMAT2 pf;
            memset(&pf, 0, sizeof(pf));
            pf.cbSize = 8; /* bogus */
            CHECK(SendMessageW(edit, EM_GETPARAFORMAT, 0, (LPARAM)&pf) == 0, "EM_GETPARAFORMAT bogus cbSize should fail");
            CHECK(SendMessageW(edit, EM_SETPARAFORMAT, 0, (LPARAM)&pf) == 0, "EM_SETPARAFORMAT bogus cbSize should fail");

            pf.cbSize = sizeof(PARAFORMAT2);
            pf.dwMask = PFM_ALIGNMENT;
            pf.wAlignment = PFA_CENTER;
            CHECK(SendMessageW(edit, EM_SETPARAFORMAT, 0, (LPARAM)&pf) != 0, "EM_SETPARAFORMAT valid failed");
            PARAFORMAT2 pf_out;
            memset(&pf_out, 0, sizeof(pf_out));
            pf_out.cbSize = sizeof(PARAFORMAT2);
            SendMessageW(edit, EM_GETPARAFORMAT, 0, (LPARAM)&pf_out);
            CHECK(pf_out.wAlignment == PFA_CENTER, "EM_GETPARAFORMAT round-trip expected PFA_CENTER, got %u", pf_out.wAlignment);

            /* 1c. DestroyWindow during EN_UPDATE must NOT emit spurious EN_CHANGE/EN_SELCHANGE/EN_REQUESTRESIZE */
            g_en_update = g_en_change = g_en_selchange = g_en_reqresize = 0;
            g_re_destroy_target = edit;
            SendMessageW(edit, EM_SETEVENTMASK, 0, ENM_UPDATE | ENM_CHANGE | ENM_SELCHANGE | ENM_REQUESTRESIZE);
            SendMessageW(edit, EM_REPLACESEL, FALSE, (LPARAM)L"trigger_destroy");
            CHECK(g_en_update == 1, "expected 1 EN_UPDATE, got %d", g_en_update);
            CHECK(g_en_change == 0, "spurious EN_CHANGE after WM_NCDESTROY: %d", g_en_change);
            CHECK(g_en_selchange == 0, "spurious EN_SELCHANGE after WM_NCDESTROY: %d", g_en_selchange);
            CHECK(g_en_reqresize == 0, "spurious EN_REQUESTRESIZE after WM_NCDESTROY: %d", g_en_reqresize);
            CHECK(!IsWindow(edit), "edit window should have been destroyed");
        }
        DestroyWindow(parent);
    }
    UnregisterClassW(L"WaveL_REParent_1439", wc.hInstance);
    FreeLibrary(re);
}

/* ---- 2. oleaut32: BSTR + SafeArray 0-XMM fast paths ---- */
static void test_oleaut32_fastpaths(void)
{
    /* BSTR bucket sizes + odd lengths + large + reuse */
    const UINT lens[] = { 0, 1, 7, 16, 45, 100, 210, 512 };
    for (int round = 0; round < 4; round++) {
        for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
            UINT n = lens[i];
            char *buf = (char *)malloc(n ? n : 1);
            for (UINT k = 0; k < n; k++) buf[k] = (char)('A' + ((k + round) % 26));
            BSTR b = SysAllocStringByteLen(buf, n);
            CHECK(b != NULL, "SysAllocStringByteLen(%u) failed", n);
            if (b) {
                CHECK(SysStringByteLen(b) == n, "SysStringByteLen expected %u got %u", n, SysStringByteLen(b));
                CHECK(n == 0 || memcmp(b, buf, n) == 0, "BSTR payload mismatch for len=%u", n);
                const unsigned char *p = (const unsigned char *)b;
                CHECK(p[n] == 0 && p[n + 1] == 0, "BSTR NUL terminator missing for len=%u", n);
                SysFreeString(b);
            }
            free(buf);
        }
    }
    BSTR z = SysAllocStringByteLen(NULL, 13);
    CHECK(z != NULL && SysStringByteLen(z) == 13, "SysAllocStringByteLen(NULL, 13) failed");
    if (z) {
        int all_zero = 1;
        for (int k = 0; k < 15; k++) if (((const unsigned char *)z)[k] != 0) all_zero = 0;
        CHECK(all_zero, "SysAllocStringByteLen(NULL, 13) not zeroed");
        SysFreeString(z);
    }
    SysFreeString(NULL);

    /* SafeArray fast-path APIs */
    SAFEARRAYBOUND bnds[2] = { { 4, -2 }, { 3, 10 } };
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 2, bnds);
    CHECK(sa != NULL, "SafeArrayCreate(2D) failed");
    if (sa) {
        LONG lb = 0, ub = 0;
        CHECK(SafeArrayGetLBound(sa, 1, &lb) == S_OK && lb == -2, "GetLBound(1) lb=%ld", (long)lb);
        CHECK(SafeArrayGetUBound(sa, 1, &ub) == S_OK && ub == 1, "GetUBound(1) ub=%ld", (long)ub);
        CHECK(SafeArrayGetLBound(sa, 2, &lb) == S_OK && lb == 10, "GetLBound(2) lb=%ld", (long)lb);
        CHECK(SafeArrayGetUBound(sa, 2, &ub) == S_OK && ub == 12, "GetUBound(2) ub=%ld", (long)ub);
        CHECK(SafeArrayGetLBound(sa, 0, &lb) == DISP_E_BADINDEX, "GetLBound(0) should fail DISP_E_BADINDEX");
        CHECK(SafeArrayGetUBound(sa, 3, &ub) == DISP_E_BADINDEX, "GetUBound(3) should fail DISP_E_BADINDEX");

        CHECK(SafeArrayLock(sa) == S_OK, "SafeArrayLock failed");
        void *raw = NULL;
        CHECK(SafeArrayAccessData(sa, &raw) == S_OK && raw != NULL, "SafeArrayAccessData failed");
        LONG idx[2] = { 1, 12 };
        void *elem = NULL;
        CHECK(SafeArrayPtrOfIndex(sa, idx, &elem) == S_OK && elem != NULL, "SafeArrayPtrOfIndex valid failed");
        if (elem) *(LONG *)elem = 0x12345678;
        LONG bad_idx[2] = { 2, 12 };
        CHECK(SafeArrayPtrOfIndex(sa, bad_idx, &elem) == DISP_E_BADINDEX, "SafeArrayPtrOfIndex OOB should fail DISP_E_BADINDEX");
        CHECK(SafeArrayUnaccessData(sa) == S_OK, "SafeArrayUnaccessData failed");
        CHECK(SafeArrayUnlock(sa) == S_OK, "SafeArrayUnlock failed");
        CHECK(SafeArrayUnlock(sa) == E_UNEXPECTED, "extra SafeArrayUnlock should fail E_UNEXPECTED");

        /* Invalid/unmapped pointer probes */
        CHECK(SafeArrayLock((SAFEARRAY *)(uintptr_t)0x1000) == E_INVALIDARG, "SafeArrayLock(bad) should fail E_INVALIDARG");
        CHECK(SafeArrayUnlock((SAFEARRAY *)(uintptr_t)0x1000) == E_INVALIDARG, "SafeArrayUnlock(bad) should fail E_INVALIDARG");
        CHECK(SafeArrayGetLBound((SAFEARRAY *)(uintptr_t)0x1000, 1, &lb) == E_INVALIDARG, "GetLBound(bad) should fail E_INVALIDARG");
        CHECK(SafeArrayGetUBound(sa, 1, (LONG *)(uintptr_t)0x1000) == E_INVALIDARG, "GetUBound(bad out) should fail E_INVALIDARG");
        CHECK(SafeArrayPtrOfIndex(sa, (LONG *)(uintptr_t)0x1000, &elem) == E_INVALIDARG, "PtrOfIndex(bad idx) should fail E_INVALIDARG");
        CHECK(SafeArrayDestroy(sa) == S_OK, "SafeArrayDestroy failed");
    }
}

/* ---- 3. HwndIdentityWire / HmenuIdentityWire 24-byte cross-arch layout ---- */
static const GUID MY_CLSID_CAccPropServices =
    { 0xb5f8350b, 0x0548, 0x48b1, { 0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7 } };
static const GUID MY_IID_IAccPropServices =
    { 0x6e26e776, 0x04f0, 0x495d, { 0x80, 0xe4, 0x33, 0x30, 0x35, 0x2e, 0x31, 0x69 } };

typedef struct MyIAccPropServicesVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetPropValue)(void *, const BYTE *, DWORD, GUID, VARIANT);
    HRESULT (WINAPI *SetPropServer)(void *, const BYTE *, DWORD, const GUID *, int, IUnknown *, int);
    HRESULT (WINAPI *ClearProps)(void *, const BYTE *, DWORD, const GUID *, int);
    HRESULT (WINAPI *SetHwndProp)(void *, HWND, DWORD, DWORD, GUID, VARIANT);
    HRESULT (WINAPI *SetHwndPropStr)(void *, HWND, DWORD, DWORD, GUID, LPCWSTR);
    HRESULT (WINAPI *SetHwndPropServer)(void *, HWND, DWORD, DWORD, const GUID *, int, IUnknown *, int);
    HRESULT (WINAPI *ClearHwndProps)(void *, HWND, DWORD, DWORD, const GUID *, int);
    HRESULT (WINAPI *ComposeHwndIdentityString)(void *, HWND, DWORD, DWORD, BYTE **, DWORD *);
    HRESULT (WINAPI *DecomposeHwndIdentityString)(void *, const BYTE *, DWORD, HWND *, DWORD *, DWORD *);
    HRESULT (WINAPI *SetHmenuProp)(void *, HMENU, DWORD, GUID, VARIANT);
    HRESULT (WINAPI *SetHmenuPropStr)(void *, HMENU, DWORD, GUID, LPCWSTR);
    HRESULT (WINAPI *SetHmenuPropServer)(void *, HMENU, DWORD, const GUID *, int, IUnknown *, int);
    HRESULT (WINAPI *ClearHmenuProps)(void *, HMENU, DWORD, const GUID *, int);
    HRESULT (WINAPI *ComposeHmenuIdentityString)(void *, HMENU, DWORD, BYTE **, DWORD *);
    HRESULT (WINAPI *DecomposeHmenuIdentityString)(void *, const BYTE *, DWORD, HMENU *, DWORD *);
} MyIAccPropServicesVtbl;

typedef struct MyIAccPropServices {
    const MyIAccPropServicesVtbl *lpVtbl;
} MyIAccPropServices;

static void test_accprop_wire_layout(void)
{
    MyIAccPropServices *aps = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_CAccPropServices, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IAccPropServices, (void **)&aps);
    CHECK(SUCCEEDED(hr) && aps != NULL, "CoCreateInstance(CAccPropServices) failed hr=0x%08lx", (unsigned long)hr);
    if (!aps) return;

    HWND in_hwnd = (HWND)(uintptr_t)0x12345678u;
    BYTE *id = NULL;
    DWORD len = 0;
    hr = aps->lpVtbl->ComposeHwndIdentityString(aps, in_hwnd, 0xAABBCCDDu, 7u, &id, &len);
    CHECK(hr == S_OK && id != NULL && len == 24, "ComposeHwndIdentityString hr=0x%08lx len=%lu (expected 24)", (unsigned long)hr, (unsigned long)len);
    if (id && len == 24) {
        uint32_t magic = 0, pad = 0, idObj = 0, idCh = 0;
        uint64_t hw64 = 0;
        memcpy(&magic, id + 0, 4);
        memcpy(&pad,   id + 4, 4);
        memcpy(&hw64,  id + 8, 8);
        memcpy(&idObj, id + 16, 4);
        memcpy(&idCh,  id + 20, 4);
        CHECK(magic == 1u && pad == 0u && hw64 == (uint64_t)(uintptr_t)in_hwnd && idObj == 0xAABBCCDDu && idCh == 7u,
              "HwndIdentityWire layout mismatch: magic=%u pad=%u hw=0x%llx obj=0x%x ch=%u",
              magic, pad, (unsigned long long)hw64, idObj, idCh);

        HWND out_hw = NULL;
        DWORD out_obj = 0, out_ch = 0;
        hr = aps->lpVtbl->DecomposeHwndIdentityString(aps, id, len, &out_hw, &out_obj, &out_ch);
        CHECK(hr == S_OK && out_hw == in_hwnd && out_obj == 0xAABBCCDDu && out_ch == 7u,
              "DecomposeHwndIdentityString mismatch hr=0x%08lx hw=%p obj=0x%lx ch=%lu",
              (unsigned long)hr, (void *)out_hw, (unsigned long)out_obj, (unsigned long)out_ch);
        CHECK(aps->lpVtbl->DecomposeHwndIdentityString(aps, id, 20, &out_hw, &out_obj, &out_ch) == E_INVALIDARG,
              "DecomposeHwndIdentityString(len=20) should fail E_INVALIDARG");
        CoTaskMemFree(id);
    }

    HMENU in_hm = (HMENU)(uintptr_t)0x0ABCDEF0u;
    id = NULL; len = 0;
    hr = aps->lpVtbl->ComposeHmenuIdentityString(aps, in_hm, 42u, &id, &len);
    CHECK(hr == S_OK && id != NULL && len == 24, "ComposeHmenuIdentityString hr=0x%08lx len=%lu (expected 24)", (unsigned long)hr, (unsigned long)len);
    if (id && len == 24) {
        uint32_t magic = 0, pad = 0, idCh = 0, pad2 = 0;
        uint64_t hm64 = 0;
        memcpy(&magic, id + 0, 4);
        memcpy(&pad,   id + 4, 4);
        memcpy(&hm64,  id + 8, 8);
        memcpy(&idCh,  id + 16, 4);
        memcpy(&pad2,  id + 20, 4);
        CHECK(magic == 2u && pad == 0u && hm64 == (uint64_t)(uintptr_t)in_hm && idCh == 42u && pad2 == 0u,
              "HmenuIdentityWire layout mismatch: magic=%u pad=%u hm=0x%llx ch=%u pad2=%u",
              magic, pad, (unsigned long long)hm64, idCh, pad2);

        HMENU out_hm = NULL;
        DWORD out_ch = 0;
        hr = aps->lpVtbl->DecomposeHmenuIdentityString(aps, id, len, &out_hm, &out_ch);
        CHECK(hr == S_OK && out_hm == in_hm && out_ch == 42u,
              "DecomposeHmenuIdentityString mismatch hr=0x%08lx hm=%p ch=%lu",
              (unsigned long)hr, (void *)out_hm, (unsigned long)out_ch);
        CHECK(aps->lpVtbl->DecomposeHmenuIdentityString(aps, id, 16, &out_hm, &out_ch) == E_INVALIDARG,
              "DecomposeHmenuIdentityString(len=16) should fail E_INVALIDARG");
        CoTaskMemFree(id);
    }

    aps->lpVtbl->Release(aps);
}

/* ---- 4. mftransform: extreme MF_MT_FRAME_SIZE no 32-bit stride/plane wrap ---- */
static const GUID MY_CLSID_CWMVDecMediaObject =
    { 0x82d353df, 0x90bd, 0x4382, { 0x8b, 0xc2, 0x3f, 0x61, 0x92, 0xb7, 0x6e, 0x34 } };
static const GUID MY_IID_IMFTransform =
    { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID MY_MFVideoFormat_WMV3 =
    { 0x33564d57, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MY_MFMediaType_Video =
    { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MY_MF_MT_MAJOR_TYPE =
    { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID MY_MF_MT_SUBTYPE =
    { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID MY_MF_MT_FRAME_SIZE =
    { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };
static const GUID MY_MF_MT_DEFAULT_STRIDE =
    { 0x644b4e48, 0x1e02, 0x4516, { 0xb0, 0xeb, 0xc0, 0x1c, 0xa9, 0xd4, 0x9a, 0xc6 } };
static const GUID MY_MF_MT_SAMPLE_SIZE =
    { 0xdad3ab78, 0x1990, 0x408b, { 0xbc, 0xe2, 0xeb, 0xa6, 0x73, 0xda, 0xcc, 0x10 } };

static void test_mft_extreme_framesize(void)
{
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHECK(mfplat != NULL, "LoadLibraryA(mfplat.dll) failed");
    if (!mfplat) return;

    typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_MFShutdown)(void);
    typedef HRESULT (WINAPI *fn_MFCreateMediaType)(IMFMediaType **);
    fn_MFStartup pStartup = (fn_MFStartup)GetProcAddress(mfplat, "MFStartup");
    fn_MFShutdown pShutdown = (fn_MFShutdown)GetProcAddress(mfplat, "MFShutdown");
    fn_MFCreateMediaType pCreateMT = (fn_MFCreateMediaType)GetProcAddress(mfplat, "MFCreateMediaType");
    CHECK(pStartup && pShutdown && pCreateMT, "mfplat exports missing");
    if (!pStartup || !pShutdown || !pCreateMT) { FreeLibrary(mfplat); return; }

    pStartup(0x00020070, 0);
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_CWMVDecMediaObject, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IMFTransform, (void **)&mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance(CWMVDecMediaObject) failed hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && mft) {
        IMFMediaType *in_mt = NULL;
        hr = pCreateMT(&in_mt);
        CHECK(SUCCEEDED(hr) && in_mt != NULL, "MFCreateMediaType failed");
        if (in_mt) {
            IMFMediaType_SetGUID(in_mt, &MY_MF_MT_MAJOR_TYPE, &MY_MFMediaType_Video);
            IMFMediaType_SetGUID(in_mt, &MY_MF_MT_SUBTYPE, &MY_MFVideoFormat_WMV3);
            /* Extreme frame sizes rejected cleanly by FFmpeg without wrap/crash */
            const UINT64 extremes[] = {
                ((UINT64)0x10000u << 32) | 0x10000u,
                ((UINT64)0x80000001u << 32) | 2u,
                ((UINT64)0x40000001u << 32) | 2u,
            };
            for (size_t ei = 0; ei < sizeof(extremes) / sizeof(extremes[0]); ei++) {
                IMFMediaType_SetUINT64(in_mt, &MY_MF_MT_FRAME_SIZE, extremes[ei]);
                hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
                CHECK(hr == (HRESULT)0xC00D36B4 /* MF_E_INVALIDMEDIATYPE */,
                      "SetInputType(extreme[%u]) expected MF_E_INVALIDMEDIATYPE, got 0x%08lx", (unsigned)ei, (unsigned long)hr);
            }
            /* Large valid frame size 16000x16000: exercises uint64_t stride/sample-size calculation (RGB32 = 1024000000) */
            IMFMediaType_SetUINT64(in_mt, &MY_MF_MT_FRAME_SIZE, ((UINT64)16000u << 32) | 16000u);
            hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
            CHECK(SUCCEEDED(hr), "SetInputType(16000x16000) failed hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                IMFMediaType *out_mt = NULL;
                /* index 8 in wmv_avail_out is MFVideoFormat_RGB32 */
                hr = IMFTransform_GetOutputAvailableType(mft, 0, 8, &out_mt);
                CHECK(SUCCEEDED(hr) && out_mt != NULL, "GetOutputAvailableType(16000x16000, RGB32) failed hr=0x%08lx", (unsigned long)hr);
                if (out_mt) {
                    UINT32 sz = 0, stride = 0;
                    CHECK(SUCCEEDED(IMFMediaType_GetUINT32(out_mt, &MY_MF_MT_DEFAULT_STRIDE, &stride)) && stride == 64000u,
                          "16000x16000 RGB32 stride expected 64000, got %u", stride);
                    CHECK(SUCCEEDED(IMFMediaType_GetUINT32(out_mt, &MY_MF_MT_SAMPLE_SIZE, &sz)) && sz == 1024000000u,
                          "16000x16000 RGB32 sample size expected 1024000000, got %u", sz);
                    IMFMediaType_Release(out_mt);
                }
            }
            /* Normal size 320x240 still populates stride & sample size */
            IMFMediaType_SetUINT64(in_mt, &MY_MF_MT_FRAME_SIZE, ((UINT64)320u << 32) | 240u);
            hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
            CHECK(SUCCEEDED(hr), "SetInputType(320x240) failed hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                IMFMediaType *out_mt = NULL;
                hr = IMFTransform_GetOutputAvailableType(mft, 0, 0, &out_mt);
                CHECK(SUCCEEDED(hr) && out_mt != NULL, "GetOutputAvailableType(320x240) failed hr=0x%08lx", (unsigned long)hr);
                if (out_mt) {
                    UINT32 sz = 0, stride = 0;
                    CHECK(SUCCEEDED(IMFMediaType_GetUINT32(out_mt, &MY_MF_MT_DEFAULT_STRIDE, &stride)) && stride >= 320,
                          "normal 320x240 stride expected >=320, got %u", stride);
                    CHECK(SUCCEEDED(IMFMediaType_GetUINT32(out_mt, &MY_MF_MT_SAMPLE_SIZE, &sz)) && sz >= 320 * 240,
                          "normal 320x240 sample size expected >=76800, got %u", sz);
                    IMFMediaType_Release(out_mt);
                }
            }
            IMFMediaType_Release(in_mt);
        }
        IMFTransform_Release(mft);
    }
    pShutdown();
    FreeLibrary(mfplat);
}

/* ---- 5. dinput: DirectInput8Create bad outer IUnknown ---- */
static const GUID MY_IID_IDirectInput8W =
    { 0xbf798031, 0x483a, 0x4da2, { 0xaa, 0x99, 0x5d, 0x64, 0xed, 0x36, 0x97, 0x00 } };

static void test_dinput_outer_probe(void)
{
    HMODULE di = LoadLibraryA("dinput8.dll");
    CHECK(di != NULL, "LoadLibraryA(dinput8.dll) failed");
    if (!di) return;
    typedef HRESULT (WINAPI *fn_DI8Create)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
    fn_DI8Create pCreate = (fn_DI8Create)GetProcAddress(di, "DirectInput8Create");
    CHECK(pCreate != NULL, "GetProcAddress(DirectInput8Create) failed");
    if (pCreate) {
        void *out = (void *)(uintptr_t)0xdeadbeef;
        HRESULT hr = pCreate(GetModuleHandleW(NULL), 0x0800, &MY_IID_IDirectInput8W, &out, (IUnknown *)(uintptr_t)0x1000);
        CHECK(hr == (HRESULT)0x80070057 && out == NULL, "DirectInput8Create(bad outer) hr=0x%08lx out=%p", (unsigned long)hr, out);
    }
    FreeLibrary(di);
}

/* ---- 6. UIAnimation deferred publish + AddTransition ---- */
static const GUID MY_CLSID_UIAnimationManager =
    { 0x4c1fc63a, 0x695c, 0x47e8, { 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8 } };
static const GUID MY_IID_IUIAnimationManager =
    { 0x9169896c, 0xac8d, 0x4e7d, { 0x94, 0xe5, 0x67, 0xfa, 0x4d, 0xc2, 0xf2, 0xe8 } };
static const GUID MY_CLSID_UIAnimationTransitionLibrary =
    { 0x1d6322ad, 0xaa85, 0x4ef5, { 0xa8, 0x28, 0x86, 0xd7, 0x10, 0x67, 0xd1, 0x45 } };
static const GUID MY_IID_IUIAnimationTransitionLibrary =
    { 0xca5a14b1, 0xd24f, 0x48b8, { 0x8f, 0xe4, 0xc7, 0x81, 0x69, 0xba, 0x95, 0x4e } };

typedef struct MyUIAnimMgrVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateAnimationVariable)(void *, double, IUnknown **);
    HRESULT (WINAPI *ScheduleTransition)(void *, IUnknown *, IUnknown *, double);
    HRESULT (WINAPI *CreateStoryboard)(void *, void **);
} MyUIAnimMgrVtbl;
typedef struct MyUIAnimMgr { const MyUIAnimMgrVtbl *lpVtbl; } MyUIAnimMgr;

typedef struct MyUIAnimSbVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddTransition)(void *, IUnknown *, IUnknown *);
} MyUIAnimSbVtbl;
typedef struct MyUIAnimSb { const MyUIAnimSbVtbl *lpVtbl; } MyUIAnimSb;

typedef struct MyUIAnimLibVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateInstantaneousTransition)(void *, double, IUnknown **);
    HRESULT (WINAPI *CreateConstantTransition)(void *, double, IUnknown **);
    HRESULT (WINAPI *CreateDiscreteTransition)(void *, double, double, double, IUnknown **);
    HRESULT (WINAPI *CreateLinearTransition)(void *, double, double, IUnknown **);
    HRESULT (WINAPI *CreateLinearTransitionFromSpeed)(void *, double, double, IUnknown **);
    HRESULT (WINAPI *CreateSinusoidalTransitionFromVelocity)(void *, double, double, IUnknown **);
    HRESULT (WINAPI *CreateSinusoidalTransitionFromRange)(void *, double, double, double, double, int, IUnknown **);
} MyUIAnimLibVtbl;
typedef struct MyUIAnimLib { const MyUIAnimLibVtbl *lpVtbl; } MyUIAnimLib;

static void test_uianim_publish(void)
{
    MyUIAnimMgr *mgr = NULL;
    MyUIAnimLib *lib = NULL;
    CHECK(CoCreateInstance(&MY_CLSID_UIAnimationManager, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IUIAnimationManager, (void **)&mgr) == S_OK && mgr,
          "CoCreateInstance(UIAnimationManager) failed");
    CHECK(CoCreateInstance(&MY_CLSID_UIAnimationTransitionLibrary, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IUIAnimationTransitionLibrary, (void **)&lib) == S_OK && lib,
          "CoCreateInstance(UIAnimationTransitionLibrary) failed");
    if (!mgr || !lib) {
        if (mgr) mgr->lpVtbl->Release(mgr);
        if (lib) lib->lpVtbl->Release(lib);
        return;
    }
    IUnknown *var = NULL;
    MyUIAnimSb *sb = NULL;
    CHECK(mgr->lpVtbl->CreateAnimationVariable(mgr, 0.0, &var) == S_OK && var, "CreateAnimationVariable failed");
    CHECK(mgr->lpVtbl->CreateStoryboard(mgr, (void **)&sb) == S_OK && sb, "CreateStoryboard failed");
    if (var && sb) {
        IUnknown *t1 = NULL, *t2 = NULL, *t3 = NULL;
        CHECK(lib->lpVtbl->CreateDiscreteTransition(lib, 0.1, 5.0, 0.2, &t1) == S_OK && t1, "CreateDiscreteTransition failed");
        CHECK(lib->lpVtbl->CreateLinearTransitionFromSpeed(lib, 2.0, 10.0, &t2) == S_OK && t2, "CreateLinearTransitionFromSpeed failed");
        CHECK(lib->lpVtbl->CreateSinusoidalTransitionFromRange(lib, 0.5, 0.0, 10.0, 0.25, 0, &t3) == S_OK && t3, "CreateSinusoidalTransitionFromRange failed");
        if (t1) { CHECK(sb->lpVtbl->AddTransition(sb, var, t1) == S_OK, "AddTransition(discrete) failed"); IUnknown_Release(t1); }
        if (t2) { CHECK(sb->lpVtbl->AddTransition(sb, var, t2) == S_OK, "AddTransition(linear_speed) failed"); IUnknown_Release(t2); }
        if (t3) { CHECK(sb->lpVtbl->AddTransition(sb, var, t3) == S_OK, "AddTransition(sin_range) failed"); IUnknown_Release(t3); }
    }
    if (sb) sb->lpVtbl->Release(sb);
    if (var) IUnknown_Release(var);
    lib->lpVtbl->Release(lib);
    mgr->lpVtbl->Release(mgr);
}

/* ---- 7. advpack DelNodeW depth > 32 cap ---- */
static void test_advpack_delnode_depth(void)
{
    HMODULE ap = LoadLibraryA("advpack.dll");
    CHECK(ap != NULL, "LoadLibraryA(advpack.dll) failed");
    if (!ap) return;
    typedef HRESULT (WINAPI *fn_DelNodeW)(LPCWSTR, DWORD);
    fn_DelNodeW pDelNodeW = (fn_DelNodeW)GetProcAddress(ap, "DelNodeW");
    CHECK(pDelNodeW != NULL, "GetProcAddress(DelNodeW) failed");
    if (!pDelNodeW) { FreeLibrary(ap); return; }

    WCHAR tmp[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp);
    WCHAR root[2048];
    swprintf(root, 2048, L"%ls\\wavel_dn_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(root, NULL), "CreateDirectoryW(root) failed");

    WCHAR paths[36][2048];
    wcscpy(paths[0], root);
    int created = 0;
    for (int i = 1; i <= 35; i++) {
        swprintf(paths[i], 2048, L"%ls\\d%d", paths[i - 1], i);
        if (!CreateDirectoryW(paths[i], NULL)) break;
        created = i;
    }
    CHECK(created == 35, "expected 35 nested dirs, created %d", created);
    if (created == 35) {
        HRESULT hr = pDelNodeW(root, 0);
        CHECK(hr == E_FAIL, "DelNodeW(depth=35) expected E_FAIL, got 0x%08lx", (unsigned long)hr);
    }
    for (int i = created; i >= 0; i--) RemoveDirectoryW(paths[i]);

    /* Shallow tree still deletes cleanly */
    CHECK(CreateDirectoryW(root, NULL), "CreateDirectoryW(shallow root) failed");
    swprintf(paths[1], 2048, L"%ls\\sub", root);
    CHECK(CreateDirectoryW(paths[1], NULL), "CreateDirectoryW(shallow sub) failed");
    CHECK(pDelNodeW(root, 0) == S_OK, "DelNodeW(shallow) failed");
    CHECK(GetFileAttributesW(root) == INVALID_FILE_ATTRIBUTES, "DelNodeW(shallow) did not remove root");
    FreeLibrary(ap);
}

/* ---- 8. eventlog & wintrust_cat non-regular file rejection ---- */
static void test_eventlog_and_cat_nonreg(void)
{
    /* EventLog normal open/report + non-regular backup rejection */
    HANDLE hsrc = RegisterEventSourceW(NULL, L"WaveLTest1439");
    CHECK(hsrc != NULL, "RegisterEventSourceW failed");
    if (hsrc) {
        LPCWSTR msg = L"wave_l_event";
        CHECK(ReportEventW(hsrc, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, &msg, NULL), "ReportEventW failed");
        DeregisterEventSource(hsrc);
    }
    HANDLE hlog = OpenEventLogW(NULL, L"Application");
    CHECK(hlog != NULL, "OpenEventLogW(Application) failed");
    if (hlog) CloseEventLog(hlog);

    SetLastError(0);
    HANDLE hbak = OpenBackupEventLogW(NULL, L"Z:\\dev\\null");
    CHECK(hbak == NULL && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenBackupEventLogW(Z:\\dev\\null) expected NULL/ERROR_ACCESS_DENIED, got %p/%lu", hbak, (unsigned long)GetLastError());

    /* wintrust CryptCATOpen rejects non-regular file (/dev/null) without hanging or truncating */
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "LoadLibraryA(wintrust.dll) failed");
    if (wt) {
        typedef HANDLE (WINAPI *fn_CryptCATOpen)(LPWSTR, DWORD, ULONG_PTR, DWORD, DWORD);
        fn_CryptCATOpen pCatOpen = (fn_CryptCATOpen)GetProcAddress(wt, "CryptCATOpen");
        CHECK(pCatOpen != NULL, "GetProcAddress(CryptCATOpen) failed");
        if (pCatOpen) {
            WCHAR devnull[] = L"Z:\\dev\\null";
            HANDLE hc = pCatOpen(devnull, 1 /* CRYPTCAT_OPEN_CREATENEW */, 0, 0, 0);
            CHECK(hc == INVALID_HANDLE_VALUE, "CryptCATOpen(CREATENEW, /dev/null) should fail");
            hc = pCatOpen(devnull, 2 /* CRYPTCAT_OPEN_ALWAYS */, 0, 0, 0);
            CHECK(hc == INVALID_HANDLE_VALUE, "CryptCATOpen(ALWAYS, /dev/null) should fail");
        }
        FreeLibrary(wt);
    }
}

/* ---- 9. pdh PdhCollectQueryDataEx interval update (bg_gen) ---- */
static void test_pdh_collect_ex_reschedule(void)
{
    HMODULE pdh = LoadLibraryA("pdh.dll");
    CHECK(pdh != NULL, "LoadLibraryA(pdh.dll) failed");
    if (!pdh) return;
    typedef PDH_STATUS (WINAPI *fn_OpenW)(LPCWSTR, DWORD_PTR, PDH_HQUERY *);
    typedef PDH_STATUS (WINAPI *fn_AddW)(PDH_HQUERY, LPCWSTR, DWORD_PTR, PDH_HCOUNTER *);
    typedef PDH_STATUS (WINAPI *fn_CollectEx)(PDH_HQUERY, DWORD, HANDLE);
    typedef PDH_STATUS (WINAPI *fn_Close)(PDH_HQUERY);
    fn_OpenW pOpen = (fn_OpenW)GetProcAddress(pdh, "PdhOpenQueryW");
    fn_AddW pAdd = (fn_AddW)GetProcAddress(pdh, "PdhAddCounterW");
    fn_CollectEx pCollectEx = (fn_CollectEx)GetProcAddress(pdh, "PdhCollectQueryDataEx");
    fn_Close pClose = (fn_Close)GetProcAddress(pdh, "PdhCloseQuery");
    CHECK(pOpen && pAdd && pCollectEx && pClose, "pdh exports missing");
    if (pOpen && pAdd && pCollectEx && pClose) {
        PDH_HQUERY q = NULL;
        PDH_HCOUNTER c = NULL;
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(pOpen(NULL, 0, &q) == ERROR_SUCCESS, "PdhOpenQueryW failed");
        CHECK(pAdd(q, L"\\System\\System Up Time", 0, &c) == ERROR_SUCCESS, "PdhAddCounterW failed");
        /* Start with a 10s interval, then reschedule to 1s: bg_gen must wake & apply the 1s deadline */
        CHECK(pCollectEx(q, 10, ev) == ERROR_SUCCESS, "PdhCollectQueryDataEx(10s) failed");
        CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "immediate PdhCollectQueryDataEx signal missing");
        CHECK(pCollectEx(q, 1, ev) == ERROR_SUCCESS, "PdhCollectQueryDataEx(1s reschedule) failed");
        CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "reschedule immediate signal missing");
        CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "1s periodic signal after reschedule timed out");
        pClose(q);
        CloseHandle(ev);
    }
    FreeLibrary(pdh);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_richedit_hardening();
    test_oleaut32_fastpaths();
    test_accprop_wire_layout();
    test_mft_extreme_framesize();
    test_dinput_outer_probe();
    test_uianim_publish();
    test_advpack_delnode_depth();
    test_eventlog_and_cat_nonreg();
    test_pdh_collect_ex_reschedule();
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_HUNT6_WAVE_L_1439 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_HUNT6_WAVE_L_1439 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}

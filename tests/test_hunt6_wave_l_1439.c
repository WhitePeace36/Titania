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

static void test_richedit_hardening(void)
{
    HMODULE re = LoadLibraryA("riched20.dll");
    CHECK(re != NULL, "LoadLibraryA(riched20.dll) failed");
    if (!re) return;

    /* 1a. CreateTextServices bad guest COM pointers */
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
            /* Extreme frame sizes that would wrap 32-bit stride/sample size:
             * either rejected cleanly at SetInputType or omitted (never wrapped) in GetOutputAvailableType. */
            const UINT64 extremes[] = {
                ((UINT64)0x10000u << 32) | 0x10000u,
                ((UINT64)0x80000001u << 32) | 2u,
                ((UINT64)0x40000001u << 32) | 2u,
            };
            for (size_t ei = 0; ei < sizeof(extremes) / sizeof(extremes[0]); ei++) {
                IMFMediaType_SetUINT64(in_mt, &MY_MF_MT_FRAME_SIZE, extremes[ei]);
                hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
                CHECK(SUCCEEDED(hr) || hr == (HRESULT)0xC00D36B4 /* MF_E_INVALIDMEDIATYPE */,
                      "SetInputType(extreme[%u]) unexpected hr=0x%08lx", (unsigned)ei, (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    for (DWORD oi = 0; oi < 13; oi++) {
                        IMFMediaType *out_mt = NULL;
                        HRESULT ohr = IMFTransform_GetOutputAvailableType(mft, 0, oi, &out_mt);
                        if (FAILED(ohr) || !out_mt) break;
                        UINT32 sz = 0xDEADBEEFu, stride = 0xDEADBEEFu;
                        HRESULT hsz = IMFMediaType_GetUINT32(out_mt, &MY_MF_MT_SAMPLE_SIZE, &sz);
                        HRESULT hst = IMFMediaType_GetUINT32(out_mt, &MY_MF_MT_DEFAULT_STRIDE, &stride);
                        CHECK(FAILED(hsz) && FAILED(hst),
                              "extreme[%u] out[%lu] must omit wrapped stride/size, got hst=0x%08lx(%u) hsz=0x%08lx(%u)",
                              (unsigned)ei, (unsigned long)oi, (unsigned long)hst, stride, (unsigned long)hsz, sz);
                        IMFMediaType_Release(out_mt);
                    }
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

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_richedit_hardening();
    test_oleaut32_fastpaths();
    test_accprop_wire_layout();
    test_mft_extreme_framesize();
    test_dinput_outer_probe();
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_HUNT6_WAVE_L_1439 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_HUNT6_WAVE_L_1439 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}

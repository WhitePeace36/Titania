/*
 * Bug Hunt 32 (test13-gfx) Regression Test:
 *   1. src/shelllink.cpp:
 *      - Probed GetHotkey/GetShowCmd/PersistFile::GetClassID/LinkA getters (no AV on PAGE_NOACCESS).
 *      - Uncapped SetWorkingDirectory/SetRelativePath (>1023 WCHARs), LinkA::GetWorkingDirectory /
 *        GetIconLocation (>1024 WCHARs), and IShellLinkDataList::AddDataBlock (>65535 bytes).
 *   2. src/explorer.cpp:
 *      - Uncapped exp_read_wstr (>2048 WCHARs) via IWebBrowser2::Navigate/get_LocationURL and
 *        put_StatusText/get_StatusText; uncapped extract_pidl_bytes (>65536 bytes) via
 *        IShellWindows::RegisterPending + FindWindowSW; DesktopDispatch off-lock scalar getters.
 *   3. src/wbemdisp.cpp:
 *      - Probed QueryInterface (ISWbemNamedValueSet, ISWbemObject), GetIDsOfNames (bad names/ids/names[0]),
 *        probed getters/methods & BSTR inputs across SWbemSecurity/NamedValueSet/NamedValue/Object/
 *        PropertySet/Property/ObjectSet/Services/Locator/WinMGMTS::ParseDisplayName.
 *      - VariantEnum::Next position rollback when output poke fails (PAGE_NOACCESS).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <exdisp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

static const GUID kGuidNull = { 0 };
DEFINE_GUID(T_CLSID_SWbemLocator,      0x76a64158, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEFINE_GUID(T_CLSID_SWbemNamedValueSet,0x9aed384e, 0xce8b, 0x11d1, 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEFINE_GUID(T_CLSID_WinMGMTS,          0x172bddf8, 0xceea, 0x11d1, 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEFINE_GUID(T_IID_ISWbemLocator,       0x76a6415b, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEFINE_GUID(T_IID_ISWbemNamedValueSet, 0xcf2376ea, 0xce8c, 0x11d1, 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEFINE_GUID(T_IID_ISWbemObject,        0x76a6415a, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEFINE_GUID(T_CLSID_ShellWindows,      0x9BA05972, 0xF6A8, 0x11CF, 0xA4, 0x42, 0x00, 0xA0, 0xC9, 0x0A, 0x8F, 0x39);
DEFINE_GUID(T_IID_IShellWindows,       0x85CB6900, 0x4D95, 0x11CF, 0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85);
DEFINE_GUID(T_IID_IWebBrowser2,        0xD30C1661, 0xCDAF, 0x11D0, 0x8A, 0x3E, 0x00, 0xC0, 0x4F, 0xC9, 0xE2, 0x6E);

static void test_shelllink(void *noacc, void *ro)
{
    IShellLinkW *slw = NULL;
    IShellLinkA *sla = NULL;
    IPersistFile *pf = NULL;
    IShellLinkDataList *dl = NULL;

    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&slw);
    CHECK(hr == S_OK && slw, "shelllink: CoCreateInstance hr=%#lx", (unsigned long)hr);
    if (!slw) return;

    CHECK(IShellLinkW_QueryInterface(slw, &IID_IShellLinkA, (void **)&sla) == S_OK && sla, "shelllink: QI IShellLinkA");
    CHECK(IShellLinkW_QueryInterface(slw, &IID_IPersistFile, (void **)&pf) == S_OK && pf, "shelllink: QI IPersistFile");
    CHECK(IShellLinkW_QueryInterface(slw, &IID_IShellLinkDataList, (void **)&dl) == S_OK && dl, "shelllink: QI DataList");

    /* Unprobed output pointers & QI (NOACCESS / READONLY) -> E_INVALIDARG / E_POINTER without crashing */
    CHECK(IShellLinkW_QueryInterface(slw, &IID_IShellLinkW, (void **)ro) == E_POINTER, "shelllink: QI(ro out)");
    CHECK(IShellLinkW_GetHotkey(slw, (WORD *)noacc) == E_INVALIDARG, "shelllink: GetHotkey(noacc)");
    CHECK(IShellLinkW_GetShowCmd(slw, (int *)noacc) == E_INVALIDARG, "shelllink: GetShowCmd(noacc)");
    if (pf) {
        CHECK(IPersistFile_GetClassID(pf, (CLSID *)noacc) == E_POINTER, "shelllink: PersistFile::GetClassID(noacc)");
    }
    if (sla) {
        char buf[64];
        int idx = 0;
        CHECK(IShellLinkA_GetPath(sla, (char *)noacc, 32, NULL, 0) == E_INVALIDARG, "shelllink: LinkA::GetPath(noacc buf)");
        CHECK(IShellLinkA_GetPath(sla, buf, 32, (WIN32_FIND_DATAA *)noacc, 0) == E_INVALIDARG, "shelllink: LinkA::GetPath(noacc fd)");
        CHECK(IShellLinkA_GetDescription(sla, (char *)noacc, 32) == E_INVALIDARG, "shelllink: LinkA::GetDescription(noacc)");
        CHECK(IShellLinkA_GetWorkingDirectory(sla, (char *)noacc, 32) == E_INVALIDARG, "shelllink: LinkA::GetWorkingDirectory(noacc)");
        CHECK(IShellLinkA_GetArguments(sla, buf, -1) == E_INVALIDARG, "shelllink: LinkA::GetArguments(cch < 0)");
        CHECK(IShellLinkA_GetIconLocation(sla, (char *)noacc, 32, &idx) == E_INVALIDARG, "shelllink: LinkA::GetIconLocation(noacc s)");
        CHECK(IShellLinkA_GetIconLocation(sla, buf, 32, (int *)noacc) == E_INVALIDARG, "shelllink: LinkA::GetIconLocation(noacc idx)");
    }

    /* Uncapped SetWorkingDirectory / SetRelativePath (> 1023 WCHARs) + LinkA dynamic sizing */
    const size_t long_len = 2200;
    WCHAR *wlong = (WCHAR *)malloc((long_len + 1) * sizeof(WCHAR));
    WCHAR *wout = (WCHAR *)malloc((long_len + 16) * sizeof(WCHAR));
    char *aout = (char *)malloc(long_len + 16);
    CHECK(wlong && wout && aout, "shelllink: alloc long buffers");
    if (wlong && wout && aout) {
        wlong[0] = L'C'; wlong[1] = L':'; wlong[2] = L'\\';
        for (size_t i = 3; i < long_len; i++) wlong[i] = (WCHAR)(L'a' + (i % 26));
        wlong[long_len] = 0;

        CHECK(IShellLinkW_SetWorkingDirectory(slw, wlong) == S_OK, "shelllink: SetWorkingDirectory(2200)");
        wout[0] = 0;
        CHECK(IShellLinkW_GetWorkingDirectory(slw, wout, (int)(long_len + 8)) == S_OK && wcslen(wout) == long_len,
              "shelllink: GetWorkingDirectory len=%u", (unsigned)wcslen(wout));
        if (sla) {
            aout[0] = 0;
            CHECK(IShellLinkA_GetWorkingDirectory(sla, aout, (int)(long_len + 8)) == S_OK && strlen(aout) == long_len,
                  "shelllink: LinkA::GetWorkingDirectory len=%u", (unsigned)strlen(aout));
        }

        CHECK(IShellLinkW_SetIconLocation(slw, wlong, 7) == S_OK, "shelllink: SetIconLocation(2200)");
        if (sla) {
            int idx = -1;
            aout[0] = 0;
            CHECK(IShellLinkA_GetIconLocation(sla, aout, (int)(long_len + 8), &idx) == S_OK &&
                  strlen(aout) == long_len && idx == 7,
                  "shelllink: LinkA::GetIconLocation len=%u idx=%d", (unsigned)strlen(aout), idx);
        }

        CHECK(IShellLinkW_SetRelativePath(slw, wlong, 0) == S_OK, "shelllink: SetRelativePath(2200)");
    }
    free(wlong); free(wout); free(aout);

    /* Uncapped IShellLinkDataList::AddDataBlock (> 65535 bytes) + bad pointer check */
    if (dl) {
        CHECK(IShellLinkDataList_AddDataBlock(dl, noacc) == E_INVALIDARG, "shelllink: AddDataBlock(noacc)");
        const DWORD big_sz = 70000u;
        BYTE *blk = (BYTE *)calloc(1, big_sz);
        CHECK(blk != NULL, "shelllink: alloc 70000B data block");
        if (blk) {
            DWORD sig = 0xA0001442u;
            memcpy(blk, &big_sz, 4);
            memcpy(blk + 4, &sig, 4);
            blk[8] = 0x5A;
            blk[big_sz - 1] = 0xA5;
            CHECK(IShellLinkDataList_AddDataBlock(dl, blk) == S_OK, "shelllink: AddDataBlock(70000B)");
            void *copied = NULL;
            CHECK(IShellLinkDataList_CopyDataBlock(dl, sig, &copied) == S_OK && copied != NULL,
                  "shelllink: CopyDataBlock(70000B)");
            if (copied) {
                DWORD csz = 0;
                memcpy(&csz, copied, 4);
                CHECK(csz == big_sz && ((BYTE *)copied)[8] == 0x5A && ((BYTE *)copied)[big_sz - 1] == 0xA5,
                      "shelllink: CopyDataBlock roundtrip sz=%lu", (unsigned long)csz);
                LocalFree(copied);
            }
            free(blk);
        }
        IShellLinkDataList_Release(dl);
    }
    if (pf) IPersistFile_Release(pf);
    if (sla) IShellLinkA_Release(sla);
    IShellLinkW_Release(slw);
}

static void test_explorer(void)
{
    void *sw = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &T_IID_IShellWindows, &sw);
    CHECK(hr == S_OK && sw != NULL, "explorer: CoCreateInstance(CLSID_ShellWindows) hr=%#lx", (unsigned long)hr);
    if (!sw) return;

    void **swvt = *(void ***)sw;
    /* DesktopDispatch: uncapped >2048 WCHAR Navigate/get_LocationURL + put_StatusText/get_StatusText + scalar getters */
    VARIANT loc, empty;
    VariantInit(&loc); VariantInit(&empty);
    loc.vt = VT_I4; loc.lVal = 0;
    LONG hwnd_out = 0;
    IDispatch *desk = NULL;
    hr = ((HRESULT (WINAPI *)(void *, VARIANT *, VARIANT *, int, LONG *, int, IDispatch **))swvt[15])(
        sw, &loc, &empty, 8 /* SWC_DESKTOP */, &hwnd_out, 1 /* SWFO_NEEDDISPATCH */, &desk);
    CHECK(hr == S_OK && desk != NULL, "explorer: FindWindowSW(SWC_DESKTOP) hr=%#lx", (unsigned long)hr);
    if (desk) {
        IWebBrowser2 *wb = NULL;
        hr = IDispatch_QueryInterface(desk, &T_IID_IWebBrowser2, (void **)&wb);
        CHECK(hr == S_OK && wb != NULL, "explorer: QI IWebBrowser2 hr=%#lx", (unsigned long)hr);
        if (wb) {
            /* Two 3000-char property names sharing an identical 2999-char prefix:
             * with the old exp_read_wstr max_len=2048 cap they collided and overwrote each other. */
            const UINT ulen = 3000;
            WCHAR *raw1 = (WCHAR *)malloc((ulen + 1) * sizeof(WCHAR));
            WCHAR *raw2 = (WCHAR *)malloc((ulen + 1) * sizeof(WCHAR));
            if (raw1 && raw2) {
                for (UINT i = 0; i < ulen - 1; i++) raw1[i] = raw2[i] = (WCHAR)(L'a' + (i % 26));
                raw1[ulen - 1] = L'1'; raw1[ulen] = 0;
                raw2[ulen - 1] = L'2'; raw2[ulen] = 0;
                BSTR k1 = SysAllocStringLen(raw1, ulen);
                BSTR k2 = SysAllocStringLen(raw2, ulen);
                CHECK(k1 != NULL && k2 != NULL, "explorer: alloc 3000-char property keys");
                if (k1 && k2) {
                    VARIANT v1, v2, g1, g2;
                    VariantInit(&v1); v1.vt = VT_I4; v1.lVal = 1111;
                    VariantInit(&v2); v2.vt = VT_I4; v2.lVal = 2222;
                    VariantInit(&g1); VariantInit(&g2);
                    CHECK(IWebBrowser2_PutProperty(wb, k1, v1) == S_OK, "explorer: PutProperty(k1 3000)");
                    CHECK(IWebBrowser2_PutProperty(wb, k2, v2) == S_OK, "explorer: PutProperty(k2 3000)");
                    CHECK(IWebBrowser2_GetProperty(wb, k1, &g1) == S_OK && g1.vt == VT_I4 && g1.lVal == 1111,
                          "explorer: GetProperty(k1 3000) vt=%u val=%ld", g1.vt, (long)g1.lVal);
                    CHECK(IWebBrowser2_GetProperty(wb, k2, &g2) == S_OK && g2.vt == VT_I4 && g2.lVal == 2222,
                          "explorer: GetProperty(k2 3000) vt=%u val=%ld", g2.vt, (long)g2.lVal);
                    VariantClear(&g1); VariantClear(&g2);
                }
                if (k1) SysFreeString(k1);
                if (k2) SysFreeString(k2);
            }
            free(raw1); free(raw2);
            IWebBrowser2_Release(wb);
        }
        IDispatch_Release(desk);
    }

    /* IShellWindows::RegisterPending + FindWindowSW with > 65536 byte PIDL SafeArray */
    const ULONG pidl_sz = 70000u;
    SAFEARRAYBOUND sb = { pidl_sz, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &sb);
    CHECK(sa != NULL, "explorer: create 70000B SafeArray");
    if (sa) {
        BYTE *data = NULL;
        if (SUCCEEDED(SafeArrayAccessData(sa, (void **)&data)) && data) {
            memset(data, 0x3C, pidl_sz);
            data[0] = 0x11; data[pidl_sz - 1] = 0x99;
            SafeArrayUnaccessData(sa);
        }
        VARIANT vpidl;
        VariantInit(&vpidl);
        vpidl.vt = VT_ARRAY | VT_UI1;
        vpidl.parray = sa;
        LONG cookie = 0;
        /* IShellWindows::RegisterPending = slot 11, Revoke = slot 12, FindWindowSW = slot 15 */
        hr = ((HRESULT (WINAPI *)(void *, LONG, VARIANT *, VARIANT *, int, LONG *))swvt[11])(
            sw, 4321, &vpidl, &empty, 2 /* SWC_BROWSER */, &cookie);
        CHECK(hr == S_OK && cookie > 0, "explorer: RegisterPending(70000B PIDL) hr=%#lx cookie=%ld",
              (unsigned long)hr, (long)cookie);
        if (hr == S_OK && cookie > 0) {
            LONG fhwnd = 0;
            IDispatch *fdisp = NULL;
            hr = ((HRESULT (WINAPI *)(void *, VARIANT *, VARIANT *, int, LONG *, int, IDispatch **))swvt[15])(
                sw, &vpidl, &empty, 2 /* SWC_BROWSER */, &fhwnd, 0, &fdisp);
            CHECK(hr == S_OK && fhwnd == 4321, "explorer: FindWindowSW(70000B PIDL) hr=%#lx hwnd=%ld",
                  (unsigned long)hr, (long)fhwnd);
            if (fdisp) IDispatch_Release(fdisp);
            ((HRESULT (WINAPI *)(void *, LONG))swvt[12])(sw, cookie);
        }
        VariantClear(&vpidl);
    }

    ((ULONG (WINAPI *)(void *))swvt[2])(sw);
}

static void test_wbemdisp(void *noacc, void *ro)
{
    /* 1. SWbemNamedValueSet: QI probes (NOACCESS & READONLY), GetIDsOfNames probes, getters/methods probes, VariantEnum rollback */
    IDispatch *nvs = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_SWbemNamedValueSet, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_ISWbemNamedValueSet, (void **)&nvs);
    CHECK(hr == S_OK && nvs != NULL, "wbemdisp: create SWbemNamedValueSet hr=%#lx", (unsigned long)hr);
    if (nvs) {
        void *outp = NULL;
        CHECK(IDispatch_QueryInterface(nvs, &IID_IUnknown, (void **)noacc) == E_POINTER, "wbemdisp: NVS QI(noacc out)");
        CHECK(IDispatch_QueryInterface(nvs, &IID_IUnknown, (void **)ro) == E_POINTER, "wbemdisp: NVS QI(ro out)");
        CHECK(IDispatch_QueryInterface(nvs, (const IID *)noacc, &outp) == E_INVALIDARG && !outp, "wbemdisp: NVS QI(noacc riid)");

        DISPID did = 0;
        LPOLESTR bad_nm = (LPOLESTR)noacc;
        LPOLESTR good_nm = (LPOLESTR)L"Count";
        CHECK(IDispatch_GetIDsOfNames(nvs, &kGuidNull, (LPOLESTR *)noacc, 1, 0, &did) == E_POINTER, "wbemdisp: NVS GetIDsOfNames(noacc names)");
        CHECK(IDispatch_GetIDsOfNames(nvs, &kGuidNull, &good_nm, 1, 0, (DISPID *)noacc) == E_POINTER, "wbemdisp: NVS GetIDsOfNames(noacc ids)");
        CHECK(IDispatch_GetIDsOfNames(nvs, &kGuidNull, &bad_nm, 1, 0, &did) == E_POINTER, "wbemdisp: NVS GetIDsOfNames(noacc names[0])");

        void **vt = *(void ***)nvs;
        /* ISWbemNamedValueSet slots: 7=get__NewEnum, 8=Item, 9=get_Count, 10=Add, 11=Remove, 12=Clone */
        CHECK(((HRESULT (WINAPI *)(void *, IUnknown **))vt[7])(nvs, (IUnknown **)noacc) == E_POINTER, "wbemdisp: NVS get__NewEnum(noacc)");
        CHECK(((HRESULT (WINAPI *)(void *, LONG *))vt[9])(nvs, (LONG *)noacc) == E_POINTER, "wbemdisp: NVS get_Count(noacc)");
        CHECK(((HRESULT (WINAPI *)(void *, void **))vt[12])(nvs, (void **)noacc) == E_POINTER, "wbemdisp: NVS Clone(noacc)");

        BSTR k1 = SysAllocString(L"KeyA");
        BSTR k2 = SysAllocString(L"KeyB");
        VARIANT v1, v2;
        VariantInit(&v1); v1.vt = VT_I4; v1.lVal = 111;
        VariantInit(&v2); v2.vt = VT_I4; v2.lVal = 222;
        IDispatch *nv1 = NULL, *nv2 = NULL;
        CHECK(((HRESULT (WINAPI *)(void *, BSTR, VARIANT *, LONG, IDispatch **))vt[10])(nvs, (BSTR)noacc, &v1, 0, &nv1) == (HRESULT)0x80041008u,
              "wbemdisp: NVS Add(noacc name)");
        CHECK(((HRESULT (WINAPI *)(void *, BSTR, VARIANT *, LONG, IDispatch **))vt[10])(nvs, k1, (VARIANT *)noacc, 0, &nv1) == (HRESULT)0x80041008u,
              "wbemdisp: NVS Add(noacc val)");
        CHECK(((HRESULT (WINAPI *)(void *, BSTR, VARIANT *, LONG, IDispatch **))vt[10])(nvs, k1, &v1, 0, (IDispatch **)noacc) == (HRESULT)0x80041008u,
              "wbemdisp: NVS Add(noacc out)");
        CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch **))vt[8])(nvs, (BSTR)noacc, 0, &nv1) == (HRESULT)0x80041008u,
              "wbemdisp: NVS Item(noacc name)");
        CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch **))vt[8])(nvs, k1, 0, (IDispatch **)noacc) == (HRESULT)0x80041008u,
              "wbemdisp: NVS Item(noacc out)");
        CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG))vt[11])(nvs, (BSTR)noacc, 0) == (HRESULT)0x80041008u,
              "wbemdisp: NVS Remove(noacc name)");

        /* Add two items and verify SWbemNamedValue probes + VariantEnum::Next rollback on PAGE_NOACCESS */
        CHECK(((HRESULT (WINAPI *)(void *, BSTR, VARIANT *, LONG, IDispatch **))vt[10])(nvs, k1, &v1, 0, &nv1) == S_OK && nv1, "wbemdisp: NVS Add KeyA");
        CHECK(((HRESULT (WINAPI *)(void *, BSTR, VARIANT *, LONG, IDispatch **))vt[10])(nvs, k2, &v2, 0, &nv2) == S_OK && nv2, "wbemdisp: NVS Add KeyB");
        if (nv1) {
            void **nvvt = *(void ***)nv1;
            /* ISWbemNamedValue: 7=get_Value, 8=put_Value, 9=get_Name */
            CHECK(((HRESULT (WINAPI *)(void *, VARIANT *))nvvt[7])(nv1, (VARIANT *)noacc) == (HRESULT)0x80041008u, "wbemdisp: NV get_Value(noacc)");
            CHECK(((HRESULT (WINAPI *)(void *, VARIANT *))nvvt[8])(nv1, (VARIANT *)noacc) == (HRESULT)0x80041008u, "wbemdisp: NV put_Value(noacc)");
            CHECK(((HRESULT (WINAPI *)(void *, BSTR *))nvvt[9])(nv1, (BSTR *)noacc) == (HRESULT)0x80041008u, "wbemdisp: NV get_Name(noacc)");
            IDispatch_Release(nv1);
        }
        if (nv2) IDispatch_Release(nv2);

        IUnknown *eu = NULL;
        CHECK(((HRESULT (WINAPI *)(void *, IUnknown **))vt[7])(nvs, &eu) == S_OK && eu, "wbemdisp: NVS get__NewEnum");
        if (eu) {
            IEnumVARIANT *ev = NULL;
            CHECK(IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev, "wbemdisp: QI IEnumVARIANT");
            if (ev) {
                ULONG fetched = 99;
                VARIANT outv[2];
                VariantInit(&outv[0]); VariantInit(&outv[1]);
                CHECK(IEnumVARIANT_Next(ev, 1, (VARIANT *)noacc, &fetched) == E_POINTER, "wbemdisp: VariantEnum::Next(noacc rgvar)");
                CHECK(IEnumVARIANT_Next(ev, 1, (VARIANT *)ro, &fetched) == E_POINTER, "wbemdisp: VariantEnum::Next(ro rgvar)");
                CHECK(IEnumVARIANT_Next(ev, 1, &outv[0], (ULONG *)noacc) == E_POINTER, "wbemdisp: VariantEnum::Next(noacc fetched)");
                CHECK(IEnumVARIANT_Next(ev, 1, &outv[0], (ULONG *)ro) == E_POINTER, "wbemdisp: VariantEnum::Next(ro fetched)");
                /* Huge celt with valid stack rgvar must fail via tt_mem_writable BEFORE zeroing live stack */
                struct { uint64_t pre; VARIANT v; uint64_t post; } frame;
                frame.pre = 0x1122334455667788ull;
                VariantInit(&frame.v);
                frame.v.vt = VT_I4;
                frame.v.lVal = 0x13572468;
                frame.post = 0x8877665544332211ull;
                ULONG mgot = 0xCAFEBABEu;
                CHECK(IEnumVARIANT_Next(ev, 0x40000001u, &frame.v, &mgot) == E_POINTER,
                      "wbemdisp: VariantEnum::Next(0x40000001u) -> E_POINTER");
                CHECK(IEnumVARIANT_Next(ev, 0x04000000u, &frame.v, &mgot) == E_POINTER,
                      "wbemdisp: VariantEnum::Next(0x04000000u) -> E_POINTER");
                CHECK(frame.pre == 0x1122334455667788ull && frame.post == 0x8877665544332211ull &&
                      frame.v.vt == VT_I4 && frame.v.lVal == 0x13572468 && mgot == 0xCAFEBABEu,
                      "wbemdisp: VariantEnum::Next huge celt preserved stack canaries");
                /* Position must NOT have advanced after failed pokes */
                fetched = 0;
                hr = IEnumVARIANT_Next(ev, 2, outv, &fetched);
                CHECK(hr == S_OK && fetched == 2, "wbemdisp: VariantEnum::Next after failed pokes got=%lu hr=%#lx",
                      (unsigned long)fetched, (unsigned long)hr);
                VariantClear(&outv[0]); VariantClear(&outv[1]);
                IEnumVARIANT_Release(ev);
            }
            IUnknown_Release(eu);
        }
        SysFreeString(k1); SysFreeString(k2);
        IDispatch_Release(nvs);
    }

    /* 2. SWbemLocator -> SWbemServices -> SWbemObject / SWbemObjectSet / SWbemPropertySet probes */
    IDispatch *loc = NULL;
    hr = CoCreateInstance(&T_CLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &T_IID_ISWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "wbemdisp: create SWbemLocator hr=%#lx", (unsigned long)hr);
    if (loc) {
        void **lvt = *(void ***)loc;
        /* ISWbemLocator: 7=ConnectServer, 8=get_Security_ */
        IDispatch *svc = NULL;
        CHECK(IDispatch_QueryInterface(loc, &T_IID_ISWbemLocator, (void **)ro) == E_POINTER, "wbemdisp: Locator QI(ro out)");
        CHECK(((HRESULT (WINAPI *)(void *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, IDispatch **))lvt[7])(
                loc, NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, (IDispatch **)noacc) == E_POINTER,
              "wbemdisp: Locator::ConnectServer(noacc out)");
        CHECK(((HRESULT (WINAPI *)(void *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, IDispatch **))lvt[7])(
                loc, (BSTR)noacc, NULL, NULL, NULL, NULL, NULL, 0, NULL, &svc) == (HRESULT)0x80041008u,
              "wbemdisp: Locator::ConnectServer(noacc server)");
        CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))lvt[8])(loc, (IDispatch **)noacc) == E_POINTER,
              "wbemdisp: Locator::get_Security_(noacc)");

        BSTR bns = SysAllocString(L"root\\cimv2");
        hr = ((HRESULT (WINAPI *)(void *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, IDispatch **))lvt[7])(
                loc, NULL, bns, NULL, NULL, NULL, NULL, 0, NULL, &svc);
        CHECK(hr == S_OK && svc != NULL, "wbemdisp: ConnectServer(root\\cimv2) hr=%#lx", (unsigned long)hr);
        if (svc) {
            void **svt = *(void ***)svc;
            /* ISWbemServices: 7=Get, 11=InstancesOf, 25=get_Security_ */
            IDispatch *obj = NULL, *oset = NULL;
            CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch *, IDispatch **))svt[7])(svc, NULL, 0, NULL, (IDispatch **)noacc) == E_POINTER,
                  "wbemdisp: Services::Get(noacc out)");
            CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch *, IDispatch **))svt[7])(svc, (BSTR)noacc, 0, NULL, &obj) == (HRESULT)0x80041008u,
                  "wbemdisp: Services::Get(noacc path)");
            CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch *, IDispatch **))svt[11])(svc, NULL, 0, NULL, (IDispatch **)noacc) == E_POINTER,
                  "wbemdisp: Services::InstancesOf(noacc out)");
            CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch *, IDispatch **))svt[11])(svc, (BSTR)noacc, 0, NULL, &oset) == (HRESULT)0x80041008u,
                  "wbemdisp: Services::InstancesOf(noacc cls)");
            /* ISWbemServices: 13=SubclassesOf, 14=SubclassesOfAsync */
            CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch *, IDispatch **))svt[13])(svc, NULL, 0, NULL, (IDispatch **)ro) == E_POINTER,
                  "wbemdisp: Services::SubclassesOf(ro out)");
            CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch *, IDispatch **))svt[13])(svc, (BSTR)noacc, 0, NULL, &oset) == (HRESULT)0x80041008u,
                  "wbemdisp: Services::SubclassesOf(noacc sup)");
            CHECK(((HRESULT (WINAPI *)(void *, IDispatch *, BSTR, LONG, IDispatch *, IDispatch *))svt[14])(svc, loc, (BSTR)noacc, 0, NULL, NULL) == (HRESULT)0x80041008u,
                  "wbemdisp: Services::SubclassesOfAsync(noacc sup)");
            CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))svt[25])(svc, (IDispatch **)noacc) == E_POINTER,
                  "wbemdisp: Services::get_Security_(noacc)");

            BSTR bcls = SysAllocString(L"Win32_OperatingSystem");
            hr = ((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch *, IDispatch **))svt[11])(svc, bcls, 0, NULL, &oset);
            CHECK(hr == S_OK && oset != NULL, "wbemdisp: InstancesOf(Win32_OperatingSystem) hr=%#lx", (unsigned long)hr);
            if (oset) {
                void **osvt = *(void ***)oset;
                /* ISWbemObjectSet: 7=get__NewEnum, 8=Item, 9=get_Count, 10=get_Security_, 11=ItemIndex */
                CHECK(((HRESULT (WINAPI *)(void *, IUnknown **))osvt[7])(oset, (IUnknown **)noacc) == E_POINTER, "wbemdisp: ObjectSet get__NewEnum(noacc)");
                CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch **))osvt[8])(oset, (BSTR)noacc, 0, &obj) == (HRESULT)0x80041008u,
                      "wbemdisp: ObjectSet Item(noacc path)");
                CHECK(((HRESULT (WINAPI *)(void *, BSTR, LONG, IDispatch **))osvt[8])(oset, bcls, 0, (IDispatch **)noacc) == (HRESULT)0x80041008u,
                      "wbemdisp: ObjectSet Item(noacc out)");
                CHECK(((HRESULT (WINAPI *)(void *, LONG *))osvt[9])(oset, (LONG *)noacc) == E_POINTER, "wbemdisp: ObjectSet get_Count(noacc)");
                CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))osvt[10])(oset, (IDispatch **)noacc) == E_POINTER, "wbemdisp: ObjectSet get_Security_(noacc)");
                CHECK(((HRESULT (WINAPI *)(void *, LONG, IDispatch **))osvt[11])(oset, 0, (IDispatch **)noacc) == E_POINTER, "wbemdisp: ObjectSet ItemIndex(noacc)");

                hr = ((HRESULT (WINAPI *)(void *, LONG, IDispatch **))osvt[11])(oset, 0, &obj);
                CHECK(hr == S_OK && obj != NULL, "wbemdisp: ObjectSet::ItemIndex(0) hr=%#lx", (unsigned long)hr);
                if (obj) {
                    void *qout = NULL;
                    CHECK(IDispatch_QueryInterface(obj, &T_IID_ISWbemObject, (void **)noacc) == E_POINTER, "wbemdisp: Object QI(noacc out)");
                    CHECK(IDispatch_QueryInterface(obj, &T_IID_ISWbemObject, (void **)ro) == E_POINTER, "wbemdisp: Object QI(ro out)");
                    CHECK(IDispatch_QueryInterface(obj, (const IID *)noacc, &qout) == E_INVALIDARG && !qout, "wbemdisp: Object QI(noacc riid)");

                    DISPID odid = 0;
                    LPOLESTR obad = (LPOLESTR)noacc;
                    LPOLESTR ogood = (LPOLESTR)L"Caption";
                    CHECK(IDispatch_GetIDsOfNames(obj, &kGuidNull, (LPOLESTR *)noacc, 1, 0, &odid) == E_POINTER, "wbemdisp: Object GetIDsOfNames(noacc names)");
                    CHECK(IDispatch_GetIDsOfNames(obj, &kGuidNull, &ogood, 1, 0, (DISPID *)noacc) == E_POINTER, "wbemdisp: Object GetIDsOfNames(noacc ids)");
                    CHECK(IDispatch_GetIDsOfNames(obj, &kGuidNull, &obad, 1, 0, &odid) == E_POINTER, "wbemdisp: Object GetIDsOfNames(noacc names[0])");

                    void **ovt = *(void ***)obj;
                    /* ISWbemObject: 21=Clone_, 22=GetObjectText_, 26=get_Qualifiers_, 27=get_Properties_, 28=get_Methods_, 29=get_Derivation_, 30=get_Path_, 31=get_Security_ */
                    CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))ovt[21])(obj, (IDispatch **)noacc) == E_POINTER, "wbemdisp: Object Clone_(noacc)");
                    CHECK(((HRESULT (WINAPI *)(void *, LONG, BSTR *))ovt[22])(obj, 0, (BSTR *)noacc) == E_POINTER, "wbemdisp: Object GetObjectText_(noacc)");
                    CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))ovt[26])(obj, (IDispatch **)noacc) == E_POINTER, "wbemdisp: Object get_Qualifiers_(noacc)");
                    CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))ovt[27])(obj, (IDispatch **)noacc) == E_POINTER, "wbemdisp: Object get_Properties_(noacc)");
                    CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))ovt[28])(obj, (IDispatch **)noacc) == E_POINTER, "wbemdisp: Object get_Methods_(noacc)");
                    CHECK(((HRESULT (WINAPI *)(void *, VARIANT *))ovt[29])(obj, (VARIANT *)noacc) == E_POINTER, "wbemdisp: Object get_Derivation_(noacc)");
                    CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))ovt[30])(obj, (IDispatch **)noacc) == E_POINTER, "wbemdisp: Object get_Path_(noacc)");
                    CHECK(((HRESULT (WINAPI *)(void *, IDispatch **))ovt[31])(obj, (IDispatch **)noacc) == E_POINTER, "wbemdisp: Object get_Security_(noacc)");

                    IDispatch *sec = NULL;
                    if (SUCCEEDED(((HRESULT (WINAPI *)(void *, IDispatch **))ovt[31])(obj, &sec)) && sec) {
                        void **secvt = *(void ***)sec;
                        /* ISWbemSecurity: 7=get_ImpersonationLevel, 9=get_AuthenticationLevel */
                        CHECK(((HRESULT (WINAPI *)(void *, LONG *))secvt[7])(sec, (LONG *)noacc) == E_POINTER, "wbemdisp: Security get_ImpersonationLevel(noacc)");
                        CHECK(((HRESULT (WINAPI *)(void *, LONG *))secvt[9])(sec, (LONG *)noacc) == E_POINTER, "wbemdisp: Security get_AuthenticationLevel(noacc)");
                        IDispatch_Release(sec);
                    }
                    IDispatch_Release(obj);
                }
                IDispatch_Release(oset);
            }
            SysFreeString(bcls);
            IDispatch_Release(svc);
        }
        SysFreeString(bns);
        IDispatch_Release(loc);
    }

    /* 3. CLSID_WinMGMTS IParseDisplayName probes */
    IParseDisplayName *pdn = NULL;
    hr = CoCreateInstance(&T_CLSID_WinMGMTS, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&pdn);
    CHECK(hr == S_OK && pdn != NULL, "wbemdisp: create WinMGMTS hr=%#lx", (unsigned long)hr);
    if (pdn) {
        ULONG eaten = 0;
        IMoniker *mk = NULL;
        CHECK(IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)L"winmgmts:", (ULONG *)noacc, &mk) == E_POINTER,
              "wbemdisp: WinMGMTS ParseDisplayName(noacc eaten)");
        CHECK(IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)L"winmgmts:", &eaten, (IMoniker **)noacc) == E_POINTER,
              "wbemdisp: WinMGMTS ParseDisplayName(noacc out)");
        CHECK(IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)noacc, &eaten, &mk) == E_INVALIDARG,
              "wbemdisp: WinMGMTS ParseDisplayName(noacc name)");
        IParseDisplayName_Release(pdn);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc != NULL && ro != NULL, "VirtualAlloc PAGE_NOACCESS / PAGE_READONLY");
    if (noacc && ro) {
        test_shelllink(noacc, ro);
        test_explorer();
        test_wbemdisp(noacc, ro);
    }
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);

    CoUninitialize();
    printf("test_h32_test13_gfx_1440: %d checks, %d failed\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_H32_TEST13_GFX_1440 OK\n");
    return g_fails ? 1 : 0;
}

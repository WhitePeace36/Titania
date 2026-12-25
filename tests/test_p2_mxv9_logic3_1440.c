/*
 * Regression test for Pre-Hunt-9 P2 Batch 16 (MXV-9) & Batch 15b (LOGIC-3):
 *   logic3: DirectShow FilterGraph DS_GRAPH_DISPATCH (IMediaControl, IMediaEventEx,
 *           IMediaPosition, IBasicAudio, IBasicVideo, IVideoWindow, IAMCollection, IFilterInfo)
 *           and IE tear-offs (ClassTypeInfo, IShellUIHelper, IHTMLLocation, IHTMLWindow2, IHTMLDocument2)
 *           via IDispatch::GetIDsOfNames / Invoke.
 *   mxv9:   Triggers src/share.cpp init_lock_dir() for .hint session-version lock byte
 *           (16 + SHARE_SCHEME) and foreign-scheme notice verification by the harness.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <control.h>
#include <exdisp.h>
#include <mshtml.h>
#include <dshow.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static const GUID kCLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_AsyncReader = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IGraphBuilder = { 0x56a868a9, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IBaseFilter   = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaControl = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaEventEx = { 0x56a868c0, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaPosition= { 0x56a868b2, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IBasicAudio   = { 0x56a868b3, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IBasicVideo   = { 0x56a868b5, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IVideoWindow  = { 0x56a868b4, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static HRESULT get_id(IDispatch *d, const WCHAR *name, DISPID *out)
{
    LPOLESTR n = (LPOLESTR)name;
    *out = 0x12345678;
    return IDispatch_GetIDsOfNames(d, &IID_NULL, &n, 1, LOCALE_USER_DEFAULT, out);
}

static HRESULT invoke0(IDispatch *d, DISPID id, WORD flags, VARIANT *res, EXCEPINFO *ei)
{
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    if (res) VariantInit(res);
    return IDispatch_Invoke(d, id, &IID_NULL, LOCALE_USER_DEFAULT, flags, &dp, res, ei, NULL);
}

static HRESULT invoke1(IDispatch *d, DISPID id, WORD flags, VARIANT *arg0, VARIANT *res, EXCEPINFO *ei)
{
    DISPID put_id = DISPID_PROPERTYPUT;
    DISPPARAMS dp = { arg0, (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) ? &put_id : NULL,
                      1, (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) ? 1u : 0u };
    if (res) VariantInit(res);
    return IDispatch_Invoke(d, id, &IID_NULL, LOCALE_USER_DEFAULT, flags, &dp, res, ei, NULL);
}

static void check_dispid(IDispatch *d, const char *ctx, const WCHAR *name, DISPID expected)
{
    DISPID id = -999;
    HRESULT hr = get_id(d, name, &id);
    CHECK(hr == S_OK && id == expected, "%s GetIDsOfNames(%ls): hr=0x%08lx id=0x%08lx want=0x%08lx",
          ctx, name, (unsigned long)hr, (unsigned long)id, (unsigned long)expected);
}

static void check_unknown(IDispatch *d, const char *ctx)
{
    DISPID id = 0x5555;
    HRESULT hr = get_id(d, L"NoSuchMember1440", &id);
    CHECK(hr == DISP_E_UNKNOWNNAME && id == DISPID_UNKNOWN,
          "%s unknown name: hr=0x%08lx id=%ld", ctx, (unsigned long)hr, (long)id);
}

static void test_quartz_dispatch(void)
{
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IGraphBuilder, (void **)&gb);
    CHECK(hr == S_OK && gb != NULL, "CoCreateInstance(CLSID_FilterGraph): hr=0x%08lx", (unsigned long)hr);
    if (!gb) return;

    /* Add File Source (Async) so FilterCollection / IAMCollection / IFilterInfo are populated */
    IBaseFilter *src = NULL;
    hr = CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_IBaseFilter, (void **)&src);
    CHECK(hr == S_OK && src != NULL, "CoCreateInstance(CLSID_AsyncReader): hr=0x%08lx", (unsigned long)hr);
    if (src) {
        hr = IGraphBuilder_AddFilter(gb, src, L"TestSrc1440");
        CHECK(hr == S_OK, "AddFilter(TestSrc1440): hr=0x%08lx", (unsigned long)hr);
    }

    /* 1. IMediaControl */
    IMediaControl *mc = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &kIID_IMediaControl, (void **)&mc);
    CHECK(hr == S_OK && mc != NULL, "QI IMediaControl: hr=0x%08lx", (unsigned long)hr);
    if (mc) {
        IDispatch *d = (IDispatch *)mc;
        check_dispid(d, "IMediaControl", L"Run", 0x60020000);
        check_dispid(d, "IMediaControl", L"Pause", 0x60020001);
        check_dispid(d, "IMediaControl", L"Stop", 0x60020002);
        check_dispid(d, "IMediaControl", L"GetState", 0x60020003);
        check_dispid(d, "IMediaControl", L"RenderFile", 0x60020004);
        check_dispid(d, "IMediaControl", L"AddSourceFilter", 0x60020005);
        check_dispid(d, "IMediaControl", L"FilterCollection", 0x60020006);
        check_dispid(d, "IMediaControl", L"RegFilterCollection", 0x60020007);
        check_dispid(d, "IMediaControl", L"StopWhenReady", 0x60020008);
        check_unknown(d, "IMediaControl");

        hr = invoke0(d, 0x60020002, DISPATCH_METHOD, NULL, NULL);
        CHECK(hr == S_OK, "IMediaControl.Stop invoke: hr=0x%08lx", (unsigned long)hr);

        VARIANT v_to, v_res;
        VariantInit(&v_to); v_to.vt = VT_I4; v_to.lVal = 0;
        hr = invoke1(d, 0x60020003, DISPATCH_METHOD, &v_to, &v_res, NULL);
        CHECK(hr == S_OK && v_res.vt == VT_I4 && v_res.lVal == State_Stopped,
              "IMediaControl.GetState(0): hr=0x%08lx vt=%u val=%ld",
              (unsigned long)hr, v_res.vt, (long)v_res.lVal);
        VariantClear(&v_res);

        /* FilterCollection -> IAMCollection -> IFilterInfo */
        hr = invoke0(d, 0x60020006, DISPATCH_PROPERTYGET, &v_res, NULL);
        CHECK(hr == S_OK && v_res.vt == VT_DISPATCH && v_res.pdispVal != NULL,
              "IMediaControl.FilterCollection: hr=0x%08lx vt=%u", (unsigned long)hr, v_res.vt);
        if (hr == S_OK && v_res.vt == VT_DISPATCH && v_res.pdispVal) {
            IDispatch *col = v_res.pdispVal;
            check_dispid(col, "IAMCollection", L"Count", 0x60020000);
            check_dispid(col, "IAMCollection", L"Item", 0x60020001);
            check_dispid(col, "IAMCollection", L"_NewEnum", DISPID_NEWENUM);
            check_unknown(col, "IAMCollection");

            VARIANT cnt;
            hr = invoke0(col, 0x60020000, DISPATCH_PROPERTYGET, &cnt, NULL);
            CHECK(hr == S_OK && cnt.vt == VT_I4 && cnt.lVal == 1,
                  "IAMCollection.Count: hr=0x%08lx vt=%u val=%ld",
                  (unsigned long)hr, cnt.vt, (long)cnt.lVal);
            VariantClear(&cnt);

            VARIANT idx, item;
            VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 0;
            hr = invoke1(col, 0x60020001, DISPATCH_METHOD, &idx, &item, NULL);
            CHECK(hr == S_OK && item.vt == VT_DISPATCH && item.pdispVal != NULL,
                  "IAMCollection.Item(0): hr=0x%08lx vt=%u", (unsigned long)hr, item.vt);
            if (hr == S_OK && item.vt == VT_DISPATCH && item.pdispVal) {
                IDispatch *fi = item.pdispVal;
                check_dispid(fi, "IFilterInfo", L"FindPin", 0x60020000);
                check_dispid(fi, "IFilterInfo", L"Name", 0x60020001);
                check_dispid(fi, "IFilterInfo", L"VendorInfo", 0x60020002);
                check_dispid(fi, "IFilterInfo", L"Filter", 0x60020003);
                check_dispid(fi, "IFilterInfo", L"Pins", 0x60020004);
                check_dispid(fi, "IFilterInfo", L"IsFileSource", 0x60020005);
                check_dispid(fi, "IFilterInfo", L"Filename", 0x60020006);
                check_unknown(fi, "IFilterInfo");

                VARIANT nm, isfs;
                hr = invoke0(fi, 0x60020001, DISPATCH_PROPERTYGET, &nm, NULL);
                CHECK(hr == S_OK && nm.vt == VT_BSTR && nm.bstrVal && wcscmp(nm.bstrVal, L"TestSrc1440") == 0,
                      "IFilterInfo.Name: hr=0x%08lx vt=%u val=%ls",
                      (unsigned long)hr, nm.vt, nm.vt == VT_BSTR && nm.bstrVal ? nm.bstrVal : L"(null)");
                VariantClear(&nm);

                hr = invoke0(fi, 0x60020005, DISPATCH_PROPERTYGET, &isfs, NULL);
                CHECK(hr == S_OK && isfs.vt == VT_I4 && isfs.lVal == -1,
                      "IFilterInfo.IsFileSource: hr=0x%08lx vt=%u val=%ld",
                      (unsigned long)hr, isfs.vt, (long)isfs.lVal);
                VariantClear(&isfs);
            }
            VariantClear(&item);
        }
        VariantClear(&v_res);

        IMediaControl_Release(mc);
    }

    /* 2. IMediaEventEx */
    IMediaEventEx *me = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &kIID_IMediaEventEx, (void **)&me);
    CHECK(hr == S_OK && me != NULL, "QI IMediaEventEx: hr=0x%08lx", (unsigned long)hr);
    if (me) {
        IDispatch *d = (IDispatch *)me;
        check_dispid(d, "IMediaEvent", L"GetEventHandle", 0x60020000);
        check_dispid(d, "IMediaEvent", L"WaitForCompletion", 0x60020002);
        check_dispid(d, "IMediaEvent", L"CancelDefaultHandling", 0x60020003);
        check_dispid(d, "IMediaEvent", L"RestoreDefaultHandling", 0x60020004);
        check_dispid(d, "IMediaEvent", L"FreeEventParams", 0x60020005);
        check_dispid(d, "IMediaEventEx", L"SetNotifyWindow", 0x60030000);
        check_dispid(d, "IMediaEventEx", L"SetNotifyFlags", 0x60030001);
        check_dispid(d, "IMediaEventEx", L"GetNotifyFlags", 0x60030002);
        check_unknown(d, "IMediaEventEx");

        VARIANT v_ev, v_fl, v_set;
        hr = invoke0(d, 0x60020000, DISPATCH_METHOD, &v_ev, NULL);
        CHECK(hr == S_OK && ((v_ev.vt == VT_I4 && v_ev.lVal != 0) || (v_ev.vt == VT_I8 && v_ev.llVal != 0)),
              "IMediaEvent.GetEventHandle: hr=0x%08lx vt=%u", (unsigned long)hr, v_ev.vt);
        VariantClear(&v_ev);

        VariantInit(&v_set); v_set.vt = VT_I4; v_set.lVal = 1;
        hr = invoke1(d, 0x60030001, DISPATCH_METHOD, &v_set, NULL, NULL);
        CHECK(hr == S_OK, "IMediaEventEx.SetNotifyFlags(1): hr=0x%08lx", (unsigned long)hr);

        hr = invoke0(d, 0x60030002, DISPATCH_METHOD, &v_fl, NULL);
        CHECK(hr == S_OK && v_fl.vt == VT_I4 && v_fl.lVal == 1,
              "IMediaEventEx.GetNotifyFlags: hr=0x%08lx vt=%u val=%ld",
              (unsigned long)hr, v_fl.vt, (long)v_fl.lVal);
        VariantClear(&v_fl);

        /* Review #3b: >32-bit lEvCode to FreeEventParams must return DISP_E_OVERFLOW (not truncate on x64) */
        {
            VARIANT fargs[3];
            VariantInit(&fargs[0]); fargs[0].vt = VT_I4; fargs[0].lVal = 0;
            VariantInit(&fargs[1]); fargs[1].vt = VT_I4; fargs[1].lVal = 0;
            VariantInit(&fargs[2]); fargs[2].vt = VT_I8; fargs[2].llVal = 0x100000001LL;
            DISPPARAMS fdp = { fargs, NULL, 3, 0 };
            UINT argerr = 99;
            hr = IDispatch_Invoke(d, 0x60020005, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD,
                                  &fdp, NULL, NULL, &argerr);
            CHECK(hr == DISP_E_OVERFLOW && argerr == 2,
                  "IMediaEventEx.FreeEventParams >32-bit lEvCode: hr=0x%08lx argerr=%u",
                  (unsigned long)hr, argerr);
        }

        IMediaEventEx_Release(me);
    }

    /* 3. IMediaPosition (VT_R8 REFTIME/Rate!) */
    IMediaPosition *mp = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &kIID_IMediaPosition, (void **)&mp);
    CHECK(hr == S_OK && mp != NULL, "QI IMediaPosition: hr=0x%08lx", (unsigned long)hr);
    if (mp) {
        IDispatch *d = (IDispatch *)mp;
        check_dispid(d, "IMediaPosition", L"Duration", 0x60020000);
        check_dispid(d, "IMediaPosition", L"CurrentPosition", 0x60020001);
        check_dispid(d, "IMediaPosition", L"StopTime", 0x60020002);
        check_dispid(d, "IMediaPosition", L"PrerollTime", 0x60020003);
        check_dispid(d, "IMediaPosition", L"Rate", 0x60020004);
        check_dispid(d, "IMediaPosition", L"CanSeekForward", 0x60020005);
        check_dispid(d, "IMediaPosition", L"CanSeekBackward", 0x60020006);
        check_unknown(d, "IMediaPosition");

        /* Review #3a: DS_PROP_R8 must NOT expose bogus named parameter "v" */
        {
            LPOLESTR pnames[2] = { (LPOLESTR)L"Rate", (LPOLESTR)L"v" };
            DISPID pids[2] = { 0x1111, 0x2222 };
            hr = IDispatch_GetIDsOfNames(d, &IID_NULL, pnames, 2, LOCALE_USER_DEFAULT, pids);
            CHECK(hr == DISP_E_UNKNOWNNAME && pids[0] == 0x60020004 && pids[1] == DISPID_UNKNOWN,
                  "IMediaPosition GetIDsOfNames(Rate, v): hr=0x%08lx ids=%lx,%lx",
                  (unsigned long)hr, (unsigned long)pids[0], (unsigned long)pids[1]);
        }

        VARIANT v;
        hr = invoke0(d, 0x60020004, DISPATCH_PROPERTYGET, &v, NULL);
        CHECK(hr == S_OK && v.vt == VT_R8 && v.dblVal == 1.0,
              "IMediaPosition.Rate get: hr=0x%08lx vt=%u val=%f", (unsigned long)hr, v.vt, v.dblVal);
        VariantClear(&v);

        hr = invoke0(d, 0x60020003, DISPATCH_PROPERTYGET, &v, NULL);
        CHECK(hr == S_OK && v.vt == VT_R8 && v.dblVal == 0.0,
              "IMediaPosition.PrerollTime get: hr=0x%08lx vt=%u val=%f", (unsigned long)hr, v.vt, v.dblVal);
        VariantClear(&v);

        VARIANT r_arg;
        VariantInit(&r_arg); r_arg.vt = VT_R8; r_arg.dblVal = 0.0;
        hr = invoke1(d, 0x60020003, DISPATCH_PROPERTYPUT, &r_arg, NULL, NULL);
        CHECK(hr == S_OK, "IMediaPosition.PrerollTime put: hr=0x%08lx", (unsigned long)hr);

        hr = invoke0(d, 0x60020005, DISPATCH_METHOD, &v, NULL);
        CHECK(hr == S_OK && v.vt == VT_I4, "IMediaPosition.CanSeekForward: hr=0x%08lx vt=%u",
              (unsigned long)hr, v.vt);
        VariantClear(&v);

        IMediaPosition_Release(mp);
    }

    /* 4. IBasicAudio */
    IBasicAudio *ba = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &kIID_IBasicAudio, (void **)&ba);
    CHECK(hr == S_OK && ba != NULL, "QI IBasicAudio: hr=0x%08lx", (unsigned long)hr);
    if (ba) {
        IDispatch *d = (IDispatch *)ba;
        check_dispid(d, "IBasicAudio", L"Volume", 0x60020000);
        check_dispid(d, "IBasicAudio", L"Balance", 0x60020001);
        check_unknown(d, "IBasicAudio");
        IBasicAudio_Release(ba);
    }

    /* 5. IBasicVideo */
    IBasicVideo *bv = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &kIID_IBasicVideo, (void **)&bv);
    CHECK(hr == S_OK && bv != NULL, "QI IBasicVideo: hr=0x%08lx", (unsigned long)hr);
    if (bv) {
        IDispatch *d = (IDispatch *)bv;
        check_dispid(d, "IBasicVideo", L"AvgTimePerFrame", 0x60020000);
        check_dispid(d, "IBasicVideo", L"BitRate", 0x60020001);
        check_dispid(d, "IBasicVideo", L"VideoWidth", 0x60020003);
        check_dispid(d, "IBasicVideo", L"VideoHeight", 0x60020004);
        check_dispid(d, "IBasicVideo", L"SourceLeft", 0x60020005);
        check_dispid(d, "IBasicVideo", L"SetSourcePosition", 0x6002000D);
        check_dispid(d, "IBasicVideo", L"IsUsingDefaultSource", 0x60020016);
        check_unknown(d, "IBasicVideo");
        IBasicVideo_Release(bv);
    }

    /* 6. IVideoWindow */
    IVideoWindow *vw = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &kIID_IVideoWindow, (void **)&vw);
    CHECK(hr == S_OK && vw != NULL, "QI IVideoWindow: hr=0x%08lx", (unsigned long)hr);
    if (vw) {
        IDispatch *d = (IDispatch *)vw;
        check_dispid(d, "IVideoWindow", L"Caption", 0x60020000);
        check_dispid(d, "IVideoWindow", L"WindowStyle", 0x60020001);
        check_dispid(d, "IVideoWindow", L"Visible", 0x60020006);
        check_dispid(d, "IVideoWindow", L"Owner", 0x6002000B);
        check_dispid(d, "IVideoWindow", L"FullScreenMode", 0x6002000E);
        check_dispid(d, "IVideoWindow", L"SetWindowPosition", 0x60020011);
        check_dispid(d, "IVideoWindow", L"IsCursorHidden", 0x60020017);
        check_unknown(d, "IVideoWindow");
        /* Review #3a: DS_PROP_LPTR must NOT expose bogus named parameter "v" */
        {
            LPOLESTR pnames[2] = { (LPOLESTR)L"Owner", (LPOLESTR)L"v" };
            DISPID pids[2] = { 0x1111, 0x2222 };
            hr = IDispatch_GetIDsOfNames(d, &IID_NULL, pnames, 2, LOCALE_USER_DEFAULT, pids);
            CHECK(hr == DISP_E_UNKNOWNNAME && pids[0] == 0x6002000B && pids[1] == DISPID_UNKNOWN,
                  "IVideoWindow GetIDsOfNames(Owner, v): hr=0x%08lx ids=%lx,%lx",
                  (unsigned long)hr, (unsigned long)pids[0], (unsigned long)pids[1]);
        }
        IVideoWindow_Release(vw);
    }

    if (src) IBaseFilter_Release(src);
    IGraphBuilder_Release(gb);
}

static void pump_msgs(void)
{
    MSG msg;
    for (int i = 0; i < 64 && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE); i++) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void test_ieframe_dispatch(void)
{
    IWebBrowser2 *wb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWebBrowser2, (void **)&wb);
    CHECK(hr == S_OK && wb != NULL, "CoCreateInstance(CLSID_WebBrowser): hr=0x%08lx", (unsigned long)hr);
    if (!wb) return;

    /* 1. ClassTypeInfo (IProvideClassInfo2::GetClassInfo) */
    IProvideClassInfo2 *pci = NULL;
    hr = IWebBrowser2_QueryInterface(wb, &IID_IProvideClassInfo2, (void **)&pci);
    CHECK(hr == S_OK && pci != NULL, "QI IProvideClassInfo2: hr=0x%08lx", (unsigned long)hr);
    if (pci) {
        ITypeInfo *ti = NULL;
        hr = IProvideClassInfo2_GetClassInfo(pci, &ti);
        CHECK(hr == S_OK && ti != NULL, "GetClassInfo: hr=0x%08lx", (unsigned long)hr);
        if (ti) {
            LPOLESTR nm = (LPOLESTR)L"Visible";
            MEMBERID mid = -999;
            hr = ITypeInfo_GetIDsOfNames(ti, &nm, 1, &mid);
            CHECK(hr == S_OK && mid == 402, "ClassTypeInfo GetIDsOfNames(Visible): hr=0x%08lx id=%ld",
                  (unsigned long)hr, (long)mid);

            LPOLESTR unk = (LPOLESTR)L"NoSuchProp1440";
            mid = 99;
            hr = ITypeInfo_GetIDsOfNames(ti, &unk, 1, &mid);
            CHECK(hr == DISP_E_UNKNOWNNAME && mid == DISPID_UNKNOWN,
                  "ClassTypeInfo unknown: hr=0x%08lx id=%ld", (unsigned long)hr, (long)mid);

            VARIANT v_vis;
            DISPPARAMS dp = { NULL, NULL, 0, 0 };
            VariantInit(&v_vis);
            hr = ITypeInfo_Invoke(ti, wb, 402, DISPATCH_PROPERTYGET, &dp, &v_vis, NULL, NULL);
            CHECK(hr == S_OK && v_vis.vt == VT_BOOL, "ClassTypeInfo Invoke(get_Visible): hr=0x%08lx vt=%u",
                  (unsigned long)hr, v_vis.vt);
            VariantClear(&v_vis);

            /* Review #1: passing 5-slot tearoff (IProvideClassInfo2*) must QI to IWebBrowser2 safely;
             * passing an unrelated IDispatch (FilterGraph IMediaControl*) must fail cleanly without crashing */
            VariantInit(&v_vis);
            hr = ITypeInfo_Invoke(ti, pci, 402, DISPATCH_PROPERTYGET, &dp, &v_vis, NULL, NULL);
            CHECK(hr == S_OK && v_vis.vt == VT_BOOL, "ClassTypeInfo Invoke(pci tearoff -> QI): hr=0x%08lx vt=%u",
                  (unsigned long)hr, v_vis.vt);
            VariantClear(&v_vis);

            IMediaControl *unrelated = NULL;
            if (SUCCEEDED(CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER,
                                           &kIID_IMediaControl, (void **)&unrelated)) && unrelated) {
                VariantInit(&v_vis);
                hr = ITypeInfo_Invoke(ti, unrelated, 402, DISPATCH_PROPERTYGET, &dp, &v_vis, NULL, NULL);
                CHECK(hr == E_NOINTERFACE, "ClassTypeInfo Invoke(unrelated IDispatch): hr=0x%08lx", (unsigned long)hr);
                VariantClear(&v_vis);
                IMediaControl_Release(unrelated);
            }

            ITypeInfo_Release(ti);
        }
        IProvideClassInfo2_Release(pci);
    }

    /* Navigate to about:blank so Document is ready */
    BSTR blank = SysAllocString(L"about:blank");
    hr = IWebBrowser2_Navigate(wb, blank, NULL, NULL, NULL, NULL);
    SysFreeString(blank);
    CHECK(SUCCEEDED(hr), "Navigate(about:blank): hr=0x%08lx", (unsigned long)hr);
    pump_msgs();

    IDispatch *doc = NULL;
    hr = IWebBrowser2_get_Document(wb, &doc);
    CHECK(hr == S_OK && doc != NULL, "get_Document: hr=0x%08lx", (unsigned long)hr);
    if (!doc) { IWebBrowser2_Release(wb); return; }

    /* 2. WebDocTearoff (IHTMLDocument2) */
    check_dispid(doc, "IHTMLDocument2", L"Script", 1001);
    check_dispid(doc, "IHTMLDocument2", L"title", 1012);
    check_dispid(doc, "IHTMLDocument2", L"readyState", 1018);
    check_dispid(doc, "IHTMLDocument2", L"URL", 1025);
    check_dispid(doc, "IHTMLDocument2", L"location", 1026);
    check_dispid(doc, "IHTMLDocument2", L"charset", 1032);
    check_dispid(doc, "IHTMLDocument2", L"parentWindow", 1034);
    check_dispid(doc, "IHTMLDocument2", L"write", 1054);
    check_dispid(doc, "IHTMLDocument2", L"writeln", 1055);
    check_dispid(doc, "IHTMLDocument2", L"open", 1056);
    check_dispid(doc, "IHTMLDocument2", L"close", 1057);
    check_dispid(doc, "IHTMLDocument2", L"toString", 1070);
    check_unknown(doc, "IHTMLDocument2");

    VARIANT v_arg, v_res;
    VariantInit(&v_arg);
    v_arg.vt = VT_BSTR;
    v_arg.bstrVal = SysAllocString(L"Logic3Title");
    hr = invoke1(doc, 1012, DISPATCH_PROPERTYPUT, &v_arg, NULL, NULL);
    VariantClear(&v_arg);
    CHECK(hr == S_OK, "doc.put_title: hr=0x%08lx", (unsigned long)hr);

    hr = invoke0(doc, 1012, DISPATCH_PROPERTYGET, &v_res, NULL);
    CHECK(hr == S_OK && v_res.vt == VT_BSTR && v_res.bstrVal && wcscmp(v_res.bstrVal, L"Logic3Title") == 0,
          "doc.get_title: hr=0x%08lx vt=%u val=%ls",
          (unsigned long)hr, v_res.vt, v_res.vt == VT_BSTR && v_res.bstrVal ? v_res.bstrVal : L"(null)");
    VariantClear(&v_res);

    hr = invoke0(doc, 1032, DISPATCH_PROPERTYGET, &v_res, NULL);
    CHECK(hr == S_OK && v_res.vt == VT_BSTR && v_res.bstrVal && wcscmp(v_res.bstrVal, L"utf-8") == 0,
          "doc.charset: hr=0x%08lx", (unsigned long)hr);
    VariantClear(&v_res);

    hr = invoke0(doc, 1070, DISPATCH_METHOD, &v_res, NULL);
    CHECK(hr == S_OK && v_res.vt == VT_BSTR && v_res.bstrVal && wcscmp(v_res.bstrVal, L"[object HTMLDocument]") == 0,
          "doc.toString: hr=0x%08lx", (unsigned long)hr);
    VariantClear(&v_res);

    /* doc.open() / doc.write("<b>hi</b>") / doc.writeln("!") / doc.close() */
    hr = invoke0(doc, 1056, DISPATCH_METHOD, &v_res, NULL);
    CHECK(hr == S_OK && v_res.vt == VT_DISPATCH && v_res.pdispVal != NULL,
          "doc.open(): hr=0x%08lx vt=%u", (unsigned long)hr, v_res.vt);
    VariantClear(&v_res);

    VariantInit(&v_arg);
    v_arg.vt = VT_BSTR;
    v_arg.bstrVal = SysAllocString(L"<b>hello</b>");
    hr = invoke1(doc, 1054, DISPATCH_METHOD, &v_arg, NULL, NULL);
    CHECK(hr == S_OK, "doc.write: hr=0x%08lx", (unsigned long)hr);
    hr = invoke1(doc, 1055, DISPATCH_METHOD, &v_arg, NULL, NULL);
    CHECK(hr == S_OK, "doc.writeln: hr=0x%08lx", (unsigned long)hr);
    VariantClear(&v_arg);

    /* Review #2: unprobed rgdispidNamedArgs must return E_INVALIDARG; VT_BYREF|VT_ARRAY and VT_BYREF|VT_VARIANT->VT_ARRAY must unwrap */
    {
        VARIANT bad_arg;
        VariantInit(&bad_arg);
        bad_arg.vt = VT_BSTR;
        bad_arg.bstrVal = SysAllocString(L"x");
        DISPPARAMS bdp = { &bad_arg, (DISPID *)(ULONG_PTR)0x1, 1, 1 };
        hr = IDispatch_Invoke(doc, 1054, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD,
                              &bdp, NULL, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "doc.write bad rgdispidNamedArgs: hr=0x%08lx", (unsigned long)hr);
        VariantClear(&bad_arg);

        SAFEARRAY *sa = SafeArrayCreateVector(VT_BSTR, 0, 1);
        CHECK(sa != NULL, "SafeArrayCreateVector(VT_BSTR)");
        if (sa) {
            LONG idx0 = 0;
            BSTR s = SysAllocString(L"<i>byref</i>");
            SafeArrayPutElement(sa, &idx0, s);
            SysFreeString(s);

            VARIANT byref_arr;
            VariantInit(&byref_arr);
            byref_arr.vt = VT_BYREF | VT_ARRAY | VT_BSTR;
            byref_arr.pparray = &sa;
            hr = invoke1(doc, 1054, DISPATCH_METHOD, &byref_arr, NULL, NULL);
            CHECK(hr == S_OK, "doc.write VT_BYREF|VT_ARRAY|VT_BSTR: hr=0x%08lx", (unsigned long)hr);

            VARIANT inner, outer;
            VariantInit(&inner); inner.vt = VT_ARRAY | VT_BSTR; inner.parray = sa;
            VariantInit(&outer); outer.vt = VT_BYREF | VT_VARIANT; outer.pvarVal = &inner;
            hr = invoke1(doc, 1055, DISPATCH_METHOD, &outer, NULL, NULL);
            CHECK(hr == S_OK, "doc.writeln VT_BYREF|VT_VARIANT->VT_ARRAY: hr=0x%08lx", (unsigned long)hr);

            SafeArrayDestroy(sa);
        }
    }

    hr = invoke0(doc, 1057, DISPATCH_METHOD, NULL, NULL);
    CHECK(hr == S_OK, "doc.close: hr=0x%08lx", (unsigned long)hr);

    /* 3. WebLocationTearoff (IHTMLLocation) via doc.location */
    hr = invoke0(doc, 1026, DISPATCH_PROPERTYGET, &v_res, NULL);
    CHECK(hr == S_OK && v_res.vt == VT_DISPATCH && v_res.pdispVal != NULL,
          "doc.location: hr=0x%08lx vt=%u", (unsigned long)hr, v_res.vt);
    if (hr == S_OK && v_res.vt == VT_DISPATCH && v_res.pdispVal) {
        IDispatch *loc = v_res.pdispVal;
        check_dispid(loc, "IHTMLLocation", L"href", 0);
        check_dispid(loc, "IHTMLLocation", L"reload", 8);
        check_dispid(loc, "IHTMLLocation", L"replace", 9);
        check_dispid(loc, "IHTMLLocation", L"assign", 10);
        check_dispid(loc, "IHTMLLocation", L"toString", 11);
        check_unknown(loc, "IHTMLLocation");

        VARIANT v_href;
        hr = invoke0(loc, 0, DISPATCH_PROPERTYGET, &v_href, NULL);
        CHECK(hr == S_OK && v_href.vt == VT_BSTR && v_href.bstrVal && wcscmp(v_href.bstrVal, L"about:blank") == 0,
              "loc.href get: hr=0x%08lx val=%ls", (unsigned long)hr,
              v_href.vt == VT_BSTR && v_href.bstrVal ? v_href.bstrVal : L"(null)");
        VariantClear(&v_href);

        VariantInit(&v_arg);
        v_arg.vt = VT_BSTR;
        v_arg.bstrVal = SysAllocString(L"about:tabs");
        hr = invoke1(loc, 0, DISPATCH_PROPERTYPUT, &v_arg, NULL, NULL);
        VariantClear(&v_arg);
        CHECK(hr == S_OK, "loc.href put: hr=0x%08lx", (unsigned long)hr);
        pump_msgs();

        hr = invoke0(loc, 11, DISPATCH_METHOD, &v_href, NULL);
        CHECK(hr == S_OK && v_href.vt == VT_BSTR && v_href.bstrVal && wcscmp(v_href.bstrVal, L"about:tabs") == 0,
              "loc.toString: hr=0x%08lx val=%ls", (unsigned long)hr,
              v_href.vt == VT_BSTR && v_href.bstrVal ? v_href.bstrVal : L"(null)");
        VariantClear(&v_href);

        hr = invoke0(loc, 8, DISPATCH_METHOD, NULL, NULL);
        CHECK(hr == S_OK, "loc.reload(): hr=0x%08lx", (unsigned long)hr);
    }
    VariantClear(&v_res);

    /* 4. WebWindowTearoff (IHTMLWindow2) via doc.parentWindow */
    hr = invoke0(doc, 1034, DISPATCH_PROPERTYGET, &v_res, NULL);
    CHECK(hr == S_OK && v_res.vt == VT_DISPATCH && v_res.pdispVal != NULL,
          "doc.parentWindow: hr=0x%08lx vt=%u", (unsigned long)hr, v_res.vt);
    if (hr == S_OK && v_res.vt == VT_DISPATCH && v_res.pdispVal) {
        IDispatch *win = v_res.pdispVal;
        check_dispid(win, "IHTMLWindow2", L"length", 1001);
        check_dispid(win, "IHTMLWindow2", L"location", 14);
        check_dispid(win, "IHTMLWindow2", L"document", 1151);
        check_dispid(win, "IHTMLWindow2", L"closed", 23);
        check_dispid(win, "IHTMLWindow2", L"confirm", 1110);
        check_dispid(win, "IHTMLWindow2", L"toString", 1166);
        check_dispid(win, "IHTMLWindow2", L"external", 1169);
        check_unknown(win, "IHTMLWindow2");

        VARIANT v;
        hr = invoke0(win, 1001, DISPATCH_PROPERTYGET, &v, NULL);
        CHECK(hr == S_OK && v.vt == VT_I4 && v.lVal == 0, "win.length: hr=0x%08lx", (unsigned long)hr);
        VariantClear(&v);

        hr = invoke0(win, 23, DISPATCH_PROPERTYGET, &v, NULL);
        CHECK(hr == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_FALSE,
              "win.closed: hr=0x%08lx", (unsigned long)hr);
        VariantClear(&v);

        hr = invoke0(win, 1151, DISPATCH_PROPERTYGET, &v, NULL);
        CHECK(hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal != NULL,
              "win.document: hr=0x%08lx vt=%u", (unsigned long)hr, v.vt);
        VariantClear(&v);

        hr = invoke0(win, 1166, DISPATCH_METHOD, &v, NULL);
        CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"[object Window]") == 0,
              "win.toString: hr=0x%08lx", (unsigned long)hr);
        VariantClear(&v);

        VariantInit(&v_arg);
        v_arg.vt = VT_BSTR;
        v_arg.bstrVal = SysAllocString(L"hello?");
        hr = invoke1(win, 1110, DISPATCH_METHOD, &v_arg, &v, NULL);
        VariantClear(&v_arg);
        CHECK(hr == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_FALSE,
              "win.confirm: hr=0x%08lx", (unsigned long)hr);
        VariantClear(&v);

        /* 5. ShellUIHelperObj (IShellUIHelper) via win.external */
        hr = invoke0(win, 1169, DISPATCH_PROPERTYGET, &v, NULL);
        CHECK(hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal != NULL,
              "win.external: hr=0x%08lx vt=%u", (unsigned long)hr, v.vt);
        if (hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal) {
            IDispatch *ext = v.pdispVal;
            check_dispid(ext, "IShellUIHelper", L"AddFavorite", 4);
            check_dispid(ext, "IShellUIHelper", L"AddChannel", 5);
            check_dispid(ext, "IShellUIHelper", L"IsSubscribed", 7);
            check_dispid(ext, "IShellUIHelper", L"ShowBrowserUI", 13);
            check_unknown(ext, "IShellUIHelper");

            VARIANT u, sub;
            VariantInit(&u);
            u.vt = VT_BSTR;
            u.bstrVal = SysAllocString(L"http://example.com/");
            hr = invoke1(ext, 7, DISPATCH_METHOD, &u, &sub, NULL);
            VariantClear(&u);
            CHECK(hr == S_OK && sub.vt == VT_BOOL && sub.boolVal == VARIANT_FALSE,
                  "external.IsSubscribed: hr=0x%08lx vt=%u val=%d",
                  (unsigned long)hr, sub.vt, (int)sub.boolVal);
            VariantClear(&sub);
        }
        VariantClear(&v);
    }
    VariantClear(&v_res);

    IDispatch_Release(doc);
    IWebBrowser2_Release(wb);
}

static int run_mxv9(int argc, char **argv)
{
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp_dir) || !GetTempFileNameW(tmp_dir, L"mxv", 0, path)) {
        fprintf(stderr, "FAIL: GetTempFileNameW failed (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "FAIL: CreateFileW failed (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }
    DWORD wr = 0;
    WriteFile(h, "mxv9", 4, &wr, NULL);

    /* Optional synchronization with host harness while process holds .hint lock bytes */
    if (argc >= 4) {
        HANDLE r = CreateFileA(argv[2], GENERIC_WRITE, FILE_SHARE_READ, NULL,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (r != INVALID_HANDLE_VALUE) CloseHandle(r);
        for (int i = 0; i < 300; i++) {
            if (GetFileAttributesA(argv[3]) != INVALID_FILE_ATTRIBUTES) break;
            Sleep(10);
        }
    }

    CloseHandle(h);
    DeleteFileW(path);
    printf("TEST_P2_MXV9_LOGIC3_1440 MXV9 OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "mxv9") == 0)
        return run_mxv9(argc, argv);

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx: hr=0x%08lx", (unsigned long)hr);

    test_quartz_dispatch();
    test_ieframe_dispatch();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_P2_MXV9_LOGIC3_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_MXV9_LOGIC3_1440 LOGIC3 OK\n");
    return 0;
}

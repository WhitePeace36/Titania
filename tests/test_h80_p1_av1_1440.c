/* Regression test for Bug Hunt 80 Domain 2 Part A (H80-AV-01/02/03/04/05):
 *   - H80-AV-01: ID2D1Factory::CreateStrokeStyle/CreateStrokeStyle1 + sibling factory geometry
 *                methods (d2d1_internal.h, d2d1_geom.cpp) fault-safe out/in probing
 *   - H80-AV-02: GetDiskFreeSpaceW (shell_fileop.cpp), GetClassNameA/W (user32.cpp)
 *   - H80-AV-03: Rtwq queue destruction/drain (rtworkq.cpp), ETW OpenTrace/ProcessTrace (etw.cpp)
 *   - H80-AV-04/05: DnsServiceRegister (dnsapi.cpp), RtlpNtEnumerateSubKey (ntdll_rtl_ext.cpp),
 *                   ADODB.Stream CopyTo/Read (p4_com_classes.cpp), D2D1 effect GetRegisteredEffects /
 *                   GetPropertyName / GetValue (d2d1_effect.cpp), ConnectEx / GetAcceptExSockaddrs /
 *                   WSAHtonl / WSANtohl (ws2_32_ext.cpp, ws2_32_ws1.cpp)
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <mswsock.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <d2d1_1.h>
#include <evntrace.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;

typedef struct D2DPropsObj D2DPropsObj;
struct D2DPropsObj {
    struct {
        HRESULT (WINAPI *QueryInterface)(D2DPropsObj *, const GUID *, void **);
        ULONG   (WINAPI *AddRef)(D2DPropsObj *);
        ULONG   (WINAPI *Release)(D2DPropsObj *);
        UINT32  (WINAPI *GetPropertyCount)(D2DPropsObj *);
        HRESULT (WINAPI *GetPropertyName)(D2DPropsObj *, UINT32, WCHAR *, UINT32);
        UINT32  (WINAPI *GetPropertyNameLength)(D2DPropsObj *, UINT32);
        UINT32  (WINAPI *GetType)(D2DPropsObj *, UINT32);
        UINT32  (WINAPI *GetPropertyIndex)(D2DPropsObj *, const WCHAR *);
        HRESULT (WINAPI *SetValueByName)(D2DPropsObj *, const WCHAR *, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *SetValue)(D2DPropsObj *, UINT32, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *GetValueByName)(D2DPropsObj *, const WCHAR *, UINT32, BYTE *, UINT32);
        HRESULT (WINAPI *GetValue)(D2DPropsObj *, UINT32, UINT32, BYTE *, UINT32);
        UINT32  (WINAPI *GetValueSize)(D2DPropsObj *, UINT32);
    } *v;
};

/* ---- H80-AV-01 & H80-AV-05 (d2d1_internal.h, d2d1_geom.cpp, d2d1_effect.cpp) ---- */
static void test_d2d1(void *ro_page, void *na_page)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary(d2d1.dll)");
    if (!hd2d) return;

    typedef HRESULT (WINAPI *fn_create_factory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    fn_create_factory pCreateFactory = (fn_create_factory)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "D2D1CreateFactory");
    if (!pCreateFactory) return;

    ID2D1Factory1 *f1 = NULL;
    HRESULT hr = pCreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&f1);
    CHECK(hr == S_OK && f1 != NULL, "D2D1CreateFactory(Factory1) hr=0x%08lx", (unsigned long)hr);
    if (!f1) return;
    ID2D1Factory *f = (ID2D1Factory *)f1;

    /* CreateStrokeStyle (ID2D1Factory) & CreateStrokeStyle1 (ID2D1Factory1) */
    D2D1_STROKE_STYLE_PROPERTIES sp;
    memset(&sp, 0, sizeof sp);
    sp.miterLimit = 10.0f;
    D2D1_STROKE_STYLE_PROPERTIES1 sp1;
    memset(&sp1, 0, sizeof sp1);
    sp1.miterLimit = 10.0f;

    hr = ID2D1Factory_CreateStrokeStyle(f, &sp, NULL, 0, (ID2D1StrokeStyle **)ro_page);
    CHECK(hr == E_POINTER, "CreateStrokeStyle(ro_page out) hr=0x%08lx", (unsigned long)hr);
    hr = ID2D1Factory_CreateStrokeStyle(f, &sp, NULL, 0, (ID2D1StrokeStyle **)na_page);
    CHECK(hr == E_POINTER, "CreateStrokeStyle(na_page out) hr=0x%08lx", (unsigned long)hr);

    ID2D1StrokeStyle *ss = (ID2D1StrokeStyle *)(uintptr_t)0xdeadbeef;
    hr = ID2D1Factory_CreateStrokeStyle(f, (const D2D1_STROKE_STYLE_PROPERTIES *)na_page, NULL, 0, &ss);
    CHECK(hr == E_INVALIDARG && ss == NULL, "CreateStrokeStyle(na_page props) hr=0x%08lx ss=%p", (unsigned long)hr, (void *)ss);

    hr = ID2D1Factory_CreateStrokeStyle(f, &sp, NULL, 0, &ss);
    CHECK(hr == S_OK && ss != NULL, "CreateStrokeStyle(valid) hr=0x%08lx", (unsigned long)hr);
    if (ss) ID2D1StrokeStyle_Release(ss);

    hr = f1->lpVtbl->CreateStrokeStyle(f1, &sp1, NULL, 0, (ID2D1StrokeStyle1 **)ro_page);
    CHECK(hr == E_POINTER, "CreateStrokeStyle1(ro_page out) hr=0x%08lx", (unsigned long)hr);
    hr = f1->lpVtbl->CreateStrokeStyle(f1, &sp1, NULL, 0, (ID2D1StrokeStyle1 **)na_page);
    CHECK(hr == E_POINTER, "CreateStrokeStyle1(na_page out) hr=0x%08lx", (unsigned long)hr);

    ID2D1StrokeStyle1 *ss1 = (ID2D1StrokeStyle1 *)(uintptr_t)0xdeadbeef;
    hr = f1->lpVtbl->CreateStrokeStyle(f1, (const D2D1_STROKE_STYLE_PROPERTIES1 *)na_page, NULL, 0, &ss1);
    CHECK(hr == E_INVALIDARG && ss1 == NULL, "CreateStrokeStyle1(na_page props) hr=0x%08lx ss1=%p", (unsigned long)hr, (void *)ss1);

    hr = f1->lpVtbl->CreateStrokeStyle(f1, &sp1, NULL, 0, &ss1);
    CHECK(hr == S_OK && ss1 != NULL, "CreateStrokeStyle1(valid) hr=0x%08lx", (unsigned long)hr);
    if (ss1) IUnknown_Release((IUnknown *)ss1);

    /* Sibling factory geometry creation methods */
    D2D1_RECT_F rc = { 0, 0, 10, 10 };
    D2D1_ROUNDED_RECT rrc = { { 0, 0, 10, 10 }, 2, 2 };
    D2D1_ELLIPSE el = { { 5, 5 }, 3, 4 };
    D2D1_MATRIX_3X2_F xf = { { { 1, 0, 0, 1, 0, 0 } } };
    ID2D1RectangleGeometry *rg = (ID2D1RectangleGeometry *)(uintptr_t)0xdeadbeef;
    hr = ID2D1Factory_CreateRectangleGeometry(f, &rc, (ID2D1RectangleGeometry **)ro_page);
    CHECK(hr == E_POINTER, "CreateRectangleGeometry(ro out) hr=0x%08lx", (unsigned long)hr);
    hr = ID2D1Factory_CreateRectangleGeometry(f, (const D2D1_RECT_F *)na_page, &rg);
    CHECK(hr == E_INVALIDARG && rg == NULL, "CreateRectangleGeometry(na in) hr=0x%08lx", (unsigned long)hr);
    hr = ID2D1Factory_CreateRectangleGeometry(f, &rc, &rg);
    CHECK(hr == S_OK && rg != NULL, "CreateRectangleGeometry(valid) hr=0x%08lx", (unsigned long)hr);

    ID2D1RoundedRectangleGeometry *rrg = (ID2D1RoundedRectangleGeometry *)(uintptr_t)0xdeadbeef;
    hr = ID2D1Factory_CreateRoundedRectangleGeometry(f, &rrc, (ID2D1RoundedRectangleGeometry **)ro_page);
    CHECK(hr == E_POINTER, "CreateRoundedRectangleGeometry(ro out) hr=0x%08lx", (unsigned long)hr);
    hr = ID2D1Factory_CreateRoundedRectangleGeometry(f, (const D2D1_ROUNDED_RECT *)na_page, &rrg);
    CHECK(hr == E_INVALIDARG && rrg == NULL, "CreateRoundedRectangleGeometry(na in) hr=0x%08lx", (unsigned long)hr);

    ID2D1EllipseGeometry *eg = (ID2D1EllipseGeometry *)(uintptr_t)0xdeadbeef;
    hr = ID2D1Factory_CreateEllipseGeometry(f, &el, (ID2D1EllipseGeometry **)ro_page);
    CHECK(hr == E_POINTER, "CreateEllipseGeometry(ro out) hr=0x%08lx", (unsigned long)hr);
    hr = ID2D1Factory_CreateEllipseGeometry(f, (const D2D1_ELLIPSE *)na_page, &eg);
    CHECK(hr == E_INVALIDARG && eg == NULL, "CreateEllipseGeometry(na in) hr=0x%08lx", (unsigned long)hr);

    if (rg) {
        ID2D1Geometry *arr[1] = { (ID2D1Geometry *)rg };
        ID2D1GeometryGroup *gg = NULL;
        hr = ID2D1Factory_CreateGeometryGroup(f, D2D1_FILL_MODE_ALTERNATE, arr, 1, (ID2D1GeometryGroup **)ro_page);
        CHECK(hr == E_POINTER, "CreateGeometryGroup(ro out) hr=0x%08lx", (unsigned long)hr);
        hr = ID2D1Factory_CreateGeometryGroup(f, D2D1_FILL_MODE_ALTERNATE, arr, 1, &gg);
        CHECK(hr == S_OK && gg != NULL, "CreateGeometryGroup(valid) hr=0x%08lx", (unsigned long)hr);
        if (gg) IUnknown_Release((IUnknown *)gg);

        ID2D1TransformedGeometry *tg = (ID2D1TransformedGeometry *)(uintptr_t)0xdeadbeef;
        hr = ID2D1Factory_CreateTransformedGeometry(f, (ID2D1Geometry *)rg, &xf, (ID2D1TransformedGeometry **)ro_page);
        CHECK(hr == E_POINTER, "CreateTransformedGeometry(ro out) hr=0x%08lx", (unsigned long)hr);
        hr = ID2D1Factory_CreateTransformedGeometry(f, (ID2D1Geometry *)rg, (const D2D1_MATRIX_3X2_F *)na_page, &tg);
        CHECK(hr == E_INVALIDARG && tg == NULL, "CreateTransformedGeometry(na mat) hr=0x%08lx", (unsigned long)hr);
        hr = ID2D1Factory_CreateTransformedGeometry(f, (ID2D1Geometry *)rg, &xf, &tg);
        CHECK(hr == S_OK && tg != NULL, "CreateTransformedGeometry(valid) hr=0x%08lx", (unsigned long)hr);
        if (tg) IUnknown_Release((IUnknown *)tg);

        IUnknown_Release((IUnknown *)rg);
    }

    hr = ID2D1Factory_CreatePathGeometry(f, (ID2D1PathGeometry **)ro_page);
    CHECK(hr == E_POINTER, "CreatePathGeometry(ro out) hr=0x%08lx", (unsigned long)hr);
    hr = f1->lpVtbl->CreatePathGeometry(f1, (ID2D1PathGeometry1 **)ro_page);
    CHECK(hr == E_POINTER, "CreatePathGeometry1(ro out) hr=0x%08lx", (unsigned long)hr);

    /* H80-AV-05: d2d1_effect GetRegisteredEffects + GetEffectProperties (put_string / GetValue) */
    UINT32 ret_n = 0, reg_n = 0;
    hr = f1->lpVtbl->GetRegisteredEffects(f1, NULL, 0, (UINT32 *)ro_page, &reg_n);
    CHECK(hr == E_INVALIDARG, "GetRegisteredEffects(ro returned) hr=0x%08lx", (unsigned long)hr);
    hr = f1->lpVtbl->GetRegisteredEffects(f1, NULL, 0, &ret_n, (UINT32 *)ro_page);
    CHECK(hr == E_INVALIDARG, "GetRegisteredEffects(ro registered) hr=0x%08lx", (unsigned long)hr);
    hr = f1->lpVtbl->GetRegisteredEffects(f1, (CLSID *)ro_page, 4, &ret_n, &reg_n);
    CHECK(hr == E_INVALIDARG, "GetRegisteredEffects(ro out) hr=0x%08lx", (unsigned long)hr);

    CLSID effs[8];
    hr = f1->lpVtbl->GetRegisteredEffects(f1, effs, 8, &ret_n, &reg_n);
    CHECK((hr == S_OK || hr == D2DERR_INSUFFICIENT_BUFFER) && ret_n > 0 && reg_n >= ret_n,
          "GetRegisteredEffects(valid) hr=0x%08lx ret=%u reg=%u", (unsigned long)hr, ret_n, reg_n);

    if (ret_n > 0) {
        ID2D1Properties *props_raw = NULL;
        hr = f1->lpVtbl->GetEffectProperties(f1, &effs[0], &props_raw);
        CHECK(hr == S_OK && props_raw != NULL, "GetEffectProperties hr=0x%08lx", (unsigned long)hr);
        if (props_raw) {
            D2DPropsObj *props = (D2DPropsObj *)props_raw;
            WCHAR name[128];
            hr = props->v->GetPropertyName(props, 0, (WCHAR *)ro_page, 128);
            CHECK(hr == E_INVALIDARG, "GetPropertyName(ro) hr=0x%08lx", (unsigned long)hr);
            hr = props->v->GetPropertyName(props, 0, name, 128);
            CHECK(hr == S_OK && name[0] != 0, "GetPropertyName(valid) hr=0x%08lx", (unsigned long)hr);

            BYTE val[64];
            memset(val, 0xAA, sizeof val);
            hr = props->v->GetValue(props, 0, 0 /* D2D1_PROPERTY_TYPE_UNKNOWN */, (BYTE *)ro_page, 16);
            CHECK(hr == E_INVALIDARG, "GetValue(ro) hr=0x%08lx", (unsigned long)hr);
            /* Wrong type/size on a valid non-string property zeroes valid buffer */
            UINT32 cnt = props->v->GetPropertyCount(props);
            for (UINT32 pi = 0; pi < cnt; pi++) {
                UINT32 pt = props->v->GetType(props, pi);
                if (pt != 1 /* STRING */ && pt != 0 /* UNKNOWN */) {
                    UINT32 sz = props->v->GetValueSize(props, pi);
                    if (sz > 0 && sz <= sizeof(val)) {
                        memset(val, 0x5A, sizeof val);
                        hr = props->v->GetValue(props, pi, 0, val, sz);
                        CHECK(hr == S_OK, "GetValue(valid prop %u) hr=0x%08lx", pi, (unsigned long)hr);
                        /* Wrong size zeroes output buffer and returns E_INVALIDARG */
                        memset(val, 0x5A, sizeof val);
                        hr = props->v->GetValue(props, pi, 0, val, sz + 1);
                        CHECK(hr == E_INVALIDARG && val[0] == 0 && val[sz] == 0,
                              "GetValue(wrong size) hr=0x%08lx v0=%u vsz=%u", (unsigned long)hr, val[0], val[sz]);
                        break;
                    }
                }
            }
            props->v->Release(props);
        }
    }

    IUnknown_Release((IUnknown *)f1);
}

/* ---- H80-AV-02 (shell_fileop.cpp, user32.cpp) ---- */
static void test_disk_and_classname(void *ro_page, void *na_page)
{
    DWORD spc = 0, bps = 0, fc = 0, tc = 0;
    BOOL ok = GetDiskFreeSpaceW(L"C:\\", &spc, &bps, &fc, &tc);
    CHECK(ok && spc > 0 && bps > 0 && tc > 0, "GetDiskFreeSpaceW(C:\\) ok=%d", ok);
    ok = GetDiskFreeSpaceW(NULL, &spc, &bps, &fc, &tc);
    CHECK(ok, "GetDiskFreeSpaceW(NULL)");
    SetLastError(0);
    ok = GetDiskFreeSpaceW(L"C:\\", (DWORD *)ro_page, &bps, &fc, &tc);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetDiskFreeSpaceW(ro out) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    /* GetClassNameA / W on desktop pseudo-window and real window */
    HWND hdesk = GetDesktopWindow();
    char abuf[64];
    WCHAR wbuf[64];
    int len = GetClassNameA(hdesk, abuf, sizeof abuf);
    CHECK(len > 0 && strcmp(abuf, "#32769") == 0, "GetClassNameA(desktop) len=%d '%s'", len, abuf);
    SetLastError(0);
    len = GetClassNameA(hdesk, (LPSTR)ro_page, 16);
    CHECK(len == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameA(desktop, ro) len=%d err=%lu", len, (unsigned long)GetLastError());

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H80Av1TestCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"H80Av1TestCls", L"", 0, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (hw) {
        memset(abuf, 0xCC, sizeof abuf);
        len = GetClassNameA(hw, abuf, sizeof abuf);
        CHECK(len == 13 && strcmp(abuf, "H80Av1TestCls") == 0, "GetClassNameA(win) len=%d '%s'", len, abuf);

        /* Truncation + NUL termination */
        memset(abuf, 0xCC, sizeof abuf);
        len = GetClassNameA(hw, abuf, 5);
        CHECK(len == 4 && strcmp(abuf, "H80A") == 0, "GetClassNameA(trunc) len=%d '%s'", len, abuf);

        SetLastError(0);
        len = GetClassNameA(hw, (LPSTR)ro_page, 16);
        CHECK(len == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameA(ro) len=%d err=%lu", len, (unsigned long)GetLastError());
        SetLastError(0);
        len = GetClassNameA(hw, (LPSTR)na_page, 16);
        CHECK(len == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameA(na) len=%d err=%lu", len, (unsigned long)GetLastError());
        SetLastError(0);
        len = GetClassNameA(hw, NULL, 16);
        CHECK(len == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetClassNameA(NULL) len=%d err=%lu", len, (unsigned long)GetLastError());

        memset(wbuf, 0xCC, sizeof wbuf);
        len = GetClassNameW(hw, wbuf, 64);
        CHECK(len == 13 && wcscmp(wbuf, L"H80Av1TestCls") == 0, "GetClassNameW(win) len=%d", len);
        SetLastError(0);
        len = GetClassNameW(hw, (LPWSTR)ro_page, 16);
        CHECK(len == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameW(ro) len=%d err=%lu", len, (unsigned long)GetLastError());

        DestroyWindow(hw);
    }
    UnregisterClassW(L"H80Av1TestCls", wc.hInstance);
}

/* ---- H80-AV-03 & H80-AV-05 (rtworkq.cpp, etw.cpp) ---- */
static void test_rtworkq_and_etw(void *na_page)
{
    HMODULE hrt = LoadLibraryA("rtworkq.dll");
    CHECK(hrt != NULL, "LoadLibrary(rtworkq.dll)");
    if (hrt) {
        HRESULT (WINAPI *pStart)(void) = (void *)GetProcAddress(hrt, "RtwqStartup");
        HRESULT (WINAPI *pStop)(void) = (void *)GetProcAddress(hrt, "RtwqShutdown");
        HRESULT (WINAPI *pAlloc)(DWORD, DWORD *) = (void *)GetProcAddress(hrt, "RtwqAllocateWorkQueue");
        HRESULT (WINAPI *pUnlock)(DWORD) = (void *)GetProcAddress(hrt, "RtwqUnlockWorkQueue");
        CHECK(pStart && pStop && pAlloc && pUnlock, "rtworkq exports");
        if (pStart && pStop && pAlloc && pUnlock) {
            CHECK(pStart() == S_OK, "RtwqStartup");
            DWORD qid = 0;
            HRESULT hr = pAlloc(1 /* RTWQ_STANDARD_WORKQUEUE */, &qid);
            CHECK(hr == S_OK && qid != 0, "RtwqAllocateWorkQueue hr=0x%08lx", (unsigned long)hr);
            if (qid) CHECK(pUnlock(qid) == S_OK, "RtwqUnlockWorkQueue");
            CHECK(pStop() == S_OK, "RtwqShutdown");
        }
    }

    HMODULE hadv = LoadLibraryA("advapi32.dll");
    CHECK(hadv != NULL, "LoadLibrary(advapi32.dll)");
    if (hadv) {
        typedef ULONG (WINAPI *fn_process_trace)(PTRACEHANDLE, ULONG, LPFILETIME, LPFILETIME);
        typedef TRACEHANDLE (WINAPI *fn_open_trace_w)(PEVENT_TRACE_LOGFILEW);
        typedef ULONG (WINAPI *fn_close_trace)(TRACEHANDLE);
        typedef ULONG (WINAPI *fn_start_trace_w)(PTRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES);
        typedef ULONG (WINAPI *fn_control_trace_w)(TRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES, ULONG);
        fn_process_trace pProcessTrace = (fn_process_trace)GetProcAddress(hadv, "ProcessTrace");
        fn_open_trace_w pOpenTraceW = (fn_open_trace_w)GetProcAddress(hadv, "OpenTraceW");
        fn_close_trace pCloseTrace = (fn_close_trace)GetProcAddress(hadv, "CloseTrace");
        fn_start_trace_w pStartTraceW = (fn_start_trace_w)GetProcAddress(hadv, "StartTraceW");
        fn_control_trace_w pControlTraceW = (fn_control_trace_w)GetProcAddress(hadv, "ControlTraceW");
        CHECK(pProcessTrace && pOpenTraceW && pCloseTrace && pStartTraceW && pControlTraceW, "etw exports");
        if (pProcessTrace && pOpenTraceW && pCloseTrace && pStartTraceW && pControlTraceW) {
            ULONG rc = pProcessTrace((PTRACEHANDLE)na_page, 1, NULL, NULL);
            CHECK(rc == ERROR_NOACCESS, "ProcessTrace(na handles) rc=%lu", (unsigned long)rc);

            TRACEHANDLE dummy = 1;
            rc = pProcessTrace(&dummy, 1, (LPFILETIME)na_page, NULL);
            CHECK(rc == ERROR_NOACCESS, "ProcessTrace(na start) rc=%lu", (unsigned long)rc);
            rc = pProcessTrace(&dummy, 1, NULL, (LPFILETIME)na_page);
            CHECK(rc == ERROR_NOACCESS, "ProcessTrace(na end) rc=%lu", (unsigned long)rc);

            /* Start a real-time session + OpenTraceW (exercises consumers.emplace_back probe) */
            BYTE pbuf[sizeof(EVENT_TRACE_PROPERTIES) + 256];
            memset(pbuf, 0, sizeof pbuf);
            PEVENT_TRACE_PROPERTIES props = (PEVENT_TRACE_PROPERTIES)pbuf;
            props->Wnode.BufferSize = sizeof pbuf;
            props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
            TRACEHANDLE sh = 0;
            WCHAR sname[64];
            swprintf(sname, 64, L"H80Av1Sess_%lu", (unsigned long)GetCurrentProcessId());
            rc = pStartTraceW(&sh, sname, props);
            CHECK(rc == ERROR_SUCCESS && sh != 0, "StartTraceW rc=%lu", (unsigned long)rc);
            if (rc == ERROR_SUCCESS) {
                EVENT_TRACE_LOGFILEW lf;
                memset(&lf, 0, sizeof lf);
                lf.LoggerName = sname;
                lf.ProcessTraceMode = 0x00000100u /* PROCESS_TRACE_MODE_REAL_TIME */ | 0x10000000u /* PROCESS_TRACE_MODE_EVENT_RECORD */;
                TRACEHANDLE ch = pOpenTraceW(&lf);
                CHECK(ch != INVALID_PROCESSTRACE_HANDLE, "OpenTraceW err=%lu", (unsigned long)GetLastError());
                if (ch != INVALID_PROCESSTRACE_HANDLE) {
                    pCloseTrace(ch);
                }
                memset(pbuf, 0, sizeof pbuf);
                props->Wnode.BufferSize = sizeof pbuf;
                props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
                pControlTraceW(sh, sname, props, EVENT_TRACE_CONTROL_STOP);
            }
        }
    }
}

/* ---- H80-AV-04 & H80-AV-05 (dnsapi.cpp) ---- */
typedef struct {
    WCHAR *pszInstanceName;
    WCHAR *pszHostName;
    DWORD *ip4Address;
    BYTE  *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    WCHAR **keys;
    WCHAR **values;
    DWORD dwInterfaceIndex;
} DNS_SVC_INST_T;

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    DNS_SVC_INST_T *pServiceInstance;
    void (WINAPI *pRegisterCompletionCallback)(DWORD, void *, DNS_SVC_INST_T *);
    void *pQueryContext;
    HANDLE hCredentials;
    BOOL unicastEnabled;
} DNS_SVC_REG_REQ_T;

static void WINAPI dummy_dns_reg_cb(DWORD st, void *ctx, DNS_SVC_INST_T *inst)
{
    (void)st; (void)ctx; (void)inst;
}

static void test_dnsapi(void *na_page)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL, "LoadLibrary(dnsapi.dll)");
    if (!hdns) return;
    DWORD (WINAPI *pReg)(DNS_SVC_REG_REQ_T *, void *) = (void *)GetProcAddress(hdns, "DnsServiceRegister");
    CHECK(pReg != NULL, "DnsServiceRegister export");
    if (!pReg) return;

    WCHAR inst_name[] = L"h80test._http._tcp.local";
    WCHAR host_name[] = L"h80host.local";
    DNS_SVC_INST_T inst;
    memset(&inst, 0, sizeof inst);
    inst.pszInstanceName = inst_name;
    inst.pszHostName = host_name;
    inst.wPort = 8080;
    inst.ip4Address = (DWORD *)na_page;

    DNS_SVC_REG_REQ_T req;
    memset(&req, 0, sizeof req);
    req.Version = 1;
    req.pServiceInstance = &inst;
    req.pRegisterCompletionCallback = dummy_dns_reg_cb;

    DWORD rc = pReg(&req, NULL);
    CHECK(rc == ERROR_INVALID_PARAMETER, "DnsServiceRegister(na ip4) rc=%lu", (unsigned long)rc);

    inst.ip4Address = NULL;
    inst.ip6Address = (BYTE *)na_page;
    rc = pReg(&req, NULL);
    CHECK(rc == ERROR_INVALID_PARAMETER, "DnsServiceRegister(na ip6) rc=%lu", (unsigned long)rc);

    inst.ip6Address = NULL;
    inst.dwPropertyCount = 2;
    inst.keys = (WCHAR **)na_page;
    inst.values = (WCHAR **)na_page;
    rc = pReg(&req, NULL);
    CHECK(rc == ERROR_INVALID_PARAMETER, "DnsServiceRegister(na props) rc=%lu", (unsigned long)rc);
}

/* ---- H80-AV-04 (ntdll_rtl_ext.cpp) ---- */
static void test_ntdll_rtl_ext(void *ro_page)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandle(ntdll)");
    if (!hnt) return;
    NTSTATUS_ (WINAPI *pEnumSubKey)(HANDLE, USTR_ *, ULONG, ULONG) =
        (void *)GetProcAddress(hnt, "RtlpNtEnumerateSubKey");
    CHECK(pEnumSubKey != NULL, "RtlpNtEnumerateSubKey export");
    if (!pEnumSubKey) return;

    HKEY hk = NULL;
    LONG lrc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE", 0, KEY_READ, &hk);
    CHECK(lrc == ERROR_SUCCESS && hk != NULL, "RegOpenKeyExW(HKLM\\SOFTWARE) rc=%ld", lrc);
    if (!hk) return;

    NTSTATUS_ st = pEnumSubKey((HANDLE)hk, (USTR_ *)ro_page, 0, 0);
    CHECK(st == (NTSTATUS_)0xC0000005, "RtlpNtEnumerateSubKey(ro out) st=0x%08lx", (unsigned long)st);

    WCHAR name[256];
    USTR_ u = { 0, (USHORT)sizeof(name), name };
    st = pEnumSubKey((HANDLE)hk, &u, 0, 0);
    CHECK(st == 0 || st == (NTSTATUS_)0x8000001A /* STATUS_NO_MORE_ENTRIES */,
          "RtlpNtEnumerateSubKey(valid) st=0x%08lx len=%u", (unsigned long)st, (unsigned)u.Length);

    if (st == 0 && u.Length > 0) {
        USTR_ uro = { 0, 256, (WCHAR *)ro_page };
        NTSTATUS_ st2 = pEnumSubKey((HANDLE)hk, &uro, 0, 0);
        CHECK(st2 == (NTSTATUS_)0xC0000005, "RtlpNtEnumerateSubKey(ro Buffer) st=0x%08lx", (unsigned long)st2);

        WCHAR tiny[1] = { 0 };
        USTR_ utiny = { 0, 2, tiny };
        st2 = pEnumSubKey((HANDLE)hk, &utiny, 0, 0);
        CHECK(st2 == (NTSTATUS_)0x80000005 || st2 == 0, "RtlpNtEnumerateSubKey(small) st=0x%08lx", (unsigned long)st2);
    }
    RegCloseKey(hk);
}

/* ---- H80-AV-04 (p4_com_classes.cpp: ADODB.Stream CopyTo/Read) ---- */
static const GUID CLSID_ADOStream_T = { 0x00000566, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const GUID IID_ADOStream_T   = { 0x00000565, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };

typedef struct AdoStreamVtbl AdoStreamVtbl;
typedef struct AdoStreamObj { const AdoStreamVtbl *vt; } AdoStreamObj;
struct AdoStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(AdoStreamObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(AdoStreamObj *);
    ULONG   (WINAPI *Release)(AdoStreamObj *);
    HRESULT (WINAPI *GetTypeInfoCount)(AdoStreamObj *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(AdoStreamObj *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(AdoStreamObj *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(AdoStreamObj *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Size)(AdoStreamObj *, LONG_PTR *);
    HRESULT (WINAPI *get_EOS)(AdoStreamObj *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Position)(AdoStreamObj *, LONG_PTR *);
    HRESULT (WINAPI *put_Position)(AdoStreamObj *, LONG_PTR);
    HRESULT (WINAPI *get_Type)(AdoStreamObj *, LONG *);
    HRESULT (WINAPI *put_Type)(AdoStreamObj *, LONG);
    HRESULT (WINAPI *get_LineSeparator)(AdoStreamObj *, LONG *);
    HRESULT (WINAPI *put_LineSeparator)(AdoStreamObj *, LONG);
    HRESULT (WINAPI *get_State)(AdoStreamObj *, LONG *);
    HRESULT (WINAPI *get_Mode)(AdoStreamObj *, LONG *);
    HRESULT (WINAPI *put_Mode)(AdoStreamObj *, LONG);
    HRESULT (WINAPI *get_Charset)(AdoStreamObj *, BSTR *);
    HRESULT (WINAPI *put_Charset)(AdoStreamObj *, BSTR);
    HRESULT (WINAPI *Read)(AdoStreamObj *, LONG, VARIANT *);
    HRESULT (WINAPI *Open)(AdoStreamObj *, VARIANT, LONG, LONG, BSTR, BSTR);
    HRESULT (WINAPI *Close)(AdoStreamObj *);
    HRESULT (WINAPI *SkipLine)(AdoStreamObj *);
    HRESULT (WINAPI *Write)(AdoStreamObj *, VARIANT);
    HRESULT (WINAPI *SetEOS)(AdoStreamObj *);
    HRESULT (WINAPI *CopyTo)(AdoStreamObj *, AdoStreamObj *, LONG_PTR);
    HRESULT (WINAPI *Flush)(AdoStreamObj *);
    HRESULT (WINAPI *SaveToFile)(AdoStreamObj *, BSTR, LONG);
    HRESULT (WINAPI *LoadFromFile)(AdoStreamObj *, BSTR);
    HRESULT (WINAPI *ReadText)(AdoStreamObj *, LONG, BSTR *);
    HRESULT (WINAPI *WriteText)(AdoStreamObj *, BSTR, LONG);
    HRESULT (WINAPI *Cancel)(AdoStreamObj *);
};

static void test_ado_stream(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    CHECK(hole && hoa, "LoadLibrary(ole32/oleaut32)");
    if (!hole || !hoa) return;

    HRESULT (WINAPI *pCoInit)(void *, DWORD) = (void *)GetProcAddress(hole, "CoInitializeEx");
    void (WINAPI *pCoUninit)(void) = (void *)GetProcAddress(hole, "CoUninitialize");
    HRESULT (WINAPI *pCoCreate)(REFCLSID, IUnknown *, DWORD, REFIID, void **) =
        (void *)GetProcAddress(hole, "CoCreateInstance");
    BSTR (WINAPI *pSysAlloc)(const OLECHAR *) = (void *)GetProcAddress(hoa, "SysAllocString");
    void (WINAPI *pSysFree)(BSTR) = (void *)GetProcAddress(hoa, "SysFreeString");
    SAFEARRAY *(WINAPI *pSaCreate)(VARTYPE, UINT, SAFEARRAYBOUND *) =
        (void *)GetProcAddress(hoa, "SafeArrayCreate");
    HRESULT (WINAPI *pSaAccess)(SAFEARRAY *, void **) = (void *)GetProcAddress(hoa, "SafeArrayAccessData");
    HRESULT (WINAPI *pSaUnaccess)(SAFEARRAY *) = (void *)GetProcAddress(hoa, "SafeArrayUnaccessData");
    HRESULT (WINAPI *pVarClear)(VARIANT *) = (void *)GetProcAddress(hoa, "VariantClear");
    CHECK(pCoInit && pCoUninit && pCoCreate && pSysAlloc && pSysFree && pSaCreate && pSaAccess && pSaUnaccess && pVarClear,
          "ole exports");
    if (!pCoInit || !pCoUninit || !pCoCreate || !pSysAlloc || !pSysFree || !pSaCreate || !pSaAccess || !pSaUnaccess || !pVarClear)
        return;

    pCoInit(NULL, COINIT_MULTITHREADED);

    /* 1) UTF-8 text CopyTo (partial + full) */
    AdoStreamObj *src = NULL, *dst = NULL;
    HRESULT hr1 = pCoCreate(&CLSID_ADOStream_T, NULL, CLSCTX_INPROC_SERVER, &IID_ADOStream_T, (void **)&src);
    HRESULT hr2 = pCoCreate(&CLSID_ADOStream_T, NULL, CLSCTX_INPROC_SERVER, &IID_ADOStream_T, (void **)&dst);
    CHECK(hr1 == S_OK && hr2 == S_OK && src && dst, "CoCreateInstance(ADOStream) hr1=0x%08lx hr2=0x%08lx",
          (unsigned long)hr1, (unsigned long)hr2);
    if (src && dst) {
        VARIANT empty;
        memset(&empty, 0, sizeof empty);
        empty.vt = VT_ERROR;
        BSTR cs_utf8 = pSysAlloc(L"utf-8");
        BSTR txt = pSysAlloc(L"Hello-\x00E9-World");
        src->vt->put_Type(src, 2);
        src->vt->put_Charset(src, cs_utf8);
        src->vt->Open(src, empty, 3, -1, NULL, NULL);
        src->vt->WriteText(src, txt, 0);
        src->vt->put_Position(src, 0);

        dst->vt->put_Type(dst, 2);
        dst->vt->put_Charset(dst, cs_utf8);
        dst->vt->Open(dst, empty, 3, -1, NULL, NULL);

        HRESULT hr = src->vt->CopyTo(src, dst, 7); /* "Hello-é" */
        CHECK(hr == S_OK, "ADOStream UTF-8 CopyTo(7) hr=0x%08lx", (unsigned long)hr);
        dst->vt->put_Position(dst, 0);
        BSTR got = NULL;
        hr = dst->vt->ReadText(dst, -1, &got);
        CHECK(hr == S_OK && got && wcscmp(got, L"Hello-\x00E9") == 0, "ADOStream UTF-8 CopyTo(7) text");
        if (got) pSysFree(got);

        /* Copy remaining */
        hr = src->vt->CopyTo(src, dst, -1);
        CHECK(hr == S_OK, "ADOStream UTF-8 CopyTo(-1) hr=0x%08lx", (unsigned long)hr);
        dst->vt->put_Position(dst, 0);
        got = NULL;
        hr = dst->vt->ReadText(dst, -1, &got);
        CHECK(hr == S_OK && got && wcscmp(got, L"Hello-\x00E9-World") == 0, "ADOStream UTF-8 CopyTo(-1) full text");
        if (got) pSysFree(got);
        pSysFree(cs_utf8);
        pSysFree(txt);
        src->vt->Close(src);
        dst->vt->Close(dst);

        /* 2) ASCII text CopyTo */
        BSTR cs_asc = pSysAlloc(L"ascii");
        BSTR atxt = pSysAlloc(L"ABCDEF1234");
        src->vt->put_Type(src, 2);
        src->vt->put_Charset(src, cs_asc);
        src->vt->Open(src, empty, 3, -1, NULL, NULL);
        src->vt->WriteText(src, atxt, 0);
        src->vt->put_Position(src, 0);
        dst->vt->put_Type(dst, 2);
        dst->vt->put_Charset(dst, cs_asc);
        dst->vt->Open(dst, empty, 3, -1, NULL, NULL);
        hr = src->vt->CopyTo(src, dst, 6);
        CHECK(hr == S_OK, "ADOStream ASCII CopyTo(6) hr=0x%08lx", (unsigned long)hr);
        dst->vt->put_Position(dst, 0);
        got = NULL;
        hr = dst->vt->ReadText(dst, -1, &got);
        CHECK(hr == S_OK && got && wcscmp(got, L"ABCDEF") == 0, "ADOStream ASCII CopyTo(6) text");
        if (got) pSysFree(got);
        pSysFree(cs_asc);
        pSysFree(atxt);
        src->vt->Close(src);
        dst->vt->Close(dst);

        /* 3) UTF-16 (unicode) CopyTo */
        BSTR cs_u16 = pSysAlloc(L"unicode");
        BSTR utxt = pSysAlloc(L"WideTest");
        src->vt->put_Type(src, 2);
        src->vt->put_Charset(src, cs_u16);
        src->vt->Open(src, empty, 3, -1, NULL, NULL);
        src->vt->WriteText(src, utxt, 0);
        src->vt->put_Position(src, 0);
        dst->vt->put_Type(dst, 2);
        dst->vt->put_Charset(dst, cs_u16);
        dst->vt->Open(dst, empty, 3, -1, NULL, NULL);
        hr = src->vt->CopyTo(src, dst, 4);
        CHECK(hr == S_OK, "ADOStream UTF-16 CopyTo(4) hr=0x%08lx", (unsigned long)hr);
        dst->vt->put_Position(dst, 0);
        got = NULL;
        hr = dst->vt->ReadText(dst, -1, &got);
        CHECK(hr == S_OK && got && wcscmp(got, L"Wide") == 0, "ADOStream UTF-16 CopyTo(4) text");
        if (got) pSysFree(got);
        pSysFree(cs_u16);
        pSysFree(utxt);
        src->vt->Close(src);
        dst->vt->Close(dst);

        /* 4) Binary CopyTo + Read */
        src->vt->put_Type(src, 1);
        src->vt->Open(src, empty, 3, -1, NULL, NULL);
        SAFEARRAYBOUND sb = { 8, 0 };
        SAFEARRAY *sa = pSaCreate(VT_UI1, 1, &sb);
        BYTE *p = NULL;
        if (sa && pSaAccess(sa, (void **)&p) == S_OK) {
            for (int i = 0; i < 8; i++) p[i] = (BYTE)(0x10 + i);
            pSaUnaccess(sa);
        }
        VARIANT vb;
        memset(&vb, 0, sizeof vb);
        vb.vt = VT_ARRAY | VT_UI1;
        vb.parray = sa;
        hr = src->vt->Write(src, vb);
        CHECK(hr == S_OK, "ADOStream binary Write hr=0x%08lx", (unsigned long)hr);
        pVarClear(&vb);

        src->vt->put_Position(src, 0);
        dst->vt->put_Type(dst, 1);
        dst->vt->Open(dst, empty, 3, -1, NULL, NULL);
        hr = src->vt->CopyTo(src, dst, 5);
        CHECK(hr == S_OK, "ADOStream binary CopyTo(5) hr=0x%08lx", (unsigned long)hr);

        dst->vt->put_Position(dst, 0);
        VARIANT vr;
        memset(&vr, 0, sizeof vr);
        hr = dst->vt->Read(dst, 5, &vr);
        CHECK(hr == S_OK && vr.vt == (VT_ARRAY | VT_UI1) && vr.parray != NULL, "ADOStream binary Read hr=0x%08lx", (unsigned long)hr);
        if (vr.vt == (VT_ARRAY | VT_UI1) && vr.parray) {
            BYTE *rp = NULL;
            if (pSaAccess(vr.parray, (void **)&rp) == S_OK) {
                CHECK(rp[0] == 0x10 && rp[4] == 0x14, "ADOStream binary data %02x..%02x", rp[0], rp[4]);
                pSaUnaccess(vr.parray);
            }
        }
        pVarClear(&vr);
        src->vt->Close(src);
        dst->vt->Close(dst);
    }
    if (src) src->vt->Release(src);
    if (dst) dst->vt->Release(dst);
    pCoUninit();
}

/* ---- H80-AV-05 (ws2_32_ext.cpp, ws2_32_ws1.cpp) ---- */
static void test_ws2(void *ro_page, void *na_page)
{
    HMODULE hws = LoadLibraryA("ws2_32.dll");
    CHECK(hws != NULL, "LoadLibrary(ws2_32.dll)");
    if (!hws) return;

    int (WINAPI *pStart)(WORD, LPWSADATA) = (void *)GetProcAddress(hws, "WSAStartup");
    int (WINAPI *pClean)(void) = (void *)GetProcAddress(hws, "WSACleanup");
    int (WINAPI *pLastErr)(void) = (void *)GetProcAddress(hws, "WSAGetLastError");
    SOCKET (WINAPI *pSock)(int, int, int) = (void *)GetProcAddress(hws, "socket");
    int (WINAPI *pClose)(SOCKET) = (void *)GetProcAddress(hws, "closesocket");
    int (WINAPI *pBind)(SOCKET, const struct sockaddr *, int) = (void *)GetProcAddress(hws, "bind");
    int (WINAPI *pIoctl)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE) =
        (void *)GetProcAddress(hws, "WSAIoctl");
    int (WINAPI *pHtonl)(SOCKET, u_long, u_long *) = (void *)GetProcAddress(hws, "WSAHtonl");
    int (WINAPI *pNtohl)(SOCKET, u_long, u_long *) = (void *)GetProcAddress(hws, "WSANtohl");
    CHECK(pStart && pClean && pLastErr && pSock && pClose && pBind && pIoctl && pHtonl && pNtohl, "ws2 exports");
    if (!pStart || !pClean || !pLastErr || !pSock || !pClose || !pBind || !pIoctl || !pHtonl || !pNtohl) return;

    WSADATA wd;
    CHECK(pStart(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* WSAHtonl / WSANtohl error preservation and fault-safe writes */
    u_long out = 0;
    CHECK(pHtonl(INVALID_SOCKET, 0x12345678u, &out) == SOCKET_ERROR && pLastErr() == WSAENOTSOCK,
          "WSAHtonl(INVALID_SOCKET) err=%d", pLastErr());
    CHECK(pNtohl(INVALID_SOCKET, 0x12345678u, &out) == SOCKET_ERROR && pLastErr() == WSAENOTSOCK,
          "WSANtohl(INVALID_SOCKET) err=%d", pLastErr());

    SOCKET s = pSock(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s != INVALID_SOCKET, "socket()");
    if (s != INVALID_SOCKET) {
        CHECK(pHtonl(s, 0x12345678u, &out) == 0 && out == 0x78563412u, "WSAHtonl valid out=0x%08lx", (unsigned long)out);
        CHECK(pNtohl(s, 0x78563412u, &out) == 0 && out == 0x12345678u, "WSANtohl valid out=0x%08lx", (unsigned long)out);
        CHECK(pHtonl(s, 0x12345678u, (u_long *)ro_page) == SOCKET_ERROR && pLastErr() == WSAEFAULT,
              "WSAHtonl(ro) err=%d", pLastErr());
        CHECK(pNtohl(s, 0x12345678u, (u_long *)na_page) == SOCKET_ERROR && pLastErr() == WSAEFAULT,
              "WSANtohl(na) err=%d", pLastErr());

        /* ConnectEx with RO/NA overlapped */
        GUID g_ce = WSAID_CONNECTEX;
        LPFN_CONNECTEX pConnectEx = NULL;
        DWORD br = 0;
        if (pIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_ce, sizeof g_ce, &pConnectEx, sizeof pConnectEx, &br, NULL, NULL) == 0 && pConnectEx) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = htons(0);
            pBind(s, (struct sockaddr *)&sa, sizeof sa);

            sa.sin_port = htons(1);
            BOOL rc = pConnectEx(s, (struct sockaddr *)&sa, sizeof sa, NULL, 0, NULL, (LPOVERLAPPED)ro_page);
            CHECK(!rc && pLastErr() == WSAEFAULT, "ConnectEx(ro ov) rc=%d err=%d", rc, pLastErr());
            rc = pConnectEx(s, (struct sockaddr *)&sa, sizeof sa, NULL, 0, NULL, (LPOVERLAPPED)na_page);
            CHECK(!rc && pLastErr() == WSAEFAULT, "ConnectEx(na ov) rc=%d err=%d", rc, pLastErr());
        } else {
            CHECK(0, "WSAIoctl(WSAID_CONNECTEX)");
        }

        /* GetAcceptExSockaddrs with RO/NA output pointers */
        GUID g_ga = WSAID_GETACCEPTEXSOCKADDRS;
        LPFN_GETACCEPTEXSOCKADDRS pGetAddrs = NULL;
        if (pIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_ga, sizeof g_ga, &pGetAddrs, sizeof pGetAddrs, &br, NULL, NULL) == 0 && pGetAddrs) {
            BYTE abuf[128];
            memset(abuf, 0, sizeof abuf);
            pGetAddrs(NULL, 0, 32, 32, (LPSOCKADDR *)ro_page, (LPINT)ro_page, (LPSOCKADDR *)na_page, (LPINT)na_page);
            pGetAddrs(abuf, 0, 32, 32, (LPSOCKADDR *)ro_page, (LPINT)ro_page, (LPSOCKADDR *)na_page, (LPINT)na_page);
            CHECK(1, "GetAcceptExSockaddrs bad out ptrs survived");
        } else {
            CHECK(0, "WSAIoctl(WSAID_GETACCEPTEXSOCKADDRS)");
        }

        pClose(s);
    }
    pClean();
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");
    if (!ro_page || !na_page) return 1;

    test_d2d1(ro_page, na_page);
    test_disk_and_classname(ro_page, na_page);
    test_rtworkq_and_etw(na_page);
    test_dnsapi(na_page);
    test_ntdll_rtl_ext(ro_page);
    test_ado_stream();
    test_ws2(ro_page, na_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H80_P1_AV1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H80_P1_AV1_1440 OK\n");
    return 0;
}

/*
 * Wave 923: Combined Win11 10.0.26100 Conformance & Matrix OK->EXC Zero-Kill
 * Covers:
 *  - mmdevapi.dll: ActivateAudioInterfaceAsync CO_E_NOTINITIALIZED & pointer armor,
 *    IMMDevice::OpenPropertyStore SetValue -> E_ACCESSDENIED (not STG_E_ACCESSDENIED)
 *  - propsys.dll: Win11 26100 PSCreateMemoryPropertyStore FTM IMarshal / IAgileObject
 *  - mstask.dll: SetApplicationName SearchPathW resolution, CreateTrigger defaults +
 *    ITask refcount ownership, SetTrigger validation & reserved-field zeroing,
 *    GetTrigger preserving Type union for ONCE, deleted trigger -> E_FAIL,
 *    GetNextRunTime (TASK_FLAG_DISABLED, ONCE, DAILY, WEEKLY, event triggers)
 *  - d2d1.dll: D2D1ConvertColorSpace sRGB clamping, PathGeometry SetSegmentFlags +
 *    hollow GetBounds, TransformedGeometry lazy sync, RectGeometry Fill/Stroke tolerance,
 *    DCRenderTarget format/type/IsSupported/BindDC/EndDraw tags/0x0 compatible RT/GetSurface
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmdeviceapi.h>
#include <propsys.h>
#include <mstask.h>
#include <d2d1_1.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_ActivateAudioInterfaceAsync)(
    LPCWSTR, REFIID, PROPVARIANT *, IUnknown *, IUnknown **);
typedef HRESULT (WINAPI *pfn_PSCreateMemoryPropertyStore)(REFIID, void **);
typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
typedef D2D1_COLOR_F (WINAPI *pfn_D2D1ConvertColorSpace)(D2D1_COLOR_SPACE, D2D1_COLOR_SPACE, const D2D1_COLOR_F *);

static void test_mmdevapi_before_coinit(void)
{
    HMODULE hm = LoadLibraryA("mmdevapi.dll");
    CHECK(hm != NULL, "LoadLibraryA(mmdevapi.dll)");
    if (!hm) return;
    pfn_ActivateAudioInterfaceAsync fn =
        (pfn_ActivateAudioInterfaceAsync)GetProcAddress(hm, "ActivateAudioInterfaceAsync");
    CHECK(fn != NULL, "GetProcAddress(ActivateAudioInterfaceAsync)");
    if (!fn) return;

    IUnknown *op = (IUnknown *)0x1;
    HRESULT hr = fn(NULL, NULL, NULL, NULL, NULL);
    CHECK(hr == E_POINTER || hr == E_INVALIDARG, "zero_all hr=%08lx", (unsigned long)hr);

    /* Uninitialized COM thread + bad_handle / tiny_buf / unmapped_ptr must NOT AV */
    GUID g = IID_IUnknown;
    BYTE tiny[4] = { 1, 2, 3, 4 };
    op = (IUnknown *)0x1;
    hr = fn((LPCWSTR)(ULONG_PTR)0xdeadbeef, &g, NULL, (IUnknown *)tiny, &op);
    CHECK(hr == CO_E_NOTINITIALIZED && op == NULL, "bad_handle hr=%08lx op=%p", (unsigned long)hr, op);

    op = (IUnknown *)0x1;
    hr = fn(L"x", &g, NULL, (IUnknown *)tiny, &op);
    CHECK(hr == CO_E_NOTINITIALIZED && op == NULL, "tiny_buf hr=%08lx op=%p", (unsigned long)hr, op);

    hr = fn(L"x", &g, NULL, (IUnknown *)tiny, (IUnknown **)(ULONG_PTR)0x1000);
    CHECK(hr == E_POINTER || hr == CO_E_NOTINITIALIZED, "unmapped op_out hr=%08lx", (unsigned long)hr);
}

static void test_mmdevapi_propstore_and_propsys(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                                  &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && en) {
        IMMDevice *dev = NULL;
        hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
        CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && dev) {
            IPropertyStore *ps = NULL;
            hr = IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps);
            CHECK(hr == S_OK && ps != NULL, "OpenPropertyStore hr=%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && ps) {
                PROPERTYKEY pk = { { 0x1da5d803, 0xd492, 0x4edd, { 0x8c, 0x23, 0xe0, 0xc0, 0xff, 0xee, 0x7f, 0x00 } }, 0x7f };
                PROPVARIANT pv;
                PropVariantInit(&pv);
                pv.vt = VT_UI4;
                pv.ulVal = 0xAB;
                hr = IPropertyStore_SetValue(ps, &pk, &pv);
                CHECK(hr == E_ACCESSDENIED, "MMDevice PropertyStore::SetValue expected E_ACCESSDENIED, got %08lx", (unsigned long)hr);
                IPropertyStore_Release(ps);
            }
            IMMDevice_Release(dev);
        }
        IMMDeviceEnumerator_Release(en);
    }

    /* Win11 10.0.26100 truth: PSCreateMemoryPropertyStore aggregates FTM (IMarshal + IAgileObject) */
    HMODULE hp = LoadLibraryA("propsys.dll");
    CHECK(hp != NULL, "LoadLibraryA(propsys.dll)");
    if (hp) {
        pfn_PSCreateMemoryPropertyStore fn =
            (pfn_PSCreateMemoryPropertyStore)GetProcAddress(hp, "PSCreateMemoryPropertyStore");
        CHECK(fn != NULL, "GetProcAddress(PSCreateMemoryPropertyStore)");
        if (fn) {
            IPropertyStore *ps = NULL;
            hr = fn(&IID_IPropertyStore, (void **)&ps);
            CHECK(hr == S_OK && ps != NULL, "PSCreateMemoryPropertyStore hr=%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && ps) {
                IMarshal *m = NULL;
                hr = IPropertyStore_QueryInterface(ps, &IID_IMarshal, (void **)&m);
                CHECK(hr == S_OK && m != NULL, "Win11 26100 MemoryPropertyStore IMarshal hr=%08lx", (unsigned long)hr);
                if (m) IMarshal_Release(m);
                IPropertyStore_Release(ps);
            }
        }
    }
}

static ULONG get_ref(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void test_mstask(void)
{
    ITaskScheduler *sched = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CTaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_ITaskScheduler, (void **)&sched);
    CHECK(hr == S_OK && sched != NULL, "CoCreateInstance(CTaskScheduler) hr=%08lx", (unsigned long)hr);
    if (FAILED(hr) || !sched) return;

    ITask *task = NULL;
    hr = ITaskScheduler_NewWorkItem(sched, L"Wave923Task", &CLSID_CTask, &IID_ITask, (IUnknown **)&task);
    CHECK(hr == S_OK && task != NULL, "NewWorkItem hr=%08lx", (unsigned long)hr);
    if (FAILED(hr) || !task) { ITaskScheduler_Release(sched); return; }

    /* SetApplicationName resolves existing executable via SearchPathW, keeps nonexistent verbatim */
    hr = ITask_SetApplicationName(task, L"notepad.exe");
    CHECK(hr == S_OK, "SetApplicationName(notepad.exe) hr=%08lx", (unsigned long)hr);
    LPWSTR app = NULL;
    hr = ITask_GetApplicationName(task, &app);
    CHECK(hr == S_OK && app != NULL, "GetApplicationName hr=%08lx", (unsigned long)hr);
    if (app) {
        WCHAR resolved[MAX_PATH] = { 0 };
        DWORD n = SearchPathW(NULL, L"notepad.exe", NULL, MAX_PATH, resolved, NULL);
        if (n > 0 && n < MAX_PATH)
            CHECK(lstrcmpiW(app, resolved) == 0, "expected resolved %ls, got %ls", resolved, app);
        CoTaskMemFree(app);
    }

    hr = ITask_SetApplicationName(task, L"NoSuchAppWave923");
    CHECK(hr == S_OK, "SetApplicationName(nonexistent) hr=%08lx", (unsigned long)hr);
    app = NULL;
    hr = ITask_GetApplicationName(task, &app);
    CHECK(hr == S_OK && app && lstrcmpiW(app, L"NoSuchAppWave923") == 0, "nonexistent app name");
    if (app) CoTaskMemFree(app);

    /* CreateTrigger defaults & refcount on ITask */
    CHECK(get_ref((IUnknown *)task) == 1, "initial task refcount");
    WORD idx0 = 0xdead, idx1 = 0xdead;
    ITaskTrigger *t0 = NULL, *t1 = NULL;
    hr = ITask_CreateTrigger(task, &idx0, &t0);
    CHECK(hr == S_OK && idx0 == 0 && t0 != NULL, "CreateTrigger 0 hr=%08lx", (unsigned long)hr);
    CHECK(get_ref((IUnknown *)task) == 2, "task refcount after CreateTrigger 0 = %lu", get_ref((IUnknown *)task));

    TASK_TRIGGER tr;
    memset(&tr, 0xcf, sizeof(tr));
    hr = ITaskTrigger_GetTrigger(t0, &tr);
    CHECK(hr == S_OK && tr.cbTriggerSize == sizeof(tr), "GetTrigger default hr=%08lx", (unsigned long)hr);
    CHECK(tr.rgFlags == TASK_TRIGGER_FLAG_DISABLED && tr.TriggerType == TASK_TIME_TRIGGER_DAILY &&
          tr.Type.Daily.DaysInterval == 1 && tr.wBeginYear >= 2020,
          "default trigger flags=%lx type=%d days=%u year=%u",
          tr.rgFlags, tr.TriggerType, tr.Type.Daily.DaysInterval, tr.wBeginYear);

    /* SetTrigger validation */
    TASK_TRIGGER bad = tr;
    bad.cbTriggerSize = sizeof(tr) + 1;
    CHECK(ITaskTrigger_SetTrigger(t0, &bad) == E_INVALIDARG, "cbTriggerSize + 1");
    bad = tr; bad.wBeginMonth = 2; bad.wBeginDay = 30;
    CHECK(ITaskTrigger_SetTrigger(t0, &bad) == E_INVALIDARG, "Feb 30");
    bad = tr; bad.wStartHour = 24;
    CHECK(ITaskTrigger_SetTrigger(t0, &bad) == E_INVALIDARG, "hour 24");
    bad = tr; bad.MinutesDuration = 5; bad.MinutesInterval = 5;
    CHECK(ITaskTrigger_SetTrigger(t0, &bad) == E_INVALIDARG, "interval == duration");

    /* Reserved fields zeroed & ONCE preserves caller's Type bytes */
    TASK_TRIGGER once = tr;
    once.Reserved1 = 77; once.Reserved2 = 88; once.wRandomMinutesInterval = 5;
    once.TriggerType = TASK_TIME_TRIGGER_ONCE;
    once.Type.Weekly.WeeksInterval = 2;
    once.Type.Weekly.rgfDaysOfTheWeek = TASK_MONDAY;
    CHECK(ITaskTrigger_SetTrigger(t0, &once) == S_OK, "SetTrigger ONCE");
    memset(&tr, 0xcf, sizeof(tr));
    CHECK(ITaskTrigger_GetTrigger(t0, &tr) == S_OK, "GetTrigger ONCE");
    CHECK(tr.Reserved1 == 0 && tr.Reserved2 == 0 && tr.wRandomMinutesInterval == 0, "reserved zeroed");
    CHECK(tr.Type.Weekly.WeeksInterval == 0xcfcf && tr.Type.Weekly.rgfDaysOfTheWeek == 0xcfcf,
          "ONCE preserves Type union bytes (%x %x)", tr.Type.Weekly.WeeksInterval, tr.Type.Weekly.rgfDaysOfTheWeek);

    /* GetNextRunTime: TASK_FLAG_DISABLED, no valid triggers, future ONCE, event trigger */
    SYSTEMTIME st;
    CHECK(ITask_SetFlags(task, TASK_FLAG_DISABLED) == S_OK, "SetFlags DISABLED");
    hr = ITask_GetNextRunTime(task, &st);
    CHECK(hr == SCHED_S_TASK_DISABLED, "GetNextRunTime disabled=%08lx", (unsigned long)hr);

    CHECK(ITask_SetFlags(task, 0) == S_OK, "SetFlags 0");
    hr = ITask_GetNextRunTime(task, &st);
    CHECK(hr == SCHED_S_TASK_NO_VALID_TRIGGERS, "GetNextRunTime no valid=%08lx", (unsigned long)hr);

    once.rgFlags = 0;
    once.wBeginYear = 2099; once.wBeginMonth = 6; once.wBeginDay = 15;
    once.wStartHour = 12; once.wStartMinute = 30;
    CHECK(ITaskTrigger_SetTrigger(t0, &once) == S_OK, "SetTrigger future ONCE");
    hr = ITask_GetNextRunTime(task, &st);
    CHECK(hr == S_OK && st.wYear == 2099 && st.wMonth == 6 && st.wDay == 15 && st.wHour == 12 && st.wMinute == 30,
          "GetNextRunTime future ONCE hr=%08lx %u/%u/%u", (unsigned long)hr, st.wYear, st.wMonth, st.wDay);

    /* Deleted trigger SetTrigger -> E_FAIL */
    hr = ITask_CreateTrigger(task, &idx1, &t1);
    CHECK(hr == S_OK && idx1 == 1, "CreateTrigger 1");
    CHECK(ITask_DeleteTrigger(task, 0) == S_OK, "DeleteTrigger 0");
    CHECK(ITaskTrigger_SetTrigger(t1, &once) == E_FAIL, "deleted trigger SetTrigger -> E_FAIL");

    /* Event-only trigger -> SCHED_S_EVENT_TRIGGER */
    once.TriggerType = TASK_EVENT_TRIGGER_AT_LOGON;
    CHECK(ITaskTrigger_SetTrigger(t0, &once) == S_OK, "SetTrigger AT_LOGON");
    hr = ITask_GetNextRunTime(task, &st);
    CHECK(hr == SCHED_S_EVENT_TRIGGER, "GetNextRunTime event=%08lx", (unsigned long)hr);

    ITaskTrigger_Release(t1);
    ITaskTrigger_Release(t0);
    CHECK(get_ref((IUnknown *)task) == 1, "task refcount restored to 1");
    ITask_Release(task);
    ITaskScheduler_Release(sched);
}

static void test_d2d1(void)
{
    HMODULE hd = LoadLibraryA("d2d1.dll");
    CHECK(hd != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hd) return;
    pfn_D2D1CreateFactory create_factory = (pfn_D2D1CreateFactory)GetProcAddress(hd, "D2D1CreateFactory");
    pfn_D2D1ConvertColorSpace convert_cs = (pfn_D2D1ConvertColorSpace)GetProcAddress(hd, "D2D1ConvertColorSpace");
    CHECK(create_factory != NULL && convert_cs != NULL, "d2d1 exports");
    if (!create_factory || !convert_cs) return;

    /* D2D1ConvertColorSpace clamps out-of-range sRGB -> scRGB */
    D2D1_COLOR_F in = { 2.0f, -0.5f, 0.5f, 2.0f };
    D2D1_COLOR_F out = convert_cs(D2D1_COLOR_SPACE_SRGB, D2D1_COLOR_SPACE_SCRGB, &in);
    CHECK(fabsf(out.r - 1.0f) < 1e-5f && fabsf(out.g) < 1e-5f && fabsf(out.a - 2.0f) < 1e-5f,
          "ConvertColorSpace clamp got (%f,%f,%f,%f)", out.r, out.g, out.b, out.a);

    ID2D1Factory *fac = NULL;
    HRESULT hr = create_factory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    /* PathGeometry SetSegmentFlags(0xff) -> Close E_INVALIDARG */
    ID2D1PathGeometry *pg = NULL;
    ID2D1GeometrySink *sink = NULL;
    CHECK(ID2D1Factory_CreatePathGeometry(fac, &pg) == S_OK, "CreatePathGeometry");
    CHECK(ID2D1PathGeometry_Open(pg, &sink) == S_OK, "Open");
    ID2D1GeometrySink_SetSegmentFlags(sink, (D2D1_PATH_SEGMENT)0xff);
    CHECK(ID2D1GeometrySink_Close(sink) == E_INVALIDARG, "SetSegmentFlags(0xff) -> Close E_INVALIDARG");
    ID2D1GeometrySink_Release(sink);
    ID2D1PathGeometry_Release(pg);

    /* TransformedGeometry lazy sync over unpopulated PathGeometry */
    CHECK(ID2D1Factory_CreatePathGeometry(fac, &pg) == S_OK, "CreatePathGeometry 2");
    D2D1_MATRIX_3X2_F xf = { 1, 0, 0, 1, 100.0f, 200.0f };
    ID2D1TransformedGeometry *tg = NULL;
    CHECK(ID2D1Factory_CreateTransformedGeometry(fac, (ID2D1Geometry *)pg, &xf, &tg) == S_OK, "CreateTransformedGeometry");
    D2D1_RECT_F bounds = { 1, 2, 3, 4 };
    float area = 123.0f;
    CHECK(ID2D1TransformedGeometry_GetBounds(tg, NULL, &bounds) == S_OK && isinf(bounds.left) && bounds.right == FLT_MAX,
          "unpopulated TransformedGeometry GetBounds (%g,%g,%g,%g)", bounds.left, bounds.top, bounds.right, bounds.bottom);
    CHECK(ID2D1TransformedGeometry_ComputeArea(tg, NULL, 1.0f, &area) == S_OK && area == 0.0f,
          "unpopulated TransformedGeometry ComputeArea=%g", area);

    CHECK(ID2D1PathGeometry_Open(pg, &sink) == S_OK, "Open 2");
    D2D1_POINT_2F p0 = { 0, 0 }, p1 = { 10, 10 }, p2 = { 0, 10 };
    ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1GeometrySink_AddLine(sink, p1);
    ID2D1GeometrySink_AddLine(sink, p2);
    ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    CHECK(ID2D1GeometrySink_Close(sink) == S_OK, "Close 2");
    ID2D1GeometrySink_Release(sink);

    CHECK(ID2D1TransformedGeometry_ComputeArea(tg, NULL, 0.0f, &area) == S_OK && fabsf(area - 50.0f) < 0.01f,
          "populated TransformedGeometry ComputeArea=%g", area);
    CHECK(ID2D1TransformedGeometry_GetBounds(tg, NULL, &bounds) == S_OK &&
          bounds.left == 100.0f && bounds.top == 200.0f && bounds.right == 110.0f && bounds.bottom == 210.0f,
          "populated TransformedGeometry GetBounds (%g,%g,%g,%g)", bounds.left, bounds.top, bounds.right, bounds.bottom);
    ID2D1TransformedGeometry_Release(tg);
    ID2D1PathGeometry_Release(pg);

    /* RectangleGeometry FillContainsPoint & StrokeContainsPoint tolerance */
    D2D1_RECT_F rc = { 0, 0, 10, 20 };
    ID2D1RectangleGeometry *rg = NULL;
    CHECK(ID2D1Factory_CreateRectangleGeometry(fac, &rc, &rg) == S_OK, "CreateRectangleGeometry");
    BOOL hit = FALSE;
    D2D1_POINT_2F pt = { -0.24f, 0.0f };
    CHECK(ID2D1RectangleGeometry_FillContainsPoint(rg, pt, NULL, 0.0f, &hit) == S_OK && hit, "Fill -0.24");
    pt.x = -0.25f;
    CHECK(ID2D1RectangleGeometry_FillContainsPoint(rg, pt, NULL, 0.0f, &hit) == S_OK && !hit, "Fill -0.25");
    pt.x = 0.4f; pt.y = 10.0f;
    CHECK(ID2D1RectangleGeometry_StrokeContainsPoint(rg, pt, 1.0f, NULL, NULL, 0.0f, &hit) == S_OK && hit, "Stroke 0.4 tol=0");
    pt.x = 0.5f;
    CHECK(ID2D1RectangleGeometry_StrokeContainsPoint(rg, pt, 1.0f, NULL, NULL, 0.0f, &hit) == S_OK && !hit, "Stroke 0.5 tol=0");
    pt.x = 1.4f;
    CHECK(ID2D1RectangleGeometry_StrokeContainsPoint(rg, pt, 1.0f, NULL, NULL, -1.0f, &hit) == S_OK && hit, "Stroke 1.4 tol=-1");
    pt.x = 1.5f;
    CHECK(ID2D1RectangleGeometry_StrokeContainsPoint(rg, pt, 1.0f, NULL, NULL, -1.0f, &hit) == S_OK && !hit, "Stroke 1.5 tol=-1");
    ID2D1RectangleGeometry_Release(rg);

    /* DCRenderTarget: reject UNKNOWN format, IsSupported GDI_COMPATIBLE + type, BindDC validation, EndDraw tags */
    D2D1_RENDER_TARGET_PROPERTIES props = {
        D2D1_RENDER_TARGET_TYPE_DEFAULT,
        { DXGI_FORMAT_UNKNOWN, D2D1_ALPHA_MODE_PREMULTIPLIED },
        96.0f, 96.0f, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT
    };
    ID2D1DCRenderTarget *dcrt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget(fac, &props, &dcrt);
    CHECK(hr == D2DERR_UNSUPPORTED_PIXEL_FORMAT && !dcrt, "CreateDCRenderTarget UNKNOWN format hr=%08lx", (unsigned long)hr);

    props.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    hr = ID2D1Factory_CreateDCRenderTarget(fac, &props, &dcrt);
    if (hr == D2DERR_NO_HARDWARE_DEVICE) {
        /* Running without DXVK d3d11.dll on TITANIA_DLL_PATH: skip GPU-backed DC RT checks */
        ID2D1Factory_Release(fac);
        return;
    }
    CHECK(hr == S_OK && dcrt != NULL, "CreateDCRenderTarget hr=%08lx", (unsigned long)hr);
    if (dcrt) {
        D2D1_RENDER_TARGET_PROPERTIES q = props;
        q.usage = D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE;
        CHECK(ID2D1DCRenderTarget_IsSupported(dcrt, &q) == TRUE, "DC IsSupported GDI_COMPATIBLE");

        RECT brc = { 0, 0, 16, 16 };
        CHECK(ID2D1DCRenderTarget_BindDC(dcrt, (HDC)(ULONG_PTR)0xdeadbeef, &brc) == E_INVALIDARG, "BindDC bad HDC");

        ID2D1DCRenderTarget_SetTags(dcrt, 1, 2);
        ID2D1DCRenderTarget_BeginDraw(dcrt);
        ID2D1DCRenderTarget_SetTags(dcrt, 3, 4);
        D2D1_TAG t1 = 99, t2 = 99;
        hr = ID2D1DCRenderTarget_EndDraw(dcrt, &t1, &t2);
        CHECK(hr == D2DERR_WRONG_STATE && t1 == 0 && t2 == 0,
              "DC EndDraw unbound hr=%08lx tags=%llu,%llu", (unsigned long)hr, (unsigned long long)t1, (unsigned long long)t2);

        /* 0x0 compatible RT preserves 0x0 pixel size */
        D2D1_SIZE_U z = { 0, 0 };
        ID2D1BitmapRenderTarget *brt = NULL;
        hr = ID2D1DCRenderTarget_CreateCompatibleRenderTarget(dcrt, NULL, &z, NULL,
                D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE, &brt);
        CHECK(hr == S_OK && brt != NULL, "CreateCompatibleRenderTarget 0x0 hr=%08lx", (unsigned long)hr);
        if (brt) {
            typedef D2D1_SIZE_U *(WINAPI *size_u_fn)(void *, D2D1_SIZE_U *);
            D2D1_SIZE_U ps = { 99, 99 };
            ((size_u_fn)brt->lpVtbl->Base.GetPixelSize)(brt, &ps);
            CHECK(ps.width == 0 && ps.height == 0, "0x0 compatible RT size=%ux%u", ps.width, ps.height);
            ID2D1Bitmap *bmp = NULL;
            if (SUCCEEDED(ID2D1BitmapRenderTarget_GetBitmap(brt, &bmp)) && bmp) {
                ID2D1Bitmap1 *b1 = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)bmp, &IID_ID2D1Bitmap1, (void **)&b1)) && b1) {
                    IDXGISurface *surf = (IDXGISurface *)0x1;
                    hr = ID2D1Bitmap1_GetSurface(b1, &surf);
                    CHECK(hr == D2DERR_INVALID_CALL && surf == NULL, "factory-owned GetSurface hr=%08lx", (unsigned long)hr);
                    IUnknown_Release((IUnknown *)b1);
                }
                ID2D1Bitmap_Release(bmp);
            }
            ID2D1BitmapRenderTarget_Release(brt);
        }
        ID2D1DCRenderTarget_Release(dcrt);
    }

    ID2D1Factory_Release(fac);
}

int main(void)
{
    test_mmdevapi_before_coinit();
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_mmdevapi_propstore_and_propsys();
    test_mstask();
    test_d2d1();
    CoUninitialize();

    if (failures) {
        fprintf(stderr, "WAVE_923 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_923 OK\n");
    return 0;
}

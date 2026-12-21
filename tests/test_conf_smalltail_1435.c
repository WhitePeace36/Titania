/*
 * Wave 1435: Small-Tail Win11 10.0.26100 Wine conformance regression test.
 * Pins:
 *  1. combase: RoInitialize sets OLETLS_DISABLE_OLE1DDE; RoGetAgileReference real cross-apt
 *     COM marshaling + AGILEREFERENCE_DELAYEDMARSHAL origin-context invocation.
 *  2. oleaut32/marshal: duplicate MSHLFLAGS_NORMAL marshals of the same IID share one
 *     IExternalConnection until the final marshal data is released.
 *  3. adsldp: IADsADSystemInfo::get_ComputerName / get_UserName standalone error parity.
 *  4. advpack: RunSetupCommandA(RSC_FLAG_INF) searches SetupAPI bare-filename path (system32).
 *  5. msvcirt: strstreambuf::seekoff dynamic growth preserves Win11 pre-doallocate pptr base.
 *  6. pdh: PdhGetFormattedCounterValue before PdhCollectQueryData succeeds on single-sample
 *     counters (\System\System Up Time) while failing 0xC0000BC6/0xC0000BFA on rate counters.
 *  7. riched20: EM_FORMATRANGE applies format_rect horizontal inset on "WINE wine".
 *  8. qmgr: CLSID_BackgroundCopyManager via CLSCTX_LOCAL_SERVER, CreateJob, EnumJobs,
 *     AddFile/AddFileSet, EnumFiles, IBackgroundCopyFile, local/file:// Resume+Complete, Cancel.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <richedit.h>
#include <shlwapi.h>
#include <initguid.h>
#include <bits.h>
#include <bits1_5.h>
#include <bits2_0.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); g_fails++; } } while (0)

/* ---- 1. combase: RoInitialize OLETLS_DISABLE_OLE1DDE + RoGetAgileReference ---- */
struct oletlsdata_min {
    void *threadbase;
    void *smallocator;
    DWORD id;
    DWORD flags;
};

static DWORD get_oletls_flags(void)
{
    void *rfo = NULL;
#ifdef __x86_64__
    __asm__("mov %%gs:0x1758, %0" : "=r"(rfo));
#else
    __asm__("mov %%fs:0xf80, %0" : "=r"(rfo));
#endif
    return rfo ? ((struct oletlsdata_min *)rfo)->flags : 0;
}

typedef struct IAgileRef_C IAgileRef_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAgileRef_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAgileRef_C *);
    ULONG   (WINAPI *Release)(IAgileRef_C *);
    HRESULT (WINAPI *Resolve)(IAgileRef_C *, REFIID, void **);
} IAgileRef_Vtbl;
struct IAgileRef_C { const IAgileRef_Vtbl *lpVtbl; };

typedef struct {
    IUnknown iface;
    LONG ref;
    DWORD creator_tid;
    int wrong_tid_calls;
    int total_calls;
} CtxUnk;

static HRESULT WINAPI ctx_qi(IUnknown *u, REFIID iid, void **out)
{
    CtxUnk *self = (CtxUnk *)u;
    InterlockedIncrement((LONG *)&self->total_calls);
    if (self->creator_tid && GetCurrentThreadId() != self->creator_tid)
        InterlockedIncrement((LONG *)&self->wrong_tid_calls);
    if (IsEqualIID(iid, &IID_IUnknown)) {
        *out = u;
        IUnknown_AddRef(u);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ctx_addref(IUnknown *u)
{
    CtxUnk *self = (CtxUnk *)u;
    InterlockedIncrement((LONG *)&self->total_calls);
    if (self->creator_tid && GetCurrentThreadId() != self->creator_tid)
        InterlockedIncrement((LONG *)&self->wrong_tid_calls);
    return (ULONG)InterlockedIncrement(&self->ref);
}
static ULONG WINAPI ctx_release(IUnknown *u)
{
    CtxUnk *self = (CtxUnk *)u;
    InterlockedIncrement((LONG *)&self->total_calls);
    if (self->creator_tid && GetCurrentThreadId() != self->creator_tid)
        InterlockedIncrement((LONG *)&self->wrong_tid_calls);
    return (ULONG)InterlockedDecrement(&self->ref);
}
static IUnknownVtbl g_ctx_vtbl = { ctx_qi, ctx_addref, ctx_release };

typedef HRESULT (WINAPI *ro_init_t)(int);
typedef void    (WINAPI *ro_uninit_t)(void);
typedef HRESULT (WINAPI *ro_agile_t)(int, REFIID, IUnknown *, void **);

struct agile_thr_arg {
    ro_init_t ro_init;
    ro_uninit_t ro_uninit;
    IAgileRef_C *ref;
    IUnknown *orig;
    int to_type;
    HRESULT hr;
    int got_proxy;
};

static DWORD WINAPI agile_resolve_thr(void *p)
{
    struct agile_thr_arg *a = (struct agile_thr_arg *)p;
    a->ro_init(a->to_type);
    IUnknown *u = NULL;
    a->hr = a->ref->lpVtbl->Resolve(a->ref, &IID_IUnknown, (void **)&u);
    a->got_proxy = (u != NULL && u != a->orig);
    if (u) IUnknown_Release(u);
    a->ro_uninit();
    return 0;
}

static void pump_ms(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        DWORD now = GetTickCount();
        DWORD rem = (int)(end - now) > 0 ? (end - now) : 0;
        if (!rem) break;
        DWORD w = MsgWaitForMultipleObjects(0, NULL, FALSE, rem, QS_ALLINPUT);
        MSG m;
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE))
            DispatchMessageA(&m);
        if (w == WAIT_TIMEOUT) break;
    }
}

static void test_combase_roapi(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibraryA(combase.dll)");
    if (!cb) return;
    ro_init_t ro_init = (ro_init_t)GetProcAddress(cb, "RoInitialize");
    ro_uninit_t ro_uninit = (ro_uninit_t)GetProcAddress(cb, "RoUninitialize");
    ro_agile_t ro_agile = (ro_agile_t)GetProcAddress(cb, "RoGetAgileReference");
    CHECK(ro_init && ro_uninit && ro_agile, "combase exports");
    if (!ro_init || !ro_uninit || !ro_agile) return;

    /* RO_INIT_SINGLETHREADED sets OLETLS_APARTMENTTHREADED (0x80) | OLETLS_DISABLE_OLE1DDE (0x40) */
    CHECK(ro_init(0) == S_OK, "RoInitialize(STA)");
    DWORD fl = get_oletls_flags();
    CHECK((fl & 0xC0u) == 0xC0u, "STA oletls flags=%#lx expected 0xC0 bits", fl);

    /* DELAYEDMARSHAL from STA -> resolved in MTA must dispatch QI/AddRef/Release on origin STA thread */
    CtxUnk obj = { { &g_ctx_vtbl }, 1, GetCurrentThreadId(), 0, 0 };
    IAgileRef_C *aref = NULL;
    CHECK(ro_agile(1 /* AGILEREFERENCE_DELAYEDMARSHAL */, &IID_IUnknown, &obj.iface, (void **)&aref) == S_OK && aref != NULL,
          "RoGetAgileReference(DELAYEDMARSHAL)");
    CHECK(obj.ref == 2, "ref after RoGetAgileReference=%ld", obj.ref);

    struct agile_thr_arg arg = { ro_init, ro_uninit, aref, &obj.iface, 1 /* MTA */, E_FAIL, 0 };
    HANDLE th = CreateThread(NULL, 0, agile_resolve_thr, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread");
    if (th) {
        while (WaitForSingleObject(th, 0) != WAIT_OBJECT_0) pump_ms(20);
        CloseHandle(th);
    }
    CHECK(arg.hr == S_OK && arg.got_proxy, "STA->MTA resolve hr=%#lx proxy=%d", arg.hr, arg.got_proxy);
    CHECK(obj.wrong_tid_calls == 0, "STA object touched from wrong thread %d times", obj.wrong_tid_calls);
    CHECK(obj.ref == 3, "DELAYEDMARSHAL ref after cross-apt=%ld expected 3", obj.ref);
    aref->lpVtbl->Release(aref);
    CHECK(obj.ref == 1, "ref after AgileRef release=%ld", obj.ref);
    ro_uninit();

    /* RO_INIT_MULTITHREADED sets OLETLS_MULTITHREADED (0x100) | OLETLS_DISABLE_OLE1DDE (0x40) */
    CHECK(ro_init(1) == S_OK, "RoInitialize(MTA)");
    fl = get_oletls_flags();
    CHECK((fl & 0x140u) == 0x140u, "MTA oletls flags=%#lx expected 0x140 bits", fl);
    ro_uninit();
}

/* ---- 2. marshal: duplicate MSHLFLAGS_NORMAL marshals share 1 IExternalConnection ---- */
static LONG g_extconn_count;
static BOOL g_last_rel_closes;
static int g_rel_calls;

typedef struct {
    IUnknown unk;
    IExternalConnection ec;
    LONG ref;
} EcTestObj;

static HRESULT WINAPI ec_qi(IUnknown *u, REFIID iid, void **out);
static ULONG WINAPI ec_addref(IUnknown *u) { return (ULONG)InterlockedIncrement(&((EcTestObj *)u)->ref); }
static ULONG WINAPI ec_release(IUnknown *u) { return (ULONG)InterlockedDecrement(&((EcTestObj *)u)->ref); }
static IUnknownVtbl g_ec_unk_vtbl = { ec_qi, ec_addref, ec_release };

static HRESULT WINAPI ec_ec_qi(IExternalConnection *e, REFIID iid, void **out)
{
    EcTestObj *o = (EcTestObj *)((char *)e - offsetof(EcTestObj, ec));
    return ec_qi(&o->unk, iid, out);
}
static ULONG WINAPI ec_ec_addref(IExternalConnection *e)
{
    EcTestObj *o = (EcTestObj *)((char *)e - offsetof(EcTestObj, ec));
    return ec_addref(&o->unk);
}
static ULONG WINAPI ec_ec_release(IExternalConnection *e)
{
    EcTestObj *o = (EcTestObj *)((char *)e - offsetof(EcTestObj, ec));
    return ec_release(&o->unk);
}
static DWORD WINAPI ec_addconn(IExternalConnection *e, DWORD extconn, DWORD reserved)
{
    (void)e; (void)extconn; (void)reserved;
    return (DWORD)InterlockedIncrement(&g_extconn_count);
}
static DWORD WINAPI ec_relconn(IExternalConnection *e, DWORD extconn, DWORD reserved, BOOL last_closes)
{
    (void)e; (void)extconn; (void)reserved;
    g_last_rel_closes = last_closes;
    g_rel_calls++;
    return (DWORD)InterlockedDecrement(&g_extconn_count);
}
static IExternalConnectionVtbl g_ec_vtbl = { ec_ec_qi, ec_ec_addref, ec_ec_release, ec_addconn, ec_relconn };

static HRESULT WINAPI ec_qi(IUnknown *u, REFIID iid, void **out)
{
    EcTestObj *o = (EcTestObj *)u;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = &o->unk; ec_addref(u); return S_OK; }
    if (IsEqualIID(iid, &IID_IExternalConnection)) { *out = &o->ec; ec_addref(u); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}

static void test_marshal_extconn(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    EcTestObj obj = { { &g_ec_unk_vtbl }, { &g_ec_vtbl }, 1 };
    g_extconn_count = 0; g_last_rel_closes = FALSE; g_rel_calls = 0;
    IStream *s1 = NULL, *s2 = NULL;
    LARGE_INTEGER zero = { { 0, 0 } };
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s1) == S_OK && CreateStreamOnHGlobal(NULL, TRUE, &s2) == S_OK, "CreateStreamOnHGlobal");
    CHECK(CoMarshalInterface(s1, &IID_IUnknown, &obj.unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK, "marshal s1");
    CHECK(g_extconn_count == 1, "extconn after s1=%ld expected 1", g_extconn_count);
    CHECK(CoMarshalInterface(s2, &IID_IUnknown, &obj.unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK, "marshal s2");
    CHECK(g_extconn_count == 1, "extconn after duplicate s2=%ld expected 1", g_extconn_count);
    IStream_Seek(s1, zero, STREAM_SEEK_SET, NULL);
    CHECK(CoReleaseMarshalData(s1) == S_OK, "release s1");
    CHECK(g_extconn_count == 1 && g_rel_calls == 0, "extconn after releasing s1=%ld rel_calls=%d", g_extconn_count, g_rel_calls);
    IStream_Seek(s2, zero, STREAM_SEEK_SET, NULL);
    CHECK(CoReleaseMarshalData(s2) == S_OK, "release s2");
    CHECK(g_extconn_count == 0 && g_rel_calls == 1 && g_last_rel_closes == TRUE,
          "extconn after releasing s2=%ld rel_calls=%d last=%d", g_extconn_count, g_rel_calls, g_last_rel_closes);
    IStream_Release(s1);
    IStream_Release(s2);
    CoUninitialize();
}

/* ---- 3. adsldp: ADSystemInfo standalone parity ---- */
static const GUID CLSID_ADSys = { 0x50B6327F, 0xAFD1, 0x11D2, { 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E } };
static const GUID IID_IADSys  = { 0x5BB11929, 0xAFD1, 0x11D2, { 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E } };
typedef struct IADSys_C IADSys_C;
typedef struct {
    HRESULT (WINAPI *QI)(IADSys_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADSys_C *);
    ULONG   (WINAPI *Release)(IADSys_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADSys_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADSys_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADSys_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADSys_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_UserName)(IADSys_C *, BSTR *);
    HRESULT (WINAPI *get_ComputerName)(IADSys_C *, BSTR *);
} IADSys_Vtbl;
struct IADSys_C { const IADSys_Vtbl *lpVtbl; };

static void test_adsldp_sysinfo(void)
{
    CoInitialize(NULL);
    IADSys_C *si = NULL;
    CHECK(CoCreateInstance(&CLSID_ADSys, NULL, CLSCTX_ALL, &IID_IADSys, (void **)&si) == S_OK && si != NULL, "CoCreateInstance ADSystemInfo");
    if (si) {
        BSTR b = (BSTR)(ULONG_PTR)0xdead;
        HRESULT hr = si->lpVtbl->get_ComputerName(si, &b);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANT_ACCESS_DOMAIN_INFO) && b == NULL, "get_ComputerName hr=%#lx b=%p", hr, b);
        b = (BSTR)(ULONG_PTR)0xdead;
        hr = si->lpVtbl->get_UserName(si, &b);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_NONE_MAPPED) && b == NULL, "get_UserName hr=%#lx b=%p", hr, b);
        si->lpVtbl->Release(si);
    }
    CoUninitialize();
}

/* ---- 4. advpack: RunSetupCommandA bare filename with RSC_FLAG_INF ---- */
static void test_advpack_install(void)
{
    HMODULE ap = LoadLibraryA("advpack.dll");
    CHECK(ap != NULL, "LoadLibraryA(advpack.dll)");
    if (!ap) return;
    typedef HRESULT (WINAPI *rsc_t)(HWND, LPCSTR, LPCSTR, LPCSTR, LPCSTR, HANDLE *, DWORD, LPVOID);
    rsc_t rsc = (rsc_t)GetProcAddress(ap, "RunSetupCommandA");
    CHECK(rsc != NULL, "RunSetupCommandA");
    if (!rsc) return;
    char sysdir[MAX_PATH] = "";
    GetSystemDirectoryA(sysdir, sizeof sysdir);
    HANDLE hexe = (HANDLE)(ULONG_PTR)0xdeadbeef;
    HRESULT hr = rsc(NULL, "winver.exe", "Install", sysdir, "Title", &hexe, 1 /* RSC_FLAG_INF */ | 2 /* RSC_FLAG_QUIET */, NULL);
    CHECK(((DWORD)hr & 0xFFFF0000u) == 0x800F0000u && hexe == (HANDLE)(ULONG_PTR)0xdeadbeef,
          "RunSetupCommand(winver.exe, INF) hr=%#lx hexe=%p", hr, hexe);
    hr = rsc(NULL, "no_such_1435.inf", "DefaultInstall", sysdir, "Title", NULL, 1 | 2, NULL);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "RunSetupCommand(missing.inf) hr=%#lx", hr);
    FreeLibrary(ap);
}

/* ---- 5. msvcirt: strstreambuf::seekoff dynamic growth preserves pre-doallocate pptr ---- */
typedef struct {
    void *vtable;
    int allocated;
    int unbuffered;
    int lock_flag;
    char *base;
    char *ebuf;
    char *pbase;
    char *pptr;
    char *epptr;
    char *eback;
    char *gptr;
    char *egptr;
    int do_lock;
    CRITICAL_SECTION lock;
    int dynamic;
    int increase;
    int unknown;
    int constant;
    void *f_alloc;
    void *f_free;
} strstreambuf_min;

static void test_msvcirt_seekoff(void)
{
    HMODULE m = LoadLibraryA("msvcirt.dll");
    CHECK(m != NULL, "LoadLibraryA(msvcirt.dll)");
    if (!m) return;
#ifdef __x86_64__
    typedef strstreambuf_min *(__cdecl *ctor_t)(strstreambuf_min *, int);
    typedef void (__cdecl *dtor_t)(strstreambuf_min *);
    typedef int  (__cdecl *ovf_t)(strstreambuf_min *, int);
    typedef int  (__cdecl *seek_t)(strstreambuf_min *, int, int, int);
    ctor_t ctor = (ctor_t)GetProcAddress(m, "??0strstreambuf@@QEAA@H@Z");
    dtor_t dtor = (dtor_t)GetProcAddress(m, "??1strstreambuf@@UEAA@XZ");
    ovf_t  ovf  = (ovf_t) GetProcAddress(m, "?overflow@strstreambuf@@UEAAHH@Z");
    seek_t seek = (seek_t)GetProcAddress(m, "?seekoff@strstreambuf@@UEAAJJW4seek_dir@ios@@H@Z");
#else
    typedef strstreambuf_min *(__attribute__((thiscall)) *ctor_t)(strstreambuf_min *, int);
    typedef void (__attribute__((thiscall)) *dtor_t)(strstreambuf_min *);
    typedef int  (__attribute__((thiscall)) *ovf_t)(strstreambuf_min *, int);
    typedef int  (__attribute__((thiscall)) *seek_t)(strstreambuf_min *, int, int, int);
    ctor_t ctor = (ctor_t)GetProcAddress(m, "??0strstreambuf@@QAE@H@Z");
    dtor_t dtor = (dtor_t)GetProcAddress(m, "??1strstreambuf@@UAE@XZ");
    ovf_t  ovf  = (ovf_t) GetProcAddress(m, "?overflow@strstreambuf@@UAEHH@Z");
    seek_t seek = (seek_t)GetProcAddress(m, "?seekoff@strstreambuf@@UAEJJW4seek_dir@ios@@H@Z");
#endif
    CHECK(ctor && dtor && ovf && seek, "msvcirt strstreambuf exports");
    if (!ctor || !dtor || !ovf || !seek) return;
    strstreambuf_min ssb;
    memset(&ssb, 0, sizeof ssb);
    ctor(&ssb, 16);
    CHECK(ovf(&ssb, 'A') == 1, "overflow initial");
    char *orig_pbase = ssb.pbase;
    int pos = seek(&ssb, 50, 0 /* beg */, 2 /* out */);
    CHECK(pos == 50 && ssb.increase == 50 && ssb.pptr == orig_pbase + 50,
          "seekoff dynamic pos=%d inc=%d pptr=%p expected=%p", pos, ssb.increase, ssb.pptr, orig_pbase + 50);
    ssb.epptr = NULL;
    ssb.increase = 8;
    int pos2 = seek(&ssb, 0, 2 /* end */, 2 /* out */);
    CHECK(pos2 > 50 && ssb.pptr == ssb.epptr, "seekoff end after epptr=NULL pos2=%d", pos2);
    dtor(&ssb);
    FreeLibrary(m);
}

/* ---- 6. pdh: single-sample vs two-sample counter before PdhCollectQueryData ---- */
typedef struct { DWORD CStatus; union { LONG longValue; double doubleValue; LONGLONG largeValue; } u; } PDH_FMT_MIN;

static void test_pdh_uncollected(void)
{
    HMODULE pdh = LoadLibraryA("pdh.dll");
    CHECK(pdh != NULL, "LoadLibraryA(pdh.dll)");
    if (!pdh) return;
    typedef LONG (WINAPI *open_t)(LPCSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *add_t)(HANDLE, LPCSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *fmt_t)(HANDLE, DWORD, DWORD *, PDH_FMT_MIN *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    open_t open_q = (open_t)GetProcAddress(pdh, "PdhOpenQueryA");
    add_t  add_c  = (add_t) GetProcAddress(pdh, "PdhAddCounterA");
    fmt_t  fmt_c  = (fmt_t) GetProcAddress(pdh, "PdhGetFormattedCounterValue");
    close_t cls_q = (close_t)GetProcAddress(pdh, "PdhCloseQuery");
    CHECK(open_q && add_c && fmt_c && cls_q, "pdh exports");
    if (!open_q || !add_c || !fmt_c || !cls_q) return;
    HANDLE q = NULL, c_up = NULL, c_cpu = NULL;
    CHECK(open_q(NULL, 0, &q) == 0, "PdhOpenQueryA");
    CHECK(add_c(q, "\\System\\System Up Time", 0, &c_up) == 0, "add System Up Time");
    CHECK(add_c(q, "\\Processor(_Total)\\% Processor Time", 0, &c_cpu) == 0, "add Processor Time");
    PDH_FMT_MIN v;
    memset(&v, 0, sizeof v);
    CHECK(fmt_c(c_up, 0x400 /* PDH_FMT_LARGE */, NULL, &v) == 0 && v.CStatus == 0,
          "System Up Time before collect should succeed (CStatus=%#lx)", v.CStatus);
    memset(&v, 0, sizeof v);
    CHECK((DWORD)fmt_c(c_cpu, 0x200 /* PDH_FMT_DOUBLE */, NULL, &v) == 0xC0000BC6u && v.CStatus == 0xC0000BFAu,
          "Processor Time before collect should return PDH_INVALID_DATA/0xC0000BFA (got CStatus=%#lx)", v.CStatus);
    cls_q(q);
    FreeLibrary(pdh);
}

/* ---- 7. riched20: EM_FORMATRANGE on "WINE wine" ---- */
static void test_richedit_formatrange(void)
{
    HMODULE re = LoadLibraryA("riched20.dll");
    CHECK(re != NULL, "LoadLibraryA(riched20.dll)");
    if (!re) return;
    HWND hwnd = CreateWindowExA(0, "RichEdit20A", "", ES_MULTILINE | WS_POPUP, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA(RichEdit20A)");
    if (!hwnd) return;
    HDC hdc = GetDC(hwnd);
    int tpp_x = 1440 / GetDeviceCaps(hdc, LOGPIXELSX);
    int tpp_y = 1440 / GetDeviceCaps(hdc, LOGPIXELSY);
    SendMessageA(hwnd, WM_SETTEXT, 0, (LPARAM)"WINE wine");
    SIZE sz = { 0, 0 };
    GetTextExtentPoint32A(hdc, "WINE wine", 9, &sz);
    FORMATRANGE fr;
    memset(&fr, 0, sizeof fr);
    fr.hdc = fr.hdcTarget = hdc;
    fr.rc.right = fr.rcPage.right = (sz.cx / 2) * tpp_x;
    fr.rc.bottom = fr.rcPage.bottom = (sz.cy + 10) * tpp_y;
    fr.chrg.cpMin = 0; fr.chrg.cpMax = -1;
    int r1 = (int)SendMessageA(hwnd, EM_FORMATRANGE, TRUE, (LPARAM)&fr);
    CHECK(r1 > 0 && r1 < 9, "page1 r1=%d expected < 9", r1);
    fr.chrg.cpMin = r1;
    int r2 = (int)SendMessageA(hwnd, EM_FORMATRANGE, TRUE, (LPARAM)&fr);
    CHECK(r2 > r1 && r2 < 9, "page2 r2=%d expected < 9 (r1=%d)", r2, r1);
    ReleaseDC(hwnd, hdc);
    DestroyWindow(hwnd);
}

/* ---- 8. qmgr: BITS via CLSCTX_LOCAL_SERVER ---- */
static void test_qmgr_bits(void)
{
    CoInitialize(NULL);
    IBackgroundCopyManager *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER,
                                  &IID_IBackgroundCopyManager, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance BITS CLSCTX_LOCAL_SERVER hr=%#lx", hr);
    if (!mgr) { CoUninitialize(); return; }

    GUID id1 = {0}, id2 = {0};
    IBackgroundCopyJob *j1 = NULL, *j2 = NULL;
    CHECK(IBackgroundCopyManager_CreateJob(mgr, L"JobA", BG_JOB_TYPE_DOWNLOAD, &id1, &j1) == S_OK && j1, "CreateJob A");
    IEnumBackgroundCopyJobs *ej1 = NULL, *ej2 = NULL;
    ULONG cnt1 = 0, cnt2 = 0;
    CHECK(IBackgroundCopyManager_EnumJobs(mgr, 0, &ej1) == S_OK && IEnumBackgroundCopyJobs_GetCount(ej1, &cnt1) == S_OK, "EnumJobs 1");
    CHECK(IBackgroundCopyManager_CreateJob(mgr, L"JobB", BG_JOB_TYPE_DOWNLOAD, &id2, &j2) == S_OK && j2, "CreateJob B");
    CHECK(IBackgroundCopyManager_EnumJobs(mgr, 0, &ej2) == S_OK && IEnumBackgroundCopyJobs_GetCount(ej2, &cnt2) == S_OK, "EnumJobs 2");
    CHECK(cnt2 == cnt1 + 1, "EnumJobs count %lu vs %lu", cnt2, cnt1);
    IEnumBackgroundCopyJobs_Release(ej1);
    IEnumBackgroundCopyJobs_Release(ej2);

    /* Empty resume returns BG_E_EMPTY; notify flags default; Job3 QI */
    CHECK(IBackgroundCopyJob_Resume(j1) == BG_E_EMPTY, "Resume empty job");
    ULONG nf = 0;
    CHECK(IBackgroundCopyJob_GetNotifyFlags(j1, &nf) == S_OK && nf == (BG_NOTIFY_JOB_ERROR | BG_NOTIFY_JOB_TRANSFERRED), "NotifyFlags=%#lx", nf);
    IBackgroundCopyJob3 *j3 = NULL;
    CHECK(IBackgroundCopyJob_QueryInterface(j1, &IID_IBackgroundCopyJob3, (void **)&j3) == S_OK && j3, "QI IBackgroundCopyJob3");
    if (j3) IBackgroundCopyJob3_Release(j3);

    /* Local file:// transfer + EnumFiles + IBackgroundCopyFile + Complete */
    WCHAR tmp[MAX_PATH], src[MAX_PATH], dst[MAX_PATH], url[MAX_PATH + 16];
    GetTempPathW(MAX_PATH, tmp);
    GetTempFileNameW(tmp, L"qms", 0, src);
    GetTempFileNameW(tmp, L"qmd", 0, dst);
    DeleteFileW(dst);
    HANDLE hf = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, "bits1435", 8, &wr, NULL) && wr == 8, "write src");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    lstrcpyW(url, L"file://"); lstrcatW(url, src);
    CHECK(IBackgroundCopyJob_AddFile(j1, url, dst) == S_OK, "AddFile file://");

    IEnumBackgroundCopyFiles *ef = NULL;
    ULONG fcnt = 0;
    CHECK(IBackgroundCopyJob_EnumFiles(j1, &ef) == S_OK && IEnumBackgroundCopyFiles_GetCount(ef, &fcnt) == S_OK && fcnt == 1, "EnumFiles");
    IBackgroundCopyFile *bf = NULL;
    CHECK(IEnumBackgroundCopyFiles_Next(ef, 1, &bf, NULL) == S_OK && bf != NULL, "EnumFiles Next");
    if (bf) {
        BG_FILE_PROGRESS fp;
        CHECK(IBackgroundCopyFile_GetProgress(bf, &fp) == S_OK && fp.BytesTotal == BG_SIZE_UNKNOWN && fp.Completed == FALSE, "File GetProgress pre");
        LPWSTR rn = NULL, ln = NULL;
        CHECK(IBackgroundCopyFile_GetRemoteName(bf, &rn) == S_OK && lstrcmpW(rn, url) == 0, "GetRemoteName");
        CHECK(IBackgroundCopyFile_GetLocalName(bf, &ln) == S_OK && lstrcmpW(ln, dst) == 0, "GetLocalName");
        CoTaskMemFree(rn); CoTaskMemFree(ln);
        IBackgroundCopyFile_Release(bf);
    }
    IEnumBackgroundCopyFiles_Release(ef);

    BG_JOB_STATE st = BG_JOB_STATE_ERROR;
    CHECK(IBackgroundCopyJob_Resume(j1) == S_OK, "Resume with file");
    CHECK(IBackgroundCopyJob_GetState(j1, &st) == S_OK && st == BG_JOB_STATE_TRANSFERRED, "state after resume=%d", st);
    CHECK(IBackgroundCopyJob_Complete(j1) == S_OK, "Complete");
    CHECK(IBackgroundCopyJob_GetState(j1, &st) == S_OK && st == BG_JOB_STATE_ACKNOWLEDGED, "state after complete=%d", st);
    CHECK(IBackgroundCopyJob_Complete(j1) == BG_E_INVALID_STATE, "second Complete returns BG_E_INVALID_STATE");

    char buf[16] = { 0 }; DWORD rd = 0;
    hf = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE && ReadFile(hf, buf, sizeof buf, &rd, NULL) && rd == 8 && memcmp(buf, "bits1435", 8) == 0, "copied contents");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    DeleteFileW(src); DeleteFileW(dst);

    CHECK(IBackgroundCopyJob_Cancel(j2) == S_OK && IBackgroundCopyJob_Cancel(j2) == BG_E_INVALID_STATE, "Cancel & double Cancel");
    CHECK(IBackgroundCopyJob_Release(j1) == 0 && IBackgroundCopyJob_Release(j2) == 0, "Job Release returns 0");
    IBackgroundCopyManager_Release(mgr);
    CoUninitialize();
}

int main(void)
{
    test_combase_roapi();
    test_marshal_extconn();
    test_adsldp_sysinfo();
    test_advpack_install();
    test_msvcirt_seekoff();
    test_pdh_uncollected();
    test_richedit_formatrange();
    test_qmgr_bits();
    if (g_fails) {
        printf("CONF_SMALLTAIL_1435 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("CONF_SMALLTAIL_1435 OK\n");
    return 0;
}

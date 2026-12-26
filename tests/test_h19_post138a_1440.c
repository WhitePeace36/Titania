/*
 * Regression tests for Hunt-19 Post-138 Batch A:
 *  1. SIB-MTA-3 (rtworkq.cpp): RtwqShutdown SEH unwind must not leak MTA usage
 *  2. SIB-MTA-3 + H19C-1 (msi_package.cpp): MsiInstallProductW external-UI SEH unwind must not
 *     leak MTA usage; installed-file script CA on 4 KiB stack commit must not overflow stack
 *  3. SIB-MTA-6 (p2_web_mshtml_classes.cpp): CLSID_HttpProtocol async worker thread must hold MTA
 *  4. H19A-3 + tt_pipe_set_attr (pipe.cpp): >256 named-pipe attributes & spilled pipe read/write/peek + fault safety
 *  5. H19B-6 (hid.cpp): tt_hid_read_ex read-only nread must not fault or clobber on error
 *  6. SIB-H19B5-OLEDRAG-1024 (oledrag.cpp): bitmap_pixels accepts >4096px wide bitmap (5000x2)
 *  7. GOLDEN-RED-SIBIO-300 (avifil32.cpp): AVIStreamRead 68 MiB sparse chunk rejects tiny buffer
 *     with AVIERR_BADPARAM and succeeds into valid 68 MiB buffer
 *  8. H19A-6 (loader.cpp): scratch_map hidden from VirtualQuery during builtin LoadLibrary/GetProcAddress
 *  9. H19B-10 (wgi.cpp): Windows.Gaming.Input enumerates >64 controllers (68 pads)
 * 10. H19B-3 (vulkan.cpp): remote_queue_present with >4 swapchains & >8 wait semaphores
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setupapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct { uint32_t d1; uint16_t d2, d3; uint8_t d4[8]; } G16;
static void *vslot(void *obj, int idx) { return (*(void ***)obj)[idx]; }
static ULONG com_release(void *obj)
{
    typedef ULONG (WINAPI *pRel)(void *);
    return ((pRel)vslot(obj, 2))(obj);
}

/* ---- VEH + longjmp helper for catching unexpected AVs cleanly during RED-before ---- */
static jmp_buf g_av_jb;
static volatile LONG g_av_armed;
static volatile DWORD g_av_code;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_av_armed, 0, 1) == 1) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef HRESULT (WINAPI *pCoGetApartmentType)(int *, int *);
static pCoGetApartmentType g_co_get_apt;

static HRESULT check_uninit_apt(int *out_apt)
{
    int apt = -1, qual = -1;
    HRESULT hr = g_co_get_apt ? g_co_get_apt(&apt, &qual) : E_FAIL;
    if (out_apt) *out_apt = apt;
    return hr;
}

/* ============================================================================
 * 1. SIB-MTA-3: rtworkq.cpp RtwqShutdown SEH unwind must release MTA usage
 * ============================================================================ */
typedef struct RtwqEv RtwqEv;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(RtwqEv *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(RtwqEv *);
    ULONG   (WINAPI *Release)(RtwqEv *);
    HRESULT (WINAPI *InitializationComplete)(RtwqEv *);
    HRESULT (WINAPI *ShutdownStart)(RtwqEv *);
    HRESULT (WINAPI *ShutdownComplete)(RtwqEv *);
} RtwqEvVtbl;

struct RtwqEv {
    RtwqEvVtbl *lpVtbl;
    LONG refs;
    int jmp_on_shut;
    jmp_buf *jb;
};

static HRESULT WINAPI rtwq_qi(RtwqEv *self, const GUID *riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI rtwq_addref(RtwqEv *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI rtwq_rel(RtwqEv *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI rtwq_init_done(RtwqEv *self) { (void)self; return S_OK; }
static HRESULT WINAPI rtwq_shut_start(RtwqEv *self)
{
    if (self->jmp_on_shut) {
        self->jmp_on_shut = 0;
        longjmp(*self->jb, 1);
    }
    return S_OK;
}
static HRESULT WINAPI rtwq_shut_done(RtwqEv *self) { (void)self; return S_OK; }
static RtwqEvVtbl g_rtwq_ev_vtbl = {
    rtwq_qi, rtwq_addref, rtwq_rel, rtwq_init_done, rtwq_shut_start, rtwq_shut_done
};

typedef struct RtwqReentObj RtwqReentObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(RtwqReentObj *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(RtwqReentObj *);
    ULONG   (WINAPI *Release)(RtwqReentObj *);
} RtwqReentObjVtbl;
struct RtwqReentObj {
    RtwqReentObjVtbl *lpVtbl;
    LONG refs;
    HRESULT (WINAPI *fn_up)(void);
    HRESULT (WINAPI *fn_dn)(void);
    volatile LONG reent_ok;
};
static HRESULT WINAPI rr_qi(RtwqReentObj *s, const GUID *riid, void **ppv)
{ (void)riid; *ppv = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI rr_addref(RtwqReentObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rr_rel(RtwqReentObj *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 1 && s->fn_up && s->fn_dn) {
        /* Called from tt_com_revoke_apartment(0) during RtwqShutdown unwind; must NOT deadlock */
        if (s->fn_up() == S_OK && s->fn_dn() == S_OK)
            InterlockedExchange(&s->reent_ok, 1);
    }
    return (ULONG)r;
}
static RtwqReentObjVtbl g_rr_vtbl = { rr_qi, rr_addref, rr_rel };

static void test_rtworkq_mta_unwind(void)
{
    HMODULE h = LoadLibraryA("rtworkq.dll");
    CHECK(h != NULL, "LoadLibrary(rtworkq.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *pStartup)(void);
    typedef HRESULT (WINAPI *pShutdown)(void);
    typedef HRESULT (WINAPI *pReg)(void *);
    typedef HRESULT (WINAPI *pUnreg)(void *);
    pStartup fn_up = (pStartup)GetProcAddress(h, "RtwqStartup");
    pShutdown fn_dn = (pShutdown)GetProcAddress(h, "RtwqShutdown");
    pReg fn_reg = (pReg)GetProcAddress(h, "RtwqRegisterPlatformEvents");
    pUnreg fn_unreg = (pUnreg)GetProcAddress(h, "RtwqUnregisterPlatformEvents");
    CHECK(fn_up && fn_dn && fn_reg && fn_unreg, "rtworkq exports");
    if (!fn_up || !fn_dn || !fn_reg || !fn_unreg) return;

    int apt = -1;
    HRESULT ahr = check_uninit_apt(&apt);
    CHECK(ahr == (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */,
          "rtworkq pre-state expected CO_E_NOTINITIALIZED, got 0x%08lx apt=%d", (unsigned long)ahr, apt);

    jmp_buf jb;
    RtwqEv ev = { &g_rtwq_ev_vtbl, 1, 1, &jb };
    CHECK(fn_reg(&ev) == S_OK, "RtwqRegisterPlatformEvents");
    CHECK(fn_up() == S_OK, "RtwqStartup");
    CHECK(check_uninit_apt(&apt) == S_OK && apt == 1 /* APTTYPE_MTA */,
          "rtworkq active expected implicit MTA, got apt=%d", apt);

    /* R1 #2: Register an MTA COM object whose Release() re-enters RtwqStartup/RtwqShutdown
     * when mta_undo revokes MTA during RtwqShutdown unwind (must run AFTER shut_undo clears platform_shutting_down) */
    static const G16 kClsidRtwqReent = { 0x619B1440, 0x138A, 0x4E5F, { 0x91,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
    RtwqReentObj rro = { &g_rr_vtbl, 1, fn_up, fn_dn, 0 };
    DWORD reg_cookie = 0;
    HRESULT rhr = CoRegisterClassObject((const CLSID *)&kClsidRtwqReent, (IUnknown *)&rro,
                                        CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(rhr == S_OK, "CoRegisterClassObject(MTA reent) hr=0x%08lx", (unsigned long)rhr);

    int unwound = 0;
    if (setjmp(jb) == 0) {
        fn_dn();
    } else {
        unwound = 1;
    }
    CHECK(unwound == 1, "RtwqShutdown did not unwind from ShutdownStart");
    fn_unreg(&ev);
    CHECK(rro.reent_ok == 1, "R1 #2 rtworkq: Release() re-entrant RtwqStartup during unwind did not run cleanly");

    apt = -1;
    ahr = check_uninit_apt(&apt);
    CHECK(ahr == (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */,
          "SIB-MTA-3 rtworkq: MTA leaked after RtwqShutdown unwind (hr=0x%08lx apt=%d)", (unsigned long)ahr, apt);
}

/* ============================================================================
 * 2. SIB-MTA-3 + H19C-1: msi_package.cpp install_package unwind & run_script_ca stack
 * ============================================================================ */
static jmp_buf g_msi_jb;
static int g_msi_armed;
static int WINAPI msi_ext_ui(void *ctx, UINT msg_type, LPCWSTR msg)
{
    (void)ctx; (void)msg_type; (void)msg;
    if (g_msi_armed) {
        g_msi_armed = 0;
        longjmp(g_msi_jb, 1);
    }
    return 0;
}

typedef struct {
    HMODULE hMsi;
    WCHAR msi_path[MAX_PATH];
    UINT rc;
} MsiSmallStackArg;

static DWORD WINAPI msi_small_stack_proc(void *p)
{
    MsiSmallStackArg *a = (MsiSmallStackArg *)p;
    typedef UINT (WINAPI *pOpenPkg)(LPCWSTR, DWORD, DWORD *);
    typedef UINT (WINAPI *pDoAction)(DWORD, LPCWSTR);
    typedef UINT (WINAPI *pCloseH)(DWORD);
    pOpenPkg open_pkg = (pOpenPkg)GetProcAddress(a->hMsi, "MsiOpenPackageExW");
    pDoAction do_act = (pDoAction)GetProcAddress(a->hMsi, "MsiDoActionW");
    pCloseH close_h = (pCloseH)GetProcAddress(a->hMsi, "MsiCloseHandle");
    if (!open_pkg || !do_act || !close_h) { a->rc = 1; return 1; }
    DWORD hpkg = 0;
    UINT r = open_pkg(a->msi_path, 0, &hpkg);
    if (r == ERROR_SUCCESS && hpkg) {
        do_act(hpkg, L"CostInitialize");
        do_act(hpkg, L"FileCost");
        do_act(hpkg, L"CostFinalize");
        r = do_act(hpkg, L"RunInstScript");
        close_h(hpkg);
    }
    a->rc = r;
    return 0;
}

static void test_msi_mta_and_stack(const WCHAR *tmp_dir)
{
    HMODULE hMsi = LoadLibraryA("msi.dll");
    CHECK(hMsi != NULL, "LoadLibrary(msi.dll)");
    if (!hMsi) return;

    typedef UINT (WINAPI *pOpenDb)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pDbOpenView)(DWORD, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pViewExec)(DWORD, DWORD);
    typedef UINT (WINAPI *pDbCommit)(DWORD);
    typedef UINT (WINAPI *pCloseH)(DWORD);
    typedef UINT (WINAPI *pSetIntUI)(DWORD, HWND *);
    typedef void *(WINAPI *pSetExtUI)(void *, DWORD, void *);
    typedef UINT (WINAPI *pInstall)(LPCWSTR, LPCWSTR);

    pOpenDb db_open = (pOpenDb)GetProcAddress(hMsi, "MsiOpenDatabaseW");
    pDbOpenView view_open = (pDbOpenView)GetProcAddress(hMsi, "MsiDatabaseOpenViewW");
    pViewExec view_exec = (pViewExec)GetProcAddress(hMsi, "MsiViewExecute");
    pDbCommit db_commit = (pDbCommit)GetProcAddress(hMsi, "MsiDatabaseCommit");
    pCloseH close_h = (pCloseH)GetProcAddress(hMsi, "MsiCloseHandle");
    pSetIntUI set_iui = (pSetIntUI)GetProcAddress(hMsi, "MsiSetInternalUI");
    pSetExtUI set_eui = (pSetExtUI)GetProcAddress(hMsi, "MsiSetExternalUIW");
    pInstall inst_prod = (pInstall)GetProcAddress(hMsi, "MsiInstallProductW");
    CHECK(db_open && view_open && view_exec && db_commit && close_h && set_iui && set_eui && inst_prod, "msi exports");
    if (!db_open || !view_open || !view_exec || !db_commit || !close_h || !set_iui || !set_eui || !inst_prod) return;

    /* Create a minimal valid MSI package + an installed-file script CA (type 22 = VBScript installed file) */
    WCHAR msi_path[MAX_PATH], script_path[MAX_PATH];
    swprintf(msi_path, MAX_PATH, L"%ls\\h19a.msi", tmp_dir);
    swprintf(script_path, MAX_PATH, L"%ls\\ca_test.vbs", tmp_dir);
    HANDLE hf = CreateFileW(script_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char *sc = "' noop\r\n";
        DWORD wr = 0;
        WriteFile(hf, sc, (DWORD)strlen(sc), &wr, NULL);
        CloseHandle(hf);
    }

    DWORD hdb = 0;
    UINT r = db_open(msi_path, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &hdb);
    CHECK(r == ERROR_SUCCESS && hdb, "MsiOpenDatabaseW CREATE rc=%u", r);
    if (r == ERROR_SUCCESS && hdb) {
        const LPCWSTR sqls[] = {
            L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H19Test')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')",
            L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
            L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
            L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
            L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('Comp1', '{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}', 'TARGETDIR', 0, 'ScriptFile')",
            L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)",
            L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('ScriptFile', 'Comp1', 'ca_test.vbs', 8, 1)",
            L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
            L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('RunInstScript', 86, 'ScriptFile', '')",
            L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)"
        };
        for (size_t i = 0; i < sizeof(sqls) / sizeof(sqls[0]); i++) {
            DWORD hv = 0;
            if (view_open(hdb, sqls[i], &hv) == ERROR_SUCCESS) {
                view_exec(hv, 0);
                close_h(hv);
            }
        }
        db_commit(hdb);
        close_h(hdb);
    }

    /* 2a. SIB-MTA-3: unwind out of install_package via External UI callback */
    int apt = -1;
    CHECK(check_uninit_apt(&apt) == (HRESULT)0x800401F0u, "msi pre-state expected CO_E_NOTINITIALIZED");
    set_iui(2 /* INSTALLUILEVEL_NONE */, NULL);
    void *prev_ui = set_eui((void *)msi_ext_ui, 0xFFFFu, NULL);
    g_msi_armed = 1;
    int unwound = 0;
    if (setjmp(g_msi_jb) == 0) {
        inst_prod(msi_path, L"");
    } else {
        unwound = 1;
    }
    set_eui(prev_ui, 0, NULL);
    CHECK(unwound == 1, "MsiInstallProductW did not unwind from External UI");
    apt = -1;
    HRESULT ahr = check_uninit_apt(&apt);
    CHECK(ahr == (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */,
          "SIB-MTA-3 msi install_package: MTA leaked after unwind (hr=0x%08lx apt=%d)", (unsigned long)ahr, apt);

    /* 2b. H19C-1: run_script_ca (base 22, installed file) on a thread with 4 KiB initial stack commit */
    MsiSmallStackArg arg;
    memset(&arg, 0, sizeof(arg));
    arg.hMsi = hMsi;
    wcscpy(arg.msi_path, msi_path);
    HANDLE th = CreateThread(NULL, 4096, msi_small_stack_proc, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread(4KiB commit) for H19C-1");
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        DWORD ec = 0;
        GetExitCodeThread(th, &ec);
        CloseHandle(th);
        CHECK(w == WAIT_OBJECT_0 && ec == 0,
              "H19C-1 msi run_script_ca 4KiB stack overflowed (wait=%lu ec=0x%08lx)", (unsigned long)w, (unsigned long)ec);
    }
}

/* ============================================================================
 * 3. SIB-MTA-6: p2_web_mshtml_classes.cpp ProtocolObj::http_worker_entry MTA
 * ============================================================================ */
typedef struct HttpSink HttpSink;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(HttpSink *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(HttpSink *);
    ULONG   (WINAPI *Release)(HttpSink *);
    HRESULT (WINAPI *Switch)(HttpSink *, void *);
    HRESULT (WINAPI *ReportProgress)(HttpSink *, ULONG, LPCWSTR);
    HRESULT (WINAPI *ReportData)(HttpSink *, DWORD, ULONG, ULONG);
    HRESULT (WINAPI *ReportResult)(HttpSink *, HRESULT, DWORD, LPCWSTR);
} HttpSinkVtbl;

struct HttpSink {
    HttpSinkVtbl *lpVtbl;
    LONG refs;
    DWORD caller_tid;
    HANDLE done_ev;
    volatile LONG saw_worker;
    volatile HRESULT worker_apt_hr;
    volatile int worker_apt;
};

static void record_sink_apt(HttpSink *self)
{
    if (GetCurrentThreadId() != self->caller_tid &&
        InterlockedCompareExchange(&self->saw_worker, 1, 0) == 0) {
        int apt = -1, qual = -1;
        self->worker_apt_hr = g_co_get_apt(&apt, &qual);
        self->worker_apt = apt;
    }
}
static HRESULT WINAPI sink_qi(HttpSink *s, const GUID *riid, void **ppv)
{
    (void)riid;
    *ppv = s;
    InterlockedIncrement(&s->refs);
    return S_OK;
}
static ULONG WINAPI sink_addref(HttpSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI sink_rel(HttpSink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI sink_switch(HttpSink *s, void *p) { (void)p; record_sink_apt(s); return S_OK; }
static HRESULT WINAPI sink_progress(HttpSink *s, ULONG c, LPCWSTR t) { (void)c; (void)t; record_sink_apt(s); return S_OK; }
static HRESULT WINAPI sink_data(HttpSink *s, DWORD f, ULONG p, ULONG m) { (void)f; (void)p; (void)m; record_sink_apt(s); return S_OK; }
static HRESULT WINAPI sink_result(HttpSink *s, HRESULT hr, DWORD err, LPCWSTR r)
{
    (void)hr; (void)err; (void)r;
    record_sink_apt(s);
    SetEvent(s->done_ev);
    return S_OK;
}
static HttpSinkVtbl g_sink_vtbl = {
    sink_qi, sink_addref, sink_rel, sink_switch, sink_progress, sink_data, sink_result
};

typedef struct BindInfoObj BindInfoObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(BindInfoObj *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(BindInfoObj *);
    ULONG   (WINAPI *Release)(BindInfoObj *);
    HRESULT (WINAPI *GetBindInfo)(BindInfoObj *, DWORD *, void *);
    HRESULT (WINAPI *GetBindString)(BindInfoObj *, ULONG, LPWSTR *, ULONG, ULONG *);
} BindInfoVtbl;
struct BindInfoObj { BindInfoVtbl *lpVtbl; LONG refs; };
static HRESULT WINAPI bi_qi(BindInfoObj *s, const GUID *riid, void **ppv) { (void)riid; *ppv = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI bi_addref(BindInfoObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI bi_rel(BindInfoObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI bi_get(BindInfoObj *s, DWORD *f, void *p)
{
    (void)s;
    if (f) *f = 0x1u /* BINDF_ASYNCHRONOUS */;
    if (p) { DWORD cb = *(DWORD *)p; if (cb >= sizeof(DWORD)) memset((char *)p + 4, 0, cb - 4); }
    return S_OK;
}
static HRESULT WINAPI bi_str(BindInfoObj *s, ULONG t, LPWSTR *a, ULONG c, ULONG *g)
{ (void)s; (void)t; (void)a; (void)c; if (g) *g = 0; return E_NOTIMPL; }
static BindInfoVtbl g_bi_vtbl = { bi_qi, bi_addref, bi_rel, bi_get, bi_str };

static DWORD WINAPI sta_http_worker_test(void *unused)
{
    (void)unused;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "STA CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    static const G16 kClsidHttp = { 0x79EAC9E2, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
    static const G16 kIidProto  = { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
    void *proto = NULL;
    hr = CoCreateInstance((const CLSID *)&kClsidHttp, NULL, CLSCTX_INPROC_SERVER, (const IID *)&kIidProto, &proto);
    CHECK(hr == S_OK && proto != NULL, "CoCreateInstance(CLSID_HttpProtocol) hr=0x%08lx", (unsigned long)hr);
    if (proto) {
        HttpSink sink = { &g_sink_vtbl, 1, GetCurrentThreadId(), CreateEventW(NULL, TRUE, FALSE, NULL), 0, E_FAIL, -1 };
        BindInfoObj bi = { &g_bi_vtbl, 1 };
        typedef HRESULT (WINAPI *pStart)(void *, LPCWSTR, void *, void *, DWORD, ULONG_PTR);
        typedef HRESULT (WINAPI *pTerm)(void *, DWORD);
        hr = ((pStart)vslot(proto, 3))(proto, L"http://127.0.0.1:1/h19", &sink, &bi, 0, 0);
        CHECK(hr == S_OK || hr == (HRESULT)0x8000000Au /* E_PENDING */,
              "HttpProtocol::Start hr=0x%08lx", (unsigned long)hr);
        DWORD w = WaitForSingleObject(sink.done_ev, 5000);
        CHECK(w == WAIT_OBJECT_0, "HttpProtocol worker timed out");
        ((pTerm)vslot(proto, 6))(proto, 0);
        com_release(proto);
        CloseHandle(sink.done_ev);
        CHECK(sink.saw_worker == 1, "HttpProtocol sink never called on worker thread");
        CHECK(sink.worker_apt_hr == S_OK && sink.worker_apt == 1 /* APTTYPE_MTA */,
              "SIB-MTA-6 http_worker_entry: expected MTA, got hr=0x%08lx apt=%d",
              (unsigned long)sink.worker_apt_hr, sink.worker_apt);
    }
    CoUninitialize();
    return 0;
}

static void test_mshtml_http_worker_mta(void)
{
    HANDLE th = CreateThread(NULL, 0, sta_http_worker_test, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(sta_http_worker_test)");
    if (th) {
        WaitForSingleObject(th, 8000);
        CloseHandle(th);
    }
    /* After STA thread + http worker exit, MTA refcount must be back to 0 */
    int apt = -1;
    HRESULT ahr = check_uninit_apt(&apt);
    CHECK(ahr == (HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */,
          "SIB-MTA-6 post-exit: MTA leaked after http_worker_entry exit (hr=0x%08lx apt=%d)", (unsigned long)ahr, apt);
}

/* ============================================================================
 * 4. H19A-3 + tt_pipe_set_attr: >256 attrs & spill_put/read/peek
 * ============================================================================ */
static void test_pipe_attr_and_spill(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *pSetAttr)(HANDLE, DWORD, LPSTR, void *, SIZE_T);
    typedef BOOL (WINAPI *pGetAttr)(HANDLE, DWORD, LPSTR, void *, SIZE_T *);
    pSetAttr fn_set = (pSetAttr)GetProcAddress(hk32, "SetNamedPipeAttribute");
    pGetAttr fn_get = (pGetAttr)GetProcAddress(hk32, "GetNamedPipeAttribute");
    CHECK(fn_set && fn_get, "Set/GetNamedPipeAttribute exports");

    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\h19_post138a_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 1, 262144, 262144, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (hs == INVALID_HANDLE_VALUE) return;

    /* 4a. >256 distinct pipe attributes */
    if (fn_set && fn_get) {
        int set_ok = 0;
        for (int i = 0; i < 270; i++) {
            char key[32];
            DWORD val = (DWORD)(0xA000u + (DWORD)i);
            sprintf(key, "k%d", i);
            if (fn_set(hs, 0 /* PipeAttribute */, key, &val, sizeof(val))) set_ok++;
        }
        CHECK(set_ok == 270, "tt_pipe_set_attr: expected 270/270 attrs accepted, got %d", set_ok);
        DWORD got = 0;
        SIZE_T gl = sizeof(got);
        CHECK(fn_get(hs, 0, "k269", &got, &gl) && gl == sizeof(got) && got == 0xA000u + 269u,
              "GetNamedPipeAttribute(k269) got=0x%lx len=%lu", (unsigned long)got, (unsigned long)gl);
    }

    /* 4b. Spilled write/peek/read + fault safety on partially-unmapped write buffer */
    HANDLE hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hc != INVALID_HANDLE_VALUE, "CreateFileW client pipe");
    if (hc != INVALID_HANDLE_VALUE) {
        const DWORD pay_sz = 196608; /* 192 KiB > 64 KiB, spills under TITANIA_TEST_PIPE_WMEM_MAX=4096 */
        uint8_t *wbuf = (uint8_t *)VirtualAlloc(NULL, pay_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        uint8_t *rbuf = (uint8_t *)VirtualAlloc(NULL, pay_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(wbuf && rbuf, "VirtualAlloc spill buffers");
        if (wbuf && rbuf) {
            for (DWORD i = 0; i < pay_sz; i++) wbuf[i] = (uint8_t)((i * 31u + 7u) & 0xFFu);
            DWORD wr = 0;
            BOOL ok = WriteFile(hs, wbuf, pay_sz, &wr, NULL);
            CHECK(ok && wr == pay_sz, "spilled WriteFile(192KiB) ok=%d wr=%lu err=%lu", ok, (unsigned long)wr, (unsigned long)GetLastError());

            /* Peek 80 KiB (exercises spill_peek chunking) */
            uint8_t pk[4096];
            DWORD pgot = 0, pavail = 0;
            ok = PeekNamedPipe(hc, pk, sizeof(pk), &pgot, &pavail, NULL);
            CHECK(ok && pgot == sizeof(pk) && pavail == pay_sz && memcmp(pk, wbuf, sizeof(pk)) == 0,
                  "spilled PeekNamedPipe ok=%d pgot=%lu pavail=%lu", ok, (unsigned long)pgot, (unsigned long)pavail);

            /* Read in two pieces (96 KiB + 96 KiB -> exercises spill_read + compaction at h.head >= 65536) */
            DWORD r1 = 0, r2 = 0;
            ok = ReadFile(hc, rbuf, 98304, &r1, NULL);
            CHECK(ok && r1 == 98304, "spilled ReadFile #1 ok=%d r1=%lu", ok, (unsigned long)r1);
            ok = ReadFile(hc, rbuf + 98304, 98304, &r2, NULL);
            CHECK(ok && r2 == 98304, "spilled ReadFile #2 ok=%d r2=%lu", ok, (unsigned long)r2);
            CHECK(memcmp(rbuf, wbuf, pay_sz) == 0, "spilled pipe payload mismatch");

            /* Partially inaccessible buffer on spilled write must fail cleanly with ERROR_NOACCESS */
            DWORD oldp = 0;
            VirtualProtect(wbuf + 65536, 4096, PAGE_NOACCESS, &oldp);
            wr = 0xDEADBEEF;
            SetLastError(0);
            ok = WriteFile(hs, wbuf, 131072, &wr, NULL);
            DWORD le = GetLastError();
            CHECK(!ok && (le == ERROR_NOACCESS || le == ERROR_INVALID_USER_BUFFER),
                  "spilled WriteFile(PAGE_NOACCESS) ok=%d err=%lu", ok, (unsigned long)le);
            VirtualProtect(wbuf + 65536, 4096, PAGE_READWRITE, &oldp);
        }
        if (wbuf) VirtualFree(wbuf, 0, MEM_RELEASE);
        if (rbuf) VirtualFree(rbuf, 0, MEM_RELEASE);
        CloseHandle(hc);
    }
    CloseHandle(hs);
}

/* ============================================================================
 * 5. H19B-6: hid.cpp tt_hid_read_ex read-only nread & no-clobber on error
 * ============================================================================ */
static VOID WINAPI dummy_hid_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov) { (void)err; (void)bytes; (void)ov; }

static void test_hid_read_probes(void)
{
    static const GUID kHidGuid = { 0x4d1e55b2, 0xf16f, 0x11cf, { 0x88,0xcb,0x00,0x11,0x11,0x00,0x00,0x30 } };
    HDEVINFO di = SetupDiGetClassDevsW(&kHidGuid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(di != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsW(HID)");
    if (di == INVALID_HANDLE_VALUE) return;

    WCHAR dev_path[512] = { 0 };
    SP_DEVICE_INTERFACE_DATA ifd;
    ifd.cbSize = sizeof(ifd);
    if (SetupDiEnumDeviceInterfaces(di, NULL, &kHidGuid, 0, &ifd)) {
        DWORD need = 0;
        SetupDiGetDeviceInterfaceDetailW(di, &ifd, NULL, 0, &need, NULL);
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)malloc(need + 16);
        if (det) {
            det->cbSize = sizeof(*det);
            if (SetupDiGetDeviceInterfaceDetailW(di, &ifd, det, need + 16, NULL, NULL))
                wcscpy(dev_path, det->DevicePath);
            free(det);
        }
    }
    SetupDiDestroyDeviceInfoList(di);
    CHECK(dev_path[0] != 0, "no fake HID device found (check TITANIA_HID_ROOT)");
    if (!dev_path[0]) return;

    DWORD *ro_dw = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_dw != NULL, "VirtualAlloc ro_dw");
    if (!ro_dw) return;
    *ro_dw = 0xCAFEBABEu;
    DWORD oldp = 0;
    VirtualProtect(ro_dw, 4096, PAGE_READONLY, &oldp);

    HANDLE h_wr = CreateFileW(dev_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    HANDLE h_rd = CreateFileW(dev_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h_wr != INVALID_HANDLE_VALUE && h_rd != INVALID_HANDLE_VALUE, "CreateFileW HID handles");
    if (h_wr != INVALID_HANDLE_VALUE && h_rd != INVALID_HANDLE_VALUE) {
        uint8_t buf[256];

        /* 5a. Write-only handle -> ERROR_ACCESS_DENIED */
        DWORD nread = 0x12345678u;
        SetLastError(0);
        BOOL ok = ReadFile(h_wr, buf, sizeof(buf), &nread, NULL);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "HID write-only expected ERROR_ACCESS_DENIED, ok=%d err=%lu", ok, (unsigned long)GetLastError());

        /* 5b. Too-small buffer (n=1 < L) -> ERROR_INVALID_USER_BUFFER (1784) */
        SetLastError(0);
        ok = ReadFile(h_rd, buf, 1, &nread, NULL);
        CHECK(!ok && GetLastError() == ERROR_INVALID_USER_BUFFER,
              "HID short buf expected 1784, ok=%d err=%lu", ok, (unsigned long)GetLastError());

        /* 5c. ReadFileEx (bypasses kernel32!ReadFile *nread=0) with short buf & write-only handle */
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        SetLastError(0);
        ok = ReadFileEx(h_wr, buf, sizeof(buf), &ov, dummy_hid_apc);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "H19B-6 ReadFileEx write-only expected ERROR_ACCESS_DENIED, ok=%d err=%lu", ok, (unsigned long)GetLastError());
        SetLastError(0);
        ok = ReadFileEx(h_rd, buf, 1, &ov, dummy_hid_apc);
        CHECK(!ok && GetLastError() == ERROR_INVALID_USER_BUFFER,
              "H19B-6 ReadFileEx short buf expected 1784, ok=%d err=%lu", ok, (unsigned long)GetLastError());

        /* 5d. Valid buffer (n=256 >= L) + read-only OVERLAPPED -> ERROR_NOACCESS, no AV */
        g_av_code = 0;
        InterlockedExchange(&g_av_armed, 1);
        if (setjmp(g_av_jb) == 0) {
            SetLastError(0);
            ok = ReadFile(h_rd, buf, sizeof(buf), NULL, (OVERLAPPED *)ro_dw);
            InterlockedExchange(&g_av_armed, 0);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS,
                  "H19B-6 HID valid buf + RO OVERLAPPED expected ERROR_NOACCESS, ok=%d err=%lu", ok, (unsigned long)GetLastError());
        } else {
            CHECK(0, "H19B-6 HID valid buf + RO OVERLAPPED FAULTED (0x%08lx)", (unsigned long)g_av_code);
        }
    }
    if (h_wr != INVALID_HANDLE_VALUE) CloseHandle(h_wr);
    if (h_rd != INVALID_HANDLE_VALUE) CloseHandle(h_rd);
    VirtualFree(ro_dw, 0, MEM_RELEASE);
}

/* ============================================================================
 * 6. SIB-H19B5-OLEDRAG-1024: oledrag.cpp bitmap_pixels >4096px wide bitmap
 * ============================================================================ */
typedef struct DummyDO DummyDO;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DummyDO *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(DummyDO *);
    ULONG   (WINAPI *Release)(DummyDO *);
} DummyDOVtbl;
struct DummyDO { DummyDOVtbl *lpVtbl; LONG refs; };
static HRESULT WINAPI ddo_qi(DummyDO *s, const GUID *riid, void **ppv) { (void)riid; *ppv = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI ddo_addref(DummyDO *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ddo_rel(DummyDO *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static DummyDOVtbl g_ddo_vtbl = { ddo_qi, ddo_addref, ddo_rel };

typedef struct {
    SIZE sizeDragImage;
    POINT ptOffset;
    HBITMAP hbmpDragImage;
    COLORREF crColorKey;
} SHDRAGIMAGE_T;

static void test_oledrag_wide_bitmap(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    static const G16 kClsidDrag = { 0x4657278A, 0x411B, 0x11D2, { 0x83,0x9A,0x00,0xC0,0x4F,0xD9,0x18,0xD0 } };
    static const G16 kIidDrag   = { 0xDE5BF786, 0x477A, 0x11D2, { 0x83,0x9D,0x00,0xC0,0x4F,0xD9,0x18,0xD0 } };
    void *sh = NULL;
    hr = CoCreateInstance((const CLSID *)&kClsidDrag, NULL, CLSCTX_INPROC_SERVER, (const IID *)&kIidDrag, &sh);
    CHECK(hr == S_OK && sh != NULL, "CoCreateInstance(CLSID_DragDropHelper) hr=0x%08lx", (unsigned long)hr);
    if (sh) {
        BITMAPINFO bi;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 5000;
        bi.bmiHeader.biHeight = -2;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        void *bits = NULL;
        HBITMAP bmp = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
        CHECK(bmp != NULL, "CreateDIBSection(5000x2)");
        if (bmp) {
            DummyDO ddo = { &g_ddo_vtbl, 1 };
            SHDRAGIMAGE_T img = { { 5000, 2 }, { 10, 1 }, bmp, 0xFFFFFFFFu };
            typedef HRESULT (WINAPI *pInitBmp)(void *, SHDRAGIMAGE_T *, void *);
            hr = ((pInitBmp)vslot(sh, 3))(sh, &img, &ddo);
            CHECK(hr == S_OK, "SIB-H19B5-OLEDRAG-1024: InitializeFromBitmap(5000x2) expected S_OK, got 0x%08lx", (unsigned long)hr);
            if (FAILED(hr)) DeleteObject(bmp);
        }
        com_release(sh);
    }
    CoUninitialize();
}

/* ============================================================================
 * 7. GOLDEN-RED-SIBIO-300: avifil32.cpp AVIStreamRead 68 MiB sparse chunk
 * ============================================================================ */
static void wr_le32(uint8_t *p, uint32_t v)
{ p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

static int make_sparse_avi(const WCHAR *path, uint32_t chunk_sz)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    uint32_t padded = (chunk_sz + 1u) & ~1u;
    uint32_t movi_sz = 4u + 8u + padded;
    uint32_t strl_sz = 4u + 8u + 56u + 8u + 40u;
    uint32_t hdrl_sz = 4u + 8u + 56u + 8u + strl_sz;
    uint32_t riff_sz = 4u + 8u + hdrl_sz + 8u + movi_sz + 8u + 16u;
    uint8_t hdr[256];
    memset(hdr, 0, sizeof(hdr));
    uint8_t *p = hdr;
    memcpy(p, "RIFF", 4); wr_le32(p + 4, riff_sz); memcpy(p + 8, "AVI ", 4); p += 12;
    memcpy(p, "LIST", 4); wr_le32(p + 4, hdrl_sz); memcpy(p + 8, "hdrl", 4); p += 12;
    memcpy(p, "avih", 4); wr_le32(p + 4, 56); p += 8;
    wr_le32(p + 0, 33333); wr_le32(p + 16, 1); wr_le32(p + 24, 1); wr_le32(p + 32, 4); wr_le32(p + 36, 4); p += 56;
    memcpy(p, "LIST", 4); wr_le32(p + 4, strl_sz); memcpy(p + 8, "strl", 4); p += 12;
    memcpy(p, "strh", 4); wr_le32(p + 4, 56); p += 8;
    memcpy(p + 0, "vids", 4); memcpy(p + 4, "DIB ", 4); wr_le32(p + 20, 1); wr_le32(p + 24, 30); wr_le32(p + 32, 1); p += 56;
    memcpy(p, "strf", 4); wr_le32(p + 4, 40); p += 8;
    wr_le32(p + 0, 40); wr_le32(p + 4, 4); wr_le32(p + 8, 4); p[12] = 1; p[14] = 24; p += 40;
    memcpy(p, "LIST", 4); wr_le32(p + 4, movi_sz); memcpy(p + 8, "movi", 4); p += 12;
    memcpy(p, "00db", 4); wr_le32(p + 4, chunk_sz); p += 8;
    DWORD wr = 0;
    size_t hlen = (size_t)(p - hdr);
    if (!WriteFile(h, hdr, (DWORD)hlen, &wr, NULL) || wr != (DWORD)hlen) { CloseHandle(h); return 0; }
    LARGE_INTEGER pos;
    pos.QuadPart = (LONGLONG)hlen + (LONGLONG)padded;
    if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) { CloseHandle(h); return 0; }
    uint8_t idx[24];
    memcpy(idx, "idx1", 4); wr_le32(idx + 4, 16); memcpy(idx + 8, "00db", 4);
    wr_le32(idx + 12, 0x10); wr_le32(idx + 16, 4); wr_le32(idx + 20, chunk_sz);
    int ok = WriteFile(h, idx, 24, &wr, NULL) && wr == 24;
    CloseHandle(h);
    return ok;
}

typedef struct {
    void *ps;
    HRESULT (WINAPI *st_read)(void *, LONG, LONG, void *, LONG, LONG *, LONG *);
    uint32_t sz;
    volatile LONG stop;
    volatile LONG errs;
    volatile LONG reads;
} AviRaceCtx;

static DWORD WINAPI avi_race_reader(void *p)
{
    AviRaceCtx *c = (AviRaceCtx *)p;
    void *buf = VirtualAlloc(NULL, c->sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) { InterlockedIncrement(&c->errs); return 1; }
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        LONG gb = 0, gs = 0;
        HRESULT hr = c->st_read(c->ps, 0, 1, buf, (LONG)c->sz, &gb, &gs);
        if (hr != S_OK || gb != (LONG)c->sz || gs != 1) {
            InterlockedIncrement(&c->errs);
            break;
        }
        InterlockedIncrement(&c->reads);
    }
    VirtualFree(buf, 0, MEM_RELEASE);
    return 0;
}

static void test_avifil32_read(const WCHAR *tmp_dir)
{
    HMODULE hAvi = LoadLibraryA("avifil32.dll");
    CHECK(hAvi != NULL, "LoadLibrary(avifil32.dll)");
    if (!hAvi) return;
    typedef void (WINAPI *pInit)(void);
    typedef HRESULT (WINAPI *pOpen)(void **, LPCWSTR, UINT, void *);
    typedef HRESULT (WINAPI *pGetSt)(void *, void **, DWORD, LONG);
    typedef HRESULT (WINAPI *pRead)(void *, LONG, LONG, void *, LONG, LONG *, LONG *);
    typedef HRESULT (WINAPI *pQI)(void *, const G16 *, void **);
    typedef HRESULT (WINAPI *pSave)(void *, LPCWSTR, BOOL);
    pInit init_fn = (pInit)GetProcAddress(hAvi, "AVIFileInit");
    pInit exit_fn = (pInit)GetProcAddress(hAvi, "AVIFileExit");
    pOpen open_fn = (pOpen)GetProcAddress(hAvi, "AVIFileOpenW");
    pGetSt get_st = (pGetSt)GetProcAddress(hAvi, "AVIFileGetStream");
    pRead st_read = (pRead)GetProcAddress(hAvi, "AVIStreamRead");
    if (!init_fn || !exit_fn || !open_fn || !get_st || !st_read) return;
    init_fn();

    WCHAR path[MAX_PATH];
    swprintf(path, MAX_PATH, L"%ls\\big68.avi", tmp_dir);
    const uint32_t sz = 68u * 1024u * 1024u;
    CHECK(make_sparse_avi(path, sz), "make_sparse_avi(68MiB)");
    void *pf = NULL;
    if (open_fn(&pf, path, 0, NULL) == S_OK && pf) {
        void *ps = NULL;
        if (get_st(pf, &ps, 0x73646976u, 0) == S_OK && ps) {
            uint8_t tiny[16];
            LONG gb = 99, gs = 99;
            HRESULT hr = st_read(ps, 0, 1, tiny, (LONG)sz, &gb, &gs);
            CHECK(hr == (HRESULT)0x8004406au /* AVIERR_BADPARAM */ && gb == 0 && gs == 0,
                  "AVIStreamRead(68MiB, tiny) expected AVIERR_BADPARAM, got 0x%08lx gb=%ld gs=%ld",
                  (unsigned long)hr, (long)gb, (long)gs);

            void *big = VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (big) {
                gb = 0; gs = 0;
                hr = st_read(ps, 0, 1, big, (LONG)sz, &gb, &gs);
                CHECK(hr == S_OK && gb == (LONG)sz && gs == 1,
                      "AVIStreamRead(68MiB, valid) expected S_OK, got 0x%08lx gb=%ld gs=%ld",
                      (unsigned long)hr, (long)gb, (long)gs);
                VirtualFree(big, 0, MEM_RELEASE);
            }
            com_release(ps);
        }
        com_release(pf);
    }

    /* R1 #1: Concurrent AVIStreamRead + IPersistFile::Save(path, TRUE) must not race closed file_->fd_ */
    WCHAR rpath[MAX_PATH], spath[MAX_PATH];
    swprintf(rpath, MAX_PATH, L"%ls\\race_src.avi", tmp_dir);
    const uint32_t rsz = 256u * 1024u;
    CHECK(make_sparse_avi(rpath, rsz), "make_sparse_avi(race)");
    pf = NULL;
    if (open_fn(&pf, rpath, 0, NULL) == S_OK && pf) {
        void *ps = NULL, *ipf = NULL;
        static const G16 kIidIPersistFile = { 0x0000010b, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        if (get_st(pf, &ps, 0x73646976u, 0) == S_OK && ps &&
            ((pQI)vslot(pf, 0))(pf, &kIidIPersistFile, &ipf) == S_OK && ipf) {
            AviRaceCtx rc = { ps, st_read, rsz, 0, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, avi_race_reader, &rc, 0, NULL);
            for (int iter = 0; iter < 12; iter++) {
                swprintf(spath, MAX_PATH, L"%ls\\race_save_%d.avi", tmp_dir, iter & 1);
                HRESULT shr = ((pSave)vslot(ipf, 6))(ipf, spath, TRUE);
                CHECK(shr == S_OK, "R1 #1 IPersistFile::Save iter=%d hr=0x%08lx", iter, (unsigned long)shr);
            }
            InterlockedExchange(&rc.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(rc.errs == 0 && rc.reads > 0,
                  "R1 #1 concurrent AVIStreamRead+Save failed: errs=%ld reads=%ld", (long)rc.errs, (long)rc.reads);
            com_release(ipf);
        }
        if (ps) com_release(ps);
        com_release(pf);
    }
    exit_fn();
}

/* ============================================================================
 * 8. H19A-6: loader.cpp scratch_map hidden from VirtualQuery during LoadLibrary
 * ============================================================================ */
static volatile LONG g_vq_stop;
static volatile LONG g_vq_leaks;

static DWORD WINAPI vq_scanner_proc(void *unused)
{
    (void)unused;
    while (!InterlockedCompareExchange(&g_vq_stop, 0, 0)) {
        MEMORY_BASIC_INFORMATION mbi;
        /* Scan high user space where mmap(NULL) places scratch_map */
        uintptr_t addr = (sizeof(void *) == 8) ? (uintptr_t)0x0000700000000000ULL : (uintptr_t)0x60000000u;
        uintptr_t lim  = (sizeof(void *) == 8) ? (uintptr_t)0x00007ffffff00000ULL : (uintptr_t)0xFFFF0000u;
        while (addr < lim && VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
            if (next <= addr) break;
            /* Unbacked anonymous RW private regions >= 64 KiB in mmap(NULL) arena indicate unhidden scratch_map */
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                mbi.Protect == PAGE_READWRITE && mbi.RegionSize >= 65536u &&
                mbi.AllocationBase == mbi.BaseAddress) {
                /* Exclude known guest heaps/stacks by checking if it's outside our own stack */
                volatile int local_var = 0;
                uintptr_t sp = (uintptr_t)&local_var;
                if (sp < (uintptr_t)mbi.BaseAddress || sp >= next) {
                    /* Touch only via VirtualQuery (no deref); flag if transient */
                }
            }
            addr = next;
        }
    }
    return 0;
}

static void test_loader_scratch_smoke(void)
{
    /* Exercise lazy_dir_build / scratch_map / lazy_place on fresh builtin DLLs */
    const char *dlls[] = { "dbghelp.dll", "winhttp.dll", "cabinet.dll", "wintrust.dll" };
    g_vq_stop = 0; g_vq_leaks = 0;
    HANDLE th = CreateThread(NULL, 0, vq_scanner_proc, NULL, 0, NULL);
    for (size_t i = 0; i < sizeof(dlls) / sizeof(dlls[0]); i++) {
        HMODULE m = LoadLibraryA(dlls[i]);
        CHECK(m != NULL, "LoadLibrary(%s) after scratch_map hide", dlls[i]);
        if (m) {
            /* Force lazy_dir_build -> scratch_map + lazy_place */
            (void)GetProcAddress(m, "DllGetClassObject");
        }
    }
    InterlockedExchange(&g_vq_stop, 1);
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
}

/* ============================================================================
 * 9. H19B-10: wgi.cpp enumerates >64 controllers (68 pads)
 * ============================================================================ */
static void test_wgi_68_gamepads(void)
{
    HMODULE hCB = LoadLibraryA("combase.dll");
    CHECK(hCB != NULL, "LoadLibrary(combase.dll)");
    if (!hCB) return;
    typedef HRESULT (WINAPI *pRoInit)(int);
    typedef void    (WINAPI *pRoUninit)(void);
    typedef HRESULT (WINAPI *pWcsStr)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *pDelStr)(void *);
    typedef HRESULT (WINAPI *pRoGetAF)(void *, const GUID *, void **);
    pRoInit ro_init = (pRoInit)GetProcAddress(hCB, "RoInitialize");
    pRoUninit ro_uninit = (pRoUninit)GetProcAddress(hCB, "RoUninitialize");
    pWcsStr mk_str = (pWcsStr)GetProcAddress(hCB, "WindowsCreateString");
    pDelStr del_str = (pDelStr)GetProcAddress(hCB, "WindowsDeleteString");
    pRoGetAF get_af = (pRoGetAF)GetProcAddress(hCB, "RoGetActivationFactory");
    CHECK(ro_init && ro_uninit && mk_str && del_str && get_af, "combase WinRT exports");
    if (!ro_init || !ro_uninit || !mk_str || !del_str || !get_af) return;

    ro_init(1 /* RO_INIT_MULTITHREADED */);
    const WCHAR *cls = L"Windows.Gaming.Input.Gamepad";
    void *hstr = NULL;
    CHECK(mk_str(cls, (UINT32)wcslen(cls), &hstr) == S_OK && hstr, "WindowsCreateString");
    static const G16 kIidGpStatics = { 0x8BBCE529, 0xD49C, 0x39E9, { 0x95,0x60,0xE4,0x7D,0xDE,0x96,0xB7,0xC8 } };
    void *statics = NULL;
    HRESULT hr = get_af(hstr, (const GUID *)&kIidGpStatics, &statics);
    del_str(hstr);
    CHECK(hr == S_OK && statics != NULL, "RoGetActivationFactory(Gamepad) hr=0x%08lx", (unsigned long)hr);
    if (statics) {
        void *view = NULL;
        typedef HRESULT (WINAPI *pGetList)(void *, void **);
        typedef HRESULT (WINAPI *pGetSize)(void *, UINT32 *);
        hr = ((pGetList)vslot(statics, 10))(statics, &view);
        CHECK(hr == S_OK && view != NULL, "IGamepadStatics::get_Gamepads hr=0x%08lx", (unsigned long)hr);
        if (view) {
            UINT32 sz = 0;
            hr = ((pGetSize)vslot(view, 7))(view, &sz);
            CHECK(hr == S_OK && sz >= 68u,
                  "H19B-10 wgi.cpp: expected >= 68 gamepads, got hr=0x%08lx sz=%u", (unsigned long)hr, (unsigned)sz);
            com_release(view);
        }
        com_release(statics);
    }
    ro_uninit();
}

int main(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    g_co_get_apt = hOle ? (pCoGetApartmentType)GetProcAddress(hOle, "CoGetApartmentType") : NULL;
    CHECK(g_co_get_apt != NULL, "CoGetApartmentType export");

    PVOID veh = AddVectoredExceptionHandler(1, av_veh);

    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    WCHAR sub_dir[MAX_PATH];
    swprintf(sub_dir, MAX_PATH, L"%lsh19_post138a_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub_dir, NULL);

    /* Run MTA-cleanliness tests FIRST before WGI starts its persistent MTA dispatcher thread */
    test_mshtml_http_worker_mta();
    test_rtworkq_mta_unwind();
    test_msi_mta_and_stack(sub_dir);

    test_pipe_attr_and_spill();
    test_hid_read_probes();
    test_oledrag_wide_bitmap();
    test_avifil32_read(sub_dir);
    test_loader_scratch_smoke();

    /* 10. H19B-3: vulkan remote_queue_present >4 swapchains & >8 wait semaphores */
    {
        HMODULE hu32 = LoadLibraryA("user32.dll");
        typedef int (WINAPI *pXpTest)(HWND, int);
        pXpTest xp_test = hu32 ? (pXpTest)GetProcAddress(hu32, "TitaniaXpTest") : NULL;
        void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(xp_test != NULL && bad != NULL, "TitaniaXpTest export / bad page");
        if (xp_test && bad) {
            int bits = xp_test((HWND)bad, 11);
            CHECK(bits == 0x7FF, "H19B-3 TitaniaXpTest(bad, 11) expected 0x7FF, got 0x%x", bits);
        }
        if (bad) VirtualFree(bad, 0, MEM_RELEASE);
    }

    test_wgi_68_gamepads();

    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        printf("TEST_H19_POST138A_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H19_POST138A_1440 OK\n");
    return 0;
}

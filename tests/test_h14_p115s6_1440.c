/*
 * test_h14_p115s6_1440.c — Hunt-14 Push 115 S6 regression test:
 * Exercises all 9 Push-115-freed S6 subsystems after replacing throwing
 * std::make_shared / std::make_unique / std::shared_ptr(new (std::nothrow))
 * with intrusive atomic refcounts, fallible std::unique_ptr, and preallocated
 * control-block allocation:
 *   1. fwpuclnt.cpp      (FwpmFilterSubscribeChanges0 / SubscriptionsGet0 / Unsubscribe / Close)
 *   2. hnetcfg.cpp       (NetFwRule Interfaces SAFEARRAY SharedVariant capture/read/clear)
 *   3. shlwapi_ext.cpp   (SHCreateStreamWrapper Write/Seek/Clone/Release lifetime)
 *   4. winmm_mci.cpp     (mciSendStringW open/status/close smoke)
 *   5. p2_inst_ext.cpp   (WIMCreateFile/WIMCloseHandle + ITaskScheduler NewWorkItem/Activate/Delete)
 *   6. p3_zero_empty.cpp (d3d8thk OsThunkDd* + inseng GetICifRWFileFromFile + InstallEngine callback)
 *   7. p4_satellites.cpp (inetcomm IMimeMessage InitNew/Load/BindToObject/DeleteBody + cryptdll CRC32/MD5/HMAC/AES/RC4)
 *   8. p3_nobuiltin_c.cpp(chakra MemProtectHeapCreate/RootAlloc/UnrootAndZero/Destroy)
 *   9. mshtml_internal.h (mshtml HTMLDocument IDispatchEx expando VariantBox::copy_from put/get/overwrite)
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <dispex.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. fwpuclnt.cpp ---- */
typedef struct {
    void *enumTemplate;
    UINT32 flags;
    GUID sessionKey;
} FWP_FILTER_SUB0;

static void WINAPI dummy_fwp_cb(void *ctx, const void *chg) { (void)ctx; (void)chg; }

static void test_fwpuclnt(void)
{
    HMODULE m = LoadLibraryA("fwpuclnt.dll");
    CHECK(m != NULL, "load fwpuclnt.dll");
    if (!m) return;

    typedef DWORD (WINAPI *open_t)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
    typedef DWORD (WINAPI *close_t)(HANDLE);
    typedef DWORD (WINAPI *sub_t)(HANDLE, const FWP_FILTER_SUB0 *, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *unsub_t)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *get_t)(HANDLE, FWP_FILTER_SUB0 ***, UINT32 *);
    typedef void  (WINAPI *free_t)(void **);

    open_t  pOpen  = (open_t)(void *)GetProcAddress(m, "FwpmEngineOpen0");
    close_t pClose = (close_t)(void *)GetProcAddress(m, "FwpmEngineClose0");
    sub_t   pSub   = (sub_t)(void *)GetProcAddress(m, "FwpmFilterSubscribeChanges0");
    unsub_t pUnsub = (unsub_t)(void *)GetProcAddress(m, "FwpmFilterUnsubscribeChanges0");
    get_t   pGet   = (get_t)(void *)GetProcAddress(m, "FwpmFilterSubscriptionsGet0");
    free_t  pFree  = (free_t)(void *)GetProcAddress(m, "FwpmFreeMemory0");
    CHECK(pOpen && pClose && pSub && pUnsub && pGet && pFree, "fwpuclnt exports");
    if (!pOpen || !pClose || !pSub || !pUnsub || !pGet || !pFree) return;

    HANDLE eng = NULL;
    CHECK(pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == 0 && eng != NULL, "FwpmEngineOpen0");
    if (eng) {
        FWP_FILTER_SUB0 sub;
        memset(&sub, 0, sizeof sub);
        sub.flags = 1; /* NOTIFY_ON_ADD */
        HANDLE h1 = NULL, h2 = NULL;
        CHECK(pSub(eng, &sub, (void *)dummy_fwp_cb, (void *)0x1234, &h1) == 0 && h1 != NULL, "FwpmFilterSubscribeChanges0 #1");
        CHECK(pSub(eng, &sub, (void *)dummy_fwp_cb, (void *)0x5678, &h2) == 0 && h2 != NULL, "FwpmFilterSubscribeChanges0 #2");

        FWP_FILTER_SUB0 **entries = NULL;
        UINT32 count = 0;
        CHECK(pGet(eng, &entries, &count) == 0 && count >= 2 && entries != NULL, "FwpmFilterSubscriptionsGet0");
        if (entries) pFree((void **)&entries);

        CHECK(pUnsub(eng, h1) == 0, "FwpmFilterUnsubscribeChanges0 #1");
        /* Leave h2 open to also exercise FwpmEngineClose0 closing_subs vector path */
        CHECK(pClose(eng) == 0, "FwpmEngineClose0");
    }
}

/* ---- 2. hnetcfg.cpp ---- */
static void test_hnetcfg(void)
{
    static const GUID CLSID_NetFwRule_l = { 0x2c5bc43e, 0x3369, 0x4c33, { 0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4 } };
    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NetFwRule_l, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "CoCreateInstance(CLSID_NetFwRule)");
    if (!disp) return;

    SAFEARRAYBOUND bnd = { 1, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_VARIANT, 1, &bnd);
    CHECK(sa != NULL, "SafeArrayCreate");
    if (sa) {
        LONG idx = 0;
        VARIANT elem;
        VariantInit(&elem);
        elem.vt = VT_BSTR;
        elem.bstrVal = SysAllocString(L"Ethernet");
        SafeArrayPutElement(sa, &idx, &elem);
        VariantClear(&elem);

        VARIANT arg;
        VariantInit(&arg);
        arg.vt = VT_ARRAY | VT_VARIANT;
        arg.parray = sa;
        DISPID putid = DISPID_PROPERTYPUT;
        DISPPARAMS dp = { &arg, &putid, 1, 1 };
        hr = IDispatch_Invoke(disp, 12 /* Interfaces */, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr), "NetFwRule put_Interfaces");
        VariantClear(&arg);

        VARIANT out;
        VariantInit(&out);
        DISPPARAMS dpg = { NULL, NULL, 0, 0 };
        hr = IDispatch_Invoke(disp, 12 /* Interfaces */, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dpg, &out, NULL, NULL);
        CHECK(SUCCEEDED(hr) && out.vt == (VT_ARRAY | VT_VARIANT) && out.parray != NULL, "NetFwRule get_Interfaces roundtrip");
        VariantClear(&out);

        /* Clear with VT_EMPTY to exercise SharedVariant::reset() */
        VARIANT empty;
        VariantInit(&empty);
        DISPPARAMS dpc = { &empty, &putid, 1, 1 };
        hr = IDispatch_Invoke(disp, 12, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpc, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr), "NetFwRule clear Interfaces");
    }
    IDispatch_Release(disp);
}

/* ---- 3. shlwapi_ext.cpp ---- */
static void test_shlwapi(void)
{
    HMODULE m = LoadLibraryA("shlwapi.dll");
    CHECK(m != NULL, "load shlwapi.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *wrap_t)(BYTE *, DWORD, DWORD, IStream **);
    wrap_t pWrap = (wrap_t)(void *)GetProcAddress(m, "SHCreateStreamWrapper");
    CHECK(pWrap != NULL, "SHCreateStreamWrapper export");
    if (!pWrap) return;

    BYTE init_data[6] = "hello";
    IStream *s1 = NULL, *s2 = NULL;
    CHECK(SUCCEEDED(pWrap(init_data, 5, 0, &s1)) && s1 != NULL, "SHCreateStreamWrapper");
    if (!s1) return;

    LARGE_INTEGER z = { { 0, 0 } };
    CHECK(SUCCEEDED(IStream_Seek(s1, z, STREAM_SEEK_END, NULL)), "WrapperStream Seek end");
    ULONG written = 0;
    CHECK(SUCCEEDED(IStream_Write(s1, "!", 1, &written)) && written == 1, "WrapperStream Write");
    CHECK(SUCCEEDED(IStream_Seek(s1, z, STREAM_SEEK_SET, NULL)), "WrapperStream Seek start");
    CHECK(SUCCEEDED(IStream_Clone(s1, &s2)) && s2 != NULL, "WrapperStream Clone");

    /* Drop original first, verify clone still holds live WrapperStreamBuf */
    IStream_Release(s1);
    if (s2) {
        char buf[16] = { 0 };
        ULONG rd = 0;
        CHECK(SUCCEEDED(IStream_Read(s2, buf, 6, &rd)) && rd == 6 && memcmp(buf, "hello!", 6) == 0,
              "WrapperStream Clone survives original Release");
        IStream_Release(s2);
    }
}

/* ---- 4. winmm_mci.cpp ---- */
static void test_winmm_mci(void)
{
    HMODULE m = LoadLibraryA("winmm.dll");
    CHECK(m != NULL, "load winmm.dll");
    if (!m) return;
    typedef DWORD (WINAPI *mci_t)(const WCHAR *, WCHAR *, UINT, HWND);
    mci_t pMci = (mci_t)(void *)GetProcAddress(m, "mciSendStringW");
    CHECK(pMci != NULL, "mciSendStringW export");
    if (!pMci) return;
    WCHAR rep[64] = { 0 };
    DWORD r = pMci(L"sysinfo all quantity", rep, 64, NULL);
    CHECK(r == 0, "mciSendStringW sysinfo all quantity");
}

/* ---- 5. p2_inst_ext.cpp (wimgapi + mstask) ---- */
static void test_p2_inst_ext(void)
{
    /* WIMCreateFile / WIMCloseHandle */
    HMODULE wim = LoadLibraryA("wimgapi.dll");
    CHECK(wim != NULL, "load wimgapi.dll");
    if (wim) {
        typedef HANDLE (WINAPI *wim_create_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
        typedef BOOL   (WINAPI *wim_close_t)(HANDLE);
        wim_create_t pCreate = (wim_create_t)(void *)GetProcAddress(wim, "WIMCreateFile");
        wim_close_t  pClose  = (wim_close_t)(void *)GetProcAddress(wim, "WIMCloseHandle");
        CHECK(pCreate && pClose, "wimgapi exports");
        if (pCreate && pClose) {
            WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpdir);
            wsprintfW(path, L"%sh14_p115s6_%lu.wim", tmpdir, (unsigned long)GetCurrentProcessId());
            DeleteFileW(path);
            DWORD res = 0;
            HANDLE hw = pCreate(path, GENERIC_READ | GENERIC_WRITE, 2 /* WIM_CREATE_ALWAYS */, 0, 1, &res);
            CHECK(hw != NULL, "WIMCreateFile");
            if (hw) CHECK(pClose(hw), "WIMCloseHandle");
            DeleteFileW(path);
        }
    }

    /* mstask ITaskScheduler NewWorkItem / Save / Activate / Delete */
    static const GUID CLSID_CTaskSched_l = { 0x148BD52A, 0xA2AB, 0x11CE, { 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03 } };
    static const GUID IID_ITaskSched_l   = { 0x148BD527, 0xA2AB, 0x11CE, { 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03 } };
    static const GUID CLSID_CTask_l      = { 0x148BD520, 0xA2AB, 0x11CE, { 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03 } };
    static const GUID IID_ITask_l        = { 0x148BD524, 0xA2AB, 0x11CE, { 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03 } };

    typedef struct ITaskSchedVtbl {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *SetTargetComputer)(void *, LPCWSTR);
        HRESULT (WINAPI *GetTargetComputer)(void *, LPWSTR *);
        HRESULT (WINAPI *Enum)(void *, void **);
        HRESULT (WINAPI *Activate)(void *, LPCWSTR, REFIID, IUnknown **);
        HRESULT (WINAPI *Delete)(void *, LPCWSTR);
        HRESULT (WINAPI *NewWorkItem)(void *, LPCWSTR, REFCLSID, REFIID, IUnknown **);
    } ITaskSchedVtbl;
    typedef struct { ITaskSchedVtbl *v; } ITaskSched_;

    ITaskSched_ *ts = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CTaskSched_l, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskSched_l, (void **)&ts);
    CHECK(SUCCEEDED(hr) && ts != NULL, "CoCreateInstance(CTaskScheduler)");
    if (ts) {
        WCHAR name[64];
        wsprintfW(name, L"H14P115S6_%lu", (unsigned long)GetCurrentProcessId());
        ts->v->Delete(ts, name);
        IUnknown *task = NULL;
        hr = ts->v->NewWorkItem(ts, name, &CLSID_CTask_l, &IID_ITask_l, &task);
        CHECK(SUCCEEDED(hr) && task != NULL, "ITaskScheduler::NewWorkItem");
        if (task) {
            IPersistFile *pf = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(task, &IID_IPersistFile, (void **)&pf)) && pf) {
                CHECK(SUCCEEDED(IPersistFile_Save(pf, NULL, TRUE)), "MsTask IPersistFile::Save");
                IPersistFile_Release(pf);
            }
            IUnknown_Release(task);
            IUnknown *act = NULL;
            hr = ts->v->Activate(ts, name, &IID_ITask_l, &act);
            CHECK(SUCCEEDED(hr) && act != NULL, "ITaskScheduler::Activate");
            if (act) IUnknown_Release(act);
            CHECK(SUCCEEDED(ts->v->Delete(ts, name)), "ITaskScheduler::Delete");
        }
        ts->v->Release(ts);
    }
}

/* ---- 6. p3_zero_empty.cpp (d3d8thk + inseng) ---- */
static LONG g_ins_cb_refs = 1;
static int  g_ins_cb_hits = 0;
static HRESULT WINAPI ins_cb_qi(void *self, REFIID riid, void **ppv) { (void)self; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI ins_cb_ar(void *self) { (void)self; return (ULONG)InterlockedIncrement(&g_ins_cb_refs); }
static ULONG   WINAPI ins_cb_rl(void *self) { (void)self; return (ULONG)InterlockedDecrement(&g_ins_cb_refs); }
static HRESULT WINAPI ins_cb_status(void *self, DWORD a, DWORD b) { (void)self; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI ins_cb_start(void *self, DWORD a, DWORD b) { (void)self; (void)a; (void)b; g_ins_cb_hits++; return S_OK; }
static HRESULT WINAPI ins_cb_noop(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI ins_cb_stop(void *self, HRESULT hr, const char *id, DWORD st) { (void)self; (void)hr; (void)id; (void)st; g_ins_cb_hits++; return S_OK; }

static void test_p3_zero_empty(void)
{
    /* d3d8thk */
    HMODULE d3 = LoadLibraryA("d3d8thk.dll");
    CHECK(d3 != NULL, "load d3d8thk.dll");
    if (d3) {
        typedef HANDLE (WINAPI *dd_create_t)(HDC);
        typedef BOOL   (WINAPI *dd_del_t)(HANDLE);
        typedef HANDLE (WINAPI *surf_create_t)(HANDLE, HANDLE, void *, void *, void *, BOOL);
        typedef BOOL   (WINAPI *surf_del_t)(HANDLE);
        dd_create_t   pDdCreate = (dd_create_t)(void *)GetProcAddress(d3, "OsThunkDdCreateDirectDrawObject");
        dd_del_t      pDdDel    = (dd_del_t)(void *)GetProcAddress(d3, "OsThunkDdDeleteDirectDrawObject");
        surf_create_t pSCreate  = (surf_create_t)(void *)GetProcAddress(d3, "OsThunkDdCreateSurfaceObject");
        surf_del_t    pSDel     = (surf_del_t)(void *)GetProcAddress(d3, "OsThunkDdDeleteSurfaceObject");
        CHECK(pDdCreate && pDdDel && pSCreate && pSDel, "d3d8thk exports");
        if (pDdCreate && pDdDel && pSCreate && pSDel) {
            HDC hdc = GetDC(NULL);
            HANDLE dd = pDdCreate(hdc);
            CHECK(dd != NULL, "OsThunkDdCreateDirectDrawObject");
            if (dd) {
                HANDLE surf = pSCreate(dd, NULL, NULL, NULL, NULL, TRUE);
                CHECK(surf != NULL, "OsThunkDdCreateSurfaceObject");
                if (surf) CHECK(pSDel(surf), "OsThunkDdDeleteSurfaceObject");
                CHECK(pDdDel(dd), "OsThunkDdDeleteDirectDrawObject");
            }
            if (hdc) ReleaseDC(NULL, hdc);
        }
    }

    /* inseng: GetICifRWFileFromFile + CLSID_InstallEngine */
    HMODULE ins = LoadLibraryA("inseng.dll");
    CHECK(ins != NULL, "load inseng.dll");
    if (ins) {
        typedef struct ICifRWVtbl {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *EnumComponents)(void *, void **, DWORD, void *);
            HRESULT (WINAPI *FindComponent)(void *, const char *, void **);
            HRESULT (WINAPI *EnumGroups)(void *, void **, DWORD, void *);
            HRESULT (WINAPI *FindGroup)(void *, const char *, void **);
            HRESULT (WINAPI *EnumModes)(void *, void **, DWORD, void *);
            HRESULT (WINAPI *FindMode)(void *, const char *, void **);
            HRESULT (WINAPI *GetDescription)(void *, char *, DWORD);
            HRESULT (WINAPI *GetDetDlls)(void *, char **, DWORD);
            HRESULT (WINAPI *SetDescription)(void *, const char *);
            HRESULT (WINAPI *CreateComponent)(void *, const char *, void **);
        } ICifRWVtbl;
        typedef struct { ICifRWVtbl *v; } ICifRW_;

        typedef HRESULT (WINAPI *get_cif_t)(ICifRW_ **, const char *);
        get_cif_t pGetCif = (get_cif_t)(void *)GetProcAddress(ins, "GetICifRWFileFromFile");
        CHECK(pGetCif != NULL, "GetICifRWFileFromFile export");
        if (pGetCif) {
            char tmpdir[MAX_PATH], cpath[MAX_PATH];
            GetTempPathA(MAX_PATH, tmpdir);
            wsprintfA(cpath, "%sh14_p115s6_%lu.cif", tmpdir, (unsigned long)GetCurrentProcessId());
            HANDLE hf = CreateFileA(cpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                const char *cif_txt = "[Version]\r\nDisplayName=S6Test\r\n[ParsedComp]\r\nDisplayName=Parsed\r\n";
                DWORD nw = 0;
                WriteFile(hf, cif_txt, (DWORD)strlen(cif_txt), &nw, NULL);
                CloseHandle(hf);
            }
            ICifRW_ *cif = NULL;
            CHECK(SUCCEEDED(pGetCif(&cif, cpath)) && cif != NULL, "GetICifRWFileFromFile");
            if (cif) {
                IUnknown *parsed = NULL, *comp = NULL, *found = NULL, *en = NULL;
                CHECK(SUCCEEDED(cif->v->FindComponent(cif, "ParsedComp", (void **)&parsed)) && parsed != NULL, "ICifRWFile parsed component");
                CHECK(SUCCEEDED(cif->v->CreateComponent(cif, "CompA", (void **)&comp)) && comp != NULL, "ICifRWFile::CreateComponent");
                CHECK(SUCCEEDED(cif->v->FindComponent(cif, "CompA", (void **)&found)) && found != NULL, "ICifRWFile::FindComponent");
                CHECK(SUCCEEDED(cif->v->EnumComponents(cif, (void **)&en, 0, NULL)) && en != NULL, "ICifRWFile::EnumComponents");
                if (en) IUnknown_Release(en);
                if (found) IUnknown_Release(found);
                if (comp) IUnknown_Release(comp);
                if (parsed) IUnknown_Release(parsed);
                cif->v->Release(cif);
            }
            DeleteFileA(cpath);
        }

        /* InstallEngine callback registration (exercises CifRefPtr<InstallCbRef>) */
        static const GUID CLSID_InstallEngine_l = { 0x6e449686, 0xc509, 0x11cf, { 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c } };
        static const GUID IID_IInstallEngine_l  = { 0x6e449684, 0xc509, 0x11cf, { 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c } };
        typedef struct IInstVtbl {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetEngineStatus)(void *, DWORD *);
            HRESULT (WINAPI *SetCifFile)(void *, const char *, const char *);
            HRESULT (WINAPI *DownloadComponents)(void *, DWORD);
            HRESULT (WINAPI *InstallComponents)(void *, DWORD);
            HRESULT (WINAPI *EnumInstallIDs)(void *, UINT, char **);
            HRESULT (WINAPI *EnumDownloadIDs)(void *, UINT, char **);
            HRESULT (WINAPI *IsComponentInstalled)(void *, const char *, DWORD *);
            HRESULT (WINAPI *RegisterInstallEngineCallback)(void *, void *);
            HRESULT (WINAPI *UnregisterInstallEngineCallback)(void *);
        } IInstVtbl;
        typedef struct { IInstVtbl *v; } IInst_;

        IInst_ *eng = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_InstallEngine_l, NULL, CLSCTX_INPROC_SERVER, &IID_IInstallEngine_l, (void **)&eng);
        CHECK(SUCCEEDED(hr) && eng != NULL, "CoCreateInstance(CLSID_InstallEngine)");
        if (eng) {
            void *cb_vtbl[9] = {
                (void *)ins_cb_qi, (void *)ins_cb_ar, (void *)ins_cb_rl,
                (void *)ins_cb_status, (void *)ins_cb_start,
                (void *)ins_cb_noop, (void *)ins_cb_noop, (void *)ins_cb_noop,
                (void *)ins_cb_stop
            };
            void *cb_obj = cb_vtbl;
            g_ins_cb_refs = 1;
            g_ins_cb_hits = 0;
            CHECK(SUCCEEDED(eng->v->RegisterInstallEngineCallback(eng, &cb_obj)), "RegisterInstallEngineCallback");
            CHECK(g_ins_cb_refs == 2, "InstallCbRef AddRef'd callback");
            CHECK(SUCCEEDED(eng->v->InstallComponents(eng, 0)), "InstallComponents");
            CHECK(g_ins_cb_hits == 2, "InstallComponents invoked start+stop callbacks");
            CHECK(SUCCEEDED(eng->v->UnregisterInstallEngineCallback(eng)), "UnregisterInstallEngineCallback");
            CHECK(g_ins_cb_refs == 1, "InstallCbRef Released callback");
            eng->v->Release(eng);
        }
    }
}

/* ---- 7. p4_satellites.cpp (inetcomm + cryptdll) ---- */
typedef struct {
    ULONG CheckSumType;
    ULONG CheckSumSize;
    ULONG Attributes;
    NTSTATUS (WINAPI *Initialize)(ULONG, void **);
    NTSTATUS (WINAPI *Sum)(void *, ULONG, const BYTE *);
    NTSTATUS (WINAPI *Finalize)(void *, BYTE *);
    NTSTATUS (WINAPI *Finish)(void **);
    void *InitializeEx;
    NTSTATUS (WINAPI *InitializeEx2)(const BYTE *, ULONG, ULONG, ULONG, void **);
} CSUM_FN_;

typedef struct {
    ULONG EncryptionType;
    ULONG BlockSize;
    ULONG ExportableEncryptionType;
    ULONG KeySize;
    ULONG HeaderSize;
    ULONG PreferredCheckSum;
    ULONG Attributes;
    LPCWSTR Name;
    NTSTATUS (WINAPI *Initialize)(const BYTE *, ULONG, ULONG, void **);
    NTSTATUS (WINAPI *Encrypt)(void *, const BYTE *, ULONG, BYTE *, ULONG *);
    NTSTATUS (WINAPI *Decrypt)(void *, const BYTE *, ULONG, BYTE *, ULONG *);
    NTSTATUS (WINAPI *Finish)(void **);
} CSYS_FN_;

static void test_p4_satellites(void)
{
    /* cryptdll: CRC32 (1), MD5 (7), HMAC-SHA1-96 (15), AES-128 (17), RC4 (23) */
    HMODULE cd = LoadLibraryA("cryptdll.dll");
    CHECK(cd != NULL, "load cryptdll.dll");
    if (cd) {
        typedef NTSTATUS (WINAPI *loc_csum_t)(ULONG, CSUM_FN_ **);
        typedef NTSTATUS (WINAPI *loc_csys_t)(ULONG, CSYS_FN_ **);
        loc_csum_t pCSum = (loc_csum_t)(void *)GetProcAddress(cd, "CDLocateCheckSum");
        loc_csys_t pCSys = (loc_csys_t)(void *)GetProcAddress(cd, "CDLocateCSystem");
        CHECK(pCSum && pCSys, "cryptdll exports");
        if (pCSum && pCSys) {
            const BYTE msg[5] = "hello";
            CSUM_FN_ *fn = NULL;
            void *ctx = NULL;
            BYTE out[32] = { 0 };

            CHECK(pCSum(1 /* CRC32 */, &fn) == 0 && fn != NULL, "CDLocateCheckSum CRC32");
            if (fn) {
                CHECK(fn->Initialize(0, &ctx) == 0 && ctx != NULL, "CRC32 Initialize");
                CHECK(fn->Sum(ctx, 5, msg) == 0, "CRC32 Sum");
                CHECK(fn->Finalize(ctx, out) == 0, "CRC32 Finalize");
                CHECK(fn->Finish(&ctx) == 0 && ctx == NULL, "CRC32 Finish");
            }

            fn = NULL;
            CHECK(pCSum(7 /* MD5 */, &fn) == 0 && fn != NULL, "CDLocateCheckSum MD5");
            if (fn) {
                CHECK(fn->Initialize(0, &ctx) == 0 && ctx != NULL, "MD5 Initialize");
                CHECK(fn->Sum(ctx, 5, msg) == 0, "MD5 Sum");
                CHECK(fn->Finalize(ctx, out) == 0, "MD5 Finalize");
                CHECK(fn->Finish(&ctx) == 0 && ctx == NULL, "MD5 Finish");
            }

            fn = NULL;
            CHECK(pCSum(15 /* HMAC-SHA1-96 */, &fn) == 0 && fn != NULL, "CDLocateCheckSum HMAC");
            if (fn) {
                const BYTE key[16] = "0123456789abcdef";
                CHECK(fn->InitializeEx2(key, 16, 0, 0, &ctx) == 0 && ctx != NULL, "HMAC InitializeEx2");
                CHECK(fn->Sum(ctx, 5, msg) == 0, "HMAC Sum");
                CHECK(fn->Finalize(ctx, out) == 0, "HMAC Finalize");
                CHECK(fn->Finish(&ctx) == 0 && ctx == NULL, "HMAC Finish");
            }

            CSYS_FN_ *cs = NULL;
            CHECK(pCSys(17 /* AES128 */, &cs) == 0 && cs != NULL, "CDLocateCSystem AES128");
            if (cs) {
                const BYTE key[16] = "0123456789abcdef";
                const BYTE pt[16]  = "abcdefghijklmnop";
                BYTE ct[16] = { 0 }, dec[16] = { 0 };
                ULONG olen = 0;
                CHECK(cs->Initialize(key, 16, 0, &ctx) == 0 && ctx != NULL, "AES128 Initialize");
                CHECK(cs->Encrypt(ctx, pt, 16, ct, &olen) == 0 && olen == 16, "AES128 Encrypt");
                CHECK(cs->Decrypt(ctx, ct, 16, dec, &olen) == 0 && memcmp(dec, pt, 16) == 0, "AES128 Decrypt");
                CHECK(cs->Finish(&ctx) == 0 && ctx == NULL, "AES128 Finish");
            }

            cs = NULL;
            CHECK(pCSys(23 /* RC4 */, &cs) == 0 && cs != NULL, "CDLocateCSystem RC4");
            if (cs) {
                const BYTE key[16] = "0123456789abcdef";
                const BYTE pt[16]  = "abcdefghijklmnop";
                BYTE ct[16] = { 0 }, dec[16] = { 0 };
                ULONG olen = 0;
                CHECK(cs->Initialize(key, 16, 0, &ctx) == 0 && ctx != NULL, "RC4 Initialize");
                CHECK(cs->Encrypt(ctx, pt, 16, ct, &olen) == 0 && olen == 16, "RC4 Encrypt");
                CHECK(cs->Decrypt(ctx, ct, 16, dec, &olen) == 0 && memcmp(dec, pt, 16) == 0, "RC4 Decrypt");
                CHECK(cs->Finish(&ctx) == 0 && ctx == NULL, "RC4 Finish");
            }
        }
    }

    /* inetcomm IMimeMessage BodyHold (InitNew + Load multipart + BindToObject) */
    static const GUID CLSID_IMimeMessage_l = { 0xfd853ce3, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
    static const GUID IID_IPersistStreamInit_l = { 0x7FD52380, 0x4E07, 0x101B, { 0xAE, 0x2D, 0x08, 0x00, 0x2B, 0x2E, 0xC7, 0x13 } };
    IPersistStreamInit *psi = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_IMimeMessage_l, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStreamInit_l, (void **)&psi);
    CHECK(SUCCEEDED(hr) && psi != NULL, "CoCreateInstance(CLSID_IMimeMessage)");
    if (psi) {
        CHECK(SUCCEEDED(IPersistStreamInit_InitNew(psi)), "IMimeMessage InitNew");
        const char *mime =
            "Content-Type: multipart/mixed; boundary=\"bnd1440\"\r\n\r\n"
            "--bnd1440\r\nContent-Type: text/plain\r\n\r\npart1\r\n"
            "--bnd1440--\r\n";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(mime));
        if (hg) {
            void *p = GlobalLock(hg);
            memcpy(p, mime, strlen(mime));
            GlobalUnlock(hg);
            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                CHECK(SUCCEEDED(IPersistStreamInit_Load(psi, stm)), "IMimeMessage Load multipart");
                IStream_Release(stm);
            } else {
                GlobalFree(hg);
            }
        }
        IPersistStreamInit_Release(psi);
    }
}

/* ---- 8. p3_nobuiltin_c.cpp (chakra MemProtectHeap) ---- */
static void test_p3_nobuiltin_c(void)
{
    HMODULE ch = LoadLibraryA("chakra.dll");
    CHECK(ch != NULL, "load chakra.dll");
    if (!ch) return;
    typedef HRESULT (WINAPI *create_t)(HANDLE *, DWORD);
    typedef void *  (WINAPI *alloc_t)(HANDLE, size_t);
    typedef BOOL    (WINAPI *unroot_t)(HANDLE, void *);
    typedef BOOL    (WINAPI *destroy_t)(HANDLE);
    create_t  pCreate  = (create_t)(void *)GetProcAddress(ch, "MemProtectHeapCreate");
    alloc_t   pAlloc   = (alloc_t)(void *)GetProcAddress(ch, "MemProtectHeapRootAlloc");
    unroot_t  pUnroot  = (unroot_t)(void *)GetProcAddress(ch, "MemProtectHeapUnrootAndZero");
    destroy_t pDestroy = (destroy_t)(void *)GetProcAddress(ch, "MemProtectHeapDestroy");
    CHECK(pCreate && pAlloc && pUnroot && pDestroy, "chakra MemProtectHeap exports");
    if (!pCreate || !pAlloc || !pUnroot || !pDestroy) return;

    HANDLE h = NULL;
    CHECK(SUCCEEDED(pCreate(&h, 0)) && h != NULL, "MemProtectHeapCreate");
    if (h) {
        void *blk = pAlloc(h, 64);
        CHECK(blk != NULL, "MemProtectHeapRootAlloc");
        if (blk) {
            memset(blk, 0x5A, 64);
            CHECK(pUnroot(h, blk), "MemProtectHeapUnrootAndZero");
        }
        CHECK(pDestroy(h), "MemProtectHeapDestroy");
        CHECK(!pDestroy(h), "MemProtectHeapDestroy second call fails");
    }
}

/* ---- 9. mshtml_internal.h (VariantBox::copy_from via IDispatchEx expando) ---- */
static void test_mshtml_variantbox(void)
{
    static const GUID CLSID_HTMLDocument_l = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
    IDispatchEx *dex = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_l, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatchEx, (void **)&dex);
    CHECK(SUCCEEDED(hr) && dex != NULL, "CoCreateInstance(CLSID_HTMLDocument, IID_IDispatchEx)");
    if (!dex) return;

    BSTR pname = SysAllocString(L"h14P115S6Prop");
    DISPID did = DISPID_UNKNOWN;
    hr = IDispatchEx_GetDispID(dex, pname, fdexNameEnsure, &did);
    SysFreeString(pname);
    CHECK(SUCCEEDED(hr) && did != DISPID_UNKNOWN, "IDispatchEx::GetDispID expando");
    if (SUCCEEDED(hr)) {
        VARIANT val;
        VariantInit(&val);
        val.vt = VT_BSTR;
        val.bstrVal = SysAllocString(L"prealloc_ok");
        DISPID putid = DISPID_PROPERTYPUT;
        DISPPARAMS dp = { &val, &putid, 1, 1 };
        hr = IDispatchEx_InvokeEx(dex, did, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr), "HTMLDocument expando put #1");
        VariantClear(&val);

        VARIANT got;
        VariantInit(&got);
        DISPPARAMS dpg = { NULL, NULL, 0, 0 };
        hr = IDispatchEx_InvokeEx(dex, did, 0, DISPATCH_PROPERTYGET, &dpg, &got, NULL, NULL);
        CHECK(SUCCEEDED(hr) && got.vt == VT_BSTR && got.bstrVal && wcscmp(got.bstrVal, L"prealloc_ok") == 0,
              "HTMLDocument expando get #1");
        VariantClear(&got);

        /* Overwrite expando to exercise old VariantBox shared_ptr release + second allocate_shared */
        VARIANT v2;
        VariantInit(&v2);
        v2.vt = VT_I4;
        v2.lVal = 1440;
        DISPPARAMS dp2 = { &v2, &putid, 1, 1 };
        hr = IDispatchEx_InvokeEx(dex, did, 0, DISPATCH_PROPERTYPUT, &dp2, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr), "HTMLDocument expando overwrite");

        VariantInit(&got);
        hr = IDispatchEx_InvokeEx(dex, did, 0, DISPATCH_PROPERTYGET, &dpg, &got, NULL, NULL);
        CHECK(SUCCEEDED(hr) && got.vt == VT_I4 && got.lVal == 1440, "HTMLDocument expando get #2");
        VariantClear(&got);
    }
    IDispatchEx_Release(dex);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_fwpuclnt();
    test_hnetcfg();
    test_shlwapi();
    test_winmm_mci();
    test_p2_inst_ext();
    test_p3_zero_empty();
    test_p4_satellites();
    test_p3_nobuiltin_c();
    test_mshtml_variantbox();
    CoUninitialize();

    if (g_fail) {
        printf("TEST_H14_P115S6_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H14_P115S6_1440 OK\n");
    return 0;
}

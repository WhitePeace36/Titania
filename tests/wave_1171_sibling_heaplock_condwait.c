/*
 * Wave 1171: Whole-codebase sibling deadlock regression test.
 *   - Class A2: PTHREAD_MUTEX_RECURSIVE passed to pthread_cond_*wait
 *     (dcomp Target/Visual teardown & Commit, dshow BaseFilter GetState/Run/Stop,
 *      mfengine Engine worker/Shutdown/GetCurrentSource).
 *   - Class B: internal mutex held across process-heap alloc/free causing
 *     AB-BA deadlock with HeapLock(GetProcessHeap()) across core runtime,
 *     security/LSA, RPC, NetAPI, WinTrust, COM BindCtx, OLEAUT CreateTypeInfo,
 *     MFPlat, MSDMO, ShellLink, DirectShow FilterMapper/AsyncReader, and MSTask.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "k32_names.h"

static volatile LONG g_pass = 0;
static volatile LONG g_fail = 0;
static volatile LONG g_stop = 0;

#define CHECK(cond, msg) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); \
           printf("FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, msg, (unsigned long)GetLastError()); } \
} while (0)

/* ---- Dynamic typedefs for DLLs not in default TEST_LIBS ---- */
typedef LONG (WINAPI *RtlGetLocaleFileMappingAddress_t)(void **, DWORD *, LONGLONG *);
typedef void *(WINAPI *GetCPHashNode_t)(UINT);
typedef void *(WINAPI *GetLocaleHashNode_t)(const WCHAR *, DWORD);
typedef void *(WINAPI *GetCalendar_t)(void *, DWORD);
typedef ULONG_PTR (WINAPI *BaseDllMapResourceIdW_t)(const WCHAR *);
typedef void (WINAPI *BaseDllFreeResourceId_t)(ULONG_PTR);
typedef void *(WINAPI *AllocLSCallback_t)(void *, void *);
typedef void (WINAPI *FreeLSCallback_t)(void *);

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } LSA_US;
typedef struct { ULONG Length; HANDLE RootDirectory; LSA_US *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } LSA_OA;
typedef LONG (WINAPI *LsaOpenPolicy_t)(LSA_US *, LSA_OA *, DWORD, HANDLE *);
typedef LONG (WINAPI *LsaQueryInformationPolicy_t)(HANDLE, int, void **);
typedef LONG (WINAPI *LsaStorePrivateData_t)(HANDLE, LSA_US *, LSA_US *);
typedef LONG (WINAPI *LsaRetrievePrivateData_t)(HANDLE, LSA_US *, LSA_US **);
typedef LONG (WINAPI *LsaFreeMemory_t)(void *);
typedef LONG (WINAPI *LsaClose_t)(HANDLE);

typedef DWORD (WINAPI *NetUserModalsGet_t)(const WCHAR *, DWORD, BYTE **);
typedef DWORD (WINAPI *NetApiBufferFree_t)(void *);
typedef BOOL (WINAPI *WTHelperGetKnownUsages_t)(DWORD, const void ***);
typedef LONG (WINAPI *RpcServerUseProtseqW_t)(const WCHAR *, unsigned int, void *);
typedef LONG (WINAPI *RpcServerInqBindings_t)(void **);
typedef LONG (WINAPI *RpcBindingVectorFree_t)(void **);

typedef HRESULT (WINAPI *MFStartup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *MFShutdown_t)(void);
typedef HRESULT (WINAPI *MFCreateMediaType_t)(void **);
typedef HRESULT (WINAPI *MFCreateWaveFormatExFromMFMediaType_t)(void *, void **, UINT *, UINT);
typedef HRESULT (WINAPI *DMOEnum_t)(const GUID *, DWORD, DWORD, const void *, DWORD, const void *, void **);
typedef HRESULT (WINAPI *DCompositionCreateDevice_t)(void *, const GUID *, void **);

/* ---- Minimal COM vtable helpers ---- */
static HRESULT com_qi(void *obj, const GUID *iid, void **out)
{
    typedef HRESULT (WINAPI *fn_t)(void *, const GUID *, void **);
    return ((fn_t)(*(void ***)obj)[0])(obj, iid, out);
}
static ULONG com_release(void *obj)
{
    typedef ULONG (WINAPI *fn_t)(void *);
    return obj ? ((fn_t)(*(void ***)obj)[2])(obj) : 0;
}

static void *gp(HMODULE m, const char *name) { return m ? (void *)(uintptr_t)GetProcAddress(m, name) : NULL; }

/* ---- GUIDs ---- */
static const GUID kCLSID_ShellLink = { 0x00021401, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IPersistFile = { 0x0000010b, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kCLSID_NullRenderer = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID kIID_IBaseFilter = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_FilterMapper = { 0xe436ebb2, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFilterMapper = { 0x56a868a3, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_AsyncReader = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFileSourceFilter = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_MFMediaEngineClassFactory = { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
static const GUID kIID_IMFMediaEngineClassFactory = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } };
static const GUID kIID_IMFMediaEngineNotify = { 0xfee7c112, 0xe776, 0x42b5, { 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5 } };
static const GUID kMF_MT_MAJOR_TYPE = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID kMF_MT_SUBTYPE = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID kMFMediaType_Audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFAudioFormat_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMF_MEDIA_ENGINE_CALLBACK = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9 } };
static const GUID kIID_IDCompositionDevice = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID kCLSID_CTaskScheduler = { 0x148bd52a, 0xa2ab, 0x11ce, { 0xb1, 0x1f, 0x00, 0xaa, 0x00, 0x53, 0x05, 0x03 } };
static const GUID kIID_ITaskScheduler = { 0x148bd527, 0xa2ab, 0x11ce, { 0xb1, 0x1f, 0x00, 0xaa, 0x00, 0x53, 0x05, 0x03 } };
static const GUID kCLSID_CTask = { 0x148bd520, 0xa2ab, 0x11ce, { 0xb1, 0x1f, 0x00, 0xaa, 0x00, 0x53, 0x05, 0x03 } };
static const GUID kIID_ITask = { 0x148bd524, 0xa2ab, 0x11ce, { 0xb1, 0x1f, 0x00, 0xaa, 0x00, 0x53, 0x05, 0x03 } };
static const GUID kGUID_NULL = { 0 };

/* ---- Shared handles & function pointers ---- */
static RtlGetLocaleFileMappingAddress_t pRtlGetLocaleFileMappingAddress;
static GetCPHashNode_t pGetCPHashNode;
static GetLocaleHashNode_t pGetLocaleHashNode;
static GetCalendar_t pGetCalendar;
static BaseDllMapResourceIdW_t pBaseDllMapResourceIdW;
static BaseDllFreeResourceId_t pBaseDllFreeResourceId;
static AllocLSCallback_t pAllocLSCallback;
static FreeLSCallback_t pFreeLSCallback;
static LsaOpenPolicy_t pLsaOpenPolicy;
static LsaQueryInformationPolicy_t pLsaQueryInformationPolicy;
static LsaStorePrivateData_t pLsaStorePrivateData;
static LsaRetrievePrivateData_t pLsaRetrievePrivateData;
static LsaFreeMemory_t pLsaFreeMemory;
static LsaClose_t pLsaClose;
static NetUserModalsGet_t pNetUserModalsGet;
static NetApiBufferFree_t pNetApiBufferFree;
static WTHelperGetKnownUsages_t pWTHelperGetKnownUsages;
static RpcServerUseProtseqW_t pRpcServerUseProtseqW;
static RpcServerInqBindings_t pRpcServerInqBindings;
static RpcBindingVectorFree_t pRpcBindingVectorFree;
static MFStartup_t pMFStartup;
static MFShutdown_t pMFShutdown;
static MFCreateMediaType_t pMFCreateMediaType;
static MFCreateWaveFormatExFromMFMediaType_t pMFCreateWaveFormatExFromMFMediaType;
static DMOEnum_t pDMOEnum;
static DCompositionCreateDevice_t pDCompositionCreateDevice;

static HANDLE g_lsa_pol = NULL;
static IBindCtx *g_bind_ctx = NULL;
static void *g_shell_link_pf = NULL;
static void *g_task_obj = NULL;
static void *g_mf_mt = NULL;
static WCHAR g_orig_dir[MAX_PATH];
static WCHAR g_temp_dir[MAX_PATH];
static WCHAR g_temp_file[MAX_PATH];

/* ---- Dummy IMFMediaEngineNotify ---- */
typedef struct DummyNotifyVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *EventNotify)(void *, DWORD, DWORD_PTR, DWORD);
} DummyNotifyVtbl;

typedef struct DummyNotify {
    const DummyNotifyVtbl *vtbl;
    LONG refs;
    LONG events;
} DummyNotify;

static HRESULT WINAPI dn_qi(void *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(iid, &IID_IUnknown, sizeof(GUID)) == 0 ||
        memcmp(iid, &kIID_IMFMediaEngineNotify, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((DummyNotify *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dn_addref(void *self) { return (ULONG)InterlockedIncrement(&((DummyNotify *)self)->refs); }
static ULONG WINAPI dn_release(void *self) { return (ULONG)InterlockedDecrement(&((DummyNotify *)self)->refs); }
static HRESULT WINAPI dn_notify(void *self, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    (void)ev; (void)p1; (void)p2;
    InterlockedIncrement(&((DummyNotify *)self)->events);
    return S_OK;
}
static const DummyNotifyVtbl g_dn_vtbl = { dn_qi, dn_addref, dn_release, dn_notify };

/* ---- Exercise Class B APIs (called both inside HeapLock on Thread A and concurrently on Thread B) ---- */
static void exercise_class_b_once(int iter, int is_locker)
{
    /* 1. process_env: cwd_publish_lock */
    SetCurrentDirectoryW((iter & 1) ? g_temp_dir : g_orig_dir);
    WCHAR cur[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, cur);

    /* 2. ntdll_nls_ext: map_lock */
    if (pRtlGetLocaleFileMappingAddress) {
        void *map = NULL;
        DWORD lcid = 0;
        LONGLONG sz = 0;
        pRtlGetLocaleFileMappingAddress(&map, &lcid, &sz);
    }

    /* 3. kernelbase_nls_ext: g_nodes_lock */
    if (pGetCPHashNode) {
        pGetCPHashNode((iter & 1) ? 1252u : 65001u);
    }
    if (pGetLocaleHashNode && pGetCalendar) {
        void *loc = pGetLocaleHashNode(L"en-US", 0);
        if (loc) pGetCalendar(loc, 1);
    }

    /* 4. kernelbase_internal_ext: g_res_path_mu */
    if (pBaseDllMapResourceIdW && pBaseDllFreeResourceId) {
        ULONG_PTR id = pBaseDllMapResourceIdW(L"RES_STRESS");
        if (id && id != (ULONG_PTR)-1) pBaseDllFreeResourceId(id);
    }

    /* 5. kernel32_console_vdm_ext: g_ls_cb_lock */
    if (pAllocLSCallback && pFreeLSCallback) {
        void *cb = pAllocLSCallback((void *)(uintptr_t)0x1234, NULL);
        if (cb) pFreeLSCallback(cb);
    }

    /* 6. advapi32_ext: lsa_ext_lock */
    if (g_lsa_pol && pLsaQueryInformationPolicy && pLsaFreeMemory) {
        void *buf = NULL;
        if (pLsaQueryInformationPolicy(g_lsa_pol, (iter % 3 == 0) ? 1 : ((iter % 3 == 1) ? 2 : 6), &buf) == 0 && buf)
            pLsaFreeMemory(buf);
        if (pLsaRetrievePrivateData) {
            WCHAR kbuf[] = L"L$Wave1171Key";
            LSA_US key = { (USHORT)(wcslen(kbuf) * sizeof(WCHAR)), (USHORT)((wcslen(kbuf) + 1) * sizeof(WCHAR)), kbuf };
            LSA_US *val = NULL;
            if (pLsaRetrievePrivateData(g_lsa_pol, &key, &val) == 0 && val)
                pLsaFreeMemory(val);
        }
    }

    /* 7. netapi32: st.mu (NetUserModalsGet levels 0..3) */
    if (pNetUserModalsGet && pNetApiBufferFree) {
        BYTE *mb = NULL;
        if (pNetUserModalsGet(NULL, (DWORD)(iter & 3), &mb) == 0 && mb)
            pNetApiBufferFree(mb);
    }

    /* 8. rpc_rt: srv_lock */
    if (pRpcServerInqBindings && pRpcBindingVectorFree) {
        void *vec = NULL;
        if (pRpcServerInqBindings(&vec) == 0 && vec)
            pRpcBindingVectorFree(&vec);
    }

    /* 9. wintrust_cat: known_usages_lock */
    if (pWTHelperGetKnownUsages && !is_locker) {
        const void **usages = NULL;
        if (pWTHelperGetKnownUsages(1, &usages) && usages)
            pWTHelperGetKnownUsages(2, &usages);
    }

    /* 10. com_runtime: BindCtx::lock_ */
    if (g_bind_ctx) {
        WCHAR k[32];
        swprintf(k, 32, L"k%d_%d", is_locker, iter & 3);
        IBindCtx_RegisterObjectParam(g_bind_ctx, k, (IUnknown *)g_bind_ctx);
        IUnknown *got = NULL;
        if (SUCCEEDED(IBindCtx_GetObjectParam(g_bind_ctx, k, &got)) && got)
            IUnknown_Release(got);
        IBindCtx_RevokeObjectParam(g_bind_ctx, k);
    }

    /* 11. shelllink: PersistFile::GetCurFile */
    if (g_shell_link_pf) {
        typedef HRESULT (WINAPI *getcur_t)(void *, WCHAR **);
        WCHAR *cf = NULL;
        if (SUCCEEDED(((getcur_t)(*(void ***)g_shell_link_pf)[8])(g_shell_link_pf, &cf)) && cf)
            CoTaskMemFree(cf);
    }

    /* 12. p2_inst_ext: mstask_lock (GetComment / GetWorkItemData) */
    if (g_task_obj) {
        typedef HRESULT (WINAPI *getwstr_t)(void *, WCHAR **);
        typedef HRESULT (WINAPI *getwid_t)(void *, WORD *, BYTE **);
        WCHAR *s = NULL;
        /* IScheduledWorkItem::GetComment is vtable slot 14 */
        if (SUCCEEDED(((getwstr_t)(*(void ***)g_task_obj)[14])(g_task_obj, &s)) && s)
            CoTaskMemFree(s);
        WORD cb = 0;
        BYTE *d = NULL;
        /* IScheduledWorkItem::GetWorkItemData is vtable slot 18 */
        if (SUCCEEDED(((getwid_t)(*(void ***)g_task_obj)[18])(g_task_obj, &cb, &d)) && d)
            CoTaskMemFree(d);
    }

    /* 13. mfplat: MediaType::lock_ (MFCreateWaveFormatExFromMFMediaType) */
    if (g_mf_mt && pMFCreateWaveFormatExFromMFMediaType) {
        void *wf = NULL;
        UINT wfsz = 0;
        if (SUCCEEDED(pMFCreateWaveFormatExFromMFMediaType(g_mf_mt, &wf, &wfsz, 0)) && wf)
            CoTaskMemFree(wf);
    }
}

static DWORD WINAPI heap_locker_thread(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HANDLE heap = GetProcessHeap();
    for (int i = 0; i < 60 && !InterlockedCompareExchange(&g_stop, 0, 0); i++) {
        if (HeapLock(heap)) {
            /* Acquire internal locks while holding process HeapLock: AB direction */
            exercise_class_b_once(i, 1);
            Sleep(1);
            HeapUnlock(heap);
        }
        SwitchToThread();
    }
    CoUninitialize();
    return 0;
}

static DWORD WINAPI class_b_worker_thread(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 120 && !InterlockedCompareExchange(&g_stop, 0, 0); i++) {
        /* Call APIs WITHOUT HeapLock: if any internal lock called HeapAlloc/HeapFree, BA deadlock! */
        exercise_class_b_once(i, 0);
        if ((i & 7) == 0 && pDMOEnum) {
            void *edmo = NULL;
            if (SUCCEEDED(pDMOEnum(&kGUID_NULL, 0, 0, NULL, 0, NULL, &edmo)) && edmo) {
                typedef HRESULT (WINAPI *next_t)(void *, DWORD, GUID *, WCHAR **, DWORD *);
                GUID g[2];
                WCHAR *nm[2] = { NULL, NULL };
                DWORD got = 0;
                ((next_t)(*(void ***)edmo)[3])(edmo, 2, g, nm, &got);
                for (DWORD k = 0; k < got; k++) if (nm[k]) CoTaskMemFree(nm[k]);
                com_release(edmo);
            }
        }
        if ((i & 7) == 1) {
            void *fm = NULL;
            if (SUCCEEDED(CoCreateInstance(&kCLSID_FilterMapper, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterMapper, &fm)) && fm) {
                typedef HRESULT (WINAPI *enum_t)(void *, void **, DWORD, BOOL, GUID, GUID, BOOL, BOOL, GUID, GUID);
                void *er = NULL;
                if (SUCCEEDED(((enum_t)(*(void ***)fm)[10])(fm, &er, 0, FALSE, kGUID_NULL, kGUID_NULL, FALSE, FALSE, kGUID_NULL, kGUID_NULL)) && er) {
                    typedef HRESULT (WINAPI *next_t)(void *, ULONG, void **, ULONG *);
                    void *rf[2] = { NULL, NULL };
                    ULONG got = 0;
                    ((next_t)(*(void ***)er)[3])(er, 2, rf, &got);
                    for (ULONG k = 0; k < got; k++) if (rf[k]) CoTaskMemFree(rf[k]);
                    com_release(er);
                }
                com_release(fm);
            }
        }
        if ((i & 7) == 2) {
            void *ar = NULL;
            if (SUCCEEDED(CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSourceFilter, &ar)) && ar) {
                typedef HRESULT (WINAPI *load_t)(void *, const WCHAR *, const void *);
                typedef HRESULT (WINAPI *cur_t)(void *, WCHAR **, void *);
                if (SUCCEEDED(((load_t)(*(void ***)ar)[3])(ar, g_temp_file, NULL))) {
                    WCHAR *fn = NULL;
                    if (SUCCEEDED(((cur_t)(*(void ***)ar)[4])(ar, &fn, NULL)) && fn)
                        CoTaskMemFree(fn);
                }
                com_release(ar);
            }
        }
    }
    CoUninitialize();
    return 0;
}

/* ---- OLEAUT CreateTypeInfo GetFuncDesc / GetVarDesc under HeapLock stress ---- */
static void test_oleaut_typelib_stress(void)
{
    ICreateTypeLib2 *ctl = NULL;
    WCHAR tlb_path[MAX_PATH];
    swprintf(tlb_path, MAX_PATH, L"%ls\\w1171.tlb", g_temp_dir);
    HRESULT hr = CreateTypeLib2(SYS_WIN64, tlb_path, &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2 succeeds");
    if (!ctl) return;

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"IW1171", TKIND_MODULE, &cti);
    CHECK(SUCCEEDED(hr) && cti != NULL, "CreateTypeInfo(TKIND_MODULE) succeeds");
    if (cti) {
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.memid = 1;
        vd.varkind = VAR_CONST;
        vd.elemdescVar.tdesc.vt = VT_BSTR;
        VARIANT val;
        VariantInit(&val);
        val.vt = VT_BSTR;
        val.bstrVal = SysAllocString(L"hello_w1171");
        vd.lpvarValue = &val;
        hr = ICreateTypeInfo_AddVarDesc(cti, 0, &vd);
        VariantClear(&val);
        CHECK(SUCCEEDED(hr), "AddVarDesc(VAR_CONST BSTR) succeeds");

        ITypeInfo *ti = NULL;
        hr = ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&ti);
        CHECK(SUCCEEDED(hr) && ti != NULL, "QI ITypeInfo from CreateTypeInfo");
        if (ti) {
            HANDLE heap = GetProcessHeap();
            for (int i = 0; i < 16; i++) {
                if (i == 8) HeapLock(heap);
                VARDESC *out_vd = NULL;
                hr = ITypeInfo_GetVarDesc(ti, 0, &out_vd);
                if (SUCCEEDED(hr) && out_vd) {
                    if (i == 0) CHECK(out_vd->lpvarValue && out_vd->lpvarValue->vt == VT_BSTR &&
                                      wcscmp(out_vd->lpvarValue->bstrVal, L"hello_w1171") == 0,
                                      "GetVarDesc BSTR value matches");
                    ITypeInfo_ReleaseVarDesc(ti, out_vd);
                }
                if (i == 8) HeapUnlock(heap);
            }
            ITypeInfo_Release(ti);
        }
        ICreateTypeInfo2 *cti2 = NULL;
        if (SUCCEEDED(ICreateTypeInfo_QueryInterface(cti, &IID_ICreateTypeInfo2, (void **)&cti2)) && cti2) {
            ICreateTypeInfo2_DeleteVarDesc(cti2, 0);
            ICreateTypeInfo2_Release(cti2);
        }
        ICreateTypeInfo_Release(cti);
    }
    ICreateTypeLib2_Release(ctl);
    DeleteFileW(tlb_path);
}

/* ---- Class A2 tests: DirectShow BaseFilter, MFEngine, DComp ---- */
typedef struct DShowCtx {
    void *flt;
    volatile LONG done;
} DShowCtx;

static DWORD WINAPI dshow_state_thread(void *arg)
{
    DShowCtx *ctx = (DShowCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    typedef HRESULT (WINAPI *stop_t)(void *);
    typedef HRESULT (WINAPI *pause_t)(void *);
    typedef HRESULT (WINAPI *run_t)(void *, LONGLONG);
    typedef HRESULT (WINAPI *getstate_t)(void *, DWORD, DWORD *);
    void **vt = *(void ***)ctx->flt;
    for (int i = 0; i < 40; i++) {
        ((pause_t)vt[5])(ctx->flt);
        DWORD st = 0;
        ((getstate_t)vt[7])(ctx->flt, 5, &st);
        ((run_t)vt[6])(ctx->flt, 0);
        ((stop_t)vt[4])(ctx->flt);
    }
    InterlockedExchange(&ctx->done, 1);
    CoUninitialize();
    return 0;
}

static void test_class_a2_dshow(void)
{
    void *flt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, &flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(CLSID_NullRenderer) succeeds");
    if (!flt) return;

    DShowCtx ctx = { flt, 0 };
    HANDLE th = CreateThread(NULL, 0, dshow_state_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread dshow_state_thread");
    if (th) {
        typedef HRESULT (WINAPI *stop_t)(void *);
        typedef HRESULT (WINAPI *getstate_t)(void *, DWORD, DWORD *);
        void **vt = *(void ***)flt;
        for (int i = 0; i < 40; i++) {
            DWORD st = 0;
            ((getstate_t)vt[7])(flt, 5, &st);
            ((stop_t)vt[4])(flt);
        }
        DWORD w = WaitForSingleObject(th, 8000);
        CHECK(w == WAIT_OBJECT_0 && ctx.done == 1, "dshow BaseFilter concurrent Pause/Run/GetState/Stop completed without deadlock");
        CloseHandle(th);
    }
    com_release(flt);
}

static void test_class_a2_mfengine(void)
{
    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IMFMediaEngineClassFactory, &fac);
    if (FAILED(hr) || !fac) {
        CHECK(1, "MFMediaEngineClassFactory optional in headless build");
        return;
    }
    /* Create IMFAttributes and set MF_MEDIA_ENGINE_CALLBACK */
    HMODULE mfp = LoadLibraryW(L"mfplat.dll");
    typedef HRESULT (WINAPI *c_attr_t)(void **, UINT32);
    c_attr_t pMFCreateAttributes = (c_attr_t)gp(mfp, "MFCreateAttributes");
    void *attr = NULL;
    if (pMFCreateAttributes && SUCCEEDED(pMFCreateAttributes(&attr, 2)) && attr) {
        DummyNotify dn = { &g_dn_vtbl, 1, 0 };
        typedef HRESULT (WINAPI *setunk_t)(void *, const GUID *, void *);
        /* IMFAttributes::SetUnknown is slot 27 */
        ((setunk_t)(*(void ***)attr)[27])(attr, &kMF_MEDIA_ENGINE_CALLBACK, &dn);
        typedef HRESULT (WINAPI *ci_t)(void *, DWORD, void *, void **);
        void *eng = NULL;
        hr = ((ci_t)(*(void ***)fac)[3])(fac, 1 /* MF_MEDIA_ENGINE_AUDIOONLY */, attr, &eng);
        CHECK(SUCCEEDED(hr) && eng != NULL, "MFMediaEngineClassFactory::CreateInstance succeeds");
        if (eng) {
            typedef HRESULT (WINAPI *setsrc_t)(void *, BSTR);
            typedef HRESULT (WINAPI *getsrc_t)(void *, BSTR *);
            typedef HRESULT (WINAPI *shutdown_t)(void *);
            BSTR url = SysAllocString(L"nonexistent_wave1171.mp4");
            /* IMFMediaEngine::SetSource slot 6, GetCurrentSource slot 7, Shutdown slot 37 */
            ((setsrc_t)(*(void ***)eng)[6])(eng, url);
            SysFreeString(url);
            BSTR cur = NULL;
            if (SUCCEEDED(((getsrc_t)(*(void ***)eng)[7])(eng, &cur)) && cur) {
                CHECK(wcsstr(cur, L"nonexistent_wave1171.mp4") != NULL, "MFMediaEngine GetCurrentSource matches");
                SysFreeString(cur);
            }
            HANDLE heap = GetProcessHeap();
            HeapLock(heap);
            BSTR cur2 = NULL;
            if (SUCCEEDED(((getsrc_t)(*(void ***)eng)[7])(eng, &cur2)) && cur2) SysFreeString(cur2);
            HeapUnlock(heap);
            hr = ((shutdown_t)(*(void ***)eng)[37])(eng);
            CHECK(SUCCEEDED(hr), "MFMediaEngine::Shutdown completes without deadlock");
            com_release(eng);
        }
        com_release(attr);
    }
    com_release(fac);
}

static void test_class_a2_dcomp(void)
{
    HMODULE dc = LoadLibraryW(L"dcomp.dll");
    if (!dc) { CHECK(1, "dcomp.dll optional"); return; }
    pDCompositionCreateDevice = (DCompositionCreateDevice_t)gp(dc, "DCompositionCreateDevice");
    if (!pDCompositionCreateDevice) { CHECK(1, "DCompositionCreateDevice optional"); return; }

    void *dev = NULL;
    HRESULT hr = pDCompositionCreateDevice(NULL, &kIID_IDCompositionDevice, &dev);
    if (FAILED(hr) || !dev) {
        CHECK(1, "DCompositionCreateDevice without D3D11 optional in headless");
        return;
    }
    HWND hwnd = CreateWindowExW(0, L"STATIC", L"w1171", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    /* IDCompositionDevice: Commit=3, CreateTargetForHwnd=6, CreateVisual=7 */
    typedef HRESULT (WINAPI *commit_t)(void *);
    typedef HRESULT (WINAPI *mk_tgt_t)(void *, HWND, BOOL, void **);
    typedef HRESULT (WINAPI *mk_vis_t)(void *, void **);
    typedef HRESULT (WINAPI *set_root_t)(void *, void *);
    void *tgt = NULL, *vis = NULL;
    if (hwnd && SUCCEEDED(((mk_tgt_t)(*(void ***)dev)[6])(dev, hwnd, TRUE, &tgt)) && tgt) {
        if (SUCCEEDED(((mk_vis_t)(*(void ***)dev)[7])(dev, &vis)) && vis) {
            ((set_root_t)(*(void ***)tgt)[3])(tgt, vis);
            ((commit_t)(*(void ***)dev)[3])(dev);
            /* Drop vis ref first so Target::destroy() holds the last ref to root -> tests non-recursive lock teardown! */
            com_release(vis);
            vis = NULL;
        }
        com_release(tgt);
        CHECK(1, "dcomp Target::destroy() holding last root ref succeeded without self-deadlock");
    }
    if (hwnd) DestroyWindow(hwnd);
    com_release(dev);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    GetCurrentDirectoryW(MAX_PATH, g_orig_dir);
    GetTempPathW(MAX_PATH, g_temp_dir);
    swprintf(g_temp_file, MAX_PATH, L"%ls\\w1171_async.bin", g_temp_dir);
    {
        HANDLE hf = CreateFileW(g_temp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(hf, "WAVE1171TESTDATA", 16, &nw, NULL);
            CloseHandle(hf);
        }
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE kbase = GetModuleHandleW(L"kernelbase.dll");
    HMODULE adv   = LoadLibraryW(L"advapi32.dll");
    HMODULE net   = LoadLibraryW(L"netapi32.dll");
    HMODULE wt    = LoadLibraryW(L"wintrust.dll");
    HMODULE rpc   = LoadLibraryW(L"rpcrt4.dll");
    HMODULE mfp   = LoadLibraryW(L"mfplat.dll");
    HMODULE dmo   = LoadLibraryW(L"msdmo.dll");

    pRtlGetLocaleFileMappingAddress = (RtlGetLocaleFileMappingAddress_t)gp(ntdll, "RtlGetLocaleFileMappingAddress");
    pGetCPHashNode = (GetCPHashNode_t)gp(kbase, "GetCPHashNode");
    pGetLocaleHashNode = (GetLocaleHashNode_t)gp(kbase, "GetLocaleHashNode");
    pGetCalendar = (GetCalendar_t)gp(kbase, "GetCalendar");
    pBaseDllMapResourceIdW = (BaseDllMapResourceIdW_t)gp(kbase, "BaseDllMapResourceIdW");
    pBaseDllFreeResourceId = (BaseDllFreeResourceId_t)gp(kbase, "BaseDllFreeResourceId");
    pAllocLSCallback = (AllocLSCallback_t)k32_fn("AllocLSCallback");   /* (not among the names of kernel32, kernel_exports_26100.inc) */
    pFreeLSCallback = (FreeLSCallback_t)k32_fn("FreeLSCallback");
    CHECK(pAllocLSCallback && pFreeLSCallback, "AllocLSCallback, FreeLSCallback");
    pLsaOpenPolicy = (LsaOpenPolicy_t)gp(adv, "LsaOpenPolicy");
    pLsaQueryInformationPolicy = (LsaQueryInformationPolicy_t)gp(adv, "LsaQueryInformationPolicy");
    pLsaStorePrivateData = (LsaStorePrivateData_t)gp(adv, "LsaStorePrivateData");
    pLsaRetrievePrivateData = (LsaRetrievePrivateData_t)gp(adv, "LsaRetrievePrivateData");
    pLsaFreeMemory = (LsaFreeMemory_t)gp(adv, "LsaFreeMemory");
    pLsaClose = (LsaClose_t)gp(adv, "LsaClose");
    pNetUserModalsGet = (NetUserModalsGet_t)gp(net, "NetUserModalsGet");
    pNetApiBufferFree = (NetApiBufferFree_t)gp(net, "NetApiBufferFree");
    pWTHelperGetKnownUsages = (WTHelperGetKnownUsages_t)gp(wt, "WTHelperGetKnownUsages");
    pRpcServerUseProtseqW = (RpcServerUseProtseqW_t)gp(rpc, "RpcServerUseProtseqW");
    pRpcServerInqBindings = (RpcServerInqBindings_t)gp(rpc, "RpcServerInqBindings");
    pRpcBindingVectorFree = (RpcBindingVectorFree_t)gp(rpc, "RpcBindingVectorFree");
    if (pRpcServerUseProtseqW) pRpcServerUseProtseqW(L"ncalrpc", 10, NULL);
    pMFStartup = (MFStartup_t)gp(mfp, "MFStartup");
    pMFShutdown = (MFShutdown_t)gp(mfp, "MFShutdown");
    pMFCreateMediaType = (MFCreateMediaType_t)gp(mfp, "MFCreateMediaType");
    pMFCreateWaveFormatExFromMFMediaType = (MFCreateWaveFormatExFromMFMediaType_t)gp(mfp, "MFCreateWaveFormatExFromMFMediaType");
    if (pMFStartup && SUCCEEDED(pMFStartup(0x00020070u, 0)) && pMFCreateMediaType) {
        if (SUCCEEDED(pMFCreateMediaType(&g_mf_mt)) && g_mf_mt) {
            typedef HRESULT (WINAPI *setguid_t)(void *, const GUID *, const GUID *);
            /* IMFAttributes::SetGUID is slot 24 */
            ((setguid_t)(*(void ***)g_mf_mt)[24])(g_mf_mt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Audio);
            ((setguid_t)(*(void ***)g_mf_mt)[24])(g_mf_mt, &kMF_MT_SUBTYPE, &kMFAudioFormat_PCM);
        }
    }
    pDMOEnum = (DMOEnum_t)gp(dmo, "DMOEnum");

    if (pLsaOpenPolicy) {
        LSA_OA oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        if (pLsaOpenPolicy(NULL, &oa, 0x000F0FFFu /* POLICY_ALL_ACCESS */, &g_lsa_pol) == 0 && g_lsa_pol && pLsaStorePrivateData) {
            WCHAR kbuf[] = L"L$Wave1171Key";
            WCHAR vbuf[] = L"Secret1171";
            LSA_US k = { (USHORT)(wcslen(kbuf) * sizeof(WCHAR)), (USHORT)((wcslen(kbuf) + 1) * sizeof(WCHAR)), kbuf };
            LSA_US v = { (USHORT)(wcslen(vbuf) * sizeof(WCHAR)), (USHORT)((wcslen(vbuf) + 1) * sizeof(WCHAR)), vbuf };
            pLsaStorePrivateData(g_lsa_pol, &k, &v);
        }
    }

    CreateBindCtx(0, &g_bind_ctx);

    void *sl = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &sl)) && sl) {
        com_qi(sl, &kIID_IPersistFile, &g_shell_link_pf);
        com_release(sl);
    }

    void *ts = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_CTaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskScheduler, &ts)) && ts) {
        typedef HRESULT (WINAPI *newwi_t)(void *, const WCHAR *, const GUID *, const GUID *, void **);
        typedef HRESULT (WINAPI *setwstr_t)(void *, const WCHAR *);
        typedef HRESULT (WINAPI *setwid_t)(void *, WORD, const BYTE *);
        if (SUCCEEDED(((newwi_t)(*(void ***)ts)[6])(ts, L"Wave1171Task", &kCLSID_CTask, &kIID_ITask, &g_task_obj)) && g_task_obj) {
            ((setwstr_t)(*(void ***)g_task_obj)[13])(g_task_obj, L"comment_1171");
            const BYTE payload[4] = { 1, 2, 3, 4 };
            ((setwid_t)(*(void ***)g_task_obj)[17])(g_task_obj, 4, payload);
        }
        com_release(ts);
    }

    /* Run concurrent Class B HeapLock AB-BA stress */
    HANDLE ths[2];
    ths[0] = CreateThread(NULL, 0, heap_locker_thread, NULL, 0, NULL);
    ths[1] = CreateThread(NULL, 0, class_b_worker_thread, NULL, 0, NULL);
    CHECK(ths[0] != NULL && ths[1] != NULL, "CreateThread Class B HeapLock stress threads");
    if (ths[0] && ths[1]) {
        DWORD w = WaitForMultipleObjects(2, ths, TRUE, 15000);
        InterlockedExchange(&g_stop, 1);
        CHECK(w == WAIT_OBJECT_0, "Class B concurrent HeapLock AB-BA stress completed without deadlock");
        CloseHandle(ths[0]);
        CloseHandle(ths[1]);
    }

    /* OLEAUT CreateTypeInfo + Class A2 tests */
    test_oleaut_typelib_stress();
    test_class_a2_dshow();
    test_class_a2_mfengine();
    test_class_a2_dcomp();

    /* Cleanup */
    SetCurrentDirectoryW(g_orig_dir);
    DeleteFileW(g_temp_file);
    if (g_task_obj) com_release(g_task_obj);
    if (g_shell_link_pf) com_release(g_shell_link_pf);
    if (g_bind_ctx) IBindCtx_Release(g_bind_ctx);
    if (g_mf_mt) com_release(g_mf_mt);
    if (pMFShutdown) pMFShutdown();
    if (g_lsa_pol && pLsaClose) pLsaClose(g_lsa_pol);

    CoUninitialize();

    printf("wave_1171: %ld passed, %ld failed\n", (long)g_pass, (long)g_fail);
    if (g_fail == 0) printf("WAVE_1171 OK\n");
    return g_fail == 0 ? 0 : 1;
}

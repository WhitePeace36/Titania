/*
 * Wave 1435 Batch D regression test: systemic sibling hardening across
 * fusion, p2_inst_ext, p3_adsldpc, combase_internal_ext, combase_winrt_co_ext,
 * mfsource, and mfsession.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Shared GUIDs ---- */
static const GUID kIID_IUnknown               = {0x00000000,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID kIID_IStream                = {0x0000000c,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID kIID_IMFGetService          = {0xfa993888,0x4383,0x415a,{0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7}};
static const GUID kIID_IMFShutdown            = {0x97ec2ea4,0x0dc1,0x4121,{0xaa,0x25,0x2a,0x10,0x06,0x26,0x40,0x67}};
static const GUID kIID_IMFTimer               = {0xe56e4cbd,0x8f70,0x49d8,{0xa0,0xf8,0xed,0xb3,0xd6,0xab,0x9b,0xf2}};
static const GUID kCLSID_CTaskScheduler       = {0x148bd52a,0xa2ab,0x11ce,{0xb1,0x1f,0x00,0xaa,0x00,0x53,0x05,0x03}};
static const GUID kIID_ITaskScheduler         = {0x148bd527,0xa2ab,0x11ce,{0xb1,0x1f,0x00,0xaa,0x00,0x53,0x05,0x03}};
static const GUID kCLSID_CTask                = {0x148bd520,0xa2ab,0x11ce,{0xb1,0x1f,0x00,0xaa,0x00,0x53,0x05,0x03}};
static const GUID kIID_ITask                  = {0x148bd524,0xa2ab,0x11ce,{0xb1,0x1f,0x00,0xaa,0x00,0x53,0x05,0x03}};

/* ---- Common hostile/bad-vtable COM test objects ---- */
typedef struct GenericVtbl {
    void *slots[64];
} GenericVtbl;

typedef struct GenericObj {
    const void *vt;
    LONG refs;
} GenericObj;

static HRESULT WINAPI ok_qi(void *self, const GUID *iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = self;
    InterlockedIncrement(&((GenericObj *)self)->refs);
    return S_OK;
}
static ULONG WINAPI ok_addref(void *self) { return (ULONG)InterlockedIncrement(&((GenericObj *)self)->refs); }
static ULONG WINAPI ok_release(void *self) { return (ULONG)InterlockedDecrement(&((GenericObj *)self)->refs); }

/* Returns a bogus interface with NULL slot 3 for IMFGetService / IMFShutdown */
static GenericVtbl g_null_slot3_vt = { { (void *)ok_qi, (void *)ok_addref, (void *)ok_release, NULL } };
static GenericObj g_null_slot3_obj = { &g_null_slot3_vt, 100 };

static HRESULT WINAPI qi_returns_null_slot3(void *self, const GUID *iid, void **out)
{
    (void)self; (void)iid;
    if (!out) return E_POINTER;
    *out = &g_null_slot3_obj;
    InterlockedIncrement(&g_null_slot3_obj.refs);
    return S_OK;
}
static GenericVtbl g_bad_svc_vt = { { (void *)qi_returns_null_slot3, (void *)ok_addref, (void *)ok_release } };
static GenericObj g_bad_svc_obj = { &g_bad_svc_vt, 100 };

static GenericVtbl g_null_qi_vt = { { NULL, (void *)ok_addref, (void *)ok_release } };
static GenericObj g_null_qi_obj = { &g_null_qi_vt, 100 };

static GenericVtbl g_hostile_qi_vt = { { (void *)ok_qi, (void *)ok_addref, (void *)ok_release } };
static GenericObj g_hostile_qi_obj = { &g_hostile_qi_vt, 100 };

/* Hostile COM wrapper whose QueryInterface returns a REAL live host COM object WITHOUT calling AddRef(). */
typedef struct HostileForwardObj {
    const GenericVtbl *vt;
    LONG refs;
    void *real_target;
} HostileForwardObj;

static HRESULT WINAPI hf_qi(void *self, const GUID *iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = ((HostileForwardObj *)self)->real_target;
    return S_OK; /* Deliberately omits AddRef on real_target! */
}
static HRESULT WINAPI hf_asm_getprop(void *self, DWORD id, void *pv, DWORD *pcb)
{
    (void)self; (void)id; (void)pv;
    if (!pcb) return E_INVALIDARG;
    *pcb = 0;
    return S_OK;
}
static GenericVtbl g_hf_vt = { { (void *)hf_qi, (void *)ok_addref, (void *)ok_release, NULL, (void *)hf_asm_getprop } };

static ULONG refcount_of(void *unk)
{
    IUnknown *u = (IUnknown *)unk;
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

/* ---- 1. Fusion: QI type confusion, ClearDownloadCache symlink, off-lock out-ptrs ---- */
typedef struct IAssemblyName_t IAssemblyName_t;
typedef struct IAssemblyNameVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IAssemblyName_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IAssemblyName_t *);
    ULONG   (WINAPI *Release)(IAssemblyName_t *);
    HRESULT (WINAPI *SetProperty)(IAssemblyName_t *, DWORD, void *, DWORD);
    HRESULT (WINAPI *GetProperty)(IAssemblyName_t *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(IAssemblyName_t *);
    HRESULT (WINAPI *GetDisplayName)(IAssemblyName_t *, WCHAR *, DWORD *, DWORD);
    HRESULT (WINAPI *Reserved)(IAssemblyName_t *, const GUID *, void *, void *, const WCHAR *, LONGLONG, void *, DWORD, void **);
    HRESULT (WINAPI *GetName)(IAssemblyName_t *, DWORD *, WCHAR *);
    HRESULT (WINAPI *GetVersion)(IAssemblyName_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *IsEqual)(IAssemblyName_t *, IAssemblyName_t *, DWORD);
    HRESULT (WINAPI *Clone)(IAssemblyName_t *, IAssemblyName_t **);
} IAssemblyNameVtbl_t;
struct IAssemblyName_t { const IAssemblyNameVtbl_t *vt; };

typedef struct IApplicationContext_t IApplicationContext_t;
typedef struct IApplicationContextVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IApplicationContext_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IApplicationContext_t *);
    ULONG   (WINAPI *Release)(IApplicationContext_t *);
    HRESULT (WINAPI *SetContextNameObject)(IApplicationContext_t *, IAssemblyName_t *);
    HRESULT (WINAPI *GetContextNameObject)(IApplicationContext_t *, IAssemblyName_t **);
    HRESULT (WINAPI *Set)(IApplicationContext_t *, const WCHAR *, void *, DWORD, DWORD);
    HRESULT (WINAPI *Get)(IApplicationContext_t *, const WCHAR *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetDynamicDirectory)(IApplicationContext_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetAppCacheDirectory)(IApplicationContext_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *RegisterKnownAssembly)(IApplicationContext_t *, IAssemblyName_t *, const WCHAR *, void **);
    HRESULT (WINAPI *PrefetchAppConfigFile)(IApplicationContext_t *);
    HRESULT (WINAPI *SxsActivateContext)(IApplicationContext_t *, ULONG_PTR *);
    HRESULT (WINAPI *SxsDeactivateContext)(IApplicationContext_t *, ULONG_PTR);
} IApplicationContextVtbl_t;
struct IApplicationContext_t { const IApplicationContextVtbl_t *vt; };

typedef struct HostileAsmName {
    const IAssemblyNameVtbl_t *vt;
    LONG refs;
    DWORD qi_calls;
} HostileAsmName;

static HRESULT WINAPI han_qi(IAssemblyName_t *s, const GUID *iid, void **out)
{
    (void)iid;
    HostileAsmName *h = (HostileAsmName *)s;
    InterlockedIncrement(&h->refs);
    h->qi_calls++;
    *out = s;
    return S_OK; /* Deliberately ignores IID and returns S_OK + this! */
}
static ULONG WINAPI han_addref(IAssemblyName_t *s) { return (ULONG)InterlockedIncrement(&((HostileAsmName *)s)->refs); }
static ULONG WINAPI han_release(IAssemblyName_t *s) { return (ULONG)InterlockedDecrement(&((HostileAsmName *)s)->refs); }
static HRESULT WINAPI han_setprop(IAssemblyName_t *s, DWORD id, void *pv, DWORD cb) { (void)s; (void)id; (void)pv; (void)cb; return E_NOTIMPL; }
static HRESULT WINAPI han_getprop(IAssemblyName_t *s, DWORD id, void *pv, DWORD *pcb)
{
    (void)s;
    if (!pcb) return E_INVALIDARG;
    if (id == 3 /* ASM_NAME_NAME */) {
        static const WCHAR kName[] = L"HostileTestAsm";
        DWORD req = (DWORD)sizeof(kName);
        if (!pv || *pcb < req) { *pcb = req; return (HRESULT)0x8007007A; }
        memcpy(pv, kName, req);
        *pcb = req;
        return S_OK;
    }
    *pcb = 0;
    return S_OK;
}
static HRESULT WINAPI han_fin(IAssemblyName_t *s) { (void)s; return S_OK; }
static HRESULT WINAPI han_disp(IAssemblyName_t *s, WCHAR *b, DWORD *c, DWORD f) { (void)s; (void)b; (void)c; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI han_res(IAssemblyName_t *s, const GUID *g, void *a, void *b, const WCHAR *w, LONGLONG l, void *c, DWORD d, void **o)
{ (void)s; (void)g; (void)a; (void)b; (void)w; (void)l; (void)c; (void)d; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI han_getname(IAssemblyName_t *s, DWORD *c, WCHAR *b) { (void)s; (void)c; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI han_getver(IAssemblyName_t *s, DWORD *hi, DWORD *lo) { (void)s; (void)hi; (void)lo; return E_NOTIMPL; }
static HRESULT WINAPI han_iseq(IAssemblyName_t *s, IAssemblyName_t *o, DWORD f) { (void)s; (void)o; (void)f; return S_FALSE; }
static HRESULT WINAPI han_clone(IAssemblyName_t *s, IAssemblyName_t **o) { (void)s; (void)o; return E_NOTIMPL; }

static const IAssemblyNameVtbl_t g_han_vt = {
    han_qi, han_addref, han_release, han_setprop, han_getprop,
    han_fin, han_disp, han_res, han_getname, han_getver, han_iseq, han_clone
};

static void test_fusion(void *ro_page)
{
    HMODULE h = LoadLibraryA("fusion.dll");
    CHECK(h != NULL, "LoadLibrary(fusion.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_cano)(IAssemblyName_t **, const WCHAR *, DWORD, void *);
    typedef HRESULT (WINAPI *fn_cac)(IAssemblyName_t *, IApplicationContext_t **);
    typedef HRESULT (WINAPI *fn_prebind)(IApplicationContext_t *, IAssemblyName_t *, void *, const WCHAR *, IAssemblyName_t **, void *);
    typedef HRESULT (WINAPI *fn_clear)(void);

    fn_cano pCANO = (fn_cano)GetProcAddress(h, "CreateAssemblyNameObject");
    fn_cac pCAC = (fn_cac)GetProcAddress(h, "CreateApplicationContext");
    fn_prebind pPreBind = (fn_prebind)GetProcAddress(h, "PreBindAssemblyEx");
    fn_clear pClear = (fn_clear)GetProcAddress(h, "ClearDownloadCache");
    CHECK(pCANO && pCAC && pPreBind && pClear, "fusion exports present");
    if (!pCANO || !pCAC || !pPreBind || !pClear) return;

    /* 1a. Hostile guest IAssemblyName QI type confusion test */
    IAssemblyName_t *real_name = NULL;
    HRESULT hr = pCANO(&real_name, L"HostileTestAsm", 2 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
    CHECK(hr == S_OK && real_name != NULL, "CreateAssemblyNameObject ok (hr=0x%08lx)", (unsigned long)hr);

    HostileAsmName hostile = { &g_han_vt, 1, 0 };
    if (real_name) {
        hr = real_name->vt->IsEqual(real_name, (IAssemblyName_t *)&hostile, 0x01 /* ASM_CMPF_NAME */);
        CHECK(hr == S_OK, "IsEqual with hostile QI-all-S_OK IAssemblyName succeeds without type confusion (hr=0x%08lx)", (unsigned long)hr);
        CHECK(hostile.refs == 1, "hostile refcount balanced (%ld)", (long)hostile.refs);

        /* 1a2. Hostile QI returning a REAL live IAssemblyName without AddRef() must not UAF/decrement its refcount */
        IAssemblyName_t *real_victim = NULL;
        CHECK(pCANO(&real_victim, L"VictimAsm", 2, NULL) == S_OK && real_victim != NULL, "CreateAssemblyNameObject(VictimAsm)");
        if (real_victim) {
            HostileForwardObj hf_asm = { &g_hf_vt, 1, real_victim };
            (void)real_name->vt->IsEqual(real_name, (IAssemblyName_t *)&hf_asm, 0x01);
            CHECK(refcount_of(real_victim) == 1, "real IAssemblyName refcount unchanged (1) after hostile-forward QI");
            WCHAR vbuf[64] = {0}; DWORD vcb = sizeof(vbuf);
            CHECK(real_victim->vt->GetProperty(real_victim, 3, vbuf, &vcb) == S_OK && wcscmp(vbuf, L"VictimAsm") == 0,
                  "real IAssemblyName still alive and valid after hostile-forward QI");
            real_victim->vt->Release(real_victim);
        }

        /* 1b. Off-lock unwritable out-pointers on AssemblyName::GetProperty */
        DWORD cb = 64;
        hr = real_name->vt->GetProperty(real_name, 3 /* ASM_NAME_NAME */, ro_page, &cb);
        CHECK(hr == E_POINTER, "AssemblyName::GetProperty(ro_page) == E_POINTER (got 0x%08lx)", (unsigned long)hr);
        WCHAR buf[64] = {0};
        hr = real_name->vt->GetProperty(real_name, 3 /* ASM_NAME_NAME */, buf, (DWORD *)ro_page);
        CHECK(hr == E_INVALIDARG, "AssemblyName::GetProperty(ro pcb) == E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);
        cb = sizeof(buf);
        hr = real_name->vt->GetProperty(real_name, 3 /* ASM_NAME_NAME */, buf, &cb);
        CHECK(hr == S_OK && wcscmp(buf, L"HostileTestAsm") == 0, "AssemblyName::GetProperty still works after bad-ptr calls");
    }

    IApplicationContext_t *ctx = NULL;
    hr = pCAC(NULL, &ctx);
    CHECK(hr == S_OK && ctx != NULL, "CreateApplicationContext ok");
    if (ctx) {
        /* PreBindAssemblyEx with hostile IAssemblyName */
        IAssemblyName_t *post = NULL;
        hr = pPreBind(ctx, (IAssemblyName_t *)&hostile, NULL, NULL, &post, NULL);
        CHECK(FAILED(hr) && post == NULL, "PreBindAssemblyEx with hostile IAssemblyName does not crash (hr=0x%08lx)", (unsigned long)hr);
        CHECK(hostile.refs == 1, "PreBindAssemblyEx left hostile refcount balanced (%ld)", (long)hostile.refs);

        /* 1c. Off-lock unwritable out-pointers on ApplicationContext::Get */
        static const WCHAR kVal[] = L"hello_ctx";
        hr = ctx->vt->Set(ctx, L"MYKEY", (void *)kVal, (DWORD)sizeof(kVal), 0);
        CHECK(hr == S_OK, "ApplicationContext::Set ok");
        DWORD cb = 64;
        hr = ctx->vt->Get(ctx, L"MYKEY", ro_page, &cb, 0);
        CHECK(hr == E_POINTER, "ApplicationContext::Get(ro_page) == E_POINTER (got 0x%08lx)", (unsigned long)hr);
        WCHAR buf[64] = {0};
        hr = ctx->vt->Get(ctx, L"MYKEY", buf, (DWORD *)ro_page, 0);
        CHECK(hr == E_INVALIDARG, "ApplicationContext::Get(ro pcb) == E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);
        cb = sizeof(buf);
        hr = ctx->vt->Get(ctx, L"MYKEY", buf, &cb, 0);
        CHECK(hr == S_OK && wcscmp(buf, L"hello_ctx") == 0, "ApplicationContext::Get still works after bad-ptr calls");
        ctx->vt->Release(ctx);
    }
    if (real_name) real_name->vt->Release(real_name);

    /* 1d. ClearDownloadCache symlink safety test */
    WCHAR tmp[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    WCHAR base[MAX_PATH], target[MAX_PATH], keep[MAX_PATH], loc1[MAX_PATH], asm1[MAX_PATH], dl1[MAX_PATH];
    WCHAR loc2[MAX_PATH], asm2[MAX_PATH], dl2[MAX_PATH], nested[MAX_PATH], dropfile[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    swprintf(base, MAX_PATH, L"%lsfusion_sym_%lu", tmp, (unsigned long)pid);
    swprintf(target, MAX_PATH, L"%ls\\ext_target", base);
    swprintf(keep, MAX_PATH, L"%ls\\keep.txt", target);
    swprintf(loc1, MAX_PATH, L"%ls\\loc1", base);
    swprintf(asm1, MAX_PATH, L"%ls\\assembly", loc1);
    swprintf(dl1, MAX_PATH, L"%ls\\dl3", asm1);
    swprintf(loc2, MAX_PATH, L"%ls\\loc2", base);
    swprintf(asm2, MAX_PATH, L"%ls\\assembly", loc2);
    swprintf(dl2, MAX_PATH, L"%ls\\dl3", asm2);
    swprintf(nested, MAX_PATH, L"%ls\\nested_sym", dl2);
    swprintf(dropfile, MAX_PATH, L"%ls\\drop.tmp", dl2);

    CreateDirectoryW(base, NULL);
    CreateDirectoryW(target, NULL);
    HANDLE hf = CreateFileW(keep, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, "SAFE", 4, &nw, NULL); CloseHandle(hf); }

    CreateDirectoryW(loc1, NULL);
    CreateDirectoryW(asm1, NULL);
    BOOL sym_ok = CreateSymbolicLinkW(dl1, target, SYMBOLIC_LINK_FLAG_DIRECTORY);
    CHECK(sym_ok, "CreateSymbolicLinkW(dl3 -> ext_target) succeeded (gle=%lu)", (unsigned long)GetLastError());

    WCHAR orig_local[MAX_PATH] = {0};
    DWORD orig_len = GetEnvironmentVariableW(L"LOCALAPPDATA", orig_local, MAX_PATH);
    SetEnvironmentVariableW(L"LOCALAPPDATA", loc1);
    hr = pClear();
    CHECK(hr == S_OK, "ClearDownloadCache on symlinked dl3 returned S_OK");
    CHECK(GetFileAttributesW(keep) != INVALID_FILE_ATTRIBUTES, "ClearDownloadCache preserved ext_target\\keep.txt across symlinked dl3");

    /* Also test nested symlink inside real dl3 */
    CreateDirectoryW(loc2, NULL);
    CreateDirectoryW(asm2, NULL);
    CreateDirectoryW(dl2, NULL);
    hf = CreateFileW(dropfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, "DROP", 4, &nw, NULL); CloseHandle(hf); }
    BOOL sym2_ok = CreateSymbolicLinkW(nested, target, SYMBOLIC_LINK_FLAG_DIRECTORY);
    CHECK(sym2_ok, "CreateSymbolicLinkW(nested_sym -> ext_target) succeeded");
    SetEnvironmentVariableW(L"LOCALAPPDATA", loc2);
    hr = pClear();
    CHECK(hr == S_OK, "ClearDownloadCache on real dl3 with nested symlink returned S_OK");
    CHECK(GetFileAttributesW(keep) != INVALID_FILE_ATTRIBUTES, "ClearDownloadCache preserved ext_target\\keep.txt across nested symlink");
    CHECK(GetFileAttributesW(dropfile) == INVALID_FILE_ATTRIBUTES, "ClearDownloadCache removed real drop.tmp inside real dl3");

    if (orig_len > 0 && orig_len < MAX_PATH) SetEnvironmentVariableW(L"LOCALAPPDATA", orig_local);
    else SetEnvironmentVariableW(L"LOCALAPPDATA", NULL);

    RemoveDirectoryW(dl1);
    RemoveDirectoryW(asm1);
    RemoveDirectoryW(loc1);
    RemoveDirectoryW(nested);
    RemoveDirectoryW(dl2);
    RemoveDirectoryW(asm2);
    RemoveDirectoryW(loc2);
    DeleteFileW(keep);
    RemoveDirectoryW(target);
    RemoveDirectoryW(base);
    FreeLibrary(h);
}

/* ---- 2. p2_inst_ext: WIMGetAttributes, NetrJobAdd, ITask / ITaskTrigger off-lock ---- */
typedef struct ITaskTrigger_t ITaskTrigger_t;
typedef struct ITaskTriggerVtbl_t {
    HRESULT (WINAPI *QueryInterface)(ITaskTrigger_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ITaskTrigger_t *);
    ULONG   (WINAPI *Release)(ITaskTrigger_t *);
    HRESULT (WINAPI *SetTrigger)(ITaskTrigger_t *, const void *);
    HRESULT (WINAPI *GetTrigger)(ITaskTrigger_t *, void *);
    HRESULT (WINAPI *GetTriggerString)(ITaskTrigger_t *, WCHAR **);
} ITaskTriggerVtbl_t;
struct ITaskTrigger_t { const ITaskTriggerVtbl_t *vt; };

typedef struct ITask_t ITask_t;
typedef struct ITaskVtbl_t {
    HRESULT (WINAPI *QueryInterface)(ITask_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ITask_t *);
    ULONG   (WINAPI *Release)(ITask_t *);
    HRESULT (WINAPI *CreateTrigger)(ITask_t *, WORD *, ITaskTrigger_t **);
    HRESULT (WINAPI *DeleteTrigger)(ITask_t *, WORD);
    HRESULT (WINAPI *GetTriggerCount)(ITask_t *, WORD *);
    HRESULT (WINAPI *GetTrigger)(ITask_t *, WORD, ITaskTrigger_t **);
    HRESULT (WINAPI *GetTriggerString)(ITask_t *, WORD, WCHAR **);
    HRESULT (WINAPI *GetRunTimes)(ITask_t *, const SYSTEMTIME *, const SYSTEMTIME *, WORD *, SYSTEMTIME **);
    HRESULT (WINAPI *GetNextRunTime)(ITask_t *, SYSTEMTIME *);
    HRESULT (WINAPI *SetIdleWait)(ITask_t *, WORD, WORD);
    HRESULT (WINAPI *GetIdleWait)(ITask_t *, WORD *, WORD *);
    HRESULT (WINAPI *Run)(ITask_t *);
    HRESULT (WINAPI *Terminate)(ITask_t *);
    HRESULT (WINAPI *EditWorkItem)(ITask_t *, HWND, DWORD);
    HRESULT (WINAPI *GetMostRecentRunTime)(ITask_t *, SYSTEMTIME *);
    HRESULT (WINAPI *GetStatus)(ITask_t *, HRESULT *);
    HRESULT (WINAPI *GetExitCode)(ITask_t *, DWORD *);
    HRESULT (WINAPI *SetComment)(ITask_t *, const WCHAR *);
    HRESULT (WINAPI *GetComment)(ITask_t *, WCHAR **);
    HRESULT (WINAPI *SetCreator)(ITask_t *, const WCHAR *);
    HRESULT (WINAPI *GetCreator)(ITask_t *, WCHAR **);
    HRESULT (WINAPI *SetWorkItemData)(ITask_t *, WORD, const BYTE *);
    HRESULT (WINAPI *GetWorkItemData)(ITask_t *, WORD *, BYTE **);
    HRESULT (WINAPI *SetErrorRetryCount)(ITask_t *, WORD);
    HRESULT (WINAPI *GetErrorRetryCount)(ITask_t *, WORD *);
    HRESULT (WINAPI *SetErrorRetryInterval)(ITask_t *, WORD);
    HRESULT (WINAPI *GetErrorRetryInterval)(ITask_t *, WORD *);
    HRESULT (WINAPI *SetFlags)(ITask_t *, DWORD);
    HRESULT (WINAPI *GetFlags)(ITask_t *, DWORD *);
    HRESULT (WINAPI *SetAccountInformation)(ITask_t *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetAccountInformation)(ITask_t *, WCHAR **);
    HRESULT (WINAPI *SetApplicationName)(ITask_t *, const WCHAR *);
    HRESULT (WINAPI *GetApplicationName)(ITask_t *, WCHAR **);
    HRESULT (WINAPI *SetParameters)(ITask_t *, const WCHAR *);
    HRESULT (WINAPI *GetParameters)(ITask_t *, WCHAR **);
    HRESULT (WINAPI *SetWorkingDirectory)(ITask_t *, const WCHAR *);
    HRESULT (WINAPI *GetWorkingDirectory)(ITask_t *, WCHAR **);
    HRESULT (WINAPI *SetPriority)(ITask_t *, DWORD);
    HRESULT (WINAPI *GetPriority)(ITask_t *, DWORD *);
    HRESULT (WINAPI *SetTaskFlags)(ITask_t *, DWORD);
    HRESULT (WINAPI *GetTaskFlags)(ITask_t *, DWORD *);
    HRESULT (WINAPI *SetMaxRunTime)(ITask_t *, DWORD);
    HRESULT (WINAPI *GetMaxRunTime)(ITask_t *, DWORD *);
} ITaskVtbl_t;
struct ITask_t { const ITaskVtbl_t *vt; };

typedef struct ITaskScheduler_t ITaskScheduler_t;
typedef struct ITaskSchedulerVtbl_t {
    HRESULT (WINAPI *QueryInterface)(ITaskScheduler_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ITaskScheduler_t *);
    ULONG   (WINAPI *Release)(ITaskScheduler_t *);
    HRESULT (WINAPI *SetTargetComputer)(ITaskScheduler_t *, const WCHAR *);
    HRESULT (WINAPI *GetTargetComputer)(ITaskScheduler_t *, WCHAR **);
    HRESULT (WINAPI *Enum)(ITaskScheduler_t *, void **);
    HRESULT (WINAPI *Activate)(ITaskScheduler_t *, const WCHAR *, const GUID *, void **);
    HRESULT (WINAPI *Delete)(ITaskScheduler_t *, const WCHAR *);
    HRESULT (WINAPI *NewWorkItem)(ITaskScheduler_t *, const WCHAR *, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *AddWorkItem)(ITaskScheduler_t *, const WCHAR *, void *);
    HRESULT (WINAPI *IsOfType)(ITaskScheduler_t *, const WCHAR *, const GUID *);
} ITaskSchedulerVtbl_t;
struct ITaskScheduler_t { const ITaskSchedulerVtbl_t *vt; };

typedef struct AT_INFO_t {
    DWORD_PTR JobTime;
    DWORD DaysOfMonth;
    BYTE  DaysOfWeek;
    BYTE  Flags;
    WCHAR *Command;
} AT_INFO_t;

static void test_p2_inst_ext(void *ro_page)
{
    /* WIMGetAttributes */
    HMODULE hwim = LoadLibraryA("wimgapi.dll");
    CHECK(hwim != NULL, "LoadLibrary(wimgapi.dll)");
    if (hwim) {
        typedef HANDLE (WINAPI *fn_wcf)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
        typedef BOOL   (WINAPI *fn_wga)(HANDLE, void *, DWORD);
        typedef BOOL   (WINAPI *fn_wch)(HANDLE);
        fn_wcf pWCF = (fn_wcf)GetProcAddress(hwim, "WIMCreateFile");
        fn_wga pWGA = (fn_wga)GetProcAddress(hwim, "WIMGetAttributes");
        fn_wch pWCH = (fn_wch)GetProcAddress(hwim, "WIMCloseHandle");
        CHECK(pWCF && pWGA && pWCH, "wimgapi exports present");
        if (pWCF && pWGA && pWCH) {
            WCHAR tmp[MAX_PATH] = {0}, wimpath[MAX_PATH] = {0};
            GetTempPathW(MAX_PATH, tmp);
            swprintf(wimpath, MAX_PATH, L"%ls\\hardening_d_%lu.wim", tmp, (unsigned long)GetCurrentProcessId());
            DWORD res = 0;
            HANDLE hw = pWCF(wimpath, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 0, &res);
            CHECK(hw != NULL, "WIMCreateFile ok");
            if (hw) {
                CHECK(!pWGA(hw, ro_page, 1024) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "WIMGetAttributes(ro_page) fails cleanly with ERROR_INVALID_PARAMETER");
                BYTE good[1024] = {0};
                CHECK(pWGA(hw, good, sizeof(good)), "WIMGetAttributes(good) succeeds after bad-ptr call");
                pWCH(hw);
            }
            DeleteFileW(wimpath);
        }
        FreeLibrary(hwim);
    }

    /* mstask: NetrJobAdd + ITask / ITaskTrigger getters */
    HMODULE hmst = LoadLibraryA("mstask.dll");
    CHECK(hmst != NULL, "LoadLibrary(mstask.dll)");
    if (hmst) {
        typedef DWORD (WINAPI *fn_nja)(const WCHAR *, const AT_INFO_t *, DWORD *);
        fn_nja pNJA = (fn_nja)GetProcAddress(hmst, "NetrJobAdd");
        if (pNJA) {
            AT_INFO_t ai = { 60000, 0, 0, 0, L"cmd.exe" };
            CHECK(pNJA(NULL, &ai, (DWORD *)ro_page) == ERROR_INVALID_PARAMETER, "NetrJobAdd(ro job_id) rejected");
            DWORD jid = 0;
            CHECK(pNJA(NULL, &ai, &jid) == 0 && jid != 0, "NetrJobAdd(valid) succeeds");
        }
        FreeLibrary(hmst);
    }

    ITaskScheduler_t *sched = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CTaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskScheduler, (void **)&sched);
    CHECK(hr == S_OK && sched != NULL, "CoCreateInstance(CTaskScheduler) ok (hr=0x%08lx)", (unsigned long)hr);
    if (sched) {
        ITask_t *task = NULL;
        hr = sched->vt->NewWorkItem(sched, L"HardeningDTask", &kCLSID_CTask, &kIID_ITask, (void **)&task);
        CHECK(hr == S_OK && task != NULL, "NewWorkItem ok");
        if (task) {
            WORD tidx = 0;
            ITaskTrigger_t *trig = NULL;
            hr = task->vt->CreateTrigger(task, &tidx, &trig);
            CHECK(hr == S_OK && trig != NULL, "CreateTrigger ok");
            if (trig) {
                CHECK(trig->vt->GetTrigger(trig, ro_page) == E_INVALIDARG, "ITaskTrigger::GetTrigger(ro_page) == E_INVALIDARG");
                BYTE tb[64] = {0};
                CHECK(trig->vt->GetTrigger(trig, tb) == S_OK, "ITaskTrigger::GetTrigger(valid) == S_OK");
                trig->vt->Release(trig);
            }
            WORD dl = 0;
            CHECK(task->vt->GetTriggerCount(task, (WORD *)ro_page) == E_INVALIDARG, "ITask::GetTriggerCount(ro)");
            CHECK(task->vt->GetTrigger(task, 0, (ITaskTrigger_t **)ro_page) == E_INVALIDARG, "ITask::GetTrigger(ro)");
            CHECK(task->vt->GetIdleWait(task, (WORD *)ro_page, &dl) == E_INVALIDARG, "ITask::GetIdleWait(ro)");
            CHECK(task->vt->GetStatus(task, (HRESULT *)ro_page) == E_INVALIDARG, "ITask::GetStatus(ro)");
            CHECK(task->vt->GetExitCode(task, (DWORD *)ro_page) == E_INVALIDARG, "ITask::GetExitCode(ro)");
            CHECK(task->vt->GetFlags(task, (DWORD *)ro_page) == E_INVALIDARG, "ITask::GetFlags(ro)");
            CHECK(task->vt->GetPriority(task, (DWORD *)ro_page) == E_INVALIDARG, "ITask::GetPriority(ro)");
            CHECK(task->vt->GetTaskFlags(task, (DWORD *)ro_page) == E_INVALIDARG, "ITask::GetTaskFlags(ro)");
            CHECK(task->vt->GetMaxRunTime(task, (DWORD *)ro_page) == E_INVALIDARG, "ITask::GetMaxRunTime(ro)");
            WORD cnt = 0;
            CHECK(task->vt->GetTriggerCount(task, &cnt) == S_OK && cnt == 1, "ITask::GetTriggerCount(valid) == 1");
            /* Finding 2 pin: AddWorkItem rejects hostile QI and hostile-forward real ITask without decrementing refcount */
            CHECK(sched->vt->AddWorkItem(sched, L"HostileTaskA", &g_hostile_qi_obj) == E_INVALIDARG,
                  "ITaskScheduler::AddWorkItem(hostile QI) == E_INVALIDARG");
            HostileForwardObj hf_task = { &g_hf_vt, 1, task };
            CHECK(sched->vt->AddWorkItem(sched, L"HostileTaskB", &hf_task) == E_INVALIDARG,
                  "ITaskScheduler::AddWorkItem(hostile-forward real ITask) == E_INVALIDARG");
            CHECK(refcount_of(task) == 1, "real ITask refcount unchanged (1) after hostile-forward AddWorkItem");
            task->vt->Release(task);
        }
        sched->vt->Release(sched);
    }
}

/* ---- 3. p3_adsldpc: LdapGetNextPageS off-lock total_count ---- */
static void test_p3_adsldpc(void *ro_page)
{
    HMODULE h = LoadLibraryA("adsldpc.dll");
    CHECK(h != NULL, "LoadLibrary(adsldpc.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_open)(const WCHAR *, const WCHAR *, void **, void *, DWORD);
    typedef void    (WINAPI *fn_close)(void *);
    typedef HRESULT (WINAPI *fn_initpage)(void *, const WCHAR *, ULONG, const WCHAR *, WCHAR **, ULONG, void **, void **, ULONG, ULONG, void *, void **);
    typedef HRESULT (WINAPI *fn_nextpage)(void *, void *, void *, ULONG, ULONG *, void **);
    typedef HRESULT (WINAPI *fn_abandon)(void *, void *);

    fn_open pOpen = (fn_open)GetProcAddress(h, "LdapOpenObject");
    fn_close pClose = (fn_close)GetProcAddress(h, "LdapCloseObject");
    fn_initpage pInit = (fn_initpage)GetProcAddress(h, "LdapSearchInitPage");
    fn_nextpage pNext = (fn_nextpage)GetProcAddress(h, "LdapGetNextPageS");
    fn_abandon pAbandon = (fn_abandon)GetProcAddress(h, "LdapSearchAbandonPage");
    CHECK(pOpen && pClose && pInit && pNext && pAbandon, "adsldpc exports present");
    if (!pOpen || !pClose || !pInit || !pNext || !pAbandon) { FreeLibrary(h); return; }

    void *ld = NULL;
    HRESULT hr = pOpen(L"localhost", L"localhost", &ld, NULL, 389);
    CHECK(hr == S_OK && ld != NULL, "LdapOpenObject ok");
    if (ld) {
        void *srch = NULL;
        hr = pInit(ld, L"", 0, L"(objectClass=*)", NULL, 0, NULL, NULL, 0, 0, NULL, &srch);
        CHECK(hr == S_OK && srch != NULL, "LdapSearchInitPage ok");
        if (srch) {
            CHECK(pNext(ld, srch, NULL, 10, NULL, (void **)ro_page) == E_POINTER, "LdapGetNextPageS(ro res) == E_POINTER");
            void *msg = NULL;
            hr = pNext(ld, srch, NULL, 10, (ULONG *)ro_page, &msg);
            CHECK(hr == S_OK || hr == (HRESULT)0x8007205E, "LdapGetNextPageS(ro total_count) safe (hr=0x%08lx)", (unsigned long)hr);
            pAbandon(ld, srch);
        }
        pClose(ld);
    }
    FreeLibrary(h);
}

/* ---- 4. combase_internal_ext & combase_winrt_co_ext bad-vtable / NULL-slot / QI-confusion ---- */
static void test_combase(void *noaccess_page)
{
    HMODULE h = LoadLibraryA("combase.dll");
    CHECK(h != NULL, "LoadLibrary(combase.dll)");
    if (!h) return;

    GenericObj bad_vtbl_obj = { noaccess_page, 1 };
    GenericVtbl unread_fn_vt = { { noaccess_page, noaccess_page, noaccess_page, noaccess_page, noaccess_page, noaccess_page } };
    GenericObj unread_fn_obj = { &unread_fn_vt, 1 };

    typedef HRESULT (WINAPI *fn_marshal)(void *, const GUID *, void *, DWORD, DWORD, void *);
    typedef HRESULT (WINAPI *fn_sta_inv)(void *, DWORD, void *, void *, void *, DWORD *);
    typedef HRESULT (WINAPI *fn_stub_inv)(void *, void *, void *, void *, void *, DWORD *);
    typedef HRESULT (WINAPI *fn_reg_surr)(void *);
    typedef HRESULT (WINAPI *fn_reg_disc)(const GUID *, DWORD, void *, void *, void *, void **);
    typedef ULONG   (WINAPI *fn_agg_rel)(void *);
    typedef HRESULT (WINAPI *fn_agg_seth)(void *, void *);
    typedef HRESULT (WINAPI *fn_std_upd)(void *, DWORD);
    typedef HRESULT (WINAPI *fn_set_cancel)(void *);
    typedef HRESULT (WINAPI *fn_push_sd)(void *);
    typedef HRESULT (WINAPI *fn_create_ctx)(void *, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_reactivate)(void *, void *);

    fn_marshal pMarshal = (fn_marshal)GetProcAddress(h, "InternalMarshalObjRef");
    fn_sta_inv pStaInv = (fn_sta_inv)GetProcAddress(h, "InternalSTAInvoke");
    fn_stub_inv pStubInv = (fn_stub_inv)GetProcAddress(h, "InternalStubInvoke");
    fn_reg_surr pRegSurr = (fn_reg_surr)GetProcAddress(h, "InternalCoRegisterSurrogatedObject");
    fn_reg_disc pRegDisc = (fn_reg_disc)GetProcAddress(h, "InternalCoRegisterDisconnectCallback");
    fn_agg_rel pAggRel = (fn_agg_rel)GetProcAddress(h, "InternalCAggIdRelease");
    fn_agg_seth pAggSetH = (fn_agg_seth)GetProcAddress(h, "InternalCAggIdSetHandler");
    fn_std_upd pStdUpd = (fn_std_upd)GetProcAddress(h, "InternalCStdIdentityUpdateFlags");

    BYTE objref_buf[128] = {0};
    BYTE rpc_msg[128] = {0};
    DWORD fault = 0;
    void *cookie = NULL;

    if (pMarshal) {
        CHECK(pMarshal(objref_buf, &kIID_IUnknown, &bad_vtbl_obj, 0, 3, NULL) == E_INVALIDARG, "InternalMarshalObjRef(bad vtbl)");
        CHECK(pMarshal(objref_buf, &kIID_IUnknown, &unread_fn_obj, 0, 3, NULL) == E_INVALIDARG, "InternalMarshalObjRef(unreadable fn)");
    }
    if (pStaInv) {
        CHECK(pStaInv(rpc_msg, 0, &g_null_slot3_obj, &g_hostile_qi_obj, NULL, &fault) == E_INVALIDARG, "InternalSTAInvoke(null slot5)");
        CHECK(pStaInv(rpc_msg, 0, &unread_fn_obj, &g_hostile_qi_obj, NULL, &fault) == E_INVALIDARG, "InternalSTAInvoke(unreadable fn)");
    }
    if (pStubInv) {
        CHECK(pStubInv(rpc_msg, NULL, &g_null_slot3_obj, &g_hostile_qi_obj, NULL, &fault) == E_INVALIDARG, "InternalStubInvoke(null slot5)");
    }
    if (pRegSurr) CHECK(pRegSurr(&unread_fn_obj) == E_INVALIDARG, "InternalCoRegisterSurrogatedObject(unreadable fn)");
    if (pRegDisc) CHECK(pRegDisc(&kIID_IUnknown, 0, &unread_fn_obj, (void *)ok_qi, NULL, &cookie) == E_INVALIDARG, "InternalCoRegisterDisconnectCallback(unreadable fn)");
    if (pAggRel) CHECK(pAggRel(&unread_fn_obj) == 0, "InternalCAggIdRelease(unreadable fn) == 0");
    typedef HRESULT (WINAPI *fn_create_stdid)(void *, DWORD, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_create_aggid)(const GUID *, DWORD, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_deactivate)(void *, void **);
    fn_create_stdid pCreateStdId = (fn_create_stdid)GetProcAddress(h, "InternalCreateIdentityHandler");
    fn_create_aggid pCreateAggId = (fn_create_aggid)GetProcAddress(h, "InternalCreateCAggId");
    fn_deactivate pDeact = (fn_deactivate)GetProcAddress(h, "CoDeactivateObject");

    if (pAggSetH) {
        CHECK(pAggSetH(&g_hostile_qi_obj, NULL) == E_INVALIDARG, "InternalCAggIdSetHandler(hostile QI) rejected without type confusion");
        if (pCreateAggId) {
            void *real_agg = NULL;
            if (pCreateAggId(&kCLSID_CTask, 0, NULL, &kIID_IUnknown, &real_agg) == S_OK && real_agg) {
                HostileForwardObj hf_agg = { &g_hf_vt, 1, real_agg };
                CHECK(pAggSetH(&hf_agg, NULL) == E_INVALIDARG, "InternalCAggIdSetHandler(hostile-forward real AggId) rejected");
                CHECK(refcount_of(real_agg) == 1, "real AggIdHandler refcount unchanged (1) after hostile-forward QI");
                ((IUnknown *)real_agg)->lpVtbl->Release((IUnknown *)real_agg);
            }
        }
    }
    if (pStdUpd) {
        CHECK(pStdUpd(&g_hostile_qi_obj, 1) == E_INVALIDARG, "InternalCStdIdentityUpdateFlags(hostile QI) rejected without type confusion");
        if (pCreateStdId) {
            void *real_std = NULL;
            if (pCreateStdId(NULL, 0, NULL, 0, &kIID_IUnknown, &real_std) == S_OK && real_std) {
                HostileForwardObj hf_std = { &g_hf_vt, 1, real_std };
                CHECK(pStdUpd(&hf_std, 1) == E_INVALIDARG, "InternalCStdIdentityUpdateFlags(hostile-forward real StdId) rejected");
                CHECK(refcount_of(real_std) == 1, "real StdIdentityHandler refcount unchanged (1) after hostile-forward QI");
                ((IUnknown *)real_std)->lpVtbl->Release((IUnknown *)real_std);
            }
        }
    }

    fn_set_cancel pSetCancel = (fn_set_cancel)GetProcAddress(h, "CoSetCancelObject");
    fn_push_sd pPushSD = (fn_push_sd)GetProcAddress(h, "CoPushServiceDomain");
    fn_create_ctx pCreateCtx = (fn_create_ctx)GetProcAddress(h, "CoCreateObjectInContext");
    fn_reactivate pReact = (fn_reactivate)GetProcAddress(h, "CoReactivateObject");
    void *ppv = NULL;

    if (pSetCancel) {
        CHECK(pSetCancel(&unread_fn_obj) == E_INVALIDARG, "CoSetCancelObject(unreadable fn)");
        CHECK(pSetCancel(&g_null_qi_obj) == E_INVALIDARG, "CoSetCancelObject(null QI slot)");
    }
    if (pPushSD) CHECK(pPushSD(&unread_fn_obj) == E_INVALIDARG, "CoPushServiceDomain(unreadable fn)");
    if (pCreateCtx) CHECK(pCreateCtx(&unread_fn_obj, NULL, &kIID_IUnknown, &ppv) == E_INVALIDARG, "CoCreateObjectInContext(unreadable fn)");
    if (pReact) {
        CHECK(pReact(&unread_fn_obj, &g_hostile_qi_obj) == E_INVALIDARG, "CoReactivateObject(unreadable fn)");
        CHECK(pReact(&g_hostile_qi_obj, &g_hostile_qi_obj) == E_INVALIDARG, "CoReactivateObject(hostile cookie QI)");
        if (pDeact) {
            void *real_cookie = NULL;
            if (pDeact(&g_hostile_qi_obj, &real_cookie) == S_OK && real_cookie) {
                HostileForwardObj hf_ck = { &g_hf_vt, 1, real_cookie };
                CHECK(pReact(&g_hostile_qi_obj, &hf_ck) == E_INVALIDARG, "CoReactivateObject(hostile-forward real cookie) rejected");
                CHECK(refcount_of(real_cookie) == 1, "real DeactivationCookie refcount unchanged (1)");
                CHECK(pReact(&g_hostile_qi_obj, real_cookie) == S_OK, "real CoReactivateObject still succeeds");
                ((IUnknown *)real_cookie)->lpVtbl->Release((IUnknown *)real_cookie);
            }
        }
    }
}

/* ---- 5. mfsource & mfsession bad-vtable / NULL-slot / hostile-QI COM checks ---- */
typedef struct IMFSourceResolver_t IMFSourceResolver_t;
typedef struct IMFSourceResolverVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IMFSourceResolver_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFSourceResolver_t *);
    ULONG   (WINAPI *Release)(IMFSourceResolver_t *);
    HRESULT (WINAPI *CreateObjectFromURL)(IMFSourceResolver_t *, const WCHAR *, DWORD, void *, DWORD *, void **);
    HRESULT (WINAPI *CreateObjectFromByteStream)(IMFSourceResolver_t *, void *, const WCHAR *, DWORD, void *, DWORD *, void **);
    HRESULT (WINAPI *BeginCreateObjectFromURL)(IMFSourceResolver_t *, const WCHAR *, DWORD, void *, void **, void *, void *);
    HRESULT (WINAPI *EndCreateObjectFromURL)(IMFSourceResolver_t *, void *, DWORD *, void **);
    HRESULT (WINAPI *BeginCreateObjectFromByteStream)(IMFSourceResolver_t *, void *, const WCHAR *, DWORD, void *, void **, void *, void *);
    HRESULT (WINAPI *EndCreateObjectFromByteStream)(IMFSourceResolver_t *, void *, DWORD *, void **);
    HRESULT (WINAPI *CancelObjectCreation)(IMFSourceResolver_t *, void *);
} IMFSourceResolverVtbl_t;
struct IMFSourceResolver_t { const IMFSourceResolverVtbl_t *vt; };

typedef struct IMFPresentationClock_t IMFPresentationClock_t;
typedef struct IMFPresentationClockVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IMFPresentationClock_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFPresentationClock_t *);
    ULONG   (WINAPI *Release)(IMFPresentationClock_t *);
    HRESULT (WINAPI *GetClockCharacteristics)(IMFPresentationClock_t *, DWORD *);
    HRESULT (WINAPI *GetCorrelatedTime)(IMFPresentationClock_t *, DWORD, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *GetContinuityKey)(IMFPresentationClock_t *, DWORD *);
    HRESULT (WINAPI *GetState)(IMFPresentationClock_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetProperties)(IMFPresentationClock_t *, void *);
    HRESULT (WINAPI *SetTimeSource)(IMFPresentationClock_t *, void *);
    HRESULT (WINAPI *GetTimeSource)(IMFPresentationClock_t *, void **);
    HRESULT (WINAPI *GetTime)(IMFPresentationClock_t *, LONGLONG *);
    HRESULT (WINAPI *AddClockStateSink)(IMFPresentationClock_t *, void *);
    HRESULT (WINAPI *RemoveClockStateSink)(IMFPresentationClock_t *, void *);
    HRESULT (WINAPI *Start)(IMFPresentationClock_t *, LONGLONG);
    HRESULT (WINAPI *Stop)(IMFPresentationClock_t *);
    HRESULT (WINAPI *Pause)(IMFPresentationClock_t *);
} IMFPresentationClockVtbl_t;
struct IMFPresentationClock_t { const IMFPresentationClockVtbl_t *vt; };

typedef struct IMFTimer_t IMFTimer_t;
typedef struct IMFTimerVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IMFTimer_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFTimer_t *);
    ULONG   (WINAPI *Release)(IMFTimer_t *);
    HRESULT (WINAPI *SetTimer)(IMFTimer_t *, DWORD, LONGLONG, void *, void *, void **);
    HRESULT (WINAPI *CancelTimer)(IMFTimer_t *, void *);
} IMFTimerVtbl_t;
struct IMFTimer_t { const IMFTimerVtbl_t *vt; };

typedef struct IMFTopology_t IMFTopology_t;
typedef struct IMFTopologyVtbl_t {
    void *attrs[33];
    HRESULT (WINAPI *GetTopologyID)(IMFTopology_t *, ULONGLONG *);
    HRESULT (WINAPI *AddNode)(IMFTopology_t *, void *);
    HRESULT (WINAPI *RemoveNode)(IMFTopology_t *, void *);
    HRESULT (WINAPI *GetNodeCount)(IMFTopology_t *, WORD *);
    HRESULT (WINAPI *GetNode)(IMFTopology_t *, WORD, void **);
    HRESULT (WINAPI *Clear)(IMFTopology_t *);
    HRESULT (WINAPI *CloneFrom)(IMFTopology_t *, void *);
} IMFTopologyVtbl_t;
struct IMFTopology_t { const IMFTopologyVtbl_t *vt; };

typedef struct IMFTopologyNode_t IMFTopologyNode_t;
typedef struct IMFTopologyNodeVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IMFTopologyNode_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFTopologyNode_t *);
    ULONG   (WINAPI *Release)(IMFTopologyNode_t *);
    void *attrs_rest[24];
    HRESULT (WINAPI *SetUnknown)(IMFTopologyNode_t *, const GUID *, void *);
    void *attrs_tail[5];
    HRESULT (WINAPI *SetObject)(IMFTopologyNode_t *, void *);
    HRESULT (WINAPI *GetObject)(IMFTopologyNode_t *, void **);
    HRESULT (WINAPI *GetNodeType)(IMFTopologyNode_t *, DWORD *);
    void *node_mid[4];
    HRESULT (WINAPI *ConnectOutput)(IMFTopologyNode_t *, DWORD, void *, DWORD);
} IMFTopologyNodeVtbl_t;
struct IMFTopologyNode_t { const IMFTopologyNodeVtbl_t *vt; };

typedef struct IMFPresentationDescriptor_t IMFPresentationDescriptor_t;
typedef struct IMFPresentationDescriptorVtbl_t {
    void *attrs[33];
    HRESULT (WINAPI *GetStreamDescriptorCount)(IMFPresentationDescriptor_t *, DWORD *);
    HRESULT (WINAPI *GetStreamDescriptorByIndex)(IMFPresentationDescriptor_t *, DWORD, BOOL *, void **);
    HRESULT (WINAPI *SelectStream)(IMFPresentationDescriptor_t *, DWORD);
    HRESULT (WINAPI *DeselectStream)(IMFPresentationDescriptor_t *, DWORD);
    HRESULT (WINAPI *Clone)(IMFPresentationDescriptor_t *, IMFPresentationDescriptor_t **);
} IMFPresentationDescriptorVtbl_t;
struct IMFPresentationDescriptor_t { const IMFPresentationDescriptorVtbl_t *vt; };

typedef struct IMFMediaSource_t IMFMediaSource_t;
typedef struct IMFMediaSourceVtbl_t {
    void *meg[7];
    HRESULT (WINAPI *GetCharacteristics)(IMFMediaSource_t *, DWORD *);
    HRESULT (WINAPI *CreatePresentationDescriptor)(IMFMediaSource_t *, IMFPresentationDescriptor_t **);
    void *rest[3];
    HRESULT (WINAPI *Shutdown)(IMFMediaSource_t *);
} IMFMediaSourceVtbl_t;
struct IMFMediaSource_t { const IMFMediaSourceVtbl_t *vt; };

typedef struct IMFMediaSession_t IMFMediaSession_t;
typedef struct IMFMediaSessionVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IMFMediaSession_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFMediaSession_t *);
    ULONG   (WINAPI *Release)(IMFMediaSession_t *);
    HRESULT (WINAPI *GetEvent)(IMFMediaSession_t *, DWORD, void **);
    void *meg_rest[3];
    HRESULT (WINAPI *SetTopology)(IMFMediaSession_t *, DWORD, void *);
    void *sess_mid[4];
    HRESULT (WINAPI *Close)(IMFMediaSession_t *);
    HRESULT (WINAPI *Shutdown)(IMFMediaSession_t *);
} IMFMediaSessionVtbl_t;
struct IMFMediaSession_t { const IMFMediaSessionVtbl_t *vt; };

typedef struct IMFQualityManager_t IMFQualityManager_t;
typedef struct IMFQualityManagerVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IMFQualityManager_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFQualityManager_t *);
    ULONG   (WINAPI *Release)(IMFQualityManager_t *);
    HRESULT (WINAPI *NotifyTopology)(IMFQualityManager_t *, void *);
    HRESULT (WINAPI *NotifyPresentationClock)(IMFQualityManager_t *, void *);
} IMFQualityManagerVtbl_t;
struct IMFQualityManager_t { const IMFQualityManagerVtbl_t *vt; };

static HRESULT WINAPI dummy_cb_params(void *s, DWORD *f, DWORD *q) { (void)s; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI dummy_cb_invoke(void *s, void *r) { (void)s; (void)r; return S_OK; }
static GenericVtbl g_dummy_cb_vt = { { (void *)ok_qi, (void *)ok_addref, (void *)ok_release, (void *)dummy_cb_params, (void *)dummy_cb_invoke } };
static GenericObj g_dummy_cb_obj = { &g_dummy_cb_vt, 100 };

/* Finding 3 pin: Partial IMFActivate with valid slot 33 (ActivateObject) and NULL slot 34 (ShutdownObject). */
typedef struct PartialActivateObj {
    const GenericVtbl *vt;
    LONG refs;
    void *real_sink;
    DWORD activate_calls;
} PartialActivateObj;

static HRESULT WINAPI pa_qi(void *self, const GUID *iid, void **out)
{
    static const GUID kIID_IMFActivate = {0x7fee9e9a,0x4a89,0x47a6,{0x89,0x9c,0xb6,0xa5,0x3a,0x70,0xfb,0x67}};
    if (!out) return E_POINTER;
    if (memcmp(iid, &kIID_IUnknown, 16) == 0 || memcmp(iid, &kIID_IMFActivate, 16) == 0) {
        *out = self;
        InterlockedIncrement(&((PartialActivateObj *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI pa_activate(void *self, const GUID *iid, void **out)
{
    PartialActivateObj *p = (PartialActivateObj *)self;
    p->activate_calls++;
    IUnknown *s = (IUnknown *)p->real_sink;
    return s->lpVtbl->QueryInterface(s, iid, out);
}

static void test_mf(void *ro_page, void *noaccess_page)
{
    HMODULE hplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf   = LoadLibraryA("mf.dll");
    CHECK(hplat && hmf, "LoadLibrary(mfplat.dll, mf.dll)");
    if (!hplat || !hmf) return;

    typedef HRESULT (WINAPI *fn_startup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_shutdown)(void);
    fn_startup pStart = (fn_startup)GetProcAddress(hplat, "MFStartup");
    fn_shutdown pShut = (fn_shutdown)GetProcAddress(hplat, "MFShutdown");
    if (pStart) pStart(0x20070, 0);

    GenericObj bad_vtbl_obj = { noaccess_page, 1 };
    GenericVtbl unread_fn_vt = { { noaccess_page, noaccess_page, noaccess_page, noaccess_page, noaccess_page } };
    GenericObj unread_fn_obj = { &unread_fn_vt, 1 };

    /* mfsource exports */
    typedef HRESULT (WINAPI *fn_bs_on_s)(void *, void **);
    typedef HRESULT (WINAPI *fn_s_on_bs_ex)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_bs_wrap)(void *, void **);
    typedef HRESULT (WINAPI *fn_reg_sh)(const WCHAR *, void *);
    typedef HRESULT (WINAPI *fn_reg_bsh)(const WCHAR *, const WCHAR *, void *);
    typedef HRESULT (WINAPI *fn_create_sr)(IMFSourceResolver_t **);
    typedef HRESULT (WINAPI *fn_create_pd)(DWORD, void **, IMFPresentationDescriptor_t **);

    fn_bs_on_s pBsOnS      = (fn_bs_on_s)GetProcAddress(hplat, "MFCreateMFByteStreamOnStream");
    fn_bs_on_s pBsOnSEx    = (fn_bs_on_s)GetProcAddress(hplat, "MFCreateMFByteStreamOnStreamEx");
    fn_s_on_bs_ex pSOnBs   = (fn_s_on_bs_ex)GetProcAddress(hplat, "MFCreateStreamOnMFByteStreamEx");
    fn_bs_wrap pWrap       = (fn_bs_wrap)GetProcAddress(hplat, "MFCreateMFByteStreamWrapper");
    fn_reg_sh pRegSH       = (fn_reg_sh)GetProcAddress(hplat, "MFRegisterLocalSchemeHandler");
    fn_reg_bsh pRegBSH     = (fn_reg_bsh)GetProcAddress(hplat, "MFRegisterLocalByteStreamHandler");
    fn_create_sr pCreateSR = (fn_create_sr)GetProcAddress(hplat, "MFCreateSourceResolver");
    fn_create_pd pCreatePD = (fn_create_pd)GetProcAddress(hplat, "MFCreatePresentationDescriptor");

    void *out = NULL;
    if (pBsOnS) {
        CHECK(pBsOnS(&g_null_slot3_obj, &out) == E_INVALIDARG, "MFCreateMFByteStreamOnStream(null slot3) == E_INVALIDARG");
        CHECK(pBsOnS(&bad_vtbl_obj, &out) == E_INVALIDARG, "MFCreateMFByteStreamOnStream(bad vtbl) == E_INVALIDARG");
    }
    if (pBsOnSEx) {
        CHECK(pBsOnSEx(&bad_vtbl_obj, &out) == E_INVALIDARG, "MFCreateMFByteStreamOnStreamEx(bad vtbl) == E_INVALIDARG");
        CHECK(pBsOnSEx(&unread_fn_obj, &out) == E_INVALIDARG, "MFCreateMFByteStreamOnStreamEx(unreadable fn) == E_INVALIDARG");
    }
    if (pSOnBs) {
        CHECK(pSOnBs(&g_null_slot3_obj, &kIID_IStream, &out) == E_INVALIDARG, "MFCreateStreamOnMFByteStreamEx(null slot3) == E_INVALIDARG");
        CHECK(pSOnBs(&bad_vtbl_obj, &kIID_IStream, &out) == E_INVALIDARG, "MFCreateStreamOnMFByteStreamEx(bad vtbl) == E_INVALIDARG");
    }
    if (pWrap) {
        CHECK(pWrap(&g_null_slot3_obj, &out) == E_INVALIDARG, "MFCreateMFByteStreamWrapper(null slot3) == E_INVALIDARG");
        CHECK(pWrap(&bad_vtbl_obj, &out) == E_INVALIDARG, "MFCreateMFByteStreamWrapper(bad vtbl) == E_INVALIDARG");
    }
    if (pRegSH) CHECK(pRegSH(L"xtest:", &g_null_slot3_obj) == E_INVALIDARG, "MFRegisterLocalSchemeHandler(null slot33) == E_INVALIDARG");
    if (pRegBSH) CHECK(pRegBSH(L".xtest", NULL, &g_null_slot3_obj) == E_INVALIDARG, "MFRegisterLocalByteStreamHandler(null slot33) == E_INVALIDARG");

    /* Finding 4 pin: PresentationDescriptor::Clone with unwritable out */
    if (pCreatePD) {
        IMFPresentationDescriptor_t *pd = NULL, *pd2 = NULL;
        CHECK(pCreatePD(0, NULL, &pd) == S_OK && pd != NULL, "MFCreatePresentationDescriptor(0) ok");
        if (pd) {
            CHECK(pd->vt->Clone(pd, (IMFPresentationDescriptor_t **)ro_page) == E_POINTER,
                  "PresentationDescriptor::Clone(ro_page) == E_POINTER");
            CHECK(pd->vt->Clone(pd, &pd2) == S_OK && pd2 != NULL, "PresentationDescriptor::Clone(valid) == S_OK");
            if (pd2) ((IUnknown *)pd2)->lpVtbl->Release((IUnknown *)pd2);
            ((IUnknown *)pd)->lpVtbl->Release((IUnknown *)pd);
        }
    }

    if (pCreateSR) {
        IMFSourceResolver_t *sr = NULL;
        HRESULT hr = pCreateSR(&sr);
        CHECK(hr == S_OK && sr != NULL, "MFCreateSourceResolver ok");
        if (sr) {
            DWORD otype = 0;
            CHECK(sr->vt->CreateObjectFromByteStream(sr, &g_null_slot3_obj, NULL, 1, NULL, &otype, &out) == E_INVALIDARG,
                  "SourceResolver::CreateObjectFromByteStream(null slot3) == E_INVALIDARG");
            CHECK(sr->vt->BeginCreateObjectFromURL(sr, L"xtest://a", 1, NULL, NULL, &g_null_slot3_obj, NULL) == E_INVALIDARG,
                  "SourceResolver::BeginCreateObjectFromURL(null slot3 cb) == E_INVALIDARG");
            CHECK(sr->vt->CancelObjectCreation(sr, &bad_vtbl_obj) == E_INVALIDARG,
                  "SourceResolver::CancelObjectCreation(bad vtbl) == E_INVALIDARG");
            /* Finding 2 pin: hostile QI passed to CancelObjectCreation */
            CHECK(sr->vt->CancelObjectCreation(sr, &g_hostile_qi_obj) == E_INVALIDARG,
                  "SourceResolver::CancelObjectCreation(hostile QI) == E_INVALIDARG");
            sr->vt->Release(sr);
        }
    }

    /* mfsession exports */
    typedef HRESULT (WINAPI *fn_getsvc)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_shutobj)(void *);
    typedef HRESULT (WINAPI *fn_reqpe)(void *);
    typedef HRESULT (WINAPI *fn_node_ct)(void *, DWORD, BOOL, void **);
    typedef HRESULT (WINAPI *fn_clk)(IMFPresentationClock_t **);
    typedef HRESULT (WINAPI *fn_ts)(void **);
    typedef HRESULT (WINAPI *fn_topo)(IMFTopology_t **);
    typedef HRESULT (WINAPI *fn_node)(DWORD, IMFTopologyNode_t **);
    typedef HRESULT (WINAPI *fn_qm)(IMFQualityManager_t **);
    typedef HRESULT (WINAPI *fn_sess)(void *, IMFMediaSession_t **);
    typedef HRESULT (WINAPI *fn_audsink)(void *, void **);

    fn_getsvc pGetSvc     = (fn_getsvc)GetProcAddress(hmf, "MFGetService");
    fn_shutobj pShutObj   = (fn_shutobj)GetProcAddress(hmf, "MFShutdownObject");
    fn_reqpe pReqPE       = (fn_reqpe)GetProcAddress(hmf, "MFRequireProtectedEnvironment");
    fn_node_ct pNodeCT    = (fn_node_ct)GetProcAddress(hmf, "MFGetTopoNodeCurrentType");
    fn_clk pCreateClk     = (fn_clk)GetProcAddress(hmf, "MFCreatePresentationClock");
    fn_ts pCreateTS       = (fn_ts)GetProcAddress(hplat, "MFCreateSystemTimeSource");
    fn_topo pCreateTopo   = (fn_topo)GetProcAddress(hmf, "MFCreateTopology");
    fn_node pCreateNode   = (fn_node)GetProcAddress(hmf, "MFCreateTopologyNode");
    fn_qm pCreateQM       = (fn_qm)GetProcAddress(hmf, "MFCreateStandardQualityManager");
    fn_sess pCreateSess   = (fn_sess)GetProcAddress(hmf, "MFCreateMediaSession");
    fn_audsink pAudSink   = (fn_audsink)GetProcAddress(hmf, "MFCreateAudioRenderer");

    if (pCreateSess) {
        IMFMediaSession_t *sess = NULL;
        CHECK(pCreateSess(NULL, (IMFMediaSession_t **)ro_page) == E_POINTER, "MFCreateMediaSession(ro out) == E_POINTER");
        CHECK(pCreateSess(&bad_vtbl_obj, &sess) == E_INVALIDARG && sess == NULL, "MFCreateMediaSession(bad config) == E_INVALIDARG");
    }
    if (pGetSvc) {
        CHECK(FAILED(pGetSvc(&bad_vtbl_obj, &kIID_IMFGetService, &kIID_IUnknown, &out)), "MFGetService(bad vtbl) fails safely");
        CHECK(FAILED(pGetSvc(&unread_fn_obj, &kIID_IMFGetService, &kIID_IUnknown, &out)), "MFGetService(unreadable fn) fails safely");
        CHECK(pGetSvc(&g_bad_svc_obj, &kIID_IMFGetService, &kIID_IUnknown, &out) == E_UNEXPECTED, "MFGetService(returned NULL slot3) == E_UNEXPECTED");
    }
    if (pShutObj) {
        CHECK(pShutObj(&bad_vtbl_obj) == E_INVALIDARG, "MFShutdownObject(bad vtbl) == E_INVALIDARG");
        CHECK(pShutObj(&g_bad_svc_obj) == S_OK, "MFShutdownObject(returned NULL slot3) safe");
    }
    if (pReqPE) {
        CHECK(pReqPE(&bad_vtbl_obj) == E_INVALIDARG, "MFRequireProtectedEnvironment(bad vtbl) == E_INVALIDARG");
        CHECK(pReqPE(&g_null_slot3_obj) == E_INVALIDARG, "MFRequireProtectedEnvironment(null slot3) == E_INVALIDARG");
    }
    if (pNodeCT) {
        CHECK(pNodeCT(&bad_vtbl_obj, 0, TRUE, &out) == E_INVALIDARG, "MFGetTopoNodeCurrentType(bad vtbl) == E_INVALIDARG");
        CHECK(pNodeCT(&g_null_slot3_obj, 0, TRUE, &out) == E_INVALIDARG, "MFGetTopoNodeCurrentType(null slot3) == E_INVALIDARG");
    }
    if (pCreateClk) {
        IMFPresentationClock_t *clk = NULL;
        if (pCreateClk(&clk) == S_OK && clk) {
            CHECK(clk->vt->SetTimeSource(clk, &g_null_slot3_obj) == E_INVALIDARG, "PresentationClock::SetTimeSource(null slot3)");
            CHECK(clk->vt->AddClockStateSink(clk, &g_null_slot3_obj) == E_INVALIDARG, "PresentationClock::AddClockStateSink(null slot3)");
            if (pCreateTS) {
                void *ts = NULL;
                if (pCreateTS(&ts) == S_OK && ts) {
                    clk->vt->SetTimeSource(clk, ts);
                    ((IUnknown *)ts)->lpVtbl->Release((IUnknown *)ts);
                }
            }
            IMFTimer_t *tmr = NULL;
            if (clk->vt->QueryInterface(clk, &kIID_IMFTimer, (void **)&tmr) == S_OK && tmr) {
                CHECK(tmr->vt->SetTimer(tmr, 1, 10000, &g_null_slot3_obj, NULL, NULL) == E_INVALIDARG, "IMFTimer::SetTimer(null slot3 cb)");
                CHECK(tmr->vt->CancelTimer(tmr, &bad_vtbl_obj) == E_INVALIDARG, "IMFTimer::CancelTimer(bad vtbl)");
                CHECK(FAILED(tmr->vt->CancelTimer(tmr, &g_hostile_qi_obj)), "IMFTimer::CancelTimer(hostile QI) fails without type confusion");
                /* Finding 1 pin: hostile-forward real ClockTimerKey without AddRef */
                void *real_key = NULL;
                if (tmr->vt->SetTimer(tmr, 1 /* MFTIMER_RELATIVE */, 600000000LL, &g_dummy_cb_obj, NULL, &real_key) == S_OK && real_key) {
                    ULONG rc_before = refcount_of(real_key);
                    HostileForwardObj hf_key = { &g_hf_vt, 1, real_key };
                    CHECK(FAILED(tmr->vt->CancelTimer(tmr, &hf_key)), "IMFTimer::CancelTimer(hostile-forward real key) fails safely");
                    CHECK(refcount_of(real_key) == rc_before, "real ClockTimerKey refcount unchanged after hostile-forward CancelTimer");
                    CHECK(tmr->vt->CancelTimer(tmr, real_key) == S_OK, "real ClockTimerKey CancelTimer still succeeds");
                    ((IUnknown *)real_key)->lpVtbl->Release((IUnknown *)real_key);
                }
                tmr->vt->Release(tmr);
            }
            clk->vt->Release(clk);
        }
    }
    if (pCreateTopo && pCreateNode) {
        IMFTopology_t *topo = NULL, *topo2 = NULL;
        IMFTopologyNode_t *real_node = NULL;
        if (pCreateTopo(&topo) == S_OK && topo && pCreateTopo(&topo2) == S_OK && topo2 &&
            pCreateNode(2 /* MF_TOPOLOGY_TRANSFORM_NODE */, &real_node) == S_OK && real_node) {
            CHECK(topo->vt->AddNode(topo, &bad_vtbl_obj) == E_INVALIDARG, "Topology::AddNode(bad vtbl)");
            CHECK(topo->vt->AddNode(topo, &g_hostile_qi_obj) == E_INVALIDARG, "Topology::AddNode(hostile QI) rejected without type confusion");
            /* Finding 1 pin: hostile-forward real Node & real Topology without AddRef */
            HostileForwardObj hf_node = { &g_hf_vt, 1, real_node };
            CHECK(topo->vt->AddNode(topo, &hf_node) == E_INVALIDARG, "Topology::AddNode(hostile-forward real Node) == E_INVALIDARG");
            CHECK(refcount_of(real_node) == 1, "real IMFTopologyNode refcount unchanged (1)");
            HostileForwardObj hf_topo = { &g_hf_vt, 1, topo };
            CHECK(FAILED(topo2->vt->CloneFrom(topo2, &hf_topo)), "Topology::CloneFrom(hostile-forward real Topo) fails safely");
            CHECK(refcount_of(topo) == 1, "real IMFTopology refcount unchanged (1)");
            real_node->vt->Release(real_node);
            ((IUnknown *)topo2)->lpVtbl->Release((IUnknown *)topo2);
            ((IUnknown *)topo)->lpVtbl->Release((IUnknown *)topo);
        }
    }
    /* Finding 3 pin: partial IMFActivate with NULL slot 34 (ShutdownObject) through Session::SetTopology + Shutdown */
    if (pCreateSess && pCreateSR && pCreateTopo && pCreateNode && pAudSink) {
        WCHAR tmp[MAX_PATH] = {0}, wavpath[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmp);
        swprintf(wavpath, MAX_PATH, L"%ls\\hardening_d_s34_%lu.wav", tmp, (unsigned long)GetCurrentProcessId());
        static const BYTE kWav[44 + 64] = {
            'R','I','F','F', 100,0,0,0, 'W','A','V','E',
            'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x80,0x3E,0,0, 0x00,0x7D,0,0, 2,0, 16,0,
            'd','a','t','a', 64,0,0,0
        };
        HANDLE hf = CreateFileW(wavpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, kWav, sizeof(kWav), &nw, NULL); CloseHandle(hf); }

        IMFSourceResolver_t *sr = NULL;
        IMFMediaSource_t *msrc = NULL;
        void *aud_sink = NULL;
        DWORD otype = 0;
        if (pCreateSR(&sr) == S_OK && sr) {
            sr->vt->CreateObjectFromURL(sr, wavpath, 1 /* MF_RESOLUTION_MEDIASOURCE */, NULL, &otype, (void **)&msrc);
            sr->vt->Release(sr);
        }
        pAudSink(NULL, &aud_sink);
        if (msrc && aud_sink) {
            IMFPresentationDescriptor_t *pd = NULL;
            void *sd = NULL;
            BOOL sel = FALSE;
            if (msrc->vt->CreatePresentationDescriptor(msrc, &pd) == S_OK && pd &&
                pd->vt->GetStreamDescriptorByIndex(pd, 0, &sel, &sd) == S_OK && sd) {
                static const GUID kMF_TOPONODE_SOURCE = {0x835c58ec,0xe075,0x4bc7,{0xbc,0xba,0x4d,0xe0,0x00,0xdf,0x9a,0xe6}};
                static const GUID kMF_TOPONODE_PD     = {0x835c58ed,0xe075,0x4bc7,{0xbc,0xba,0x4d,0xe0,0x00,0xdf,0x9a,0xe6}};
                static const GUID kMF_TOPONODE_SD     = {0x835c58ee,0xe075,0x4bc7,{0xbc,0xba,0x4d,0xe0,0x00,0xdf,0x9a,0xe6}};
                GenericVtbl partial_act_vt;
                memset(&partial_act_vt, 0, sizeof(partial_act_vt));
                partial_act_vt.slots[0] = (void *)pa_qi;
                partial_act_vt.slots[1] = (void *)ok_addref;
                partial_act_vt.slots[2] = (void *)ok_release;
                partial_act_vt.slots[33] = (void *)pa_activate; /* ActivateObject valid; slot 34 ShutdownObject == NULL */
                PartialActivateObj pact = { &partial_act_vt, 1, aud_sink, 0 };

                IMFTopology_t *topo = NULL;
                IMFTopologyNode_t *sn = NULL, *on = NULL;
                IMFMediaSession_t *sess = NULL;
                if (pCreateTopo(&topo) == S_OK && pCreateNode(1 /* SOURCESTREAM */, &sn) == S_OK &&
                    pCreateNode(0 /* OUTPUT */, &on) == S_OK && pCreateSess(NULL, &sess) == S_OK) {
                    sn->vt->SetUnknown(sn, &kMF_TOPONODE_SOURCE, msrc);
                    sn->vt->SetUnknown(sn, &kMF_TOPONODE_PD, pd);
                    sn->vt->SetUnknown(sn, &kMF_TOPONODE_SD, sd);
                    on->vt->SetObject(on, &pact);
                    topo->vt->AddNode(topo, sn);
                    topo->vt->AddNode(topo, on);
                    sn->vt->ConnectOutput(sn, 0, on, 0);
                    CHECK(sess->vt->SetTopology(sess, 0, topo) == S_OK, "Session::SetTopology(partial IMFActivate) == S_OK");
                    void *ev = NULL;
                    if (sess->vt->GetEvent(sess, 0, &ev) == S_OK && ev)
                        ((IUnknown *)ev)->lpVtbl->Release((IUnknown *)ev);
                    CHECK(pact.activate_calls >= 1, "partial IMFActivate::ActivateObject invoked (%lu)", (unsigned long)pact.activate_calls);
                    CHECK(sess->vt->Close(sess) == S_OK, "Session::Close with NULL ShutdownObject slot 34 safe");
                    CHECK(sess->vt->Shutdown(sess) == S_OK, "Session::Shutdown with NULL ShutdownObject slot 34 safe");
                    sess->vt->Release(sess);
                    on->vt->Release(on);
                    sn->vt->Release(sn);
                    ((IUnknown *)topo)->lpVtbl->Release((IUnknown *)topo);
                }
                ((IUnknown *)sd)->lpVtbl->Release((IUnknown *)sd);
            }
            if (pd) ((IUnknown *)pd)->lpVtbl->Release((IUnknown *)pd);
        }
        if (aud_sink) ((IUnknown *)aud_sink)->lpVtbl->Release((IUnknown *)aud_sink);
        if (msrc) { msrc->vt->Shutdown(msrc); ((IUnknown *)msrc)->lpVtbl->Release((IUnknown *)msrc); }
        DeleteFileW(wavpath);
    }
    if (pCreateQM) {
        IMFQualityManager_t *qm = NULL;
        if (pCreateQM(&qm) == S_OK && qm) {
            CHECK(qm->vt->NotifyTopology(qm, &bad_vtbl_obj) == E_INVALIDARG, "QualityManager::NotifyTopology(bad vtbl)");
            CHECK(qm->vt->NotifyPresentationClock(qm, &g_null_slot3_obj) == E_INVALIDARG, "QualityManager::NotifyPresentationClock(null slot3)");
            qm->vt->Release(qm);
        }
    }

    if (pShut) pShut();
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc(PAGE_READONLY, PAGE_NOACCESS)");
    if (ro_page && na_page) {
        test_fusion(ro_page);
        test_p2_inst_ext(ro_page);
        test_p3_adsldpc(ro_page);
        test_combase(na_page);
        test_mf(ro_page, na_page);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail == 0) {
        printf("SIBLINGS_HARDENING_D_1435 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("SIBLINGS_HARDENING_D_1435 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}

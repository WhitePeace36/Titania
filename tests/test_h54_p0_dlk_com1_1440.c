#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <olectl.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H54-COM-01: GIT post-AppCall tt_poke + revoke on unmapped cookie ---- */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    void *unmap_ptr;
    int did_unmap;
} GitTestObj;

static HRESULT STDMETHODCALLTYPE gto_qi(IUnknown *self, REFIID riid, void **ppv) {
    GitTestObj *o = (GitTestObj *)self;
    if (o->unmap_ptr && !o->did_unmap) {
        o->did_unmap = 1;
        VirtualFree(o->unmap_ptr, 0, MEM_RELEASE);
    }
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&o->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE gto_addref(IUnknown *self) {
    GitTestObj *o = (GitTestObj *)self;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG STDMETHODCALLTYPE gto_release(IUnknown *self) {
    GitTestObj *o = (GitTestObj *)self;
    return (ULONG)InterlockedDecrement(&o->refs);
}
static IUnknownVtbl g_gto_vtbl = { gto_qi, gto_addref, gto_release };

static void test_git_poke_and_revoke(void) {
    IGlobalInterfaceTable *git = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_StdGlobalInterfaceTable, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IGlobalInterfaceTable, (void **)&git);
    CHK(SUCCEEDED(hr) && git != NULL, "CoCreateInstance GIT hr=0x%08lx", (unsigned long)hr);
    if (!git) return;

    /* Normal register -> get -> revoke roundtrip */
    GitTestObj obj1 = { &g_gto_vtbl, 1, NULL, 0 };
    DWORD cookie = 0;
    hr = git->lpVtbl->RegisterInterfaceInGlobal(git, (IUnknown *)&obj1, &IID_IUnknown, &cookie);
    CHK(SUCCEEDED(hr) && cookie != 0, "GIT Register normal hr=0x%08lx cookie=%lu", (unsigned long)hr, (unsigned long)cookie);
    CHK(obj1.refs > 1, "GIT should hold ref on obj1 (refs=%ld)", (long)obj1.refs);
    IUnknown *got = NULL;
    hr = git->lpVtbl->GetInterfaceFromGlobal(git, cookie, &IID_IUnknown, (void **)&got);
    CHK(SUCCEEDED(hr) && got != NULL, "GIT Get hr=0x%08lx", (unsigned long)hr);
    if (got) got->lpVtbl->Release(got);
    hr = git->lpVtbl->RevokeInterfaceFromGlobal(git, cookie);
    CHK(SUCCEEDED(hr), "GIT Revoke hr=0x%08lx", (unsigned long)hr);
    CHK(obj1.refs == 1, "GIT revoke leaked ref: refs=%ld", (long)obj1.refs);

    /* Unmap cookie page during CoMarshalInterface -> must return E_POINTER and revoke without leak */
    DWORD *page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHK(page != NULL, "VirtualAlloc cookie page");
    if (page) {
        GitTestObj obj2 = { &g_gto_vtbl, 1, page, 0 };
        hr = git->lpVtbl->RegisterInterfaceInGlobal(git, (IUnknown *)&obj2, &IID_IUnknown, page);
        CHK(hr == E_POINTER, "GIT Register unmapped cookie expected E_POINTER got 0x%08lx", (unsigned long)hr);
        CHK(obj2.did_unmap == 1, "GIT unmap trigger did not fire");
        CHK(obj2.refs == 1, "GIT unmapped cookie leaked ref: refs=%ld", (long)obj2.refs);
    }
    git->lpVtbl->Release(git);
}

/* ---- 2. H54-COM-01: GetClassFile compound file + bad out-ptr ---- */
static void test_get_class_file(void) {
    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    GetTempFileNameW(tmp, L"h54", 0, path);
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        static const CLSID want = { 0x12345678, 0x9abc, 0xdef0, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        hr = stg->lpVtbl->SetClass(stg, &want);
        CHK(SUCCEEDED(hr), "IStorage::SetClass hr=0x%08lx", (unsigned long)hr);
        stg->lpVtbl->Release(stg);

        CLSID got;
        memset(&got, 0, sizeof(got));
        hr = GetClassFile(path, &got);
        CHK(SUCCEEDED(hr) && IsEqualCLSID(&got, &want), "GetClassFile hr=0x%08lx", (unsigned long)hr);

        CLSID *ro = (CLSID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            hr = GetClassFile(path, ro);
            CHK(hr == E_POINTER, "GetClassFile RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }
    DeleteFileW(path);
}

/* ---- 3. H54-DLK-02 + H54-AV-03: mailslot retire_sw + DefineDosDeviceW ---- */
typedef struct { HANDLE h; HANDLE started; } MailCtx;
static DWORD WINAPI mailslot_reader_proc(void *p) {
    MailCtx *c = (MailCtx *)p;
    char buf[64];
    DWORD nr = 0;
    SetEvent(c->started);
    ReadFile(c->h, buf, sizeof(buf), &nr, NULL);
    return 0;
}
static void test_mailslot_and_dosdev(void) {
    /* Mailslot blocking ReadFile + server CloseHandle / TerminateThread */
    for (int i = 0; i < 3; i++) {
        WCHAR name[64];
        wsprintfW(name, L"\\\\.\\mailslot\\h54_dlk02_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
        HANDLE ms = CreateMailslotW(name, 0, 5000, NULL);
        CHK(ms != INVALID_HANDLE_VALUE, "CreateMailslotW failed (%lu)", GetLastError());
        if (ms != INVALID_HANDLE_VALUE) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            MailCtx ctx = { ms, ev };
            HANDLE th = CreateThread(NULL, 0, mailslot_reader_proc, &ctx, 0, NULL);
            CHK(th != NULL, "CreateThread mailslot");
            WaitForSingleObject(ev, 2000);
            Sleep(15);
            if (i == 0) {
                /* Close server while reader holds last core ref -> hits finish_unlock retire_sw */
                CloseHandle(ms);
                CHK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "mailslot reader exited after close");
            } else {
                CHK(TerminateThread(th, 5), "TerminateThread mailslot reader");
                CHK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join terminated mailslot reader");
                CloseHandle(ms);
            }
            CloseHandle(th);
            CloseHandle(ev);
        }
    }

    /* DefineDosDeviceW zero-alloc-gap map insert/append/remove */
    WCHAR dev[64];
    wsprintfW(dev, L"H54Dev_%lu", (unsigned long)GetCurrentProcessId());
    CHK(DefineDosDeviceW(0, dev, L"C:\\Windows"), "DefineDosDeviceW add (%lu)", GetLastError());
    CHK(DefineDosDeviceW(0, dev, L"C:\\"), "DefineDosDeviceW push (%lu)", GetLastError());
    WCHAR qbuf[512];
    DWORD qn = QueryDosDeviceW(dev, qbuf, 512);
    CHK(qn > 0, "QueryDosDeviceW (%lu)", GetLastError());
    CHK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL), "DefineDosDeviceW pop1");
    CHK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL), "DefineDosDeviceW pop2");
}

/* ---- 4. H54-DLK-04: sd_tail.h large SD (>2044B) concurrent reads + suspend ---- */
typedef struct { HANDLE h; volatile LONG stop; LONG reads; LONG bad; } SdCtx;
static DWORD WINAPI sd_reader_proc(void *p) {
    SdCtx *c = (SdCtx *)p;
    BYTE buf[8192];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD need = 0;
        if (GetKernelObjectSecurity(c->h, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)buf, sizeof(buf), &need) &&
            need > 2048) {
            InterlockedIncrement(&c->reads);
        } else {
            InterlockedIncrement(&c->bad);
        }
    }
    return 0;
}
static void test_sd_tail_large_sd(void) {
    /* Build a self-relative SD with a >2400 byte DACL to force TT_SHOBJ_SD_IN_TAIL */
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID sid = NULL;
    CHK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &sid), "AllocateAndInitializeSid");
    if (!sid) return;

    DWORD acl_sz = 3072;
    PACL dacl = (PACL)malloc(acl_sz);
    CHK(dacl != NULL && InitializeAcl(dacl, acl_sz, ACL_REVISION), "InitializeAcl");
    int added = 0;
    for (int i = 0; i < 120; i++) {
        if (AddAccessAllowedAce(dacl, ACL_REVISION, EVENT_ALL_ACCESS, sid)) added++;
    }
    CHK(added >= 100, "AddAccessAllowedAce added=%d", added);

    SECURITY_DESCRIPTOR sd;
    CHK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitializeSecurityDescriptor");
    CHK(SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE), "SetSecurityDescriptorDacl");

    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };
    WCHAR evname[64];
    wsprintfW(evname, L"Local\\h54_sdtail_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hev = CreateEventW(&sa, TRUE, FALSE, evname);
    CHK(hev != NULL, "CreateEventW large SD (%lu)", GetLastError());
    if (hev) {
        SdCtx ctx = { hev, 0, 0, 0 };
        HANDLE t1 = CreateThread(NULL, 0, sd_reader_proc, &ctx, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, sd_reader_proc, &ctx, 0, NULL);
        CHK(t1 && t2, "CreateThread sd readers");
        Sleep(20);
        /* Suspend & resume a reader mid-sd_tail I/O to verify tt_ns_blocked doesn't stall SuspendThread */
        if (t1) {
            DWORD sc = SuspendThread(t1);
            CHK(sc != (DWORD)-1, "SuspendThread sd reader");
            Sleep(5);
            CHK(ResumeThread(t1) != (DWORD)-1, "ResumeThread sd reader");
        }
        Sleep(20);
        InterlockedExchange(&ctx.stop, 1);
        if (t1) { CHK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "join sd reader 1"); CloseHandle(t1); }
        if (t2) { CHK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "join sd reader 2"); CloseHandle(t2); }
        CHK(ctx.reads > 0 && ctx.bad == 0, "sd_tail reads=%ld bad=%ld", (long)ctx.reads, (long)ctx.bad);
        CloseHandle(hev);
    }
    free(dacl);
    FreeSid(sid);
}

/* ---- 5. H54-DLK-05 + H54-UNI-03: RtlTraceDatabaseAdd outside CallLock ---- */
static void test_rtl_trace_database(void) {
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    typedef void *(WINAPI *pCreate)(ULONG, SIZE_T, ULONG, ULONG, void *);
    typedef BOOLEAN (WINAPI *pDestroy)(void *);
    typedef BOOLEAN (WINAPI *pAdd)(void *, ULONG, void **, void **);
    typedef BOOLEAN (WINAPI *pFind)(void *, ULONG, void **, void **);
    pCreate fnCreate = (pCreate)GetProcAddress(hnt, "RtlTraceDatabaseCreate");
    pDestroy fnDestroy = (pDestroy)GetProcAddress(hnt, "RtlTraceDatabaseDestroy");
    pAdd fnAdd = (pAdd)GetProcAddress(hnt, "RtlTraceDatabaseAdd");
    pFind fnFind = (pFind)GetProcAddress(hnt, "RtlTraceDatabaseFind");
    CHK(fnCreate && fnDestroy && fnAdd && fnFind, "RtlTraceDatabase exports missing");
    if (!fnCreate || !fnDestroy || !fnAdd || !fnFind) return;

    void *db = fnCreate(16, 4096, 0, 0x34354854, NULL);
    CHK(db != NULL, "RtlTraceDatabaseCreate failed");
    if (db) {
        void *tr1[3] = { (void *)0x1001, (void *)0x2002, (void *)0x3003 };
        void *tr2[3] = { (void *)0x4004, (void *)0x5005, (void *)0x6006 };
        void *b1 = NULL, *b1_dup = NULL, *b2 = NULL, *bf = NULL;
        CHK(fnAdd(db, 3, tr1, &b1) && b1 != NULL, "RtlTraceDatabaseAdd tr1");
        CHK(fnAdd(db, 3, tr1, &b1_dup) && b1_dup == b1, "RtlTraceDatabaseAdd dup hit");
        CHK(fnAdd(db, 3, tr2, &b2) && b2 != NULL && b2 != b1, "RtlTraceDatabaseAdd tr2");
        CHK(fnFind(db, 3, tr1, &bf) && bf == b1, "RtlTraceDatabaseFind tr1");
        CHK(fnDestroy(db), "RtlTraceDatabaseDestroy");
    }
}

/* ---- 6. H54-DLK-06: WTSWaitSystemEvent tt_cond_wait_look + tt_poke ---- */
typedef BOOL (WINAPI *pWTSWait)(HANDLE, DWORD, DWORD *);
typedef BOOL (WINAPI *pWTSEnableChild)(BOOL);
typedef struct {
    pWTSWait fn;
    DWORD *flags_ptr;
    HANDLE started;
    BOOL ret;
    DWORD err;
} WtsCtx;
static DWORD WINAPI wts_wait_proc(void *p) {
    WtsCtx *c = (WtsCtx *)p;
    SetEvent(c->started);
    SetLastError(0);
    c->ret = c->fn(NULL /* WTS_CURRENT_SERVER_HANDLE */, 0x80u /* WTS_EVENT_STATECHANGE */, c->flags_ptr);
    c->err = GetLastError();
    return 0;
}
static void test_wts_wait_event(void) {
    HMODULE hwts = LoadLibraryA("wtsapi32.dll");
    pWTSWait fnWait = hwts ? (pWTSWait)GetProcAddress(hwts, "WTSWaitSystemEvent") : NULL;
    pWTSEnableChild fnChild = hwts ? (pWTSEnableChild)GetProcAddress(hwts, "WTSEnableChildSessions") : NULL;
    CHK(fnWait != NULL, "WTSWaitSystemEvent missing");
    if (!fnWait) return;

    /* Case A: WTS_EVENT_FLUSH wakes waiter cleanly */
    DWORD flags = 0xDEAD;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    WtsCtx ctx = { fnWait, &flags, ev, FALSE, 0 };
    HANDLE th = CreateThread(NULL, 0, wts_wait_proc, &ctx, 0, NULL);
    WaitForSingleObject(ev, 2000);
    Sleep(15);
    DWORD f2 = 0;
    CHK(fnWait(NULL, 0x80000000u /* WTS_EVENT_FLUSH */, &f2), "WTS_EVENT_FLUSH");
    CHK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "WTS waiter woke on flush");
    CHK(ctx.ret == TRUE && flags == 0, "WTS flush ret=%d flags=0x%lx", ctx.ret, (unsigned long)flags);
    CloseHandle(th);

    /* Case B: unmap flags page while sleeping -> tt_poke returns FALSE + ERROR_NOACCESS (no crash!) */
    DWORD *page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHK(page != NULL, "VirtualAlloc wts flags");
    if (page) {
        ResetEvent(ev);
        WtsCtx ctx2 = { fnWait, page, ev, TRUE, 0 };
        HANDLE th2 = CreateThread(NULL, 0, wts_wait_proc, &ctx2, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(20);
        VirtualFree(page, 0, MEM_RELEASE);
        if (fnChild) fnChild(TRUE);
        else fnWait(NULL, 0x80000000u, &f2);
        CHK(WaitForSingleObject(th2, 3000) == WAIT_OBJECT_0, "WTS waiter woke after unmap");
        CHK(ctx2.ret == FALSE && ctx2.err == ERROR_NOACCESS,
            "WTS unmapped flags expected FALSE/ERROR_NOACCESS got ret=%d err=%lu", ctx2.ret, (unsigned long)ctx2.err);
        CloseHandle(th2);
    }
    CloseHandle(ev);
}

/* ---- 7. H54-COM-02: StdDispatch chained-SEH destroy + SnapEnum + OleLoadPicturePath ---- */
typedef struct {
    ITypeInfoVtbl *lpVtbl;
    LONG refs;
    int throw_on_release;
} MockTypeInfo;

static HRESULT STDMETHODCALLTYPE mti_qi(ITypeInfo *self, REFIID riid, void **ppv) {
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITypeInfo)) {
        InterlockedIncrement(&((MockTypeInfo *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mti_addref(ITypeInfo *self) {
    return (ULONG)InterlockedIncrement(&((MockTypeInfo *)self)->refs);
}
static ULONG STDMETHODCALLTYPE mti_release(ITypeInfo *self) {
    MockTypeInfo *m = (MockTypeInfo *)self;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(0xE0540001u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE mti_stub(ITypeInfo *self) { (void)self; return E_NOTIMPL; }
static ITypeInfoVtbl g_mti_vtbl = {
    mti_qi, mti_addref, mti_release,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub
};

static int g_veh_caught = 0;
static DWORD g_veh_code = 0;
#include <setjmp.h>
static jmp_buf g_jb;
static LONG CALLBACK seh_catch_veh(PEXCEPTION_POINTERS ep) {
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == g_veh_code) {
        g_veh_caught++;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_stddispatch_and_olepic(void) {
    /* StdDispatch normal + SEH inside guest ITypeInfo::Release */
    int dummy = 42;
    MockTypeInfo mti = { &g_mti_vtbl, 1, 0 };
    IUnknown *unk = NULL;
    HRESULT hr = CreateStdDispatch(NULL, &dummy, (ITypeInfo *)&mti, &unk);
    CHK(SUCCEEDED(hr) && unk != NULL, "CreateStdDispatch hr=0x%08lx", (unsigned long)hr);
    CHK(mti.refs == 2, "CreateStdDispatch AddRef'd ti (refs=%ld)", (long)mti.refs);
    if (unk) {
        IDispatch *disp = NULL;
        hr = unk->lpVtbl->QueryInterface(unk, &IID_IDispatch, (void **)&disp);
        CHK(SUCCEEDED(hr) && disp != NULL, "StdDispatch QI IDispatch hr=0x%08lx", (unsigned long)hr);
        if (disp) disp->lpVtbl->Release(disp);

        mti.throw_on_release = 1;
        g_veh_caught = 0;
        g_veh_code = 0xE0540001u;
        PVOID veh = AddVectoredExceptionHandler(1, seh_catch_veh);
        if (setjmp(g_jb) == 0) {
            unk->lpVtbl->Release(unk);
        }
        RemoveVectoredExceptionHandler(veh);
        CHK(g_veh_caught == 1, "StdDispatch SEH in ti->Release caught=%d", g_veh_caught);
        CHK(mti.refs == 1, "StdDispatch released ti exactly once (refs=%ld)", (long)mti.refs);
    }

    /* OleLoadPicturePath (H54-AV-03) + SnapEnum (H54-COM-02 via IConnectionPointContainer) */
    WCHAR tmp[MAX_PATH], bmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    GetTempFileNameW(tmp, L"bmp", 0, bmp);
    /* Minimal valid 1x1 24-bit BMP (58 bytes) */
    static const unsigned char bmp_bytes[58] = {
        'B','M', 58,0,0,0, 0,0,0,0, 54,0,0,0,
        40,0,0,0, 1,0,0,0, 1,0,0,0, 1,0, 24,0, 0,0,0,0, 4,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
        0x11, 0x22, 0x33, 0x00
    };
    HANDLE hf = CreateFileW(bmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(hf, bmp_bytes, sizeof(bmp_bytes), &nw, NULL);
        CloseHandle(hf);
    }
    IPicture *pic = NULL;
    hr = OleLoadPicturePath(bmp, NULL, 0, 0, &IID_IPicture, (void **)&pic);
    CHK(SUCCEEDED(hr) && pic != NULL, "OleLoadPicturePath hr=0x%08lx", (unsigned long)hr);
    if (pic) {
        IConnectionPointContainer *cpc = NULL;
        if (SUCCEEDED(pic->lpVtbl->QueryInterface(pic, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc) {
            IEnumConnectionPoints *ecp = NULL;
            if (SUCCEEDED(cpc->lpVtbl->EnumConnectionPoints(cpc, &ecp)) && ecp) {
                IEnumConnectionPoints *ecp2 = NULL;
                if (SUCCEEDED(ecp->lpVtbl->Clone(ecp, &ecp2)) && ecp2)
                    ecp2->lpVtbl->Release(ecp2);
                ecp->lpVtbl->Release(ecp);
            }
            cpc->lpVtbl->Release(cpc);
        }
        pic->lpVtbl->Release(pic);
    }
    DeleteFileW(bmp);
}

/* ---- 8. H54-COM-02: TaskScheduler TaskDefinition / FolderCollection / EnumVariant ---- */
static const CLSID CLSID_TaskScheduler_t = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd,0x3e,0x73,0xe6,0x15,0x45,0x72,0xdd } };
static const IID IID_ITaskService_t = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96,0x97,0x20,0xcc,0x3f,0xd4,0x0f,0x85 } };

typedef struct ITaskService_t ITaskService_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ITaskService_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(ITaskService_t *);
    ULONG (STDMETHODCALLTYPE *Release)(ITaskService_t *);
    void *disp[4];
    HRESULT (STDMETHODCALLTYPE *GetFolder)(ITaskService_t *, BSTR, IDispatch **);
    HRESULT (STDMETHODCALLTYPE *GetRunningTasks)(ITaskService_t *, LONG, IDispatch **);
    HRESULT (STDMETHODCALLTYPE *NewTask)(ITaskService_t *, DWORD, IDispatch **);
    HRESULT (STDMETHODCALLTYPE *Connect)(ITaskService_t *, VARIANT, VARIANT, VARIANT, VARIANT);
} ITaskService_tVtbl;
struct ITaskService_t { ITaskService_tVtbl *lpVtbl; };

static void test_taskschd_dtors(void) {
    ITaskService_t *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler_t, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService_t, (void **)&svc);
    CHK(SUCCEEDED(hr) && svc != NULL, "CoCreateInstance TaskScheduler hr=0x%08lx", (unsigned long)hr);
    if (!svc) return;

    VARIANT empty;
    VariantInit(&empty);
    hr = svc->lpVtbl->Connect(svc, empty, empty, empty, empty);
    CHK(SUCCEEDED(hr), "TaskService::Connect hr=0x%08lx", (unsigned long)hr);

    /* TaskDefinition + get_Triggers -> Release exercises TaskDefinition::destroy */
    IDispatch *td = NULL;
    hr = svc->lpVtbl->NewTask(svc, 0, &td);
    CHK(SUCCEEDED(hr) && td != NULL, "TaskService::NewTask hr=0x%08lx", (unsigned long)hr);
    if (td) {
        /* get_Triggers is vtable slot 9 on ITaskDefinition (3 IUnknown + 4 IDispatch + 2 RegistrationInfo) */
        typedef HRESULT (STDMETHODCALLTYPE *pGetTriggers)(IDispatch *, IDispatch **);
        void **vt = *(void ***)td;
        IDispatch *trigs = NULL;
        hr = ((pGetTriggers)vt[9])(td, &trigs);
        CHK(SUCCEEDED(hr) && trigs != NULL, "TaskDefinition::get_Triggers hr=0x%08lx", (unsigned long)hr);
        if (trigs) trigs->lpVtbl->Release(trigs);
        td->lpVtbl->Release(td);
    }

    /* RunningTaskCollection -> Release exercises RunningTaskCollection::destroy */
    IDispatch *rtc = NULL;
    hr = svc->lpVtbl->GetRunningTasks(svc, 0, &rtc);
    CHK(SUCCEEDED(hr) && rtc != NULL, "TaskService::GetRunningTasks hr=0x%08lx", (unsigned long)hr);
    if (rtc) {
        /* get__NewEnum is vtable slot 9 on IRunningTaskCollection (3 + 4 + get_Count + get_Item) */
        typedef HRESULT (STDMETHODCALLTYPE *pNewEnum)(IDispatch *, IUnknown **);
        void **vt = *(void ***)rtc;
        IUnknown *en = NULL;
        hr = ((pNewEnum)vt[9])(rtc, &en);
        CHK(SUCCEEDED(hr) && en != NULL, "RunningTaskCollection::get__NewEnum hr=0x%08lx", (unsigned long)hr);
        if (en) en->lpVtbl->Release(en);
        rtc->lpVtbl->Release(rtc);
    }

    /* FolderCollection + RegisteredTaskCollection */
    BSTR root = SysAllocString(L"\\");
    IDispatch *fld = NULL;
    hr = svc->lpVtbl->GetFolder(svc, root, &fld);
    SysFreeString(root);
    CHK(SUCCEEDED(hr) && fld != NULL, "TaskService::GetFolder root hr=0x%08lx", (unsigned long)hr);
    if (fld) {
        /* ITaskFolder: 3 IUnk + 4 IDisp + get_Name(7) + get_Path(8) + GetFolder(9) + GetFolders(10) + CreateFolder(11) + DeleteFolder(12) + GetTask(13) + GetTasks(14) */
        typedef HRESULT (STDMETHODCALLTYPE *pGetColl)(IDispatch *, LONG, IDispatch **);
        void **vt = *(void ***)fld;
        IDispatch *fcoll = NULL, *tcoll = NULL;
        if (SUCCEEDED(((pGetColl)vt[10])(fld, 0, &fcoll)) && fcoll) fcoll->lpVtbl->Release(fcoll);
        if (SUCCEEDED(((pGetColl)vt[14])(fld, 0, &tcoll)) && tcoll) tcoll->lpVtbl->Release(tcoll);
        fld->lpVtbl->Release(fld);
    }
    svc->lpVtbl->Release(svc);
}

/* ---- 9. H54-COM-02: shell32 ContextMenu chained-SEH destroy ---- */
typedef struct {
    IUnknownVtbl unk;
    HRESULT (STDMETHODCALLTYPE *CallBack)(void *, void *, HWND, void *, UINT, WPARAM, LPARAM);
} MockCmCbVtbl;
typedef struct {
    MockCmCbVtbl *lpVtbl;
    LONG refs;
    int throw_on_release;
} MockCmCb;

static HRESULT STDMETHODCALLTYPE cmcb_qi(IUnknown *s, REFIID r, void **p) {
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((MockCmCb *)s)->refs); *p = s; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cmcb_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockCmCb *)s)->refs); }
static ULONG STDMETHODCALLTYPE cmcb_release(IUnknown *s) {
    MockCmCb *m = (MockCmCb *)s;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(0xE0540002u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE cmcb_cb(void *s, void *psf, HWND hw, void *d, UINT m, WPARAM w, LPARAM l) {
    (void)s; (void)psf; (void)hw; (void)d; (void)m; (void)w; (void)l;
    return E_NOTIMPL;
}
static MockCmCbVtbl g_cmcb_vtbl = { { cmcb_qi, cmcb_addref, cmcb_release }, cmcb_cb };

static void test_context_menu_dtor(void) {
    DEFCONTEXTMENU dcm;
    memset(&dcm, 0, sizeof(dcm));
    MockCmCb cb = { &g_cmcb_vtbl, 1, 0 };
    dcm.pcmcb = (IContextMenuCB *)&cb;
    IContextMenu *cm = NULL;
    HRESULT hr = SHCreateDefaultContextMenu(&dcm, &IID_IContextMenu, (void **)&cm);
    CHK(SUCCEEDED(hr) && cm != NULL, "SHCreateDefaultContextMenu hr=0x%08lx", (unsigned long)hr);
    if (cm) {
        CHK(cb.refs == 2, "ContextMenu retained cb (refs=%ld)", (long)cb.refs);
        cb.throw_on_release = 1;
        g_veh_caught = 0;
        g_veh_code = 0xE0540002u;
        PVOID veh = AddVectoredExceptionHandler(1, seh_catch_veh);
        if (setjmp(g_jb) == 0) {
            cm->lpVtbl->Release(cm);
        }
        RemoveVectoredExceptionHandler(veh);
        CHK(g_veh_caught == 1, "ContextMenu SEH in cb->Release caught=%d", g_veh_caught);
        CHK(cb.refs == 1, "ContextMenu released cb cleanly (refs=%ld)", (long)cb.refs);
    }
}

int main(void) {
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_git_poke_and_revoke();
    test_get_class_file();
    test_mailslot_and_dosdev();
    test_sd_tail_large_sd();
    test_rtl_trace_database();
    test_wts_wait_event();
    test_stddispatch_and_olepic();
    test_taskschd_dtors();
    test_context_menu_dtor();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H54_P0_DLK_COM1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H54_P0_DLK_COM1_1440 OK\n");
    return 0;
}

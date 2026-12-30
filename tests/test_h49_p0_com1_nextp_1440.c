/* Focused regression tests for Bug Hunt 49 P0 Wave 3:
 *  - ana-ntdll-nextproc: NtGetNextProcess(NULL, 0, ...) -> STATUS_NO_MORE_ENTRIES + zero *out,
 *                        NtOpenProcess(ACCESS_SYSTEM_SECURITY) -> STATUS_PRIVILEGE_NOT_HELD
 *  - H49-COM-01 / H49-COM-05: ConstraintVectorImpl::GetMany read-only/guard items/actual poke + ref release,
 *                             Clear/ReplaceAll chained-SEH unwind + PropertyValueImpl chained-SEH dtor
 *  - H49-DLK-03 / H49-DLK-01: DirectShow BasePin::Connect unwind (SEH & TerminateThread) + BaseFilter::lock_
 *  - H49-PRF-08: ClusterRegEnumKey/ClusterRegEnumValue O(N) cursor enumeration & invalidation
 *  - H49-AV-07: audio SessionManager/SessionEnumerator read-only output pointers -> E_POINTER (no SIGSEGV)
 *  - H49-AV-04: HeapCreate/HeapAlloc/HeapWalk multi-segment & VirtualQuery checks
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <audiopolicy.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifndef STATUS_NO_MORE_ENTRIES
#define STATUS_NO_MORE_ENTRIES    ((NTSTATUS)0x8000001AL)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED      ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_PRIVILEGE_NOT_HELD
#define STATUS_PRIVILEGE_NOT_HELD ((NTSTATUS)0xC0000061L)
#endif

typedef LONG NTSTATUS;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_T;
typedef struct {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CID_T;

/* ---------------- 1. ana-ntdll-nextproc ---------------- */
static void test_ntdll_nextproc(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "ntdll");
    typedef NTSTATUS (WINAPI *fn_NtGetNextProcess)(HANDLE, DWORD, ULONG, ULONG, HANDLE *);
    typedef NTSTATUS (WINAPI *fn_NtGetNextThread)(HANDLE, HANDLE, DWORD, ULONG, ULONG, HANDLE *);
    typedef NTSTATUS (WINAPI *fn_NtOpenProcess)(HANDLE *, DWORD, const OA_T *, const CID_T *);
    fn_NtGetNextProcess pNextProc = (fn_NtGetNextProcess)GetProcAddress(nt, "NtGetNextProcess");
    fn_NtGetNextThread pNextThread = (fn_NtGetNextThread)GetProcAddress(nt, "NtGetNextThread");
    fn_NtOpenProcess pOpenProc = (fn_NtOpenProcess)GetProcAddress(nt, "NtOpenProcess");
    CHECK(pNextProc && pNextThread && pOpenProc, "ntdll exports");
    if (!pNextProc || !pNextThread || !pOpenProc) return;

    HANDLE p0 = (HANDLE)(ULONG_PTR)0xdead;
    NTSTATUS st = pNextProc(NULL, 0, 0, 0, &p0);
    CHECK(st == STATUS_NO_MORE_ENTRIES && p0 == NULL, "NtGetNextProcess(0) st=0x%lx p0=%p", (unsigned long)st, p0);

    HANDLE plim = NULL;
    st = pNextProc(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, &plim);
    CHECK(st == 0 && plim != NULL, "NtGetNextProcess(LIMITED) st=0x%lx plim=%p", (unsigned long)st, plim);
    if (plim) {
        HANDLE th = (HANDLE)(ULONG_PTR)0xbeef;
        st = pNextThread(plim, NULL, THREAD_QUERY_INFORMATION, 0, 0, &th);
        CHECK(st == STATUS_ACCESS_DENIED && th == NULL, "NtGetNextThread(LIMITED) st=0x%lx th=%p", (unsigned long)st, th);
        CloseHandle(plim);
    }

    OA_T oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    CID_T cid;
    cid.UniqueProcess = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
    cid.UniqueThread = NULL;
    HANDLE hp = NULL;
    st = pOpenProc(&hp, 0x01000000u /* ACCESS_SYSTEM_SECURITY */, &oa, &cid);
    CHECK(st == STATUS_PRIVILEGE_NOT_HELD && hp == NULL,
          "NtOpenProcess(ACCESS_SYSTEM_SECURITY) st=0x%lx hp=%p", (unsigned long)st, hp);
    if (hp) CloseHandle(hp);
}

/* ---------------- 2. H49-COM-01 & H49-COM-05 (WinRT ConstraintVectorImpl + PropertyValueImpl) ---------------- */
static jmp_buf g_seh_jb;
static volatile int g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        g_seh_code = ep->ExceptionRecord->ExceptionCode;
        g_seh_armed = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef void *HSTRING_T;
typedef struct FakeInsp FakeInsp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeInsp *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeInsp *);
    ULONG   (WINAPI *Release)(FakeInsp *);
    HRESULT (WINAPI *GetIids)(FakeInsp *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(FakeInsp *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(FakeInsp *, int *);
} FakeInspVtbl;

struct FakeInsp {
    const FakeInspVtbl *vtbl;
    LONG refs;
    LONG addref_calls;
    LONG release_calls;
    void *protect_addr;
    DWORD protect_new;
    int throw_on_release;
};

static HRESULT WINAPI fi_qi(FakeInsp *self, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI fi_addref(FakeInsp *self)
{
    InterlockedIncrement(&self->addref_calls);
    if (self->protect_addr) {
        DWORD oldp = 0;
        VirtualProtect(self->protect_addr, 4096, self->protect_new, &oldp);
        self->protect_addr = NULL;
    }
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI fi_release(FakeInsp *self)
{
    InterlockedIncrement(&self->release_calls);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->throw_on_release) {
        self->throw_on_release = 0;
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI fi_getiids(FakeInsp *s, ULONG *c, GUID **g) { (void)s; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI fi_getname(FakeInsp *s, HSTRING_T *n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI fi_gettrust(FakeInsp *s, int *l) { (void)s; *l = 0; return S_OK; }
static const FakeInspVtbl g_fi_vtbl = { fi_qi, fi_addref, fi_release, fi_getiids, fi_getname, fi_gettrust };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_CurrentLanguage)(void *, void **);
    HRESULT (WINAPI *get_Constraints)(void *, void **);
} ISpeechRecVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *GetAt)(void *, uint32_t, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *GetView)(void *, void **);
    HRESULT (WINAPI *IndexOf)(void *, void *, uint32_t *, uint8_t *);
    HRESULT (WINAPI *SetAt)(void *, uint32_t, void *);
    HRESULT (WINAPI *InsertAt)(void *, uint32_t, void *);
    HRESULT (WINAPI *RemoveAt)(void *, uint32_t);
    HRESULT (WINAPI *Append)(void *, void *);
    HRESULT (WINAPI *RemoveAtEnd)(void *);
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, uint32_t, void **, uint32_t *);
    HRESULT (WINAPI *ReplaceAll)(void *, uint32_t, void *const *);
} IVecInspVtbl;

static void test_winrt_constraint_vector(void)
{
    HMODULE combase = LoadLibraryW(L"combase.dll");
    CHECK(combase != NULL, "combase");
    if (!combase) return;
    typedef HRESULT (WINAPI *fn_RoInitialize)(int);
    typedef HRESULT (WINAPI *fn_RoActivateInstance)(HSTRING_T, void **);
    typedef HRESULT (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_T *);
    typedef HRESULT (WINAPI *fn_WindowsDeleteString)(HSTRING_T);
    fn_RoInitialize pRoInit = (fn_RoInitialize)GetProcAddress(combase, "RoInitialize");
    fn_RoActivateInstance pRoAct = (fn_RoActivateInstance)GetProcAddress(combase, "RoActivateInstance");
    fn_WindowsCreateString pWcs = (fn_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    fn_WindowsDeleteString pWds = (fn_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pRoInit && pRoAct && pWcs && pWds, "combase winrt exports");
    if (!pRoInit || !pRoAct || !pWcs || !pWds) return;
    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    const WCHAR *cls = L"Windows.Media.SpeechRecognition.SpeechRecognizer";
    HSTRING_T hcls = NULL;
    CHECK(pWcs(cls, (UINT32)wcslen(cls), &hcls) == S_OK, "WindowsCreateString");
    void *sr = NULL;
    HRESULT hr = pRoAct(hcls, &sr);
    pWds(hcls);
    CHECK(hr == S_OK && sr != NULL, "RoActivateInstance SpeechRecognizer hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !sr) return;

    void *vec = NULL;
    hr = (*(const ISpeechRecVtbl **)sr)->get_Constraints(sr, &vec);
    CHECK(hr == S_OK && vec != NULL, "get_Constraints hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !vec) {
        (*(const ISpeechRecVtbl **)sr)->Release(sr);
        return;
    }
    const IVecInspVtbl *vv = *(const IVecInspVtbl **)vec;

    FakeInsp a = { &g_fi_vtbl, 1, 0, 0, NULL, 0, 0 };
    FakeInsp b = { &g_fi_vtbl, 1, 0, 0, NULL, 0, 0 };
    CHECK(vv->Append(vec, &a) == S_OK, "Append a");
    CHECK(vv->Append(vec, &b) == S_OK, "Append b");
    CHECK(a.refs == 2 && b.refs == 2, "refs after Append a=%ld b=%ld", a.refs, b.refs);

    /* Case A: guest AddRef flips `items` page to PAGE_READONLY before GetMany writes back */
    void **items_pg = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint32_t *actual_pg = (uint32_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(items_pg && actual_pg, "VirtualAlloc pages");
    if (items_pg && actual_pg) {
        a.protect_addr = items_pg;
        a.protect_new = PAGE_READONLY;
        *actual_pg = 99;
        hr = vv->GetMany(vec, 0, 2, items_pg, actual_pg);
        CHECK(hr == E_POINTER, "GetMany(items RO after AddRef) hr=0x%lx", (unsigned long)hr);
        CHECK(*actual_pg == 0, "GetMany(items RO) actual=%u", *actual_pg);
        CHECK(a.refs == 2 && b.refs == 2, "GetMany(items RO) leaked refs a=%ld b=%ld", a.refs, b.refs);

        DWORD oldp = 0;
        VirtualProtect(items_pg, 4096, PAGE_READWRITE, &oldp);
        items_pg[0] = (void *)(ULONG_PTR)0x1111;
        items_pg[1] = (void *)(ULONG_PTR)0x2222;

        /* Case B: guest AddRef flips `actual` page to PAGE_READONLY before GetMany writes back */
        b.protect_addr = actual_pg;
        b.protect_new = PAGE_READONLY;
        hr = vv->GetMany(vec, 0, 2, items_pg, actual_pg);
        CHECK(hr == E_POINTER, "GetMany(actual RO after AddRef) hr=0x%lx", (unsigned long)hr);
        CHECK(items_pg[0] == NULL && items_pg[1] == NULL, "GetMany(actual RO) zeroed items");
        CHECK(a.refs == 2 && b.refs == 2, "GetMany(actual RO) leaked refs a=%ld b=%ld", a.refs, b.refs);

        VirtualProtect(actual_pg, 4096, PAGE_READWRITE, &oldp);
        VirtualFree(items_pg, 0, MEM_RELEASE);
        VirtualFree(actual_pg, 0, MEM_RELEASE);
    }

    /* Case C: Clear() chained-SEH unwind: b->Release raises SEH, a->Release MUST still run! */
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    b.throw_on_release = 1;
    g_seh_code = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        vv->Clear(vec);
        g_seh_armed = 0;
    }
    CHECK(g_seh_code == 0xE0001440u, "Clear SEH caught code=0x%lx", (unsigned long)g_seh_code);
    CHECK(a.refs == 1 && b.refs == 1, "Clear chained-SEH drained both refs a=%ld b=%ld", a.refs, b.refs);

    /* Case D: ReplaceAll() chained-SEH unwind */
    CHECK(vv->Append(vec, &a) == S_OK && vv->Append(vec, &b) == S_OK, "re-Append a,b");
    FakeInsp c = { &g_fi_vtbl, 1, 0, 0, NULL, 0, 0 };
    void *new_arr[1] = { &c };
    b.throw_on_release = 1;
    g_seh_code = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        vv->ReplaceAll(vec, 1, new_arr);
        g_seh_armed = 0;
    }
    CHECK(g_seh_code == 0xE0001440u, "ReplaceAll SEH caught code=0x%lx", (unsigned long)g_seh_code);
    CHECK(a.refs == 1 && b.refs == 1 && c.refs == 2,
          "ReplaceAll chained-SEH refs a=%ld b=%ld c=%ld", a.refs, b.refs, c.refs);

    /* Release vec & sr (releases c) */
    vv->Release(vec);
    (*(const ISpeechRecVtbl **)sr)->Release(sr);
    CHECK(c.refs == 1, "c released with vec c=%ld", c.refs);

    /* H49-COM-05: JsonArrayImpl chained-SEH destructor */
    const WCHAR *jcls = L"Windows.Data.Json.JsonArray";
    HSTRING_T hjcls = NULL;
    if (pWcs(jcls, (UINT32)wcslen(jcls), &hjcls) == S_OK) {
        void *jarr = NULL;
        hr = pRoAct(hjcls, &jarr);
        pWds(hjcls);
        if (hr == S_OK && jarr) {
            static const GUID IID_IVecJson = { 0xd44662bc, 0xdce3, 0x59a8, { 0x92,0x72,0x4b,0x21,0x0f,0x33,0x90,0x8b } };
            void *jvec = NULL;
            if ((*(const ISpeechRecVtbl **)jarr)->QueryInterface(jarr, &IID_IVecJson, &jvec) == S_OK && jvec) {
                const IVecInspVtbl *jv = *(const IVecInspVtbl **)jvec;
                FakeInsp j1 = { &g_fi_vtbl, 1, 0, 0, NULL, 0, 0 };
                FakeInsp j2 = { &g_fi_vtbl, 1, 0, 0, NULL, 0, 0 };
                if (jv->Append(jvec, &j1) == S_OK && jv->Append(jvec, &j2) == S_OK) {
                    j2.throw_on_release = 1;
                    g_seh_code = 0;
                    jv->Release(jvec);
                    jvec = NULL;
                    if (setjmp(g_seh_jb) == 0) {
                        g_seh_armed = 1;
                        (*(const ISpeechRecVtbl **)jarr)->Release(jarr);
                        g_seh_armed = 0;
                    }
                    jarr = NULL;
                    CHECK(g_seh_code == 0xE0001440u, "JsonArray dtor SEH caught");
                    CHECK(j1.refs == 1 && j2.refs == 1, "JsonArray chained-SEH dtor j1=%ld j2=%ld", j1.refs, j2.refs);
                }
                if (jvec) jv->Release(jvec);
            }
            if (jarr) (*(const ISpeechRecVtbl **)jarr)->Release(jarr);
        }
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
}

/* ---------------- 3. H49-DLK-03 / H49-DLK-01 (DirectShow BasePin::Connect unwind) ---------------- */
typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DS_MT;

typedef struct FakePin FakePin;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakePin *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakePin *);
    ULONG   (WINAPI *Release)(FakePin *);
    HRESULT (WINAPI *Connect)(FakePin *, void *, const DS_MT *);
    HRESULT (WINAPI *ReceiveConnection)(FakePin *, void *, const DS_MT *);
    HRESULT (WINAPI *Disconnect)(FakePin *);
    HRESULT (WINAPI *ConnectedTo)(FakePin *, void **);
    HRESULT (WINAPI *ConnectionMediaType)(FakePin *, DS_MT *);
    HRESULT (WINAPI *QueryPinInfo)(FakePin *, void *);
    HRESULT (WINAPI *QueryDirection)(FakePin *, int *);
    HRESULT (WINAPI *QueryId)(FakePin *, WCHAR **);
    HRESULT (WINAPI *QueryAccept)(FakePin *, const DS_MT *);
    HRESULT (WINAPI *EnumMediaTypes)(FakePin *, void **);
    HRESULT (WINAPI *QueryInternalConnections)(FakePin *, void **, ULONG *);
    HRESULT (WINAPI *EndOfStream)(FakePin *);
    HRESULT (WINAPI *BeginFlush)(FakePin *);
    HRESULT (WINAPI *EndFlush)(FakePin *);
    HRESULT (WINAPI *NewSegment)(FakePin *, LONGLONG, LONGLONG, double);
} DS_IPinVtbl;

struct FakePin {
    const DS_IPinVtbl *vtbl;
    LONG refs;
    HANDLE inside_ev;
    HANDLE gate_ev;
};

static HRESULT WINAPI fp_qi(FakePin *s, REFIID r, void **p) { (void)r; *p = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI fp_addref(FakePin *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fp_release(FakePin *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fp_connect(FakePin *s, void *p, const DS_MT *m) { (void)s; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fp_recv_conn(FakePin *s, void *p, const DS_MT *m)
{
    (void)p; (void)m;
    if (s->inside_ev) SetEvent(s->inside_ev);
    if (s->gate_ev) WaitForSingleObject(s->gate_ev, 5000);
    return E_FAIL;
}
static HRESULT WINAPI fp_disconn(FakePin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_connto(FakePin *s, void **p) { (void)s; *p = NULL; return E_FAIL; }
static HRESULT WINAPI fp_connmt(FakePin *s, DS_MT *m) { (void)s; (void)m; return E_FAIL; }
static HRESULT WINAPI fp_qinfo(FakePin *s, void *i) { (void)s; (void)i; return E_NOTIMPL; }
static HRESULT WINAPI fp_qdir(FakePin *s, int *d) { (void)s; *d = 0 /* PINDIR_INPUT */; return S_OK; }
static HRESULT WINAPI fp_qid(FakePin *s, WCHAR **id) { (void)s; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI fp_qacc(FakePin *s, const DS_MT *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI fp_enum(FakePin *s, void **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fp_qic(FakePin *s, void **p, ULONG *n) { (void)s; (void)p; if (n) *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI fp_eos(FakePin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_bf(FakePin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_ef(FakePin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_ns(FakePin *s, LONGLONG a, LONGLONG b, double c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static const DS_IPinVtbl g_fp_vtbl = {
    fp_qi, fp_addref, fp_release, fp_connect, fp_recv_conn, fp_disconn, fp_connto,
    fp_connmt, fp_qinfo, fp_qdir, fp_qid, fp_qacc, fp_enum, fp_qic, fp_eos, fp_bf, fp_ef, fp_ns
};

typedef struct {
    void *out_pin;
    FakePin *recv_pin;
} DsTermCtx;

static DWORD WINAPI ds_connect_thread(void *arg)
{
    DsTermCtx *ctx = (DsTermCtx *)arg;
    static const GUID MEDIATYPE_Audio = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
    static const GUID MEDIASUBTYPE_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
    static const GUID FORMAT_WaveFormatEx = { 0x05589f81, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };
    DS_MT mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = MEDIATYPE_Audio;
    mt.subtype = MEDIASUBTYPE_PCM;
    mt.formattype = FORMAT_WaveFormatEx;
    (*(const DS_IPinVtbl **)ctx->out_pin)->Connect(ctx->out_pin, ctx->recv_pin, &mt);
    return 0;
}

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, LONGLONG);
    HRESULT (WINAPI *GetState)(void *, DWORD, int *);
    HRESULT (WINAPI *SetSyncSource)(void *, void *);
    HRESULT (WINAPI *GetSyncSource)(void *, void **);
    HRESULT (WINAPI *EnumPins)(void *, void **);
} DS_IBaseFilterVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, void **, ULONG *);
} DS_IEnumPinsVtbl;

static void test_dshow_connect_terminate(void)
{
    /* CLSID_ACMWrapper has both input and output pins (BaseFilter subclass) */
    static const CLSID CLSID_ACMWrapper_t = { 0x6a08cf80, 0x0e18, 0x11cf, { 0xa2,0x4d,0x00,0x20,0xaf,0xd7,0x97,0x67 } };
    static const IID IID_IBaseFilter_t    = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
    void *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ACMWrapper_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_t, &flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreateInstance ACMWrapper hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !flt) return;

    void *ep = NULL;
    hr = (*(const DS_IBaseFilterVtbl **)flt)->EnumPins(flt, &ep);
    CHECK(hr == S_OK && ep != NULL, "EnumPins hr=0x%lx", (unsigned long)hr);
    void *out_pin = NULL;
    if (ep) {
        void *pins[4] = { NULL, NULL, NULL, NULL };
        ULONG got = 0;
        if ((*(const DS_IEnumPinsVtbl **)ep)->Next(ep, 4, pins, &got) >= 0) {
            for (ULONG i = 0; i < got; ++i) {
                int dir = -1;
                if ((*(const DS_IPinVtbl **)pins[i])->QueryDirection(pins[i], &dir) == S_OK && dir == 1 && !out_pin) {
                    out_pin = pins[i];
                } else {
                    (*(const DS_IPinVtbl **)pins[i])->Release(pins[i]);
                }
            }
        }
        (*(const DS_IEnumPinsVtbl **)ep)->Release(ep);
    }
    CHECK(out_pin != NULL, "found OutputPin");
    if (out_pin) {
        FakePin rpin = { &g_fp_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
        DsTermCtx ctx = { out_pin, &rpin };
        HANDLE th = CreateThread(NULL, 0, ds_connect_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread ds_connect_thread");
        if (th) {
            DWORD wr = WaitForSingleObject(rpin.inside_ev, 5000);
            CHECK(wr == WAIT_OBJECT_0, "entered ReceiveConnection wr=%lu", wr);
            if (wr == WAIT_OBJECT_0) {
                /* Terminating inside OutputPin::try_connect runs connect_unwound with tt_unwind_ending=true (H49-DLK-03) */
                CHECK(TerminateThread(th, 1), "TerminateThread in ReceiveConnection");
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated thread joined");
            }
            CloseHandle(th);
        }
        /* Must not deadlock on filter_->lock_ or g_slot_mu! */
        void *peer = (void *)(ULONG_PTR)0xdead;
        HRESULT chr = (*(const DS_IPinVtbl **)out_pin)->ConnectedTo(out_pin, &peer);
        CHECK(chr != S_OK && peer == NULL, "ConnectedTo after connect_unwound chr=0x%lx peer=%p", (unsigned long)chr, peer);
        CloseHandle(rpin.inside_ev);
        CloseHandle(rpin.gate_ev);
        (*(const DS_IPinVtbl **)out_pin)->Release(out_pin);
    }
    (*(const DS_IBaseFilterVtbl **)flt)->Release(flt);
}

/* ---------------- 4. H49-PRF-08 (WMP Media/Playlist attribute cursor & clusapi) ---------------- */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp_pad[4];
    void   *core_pad[22]; /* 21 IWMPCore + 1 IWMPCore2 */
    HRESULT (WINAPI *newPlaylist)(void *, BSTR, BSTR, IDispatch **);
    HRESULT (WINAPI *newMedia)(void *, BSTR, IDispatch **);
} WMP_Core3Vtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp_pad[4];
    void   *m_pad[11];
    HRESULT (WINAPI *get_attributeCount)(void *, LONG *);
    HRESULT (WINAPI *getAttributeName)(void *, LONG, BSTR *);
    HRESULT (WINAPI *getItemInfo)(void *, BSTR, BSTR *);
    HRESULT (WINAPI *setItemInfo)(void *, BSTR, BSTR);
} WMP_MediaVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp_pad[4];
    void   *p_pad[3];
    HRESULT (WINAPI *get_attributeCount)(void *, LONG *);
    HRESULT (WINAPI *get_attributeName)(void *, LONG, BSTR *);
    void   *get_item;
    HRESULT (WINAPI *getItemInfo)(void *, BSTR, BSTR *);
    HRESULT (WINAPI *setItemInfo)(void *, BSTR, BSTR);
} WMP_PlaylistVtbl;

static void test_wmp_and_clusapi_enum(void)
{
    static const CLSID CLSID_WMP = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
    static const IID IID_Core3   = { 0x7587c667, 0x628f, 0x499f, { 0x88,0xe7,0x6a,0x6f,0x4e,0x88,0x84,0x64 } };
    static const IID IID_Media   = { 0x94d55e95, 0x3fac, 0x11d3, { 0xb1,0x55,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
    static const IID IID_Plist   = { 0xd5f0f4f1, 0x130c, 0x11d3, { 0xb1,0x4e,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
    void *core = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WMP, NULL, CLSCTX_INPROC_SERVER, &IID_Core3, &core);
    CHECK(hr == S_OK && core != NULL, "CoCreateInstance WMP hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && core) {
        const WMP_Core3Vtbl *cv = *(const WMP_Core3Vtbl **)core;
        BSTR url = SysAllocString(L"test.mp3");
        BSTR pname = SysAllocString(L"pl1");
        IDispatch *md = NULL, *pd = NULL;
        CHECK(cv->newMedia(core, url, &md) == S_OK && md, "newMedia");
        CHECK(cv->newPlaylist(core, pname, url, &pd) == S_OK && pd, "newPlaylist");
        SysFreeString(url);
        SysFreeString(pname);

        if (md) {
            void *media = NULL;
            CHECK(md->lpVtbl->QueryInterface(md, &IID_Media, &media) == S_OK && media, "QI IWMPMedia");
            if (media) {
                const WMP_MediaVtbl *mv = *(const WMP_MediaVtbl **)media;
                const int N = 40;
                for (int i = 0; i < N; ++i) {
                    WCHAR kn[32], vn[32];
                    wsprintfW(kn, L"attr_%03d", i);
                    wsprintfW(vn, L"val_%03d", i);
                    BSTR bk = SysAllocString(kn), bv = SysAllocString(vn);
                    CHECK(mv->setItemInfo(media, bk, bv) == S_OK, "media setItemInfo %d", i);
                    SysFreeString(bk); SysFreeString(bv);
                }
                LONG cnt = 0;
                CHECK(mv->get_attributeCount(media, &cnt) == S_OK && cnt == N, "media attrCount=%ld", cnt);
                for (int i = 0; i < N; ++i) {
                    BSTR out = NULL;
                    WCHAR expect[32];
                    wsprintfW(expect, L"attr_%03d", i);
                    CHECK(mv->getAttributeName(media, i, &out) == S_OK && out && wcscmp(out, expect) == 0,
                          "media fwd attr %d", i);
                    if (out) SysFreeString(out);
                }
                /* Backward walk + invalidation check */
                for (int i = N - 1; i >= 0; --i) {
                    BSTR out = NULL;
                    WCHAR expect[32];
                    wsprintfW(expect, L"attr_%03d", i);
                    CHECK(mv->getAttributeName(media, i, &out) == S_OK && out && wcscmp(out, expect) == 0,
                          "media rev attr %d", i);
                    if (out) SysFreeString(out);
                }
                BSTR bk0 = SysAllocString(L"attr_000a"), bv0 = SysAllocString(L"x");
                CHECK(mv->setItemInfo(media, bk0, bv0) == S_OK, "media invalidate cursor");
                SysFreeString(bk0); SysFreeString(bv0);
                BSTR out1 = NULL;
                CHECK(mv->getAttributeName(media, 1, &out1) == S_OK && out1 && wcscmp(out1, L"attr_000a") == 0,
                      "media post-insert attr 1");
                if (out1) SysFreeString(out1);
                mv->Release(media);
            }
            md->lpVtbl->Release(md);
        }
        if (pd) {
            void *pl = NULL;
            CHECK(pd->lpVtbl->QueryInterface(pd, &IID_Plist, &pl) == S_OK && pl, "QI IWMPPlaylist");
            if (pl) {
                const WMP_PlaylistVtbl *pv = *(const WMP_PlaylistVtbl **)pl;
                const int N = 40;
                for (int i = 0; i < N; ++i) {
                    WCHAR kn[32], vn[32];
                    wsprintfW(kn, L"pattr_%03d", i);
                    wsprintfW(vn, L"pval_%03d", i);
                    BSTR bk = SysAllocString(kn), bv = SysAllocString(vn);
                    CHECK(pv->setItemInfo(pl, bk, bv) == S_OK, "pl setItemInfo %d", i);
                    SysFreeString(bk); SysFreeString(bv);
                }
                for (int i = 0; i < N; ++i) {
                    BSTR out = NULL;
                    WCHAR expect[32];
                    wsprintfW(expect, L"pattr_%03d", i);
                    CHECK(pv->get_attributeName(pl, i, &out) == S_OK && out && wcscmp(out, expect) == 0,
                          "pl fwd attr %d", i);
                    if (out) SysFreeString(out);
                }
                pv->Release(pl);
            }
            pd->lpVtbl->Release(pd);
        }
        cv->Release(core);
    }

    HMODULE mod = LoadLibraryW(L"clusapi.dll");
    CHECK(mod != NULL, "clusapi.dll");
    if (mod) {
        typedef HANDLE (WINAPI *fn_OpenCluster)(const WCHAR *);
        typedef LONG   (WINAPI *fn_ClusterRegEnumKey)(HANDLE, DWORD, WCHAR *, DWORD *, void *);
        typedef LONG   (WINAPI *fn_ClusterRegEnumValue)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
        fn_OpenCluster pOpen = (fn_OpenCluster)GetProcAddress(mod, "OpenCluster");
        fn_ClusterRegEnumKey pEnumKey = (fn_ClusterRegEnumKey)GetProcAddress(mod, "ClusterRegEnumKey");
        fn_ClusterRegEnumValue pEnumVal = (fn_ClusterRegEnumValue)GetProcAddress(mod, "ClusterRegEnumValue");
        CHECK(pOpen && pEnumKey && pEnumVal, "clusapi exports");
        if (pOpen && pEnumKey && pEnumVal) {
            CHECK(pOpen(NULL) == NULL && GetLastError() == 1753u, "OpenCluster(NULL) offline");
            WCHAR buf[16]; DWORD cch = 16;
            CHECK(pEnumKey((HANDLE)(ULONG_PTR)0x1234, 0, buf, &cch, NULL) == ERROR_INVALID_HANDLE, "ClusterRegEnumKey bad handle");
            CHECK(pEnumVal((HANDLE)(ULONG_PTR)0x1234, 0, buf, &cch, NULL, NULL, NULL) == ERROR_INVALID_HANDLE, "ClusterRegEnumValue bad handle");
        }
    }
}

/* ---------------- 5. H49-AV-07 (audio.cpp read-only *out pointers) ---------------- */
static void test_audio_ro_out(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO");
    if (!ro) return;

    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && en) {
        IMMDevice *dev = NULL;
        hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
        if (hr == S_OK && dev) {
            IAudioSessionManager2 *sm = NULL;
            hr = IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm);
            CHECK(hr == S_OK && sm != NULL, "Activate IAudioSessionManager2 hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK && sm) {
                CHECK(IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, (IAudioSessionControl **)ro) == E_POINTER,
                      "GetAudioSessionControl(RO) -> E_POINTER");
                CHECK(IAudioSessionManager2_GetSimpleAudioVolume(sm, NULL, FALSE, (ISimpleAudioVolume **)ro) == E_POINTER,
                      "GetSimpleAudioVolume(RO) -> E_POINTER");

                IAudioSessionControl *sc = NULL;
                CHECK(IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, &sc) == S_OK && sc, "GetAudioSessionControl ok");
                IAudioSessionEnumerator *se = NULL;
                CHECK(IAudioSessionManager2_GetSessionEnumerator(sm, &se) == S_OK && se, "GetSessionEnumerator ok");
                if (se) {
                    CHECK(IAudioSessionEnumerator_GetCount(se, (int *)ro) == E_POINTER, "GetCount(RO) -> E_POINTER");
                    CHECK(IAudioSessionEnumerator_GetSession(se, 0, (IAudioSessionControl **)ro) == E_POINTER,
                          "GetSession(0, RO) -> E_POINTER");
                    IAudioSessionEnumerator_Release(se);
                }
                if (sc) IAudioSessionControl_Release(sc);
                IAudioSessionManager2_Release(sm);
            }
            IMMDevice_Release(dev);
        }
        IMMDeviceEnumerator_Release(en);
    }
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---------------- 6. H49-AV-04 (heap segments & VirtualQuery) ---------------- */
static void test_heap_and_vm(void)
{
    HANDLE h = HeapCreate(0, 4096, 0);
    CHECK(h != NULL, "HeapCreate");
    if (h) {
        void *ptrs[24];
        for (int i = 0; i < 24; ++i) {
            ptrs[i] = HeapAlloc(h, 0, 128 * 1024);
            CHECK(ptrs[i] != NULL, "HeapAlloc seg %d", i);
        }
        PROCESS_HEAP_ENTRY e;
        memset(&e, 0, sizeof(e));
        int entries = 0;
        while (HeapWalk(h, &e)) entries++;
        CHECK(entries >= 24, "HeapWalk entries=%d", entries);
        for (int i = 0; i < 24; ++i) if (ptrs[i]) HeapFree(h, 0, ptrs[i]);
        CHECK(HeapDestroy(h), "HeapDestroy");
    }
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(GetModuleHandleW(NULL), &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery exe");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_ntdll_nextproc();
    test_winrt_constraint_vector();
    test_dshow_connect_terminate();
    test_wmp_and_clusapi_enum();
    test_audio_ro_out();
    test_heap_and_vm();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H49_P0_COM1_NEXTP_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H49_P0_COM1_NEXTP_1440 OK\n");
    return 0;
}

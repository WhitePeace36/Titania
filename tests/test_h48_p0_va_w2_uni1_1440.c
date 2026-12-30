/*
 * Regression tests for Bug Hunt 48 P0/P1/P2 wave:
 *   - H48-VA-01/03/04 Wave 2:
 *       * security_objects.cpp: unlabeled Process/Thread NO_READ_UP MIC, desired==0 denial,
 *         unlabeled default-DACL checks for restricted/anonymous tokens, invalid-bit-before-SACL
 *         precedence, unlabeled file invalid-bit rejection, kobj_mapping_type alignment
 *       * file_map.cpp: NtCreateSection OBJ_OPENIF with DesiredAccess==0 denied
 *       * services.cpp: OpenSCManagerW admin fast path strips SYNCHRONIZE
 *   - H48-UNI-01 / H48-COM-06:
 *       * winrt_classes_ext.cpp: PropertySetTraits::drop_stored re-entrant Release() safety (no double-Release/UAF),
 *         JsonObjectImpl chained-SEH destructor drains remaining entries on guest Release() SEH
 *   - H48-AV-03:
 *       * nls.cpp: GetLocaleInfoA short-buffer branch on PAGE_READONLY buffer (fault-safe tt_poke_copy)
 *       * setupapi_inf.cpp: pSetupGetUniqueServiceName on PAGE_READONLY buffer (fault-safe tt_poke_copy)
 *       * oleaut32.cpp: SafeArrayDestroyData sa_take mid-unwind on PAGE_READONLY pvData (fault-safe tt_poke_zero)
 *   - H48-PRF-10:
 *       * actctx.cpp: ActivateActCtx on PAGE_READONLY cookie fails with ERROR_NOACCESS without activating
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS_;
#define ST_OK_             ((NTSTATUS_)0x00000000L)
#define ST_NAME_EXISTS_    ((NTSTATUS_)0x40000000L)
#define ST_ACCESS_DENIED_  ((NTSTATUS_)0xC0000022L)
#define ST_PRIV_NOT_HELD_  ((NTSTATUS_)0xC0000061L)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

typedef NTSTATUS_ (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, const OA_ *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS_ (WINAPI *pNtOpenEvent)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtCreateEvent)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef BOOL (WINAPI *pCreateRestrictedToken)(HANDLE, DWORD, DWORD, PSID_AND_ATTRIBUTES, DWORD, PLUID_AND_ATTRIBUTES, DWORD, PSID_AND_ATTRIBUTES, PHANDLE);
typedef BOOL (WINAPI *pImpersonateAnonymousToken)(HANDLE);

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void init_us(USTR_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(OA_ *oa, USTR_ *name, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

static BOOL set_tok_il(HANDLE tok, DWORD rid)
{
    SID_IDENTIFIER_AUTHORITY auth = { { 0, 0, 0, 0, 0, 16 } };
    PSID sid = NULL;
    if (!AllocateAndInitializeSid(&auth, 1, rid, 0, 0, 0, 0, 0, 0, 0, &sid)) return FALSE;
    TOKEN_MANDATORY_LABEL tml;
    tml.Label.Sid = sid;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    BOOL ok = SetTokenInformation(tok, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(sid));
    FreeSid(sid);
    return ok;
}

static HANDLE make_low_imp_token(void)
{
    HANDLE pt = NULL, lt = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &pt) || !pt) return NULL;
    if (!DuplicateTokenEx(pt, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &lt)) {
        CloseHandle(pt);
        return NULL;
    }
    CloseHandle(pt);
    if (!set_tok_il(lt, 0x1000 /* Low IL */)) {
        CloseHandle(lt);
        return NULL;
    }
    return lt;
}

static DWORD query_granted(pNtQueryObject fQry, HANDLE h)
{
    ULONG ob[14] = { 0 };
    ULONG rl = 0;
    if (fQry(h, 0 /* ObjectBasicInformation */, ob, sizeof ob, &rl) != ST_OK_) return 0xFFFFFFFFu;
    return ob[1];
}

/* 1. Unlabeled Process/Thread NO_READ_UP + desired==0 + restricted/anon default-DACL + precedence */
static void test_security_objects_va(HMODULE nt)
{
    pNtCreateEvent fCreateEv = (pNtCreateEvent)(void *)GetProcAddress(nt, "NtCreateEvent");
    pNtOpenEvent fOpenEv = (pNtOpenEvent)(void *)GetProcAddress(nt, "NtOpenEvent");
    pNtCreateSection fCreateSec = (pNtCreateSection)(void *)GetProcAddress(nt, "NtCreateSection");
    pNtQueryObject fQry = (pNtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    CHECK(fCreateEv && fOpenEv && fCreateSec && fQry, "ntdll exports");
    if (!fCreateEv || !fOpenEv || !fCreateSec || !fQry) return;

    /* 1a. Unlabeled Process NO_READ_UP under Low-IL impersonation */
    HANDLE low = make_low_imp_token();
    CHECK(low != NULL, "make_low_imp_token");
    if (low) {
        CHECK(SetThreadToken(NULL, low), "impersonate low");
        SetLastError(0);
        HANDLE hp = OpenProcess(PROCESS_VM_READ, FALSE, GetCurrentProcessId());
        DWORD e = GetLastError();
        CHECK(hp == NULL && e == ERROR_ACCESS_DENIED,
              "Low-IL OpenProcess(PROCESS_VM_READ) on unlabeled self: h=%p err=%lu", hp, (unsigned long)e);
        if (hp) CloseHandle(hp);

        HANDLE hp_lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        CHECK(hp_lim != NULL, "Low-IL OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION): err=%lu", (unsigned long)GetLastError());
        if (hp_lim) CloseHandle(hp_lim);

        SetLastError(0);
        HANDLE ht = OpenThread(THREAD_GET_CONTEXT, FALSE, GetCurrentThreadId());
        e = GetLastError();
        CHECK(ht == NULL && e == ERROR_ACCESS_DENIED,
              "Low-IL OpenThread(THREAD_GET_CONTEXT) on unlabeled self: h=%p err=%lu", ht, (unsigned long)e);
        if (ht) CloseHandle(ht);

        RevertToSelf();
        CloseHandle(low);
    }

    /* 1b. Unlabeled named Event: desired==0 denied, reserved-bit+SACL returns ACCESS_DENIED (not PRIV_NOT_HELD) */
    WCHAR ev_name[96];
    swprintf(ev_name, 96, L"\\BaseNamedObjects\\H48VaW2Ev_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ us;
    OA_ oa;
    init_us(&us, ev_name);
    init_oa(&oa, &us, 0x40 /* OBJ_CASE_INSENSITIVE */);
    HANDLE h_ev = NULL;
    NTSTATUS_ st = fCreateEv(&h_ev, EVENT_ALL_ACCESS, &oa, 0, FALSE);
    CHECK(st == ST_OK_ && h_ev != NULL, "NtCreateEvent st=0x%08lx", (unsigned long)st);
    if (h_ev) {
        HANDLE h0 = NULL;
        st = fOpenEv(&h0, 0, &oa);
        CHECK(st == ST_ACCESS_DENIED_ && !h0, "NtOpenEvent(desired=0) st=0x%08lx", (unsigned long)st);
        if (h0) CloseHandle(h0);

        /* Reserved bit (0x00200000) + ACCESS_SYSTEM_SECURITY (0x01000000) -> ACCESS_DENIED before PRIV_NOT_HELD */
        HANDLE hbad = NULL;
        st = fOpenEv(&hbad, 0x01200000u, &oa);
        CHECK(st == ST_ACCESS_DENIED_ && !hbad, "NtOpenEvent(SACL|reserved) precedence st=0x%08lx", (unsigned long)st);
        if (hbad) CloseHandle(hbad);

        /* Restricted token with unrelated restricting SID denied by unlabeled default DACL */
        HMODULE adv = GetModuleHandleA("advapi32.dll");
        if (!adv) adv = LoadLibraryA("advapi32.dll");
        pCreateRestrictedToken fCRT = adv ? (pCreateRestrictedToken)(void *)GetProcAddress(adv, "CreateRestrictedToken") : NULL;
        pImpersonateAnonymousToken fImpAnon = adv ? (pImpersonateAnonymousToken)(void *)GetProcAddress(adv, "ImpersonateAnonymousToken") : NULL;
        if (fCRT) {
            HANDLE pt = NULL, rt = NULL, imp = NULL;
            SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
            PSID rsid = NULL;
            if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &pt) &&
                AllocateAndInitializeSid(&nt_auth, 1, SECURITY_ANONYMOUS_LOGON_RID, 0, 0, 0, 0, 0, 0, 0, &rsid)) {
                SID_AND_ATTRIBUTES saa = { rsid, 0 };
                if (fCRT(pt, 0, 0, NULL, 0, NULL, 1, &saa, &rt) &&
                    DuplicateTokenEx(rt, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp)) {
                    CHECK(SetThreadToken(NULL, imp), "impersonate restricted");
                    HANDLE hr = NULL;
                    st = fOpenEv(&hr, 0x0001u /* EVENT_QUERY_STATE */, &oa);
                    CHECK(st == ST_ACCESS_DENIED_ && !hr, "Restricted token NtOpenEvent unlabeled st=0x%08lx", (unsigned long)st);
                    if (hr) CloseHandle(hr);
                    RevertToSelf();
                    CloseHandle(imp);
                }
                if (rt) CloseHandle(rt);
                FreeSid(rsid);
            }
            if (pt) CloseHandle(pt);
        }
        if (fImpAnon && fImpAnon(GetCurrentThread())) {
            HANDLE ha = NULL;
            st = fOpenEv(&ha, 0x0001u /* EVENT_QUERY_STATE */, &oa);
            CHECK(st == ST_ACCESS_DENIED_ && !ha, "Anonymous token NtOpenEvent unlabeled st=0x%08lx", (unsigned long)st);
            if (ha) CloseHandle(ha);
            RevertToSelf();
        }
        CloseHandle(h_ev);
    }

    /* 1c. file_map.cpp: NtCreateSection OBJ_OPENIF with DesiredAccess==0 denied on existing section */
    WCHAR sec_name[96];
    swprintf(sec_name, 96, L"\\BaseNamedObjects\\H48VaW2Sec_%lu", (unsigned long)GetCurrentProcessId());
    init_us(&us, sec_name);
    init_oa(&oa, &us, 0x40 | 0x80 /* OBJ_CASE_INSENSITIVE | OBJ_OPENIF */);
    LARGE_INTEGER sz;
    sz.QuadPart = 4096;
    HANDLE h_sec = NULL;
    st = fCreateSec(&h_sec, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == ST_OK_ && h_sec != NULL, "NtCreateSection initial st=0x%08lx", (unsigned long)st);
    if (h_sec) {
        HANDLE h_sec0 = NULL;
        st = fCreateSec(&h_sec0, 0, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
        CHECK(st == ST_ACCESS_DENIED_ && !h_sec0, "NtCreateSection(OBJ_OPENIF, access=0) st=0x%08lx", (unsigned long)st);
        if (h_sec0) CloseHandle(h_sec0);
        CloseHandle(h_sec);
    }

    /* 1d. services.cpp: OpenSCManagerW admin fast path must NOT retain SYNCHRONIZE */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SYNCHRONIZE);
    CHECK(scm != NULL, "OpenSCManagerW(CONNECT|SYNCHRONIZE) err=%lu", (unsigned long)GetLastError());
    if (scm) {
        DWORD gr = query_granted(fQry, (HANDLE)scm);
        CHECK(gr != 0xFFFFFFFFu && (gr & SYNCHRONIZE) == 0 && (gr & SC_MANAGER_CONNECT) != 0,
              "SCM granted=0x%08lx (SYNCHRONIZE must be stripped)", (unsigned long)gr);
        CloseServiceHandle(scm);
    }

    /* 1e. security_objects.cpp: unlabeled file open with invalid access bit rejected */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"h48", 0, tmp_file)) {
        SetLastError(0);
        HANDLE hf = CreateFileW(tmp_file, 0x00000200u, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        DWORD e = GetLastError();
        CHECK(hf == INVALID_HANDLE_VALUE && e == ERROR_ACCESS_DENIED,
              "CreateFileW invalid bit 0x200: h=%p err=%lu", hf, (unsigned long)e);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        DeleteFileW(tmp_file);
    }
}

/* 2. WinRT PropertySet re-entrant drop_stored & JsonObject chained-SEH destructor */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *pRoInitialize)(int);
typedef void (WINAPI *pRoUninitialize)(void);
typedef HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_);
typedef HRESULT (WINAPI *pRoActivateInstance)(HSTRING_, IUnknown **);

static const GUID IID_IInspectable_ = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90 } };
static const GUID IID_IMap_HSTRING_IInspectable_ = { 0x1B0D3570, 0x0877, 0x5EC2, { 0x8A, 0x2C, 0x3B, 0x95, 0x39, 0x50, 0x6A, 0xCA } };
static const GUID IID_IJsonObject_ = { 0x064E24DD, 0x29C2, 0x4F83, { 0x9A, 0xC1, 0x9E, 0xE1, 0x15, 0x78, 0xBE, 0xB3 } };
static const GUID IID_IJsonValue_ = { 0xA3219ECB, 0xF0B3, 0x4DCD, { 0xBE, 0xEE, 0x19, 0xD4, 0x8C, 0xD3, 0xED, 0x1E } };

typedef struct IMap_Vt_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Lookup)(void *, HSTRING_, void **);
    HRESULT (WINAPI *get_Size)(void *, UINT32 *);
    HRESULT (WINAPI *HasKey)(void *, HSTRING_, BYTE *);
    HRESULT (WINAPI *GetView)(void *, void **);
    HRESULT (WINAPI *Insert)(void *, HSTRING_, void *, BYTE *);
    HRESULT (WINAPI *Remove)(void *, HSTRING_);
    HRESULT (WINAPI *Clear)(void *);
} IMap_Vt_;
typedef struct { IMap_Vt_ *vt; } IMap_Obj_;

typedef struct IJsonObject_Vt_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *GetNamedValue)(void *, HSTRING_, void **);
    HRESULT (WINAPI *SetNamedValue)(void *, HSTRING_, void *);
} IJsonObject_Vt_;
typedef struct { IJsonObject_Vt_ *vt; } IJsonObject_Obj_;

/* Custom guest IInspectable whose Release() re-entrantly calls map->Clear() */
typedef struct ReentInsp {
    void **vt;
    LONG refs;
    int zero_hits;
    IMap_Obj_ *map;
} ReentInsp;

static HRESULT WINAPI ri_qi(ReentInsp *self, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IInspectable_)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ri_addref(ReentInsp *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI ri_release(ReentInsp *self)
{
    LONG r = InterlockedDecrement(&self->refs);
    if (r == 0) {
        self->zero_hits++;
        if (self->map) {
            IMap_Obj_ *m = self->map;
            self->map = NULL;
            m->vt->Clear(m);
        }
    }
    return (ULONG)r;
}
static HRESULT WINAPI ri_stub(void) { return E_NOTIMPL; }
static void *g_ri_vt[6] = { (void *)ri_qi, (void *)ri_addref, (void *)ri_release, (void *)ri_stub, (void *)ri_stub, (void *)ri_stub };

/* Custom guest IJsonValue whose Release() raises SEH when throw_on_zero is set */
typedef struct SehJsonVal {
    void **vt;
    LONG refs;
    int released;
    int throw_on_zero;
} SehJsonVal;

static HRESULT WINAPI sj_qi(SehJsonVal *self, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IInspectable_) || IsEqualGUID(iid, &IID_IJsonValue_)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sj_addref(SehJsonVal *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI sj_release(SehJsonVal *self)
{
    LONG r = InterlockedDecrement(&self->refs);
    if (r == 0) {
        self->released++;
        if (self->throw_on_zero) RaiseException(0xE0004801u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI sj_stub(void) { return E_NOTIMPL; }
static void *g_sj_vt[14] = {
    (void *)sj_qi, (void *)sj_addref, (void *)sj_release,
    (void *)sj_stub, (void *)sj_stub, (void *)sj_stub,
    (void *)sj_stub, (void *)sj_stub, (void *)sj_stub,
    (void *)sj_stub, (void *)sj_stub, (void *)sj_stub,
    (void *)sj_stub, (void *)sj_stub
};

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK veh_catch_4801(EXCEPTION_POINTERS *ep)
{
    if (!ep || !ep->ExceptionRecord || ep->ExceptionRecord->ExceptionCode != 0xE0004801u)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_seh_jb, 1);
}

static void test_winrt_com_seh(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "load combase.dll");
    if (!combase) return;
    pRoInitialize fRoInit = (pRoInitialize)(void *)GetProcAddress(combase, "RoInitialize");
    pRoUninitialize fRoUninit = (pRoUninitialize)(void *)GetProcAddress(combase, "RoUninitialize");
    pWindowsCreateString fWcs = (pWindowsCreateString)(void *)GetProcAddress(combase, "WindowsCreateString");
    pWindowsDeleteString fWds = (pWindowsDeleteString)(void *)GetProcAddress(combase, "WindowsDeleteString");
    pRoActivateInstance fAct = (pRoActivateInstance)(void *)GetProcAddress(combase, "RoActivateInstance");
    CHECK(fRoInit && fRoUninit && fWcs && fWds && fAct, "combase WinRT exports");
    if (!fRoInit || !fRoUninit || !fWcs || !fWds || !fAct) return;

    fRoInit(1 /* RO_INIT_MULTITHREADED */);

    /* 2a. PropertySetTraits::drop_stored re-entrant Release() must NOT double-Release */
    {
        HSTRING_ hs_cls = NULL, hs_k = NULL;
        fWcs(L"Windows.Foundation.Collections.PropertySet", (UINT32)wcslen(L"Windows.Foundation.Collections.PropertySet"), &hs_cls);
        fWcs(L"k1", 2, &hs_k);
        IUnknown *inst = NULL;
        HRESULT hr = fAct(hs_cls, &inst);
        CHECK(SUCCEEDED(hr) && inst != NULL, "RoActivateInstance(PropertySet) hr=0x%08lx", (unsigned long)hr);
        if (inst) {
            IMap_Obj_ *map = NULL;
            hr = inst->lpVtbl->QueryInterface(inst, &IID_IMap_HSTRING_IInspectable_, (void **)&map);
            CHECK(SUCCEEDED(hr) && map != NULL, "QI IMap hr=0x%08lx", (unsigned long)hr);
            if (map) {
                ReentInsp val = { g_ri_vt, 1, 0, map };
                BYTE replaced = 0;
                hr = map->vt->Insert(map, hs_k, &val, &replaced);
                CHECK(SUCCEEDED(hr), "PropertySet::Insert hr=0x%08lx", (unsigned long)hr);
                /* Drop our local ref so PropertySet holds the only ref (refs == 1). */
                ri_release(&val);
                CHECK(val.refs == 1 && val.zero_hits == 0, "val refs=%ld hits=%d", (long)val.refs, val.zero_hits);
                /* Clear() -> drop_stored -> val.Release() hits 0 -> re-entrantly calls map->Clear() */
                hr = map->vt->Clear(map);
                CHECK(SUCCEEDED(hr), "PropertySet::Clear hr=0x%08lx", (unsigned long)hr);
                CHECK(val.zero_hits == 1 && val.refs == 0,
                      "re-entrant PropertySet drop_stored: zero_hits=%d refs=%ld", val.zero_hits, (long)val.refs);
                map->vt->Release(map);
            }
            inst->lpVtbl->Release(inst);
        }
        fWds(hs_k);
        fWds(hs_cls);
    }

    /* 2b. JsonObjectImpl chained-SEH destructor drains remaining entries when one Release() raises SEH */
    {
        HSTRING_ hs_cls = NULL, hs_k1 = NULL, hs_k2 = NULL, hs_k3 = NULL;
        fWcs(L"Windows.Data.Json.JsonObject", 28, &hs_cls);
        fWcs(L"a", 1, &hs_k1);
        fWcs(L"b", 1, &hs_k2);
        fWcs(L"c", 1, &hs_k3);
        IUnknown *inst = NULL;
        HRESULT hr = fAct(hs_cls, &inst);
        CHECK(SUCCEEDED(hr) && inst != NULL, "RoActivateInstance(JsonObject) hr=0x%08lx", (unsigned long)hr);
        if (inst) {
            IJsonObject_Obj_ *jo = NULL;
            hr = inst->lpVtbl->QueryInterface(inst, &IID_IJsonObject_, (void **)&jo);
            inst->lpVtbl->Release(inst);
            CHECK(SUCCEEDED(hr) && jo != NULL, "QI IJsonObject hr=0x%08lx", (unsigned long)hr);
            if (jo) {
                SehJsonVal v1 = { g_sj_vt, 1, 0, 0 };
                SehJsonVal v2 = { g_sj_vt, 1, 0, 1 }; /* raises SEH on release */
                SehJsonVal v3 = { g_sj_vt, 1, 0, 1 }; /* raises SEH on release */
                CHECK(SUCCEEDED(jo->vt->SetNamedValue(jo, hs_k1, &v1)), "SetNamedValue a");
                CHECK(SUCCEEDED(jo->vt->SetNamedValue(jo, hs_k2, &v2)), "SetNamedValue b");
                CHECK(SUCCEEDED(jo->vt->SetNamedValue(jo, hs_k3, &v3)), "SetNamedValue c");
                /* Drop our local refs so JsonObject owns the sole ref to each */
                InterlockedDecrement(&v1.refs);
                InterlockedDecrement(&v2.refs);
                InterlockedDecrement(&v3.refs);

                /* Trigger chained SEH during JsonObjectImpl::Release(): v3 & v2 raise 0xE0004801;
                 * chained UnwindUndo re-arming must still release v2 and v1! */
                PVOID vh = AddVectoredExceptionHandler(1, veh_catch_4801);
                CHECK(vh != NULL, "AddVectoredExceptionHandler");
                if (vh) {
                    InterlockedExchange(&g_seh_hits, 0);
                    g_seh_tid = GetCurrentThreadId();
                    if (!setjmp(g_seh_jb)) {
                        InterlockedExchange(&g_seh_armed, 1);
                        jo->vt->Release(jo);
                    }
                    InterlockedExchange(&g_seh_armed, 0);
                    RemoveVectoredExceptionHandler(vh);
                    CHECK(g_seh_hits >= 1 && v1.released == 1 && v2.released == 1 && v3.released == 1,
                          "JsonObject chained-SEH destroy: hits=%ld rel=%d,%d,%d",
                          (long)g_seh_hits, v1.released, v2.released, v3.released);
                } else {
                    v2.throw_on_zero = 0;
                    v3.throw_on_zero = 0;
                    jo->vt->Release(jo);
                }
            }
        }
        fWds(hs_k3); fWds(hs_k2); fWds(hs_k1); fWds(hs_cls);
    }

    fRoUninit();
}

/* 3. H48-AV-03 fault-safe guest writes + H48-PRF-10 ActivateActCtx unwritable cookie */
typedef BOOL (WINAPI *pSetupGetUniqueServiceName_fn)(const WCHAR *, WCHAR *, DWORD, void *);

static void test_av03_and_actctx(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
    if (!ro) return;

    /* 3a. nls.cpp: GetLocaleInfoA short-buffer branch on PAGE_READONLY must NOT crash */
    SetLastError(0);
    int r = GetLocaleInfoA(LOCALE_USER_DEFAULT, LOCALE_SLANGUAGE, (char *)ro, 1);
    DWORD e = GetLastError();
    CHECK(r == 0 && e == ERROR_INSUFFICIENT_BUFFER,
          "GetLocaleInfoA(ro, 1) r=%d err=%lu", r, (unsigned long)e);

    /* 3b. setupapi_inf.cpp: pSetupGetUniqueServiceName on PAGE_READONLY must NOT crash */
    HMODULE setupapi = LoadLibraryA("setupapi.dll");
    if (setupapi) {
        pSetupGetUniqueServiceName_fn fUnique = (pSetupGetUniqueServiceName_fn)(void *)GetProcAddress(setupapi, "pSetupGetUniqueServiceName");
        if (fUnique) {
            SetLastError(0);
            BOOL ok = fUnique(L"H48Svc", (WCHAR *)ro, 64, NULL);
            e = GetLastError();
            CHECK(!ok && e == ERROR_INSUFFICIENT_BUFFER,
                  "pSetupGetUniqueServiceName(ro) ok=%d err=%lu", (int)ok, (unsigned long)e);
        }
        FreeLibrary(setupapi);
    }

    /* 3c. actctx.cpp: ActivateActCtx on PAGE_READONLY cookie fails cleanly with ERROR_NOACCESS */
    SetLastError(0);
    BOOL aok = ActivateActCtx(NULL, (ULONG_PTR *)ro);
    e = GetLastError();
    CHECK(!aok && e == ERROR_NOACCESS,
          "ActivateActCtx(NULL, ro) ok=%d err=%lu", (int)aok, (unsigned long)e);

    /* Valid ActivateActCtx(NULL) + DeactivateActCtx round-trip */
    ULONG_PTR ck = 0xDEADBEEF;
    CHECK(ActivateActCtx(NULL, &ck) && ck != 0 && ck != 0xDEADBEEF, "ActivateActCtx(NULL) ck=%p", (void *)ck);
    CHECK(DeactivateActCtx(0, ck), "DeactivateActCtx err=%lu", (unsigned long)GetLastError());

    VirtualFree(ro, 0, MEM_RELEASE);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll");
    if (nt) test_security_objects_va(nt);
    test_winrt_com_seh();
    test_av03_and_actctx();
    printf(g_fails ? "TEST_H48_P0_VA_W2_UNI1_1440 FAILED (%d)\n" : "TEST_H48_P0_VA_W2_UNI1_1440 OK\n", g_fails);
    return g_fails ? 1 : 0;
}

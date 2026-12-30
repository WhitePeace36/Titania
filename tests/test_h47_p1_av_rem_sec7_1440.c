/* Bug Hunt 47/46 P1 regression test:
 * - H46-SEC-07: fault-safe SID/ACL/SD snapshots in IsValidSid, IsValidAcl,
 *   GetAclInformation, AddConditionalAce, GetSecurityInfoExW, TreeResetNamedSecurityInfoW
 * - H47-AV-03: fault-safe TryBuf guest copy in httpapi (HttpAddFragmentToCache)
 *   and d2d1_effect (ID2D1Effect::SetValue)
 * - H47-AV-05 + H46-UNW-10: rtworkq (MmcssOp, work queue deque, timed_items,
 *   join/deadline tt_poke rollback, platform_events) & kernel32_heap ScopedLock
 *   commit-routine pin suspend/resume without deadlock
 * - H47-AV-07: dbgeng (sym_*Path* & StartServer) and netprofm (Advise/EnumConnections)
 */
#define COBJMACROS
#define CINTERFACE
#include <winsock2.h>
#include <initguid.h>
#include <windows.h>
#include <aclapi.h>
#include <http.h>
#include <olectl.h>
#include <d3d11.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
#include <netlistmgr.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

/* Allocate 2 pages: first RW, second PAGE_NOACCESS. Caller frees base with MEM_RELEASE. */
static BYTE *alloc_guard_pair(size_t *page_sz_out)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t ps = si.dwPageSize ? (size_t)si.dwPageSize : 4096u;
    if (page_sz_out) *page_sz_out = ps;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, ps * 2u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(base + ps, ps, PAGE_NOACCESS, &oldp)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    return base;
}

/* ---- 1. H46-SEC-07: IsValidSid / IsValidAcl / GetAclInformation / AddConditionalAce / GetSecurityInfoExW ---- */
static void test_h46_sec07(void)
{
    size_t ps = 0;
    BYTE *base = alloc_guard_pair(&ps);
    CHECK(base != NULL, "alloc_guard_pair failed");
    if (!base) return;

    /* Valid SID S-1-1-0 (12 bytes) */
    BYTE good_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    CHECK(IsValidSid(good_sid), "IsValidSid failed on valid SID");

    /* SID header (8 bytes) in readable page, subauthority (4 bytes) in PAGE_NOACCESS */
    BYTE *trunc_sid = base + ps - 8;
    memcpy(trunc_sid, good_sid, 8);
    SetLastError(0);
    CHECK(!IsValidSid(trunc_sid), "IsValidSid should fail on guard-straddling SID");
    CHECK(GetLastError() == ERROR_INVALID_SID, "IsValidSid err=%lu expected %u",
          (unsigned long)GetLastError(), (unsigned)ERROR_INVALID_SID);
    CHECK(!IsValidSid(base + ps), "IsValidSid should fail on PAGE_NOACCESS");

    /* Valid ACL */
    BYTE acl_buf[256];
    ACL *acl = (ACL *)acl_buf;
    CHECK(InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION), "InitializeAcl failed");
    CHECK(IsValidAcl(acl), "IsValidAcl failed on valid ACL");

    /* ACL header (8 bytes) in readable page, body (AclSize=64) spills into PAGE_NOACCESS */
    ACL *trunc_acl = (ACL *)(base + ps - sizeof(ACL));
    trunc_acl->AclRevision = ACL_REVISION;
    trunc_acl->Sbz1 = 0;
    trunc_acl->AclSize = 64;
    trunc_acl->AceCount = 0;
    trunc_acl->Sbz2 = 0;
    SetLastError(0);
    CHECK(!IsValidAcl(trunc_acl), "IsValidAcl should fail on guard-straddling ACL");
    CHECK(GetLastError() == ERROR_INVALID_ACL, "IsValidAcl err=%lu expected %u",
          (unsigned long)GetLastError(), (unsigned)ERROR_INVALID_ACL);

    ACL_SIZE_INFORMATION asi;
    memset(&asi, 0, sizeof(asi));
    SetLastError(0);
    CHECK(!GetAclInformation(trunc_acl, &asi, sizeof(asi), AclSizeInformation),
          "GetAclInformation should fail on guard-straddling ACL");

    /* AddConditionalAce */
    HMODULE hAdv = GetModuleHandleA("advapi32.dll");
    typedef BOOL (WINAPI *add_cond_t)(PACL, DWORD, DWORD, UCHAR, DWORD, PSID, PWSTR, PDWORD);
    add_cond_t pAddCond = hAdv ? (add_cond_t)GetProcAddress(hAdv, "AddConditionalAce") : NULL;
    CHECK(pAddCond != NULL, "AddConditionalAce export missing");
    if (pAddCond) {
        DWORD rlen = 0;
        WCHAR cond[] = L"(WIN://SYSAPPID == \"foo\")";
        BOOL ok = pAddCond(acl, ACL_REVISION_DS, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
                           GENERIC_READ, good_sid, cond, &rlen);
        CHECK(ok, "AddConditionalAce valid failed err=%lu", (unsigned long)GetLastError());
        CHECK(IsValidAcl(acl), "ACL invalid after AddConditionalAce");
        CHECK(acl->AclRevision == ACL_REVISION_DS && acl->AceCount == 1,
              "ACL rev=%u cnt=%u after AddConditionalAce", acl->AclRevision, acl->AceCount);

        /* Guard-straddling condition string */
        WCHAR *trunc_cond = (WCHAR *)(base + ps - 4);
        trunc_cond[0] = L'(';
        trunc_cond[1] = L'A';
        SetLastError(0);
        CHECK(!pAddCond(acl, ACL_REVISION_DS, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
                        GENERIC_READ, good_sid, trunc_cond, &rlen),
              "AddConditionalAce should fail on guard-straddling condition");
        CHECK(GetLastError() == ERROR_NOACCESS, "AddConditionalAce cond err=%lu",
              (unsigned long)GetLastError());

        /* Guard-straddling SID (re-initialize after trunc_acl/trunc_cond overwrote base+ps-8) */
        memcpy(trunc_sid, good_sid, 8);
        SetLastError(0);
        CHECK(!pAddCond(acl, ACL_REVISION_DS, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
                        GENERIC_READ, trunc_sid, cond, &rlen),
              "AddConditionalAce should fail on guard-straddling SID");
        CHECK(GetLastError() == ERROR_INVALID_SID, "AddConditionalAce sid err=%lu",
              (unsigned long)GetLastError());

        /* Guard-straddling ACL */
        trunc_acl->AclRevision = ACL_REVISION;
        trunc_acl->Sbz1 = 0;
        trunc_acl->AclSize = 64;
        trunc_acl->AceCount = 0;
        trunc_acl->Sbz2 = 0;
        SetLastError(0);
        CHECK(!pAddCond(trunc_acl, ACL_REVISION_DS, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
                        GENERIC_READ, good_sid, cond, &rlen),
              "AddConditionalAce should fail on guard-straddling ACL");

        /* Read-only rlen on undersized ACL */
        BYTE tiny_acl_buf[16];
        ACL *tiny_acl = (ACL *)tiny_acl_buf;
        InitializeAcl(tiny_acl, sizeof(tiny_acl_buf), ACL_REVISION);
        DWORD oldp = 0;
        BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, ps, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(ro_page != NULL, "VirtualAlloc ro_page failed");
        if (ro_page) {
            VirtualProtect(ro_page, ps, PAGE_READONLY, &oldp);
            SetLastError(0);
            CHECK(!pAddCond(tiny_acl, ACL_REVISION_DS, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
                            GENERIC_READ, good_sid, cond, (DWORD *)ro_page),
                  "AddConditionalAce should fail on read-only rlen");
            CHECK(GetLastError() == ERROR_NOACCESS, "AddConditionalAce ro rlen err=%lu",
                  (unsigned long)GetLastError());
            VirtualFree(ro_page, 0, MEM_RELEASE);
        }
    }

    /* GetSecurityInfoExW & TreeResetNamedSecurityInfoW */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    DWORD dlen = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(dlen > 0 && dlen < MAX_PATH, "GetTempPathW failed");
    if (dlen > 0 && dlen < MAX_PATH) {
        swprintf(tmp_file, MAX_PATH, L"%lsh47_sec7_%lu.tmp", tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp failed err=%lu", (unsigned long)GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            typedef DWORD (WINAPI *gsie_t)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION,
                                           LPCWSTR, LPCWSTR, void **, void **, LPWSTR *, LPWSTR *);
            gsie_t pGsie = hAdv ? (gsie_t)GetProcAddress(hAdv, "GetSecurityInfoExW") : NULL;
            CHECK(pGsie != NULL, "GetSecurityInfoExW missing");
            if (pGsie) {
                void *acc = NULL;
                LPWSTR owner = NULL, group = NULL;
                DWORD err = pGsie(hf, SE_FILE_OBJECT,
                                  OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                  NULL, NULL, &acc, NULL, &owner, &group);
                CHECK(err == ERROR_SUCCESS, "GetSecurityInfoExW failed err=%lu", (unsigned long)err);
                if (acc) LocalFree(acc);
                if (owner) LocalFree(owner);
                if (group) LocalFree(group);

                /* Read-only output pointer must fail cleanly without leaking */
                err = pGsie(hf, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                            NULL, NULL, NULL, NULL, (LPWSTR *)(base + ps), NULL);
                CHECK(err != ERROR_SUCCESS, "GetSecurityInfoExW succeeded on PAGE_NOACCESS out");
            }
            CloseHandle(hf);

            typedef DWORD (WINAPI *trnsi_t)(LPWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION,
                                            PSID, PSID, PACL, PACL, BOOL, void *, PROG_INVOKE_SETTING, PVOID);
            trnsi_t pTrnsi = hAdv ? (trnsi_t)GetProcAddress(hAdv, "TreeResetNamedSecurityInfoW") : NULL;
            if (pTrnsi) {
                DWORD err = pTrnsi(tmp_file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                   NULL, NULL, acl, NULL, TRUE, NULL, ProgressInvokeNever, NULL);
                CHECK(err == ERROR_SUCCESS, "TreeResetNamedSecurityInfoW failed err=%lu", (unsigned long)err);
            }
            DeleteFileW(tmp_file);
        }
    }

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ---- 2. H47-AV-03: httpapi TryBuf guest copy ---- */
static void test_h47_av03_httpapi(void)
{
    size_t ps = 0;
    BYTE *base = alloc_guard_pair(&ps);
    CHECK(base != NULL, "alloc_guard_pair failed");
    if (!base) return;

    HMODULE hHttp = LoadLibraryA("httpapi.dll");
    CHECK(hHttp != NULL, "LoadLibrary httpapi.dll failed");
    if (hHttp) {
        typedef ULONG (WINAPI *init_t)(HTTPAPI_VERSION, ULONG, PVOID);
        typedef ULONG (WINAPI *term_t)(ULONG, PVOID);
        typedef ULONG (WINAPI *crq_t)(HTTPAPI_VERSION, PCWSTR, PSECURITY_ATTRIBUTES, ULONG, PHANDLE);
        typedef ULONG (WINAPI *clq_t)(HANDLE);
        typedef ULONG (WINAPI *addf_t)(HANDLE, PCWSTR, PHTTP_DATA_CHUNK, PHTTP_CACHE_POLICY, LPOVERLAPPED);
        typedef ULONG (WINAPI *readf_t)(HANDLE, PCWSTR, PHTTP_BYTE_RANGE, PVOID, ULONG, PULONG, LPOVERLAPPED);

        init_t pInit = (init_t)GetProcAddress(hHttp, "HttpInitialize");
        term_t pTerm = (term_t)GetProcAddress(hHttp, "HttpTerminate");
        crq_t  pCrq  = (crq_t)GetProcAddress(hHttp, "HttpCreateRequestQueue");
        clq_t  pClq  = (clq_t)GetProcAddress(hHttp, "HttpCloseRequestQueue");
        addf_t pAdd  = (addf_t)GetProcAddress(hHttp, "HttpAddFragmentToCache");
        readf_t pRead = (readf_t)GetProcAddress(hHttp, "HttpReadFragmentFromCache");
        CHECK(pInit && pTerm && pCrq && pClq && pAdd && pRead, "httpapi exports missing");
        if (pInit && pTerm && pCrq && pClq && pAdd && pRead) {
            HTTPAPI_VERSION ver = { 2, 0 };
            ULONG err = pInit(ver, HTTP_INITIALIZE_SERVER, NULL);
            CHECK(err == NO_ERROR, "HttpInitialize failed err=%lu", (unsigned long)err);
            if (err == NO_ERROR) {
                HANDLE q = NULL;
                err = pCrq(ver, NULL, NULL, 0, &q);
                CHECK(err == NO_ERROR && q != NULL, "HttpCreateRequestQueue failed err=%lu", (unsigned long)err);
                if (err == NO_ERROR && q) {
                    HTTP_CACHE_POLICY pol = { HttpCachePolicyUserInvalidates, 0 };
                    HTTP_DATA_CHUNK bad_ch;
                    memset(&bad_ch, 0, sizeof(bad_ch));
                    bad_ch.DataChunkType = HttpDataChunkFromMemory;
                    bad_ch.FromMemory.pBuffer = base + ps - 16;
                    bad_ch.FromMemory.BufferLength = 64; /* spills into PAGE_NOACCESS */
                    err = pAdd(q, L"http://localhost:80/bad_frag", &bad_ch, &pol, NULL);
                    CHECK(err == ERROR_NOACCESS, "HttpAddFragmentToCache guard err=%lu expected %u",
                          (unsigned long)err, (unsigned)ERROR_NOACCESS);

                    char payload[] = "hello-h47-av03";
                    HTTP_DATA_CHUNK ok_ch;
                    memset(&ok_ch, 0, sizeof(ok_ch));
                    ok_ch.DataChunkType = HttpDataChunkFromMemory;
                    ok_ch.FromMemory.pBuffer = payload;
                    ok_ch.FromMemory.BufferLength = (ULONG)strlen(payload);
                    err = pAdd(q, L"http://localhost:80/ok_frag", &ok_ch, &pol, NULL);
                    CHECK(err == NO_ERROR, "HttpAddFragmentToCache valid err=%lu", (unsigned long)err);
                    if (err == NO_ERROR) {
                        char out[64] = { 0 };
                        ULONG got = 0;
                        err = pRead(q, L"http://localhost:80/ok_frag", NULL, out, sizeof(out), &got, NULL);
                        CHECK(err == NO_ERROR && got == strlen(payload) && memcmp(out, payload, got) == 0,
                              "HttpReadFragmentFromCache mismatch err=%lu got=%lu", (unsigned long)err, (unsigned long)got);
                    }
                    pClq(q);
                }
                pTerm(HTTP_INITIALIZE_SERVER, NULL);
            }
        }
        FreeLibrary(hHttp);
    }

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ---- 3. H47-AV-05: rtworkq ---- */
typedef struct IRtwqAsyncCallbackVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetParameters)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(void *, void *);
} IRtwqAsyncCallbackVtbl_t;

typedef struct {
    const IRtwqAsyncCallbackVtbl_t *lpVtbl;
    LONG refs;
    HANDLE ev;
    LONG invoked;
} TestRtwqCb;

static HRESULT WINAPI cb_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    TestRtwqCb *c = (TestRtwqCb *)s;
    InterlockedIncrement(&c->refs);
    *out = c;
    return S_OK;
}
static ULONG WINAPI cb_addref(void *s) { return (ULONG)InterlockedIncrement(&((TestRtwqCb *)s)->refs); }
static ULONG WINAPI cb_release(void *s) { return (ULONG)InterlockedDecrement(&((TestRtwqCb *)s)->refs); }
static HRESULT WINAPI cb_getparams(void *s, DWORD *flags, DWORD *queue) { (void)s; *flags = 0; *queue = 1; return S_OK; }
static HRESULT WINAPI cb_invoke(void *s, void *res)
{
    (void)res;
    TestRtwqCb *c = (TestRtwqCb *)s;
    InterlockedIncrement(&c->invoked);
    if (c->ev) SetEvent(c->ev);
    return S_OK;
}
static const IRtwqAsyncCallbackVtbl_t g_cb_vtbl = { cb_qi, cb_addref, cb_release, cb_getparams, cb_invoke };

static void test_h47_av05_rtworkq(void)
{
    size_t ps = 0;
    BYTE *base = alloc_guard_pair(&ps);
    CHECK(base != NULL, "alloc_guard_pair failed");
    if (!base) return;

    HMODULE hRt = LoadLibraryA("rtworkq.dll");
    CHECK(hRt != NULL, "LoadLibrary rtworkq.dll failed");
    if (hRt) {
        typedef HRESULT (WINAPI *startup_t)(void);
        typedef HRESULT (WINAPI *shutdown_t)(void);
        typedef HRESULT (WINAPI *alloc_q_t)(DWORD, DWORD *);
        typedef HRESULT (WINAPI *unlock_q_t)(DWORD);
        typedef HRESULT (WINAPI *join_q_t)(DWORD, HANDLE, HANDLE *);
        typedef HRESULT (WINAPI *unjoin_q_t)(DWORD, HANDLE);
        typedef HRESULT (WINAPI *set_dl_t)(DWORD, LONGLONG, HANDLE *);
        typedef HRESULT (WINAPI *cancel_dl_t)(HANDLE);
        typedef HRESULT (WINAPI *put_cb_t)(DWORD, LONG, void *, IUnknown *);
        typedef HRESULT (WINAPI *begin_mm_t)(DWORD, const WCHAR *, DWORD, LONG, void *, IUnknown *);
        typedef HRESULT (WINAPI *end_mm_t)(void *, DWORD *);

        startup_t   pStart   = (startup_t)GetProcAddress(hRt, "RtwqStartup");
        shutdown_t  pShut    = (shutdown_t)GetProcAddress(hRt, "RtwqShutdown");
        alloc_q_t   pAllocQ  = (alloc_q_t)GetProcAddress(hRt, "RtwqAllocateWorkQueue");
        unlock_q_t  pUnlockQ = (unlock_q_t)GetProcAddress(hRt, "RtwqUnlockWorkQueue");
        join_q_t    pJoin    = (join_q_t)GetProcAddress(hRt, "RtwqJoinWorkQueue");
        unjoin_q_t  pUnjoin  = (unjoin_q_t)GetProcAddress(hRt, "RtwqUnjoinWorkQueue");
        set_dl_t    pSetDl   = (set_dl_t)GetProcAddress(hRt, "RtwqSetDeadline");
        cancel_dl_t pCanDl   = (cancel_dl_t)GetProcAddress(hRt, "RtwqCancelDeadline");
        put_cb_t    pPutCb   = (put_cb_t)GetProcAddress(hRt, "RtwqPutWorkItem");
        begin_mm_t  pBegMm   = (begin_mm_t)GetProcAddress(hRt, "RtwqBeginRegisterWorkQueueWithMMCSS");
        end_mm_t    pEndMm   = (end_mm_t)GetProcAddress(hRt, "RtwqEndRegisterWorkQueueWithMMCSS");

        CHECK(pStart && pShut && pAllocQ && pUnlockQ && pJoin && pUnjoin && pSetDl && pCanDl,
              "rtworkq exports missing");
        if (pStart && pShut && pAllocQ && pUnlockQ && pJoin && pUnjoin && pSetDl && pCanDl) {
            HRESULT hr = pStart();
            CHECK(SUCCEEDED(hr), "RtwqStartup failed hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                DWORD qid = 0;
                hr = pAllocQ(1 /* Standard */, &qid);
                CHECK(SUCCEEDED(hr) && qid >= 0x10000u, "RtwqAllocateWorkQueue failed hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    HANDLE cookie = NULL;
                    /* Bad cookie pointer (PAGE_NOACCESS) must return E_POINTER without leaking lock */
                    hr = pJoin(qid, ev, (HANDLE *)(base + ps));
                    CHECK(hr == E_POINTER, "RtwqJoinWorkQueue bad cookie hr=0x%08lx expected E_POINTER", (unsigned long)hr);

                    /* Valid join + unjoin */
                    hr = pJoin(qid, ev, &cookie);
                    CHECK(SUCCEEDED(hr) && cookie != NULL, "RtwqJoinWorkQueue valid failed hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr)) {
                        hr = pUnjoin(qid, cookie);
                        CHECK(SUCCEEDED(hr), "RtwqUnjoinWorkQueue failed hr=0x%08lx", (unsigned long)hr);
                    }

                    /* Bad deadline out pointer must return E_POINTER cleanly */
                    hr = pSetDl(qid, 100000, (HANDLE *)(base + ps));
                    CHECK(hr == E_POINTER, "RtwqSetDeadline bad out hr=0x%08lx expected E_POINTER", (unsigned long)hr);

                    HANDLE dl = NULL;
                    hr = pSetDl(qid, 100000, &dl);
                    CHECK(SUCCEEDED(hr) && dl != NULL, "RtwqSetDeadline valid hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr)) {
                        hr = pCanDl(dl);
                        CHECK(SUCCEEDED(hr), "RtwqCancelDeadline failed hr=0x%08lx", (unsigned long)hr);
                    }

                    /* PutWorkItem & MMCSS registration */
                    if (pPutCb && pBegMm && pEndMm) {
                        TestRtwqCb cb = { &g_cb_vtbl, 1, ev, 0 };
                        hr = pBegMm(qid, L"Audio", 0, 0, &cb, NULL);
                        CHECK(SUCCEEDED(hr), "RtwqBeginRegisterWorkQueueWithMMCSS hr=0x%08lx", (unsigned long)hr);
                        if (SUCCEEDED(hr)) {
                            DWORD w = WaitForSingleObject(ev, 3000);
                            CHECK(w == WAIT_OBJECT_0 && cb.invoked >= 1, "MMCSS callback not invoked");
                        }
                    }

                    CloseHandle(ev);
                    pUnlockQ(qid);
                }
                pShut();
            }
        }
        FreeLibrary(hRt);
    }

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ---- 4. H46-UNW-10: kernel32_heap custom commit pin + SuspendThread/ResumeThread ---- */
typedef LONG NTSTATUS_T;
typedef NTSTATUS_T (NTAPI *RTL_HEAP_COMMIT_ROUTINE)(PVOID Base, PVOID *CommitAddress, PSIZE_T CommitSize);
typedef struct {
    ULONG Length;
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T MaximumAllocationSize;
    SIZE_T VirtualMemoryThreshold;
    SIZE_T InitialCommit;
    SIZE_T InitialReserve;
    RTL_HEAP_COMMIT_ROUTINE CommitRoutine;
    SIZE_T Reserved[2];
} RTL_HEAP_PARAMETERS_T;

static volatile LONG g_heap_stop = 0;
static volatile LONG g_commit_calls = 0;

static NTSTATUS_T NTAPI test_commit_cb(PVOID Base, PVOID *CommitAddress, PSIZE_T CommitSize)
{
    (void)Base;
    InterlockedIncrement(&g_commit_calls);
    void *p = VirtualAlloc(*CommitAddress, *CommitSize, MEM_COMMIT, PAGE_READWRITE);
    return p ? 0 : (NTSTATUS_T)0xC0000017;
}

static DWORD WINAPI heap_commit_worker(LPVOID arg)
{
    HANDLE h = (HANDLE)arg;
    for (int i = 0; i < 64 && !InterlockedCompareExchange(&g_heap_stop, 0, 0); i++) {
        void *p = HeapAlloc(h, 0, 4096);
        if (p) HeapFree(h, 0, p);
    }
    return 0;
}

static void test_h46_unw10_heap(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    typedef PVOID (NTAPI *rc_t)(ULONG, PVOID, SIZE_T, SIZE_T, PVOID, RTL_HEAP_PARAMETERS_T *);
    typedef PVOID (NTAPI *rd_t)(PVOID);
    rc_t pCreate = hNt ? (rc_t)GetProcAddress(hNt, "RtlCreateHeap") : NULL;
    rd_t pDestroy = hNt ? (rd_t)GetProcAddress(hNt, "RtlDestroyHeap") : NULL;
    CHECK(pCreate && pDestroy, "RtlCreateHeap/RtlDestroyHeap missing");
    if (!pCreate || !pDestroy) return;

    void *mem = VirtualAlloc(NULL, 1024 * 1024, MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc reserve failed");
    if (!mem) return;
    if (!VirtualAlloc(mem, 16384, MEM_COMMIT, PAGE_READWRITE)) {
        VirtualFree(mem, 0, MEM_RELEASE);
        CHECK(0, "VirtualAlloc initial commit failed");
        return;
    }
    RTL_HEAP_PARAMETERS_T params;
    memset(&params, 0, sizeof(params));
    params.Length = sizeof(params);
    params.CommitRoutine = test_commit_cb;
    PVOID h = pCreate(0, mem, 1024 * 1024, 16384, NULL, &params);
    CHECK(h != NULL, "RtlCreateHeap with commit routine failed");
    if (h) {
        InterlockedExchange(&g_heap_stop, 0);
        HANDLE th = CreateThread(NULL, 0, heap_commit_worker, h, 0, NULL);
        CHECK(th != NULL, "CreateThread failed");
        if (th) {
            for (int i = 0; i < 20; i++) {
                if (SuspendThread(th) != (DWORD)-1) {
                    Sleep(1);
                    ResumeThread(th);
                }
            }
            DWORD w = WaitForSingleObject(th, 5000);
            CHECK(w == WAIT_OBJECT_0, "heap_commit_worker deadlocked on SuspendThread/ResumeThread!");
            CloseHandle(th);
        }
        pDestroy(h);
    }
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---- 5. H47-AV-07: dbgeng sym_*Path* & StartServer ---- */
DEFINE_GUID(IID_IDebugClient_T,   0x27fe5639, 0x8407, 0x4f47, 0x83, 0x64, 0xee, 0x11, 0x8f, 0xb0, 0x8a, 0xc8);
DEFINE_GUID(IID_IDebugSymbols3_T, 0xf02fbecc, 0x50ac, 0x4f36, 0x9a, 0xd9, 0xc9, 0x75, 0xe8, 0xf3, 0x2f, 0xf8);

static void test_h47_av07_dbgeng(void)
{
    size_t ps = 0;
    BYTE *base = alloc_guard_pair(&ps);
    CHECK(base != NULL, "alloc_guard_pair failed");
    if (!base) return;

    HMODULE hDbg = LoadLibraryA("dbgeng.dll");
    CHECK(hDbg != NULL, "LoadLibrary dbgeng.dll failed");
    if (hDbg) {
        typedef HRESULT (WINAPI *dc_t)(REFIID, PVOID *);
        dc_t pCreate = (dc_t)GetProcAddress(hDbg, "DebugCreate");
        CHECK(pCreate != NULL, "DebugCreate missing");
        if (pCreate) {
            IUnknown *cli = NULL;
            HRESULT hr = pCreate(&IID_IDebugClient_T, (void **)&cli);
            CHECK(SUCCEEDED(hr) && cli != NULL, "DebugCreate(IDebugClient) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && cli) {
                /* IDebugClient::StartServer is vtable slot 22 in g_client_vtbl */
                void **cvt = *(void ***)cli;
                typedef HRESULT (WINAPI *ssrv_t)(void *, const char *);
                ssrv_t pStartSrv = (ssrv_t)cvt[22];
                CHECK(SUCCEEDED(pStartSrv(cli, "tcp:port=54321")), "StartServer(1) failed");
                CHECK(SUCCEEDED(pStartSrv(cli, "tcp:port=54322")), "StartServer(2) failed");
                CHECK(pStartSrv(cli, (const char *)(base + ps)) == E_INVALIDARG,
                      "StartServer PAGE_NOACCESS should return E_INVALIDARG");

                IUnknown *sym = NULL;
                hr = IUnknown_QueryInterface(cli, &IID_IDebugSymbols3_T, (void **)&sym);
                CHECK(SUCCEEDED(hr) && sym != NULL, "QI(IDebugSymbols3) hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && sym) {
                    void **vt = *(void ***)sym;
                    /* IDebugSymbols3 vtable slots (g_symbols_vtbl):
                     * 40..42: Get/Set/AppendSymbolPath
                     * 43..45: Get/Set/AppendImagePath
                     * 46,48,49: Get/Set/AppendSourcePath
                     * 76..78: Get/Set/AppendSymbolPathWide
                     * 79..81: Get/Set/AppendImagePathWide
                     * 82,84,85: Get/Set/AppendSourcePathWide */
                    typedef HRESULT (WINAPI *getp_t)(void *, char *, ULONG, ULONG *);
                    typedef HRESULT (WINAPI *setp_t)(void *, const char *);
                    typedef HRESULT (WINAPI *getpw_t)(void *, WCHAR *, ULONG, ULONG *);
                    typedef HRESULT (WINAPI *setpw_t)(void *, const WCHAR *);
                    getp_t pGetSym = (getp_t)vt[40];
                    setp_t pSetSym = (setp_t)vt[41];
                    setp_t pAppSym = (setp_t)vt[42];
                    getp_t pGetImg = (getp_t)vt[43];
                    setp_t pSetImg = (setp_t)vt[44];
                    setp_t pAppImg = (setp_t)vt[45];
                    getp_t pGetSrc = (getp_t)vt[46];
                    setp_t pSetSrc = (setp_t)vt[48];
                    setp_t pAppSrc = (setp_t)vt[49];
                    getpw_t pGetSymW = (getpw_t)vt[76];
                    setpw_t pSetSymW = (setpw_t)vt[77];
                    setpw_t pAppSymW = (setpw_t)vt[78];
                    getpw_t pGetImgW = (getpw_t)vt[79];
                    setpw_t pSetImgW = (setpw_t)vt[80];
                    setpw_t pAppImgW = (setpw_t)vt[81];
                    getpw_t pGetSrcW = (getpw_t)vt[82];
                    setpw_t pSetSrcW = (setpw_t)vt[84];
                    setpw_t pAppSrcW = (setpw_t)vt[85];

                    char buf[256] = { 0 };
                    WCHAR wbuf[256] = { 0 };
                    ULONG need = 0;
                    CHECK(SUCCEEDED(pSetSym(sym, "C:\\sym1")), "SetSymbolPath failed");
                    CHECK(SUCCEEDED(pAppSym(sym, "C:\\sym2")), "AppendSymbolPath failed");
                    CHECK(SUCCEEDED(pGetSym(sym, buf, sizeof(buf), &need)) &&
                          strcmp(buf, "C:\\sym1;C:\\sym2") == 0,
                          "GetSymbolPath got '%s'", buf);

                    CHECK(SUCCEEDED(pSetImg(sym, "C:\\img1")), "SetImagePath failed");
                    CHECK(SUCCEEDED(pAppImg(sym, "C:\\img2")), "AppendImagePath failed");
                    CHECK(SUCCEEDED(pGetImg(sym, buf, sizeof(buf), &need)) &&
                          strcmp(buf, "C:\\img1;C:\\img2") == 0,
                          "GetImagePath got '%s'", buf);

                    CHECK(SUCCEEDED(pSetSrc(sym, "C:\\src1")), "SetSourcePath failed");
                    CHECK(SUCCEEDED(pAppSrc(sym, "C:\\src2")), "AppendSourcePath failed");
                    CHECK(SUCCEEDED(pGetSrc(sym, buf, sizeof(buf), &need)) &&
                          strcmp(buf, "C:\\src1;C:\\src2") == 0,
                          "GetSourcePath got '%s'", buf);

                    CHECK(SUCCEEDED(pSetSymW(sym, L"C:\\wsym1")), "SetSymbolPathWide failed");
                    CHECK(SUCCEEDED(pAppSymW(sym, L"C:\\wsym2")), "AppendSymbolPathWide failed");
                    CHECK(SUCCEEDED(pGetSymW(sym, wbuf, 256, &need)) &&
                          wcscmp(wbuf, L"C:\\wsym1;C:\\wsym2") == 0,
                          "GetSymbolPathWide mismatch");

                    CHECK(SUCCEEDED(pSetImgW(sym, L"C:\\wimg1")), "SetImagePathWide failed");
                    CHECK(SUCCEEDED(pAppImgW(sym, L"C:\\wimg2")), "AppendImagePathWide failed");
                    CHECK(SUCCEEDED(pGetImgW(sym, wbuf, 256, &need)) &&
                          wcscmp(wbuf, L"C:\\wimg1;C:\\wimg2") == 0,
                          "GetImagePathWide mismatch");

                    CHECK(SUCCEEDED(pSetSrcW(sym, L"C:\\wsrc1")), "SetSourcePathWide failed");
                    CHECK(SUCCEEDED(pAppSrcW(sym, L"C:\\wsrc2")), "AppendSourcePathWide failed");
                    CHECK(SUCCEEDED(pGetSrcW(sym, wbuf, 256, &need)) &&
                          wcscmp(wbuf, L"C:\\wsrc1;C:\\wsrc2") == 0,
                          "GetSourcePathWide mismatch");

                    /* Faulting path strings must return E_INVALIDARG without crashing */
                    char *bad_str = (char *)(base + ps - 4);
                    bad_str[0] = 'C'; bad_str[1] = ':'; bad_str[2] = '\\'; bad_str[3] = 'a';
                    hr = pAppSym(sym, bad_str);
                    CHECK(hr == E_INVALIDARG, "AppendSymbolPath guard hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);
                    WCHAR *bad_wstr = (WCHAR *)(base + ps - 4);
                    bad_wstr[0] = L'C'; bad_wstr[1] = L':';
                    hr = pAppSymW(sym, bad_wstr);
                    CHECK(hr == E_INVALIDARG, "AppendSymbolPathWide guard hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);

                    IUnknown_Release(sym);
                }
                IUnknown_Release(cli);
            }
        }
        FreeLibrary(hDbg);
    }

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ---- 6. H47-AV-03: d2d1_effect Effect::SetValue fault-safe guest copy (headless mock D3D11) ---- */
typedef struct { const IUnknownVtbl *lpVtbl; } DummyUnk;
static HRESULT WINAPI dunk_qi(IUnknown *s, REFIID riid, void **out) { (void)s; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI dunk_addref(IUnknown *s) { (void)s; return 2; }
static ULONG   WINAPI dunk_release(IUnknown *s) { (void)s; return 1; }
static const IUnknownVtbl g_dunk_vtbl = { dunk_qi, dunk_addref, dunk_release };
static DummyUnk g_dunk_obj = { &g_dunk_vtbl };

static HRESULT WINAPI md11_qi(ID3D11Device *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ID3D11Device)) { *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md11_addref(ID3D11Device *s) { (void)s; return 2; }
static ULONG WINAPI md11_release(ID3D11Device *s) { (void)s; return 1; }
static HRESULT WINAPI md11_create_buf(ID3D11Device *s, const D3D11_BUFFER_DESC *d, const D3D11_SUBRESOURCE_DATA *i, ID3D11Buffer **o)
{ (void)s; (void)d; (void)i; *o = (ID3D11Buffer *)&g_dunk_obj; return S_OK; }
static HRESULT WINAPI md11_create_tex2d(ID3D11Device *s, const D3D11_TEXTURE2D_DESC *d, const D3D11_SUBRESOURCE_DATA *i, ID3D11Texture2D **o)
{ (void)s; (void)d; (void)i; *o = (ID3D11Texture2D *)&g_dunk_obj; return S_OK; }
static HRESULT WINAPI md11_create_srv(ID3D11Device *s, ID3D11Resource *r, const D3D11_SHADER_RESOURCE_VIEW_DESC *d, ID3D11ShaderResourceView **o)
{ (void)s; (void)r; (void)d; *o = (ID3D11ShaderResourceView *)&g_dunk_obj; return S_OK; }
static HRESULT WINAPI md11_create_vs(ID3D11Device *s, const void *b, SIZE_T n, ID3D11ClassLinkage *l, ID3D11VertexShader **o)
{ (void)s; (void)b; (void)n; (void)l; *o = (ID3D11VertexShader *)&g_dunk_obj; return S_OK; }
static HRESULT WINAPI md11_create_ps(ID3D11Device *s, const void *b, SIZE_T n, ID3D11ClassLinkage *l, ID3D11PixelShader **o)
{ (void)s; (void)b; (void)n; (void)l; *o = (ID3D11PixelShader *)&g_dunk_obj; return S_OK; }
static HRESULT WINAPI md11_create_blend(ID3D11Device *s, const D3D11_BLEND_DESC *d, ID3D11BlendState **o)
{ (void)s; (void)d; *o = (ID3D11BlendState *)&g_dunk_obj; return S_OK; }
static HRESULT WINAPI md11_create_rs(ID3D11Device *s, const D3D11_RASTERIZER_DESC *d, ID3D11RasterizerState **o)
{ (void)s; (void)d; *o = (ID3D11RasterizerState *)&g_dunk_obj; return S_OK; }
static void WINAPI md11_get_ctx(ID3D11Device *s, ID3D11DeviceContext **o)
{ (void)s; *o = (ID3D11DeviceContext *)&g_dunk_obj; }

typedef struct FxIface_t FxIface_t;
struct FxIface_t {
    struct {
        HRESULT (WINAPI *QueryInterface)(FxIface_t *, const GUID *, void **);
        ULONG   (WINAPI *AddRef)(FxIface_t *);
        ULONG   (WINAPI *Release)(FxIface_t *);
        UINT32  (WINAPI *GetPropertyCount)(FxIface_t *);
        HRESULT (WINAPI *GetPropertyName)(FxIface_t *, UINT32, WCHAR *, UINT32);
        UINT32  (WINAPI *GetPropertyNameLength)(FxIface_t *, UINT32);
        UINT32  (WINAPI *GetType)(FxIface_t *, UINT32);
        UINT32  (WINAPI *GetPropertyIndex)(FxIface_t *, const WCHAR *);
        HRESULT (WINAPI *SetValueByName)(FxIface_t *, const WCHAR *, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *SetValue)(FxIface_t *, UINT32, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *GetValueByName)(FxIface_t *, const WCHAR *, UINT32, BYTE *, UINT32);
        HRESULT (WINAPI *GetValue)(FxIface_t *, UINT32, UINT32, BYTE *, UINT32);
    } *v;
};

static void test_h47_av03_d2d1_effect(void)
{
    size_t ps = 0;
    BYTE *base = alloc_guard_pair(&ps);
    CHECK(base != NULL, "alloc_guard_pair failed");
    if (!base) return;

    HMODULE hD2d = LoadLibraryA("d2d1.dll");
    CHECK(hD2d != NULL, "LoadLibrary d2d1.dll failed");
    if (hD2d) {
        typedef HRESULT (WINAPI *cf_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
        cf_t pCreateFac = (cf_t)GetProcAddress(hD2d, "D2D1CreateFactory");
        CHECK(pCreateFac != NULL, "D2D1CreateFactory missing");
        if (pCreateFac) {
            ID2D1Factory1 *fac = NULL;
            HRESULT hr = pCreateFac(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
            CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && fac) {
                ID3D11DeviceVtbl md_vtbl;
                memset(&md_vtbl, 0, sizeof(md_vtbl));
                md_vtbl.QueryInterface = md11_qi;
                md_vtbl.AddRef = md11_addref;
                md_vtbl.Release = md11_release;
                md_vtbl.CreateBuffer = md11_create_buf;
                md_vtbl.CreateTexture2D = md11_create_tex2d;
                md_vtbl.CreateShaderResourceView = md11_create_srv;
                md_vtbl.CreateVertexShader = md11_create_vs;
                md_vtbl.CreatePixelShader = md11_create_ps;
                md_vtbl.CreateBlendState = md11_create_blend;
                md_vtbl.CreateRasterizerState = md11_create_rs;
                md_vtbl.GetImmediateContext = md11_get_ctx;
                ID3D11Device mock_dev = { &md_vtbl };

                ID2D1Device *d2d_dev = NULL;
                hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)&mock_dev, &d2d_dev);
                CHECK(SUCCEEDED(hr) && d2d_dev != NULL, "ID2D1Factory1::CreateDevice hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && d2d_dev) {
                    ID2D1DeviceContext *dc = NULL;
                    hr = ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
                    CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && dc) {
                        FxIface_t *fx = NULL;
                        hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D1Flood, (ID2D1Effect **)&fx);
                        CHECK(SUCCEEDED(hr) && fx != NULL, "CreateEffect(Flood) hr=0x%08lx", (unsigned long)hr);
                        if (SUCCEEDED(hr) && fx) {
                            /* Guard-straddling 16-byte VECTOR4 must return E_INVALIDARG without crashing */
                            hr = fx->v->SetValue(fx, 0, 0 /* UNKNOWN */, base + ps - 8, 16);
                            CHECK(hr == E_INVALIDARG, "Effect::SetValue guard hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);
                            hr = fx->v->SetValue(fx, 0, 0, base + ps, 16);
                            CHECK(hr == E_INVALIDARG, "Effect::SetValue NOACCESS hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);

                            /* Valid SetValue + GetValue round-trip */
                            float col[4] = { 0.25f, 0.5f, 0.75f, 1.0f };
                            float got[4] = { 0 };
                            hr = fx->v->SetValue(fx, 0, 0, (const BYTE *)col, sizeof(col));
                            CHECK(hr == S_OK, "Effect::SetValue valid hr=0x%08lx", (unsigned long)hr);
                            hr = fx->v->GetValue(fx, 0, 0, (BYTE *)got, sizeof(got));
                            CHECK(hr == S_OK && got[0] == 0.25f && got[2] == 0.75f,
                                  "Effect::GetValue mismatch hr=0x%08lx", (unsigned long)hr);
                            fx->v->Release(fx);
                        }
                        IUnknown_Release((IUnknown *)dc);
                    }
                    IUnknown_Release((IUnknown *)d2d_dev);
                }
                ID2D1Factory1_Release(fac);
            }
        }
        FreeLibrary(hD2d);
    }

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ---- 7. H47-AV-07: netprofm Advise / EnumConnections / Unadvise smoke check ---- */
static HRESULT WINAPI nlm_sink_qi(INetworkListManagerEvents *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_INetworkListManagerEvents)) { *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nlm_sink_addref(INetworkListManagerEvents *s) { (void)s; return 2; }
static ULONG WINAPI nlm_sink_release(INetworkListManagerEvents *s) { (void)s; return 1; }
static HRESULT WINAPI nlm_sink_changed(INetworkListManagerEvents *s, NLM_CONNECTIVITY c) { (void)s; (void)c; return S_OK; }
static INetworkListManagerEventsVtbl g_nlm_sink_vtbl = { nlm_sink_qi, nlm_sink_addref, nlm_sink_release, nlm_sink_changed };
static INetworkListManagerEvents g_nlm_sink = { &g_nlm_sink_vtbl };

static void test_h47_av07_netprofm(void)
{
    size_t ps = 0;
    BYTE *base = alloc_guard_pair(&ps);
    CHECK(base != NULL, "alloc_guard_pair failed");
    if (!base) return;

    HRESULT init_hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(init_hr), "CoInitializeEx hr=0x%08lx", (unsigned long)init_hr);
    if (SUCCEEDED(init_hr)) {
        IConnectionPointContainer *cpc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_NetworkListManager, NULL, CLSCTX_ALL,
                                      &IID_IConnectionPointContainer, (void **)&cpc);
        CHECK(SUCCEEDED(hr) && cpc != NULL, "CoCreateInstance(NLM) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && cpc) {
            IConnectionPoint *cp = NULL;
            hr = IConnectionPointContainer_FindConnectionPoint(cpc, &IID_INetworkListManagerEvents, &cp);
            CHECK(SUCCEEDED(hr) && cp != NULL, "FindConnectionPoint hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && cp) {
                /* Bad cookie ptr must return E_POINTER cleanly */
                hr = IConnectionPoint_Advise(cp, (IUnknown *)&g_nlm_sink, (DWORD *)(base + ps));
                CHECK(hr == E_POINTER, "netprofm Advise bad cookie hr=0x%08lx expected E_POINTER", (unsigned long)hr);

                DWORD cookie = 0;
                hr = IConnectionPoint_Advise(cp, (IUnknown *)&g_nlm_sink, &cookie);
                CHECK(SUCCEEDED(hr) && cookie != 0, "netprofm Advise hr=0x%08lx cookie=%lu",
                      (unsigned long)hr, (unsigned long)cookie);
                if (SUCCEEDED(hr)) {
                    IEnumConnections *en = NULL;
                    hr = IConnectionPoint_EnumConnections(cp, &en);
                    CHECK(SUCCEEDED(hr) && en != NULL, "netprofm EnumConnections hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && en) {
                        CONNECTDATA cd;
                        ULONG got = 0;
                        memset(&cd, 0, sizeof(cd));
                        hr = IEnumConnections_Next(en, 1, &cd, &got);
                        CHECK(hr == S_OK && got == 1 && cd.dwCookie == cookie,
                              "netprofm EnumConnections::Next hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                        if (cd.pUnk) IUnknown_Release(cd.pUnk);
                        IEnumConnections_Release(en);
                    }
                    hr = IConnectionPoint_Unadvise(cp, cookie);
                    CHECK(SUCCEEDED(hr), "netprofm Unadvise hr=0x%08lx", (unsigned long)hr);
                }
                IConnectionPoint_Release(cp);
            }
            IConnectionPointContainer_Release(cpc);
        }
        CoUninitialize();
    }

    VirtualFree(base, 0, MEM_RELEASE);
}

int main(void)
{
    test_h46_sec07();
    test_h47_av03_httpapi();
    test_h47_av03_d2d1_effect();
    test_h47_av05_rtworkq();
    test_h46_unw10_heap();
    test_h47_av07_dbgeng();
    test_h47_av07_netprofm();
    if (g_fail) {
        fprintf(stderr, "TEST_H47_P1_AV_REM_SEC7_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P1_AV_REM_SEC7_1440 OK\n");
    return 0;
}

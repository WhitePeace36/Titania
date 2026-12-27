/*
 * Regression tests for Hunt-13 Wave 3D (H13C-8, H13C-12, H13C-14, H13C-15, H13C-16):
 *   - H13C-8  (ntdll.cpp): NtQueryMultipleValueKey caps count <= 65536 (STATUS_INSUFFICIENT_RESOURCES)
 *             and accumulates total in uint64_t without 32-bit wraparound overwrite.
 *   - H13C-12 (ntdll_ldr.cpp): LdrOpenImageFileOptionsKey & LdrQueryImageFileExecutionOptions reject
 *             full.size() >= 0x7FFF with STATUS_NAME_TOO_LONG instead of wrapping USHORT;
 *             LdrQueryOptionalDelayLoadedAPI probes dll_name and non-ordinal proc_name cleanly.
 *   - H13C-14 (ntdll_thread.cpp, process.cpp): NtCreateThreadEx / RtlCreateUserThread attach SD,
 *             OBJ_INHERIT, and granted access mask atomically at handle publication (no post-publish
 *             race; works even without THREAD_SUSPEND_RESUME in desired access).
 *   - H13C-15 (ntdll.cpp): NtQuerySystemInformation(SystemProcessInformation) uses fault-safe
 *             tt_peek_ptr for t->teb under tt_threads_lock.
 *   - H13C-16 (debugapi.cpp, kernel32_ext.cpp): new (std::nothrow) in debug target & WER registration.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct { UNICODE_STRING_ *ValueName; ULONG DataLength; ULONG DataOffset; ULONG Type; } KEY_VALUE_ENTRY_;
typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJECT_BASIC_INFO_;

#define ST_SUCCESS                ((NTSTATUS)0x00000000L)
#define ST_ACCESS_VIOLATION       ((NTSTATUS)0xC0000005L)
#define ST_INVALID_PARAMETER      ((NTSTATUS)0xC000000DL)
#define ST_NO_MEMORY              ((NTSTATUS)0xC0000017L)
#define ST_BUFFER_TOO_SMALL       ((NTSTATUS)0xC0000023L)
#define ST_PROCEDURE_NOT_FOUND    ((NTSTATUS)0xC000007AL)
#define ST_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)
#define ST_NAME_TOO_LONG          ((NTSTATUS)0xC0000106L)

typedef struct {
    ULONG_PTR Attribute;
    SIZE_T Size;
    void *ValuePtr;
    SIZE_T *ReturnLength;
} PS_ATTR_;
typedef struct {
    SIZE_T TotalLength;
    PS_ATTR_ Attributes[1];
} PS_ATTR_LIST1_;

typedef NTSTATUS (WINAPI *pNtQueryMultipleValueKey_t)(HANDLE, KEY_VALUE_ENTRY_ *, ULONG, void *, ULONG *, ULONG *);
typedef NTSTATUS (WINAPI *pLdrOpenImageFileOptionsKey_t)(const UNICODE_STRING_ *, BOOLEAN, HANDLE *);
typedef NTSTATUS (WINAPI *pLdrQueryImageFileExecutionOptions_t)(const UNICODE_STRING_ *, const WCHAR *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pLdrQueryOptionalDelayLoadedAPI_t)(HMODULE, const char *, const char *, ULONG);
typedef NTSTATUS (WINAPI *pNtCreateThreadEx_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
typedef NTSTATUS (WINAPI *pNtQueryObject_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQueryInformationThread_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQuerySystemInformation_t)(ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtCreateDebugObject_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, ULONG);
typedef HRESULT  (WINAPI *pWerRegisterRuntimeExceptionModule_t)(const WCHAR *, void *);
typedef HRESULT  (WINAPI *pWerUnregisterRuntimeExceptionModule_t)(const WCHAR *, void *);
typedef HRESULT  (WINAPI *pWerRegisterMemoryBlock_t)(void *, DWORD);
typedef HRESULT  (WINAPI *pWerUnregisterMemoryBlock_t)(void *);

/* ========================================================================= */
/* H13C-8: NtQueryMultipleValueKey count cap + normal sanity                 */
/* ========================================================================= */
static void test_h13c_8(HMODULE ntdll)
{
    pNtQueryMultipleValueKey_t qmvk = (pNtQueryMultipleValueKey_t)(void *)GetProcAddress(ntdll, "NtQueryMultipleValueKey");
    CHECK(qmvk != NULL, "H13C-8: NtQueryMultipleValueKey export missing");
    if (!qmvk) return;

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H13W3D_1440", 0, NULL,
                              REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "H13C-8: RegCreateKeyExW failed (%ld)", rc);
    if (rc != ERROR_SUCCESS || !hk) return;

    DWORD v0 = 0x11223344u, v1 = 0xAABBCCDDu, v2 = 0x55667788u;
    RegSetValueExW(hk, L"", 0, REG_DWORD, (const BYTE *)&v0, sizeof(v0));
    RegSetValueExW(hk, L"v1", 0, REG_DWORD, (const BYTE *)&v1, sizeof(v1));
    RegSetValueExW(hk, L"v2", 0, REG_DWORD, (const BYTE *)&v2, sizeof(v2));

    UNICODE_STRING_ u1 = { 4, 6, L"v1" };
    UNICODE_STRING_ u2 = { 4, 6, L"v2" };
    KEY_VALUE_ENTRY_ kve[2] = { { &u1, 0, 0, 0 }, { &u2, 0, 0, 0 } };
    BYTE buf[16] = { 0 };
    ULONG blen = sizeof(buf), rlen = 0;
    NTSTATUS st = qmvk(hk, kve, 2, buf, &blen, &rlen);
    CHECK(st == ST_SUCCESS && blen == 8 && rlen == 8, "H13C-8: normal query st=%#lx blen=%lu rlen=%lu", (unsigned long)st, blen, rlen);
    DWORD o1 = 0, o2 = 0;
    memcpy(&o1, buf + kve[0].DataOffset, 4);
    memcpy(&o2, buf + kve[1].DataOffset, 4);
    CHECK(o1 == v1 && o2 == v2, "H13C-8: normal values mismatch %#lx/%#lx", (unsigned long)o1, (unsigned long)o2);

    /* Too small buffer (Win11 26100 S125-RP-11: STATUS_BUFFER_OVERFLOW, *len = bytes written, *ret = total) */
    memset(buf, 0xCC, sizeof(buf));
    blen = 4; rlen = 0;
    st = qmvk(hk, kve, 2, buf, &blen, &rlen);
    memcpy(&o1, buf, 4);
    CHECK(st == (NTSTATUS)0x80000005u && blen == 4 && rlen == 8 && o1 == v1,
          "H13C-8: small buf st=%#lx blen=%lu rlen=%lu o1=%#lx", (unsigned long)st, blen, rlen, (unsigned long)o1);

    /* H20-S1-16 (No Artificial Limits): count > 65536 must not be artificially capped.
     * Zeroed entries look up default value "" (v0, set above -> STATUS_BUFFER_OVERFLOW with total = 65537*4);
     * missing value name returns STATUS_OBJECT_NAME_NOT_FOUND; valid v1 entries succeed. */
    ULONG big_cnt = 65537u;
    SIZE_T arr_sz = (SIZE_T)big_cnt * sizeof(KEY_VALUE_ENTRY_);
    KEY_VALUE_ENTRY_ *big_list = (KEY_VALUE_ENTRY_ *)VirtualAlloc(NULL, arr_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_list != NULL, "H13C-8: VirtualAlloc(%zu) failed", arr_sz);
    if (big_list) {
        blen = sizeof(buf); rlen = 0;
        st = qmvk(hk, big_list, big_cnt, buf, &blen, &rlen);
        DWORD first_v = 0;
        memcpy(&first_v, buf, sizeof(first_v));
        CHECK(st == (NTSTATUS)0x80000005u && rlen == big_cnt * 4u && blen == sizeof(buf) && first_v == v0,
              "H13C-8: zeroed count=65537 got st=%#lx blen=%lu rlen=%lu v=%#lx (want v0=%#lx)",
              (unsigned long)st, blen, rlen, (unsigned long)first_v, (unsigned long)v0);

        UNICODE_STRING_ umiss = { 14, 16, (WCHAR *)L"missing" };
        big_list[big_cnt - 1].ValueName = &umiss;
        blen = sizeof(buf); rlen = 0;
        st = qmvk(hk, big_list, big_cnt, buf, &blen, &rlen);
        CHECK(st == (NTSTATUS)0xC0000034u, "H13C-8: missing tail count=65537 got %#lx expected STATUS_OBJECT_NAME_NOT_FOUND",
              (unsigned long)st);

        for (ULONG i = 0; i < big_cnt; i++) big_list[i].ValueName = &u1;
        blen = sizeof(buf); rlen = 0;
        st = qmvk(hk, big_list, big_cnt, buf, &blen, &rlen);
        memcpy(&first_v, buf, sizeof(first_v));
        CHECK(st == (NTSTATUS)0x80000005u && rlen == big_cnt * 4u && blen == sizeof(buf) && first_v == v1,
              "H13C-8: valid count=65537 got st=%#lx blen=%lu rlen=%lu v=%#lx",
              (unsigned long)st, blen, rlen, (unsigned long)first_v);
        VirtualFree(big_list, 0, MEM_RELEASE);
    }

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H13W3D_1440");
}

/* ========================================================================= */
/* H13C-12a: IFEO USHORT wraparound in LdrOpenImageFileOptionsKey & Query    */
/* ========================================================================= */
static void test_h13c_12_ifeo(HMODULE ntdll)
{
    pLdrOpenImageFileOptionsKey_t open_ifeo = (pLdrOpenImageFileOptionsKey_t)(void *)GetProcAddress(ntdll, "LdrOpenImageFileOptionsKey");
    pLdrQueryImageFileExecutionOptions_t qry_ifeo = (pLdrQueryImageFileExecutionOptions_t)(void *)GetProcAddress(ntdll, "LdrQueryImageFileExecutionOptions");
    CHECK(open_ifeo != NULL && qry_ifeo != NULL, "H13C-12: IFEO exports missing");
    if (!open_ifeo || !qry_ifeo) return;

    WCHAR *long_name = (WCHAR *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(long_name != NULL, "H13C-12: VirtualAlloc failed");
    if (!long_name) return;

    /* 32700 WCHARs + 95-WCHAR IFEO prefix = 32795 WCHARs -> wraps (USHORT)(*2) to 54 bytes ("\Registry\Machine\Software") on golden! */
    for (int i = 0; i < 32700; i++) long_name[i] = L'A';
    long_name[32700] = 0;
    UNICODE_STRING_ us = { (USHORT)(32700 * 2), (USHORT)(32701 * 2), long_name };

    HANDLE hk = (HANDLE)(uintptr_t)0x1234;
    NTSTATUS st = open_ifeo(&us, FALSE, &hk);
    CHECK(st == ST_NAME_TOO_LONG && hk == NULL, "H13C-12: LdrOpenImageFileOptionsKey(32700) got st=%#lx hk=%p expected STATUS_NAME_TOO_LONG",
          (unsigned long)st, hk);
    if (hk && hk != (HANDLE)(uintptr_t)0x1234) CloseHandle(hk);

    /* Exact boundary: 92-WCHAR IFEO prefix + 32675 = 32767 (0x7FFF) -> (full.size()+1)*2 wraps USHORT to 0 */
    us.Length = (USHORT)(32675 * 2);
    us.MaximumLength = (USHORT)(32676 * 2);
    hk = NULL;
    st = open_ifeo(&us, FALSE, &hk);
    CHECK(st == ST_NAME_TOO_LONG && hk == NULL, "H13C-12: LdrOpenImageFileOptionsKey(32675) got st=%#lx hk=%p expected STATUS_NAME_TOO_LONG",
          (unsigned long)st, hk);
    if (hk) CloseHandle(hk);

    /* Sibling: LdrQueryImageFileExecutionOptions with 32700 WCHARs */
    us.Length = (USHORT)(32700 * 2);
    us.MaximumLength = (USHORT)(32701 * 2);
    DWORD dw = 0; ULONG rlen = 0;
    st = qry_ifeo(&us, L"Debugger", REG_DWORD, &dw, sizeof(dw), &rlen);
    CHECK(st == ST_NAME_TOO_LONG, "H13C-12: LdrQueryImageFileExecutionOptions(32700) got st=%#lx expected STATUS_NAME_TOO_LONG",
          (unsigned long)st);

    VirtualFree(long_name, 0, MEM_RELEASE);
}

/* ========================================================================= */
/* H13C-14: NtCreateThreadEx atomic SD + OBJ_INHERIT + GrantedAccess         */
/* ========================================================================= */
static DWORD WINAPI worker_signal_event(void *p)
{
    if (p) SetEvent((HANDLE)p);
    return 42;
}

static DWORD WINAPI worker_noop(void *p)
{
    (void)p;
    return 0;
}

typedef struct {
    pNtQueryObject_t qobj;
    HANDLE ready_ev;
    volatile LONG stop;
    volatile LONG saw_thread;
    volatile LONG bad_inherit;
    volatile LONG bad_access;
    volatile LONG bad_sd;
    HANDLE skip_h1;
    HANDLE skip_h2;
    HANDLE skip_h3;
    volatile uintptr_t focus_hv;
    ACCESS_MASK expect_access;
} race_obs_ctx;

static BOOL sd_has_single_custom_ace(HANDLE h)
{
    BYTE sdbuf[512];
    DWORD need = 0;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)sdbuf, sizeof(sdbuf), &need))
        return FALSE;
    BOOL present = FALSE, defaulted = TRUE;
    PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)sdbuf, &present, &dacl, &defaulted))
        return FALSE;
    if (!present || !dacl || defaulted) return FALSE;
    ACL_SIZE_INFORMATION asi;
    if (!GetAclInformation(dacl, &asi, sizeof(asi), AclSizeInformation)) return FALSE;
    return asi.AceCount == 1;
}

static DWORD WINAPI race_observer_thread(void *arg)
{
    race_obs_ctx *c = (race_obs_ctx *)arg;
    BYTE type_buf[256];
    SetEvent(c->ready_ev);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        uintptr_t base = c->focus_hv;
        if (!base) continue;
        /* Poll both base (LIFO reuse) and base+4 (FIFO next slot) to catch the handle before NtCreateThreadEx returns */
        for (int off = 0; off <= 4; off += 4) {
            HANDLE h = (HANDLE)(base + (uintptr_t)off);
            if (h == c->skip_h1 || h == c->skip_h2 || h == c->skip_h3) continue;
            OBJECT_BASIC_INFO_ obi;
            if (c->qobj(h, 0 /* ObjectBasicInformation */, &obi, sizeof(obi), NULL) != ST_SUCCESS) continue;
            if (c->qobj(h, 2 /* ObjectTypeInformation */, type_buf, sizeof(type_buf), NULL) != ST_SUCCESS) continue;
            UNICODE_STRING_ *tn = (UNICODE_STRING_ *)type_buf;
            if (tn->Length != 12 || !tn->Buffer || memcmp(tn->Buffer, L"Thread", 12) != 0) continue;

            InterlockedIncrement(&c->saw_thread);
            if (!(obi.Attributes & 2u /* OBJ_INHERIT */))
                InterlockedIncrement(&c->bad_inherit);
            if (obi.GrantedAccess != c->expect_access)
                InterlockedIncrement(&c->bad_access);
            if (!sd_has_single_custom_ace(h)) {
                OBJECT_BASIC_INFO_ obi2;
                if (c->qobj(h, 0, &obi2, sizeof(obi2), NULL) == ST_SUCCESS)
                    InterlockedIncrement(&c->bad_sd);
            }
        }
    }
    return 0;
}

static void test_h13c_14(HMODULE ntdll)
{
    pNtCreateThreadEx_t ncte = (pNtCreateThreadEx_t)(void *)GetProcAddress(ntdll, "NtCreateThreadEx");
    pNtQueryObject_t qobj = (pNtQueryObject_t)(void *)GetProcAddress(ntdll, "NtQueryObject");
    pNtQueryInformationThread_t qit = (pNtQueryInformationThread_t)(void *)GetProcAddress(ntdll, "NtQueryInformationThread");
    CHECK(ncte != NULL && qobj != NULL && qit != NULL, "H13C-14: ntdll thread exports missing");
    if (!ncte || !qobj || !qit) return;

    /* Build a self-relative SD with a distinctive 1-ACE DACL (Everyone -> THREAD_ALL_ACCESS) */
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "H13C-14: AllocateAndInitializeSid");
    if (!world_sid) return;

    BYTE acl_buf[128];
    PACL dacl = (PACL)acl_buf;
    CHECK(InitializeAcl(dacl, sizeof(acl_buf), ACL_REVISION), "H13C-14: InitializeAcl");
    CHECK(AddAccessAllowedAce(dacl, ACL_REVISION, THREAD_ALL_ACCESS, world_sid), "H13C-14: AddAccessAllowedAce");

    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "H13C-14: InitializeSecurityDescriptor");
    CHECK(SetSecurityDescriptorDacl(&abs_sd, TRUE, dacl, FALSE), "H13C-14: SetSecurityDescriptorDacl");

    BYTE sr_sd[512];
    DWORD sr_len = sizeof(sr_sd);
    CHECK(MakeSelfRelativeSD(&abs_sd, (PSECURITY_DESCRIPTOR)sr_sd, &sr_len), "H13C-14: MakeSelfRelativeSD");

    /* Part 1: Restricted access WITHOUT THREAD_SUSPEND_RESUME + SD + OBJ_INHERIT + HIDE_FROM_DEBUGGER + non-suspended */
    ACCESS_MASK want_acc = THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL;
    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, NULL, 2u /* OBJ_INHERIT */, sr_sd, NULL };
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "H13C-14: CreateEventW");

    HANDLE th = NULL;
    NTSTATUS st = ncte(&th, want_acc, &oa, GetCurrentProcess(), (void *)worker_signal_event, ev,
                       4u /* THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER */, 0, 0, 0, NULL);
    CHECK(st == ST_SUCCESS && th != NULL, "H13C-14: NtCreateThreadEx restricted+SD failed st=%#lx", (unsigned long)st);
    if (th) {
        DWORD w = WaitForSingleObject(ev, 3000);
        CHECK(w == WAIT_OBJECT_0, "H13C-14: worker did not run (wait=%lu) — hold_for_sd resume broken?", w);
        WaitForSingleObject(th, 3000);

        DWORD hfl = 0;
        CHECK(GetHandleInformation(th, &hfl) && (hfl & HANDLE_FLAG_INHERIT), "H13C-14: HANDLE_FLAG_INHERIT missing (hfl=%#lx)", hfl);

        OBJECT_BASIC_INFO_ obi = { 0 };
        st = qobj(th, 0, &obi, sizeof(obi), NULL);
        CHECK(st == ST_SUCCESS && (obi.Attributes & 2u) && obi.GrantedAccess == want_acc,
              "H13C-14: ObjectBasicInfo st=%#lx attr=%#lx acc=%#lx expected=%#lx",
              (unsigned long)st, obi.Attributes, (unsigned long)obi.GrantedAccess, (unsigned long)want_acc);

        SetLastError(0);
        DWORD sres = SuspendThread(th);
        CHECK(sres == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED,
              "H13C-14: SuspendThread on restricted handle got %lu err=%lu", sres, GetLastError());

        CHECK(sd_has_single_custom_ace(th), "H13C-14: custom SD not attached");

        BOOLEAN hid = 0;
        st = qit(th, 17 /* ThreadHideFromDebugger */, &hid, sizeof(hid), NULL);
        CHECK(st == ST_SUCCESS && hid == 1, "H13C-14: ThreadHideFromDebugger st=%#lx hid=%u", (unsigned long)st, (unsigned)hid);

        CloseHandle(th);
    }
    CloseHandle(ev);

    /* Part 2: Concurrent handle-table observer race test */
    race_obs_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.qobj = qobj;
    ctx.expect_access = want_acc;
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE obs = CreateThread(NULL, 0, race_observer_thread, &ctx, CREATE_SUSPENDED, NULL);
    CHECK(obs != NULL && ctx.ready_ev != NULL, "H13C-14: observer CreateThread failed");
    if (obs && ctx.ready_ev) {
        /* Warmup after observer creation to learn the exact handle slot stripe NtCreateThreadEx uses */
        HANDLE h_warm = NULL;
        st = ncte(&h_warm, want_acc, &oa, GetCurrentProcess(), (void *)worker_noop, NULL, 0, 0, 0, 0, NULL);
        uintptr_t base_hv = (uintptr_t)h_warm;
        if (h_warm) { WaitForSingleObject(h_warm, 2000); CloseHandle(h_warm); }

        ctx.focus_hv = base_hv;
        ctx.skip_h1 = obs;
        ctx.skip_h2 = ctx.ready_ev;
        ctx.skip_h3 = NULL;
        ResumeThread(obs);
        WaitForSingleObject(ctx.ready_ev, 3000);

        for (int i = 0; i < 64; i++) {
            HANDLE h = NULL;
            st = ncte(&h, want_acc, &oa, GetCurrentProcess(), (void *)worker_noop, NULL, 0, 0, 0, 0, NULL);
            if (st != ST_SUCCESS || !h) {
                CHECK(0, "H13C-14: race iter %d failed st=%#lx", i, (unsigned long)st);
                break;
            }
            ctx.focus_hv = (uintptr_t)h;
            WaitForSingleObject(h, 2000);
            CloseHandle(h);
        }

        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(obs, 3000);
        CloseHandle(obs);

        CHECK(ctx.saw_thread > 0, "H13C-14: observer saw 0 thread handles (base=%p)", (void *)base_hv);
        CHECK(ctx.bad_inherit == 0 && ctx.bad_access == 0 && ctx.bad_sd == 0,
              "H13C-14: post-publish race detected (saw=%ld bad_inherit=%ld bad_access=%ld bad_sd=%ld)",
              ctx.saw_thread, ctx.bad_inherit, ctx.bad_access, ctx.bad_sd);
    }
    if (ctx.ready_ev) CloseHandle(ctx.ready_ev);

    /* Part 3 (R1 #2): PS_ATTRIBUTE_TEB_ADDRESS must always be non-NULL under concurrent short-lived thread creation/reaping */
    {
        for (int i = 0; i < 64; i++) {
            void *teb_val = NULL;
            PS_ATTR_LIST1_ al;
            al.TotalLength = sizeof(al);
            al.Attributes[0].Attribute = 0x10004u /* PS_ATTRIBUTE_TEB_ADDRESS */;
            al.Attributes[0].Size = sizeof(teb_val);
            al.Attributes[0].ValuePtr = &teb_val;
            al.Attributes[0].ReturnLength = NULL;
            HANDLE h = NULL;
            st = ncte(&h, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (void *)worker_noop, NULL, 0, 0, 0, 0, &al);
            CHECK(st == ST_SUCCESS && h != NULL && teb_val != NULL,
                  "H13C-14 R1#2: iter %d PS_ATTRIBUTE_TEB_ADDRESS st=%#lx h=%p teb=%p", i, (unsigned long)st, h, teb_val);
            if (h) CloseHandle(h);
        }
    }

    /* Part 4 (R1 #1): Handle-table-full rollback on NtCreateThreadEx with custom SD must not leak live_threads */
    {
        WCHAR self_path[MAX_PATH];
        DWORD plen = GetModuleFileNameW(NULL, self_path, MAX_PATH);
        CHECK(plen > 0 && plen < MAX_PATH, "H13C-14 R1#1: GetModuleFileNameW failed");
        if (plen > 0 && plen < MAX_PATH) {
            SetEnvironmentVariableW(L"TITANIA_TEST_HOOKS", L"1");
            SetEnvironmentVariableW(L"TT_TEST_HANDLE_BLOCKS", L"1");
            WCHAR cmd[MAX_PATH + 32];
            cmd[0] = L'"';
            memcpy(cmd + 1, self_path, plen * sizeof(WCHAR));
            memcpy(cmd + 1 + plen, L"\" --sd-hfull-child", sizeof(L"\" --sd-hfull-child"));
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof(si));
            memset(&pi, 0, sizeof(pi));
            si.cb = sizeof(si);
            BOOL ok = CreateProcessW(self_path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CHECK(ok, "H13C-14 R1#1: CreateProcessW child failed (%lu)", GetLastError());
            if (ok) {
                DWORD w = WaitForSingleObject(pi.hProcess, 3000);
                DWORD ec = 999;
                if (w != WAIT_OBJECT_0) {
                    TerminateProcess(pi.hProcess, 99);
                    WaitForSingleObject(pi.hProcess, 1000);
                } else {
                    GetExitCodeProcess(pi.hProcess, &ec);
                }
                CHECK(w == WAIT_OBJECT_0 && ec == 0,
                      "H13C-14 R1#1: sd-hfull child wait=%lu exit=%lu (live_threads leak hangs ExitThread!)", w, ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }

    FreeSid(world_sid);
}

static int run_sd_hfull_child(HMODULE ntdll)
{
    pNtCreateThreadEx_t ncte = (pNtCreateThreadEx_t)(void *)GetProcAddress(ntdll, "NtCreateThreadEx");
    if (!ncte) return 10;

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    if (!AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid)) return 11;
    BYTE acl_buf[128];
    PACL dacl = (PACL)acl_buf;
    SECURITY_DESCRIPTOR abs_sd;
    BYTE sr_sd[512];
    DWORD sr_len = sizeof(sr_sd);
    if (!InitializeAcl(dacl, sizeof(acl_buf), ACL_REVISION) ||
        !AddAccessAllowedAce(dacl, ACL_REVISION, THREAD_ALL_ACCESS, world_sid) ||
        !InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&abs_sd, TRUE, dacl, FALSE) ||
        !MakeSelfRelativeSD(&abs_sd, (PSECURITY_DESCRIPTOR)sr_sd, &sr_len)) {
        FreeSid(world_sid);
        return 12;
    }

    HANDLE base_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!base_ev) { FreeSid(world_sid); return 13; }
    const DWORD cap = 70000;
    HANDLE *hs = (HANDLE *)HeapAlloc(GetProcessHeap(), 0, cap * sizeof(HANDLE));
    if (!hs) { CloseHandle(base_ev); FreeSid(world_sid); return 14; }
    DWORD n = 0;
    while (n < cap) {
        HANDLE dup = NULL;
        if (!DuplicateHandle(GetCurrentProcess(), base_ev, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS))
            break;
        hs[n++] = dup;
    }
    if (n == cap) {
        for (DWORD i = 0; i < n; i++) CloseHandle(hs[i]);
        HeapFree(GetProcessHeap(), 0, hs);
        CloseHandle(base_ev);
        FreeSid(world_sid);
        return 15; /* handle table was not capped */
    }

    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, NULL, 0, sr_sd, NULL };
    HANDLE th = (HANDLE)(uintptr_t)0x1234;
    NTSTATUS st = ncte(&th, THREAD_ALL_ACCESS, &oa, GetCurrentProcess(), (void *)worker_noop, NULL, 0, 0, 0, 0, NULL);

    for (DWORD i = 0; i < n; i++) CloseHandle(hs[i]);
    HeapFree(GetProcessHeap(), 0, hs);
    CloseHandle(base_ev);
    FreeSid(world_sid);

    if (st != ST_NO_MEMORY || th != NULL) return 16;
    /* Must exit the process via ExitThread(0): if live_threads leaked +1, this hangs forever! */
    ExitThread(0);
}

/* ========================================================================= */
/* H13C-15: NtQuerySystemInformation(SystemProcessInformation) TEB peek      */
/* ========================================================================= */
static void test_h13c_15(HMODULE ntdll)
{
    pNtQuerySystemInformation_t qsi = (pNtQuerySystemInformation_t)(void *)GetProcAddress(ntdll, "NtQuerySystemInformation");
    CHECK(qsi != NULL, "H13C-15: NtQuerySystemInformation missing");
    if (!qsi) return;

    /* Spawn short-lived threads while querying SystemProcessInformation concurrently */
    SIZE_T bsz = 256 * 1024;
    void *buf = VirtualAlloc(NULL, bsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "H13C-15: VirtualAlloc failed");
    if (!buf) return;

    HANDLE ths[8];
    for (int round = 0; round < 4; round++) {
        for (int i = 0; i < 8; i++)
            ths[i] = CreateThread(NULL, 0, worker_noop, NULL, 0, NULL);
        for (int q = 0; q < 8; q++) {
            ULONG ret = 0;
            NTSTATUS st = qsi(5 /* SystemProcessInformation */, buf, (ULONG)bsz, &ret);
            if (st == (NTSTATUS)0xC0000004L /* STATUS_INFO_LENGTH_MISMATCH */ && ret > bsz) {
                VirtualFree(buf, 0, MEM_RELEASE);
                bsz = ret + 65536;
                buf = VirtualAlloc(NULL, bsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (!buf) break;
                st = qsi(5, buf, (ULONG)bsz, &ret);
            }
            CHECK(st == ST_SUCCESS && ret > 0, "H13C-15: SystemProcessInformation failed st=%#lx ret=%lu", (unsigned long)st, ret);
        }
        for (int i = 0; i < 8; i++) {
            if (ths[i]) { WaitForSingleObject(ths[i], 2000); CloseHandle(ths[i]); }
        }
    }

    if (buf) VirtualFree(buf, 0, MEM_RELEASE);
}

/* ========================================================================= */
/* H13C-16: debugapi & kernel32_ext WER nothrow sanity                       */
/* ========================================================================= */
static void test_h13c_16(HMODULE ntdll, HMODULE k32)
{
    pNtCreateDebugObject_t cdo = (pNtCreateDebugObject_t)(void *)GetProcAddress(ntdll, "NtCreateDebugObject");
    if (cdo) {
        HANDLE dbg = NULL;
        OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, NULL, 0, NULL, NULL };
        NTSTATUS st = cdo(&dbg, 0x1F000Fu /* DEBUG_ALL_ACCESS */, &oa, 0);
        CHECK(st == ST_SUCCESS && dbg != NULL, "H13C-16: NtCreateDebugObject st=%#lx", (unsigned long)st);
        if (dbg) CloseHandle(dbg);
    }

    pWerRegisterRuntimeExceptionModule_t wreg = (pWerRegisterRuntimeExceptionModule_t)(void *)GetProcAddress(k32, "WerRegisterRuntimeExceptionModule");
    pWerUnregisterRuntimeExceptionModule_t wunreg = (pWerUnregisterRuntimeExceptionModule_t)(void *)GetProcAddress(k32, "WerUnregisterRuntimeExceptionModule");
    pWerRegisterMemoryBlock_t wmreg = (pWerRegisterMemoryBlock_t)(void *)GetProcAddress(k32, "WerRegisterMemoryBlock");
    pWerUnregisterMemoryBlock_t wmunreg = (pWerUnregisterMemoryBlock_t)(void *)GetProcAddress(k32, "WerUnregisterMemoryBlock");
    CHECK(wreg && wunreg && wmreg && wmunreg, "H13C-16: WER exports missing");
    if (wreg && wunreg && wmreg && wmunreg) {
        WCHAR name[64];
        for (int i = 0; i < 16; i++) {
            memcpy(name, L"C:\\h13w3d_mod_00.dll", sizeof(L"C:\\h13w3d_mod_00.dll"));
            name[14] = (WCHAR)(L'0' + i / 10);
            name[15] = (WCHAR)(L'0' + i % 10);
            HRESULT hr = wreg(name, (void *)(uintptr_t)(i + 1));
            CHECK(hr == S_OK, "H13C-16: WerRegisterRuntimeExceptionModule(%d) hr=%#lx", i, (unsigned long)hr);
        }
        /* Duplicate returns S_OK */
        CHECK(wreg(L"C:\\h13w3d_mod_00.dll", (void *)(uintptr_t)1) == S_OK, "H13C-16: WER dup failed");
        /* 17th returns ERROR_INSUFFICIENT_BUFFER HRESULT 0x8007007A */
        CHECK(wreg(L"C:\\h13w3d_mod_extra.dll", (void *)(uintptr_t)99) == (HRESULT)0x8007007AL, "H13C-16: WER full hr mismatch");
        for (int i = 0; i < 16; i++) {
            memcpy(name, L"C:\\h13w3d_mod_00.dll", sizeof(L"C:\\h13w3d_mod_00.dll"));
            name[14] = (WCHAR)(L'0' + i / 10);
            name[15] = (WCHAR)(L'0' + i % 10);
            CHECK(wunreg(name, (void *)(uintptr_t)(i + 1)) == S_OK, "H13C-16: WER unreg %d failed", i);
        }
        CHECK(wunreg(L"C:\\h13w3d_mod_00.dll", (void *)(uintptr_t)1) == (HRESULT)0x80070490L, "H13C-16: WER unreg missing hr mismatch");

        char mem[64] = { 0 };
        CHECK(wmreg(mem, sizeof(mem)) == S_OK, "H13C-16: WerRegisterMemoryBlock failed");
        CHECK(wmunreg(mem) == S_OK, "H13C-16: WerUnregisterMemoryBlock failed");
    }
}

/* ========================================================================= */
/* H13C-12b: LdrQueryOptionalDelayLoadedAPI string/ordinal probes            */
/* ========================================================================= */
static void test_h13c_12_delay(HMODULE ntdll)
{
    pLdrQueryOptionalDelayLoadedAPI_t qdelay = (pLdrQueryOptionalDelayLoadedAPI_t)(void *)GetProcAddress(ntdll, "LdrQueryOptionalDelayLoadedAPI");
    CHECK(qdelay != NULL, "H13C-12: LdrQueryOptionalDelayLoadedAPI missing");
    if (!qdelay) return;

    CHECK(qdelay(NULL, NULL, "GetCurrentProcessId", 0) == ST_INVALID_PARAMETER, "H13C-12: NULL dll_name");
    CHECK(qdelay(NULL, "kernel32.dll", NULL, 0) == ST_INVALID_PARAMETER, "H13C-12: NULL proc_name");
    CHECK(qdelay(NULL, "kernel32.dll", "GetCurrentProcessId", 0) == ST_SUCCESS, "H13C-12: valid proc");
    CHECK(qdelay(NULL, "kernel32.dll", "NoSuchProc_H13W3D_1440", 0) == ST_PROCEDURE_NOT_FOUND, "H13C-12: missing proc");

    /* Ordinal lookup (< 0x10000) must NOT fail with STATUS_ACCESS_VIOLATION */
    NTSTATUS ord_st = qdelay(NULL, "kernel32.dll", (const char *)(uintptr_t)1, 0);
    CHECK(ord_st == ST_SUCCESS || ord_st == ST_PROCEDURE_NOT_FOUND,
          "H13C-12: ordinal lookup got unexpected st=%#lx", (unsigned long)ord_st);

    /* Unreadable guest pointers must return STATUS_ACCESS_VIOLATION without crashing */
    void *noacc = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "H13C-12: VirtualAlloc(PAGE_NOACCESS) failed");
    if (noacc) {
        NTSTATUS st = qdelay(NULL, (const char *)noacc, "GetCurrentProcessId", 0);
        CHECK(st == ST_ACCESS_VIOLATION, "H13C-12: bad dll_name got %#lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

        st = qdelay(NULL, "kernel32.dll", (const char *)noacc, 0);
        CHECK(st == ST_ACCESS_VIOLATION, "H13C-12: bad proc_name got %#lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

        /* Unterminated string crossing into PAGE_NOACCESS */
        DWORD oldp = 0;
        VirtualProtect(noacc, 4096, PAGE_READWRITE, &oldp);
        memset(noacc, 'a', 4096);
        st = qdelay(NULL, (const char *)noacc, "GetCurrentProcessId", 0);
        CHECK(st == ST_ACCESS_VIOLATION, "H13C-12: unterminated dll_name got %#lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

        st = qdelay(NULL, "kernel32.dll", (const char *)noacc, 0);
        CHECK(st == ST_ACCESS_VIOLATION, "H13C-12: unterminated proc_name got %#lx expected STATUS_ACCESS_VIOLATION", (unsigned long)st);

        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

int main(int argc, char **argv)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(ntdll != NULL && k32 != NULL, "module handles missing");
    if (!ntdll || !k32) return 1;

    if (argc >= 2 && strcmp(argv[1], "--sd-hfull-child") == 0)
        return run_sd_hfull_child(ntdll);

    test_h13c_8(ntdll);
    test_h13c_12_ifeo(ntdll);
    test_h13c_14(ntdll);
    test_h13c_15(ntdll);
    test_h13c_16(ntdll, k32);
    test_h13c_12_delay(ntdll);

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W3D_NTDLL_K32_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W3D_NTDLL_K32_1440 OK\n");
    return 0;
}

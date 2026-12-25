/*
 * Regression tests for Hunt-10 Wave 1E (Core / Kernel32 / Ntdll / Loader / Security / Hbroker):
 *   H10K-1:  Handle-slot ABA rollback in tt_thread_create_ex / create_thread / NtGetNextThread / OpenThread
 *   H10K-2:  ConvertSecurityDescriptorToStringSecurityDescriptorW/A probes & probe_sd_hdr return check
 *   H10K-3:  trustee_sid() tt_safe_wcsnlen missing < 4096 check (unterminated 4096-WCHAR overread)
 *   H10K-4:  ApiSetQuerySchema / ApiSetGetImplementationHost 2-byte NUL write past probed range
 *   H10K-5:  LdrCreateOutOfProcessImage / parse_pe_buffer guest-header TOCTOU re-read
 *   H10K-11: hbroker TT_VM_MAP_VIEW SEC_IMAGE unguarded guest memcpy on TEB-less broker thread
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " #cond " -- ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS_                ((NTSTATUS_)0x00000000L)
#define ST_IMAGE_NOT_AT_BASE_      ((NTSTATUS_)0x40000003L)
#define ST_ACCESS_VIOLATION_       ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_IMAGE_FORMAT_   ((NTSTATUS_)0xC000007BL)
#define ST_NO_MORE_ENTRIES_        ((NTSTATUS_)0x8000001AL)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} US_;

typedef struct {
    void *Buffer;
    SIZE_T Size;
    SIZE_T ReservedForAllocatedSize;
    BYTE StaticBuffer[64];
} RTL_BUF_;

typedef struct {
    HANDLE ProcessHandle;
    ULONGLONG DllHandle;
    RTL_BUF_ HeadersBuffer;
    ULONG Flags;
} LDR_OOP_IMG_;

typedef struct TRUSTEE_W_T_ {
    struct TRUSTEE_W_T_ *pMultipleTrustee;
    int MultipleTrusteeOperation;
    int TrusteeForm;
    int TrusteeType;
    WCHAR *ptstrName;
} TRUSTEE_W_T_;

typedef struct {
    DWORD grfAccessPermissions;
    int grfAccessMode;
    DWORD grfInheritance;
    TRUSTEE_W_T_ Trustee;
} EXPLICIT_ACCESS_W_T_;

typedef BOOL (WINAPI *fn_SD2SDDLW)(const void *, DWORD, DWORD, WCHAR **, ULONG *);
typedef BOOL (WINAPI *fn_SD2SDDLA)(const void *, DWORD, DWORD, char **, ULONG *);
typedef DWORD (WINAPI *fn_SetEntriesInAclW)(ULONG, EXPLICIT_ACCESS_W_T_ *, void *, void **);
typedef DWORD (WINAPI *fn_GetEffectiveRightsFromAclW)(void *, TRUSTEE_W_T_ *, DWORD *);
typedef DWORD (WINAPI *fn_BuildSecurityDescriptorW)(TRUSTEE_W_T_ *, TRUSTEE_W_T_ *, ULONG, EXPLICIT_ACCESS_W_T_ *, ULONG, EXPLICIT_ACCESS_W_T_ *, void *, ULONG *, void **);
typedef DWORD (WINAPI *fn_SetSecurityInfo)(HANDLE, int, DWORD, void *, void *, void *, void *);
typedef NTSTATUS_ (WINAPI *fn_ApiSetQuerySchema)(const void *, const US_ *, BOOLEAN *, US_ *);
typedef NTSTATUS_ (WINAPI *fn_ApiSetGetImplHost)(const void *, const US_ *, const US_ *, BOOLEAN *, US_ *);
typedef NTSTATUS_ (WINAPI *fn_LdrCreateOOP)(ULONG, HANDLE, ULONGLONG, LDR_OOP_IMG_ *);
typedef void (WINAPI *fn_LdrDestroyOOP)(LDR_OOP_IMG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtGetNextThread)(HANDLE, HANDLE, DWORD, ULONG, ULONG, HANDLE *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateSection)(HANDLE *, DWORD, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, DWORD, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtUnmapViewOfSection)(HANDLE, void *);
typedef LONG (WINAPI *fn_RegionTest)(int, DWORD);

static DWORD WINAPI dummy_thread(void *arg)
{
    (void)arg;
    return 0;
}

/* ==================== H10K-1: Handle-slot ABA rollback ==================== */
typedef struct {
    DWORD target_stripe;
    HANDLE slot;
    HANDLE go_ev;
    HANDLE armed_ev;
    HANDLE done_ev;
    HANDLE hijack;
    BOOL seen;
    BOOL matched;
} aba_hijack_t;

static DWORD WINAPI aba_hijack_thread(void *p)
{
    aba_hijack_t *c = (aba_hijack_t *)p;
    HANDLE probe = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!probe) return 0;
    DWORD st = (DWORD)(((uintptr_t)probe / 4u) & 63u);
    CloseHandle(probe);
    if (st != c->target_stripe) return 0;

    c->matched = TRUE;
    SetEvent(c->armed_ev);
    if (WaitForSingleObject(c->go_ev, 5000) != WAIT_OBJECT_0) return 0;

    /* Poll until main thread's CreateThread allocates c->slot and pauses in fail_ms. */
    DWORD flags = 0;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 120) {
        if (GetHandleInformation(c->slot, &flags)) {
            c->seen = TRUE;
            CloseHandle(c->slot);
            /* Push 70 filler handles into this stripe's FIFO so depth stays > 64 while we rotate it
             * (each CreateEventA pops 1, CloseHandle pushes 1) until c->slot comes back out! */
            HANDLE pad[70];
            for (int i = 0; i < 70; i++) pad[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
            for (int i = 0; i < 70; i++) if (pad[i]) CloseHandle(pad[i]);
            for (int i = 0; i < 512; i++) {
                HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
                if (!ev) break;
                if (ev == c->slot) { c->hijack = ev; break; }
                CloseHandle(ev);
            }
            break;
        }
        Sleep(1);
    }
    SetEvent(c->done_ev);
    return 0;
}

static void test_h10k1_process_aba(void)
{
    fn_RegionTest region = (fn_RegionTest)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    CHECK(region != NULL && region(0, 0) == 0, "H10K-1: TitaniaRegionTest hook requires TITANIA_TEST_HOOKS=1");
    if (!region || region(0, 0) != 0) return;

    /* Learn main thread's stripe first. */
    HANDLE id_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(id_ev != NULL, "H10K-1: create id event");
    DWORD my_stripe = (DWORD)(((uintptr_t)id_ev / 4u) & 63u);
    CloseHandle(id_ev);

    /* Find a helper thread whose handle stripe matches main thread's stripe (at most 64 spawns). */
    aba_hijack_t ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.target_stripe = my_stripe;
    ctx.go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.armed_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    HANDLE hijacker = NULL;
    for (int k = 0; k < 70 && !hijacker; k++) {
        HANDLE th = CreateThread(NULL, 0, aba_hijack_thread, &ctx, 0, NULL);
        if (!th) break;
        HANDLE w[2] = { ctx.armed_ev, th };
        DWORD wr = WaitForMultipleObjects(2, w, FALSE, 2000);
        if (wr == WAIT_OBJECT_0 && ctx.matched) {
            hijacker = th;
        } else {
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
    }
    CHECK(hijacker != NULL, "H10K-1: landed hijacker on stripe %lu", (unsigned long)my_stripe);

    /* Prime main thread's stripe FIFO ring so we know the exact next slot CreateThread will pop:
     * allocate 70 events, close all 70 (fills >64 quarantine), then pop until next_pop is known. */
    HANDLE pre[140];
    for (int i = 0; i < 140; i++) pre[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
    /* Close the first 70 so free_tail - free_head >= 70 (>64 quarantine), keeping pre[70..139] open.
     * Wait: earlier closed handles may sit ahead of pre[0] in the FIFO, so allocate fresh events until
     * we observe pre[0] returned, meaning pre[1] is GUARANTEED to be the very next slot popped! */
    for (int i = 0; i < 70; i++) { CloseHandle(pre[i]); }
    HANDLE expected = NULL;
    HANDLE popped[140];
    int npop = 0;
    for (int i = 0; i < 140; i++) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (!ev) break;
        popped[npop++] = ev;
        if (ev == pre[0]) { expected = pre[1]; break; }
        /* Keep queue depth > 64 by closing one of pre[70..] if needed */
        if (70 + i < 140) { CloseHandle(pre[70 + i]); pre[70 + i] = NULL; }
    }
    ctx.slot = expected;
    CHECK(expected != NULL, "H10K-1: synchronized main stripe FIFO head");

    if (hijacker && expected) {
        /* Arm create_fail_ms=150: next CreateThread pops `ctx.slot` (pre[1]), fails start, sleeps 150ms, rolls back. */
        CHECK(region(22, 150) == 0, "H10K-1: arm TitaniaRegionTest(22, 150)");
        SetEvent(ctx.go_ev);

        HANDLE failed = CreateThread(NULL, 0, dummy_thread, NULL, 0, NULL);
        CHECK(failed == NULL, "H10K-1: CreateThread failed as armed (got %p)", failed);
        CHECK(WaitForSingleObject(ctx.done_ev, 5000) == WAIT_OBJECT_0, "H10K-1: hijacker finished");
        CHECK(ctx.seen, "H10K-1: hijacker observed in-flight slot %p", ctx.slot);
        CHECK(ctx.hijack == ctx.slot, "H10K-1: hijacker reused exact slot %p (got %p)", ctx.slot, ctx.hijack);

        if (ctx.hijack) {
            DWORD flags = 0;
            BOOL alive = GetHandleInformation(ctx.hijack, &flags);
            DWORD wr = WaitForSingleObject(ctx.hijack, 0);
            CHECK(alive && wr == WAIT_OBJECT_0,
                  "H10K-1: unrelated event on reused slot %p was clobbered by rollback (alive=%d wr=%lu err=%lu)",
                  ctx.hijack, (int)alive, (unsigned long)wr, (unsigned long)GetLastError());
            if (alive) CloseHandle(ctx.hijack);
        }
    }
    if (hijacker) {
        SetEvent(ctx.go_ev);
        WaitForSingleObject(hijacker, 5000);
        CloseHandle(hijacker);
    }
    for (int i = 0; i < npop; i++) if (popped[i]) CloseHandle(popped[i]);
    for (int i = 70; i < 140; i++) if (pre[i]) CloseHandle(pre[i]);
    CloseHandle(ctx.go_ev);
    CloseHandle(ctx.armed_ev);
    CloseHandle(ctx.done_ev);
}

/* ==================== H10K-2: SD -> SDDL probes & probe_sd_hdr return ==================== */
static void test_h10k2_sddl_probes(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "H10K-2: load advapi32");
    if (!adv) return;
    fn_SD2SDDLW pW = (fn_SD2SDDLW)(void *)GetProcAddress(adv, "ConvertSecurityDescriptorToStringSecurityDescriptorW");
    fn_SD2SDDLA pA = (fn_SD2SDDLA)(void *)GetProcAddress(adv, "ConvertSecurityDescriptorToStringSecurityDescriptorA");
    CHECK(pW && pA, "H10K-2: resolve SD->SDDL");
    if (!pW || !pA) return;

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "H10K-2: VirtualAlloc 2 pages");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "H10K-2: PAGE_NOACCESS page 1");
    BYTE *noacc = pages + 0x1000;

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro_page != NULL, "H10K-2: VirtualAlloc RO page");

    WCHAR *wstr = NULL;
    char *astr = NULL;
    ULONG slen = 0;
    DWORD all = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

    /* (a) Completely unreadable SD pointer -> must fail cleanly with ERROR_NOACCESS, not crash on sd->Revision */
    SetLastError(0);
    CHECK(!pW(noacc, 1, all, &wstr, &slen) && GetLastError() == ERROR_NOACCESS,
          "H10K-2a W: unreadable SD err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pA(noacc, 1, all, &astr, &slen) && GetLastError() == ERROR_NOACCESS,
          "H10K-2a A: unreadable SD err=%lu", (unsigned long)GetLastError());

    /* (b) Truncated self-relative SD straddling page boundary (4 readable bytes, Revision=1, SE_SELF_RELATIVE) */
    BYTE *trunc_rel = noacc - 4;
    trunc_rel[0] = 1; trunc_rel[1] = 0; trunc_rel[2] = 0x04; trunc_rel[3] = 0x80; /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
    SetLastError(0);
    wstr = NULL;
    CHECK(!pW(trunc_rel, 1, all, &wstr, &slen) && GetLastError() == ERROR_NOACCESS && wstr == NULL,
          "H10K-2b W: truncated self-rel SD err=%lu wstr=%p", (unsigned long)GetLastError(), (void *)wstr);
    SetLastError(0);
    astr = NULL;
    CHECK(!pA(trunc_rel, 1, all, &astr, &slen) && GetLastError() == ERROR_NOACCESS && astr == NULL,
          "H10K-2b A: truncated self-rel SD err=%lu astr=%p", (unsigned long)GetLastError(), (void *)astr);

    /* (c) Truncated absolute SD straddling page boundary (8 readable bytes, Revision=1, Control=0) */
    BYTE *trunc_abs = noacc - 8;
    memset(trunc_abs, 0, 8);
    trunc_abs[0] = 1;
    SetLastError(0);
    wstr = NULL;
    CHECK(!pW(trunc_abs, 1, all, &wstr, &slen) && GetLastError() == ERROR_NOACCESS && wstr == NULL,
          "H10K-2c W: truncated abs SD err=%lu", (unsigned long)GetLastError());

    /* (d) Absolute SD with unreadable Owner SID -> must fail cleanly, not crash in sid_valid(part[0]) */
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    sd.Owner = noacc;
    SetLastError(0);
    CHECK(!pW(&sd, 1, OWNER_SECURITY_INFORMATION, &wstr, &slen) && GetLastError() == ERROR_INVALID_SID,
          "H10K-2d W: unreadable owner SID err=%lu", (unsigned long)GetLastError());

    /* (e) Absolute SD with unreadable Group SID -> must fail cleanly, not crash in sid_valid(part[1]) */
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    sd.Group = noacc;
    SetLastError(0);
    CHECK(!pA(&sd, 1, GROUP_SECURITY_INFORMATION, &astr, &slen) && GetLastError() == ERROR_INVALID_SID,
          "H10K-2e A: unreadable group SID err=%lu", (unsigned long)GetLastError());

    /* (f) Absolute SD with unreadable DACL and truncated DACL -> must fail cleanly with ERROR_INVALID_ACL */
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    sd.Control |= SE_DACL_PRESENT;
    sd.Dacl = (PACL)noacc;
    SetLastError(0);
    CHECK(!pW(&sd, 1, DACL_SECURITY_INFORMATION, &wstr, &slen) && GetLastError() == ERROR_INVALID_ACL,
          "H10K-2f1 W: unreadable DACL err=%lu", (unsigned long)GetLastError());

    BYTE *trunc_acl = noacc - 8;
    trunc_acl[0] = 2; trunc_acl[1] = 0; /* AclRevision=2 */
    trunc_acl[2] = 64; trunc_acl[3] = 0; /* AclSize=64 (crosses into noacc!) */
    trunc_acl[4] = 1; trunc_acl[5] = 0; /* AceCount=1 */
    trunc_acl[6] = 0; trunc_acl[7] = 0;
    sd.Dacl = (PACL)trunc_acl;
    SetLastError(0);
    CHECK(!pA(&sd, 1, DACL_SECURITY_INFORMATION, &astr, &slen) && GetLastError() == ERROR_INVALID_ACL,
          "H10K-2f2 A: truncated DACL err=%lu", (unsigned long)GetLastError());

    /* (g) Valid SD with unwritable out / len pointers (both PAGE_NOACCESS and PAGE_READONLY) */
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetLastError(0);
    CHECK(!pW(&sd, 1, all, (WCHAR **)noacc, &slen) && GetLastError() == ERROR_NOACCESS,
          "H10K-2g1 W: noaccess out err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pA(&sd, 1, all, (char **)ro_page, &slen) && GetLastError() == ERROR_NOACCESS,
          "H10K-2g2 A: readonly out err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pW(&sd, 1, all, &wstr, (ULONG *)noacc) && GetLastError() == ERROR_NOACCESS,
          "H10K-2g3 W: noaccess len err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pA(&sd, 1, all, &astr, (ULONG *)ro_page) && GetLastError() == ERROR_NOACCESS,
          "H10K-2g4 A: readonly len err=%lu", (unsigned long)GetLastError());

    /* (h) Valid SD still succeeds cleanly */
    BYTE sy_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 (SY) */
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    sd.Owner = sy_sid;
    wstr = NULL; slen = 0;
    CHECK(pW(&sd, 1, OWNER_SECURITY_INFORMATION, &wstr, &slen) && wstr && wcscmp(wstr, L"O:SY") == 0 && slen == 4,
          "H10K-2h W: valid SD failed err=%lu slen=%lu", (unsigned long)GetLastError(), (unsigned long)slen);
    if (wstr) LocalFree(wstr);
    astr = NULL; slen = 0;
    CHECK(pA(&sd, 1, OWNER_SECURITY_INFORMATION, &astr, &slen) && astr && strcmp(astr, "O:SY") == 0 && slen == 5,
          "H10K-2h A: valid SD failed err=%lu slen=%lu", (unsigned long)GetLastError(), (unsigned long)slen);
    if (astr) LocalFree(astr);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ==================== H10K-3: trustee_sid() 4096-WCHAR unterminated overread ==================== */
static void test_h10k3_trustee_sid_overread(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "H10K-3: load advapi32");
    if (!adv) return;
    fn_SetEntriesInAclW pSetEntries = (fn_SetEntriesInAclW)(void *)GetProcAddress(adv, "SetEntriesInAclW");
    fn_GetEffectiveRightsFromAclW pEffRights = (fn_GetEffectiveRightsFromAclW)(void *)GetProcAddress(adv, "GetEffectiveRightsFromAclW");
    fn_BuildSecurityDescriptorW pBuildSD = (fn_BuildSecurityDescriptorW)(void *)GetProcAddress(adv, "BuildSecurityDescriptorW");
    CHECK(pSetEntries && pEffRights && pBuildSD, "H10K-3: resolve aclapi exports");
    if (!pSetEntries || !pEffRights || !pBuildSD) return;

    /* 2 RW pages (8192 bytes = 4096 WCHARs) immediately followed by 1 PAGE_NOACCESS page */
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL, "H10K-3: VirtualAlloc 3 pages");
    if (!buf) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(buf + 0x2000, 0x1000, PAGE_NOACCESS, &oldp), "H10K-3: PAGE_NOACCESS guard page");
    WCHAR *unterm = (WCHAR *)buf;
    for (int i = 0; i < 4096; i++) unterm[i] = L'A';

    EXPLICIT_ACCESS_W_T_ ea;
    memset(&ea, 0, sizeof ea);
    ea.grfAccessPermissions = GENERIC_READ;
    ea.grfAccessMode = 1; /* GRANT_ACCESS */
    ea.Trustee.TrusteeForm = 1; /* TRUSTEE_IS_NAME */
    ea.Trustee.ptstrName = unterm;

    void *new_acl = NULL;
    DWORD r = pSetEntries(1, &ea, NULL, &new_acl);
    CHECK(r == ERROR_NONE_MAPPED && new_acl == NULL,
          "H10K-3: SetEntriesInAclW unterminated 4096 WCHARs r=%lu", (unsigned long)r);
    if (new_acl) LocalFree(new_acl);

    DWORD mask = 0;
    r = pEffRights(NULL, &ea.Trustee, &mask);
    CHECK(r == ERROR_NONE_MAPPED, "H10K-3: GetEffectiveRightsFromAclW unterminated 4096 WCHARs r=%lu", (unsigned long)r);

    ULONG sd_sz = 0;
    void *sd_out = NULL;
    r = pBuildSD(&ea.Trustee, NULL, 0, NULL, 0, NULL, NULL, &sd_sz, &sd_out);
    CHECK(r == ERROR_NONE_MAPPED && sd_out == NULL, "H10K-3: BuildSecurityDescriptorW unterminated 4096 WCHARs r=%lu", (unsigned long)r);
    if (sd_out) LocalFree(sd_out);

    /* Sanity: valid CURRENT_USER and Everyone still resolve cleanly */
    WCHAR cu[] = L"CURRENT_USER";
    ea.Trustee.ptstrName = cu;
    new_acl = NULL;
    r = pSetEntries(1, &ea, NULL, &new_acl);
    CHECK(r == ERROR_SUCCESS && new_acl != NULL, "H10K-3: CURRENT_USER SetEntriesInAclW r=%lu", (unsigned long)r);
    if (new_acl) LocalFree(new_acl);

    VirtualFree(buf, 0, MEM_RELEASE);
}

/* ==================== H10K-4: ApiSetQuerySchema 2-byte NUL write past probed range ==================== */
static void test_h10k4_apiset_nul_probe(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_ApiSetQuerySchema pQuery = (fn_ApiSetQuerySchema)(void *)GetProcAddress(nt, "ApiSetQuerySchema");
    fn_ApiSetGetImplHost pHost = (fn_ApiSetGetImplHost)(void *)GetProcAddress(nt, "ApiSetGetImplementationHost");
    CHECK(pQuery && pHost, "H10K-4: resolve ApiSetQuerySchema / ApiSetGetImplementationHost");
    if (!pQuery || !pHost) return;

    WCHAR api_buf[] = L"api-ms-win-core-file-l1-1-0";
    US_ api_name;
    api_name.Length = (USHORT)(wcslen(api_buf) * sizeof(WCHAR));
    api_name.MaximumLength = (USHORT)(api_name.Length + sizeof(WCHAR));
    api_name.Buffer = api_buf;

    WCHAR probe_out[128];
    US_ out_us = { 0, sizeof(probe_out), probe_out };
    BOOLEAN present = FALSE;
    NTSTATUS_ st = pQuery(NULL, &api_name, &present, &out_us);
    CHECK(st == ST_SUCCESS_ && present == TRUE && out_us.Length > 0,
          "H10K-4: baseline ApiSetQuerySchema st=0x%lx present=%d len=%u",
          (unsigned long)st, (int)present, (unsigned)out_us.Length);
    if (st != ST_SUCCESS_ || !present || out_us.Length == 0) return;

    USHORT bytes = out_us.Length;

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "H10K-4: VirtualAlloc 2 pages");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "H10K-4: PAGE_NOACCESS page 1");

    /* Buffer ends right at the page boundary, MaximumLength = bytes + 2 -> 2-byte NUL lands in PAGE_NOACCESS */
    US_ edge;
    edge.Length = 0;
    edge.MaximumLength = (USHORT)(bytes + 2);
    edge.Buffer = (WCHAR *)(pages + 0x1000 - bytes);
    present = FALSE;
    st = pQuery(NULL, &api_name, &present, &edge);
    CHECK(st == ST_ACCESS_VIOLATION_,
          "H10K-4: ApiSetQuerySchema NUL into PAGE_NOACCESS st=0x%lx (expected 0xC0000005)", (unsigned long)st);

    edge.Length = 0;
    st = pHost(NULL, &api_name, NULL, &present, &edge);
    CHECK(st == ST_ACCESS_VIOLATION_,
          "H10K-4: ApiSetGetImplementationHost NUL into PAGE_NOACCESS st=0x%lx", (unsigned long)st);

    /* Same test with PAGE_READONLY on page 1 */
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_READONLY, &oldp), "H10K-4: PAGE_READONLY page 1");
    edge.Length = 0;
    st = pQuery(NULL, &api_name, &present, &edge);
    CHECK(st == ST_ACCESS_VIOLATION_,
          "H10K-4: ApiSetQuerySchema NUL into PAGE_READONLY st=0x%lx", (unsigned long)st);

    /* Exact fit (MaximumLength == bytes, no NUL written) must still succeed cleanly without touching page 1! */
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "H10K-4: restore PAGE_NOACCESS");
    edge.Length = 0;
    edge.MaximumLength = bytes;
    edge.Buffer = (WCHAR *)(pages + 0x1000 - bytes);
    st = pQuery(NULL, &api_name, &present, &edge);
    CHECK(st == ST_SUCCESS_ && edge.Length == bytes && memcmp(edge.Buffer, probe_out, bytes) == 0,
          "H10K-4: exact-fit without NUL st=0x%lx len=%u", (unsigned long)st, (unsigned)edge.Length);

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ==================== H10K-5: parse_pe_buffer guest-header TOCTOU ==================== */
typedef struct {
    volatile LONG stop;
    volatile DWORD *lfanew_ptr;
    DWORD good_off;
    DWORD bad_off;
} toctou_ctx_t;

static DWORD WINAPI toctou_mutator(void *p)
{
    toctou_ctx_t *c = (toctou_ctx_t *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->lfanew_ptr = c->bad_off;
        *c->lfanew_ptr = c->good_off;
    }
    return 0;
}

static void test_h10k5_ldr_oop_toctou(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_LdrCreateOOP pCreate = (fn_LdrCreateOOP)(void *)GetProcAddress(nt, "LdrCreateOutOfProcessImage");
    fn_LdrDestroyOOP pDestroy = (fn_LdrDestroyOOP)(void *)GetProcAddress(nt, "LdrDestroyOutOfProcessImage");
    CHECK(pCreate && pDestroy, "H10K-5: resolve LdrCreateOutOfProcessImage / LdrDestroyOutOfProcessImage");
    if (!pCreate || !pDestroy) return;

    /* Write a 0x40000-byte synthetic PE file with 4000 sections (160 KiB = 40 pages of section headers!)
     * and map with LOAD_LIBRARY_AS_DATAFILE. Last page (0x3F000) is PAGE_NOACCESS.
     * Probing 40 pages in parse_pe_buffer widens the TOCTOU window between e_lfanew probe and tt_pe_parse! */
    const DWORD file_sz = 0x40000;
    BYTE *raw = (BYTE *)calloc(1, file_sz);
    CHECK(raw != NULL, "H10K-5: alloc temp PE");
    if (!raw) return;
    raw[0] = 'M'; raw[1] = 'Z';
    DWORD e = 0x80;
    memcpy(raw + 0x3C, &e, 4);
    raw[e + 0] = 'P'; raw[e + 1] = 'E'; raw[e + 2] = 0; raw[e + 3] = 0;
    WORD machine = (sizeof(void *) == 8) ? 0x8664 : 0x014C;
    WORD nsec = 4000;
    WORD opt_sz = (sizeof(void *) == 8) ? 0xF0 : 0xE0;
    memcpy(raw + e + 4, &machine, 2);
    memcpy(raw + e + 6, &nsec, 2);
    memcpy(raw + e + 20, &opt_sz, 2);
    BYTE *opt = raw + e + 24;
    WORD magic = (sizeof(void *) == 8) ? 0x020B : 0x010B;
    memcpy(opt + 0, &magic, 2);
    DWORD sect_align = 0x1000, file_align = 0x200, soi = file_sz, soh = 0x400;
    memcpy(opt + 32, &sect_align, 4);
    memcpy(opt + 36, &file_align, 4);
    memcpy(opt + 56, &soi, 4);
    memcpy(opt + 60, &soh, 4);
    DWORD ndirs = 16;
    memcpy(opt + ((sizeof(void *) == 8) ? 108 : 92), &ndirs, 4);

    WCHAR tmp_dir[MAX_PATH], pe_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(pe_path, MAX_PATH, L"%lsh10k5_%lu.dll", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(pe_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H10K-5: create temp PE err=%lu", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) { free(raw); return; }
    DWORD wr = 0;
    WriteFile(hf, raw, file_sz, &wr, NULL);
    CloseHandle(hf);
    free(raw);

    HMODULE hmod = LoadLibraryExW(pe_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(hmod != NULL && (((uintptr_t)hmod & 3u) == 1u), "H10K-5: LoadLibraryExW datafile err=%lu", (unsigned long)GetLastError());
    if (!hmod) { DeleteFileW(pe_path); return; }

    BYTE *img = (BYTE *)((uintptr_t)hmod & ~(uintptr_t)3u);
    DWORD oldp = 0;
    CHECK(VirtualProtect(img, 0x1000, PAGE_WRITECOPY, &oldp), "H10K-5: VirtualProtect page 0 WRITECOPY err=%lu", (unsigned long)GetLastError());
    CHECK(VirtualProtect(img + file_sz - 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "H10K-5: VirtualProtect last page NOACCESS");

    /* Verify baseline succeeds */
    LDR_OOP_IMG_ oop;
    memset(&oop, 0, sizeof oop);
    NTSTATUS_ st = pCreate(0, GetCurrentProcess(), (ULONGLONG)(uintptr_t)hmod, &oop);
    CHECK(st == ST_SUCCESS_ && oop.HeadersBuffer.Buffer != NULL,
          "H10K-5: baseline LdrCreateOutOfProcessImage st=0x%lx", (unsigned long)st);
    if (st == ST_SUCCESS_) pDestroy(&oop);

    /* Hammer e_lfanew between 0x80 and file_sz - 0x1000 (PAGE_NOACCESS inside datafile size) concurrently */
    toctou_ctx_t tctx = { 0, (volatile DWORD *)(img + 0x3C), 0x80, file_sz - 0x1000 };
    HANDLE th = CreateThread(NULL, 0, toctou_mutator, &tctx, 0, NULL);
    CHECK(th != NULL, "H10K-5: spawn mutator thread");
    int ok_cnt = 0, bad_cnt = 0;
    const int iters = 8000;
    for (int i = 0; i < iters; i++) {
        memset(&oop, 0, sizeof oop);
        st = pCreate(0, GetCurrentProcess(), (ULONGLONG)(uintptr_t)hmod, &oop);
        if (st == ST_SUCCESS_) {
            ok_cnt++;
            pDestroy(&oop);
        } else if (st == ST_INVALID_IMAGE_FORMAT_) {
            bad_cnt++;
        } else {
            CHECK(0, "H10K-5: unexpected status 0x%lx at iter %d", (unsigned long)st, i);
            break;
        }
    }
    InterlockedExchange(&tctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(ok_cnt + bad_cnt == iters, "H10K-5: completed %d TOCTOU iterations (ok=%d bad=%d)", iters, ok_cnt, bad_cnt);

    FreeLibrary(hmod);
    DeleteFileW(pe_path);
}

/* ==================== H10K-1 Part B + H10K-11: Child process ==================== */
typedef struct {
    volatile LONG stop;
    void *target_addr;
} prot_ctx_t;

static DWORD WINAPI prot_hammer_thread(void *p)
{
    prot_ctx_t *c = (prot_ctx_t *)p;
    DWORD oldp = 0;
    MEMORY_BASIC_INFORMATION mbi;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (VirtualQuery(c->target_addr, &mbi, sizeof mbi) &&
            mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && mbi.Protect != PAGE_NOACCESS) {
            VirtualProtect(c->target_addr, 0x1000, PAGE_NOACCESS, &oldp);
        }
    }
    return 0;
}

static DWORD WINAPI restricted_child_thread(void *ev)
{
    /* Set an empty DACL on this thread so OpenThread(THREAD_TERMINATE) from parent is denied! */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    fn_SetSecurityInfo pSetSec = adv ? (fn_SetSecurityInfo)(void *)GetProcAddress(adv, "SetSecurityInfo") : NULL;
    if (pSetSec) {
        BYTE acl_buf[64];
        memset(acl_buf, 0, sizeof acl_buf);
        InitializeAcl((PACL)acl_buf, sizeof acl_buf, ACL_REVISION);
        pSetSec(GetCurrentThread(), 6 /* SE_KERNEL_OBJECT */, DACL_SECURITY_INFORMATION, NULL, NULL, acl_buf, NULL);
    }
    HANDLE ready = (HANDLE)ev;
    SetEvent(ready);
    Sleep(10000);
    return 0;
}

static int run_child_mode(const char *tag)
{
    char ready_name[128], stop_name[128];
    snprintf(ready_name, sizeof ready_name, "Local\\h10_w1e_ready_%s", tag);
    snprintf(stop_name, sizeof stop_name, "Local\\h10_w1e_stop_%s", tag);
    HANDLE hReady = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
    HANDLE hStop = OpenEventA(SYNCHRONIZE, FALSE, stop_name);
    if (!hReady || !hStop) return 2;

    /* Reserve a 2 MiB 64 KiB-aligned hole and keep it reserved until helper threads are started,
     * then free it right before signalling parent so nothing else grabs the address. */
    void *hole = VirtualAlloc(NULL, 0x200000, MEM_RESERVE, PAGE_NOACCESS);
    if (!hole) return 3;

    /* Spawn restricted thread for H10K-1 remote OpenThread / NtGetNextThread DACL-denial rollback */
    HANDLE thr_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD rtid = 0;
    HANDLE rthr = CreateThread(NULL, 0, restricted_child_thread, thr_ready, 0, &rtid);
    if (rthr) WaitForSingleObject(thr_ready, 3000);

    /* Start tight VirtualProtect(PAGE_NOACCESS) hammer thread on `hole` for H10K-11 */
    prot_ctx_t pctx = { 0, hole };
    HANDLE hammer = CreateThread(NULL, 0, prot_hammer_thread, &pctx, 0, NULL);
    Sleep(10);
    VirtualFree(hole, 0, MEM_RELEASE);

    /* Report hole address and restricted tid to parent on stdout */
    printf("CHILD_INFO %llx %lu\n", (unsigned long long)(uintptr_t)hole, (unsigned long)rtid);
    fflush(stdout);
    SetEvent(hReady);

    WaitForSingleObject(hStop, 10000);
    InterlockedExchange(&pctx.stop, 1);
    if (hammer) { WaitForSingleObject(hammer, 3000); CloseHandle(hammer); }
    if (rthr) { TerminateThread(rthr, 0); WaitForSingleObject(rthr, 1000); CloseHandle(rthr); }
    CloseHandle(thr_ready);
    CloseHandle(hReady);
    CloseHandle(hStop);
    return 0;
}

static void test_h10k1_remote_and_h10k11_hbroker(int do_k1, int do_k11)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtGetNextThread pGetNextThread = (fn_NtGetNextThread)(void *)GetProcAddress(nt, "NtGetNextThread");
    fn_NtCreateSection pCreateSec = (fn_NtCreateSection)(void *)GetProcAddress(nt, "NtCreateSection");
    fn_NtMapViewOfSection pMapView = (fn_NtMapViewOfSection)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    fn_NtUnmapViewOfSection pUnmapView = (fn_NtUnmapViewOfSection)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    CHECK(pGetNextThread && pCreateSec && pMapView && pUnmapView, "resolve ntdll remote/section APIs");
    if (!pGetNextThread || !pCreateSec || !pMapView || !pUnmapView) return;

    char tag[64], ready_name[128], stop_name[128];
    snprintf(tag, sizeof tag, "%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    snprintf(ready_name, sizeof ready_name, "Local\\h10_w1e_ready_%s", tag);
    snprintf(stop_name, sizeof stop_name, "Local\\h10_w1e_stop_%s", tag);
    HANDLE hReady = CreateEventA(NULL, TRUE, FALSE, ready_name);
    HANDLE hStop = CreateEventA(NULL, TRUE, FALSE, stop_name);
    CHECK(hReady && hStop, "create child sync events");

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd_pipe = NULL, wr_pipe = NULL;
    CHECK(CreatePipe(&rd_pipe, &wr_pipe, &sa, 0), "CreatePipe");
    SetHandleInformation(rd_pipe, HANDLE_FLAG_INHERIT, 0);

    WCHAR self_path[MAX_PATH];
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    WCHAR cmd[MAX_PATH + 128];
    WCHAR wtag[64];
    MultiByteToWideChar(CP_ACP, 0, tag, -1, wtag, 64);
    swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" --child %ls", self_path, wtag);

    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr_pipe;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr_pipe);
    CHECK(ok, "spawn child process err=%lu", (unsigned long)GetLastError());
    if (!ok) { CloseHandle(rd_pipe); CloseHandle(hReady); CloseHandle(hStop); return; }

    CHECK(WaitForSingleObject(hReady, 5000) == WAIT_OBJECT_0, "child ready event");
    char line[256];
    memset(line, 0, sizeof line);
    DWORD got = 0;
    ReadFile(rd_pipe, line, sizeof(line) - 1, &got, NULL);
    CloseHandle(rd_pipe);

    unsigned long long hole_u64 = 0;
    unsigned long rtid = 0;
    CHECK(sscanf(line, "CHILD_INFO %llx %lu", &hole_u64, &rtid) == 2 && hole_u64 != 0 && rtid != 0,
          "parse CHILD_INFO (got '%s')", line);

    if (do_k1 && rtid != 0) {
        /* Exercises kernel32_ext.cpp:2115 (OpenThread remote DACL denial rollback) */
        SetLastError(0);
        HANDLE ht = OpenThread(THREAD_TERMINATE, FALSE, (DWORD)rtid);
        CHECK(ht == NULL && GetLastError() == ERROR_ACCESS_DENIED,
              "H10K-1b: OpenThread denied remote thread ht=%p err=%lu", ht, (unsigned long)GetLastError());
        if (ht) CloseHandle(ht);

        /* Exercises ntdll_thread.cpp:655 (NtGetNextThread remote DACL denial rollback) */
        HANDLE cur = NULL, next = NULL;
        int saw_rtid = 0, count = 0;
        while (count < 32) {
            NTSTATUS_ st = pGetNextThread(pi.hProcess, cur, THREAD_TERMINATE, 0, 0, &next);
            if (cur) CloseHandle(cur);
            if (st == ST_NO_MORE_ENTRIES_) break;
            CHECK(st == ST_SUCCESS_ && next != NULL, "H10K-1b: NtGetNextThread st=0x%lx", (unsigned long)st);
            if (st != ST_SUCCESS_) break;
            if (GetThreadId(next) == (DWORD)rtid) saw_rtid = 1;
            cur = next;
            count++;
        }
        CHECK(!saw_rtid, "H10K-1b: NtGetNextThread must skip DACL-denied remote thread %lu", rtid);
    }

    if (do_k11 && hole_u64 != 0) {
        /* Open our own PE executable and create a SEC_IMAGE section */
        HANDLE hf = CreateFileW(self_path, FILE_READ_DATA | FILE_EXECUTE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "H10K-11: open own exe err=%lu", (unsigned long)GetLastError());
        HANDLE hSec = NULL;
        if (hf != INVALID_HANDLE_VALUE) {
            NTSTATUS_ st = pCreateSec(&hSec, SECTION_MAP_READ | SECTION_MAP_EXECUTE, NULL, NULL,
                                      PAGE_READONLY, SEC_IMAGE, hf);
            CHECK(st == ST_SUCCESS_ && hSec != NULL, "H10K-11: NtCreateSection(SEC_IMAGE) st=0x%lx", (unsigned long)st);
            CloseHandle(hf);
        }
        if (hSec) {
            /* Repeatedly map SEC_IMAGE into child at `hole` while child's thread hammers
             * VirtualProtect(hole, 0x1000, PAGE_NOACCESS). Before fix, tt-hbroker's raw memcpy
             * on `p + 0x3C` / `p + pe + 24` crashes child with SIGSEGV! */
            int mapped = 0;
            NTSTATUS_ last_err_st = 0;
            for (int i = 0; i < 120; i++) {
                void *base = (void *)(uintptr_t)hole_u64;
                SIZE_T vsz = 0;
                NTSTATUS_ st = pMapView(hSec, pi.hProcess, &base, 0, 0, NULL, &vsz, 2 /* ViewUnmap */, 0, PAGE_EXECUTE_READ);
                if (st == ST_SUCCESS_ || st == ST_IMAGE_NOT_AT_BASE_) {
                    mapped++;
                    pUnmapView(pi.hProcess, base);
                } else {
                    last_err_st = st;
                    /* Ensure child has not crashed! */
                    DWORD ec = 0;
                    GetExitCodeProcess(pi.hProcess, &ec);
                    CHECK(ec == STILL_ACTIVE, "H10K-11: child crashed during remote SEC_IMAGE map iter=%d st=0x%lx ec=0x%lx",
                          i, (unsigned long)st, (unsigned long)ec);
                    if (ec != STILL_ACTIVE) break;
                }
            }
            CHECK(mapped >= 10, "H10K-11: mapped SEC_IMAGE into child %d/120 times (last_err_st=0x%lx)", mapped, (unsigned long)last_err_st);
            /* Also verify normal SEC_IMAGE map at arbitrary address returns STATUS_IMAGE_NOT_AT_BASE or SUCCESS and child lives */
            void *any_base = NULL;
            SIZE_T vsz = 0;
            NTSTATUS_ st = pMapView(hSec, pi.hProcess, &any_base, 0, 0, NULL, &vsz, 2, 0, PAGE_READONLY);
            CHECK((st == ST_SUCCESS_ || st == ST_IMAGE_NOT_AT_BASE_) && any_base != NULL,
                  "H10K-11: remote SEC_IMAGE map at any base st=0x%lx base=%p", (unsigned long)st, any_base);
            if (any_base) pUnmapView(pi.hProcess, any_base);
            CloseHandle(hSec);
        }
    }

    DWORD ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == STILL_ACTIVE, "child process stayed alive (ec=0x%lx)", (unsigned long)ec);

    SetEvent(hStop);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child exited cleanly");
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "child exit code=%lu", (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hReady);
    CloseHandle(hStop);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--child") == 0)
        return run_child_mode(argv[2]);

    const char *only = (argc >= 3 && strcmp(argv[1], "--only") == 0) ? argv[2] : NULL;
    int do_k1  = !only || strcmp(only, "h10k1") == 0;
    int do_k2  = !only || strcmp(only, "h10k2") == 0;
    int do_k3  = !only || strcmp(only, "h10k3") == 0;
    int do_k4  = !only || strcmp(only, "h10k4") == 0;
    int do_k5  = !only || strcmp(only, "h10k5") == 0;
    int do_k11 = !only || strcmp(only, "h10k11") == 0;

    if (do_k1) test_h10k1_process_aba();
    if (do_k2) test_h10k2_sddl_probes();
    if (do_k3) test_h10k3_trustee_sid_overread();
    if (do_k4) test_h10k4_apiset_nul_probe();
    if (do_k5) test_h10k5_ldr_oop_toctou();
    if (do_k1 || do_k11) test_h10k1_remote_and_h10k11_hbroker(do_k1, do_k11);

    if (g_fails) {
        fprintf(stderr, "TEST_H10_W1E_CORE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H10_W1E_CORE_1440 OK\n");
    return 0;
}

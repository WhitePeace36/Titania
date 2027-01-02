/* Regression test for Bug Hunt 91 P1/P2 H91-AV-06, H91-AV-07 (non-rasapi32), H91-AV-08:
 *   1. H91-AV-06: NtCancelIoFile / NtCancelIoFileEx probe-before-handle & 4-byte IOSB alignment
 *      (STATUS_DATATYPE_MISALIGNMENT / STATUS_ACCESS_VIOLATION / STATUS_GUARD_PAGE_VIOLATION)
 *      + XMM6-15 preservation.
 *   2. H91-AV-07(1): WSAConnectByList single-snapshot iAddressCount/Address/llen/rlen + TOCTOU race.
 *   3. H91-AV-07(2) & H91-AV-08(2): adsldpc LdapTypeCopyConstruct & ADsEnumAttributes/ADsEnumClasses.
 *   4. H91-AV-07(4): SetScrollInfo / GetScrollInfo page-boundary 24-byte SCROLLINFO & bad pointers.
 *   5. H91-AV-07(5): NtListenPort fault-safe conn_req peek (including i386 init_hdr).
 *   6. H91-AV-08(1): kernelbase Pcw* & GetSerializedAtomBytes fault-safe writes & roundtrips.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory");
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CALL(tag, stmt) do { \
    xmm128_t _xs[10]; load_xmm_canary(_xs); \
    stmt; \
    CHECK(check_and_restore_xmm(_xs), "XMM6-15 clobbered in %s", tag); \
} while (0)
#else
#define XMM_CALL(tag, stmt) do { stmt; } while (0)
#endif

typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_;

static const NTSTATUS_ ST_OK             = (NTSTATUS_)0x00000000L;
static const NTSTATUS_ ST_GUARD_PAGE     = (NTSTATUS_)0x80000001L;
static const NTSTATUS_ ST_MISALIGN       = (NTSTATUS_)0x80000002L;
static const NTSTATUS_ ST_AV             = (NTSTATUS_)0xC0000005L;
static const NTSTATUS_ ST_INVALID_HANDLE = (NTSTATUS_)0xC0000008L;
static const NTSTATUS_ ST_BUF_TOO_SMALL  = (NTSTATUS_)0xC0000023L;
static const NTSTATUS_ ST_TYPE_MISMATCH  = (NTSTATUS_)0xC0000024L;
static const NTSTATUS_ ST_NOT_FOUND      = (NTSTATUS_)0xC0000225L;

/* ============================================================================
 * 1. H91-AV-06: NtCancelIoFile / NtCancelIoFileEx probe-before-handle & alignment
 * ============================================================================ */
static void test_cancel_io_probe(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll)");
    typedef NTSTATUS_ (WINAPI *pNtCancelIoFile_t)(HANDLE, IOSB_ *);
    typedef NTSTATUS_ (WINAPI *pNtCancelIoFileEx_t)(HANDLE, IOSB_ *, IOSB_ *);
    pNtCancelIoFile_t pCancel = (pNtCancelIoFile_t)(void *)GetProcAddress(nt, "NtCancelIoFile");
    pNtCancelIoFileEx_t pCancelEx = (pNtCancelIoFileEx_t)(void *)GetProcAddress(nt, "NtCancelIoFileEx");
    CHECK(pCancel != NULL && pCancelEx != NULL, "resolve NtCancelIoFile/Ex");
    if (!pCancel || !pCancelEx) return;

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    BYTE *rw = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *grd = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
    CHECK(ro && rw && grd, "VirtualAlloc for cancel_io");
    if (!ro || !rw || !grd) return;

    HANDLE bad_h = (HANDLE)(uintptr_t)0xdead;
    HANDLE pseudo_h = (HANDLE)(INT_PTR)-1;
    NTSTATUS_ st;

    /* NULL iosb must return STATUS_ACCESS_VIOLATION BEFORE invalid/pseudo handle check */
    XMM_CALL("NtCancelIoFile(bad, NULL)", st = pCancel(bad_h, NULL));
    CHECK(st == ST_AV, "NtCancelIoFile(bad, NULL) = 0x%08lx want AV", (unsigned long)st);
    XMM_CALL("NtCancelIoFile(pseudo, NULL)", st = pCancel(pseudo_h, NULL));
    CHECK(st == ST_AV, "NtCancelIoFile(pseudo, NULL) = 0x%08lx want AV", (unsigned long)st);
    XMM_CALL("NtCancelIoFileEx(bad, NULL, NULL)", st = pCancelEx(bad_h, NULL, NULL));
    CHECK(st == ST_AV, "NtCancelIoFileEx(bad, NULL, NULL) = 0x%08lx want AV", (unsigned long)st);
    XMM_CALL("NtCancelIoFileEx(pseudo, NULL, NULL)", st = pCancelEx(pseudo_h, NULL, NULL));
    CHECK(st == ST_AV, "NtCancelIoFileEx(pseudo, NULL, NULL) = 0x%08lx want AV", (unsigned long)st);

    /* Misaligned iosb (offsets 1, 2, 3 and literal (void*)1) -> STATUS_DATATYPE_MISALIGNMENT BEFORE handle */
    for (int off = 1; off <= 3; off++) {
        XMM_CALL("NtCancelIoFile(bad, misalign)", st = pCancel(bad_h, (IOSB_ *)(rw + off)));
        CHECK(st == ST_MISALIGN, "NtCancelIoFile(bad, rw+%d) = 0x%08lx want MISALIGN", off, (unsigned long)st);
        XMM_CALL("NtCancelIoFileEx(bad, misalign)", st = pCancelEx(bad_h, NULL, (IOSB_ *)(rw + off)));
        CHECK(st == ST_MISALIGN, "NtCancelIoFileEx(bad, rw+%d) = 0x%08lx want MISALIGN", off, (unsigned long)st);
    }
    st = pCancelEx(pseudo_h, NULL, (IOSB_ *)(uintptr_t)1);
    CHECK(st == ST_MISALIGN, "NtCancelIoFileEx(pseudo, 1) = 0x%08lx want MISALIGN", (unsigned long)st);

    /* Read-only iosb -> STATUS_ACCESS_VIOLATION BEFORE handle */
    st = pCancel(bad_h, (IOSB_ *)ro);
    CHECK(st == ST_AV, "NtCancelIoFile(bad, ro) = 0x%08lx want AV", (unsigned long)st);
    st = pCancelEx(bad_h, NULL, (IOSB_ *)ro);
    CHECK(st == ST_AV, "NtCancelIoFileEx(bad, ro) = 0x%08lx want AV", (unsigned long)st);

    /* PAGE_GUARD iosb -> STATUS_GUARD_PAGE_VIOLATION BEFORE handle */
    st = pCancel(bad_h, (IOSB_ *)grd);
    CHECK(st == ST_GUARD_PAGE, "NtCancelIoFile(bad, guard) = 0x%08lx want GUARD", (unsigned long)st);
    DWORD oldp = 0;
    VirtualProtect(grd, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    st = pCancelEx(bad_h, NULL, (IOSB_ *)grd);
    CHECK(st == ST_GUARD_PAGE, "NtCancelIoFileEx(bad, guard) = 0x%08lx want GUARD", (unsigned long)st);

    /* Valid iosb + invalid / non-cancelable handle -> normal handle errors */
    IOSB_ iosb = { { 0x12345678 }, 0xabcdef };
    st = pCancel(bad_h, &iosb);
    CHECK(st == ST_INVALID_HANDLE, "NtCancelIoFile(bad, valid) = 0x%08lx want INVALID_HANDLE", (unsigned long)st);
    st = pCancelEx(bad_h, NULL, &iosb);
    CHECK(st == ST_INVALID_HANDLE, "NtCancelIoFileEx(bad, valid) = 0x%08lx want INVALID_HANDLE", (unsigned long)st);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventA");
    if (ev) {
        st = pCancel(ev, &iosb);
        CHECK(st == ST_TYPE_MISMATCH, "NtCancelIoFile(event) = 0x%08lx want TYPE_MISMATCH", (unsigned long)st);
        st = pCancelEx(ev, NULL, &iosb);
        CHECK(st == ST_TYPE_MISMATCH, "NtCancelIoFileEx(event) = 0x%08lx want TYPE_MISMATCH", (unsigned long)st);
        CloseHandle(ev);
    }

    /* Valid pipe handle -> success / NOT_FOUND */
    HANDLE hr = NULL, hw = NULL;
    if (CreatePipe(&hr, &hw, NULL, 0)) {
        XMM_CALL("NtCancelIoFile(pipe)", st = pCancel(hr, &iosb));
        CHECK(st == ST_OK, "NtCancelIoFile(pipe) = 0x%08lx want OK", (unsigned long)st);
        XMM_CALL("NtCancelIoFileEx(pipe)", st = pCancelEx(hr, NULL, &iosb));
        CHECK(st == ST_NOT_FOUND, "NtCancelIoFileEx(pipe) = 0x%08lx want NOT_FOUND", (unsigned long)st);
        CHECK(iosb.Status == ST_NOT_FOUND, "NtCancelIoFileEx iosb.Status = 0x%08lx", (unsigned long)iosb.Status);
        CloseHandle(hr);
        CloseHandle(hw);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(rw, 0, MEM_RELEASE);
    VirtualFree(grd, 0, MEM_RELEASE);
}

/* ============================================================================
 * 2. H91-AV-07(1): WSAConnectByList single-snapshot & TOCTOU safety
 * ============================================================================ */
typedef struct {
    LPSOCKADDR lpSockaddr;
    INT iSockaddrLength;
} SOCKADDR_ITEM_;
typedef struct {
    INT iAddressCount;
    SOCKADDR_ITEM_ Address[2];
} SOCKADDR_LIST2_;

typedef BOOL (WINAPI *pWSAConnectByList_t)(SOCKET, void *, DWORD *, LPSOCKADDR, DWORD *, LPSOCKADDR, const struct timeval *, LPWSAOVERLAPPED);

typedef struct {
    volatile INT *pcount;
    volatile LONG stop;
} race_arg_t;

static DWORD WINAPI flip_count_thread(LPVOID param)
{
    race_arg_t *a = (race_arg_t *)param;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        *a->pcount = 1;
        *a->pcount = -1;
    }
    return 0;
}

static void test_wsa_connect_by_list(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "WSAStartup failed"); return; }

    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    pWSAConnectByList_t pConnList = (pWSAConnectByList_t)(void *)GetProcAddress(ws2, "WSAConnectByList");
    CHECK(pConnList != NULL, "resolve WSAConnectByList");
    if (!pConnList) { WSACleanup(); return; }

    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv != INVALID_SOCKET, "srv socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind");
    int sal = sizeof(sa);
    CHECK(getsockname(srv, (struct sockaddr *)&sa, &sal) == 0, "getsockname");
    CHECK(listen(srv, 4) == 0, "listen");

    /* Bad list pointers & non-positive count */
    SOCKET c0 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(!pConnList(c0, NULL, NULL, NULL, NULL, NULL, NULL, NULL), "NULL list fails");
    CHECK(WSAGetLastError() == WSAEINVAL, "NULL list err=%d want WSAEINVAL", WSAGetLastError());

    SOCKADDR_LIST2_ bad_cnt;
    memset(&bad_cnt, 0, sizeof(bad_cnt));
    bad_cnt.iAddressCount = 0;
    CHECK(!pConnList(c0, &bad_cnt, NULL, NULL, NULL, NULL, NULL, NULL), "count=0 fails");
    CHECK(WSAGetLastError() == WSAEINVAL, "count=0 err=%d", WSAGetLastError());
    bad_cnt.iAddressCount = -5;
    CHECK(!pConnList(c0, &bad_cnt, NULL, NULL, NULL, NULL, NULL, NULL), "count=-5 fails");
    CHECK(WSAGetLastError() == WSAEINVAL, "count=-5 err=%d", WSAGetLastError());

    /* Truncated list straddling RW/NOACCESS page boundary -> WSAEFAULT */
    BYTE *guard2 = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(guard2 + 4096, 4096, PAGE_NOACCESS, &oldp);
    INT *trunc_list = (INT *)(guard2 + 4096 - sizeof(INT));
    *trunc_list = 4;
    CHECK(!pConnList(c0, trunc_list, NULL, NULL, NULL, NULL, NULL, NULL), "truncated list fails");
    CHECK(WSAGetLastError() == WSAEFAULT, "truncated list err=%d want WSAEFAULT", WSAGetLastError());
    VirtualFree(guard2, 0, MEM_RELEASE);
    closesocket(c0);

    /* Valid connect with llen/laddr and rlen/raddr */
    SOCKET c1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKADDR_LIST2_ list;
    memset(&list, 0, sizeof(list));
    list.iAddressCount = 1;
    list.Address[0].lpSockaddr = (LPSOCKADDR)&sa;
    list.Address[0].iSockaddrLength = sizeof(sa);
    struct sockaddr_in laddr, raddr;
    memset(&laddr, 0xCC, sizeof(laddr));
    memset(&raddr, 0xCC, sizeof(raddr));
    DWORD llen = sizeof(laddr), rlen = sizeof(raddr);
    BOOL ok;
    XMM_CALL("WSAConnectByList", ok = pConnList(c1, &list, &llen, (LPSOCKADDR)&laddr, &rlen, (LPSOCKADDR)&raddr, NULL, NULL));
    CHECK(ok, "WSAConnectByList valid connect failed err=%d", WSAGetLastError());
    if (ok) {
        CHECK(llen == sizeof(laddr) && laddr.sin_family == AF_INET && laddr.sin_port == 0,
              "laddr len=%lu fam=%u port=%u", (unsigned long)llen, laddr.sin_family, laddr.sin_port);
        CHECK(rlen == sizeof(raddr) && raddr.sin_family == AF_INET && raddr.sin_port == sa.sin_port,
              "raddr len=%lu fam=%u port=%u", (unsigned long)rlen, raddr.sin_family, raddr.sin_port);
        SOCKET acc = accept(srv, NULL, NULL);
        if (acc != INVALID_SOCKET) closesocket(acc);
    }
    closesocket(c1);

    /* Valid connect with RO llen/laddr/rlen/raddr -> must not crash */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    SOCKET c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ok = pConnList(c2, &list, (DWORD *)ro, (LPSOCKADDR)ro, (DWORD *)ro, (LPSOCKADDR)ro, NULL, NULL);
    CHECK(ok, "WSAConnectByList with RO out bufs succeeded");
    if (ok) {
        SOCKET acc = accept(srv, NULL, NULL);
        if (acc != INVALID_SOCKET) closesocket(acc);
    }
    closesocket(c2);
    VirtualFree(ro, 0, MEM_RELEASE);

    /* Concurrent TOCTOU flip of iAddressCount between 1 and -1: must NEVER yield WSAEFAULT */
    struct sockaddr_in dead_sa = sa;
    dead_sa.sin_port = htons(1);
    SOCKADDR_LIST2_ race_list;
    memset(&race_list, 0, sizeof(race_list));
    race_list.iAddressCount = 1;
    race_list.Address[0].lpSockaddr = (LPSOCKADDR)&dead_sa;
    race_list.Address[0].iSockaddrLength = sizeof(dead_sa);
    race_arg_t ra = { &race_list.iAddressCount, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_count_thread, &ra, 0, NULL);
    int fault_hits = 0;
    for (int i = 0; i < 64; i++) {
        SOCKET cr = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (cr != INVALID_SOCKET) {
            if (!pConnList(cr, &race_list, NULL, NULL, NULL, NULL, NULL, NULL)) {
                if (WSAGetLastError() == WSAEFAULT) fault_hits++;
            }
            closesocket(cr);
        }
    }
    InterlockedExchange(&ra.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(fault_hits == 0, "TOCTOU iAddressCount race hit WSAEFAULT %d times", fault_hits);

    closesocket(srv);
    WSACleanup();
}

/* ============================================================================
 * 3. H91-AV-07(2) & H91-AV-08(2): adsldpc LdapTypeCopyConstruct & ADsEnum*
 * ============================================================================ */
typedef struct { ULONG bv_len; char *bv_val; } BERVAL_;
typedef union { WCHAR *strVal; BERVAL_ bvVal; } LDAPOBJECT_;
typedef struct { BOOL fIsString; DWORD dwCount; LDAPOBJECT_ *pLdapObjects; } LDAPOBJECTARRAY_;

static void test_adsldpc(void)
{
    HMODULE ads = LoadLibraryA("adsldpc.dll");
    CHECK(ads != NULL, "LoadLibraryA(adsldpc.dll)");
    if (!ads) return;

    typedef HRESULT (WINAPI *pCopy_t)(const LDAPOBJECTARRAY_ *, DWORD, LDAPOBJECTARRAY_ *, DWORD *);
    typedef void    (WINAPI *pFreeObjs_t)(LDAPOBJECTARRAY_ *);
    typedef HRESULT (WINAPI *pEnumAttr_t)(const WCHAR *, const WCHAR *, void *, DWORD, WCHAR **, DWORD, void **, DWORD *, DWORD, void *, void *);
    typedef HRESULT (WINAPI *pEnumCls_t)(WCHAR **, DWORD, void **, DWORD *);
    typedef BOOL    (WINAPI *pFreeMem_t)(void *);
    typedef BOOL    (WINAPI *pFreeStr_t)(WCHAR *);

    pCopy_t     pCopy     = (pCopy_t)(void *)GetProcAddress(ads, "LdapTypeCopyConstruct");
    pFreeObjs_t pFreeObjs = (pFreeObjs_t)(void *)GetProcAddress(ads, "LdapTypeFreeLdapObjects");
    pEnumAttr_t pEnumAttr = (pEnumAttr_t)(void *)GetProcAddress(ads, "ADsEnumAttributes");
    pEnumCls_t  pEnumCls  = (pEnumCls_t)(void *)GetProcAddress(ads, "ADsEnumClasses");
    pFreeMem_t  pFreeMem  = (pFreeMem_t)(void *)GetProcAddress(ads, "FreeADsMem");
    pFreeStr_t  pFreeStr  = (pFreeStr_t)(void *)GetProcAddress(ads, "FreeADsStr");
    CHECK(pCopy && pFreeObjs && pEnumAttr && pEnumCls && pFreeMem && pFreeStr, "resolve adsldpc exports");
    if (!pCopy || !pFreeObjs || !pEnumAttr || !pEnumCls || !pFreeMem || !pFreeStr) { FreeLibrary(ads); return; }

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    LDAPOBJECTARRAY_ dst;
    memset(&dst, 0, sizeof(dst));
    DWORD status = 0xDEADBEEF;

    /* Bad pointers */
    CHECK(pCopy(NULL, 0, &dst, &status) == E_POINTER, "LdapTypeCopyConstruct NULL src");
    CHECK(pCopy(&dst, 0, NULL, &status) == E_POINTER, "LdapTypeCopyConstruct NULL dst");
    CHECK(pCopy(&dst, 0, (LDAPOBJECTARRAY_ *)ro, &status) == E_POINTER, "LdapTypeCopyConstruct RO dst");

    /* String array copy */
    WCHAR s0[] = L"cn=Alice";
    WCHAR s1[] = L"ou=Users";
    LDAPOBJECT_ items[2];
    items[0].strVal = s0;
    items[1].strVal = s1;
    LDAPOBJECTARRAY_ src = { TRUE, 2, items };
    HRESULT hr = pCopy(&src, 1, &dst, &status);
    CHECK(hr == S_OK && status == 2 && dst.dwCount == 2 && dst.fIsString && dst.pLdapObjects != NULL,
          "LdapTypeCopyConstruct str hr=0x%08lx status=%lu", (unsigned long)hr, (unsigned long)status);
    if (hr == S_OK && dst.pLdapObjects) {
        CHECK(wcscmp(dst.pLdapObjects[0].strVal, s0) == 0 && wcscmp(dst.pLdapObjects[1].strVal, s1) == 0,
              "LdapTypeCopyConstruct copied string mismatch");
        pFreeObjs(&dst);
    }

    /* Binary array copy */
    char bin0[4] = { 1, 2, 3, 4 };
    LDAPOBJECT_ bitem;
    bitem.bvVal.bv_len = 4;
    bitem.bvVal.bv_val = bin0;
    LDAPOBJECTARRAY_ bsrc = { FALSE, 1, &bitem };
    status = 0;
    hr = pCopy(&bsrc, 8, &dst, &status);
    CHECK(hr == S_OK && status == 1 && dst.dwCount == 1 && !dst.fIsString && dst.pLdapObjects != NULL,
          "LdapTypeCopyConstruct bin hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && dst.pLdapObjects) {
        CHECK(dst.pLdapObjects[0].bvVal.bv_len == 4 && memcmp(dst.pLdapObjects[0].bvVal.bv_val, bin0, 4) == 0,
              "LdapTypeCopyConstruct copied bin mismatch");
        pFreeObjs(&dst);
    }

    /* Empty source + RO pdwStatus -> S_OK, no crash */
    LDAPOBJECTARRAY_ esrc = { TRUE, 0, NULL };
    CHECK(pCopy(&esrc, 1, &dst, (DWORD *)ro) == S_OK, "LdapTypeCopyConstruct empty + RO pdwStatus");

    /* ADsEnumAttributes & ADsEnumClasses bad pointers */
    void *defs = NULL;
    DWORD nret = 0;
    CHECK(pEnumAttr(L"localhost", NULL, NULL, 389, NULL, 0, NULL, &nret, 0, NULL, NULL) == E_POINTER, "ADsEnumAttr NULL pp");
    CHECK(pEnumAttr(L"localhost", NULL, NULL, 389, NULL, 0, (void **)ro, &nret, 0, NULL, NULL) == E_POINTER, "ADsEnumAttr RO pp");
    CHECK(pEnumAttr(L"localhost", NULL, NULL, 389, NULL, 0, &defs, (DWORD *)ro, 0, NULL, NULL) == E_POINTER, "ADsEnumAttr RO cnt");
    CHECK(pEnumCls(NULL, 0, NULL, &nret) == E_POINTER, "ADsEnumCls NULL pp");
    CHECK(pEnumCls(NULL, 0, (void **)ro, &nret) == E_POINTER, "ADsEnumCls RO pp");
    CHECK(pEnumCls(NULL, 0, &defs, (DWORD *)ro) == E_POINTER, "ADsEnumCls RO cnt");

    /* Valid ADsEnumAttributes & ADsEnumClasses */
    hr = pEnumAttr(L"localhost", NULL, NULL, 389, NULL, 0, &defs, &nret, 0, NULL, NULL);
    CHECK(hr == S_OK && defs != NULL, "ADsEnumAttributes hr=0x%08lx nret=%lu", (unsigned long)hr, (unsigned long)nret);
    if (hr == S_OK && defs) {
        WCHAR **arr = (WCHAR **)defs;
        for (DWORD i = 0; i < nret; i++) {
            CHECK(arr[i] != NULL, "ADsEnumAttributes entry %lu non-NULL", (unsigned long)i);
            pFreeStr(arr[i]);
        }
        CHECK(arr[nret] == NULL, "ADsEnumAttributes NULL terminator");
        pFreeMem(defs);
    }

    defs = NULL; nret = 0;
    hr = pEnumCls(NULL, 0, &defs, &nret);
    CHECK(hr == S_OK && defs != NULL, "ADsEnumClasses hr=0x%08lx nret=%lu", (unsigned long)hr, (unsigned long)nret);
    if (hr == S_OK && defs) {
        WCHAR **arr = (WCHAR **)defs;
        for (DWORD i = 0; i < nret; i++) {
            CHECK(arr[i] != NULL, "ADsEnumClasses entry %lu non-NULL", (unsigned long)i);
            pFreeStr(arr[i]);
        }
        CHECK(arr[nret] == NULL, "ADsEnumClasses NULL terminator");
        pFreeMem(defs);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    FreeLibrary(ads);
}

/* ============================================================================
 * 4. H91-AV-07(4): SetScrollInfo / GetScrollInfo boundary & fault safety
 * ============================================================================ */
static void test_scrollbar_info(void)
{
    HWND hwnd = CreateWindowExA(0, "STATIC", "h91_sb", WS_OVERLAPPEDWINDOW | WS_VSCROLL,
                                0, 0, 200, 200, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExA for scrollbar");
    if (!hwnd) return;

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);

    /* Unmapped SCROLLINFO* -> safe failure, ERROR_NOACCESS */
    SetLastError(0);
    CHECK(SetScrollInfo(hwnd, SB_VERT, (const SCROLLINFO *)(pages + 4096), FALSE) == 0, "SetScrollInfo unmapped");
    CHECK(GetLastError() == ERROR_NOACCESS, "SetScrollInfo unmapped le=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!GetScrollInfo(hwnd, SB_VERT, (SCROLLINFO *)(pages + 4096)), "GetScrollInfo unmapped");
    CHECK(GetLastError() == ERROR_NOACCESS, "GetScrollInfo unmapped le=%lu", (unsigned long)GetLastError());

    /* 24-byte SCROLLINFO (without nTrackPos) flush against PAGE_NOACCESS */
    SCROLLINFO *si24 = (SCROLLINFO *)(pages + 4096 - (sizeof(SCROLLINFO) - sizeof(int)));
    si24->cbSize = sizeof(SCROLLINFO) - sizeof(int);
    si24->fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
    si24->nMin = 0;
    si24->nMax = 200;
    si24->nPage = 20;
    si24->nPos = 42;
    int pos = SetScrollInfo(hwnd, SB_VERT, si24, FALSE);
    CHECK(pos == 42, "SetScrollInfo 24-byte boundary pos=%d want 42", pos);

    SCROLLINFO got;
    memset(&got, 0, sizeof(got));
    got.cbSize = sizeof(got);
    got.fMask = SIF_ALL;
    CHECK(GetScrollInfo(hwnd, SB_VERT, &got), "GetScrollInfo roundtrip");
    CHECK(got.nMin == 0 && got.nMax == 200 && got.nPage == 20 && got.nPos == 42,
          "GetScrollInfo mismatch min=%d max=%d page=%u pos=%d", got.nMin, got.nMax, got.nPage, got.nPos);

    /* RO SCROLLINFO* in GetScrollInfo -> FALSE, ERROR_NOACCESS */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    SCROLLINFO *siro = (SCROLLINFO *)ro;
    siro->cbSize = sizeof(SCROLLINFO);
    siro->fMask = SIF_ALL;
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    SetLastError(0);
    CHECK(!GetScrollInfo(hwnd, SB_VERT, siro), "GetScrollInfo RO fails");
    CHECK(GetLastError() == ERROR_NOACCESS, "GetScrollInfo RO le=%lu", (unsigned long)GetLastError());

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(pages, 0, MEM_RELEASE);
    DestroyWindow(hwnd);
}

/* ============================================================================
 * 5. H91-AV-07(5): NtListenPort conn_req fault-safe peek
 * ============================================================================ */
static void test_nt_listen_port(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *pNtListenPort_t)(HANDLE, void *);
    pNtListenPort_t pListen = (pNtListenPort_t)(void *)GetProcAddress(nt, "NtListenPort");
    CHECK(pListen != NULL, "resolve NtListenPort");
    if (!pListen) return;

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    NTSTATUS_ st = pListen((HANDLE)(uintptr_t)0xdead, NULL);
    CHECK(st == ST_AV, "NtListenPort(bad, NULL) = 0x%08lx want AV", (unsigned long)st);
    st = pListen((HANDLE)(uintptr_t)0xdead, ro);
    CHECK(st == ST_AV, "NtListenPort(bad, RO) = 0x%08lx want AV", (unsigned long)st);

    BYTE msg[64];
    memset(msg, 0, sizeof(msg));
    st = pListen((HANDLE)(uintptr_t)0xdead, msg);
    CHECK(st == ST_INVALID_HANDLE, "NtListenPort(bad, valid) = 0x%08lx want INVALID_HANDLE", (unsigned long)st);

    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ============================================================================
 * 6. H91-AV-08(1): kernelbase Pcw* & GetSerializedAtomBytes
 * ============================================================================ */
static void test_kernelbase_pcw_atom(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "get kernelbase.dll");
    if (!kb) return;

    typedef NTSTATUS_ (WINAPI *pPcwCreateQuery_t)(HANDLE *, void *);
    typedef NTSTATUS_ (WINAPI *pPcwCollectData_t)(HANDLE, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *pPcwRegCS_t)(HANDLE *, const USTR_ *, const void *);
    typedef NTSTATUS_ (WINAPI *pPcwEnumInst_t)(const USTR_ *, const USTR_ *, const USTR_ *, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *pPcwCreateNotif_t)(HANDLE *, const USTR_ *);
    typedef NTSTATUS_ (WINAPI *pPcwSendNotif_t)(HANDLE, ULONG, const void *, ULONG, void *, ULONG, ULONG *, void *);
    typedef NTSTATUS_ (WINAPI *pPcwSendStateless_t)(const USTR_ *, ULONG, const void *, ULONG, void *, ULONG, ULONG *, void *);
    typedef NTSTATUS_ (WINAPI *pPcwReadNotif_t)(HANDLE, void *, ULONG, ULONG *);
    typedef BOOL      (WINAPI *pGetSerAtom_t)(WORD, void *, DWORD *);

    pPcwCreateQuery_t   pCreateQ   = (pPcwCreateQuery_t)(void *)GetProcAddress(kb, "PcwCreateQuery");
    pPcwCollectData_t   pCollect   = (pPcwCollectData_t)(void *)GetProcAddress(kb, "PcwCollectData");
    pPcwRegCS_t         pRegCS     = (pPcwRegCS_t)(void *)GetProcAddress(kb, "PcwRegisterCounterSet");
    pPcwEnumInst_t      pEnumInst  = (pPcwEnumInst_t)(void *)GetProcAddress(kb, "PcwEnumerateInstances");
    pPcwCreateNotif_t   pCreateN   = (pPcwCreateNotif_t)(void *)GetProcAddress(kb, "PcwCreateNotifier");
    pPcwSendNotif_t     pSendN     = (pPcwSendNotif_t)(void *)GetProcAddress(kb, "PcwSendNotification");
    pPcwSendStateless_t pSendSL    = (pPcwSendStateless_t)(void *)GetProcAddress(kb, "PcwSendStatelessNotification");
    pPcwReadNotif_t     pReadN     = (pPcwReadNotif_t)(void *)GetProcAddress(kb, "PcwReadNotificationData");
    pGetSerAtom_t       pGetAtom   = (pGetSerAtom_t)(void *)GetProcAddress(kb, "GetSerializedAtomBytes");

    CHECK(pCreateQ && pCollect && pRegCS && pEnumInst && pCreateN && pSendN && pSendSL && pReadN && pGetAtom,
          "resolve kernelbase Pcw*/GetSerializedAtomBytes");
    if (!pCreateQ || !pCollect || !pRegCS || !pEnumInst || !pCreateN || !pSendN || !pSendSL || !pReadN || !pGetAtom) return;

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);

    /* PcwCollectData */
    HANDLE hq = NULL;
    NTSTATUS_ st = pCreateQ(&hq, NULL);
    CHECK(st == ST_OK && hq != NULL, "PcwCreateQuery st=0x%08lx", (unsigned long)st);
    if (hq) {
        ULONG br = 0;
        BYTE buf[64];
        CHECK(pCollect(hq, buf, sizeof(buf), (ULONG *)ro) == ST_AV, "PcwCollectData RO bytes_returned");
        CHECK(pCollect(hq, ro, 16, &br) == ST_AV, "PcwCollectData RO buffer");
        CHECK(pCollect(hq, NULL, 0, &br) == ST_BUF_TOO_SMALL && br == sizeof(ULONG),
              "PcwCollectData size query br=%lu", (unsigned long)br);
        br = 0;
        memset(buf, 0xAA, sizeof(buf));
        st = pCollect(hq, buf, sizeof(buf), &br);
        CHECK(st == ST_OK && br == sizeof(ULONG) && *(ULONG *)buf == 0, "PcwCollectData valid");
        CloseHandle(hq);
    }

    /* PcwRegisterCounterSet + PcwEnumerateInstances + PcwSendStatelessNotification */
    WCHAR cs_buf[] = L"H91TestCounterSet";
    USTR_ cs = { (USHORT)(wcslen(cs_buf) * sizeof(WCHAR)), (USHORT)((wcslen(cs_buf) + 1) * sizeof(WCHAR)), cs_buf };
    HANDLE hcs = NULL;
    st = pRegCS(&hcs, &cs, NULL);
    CHECK(st == ST_OK && hcs != NULL, "PcwRegisterCounterSet st=0x%08lx", (unsigned long)st);
    if (hcs) {
        ULONG br = 0, out_u = 0xDEADBEEF;
        CHECK(pEnumInst(NULL, &cs, NULL, &out_u, sizeof(out_u), (ULONG *)ro) == ST_AV, "PcwEnumInst RO br");
        CHECK(pEnumInst(NULL, &cs, NULL, ro, sizeof(out_u), &br) == ST_AV, "PcwEnumInst RO buf");
        CHECK(pEnumInst(NULL, &cs, NULL, &out_u, sizeof(out_u), &br) == ST_OK && br == sizeof(ULONG) && out_u == 0,
              "PcwEnumInst valid");
        CHECK(pSendSL(&cs, 1, NULL, 0, NULL, 0, (ULONG *)ro, NULL) == ST_AV, "PcwSendStateless RO br");
        br = 99;
        CHECK(pSendSL(&cs, 1, NULL, 0, NULL, 0, &br, NULL) == ST_OK && br == 0, "PcwSendStateless valid");
        CloseHandle(hcs);
    }

    /* PcwCreateNotifier + PcwSendNotification + PcwReadNotificationData */
    HANDLE hn = NULL;
    st = pCreateN(&hn, NULL);
    CHECK(st == ST_OK && hn != NULL, "PcwCreateNotifier st=0x%08lx", (unsigned long)st);
    if (hn) {
        const char payload[] = "H91Payload";
        ULONG br = 77;
        CHECK(pSendN(hn, 42, payload, (ULONG)sizeof(payload), NULL, 0, (ULONG *)ro, NULL) == ST_AV,
              "PcwSendNotification RO br");
        st = pSendN(hn, 42, payload, (ULONG)sizeof(payload), NULL, 0, &br, NULL);
        CHECK(st == ST_OK && br == 0, "PcwSendNotification valid st=0x%08lx br=%lu", (unsigned long)st, (unsigned long)br);

        BYTE rbuf[64];
        CHECK(pReadN(hn, rbuf, sizeof(rbuf), (ULONG *)ro) == ST_AV, "PcwReadNotificationData RO br");
        CHECK(pReadN(hn, ro, sizeof(rbuf), &br) == ST_AV, "PcwReadNotificationData RO buf");
        st = pReadN(hn, NULL, 0, &br);
        CHECK(st == ST_BUF_TOO_SMALL && br == sizeof(ULONG) + sizeof(payload),
              "PcwReadNotificationData size query st=0x%08lx br=%lu", (unsigned long)st, (unsigned long)br);
        memset(rbuf, 0, sizeof(rbuf));
        br = 0;
        st = pReadN(hn, rbuf, sizeof(rbuf), &br);
        CHECK(st == ST_OK && br == sizeof(ULONG) + sizeof(payload) &&
              *(ULONG *)rbuf == 42 && memcmp(rbuf + sizeof(ULONG), payload, sizeof(payload)) == 0,
              "PcwReadNotificationData valid st=0x%08lx br=%lu id=%lu",
              (unsigned long)st, (unsigned long)br, (unsigned long)*(ULONG *)rbuf);
        CloseHandle(hn);
    }

    /* GetSerializedAtomBytes */
    ATOM at = AddAtomW(L"H91AtomName");
    CHECK(at != 0, "AddAtomW");
    if (at) {
        DWORD sz = 0;
        SetLastError(0);
        CHECK(!pGetAtom(at, NULL, (DWORD *)ro) && GetLastError() == ERROR_NOACCESS,
              "GetSerializedAtomBytes RO p_size le=%lu", (unsigned long)GetLastError());

        sz = 0;
        SetLastError(0);
        CHECK(!pGetAtom(at, NULL, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
              sz == (DWORD)((wcslen(L"H91AtomName") + 1) * sizeof(WCHAR)),
              "GetSerializedAtomBytes size query sz=%lu le=%lu", (unsigned long)sz, (unsigned long)GetLastError());

        DWORD cap = sz;
        SetLastError(0);
        CHECK(!pGetAtom(at, ro, &cap) && GetLastError() == ERROR_NOACCESS,
              "GetSerializedAtomBytes RO buf le=%lu", (unsigned long)GetLastError());

        WCHAR abuf[64];
        memset(abuf, 0, sizeof(abuf));
        cap = sizeof(abuf);
        CHECK(pGetAtom(at, abuf, &cap) && cap == sz && wcscmp(abuf, L"H91AtomName") == 0,
              "GetSerializedAtomBytes valid cap=%lu", (unsigned long)cap);
        DeleteAtom(at);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
}

int main(void)
{
    test_cancel_io_probe();
    test_wsa_connect_by_list();
    test_adsldpc();
    test_scrollbar_info();
    test_nt_listen_port();
    test_kernelbase_pcw_atom();

    if (g_fail) {
        fprintf(stderr, "TEST_H91_P1_AV67_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H91_P1_AV67_1440 OK\n");
    return 0;
}

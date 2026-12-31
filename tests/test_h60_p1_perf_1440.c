/* Hunt 60 P1/P2 -O3 codegen & performance regression test (H60-PRF-01..05 + sib-o3-clones):
 *  - H60-PRF-01 & 05: VirtualAlloc small fast path + VirtualQuery (cold, TLS cache hit, WRITECOPY)
 *  - H60-PRF-02: SEH pass-through (qsort) + WH_CALLWNDPROC hooked SendMessageW/A (KernelCallback)
 *  - H60-PRF-03: d3d10 invalid singleton & state block ABI
 *  - H60-PRF-04: MfLock multi-threaded contention stress (IMFAttributes SetUINT32/GetUINT32)
 *  - H60-PRF-05: ws2_32 getsockname/getpeername fast paths (TCP/UDP, unbound WSAEINVAL, short WSAEFAULT)
 *  - Siblings (Cat 1/2/3): Rtl*HashTable, RtlCopyContext, RtlOemToUnicodeN/RtlUnicodeToOemN,
 *      RtlFindLongestRunSet/Clear, RtlInitMemoryStream, GetStartupInfoA, GetMonitorInfoA,
 *      LCMapStringA, sscanf/swscanf/vsscanf, mbstowcs, strcoll/wcscoll/_wcslwr/_wcsupr,
 *      CharToOem/OemToChar, CoGetApartmentType, ImageList_Draw/DrawIndirect, BCrypt, KTM, WinBio.
 *  - Verifies Win64 callee-saved XMM6-15 register preservation across hot API calls on x86_64.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <commctrl.h>
#include <objbase.h>
#include <bcrypt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_val;
static void xmm_seed_check_begin(xmm_val out[10])
{
    for (int i = 0; i < 10; i++) {
        out[i].lo = 0x1122334455667700ULL + (uint64_t)i * 0x0101010101010101ULL;
        out[i].hi = 0xAABBCCDDEEFF0011ULL ^ ((uint64_t)(i + 1) * 0x0F0E0D0C0B0A0908ULL);
    }
    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n"
        "movdqu 0x10(%0), %%xmm7\n"
        "movdqu 0x20(%0), %%xmm8\n"
        "movdqu 0x30(%0), %%xmm9\n"
        "movdqu 0x40(%0), %%xmm10\n"
        "movdqu 0x50(%0), %%xmm11\n"
        "movdqu 0x60(%0), %%xmm12\n"
        "movdqu 0x70(%0), %%xmm13\n"
        "movdqu 0x80(%0), %%xmm14\n"
        "movdqu 0x90(%0), %%xmm15\n"
        :: "r"(out) : "memory");
}
static int xmm_seed_check_end(const xmm_val expect[10])
{
    xmm_val got[10];
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n"
        "movdqu %%xmm7,  0x10(%0)\n"
        "movdqu %%xmm8,  0x20(%0)\n"
        "movdqu %%xmm9,  0x30(%0)\n"
        "movdqu %%xmm10, 0x40(%0)\n"
        "movdqu %%xmm11, 0x50(%0)\n"
        "movdqu %%xmm12, 0x60(%0)\n"
        "movdqu %%xmm13, 0x70(%0)\n"
        "movdqu %%xmm14, 0x80(%0)\n"
        "movdqu %%xmm15, 0x90(%0)\n"
        :: "r"(got) : "memory");
    return memcmp(expect, got, sizeof(got)) == 0;
}
static xmm_val g_xmm_exp[10];
#define XMM_GUARD_BEGIN() xmm_seed_check_begin(g_xmm_exp)
#define XMM_GUARD_END(tag) CHECK(xmm_seed_check_end(g_xmm_exp), "XMM6-15 clobbered in " tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

/* ---- 1. H60-PRF-01 & 05: VirtualAlloc small fast path + VirtualQuery ---- */
static void test_vm_fast(void)
{
    SIZE_T sizes[3] = { 4096, 16384, 65536 };
    for (int i = 0; i < 3; i++) {
        XMM_GUARD_BEGIN();
        void *p = VirtualAlloc(NULL, sizes[i], MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        XMM_GUARD_END("VirtualAlloc");
        CHECK(p != NULL, "VirtualAlloc small");
        if (!p) continue;
        ((volatile uint32_t *)p)[0] = 0xCAFEBABEu;
        MEMORY_BASIC_INFORMATION mbi;
        for (int q = 0; q < 4; q++) {
            memset(&mbi, 0, sizeof(mbi));
            XMM_GUARD_BEGIN();
            SIZE_T r = VirtualQuery(p, &mbi, sizeof(mbi));
            XMM_GUARD_END("VirtualQuery");
            CHECK(r == sizeof(mbi), "VirtualQuery size");
            CHECK(mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE, "VirtualQuery prot/state");
            CHECK(mbi.BaseAddress == p && mbi.RegionSize >= sizes[i], "VirtualQuery range");
        }
        CHECK(VirtualFree(p, 0, MEM_RELEASE), "VirtualFree");
    }

    /* Mapped FILE_MAP_COPY -> PAGE_WRITECOPY COW candidate query */
    HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8192, NULL);
    CHECK(hm != NULL, "CreateFileMappingW");
    if (hm) {
        void *v = MapViewOfFile(hm, FILE_MAP_COPY, 0, 0, 8192);
        CHECK(v != NULL, "MapViewOfFile(FILE_MAP_COPY)");
        if (v) {
            MEMORY_BASIC_INFORMATION mbi = {0};
            XMM_GUARD_BEGIN();
            SIZE_T r = VirtualQuery(v, &mbi, sizeof(mbi));
            XMM_GUARD_END("VirtualQuery(WRITECOPY)");
            CHECK(r == sizeof(mbi) && mbi.Protect == PAGE_WRITECOPY, "VirtualQuery WRITECOPY");
            *(volatile uint32_t *)v = 0x12345678u;
            memset(&mbi, 0, sizeof(mbi));
            r = VirtualQuery(v, &mbi, sizeof(mbi));
            CHECK(r == sizeof(mbi) && mbi.Protect == PAGE_READWRITE, "VirtualQuery post-COW RW");
            CHECK(UnmapViewOfFile(v), "UnmapViewOfFile");
        }
        CloseHandle(hm);
    }
}

/* ---- 2. H60-PRF-02: SEH pass-through + WH_CALLWNDPROC hooked SendMessage ---- */
static volatile int g_hook_calls = 0;
static volatile int g_wnd_calls = 0;
static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 42) {
        g_wnd_calls++;
        return (LRESULT)(w + l + 7);
    }
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK test_cwp_hook(int code, WPARAM w, LPARAM l)
{
    if (code == HC_ACTION && l) {
        const CWPSTRUCT *cs = (const CWPSTRUCT *)l;
        if (cs->message == WM_USER + 42) g_hook_calls++;
    }
    return CallNextHookEx(NULL, code, w, l);
}
static int __cdecl qsort_cmp(const void *a, const void *b)
{
    int va = *(const int *)a, vb = *(const int *)b;
    return (va > vb) - (va < vb);
}
static void test_seh_and_hooks(void)
{
    int arr[8] = { 7, 2, 9, 1, 5, 3, 8, 4 };
    XMM_GUARD_BEGIN();
    qsort(arr, 8, sizeof(arr[0]), qsort_cmp);
    XMM_GUARD_END("qsort SEH_PASS");
    for (int i = 1; i < 8; i++) CHECK(arr[i - 1] <= arr[i], "qsort sorted");

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H60PerfHookWnd";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"t", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");
    HHOOK hk = SetWindowsHookExW(WH_CALLWNDPROC, test_cwp_hook, NULL, GetCurrentThreadId());
    CHECK(hk != NULL, "SetWindowsHookExW(WH_CALLWNDPROC)");
    if (hwnd && hk) {
        g_hook_calls = 0;
        g_wnd_calls = 0;
        for (int i = 0; i < 16; i++) {
            XMM_GUARD_BEGIN();
            LRESULT r1 = SendMessageW(hwnd, WM_USER + 42, (WPARAM)i, 10);
            LRESULT r2 = SendMessageA(hwnd, WM_USER + 42, (WPARAM)i, 20);
            XMM_GUARD_END("SendMessageW/A hooked");
            CHECK(r1 == (LRESULT)(i + 17), "SendMessageW hooked result");
            CHECK(r2 == (LRESULT)(i + 27), "SendMessageA hooked result");
        }
        CHECK(g_hook_calls == 32 && g_wnd_calls == 32, "WH_CALLWNDPROC hook & wndproc counts");
        CHECK(UnhookWindowsHookEx(hk), "UnhookWindowsHookEx");
    }
    if (hwnd) DestroyWindow(hwnd);
}

/* ---- 3. H60-PRF-04: MfLock multi-threaded contention via IMFAttributes ---- */
typedef struct IMFAttributes_v {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    void   *pad[4];
    HRESULT (STDMETHODCALLTYPE *GetUINT32)(void *, REFGUID, UINT32 *);
    void   *pad2[13];
    HRESULT (STDMETHODCALLTYPE *SetUINT32)(void *, REFGUID, UINT32);
} IMFAttributes_v;
typedef struct { const IMFAttributes_v *vtbl; } IMFAttributes_min;
typedef HRESULT (WINAPI *fn_MFCreateAttributes)(void **, UINT32);
static const GUID kMfKey0 = { 0x60606060, 0x1440, 0x4000, { 1, 2, 3, 4, 5, 6, 7, 8 } };

typedef struct {
    IMFAttributes_min *attr;
    uint32_t tid;
    int fails;
} mf_ctx;

static DWORD WINAPI mf_worker(LPVOID p)
{
    mf_ctx *c = (mf_ctx *)p;
    for (uint32_t i = 0; i < 400; i++) {
        GUID k = kMfKey0;
        k.Data1 ^= c->tid;
        UINT32 val = (c->tid << 16) | i;
        if (FAILED(c->attr->vtbl->SetUINT32(c->attr, &k, val))) { c->fails++; break; }
        UINT32 got = 0;
        if (FAILED(c->attr->vtbl->GetUINT32(c->attr, &k, &got)) || got != val) { c->fails++; break; }
    }
    return 0;
}

static void test_mflock_contention(void)
{
    HMODULE mf = LoadLibraryW(L"mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary(mfplat.dll)");
    if (!mf) return;
    fn_MFCreateAttributes pCreate = (fn_MFCreateAttributes)GetProcAddress(mf, "MFCreateAttributes");
    CHECK(pCreate != NULL, "GetProcAddress(MFCreateAttributes)");
    if (!pCreate) return;
    void *raw = NULL;
    CHECK(SUCCEEDED(pCreate(&raw, 8)) && raw != NULL, "MFCreateAttributes");
    if (!raw) return;
    IMFAttributes_min *attr = (IMFAttributes_min *)raw;
    enum { NTH = 4 };
    HANDLE th[NTH];
    mf_ctx ctx[NTH];
    for (int i = 0; i < NTH; i++) {
        ctx[i].attr = attr;
        ctx[i].tid = (uint32_t)(i + 1);
        ctx[i].fails = 0;
        th[i] = CreateThread(NULL, 0, mf_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread(mf_worker)");
    }
    for (int i = 0; i < NTH; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0, "mf_worker join (no lost wakeup)");
            CloseHandle(th[i]);
            CHECK(ctx[i].fails == 0, "mf_worker Set/GetUINT32 parity");
        }
    }
    attr->vtbl->Release(attr);
}

/* ---- 4. H60-PRF-05: ws2_32 getsockname & getpeername ---- */
static void test_ws2_socknames(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(udp != INVALID_SOCKET, "socket(UDP)");
    struct sockaddr_in sa;
    int slen = (int)sizeof(sa);
    /* Unbound UDP getsockname -> WSAEINVAL */
    CHECK(getsockname(udp, (struct sockaddr *)&sa, &slen) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "unbound UDP getsockname WSAEINVAL");
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(udp, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind(UDP)");
    struct sockaddr_in out;
    int olen = (int)sizeof(out);
    XMM_GUARD_BEGIN();
    int gr = getsockname(udp, (struct sockaddr *)&out, &olen);
    XMM_GUARD_END("getsockname(UDP)");
    CHECK(gr == 0 && olen == (int)sizeof(out) && out.sin_family == AF_INET && out.sin_port != 0, "getsockname(UDP)");
    /* Too-small buffer -> WSAEFAULT */
    int small_len = 4;
    CHECK(getsockname(udp, (struct sockaddr *)&out, &small_len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "getsockname short WSAEFAULT");
    closesocket(udp);

    /* TCP loopback getsockname + getpeername */
    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv != INVALID_SOCKET && cli != INVALID_SOCKET, "socket(TCP)");
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(srv, 1) == 0, "bind/listen(TCP)");
    slen = (int)sizeof(sa);
    CHECK(getsockname(srv, (struct sockaddr *)&sa, &slen) == 0 && sa.sin_port != 0, "getsockname(srv)");
    CHECK(connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect(cli)");
    SOCKET acc = accept(srv, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "accept(srv)");
    struct sockaddr_in peer = {0}, loc = {0};
    int plen = (int)sizeof(peer), llen = (int)sizeof(loc);
    XMM_GUARD_BEGIN();
    int pr = getpeername(cli, (struct sockaddr *)&peer, &plen);
    int lr = getsockname(cli, (struct sockaddr *)&loc, &llen);
    XMM_GUARD_END("getpeername+getsockname(TCP)");
    CHECK(pr == 0 && plen == (int)sizeof(peer) && peer.sin_port == sa.sin_port, "getpeername(cli)");
    CHECK(lr == 0 && llen == (int)sizeof(loc) && loc.sin_port != 0, "getsockname(cli)");
    closesocket(acc);
    closesocket(cli);
    closesocket(srv);
    WSACleanup();
}

/* ---- 5. Cat 1/2/3 sibling APIs ---- */
typedef struct {
    LIST_ENTRY Linkage;
    ULONG_PTR Signature;
} MY_HT_ENTRY;
typedef struct {
    LIST_ENTRY *ChainHead;
    LIST_ENTRY *PrevLinkage;
    ULONG_PTR Signature;
} MY_HT_CTX;
typedef BOOLEAN (NTAPI *fn_RtlCreateHashTable)(void **, ULONG, ULONG);
typedef void    (NTAPI *fn_RtlDeleteHashTable)(void *);
typedef BOOLEAN (NTAPI *fn_RtlInsertEntryHashTable)(void *, MY_HT_ENTRY *, ULONG_PTR, MY_HT_CTX *);
typedef MY_HT_ENTRY *(NTAPI *fn_RtlLookupEntryHashTable)(void *, ULONG_PTR, MY_HT_CTX *);
typedef MY_HT_ENTRY *(NTAPI *fn_RtlGetNextEntryHashTable)(void *, MY_HT_CTX *);
typedef BOOLEAN (NTAPI *fn_RtlRemoveEntryHashTable)(void *, MY_HT_ENTRY *, MY_HT_CTX *);
typedef NTSTATUS (NTAPI *fn_RtlCopyContext)(CONTEXT *, DWORD, CONTEXT *);
typedef NTSTATUS (NTAPI *fn_RtlOemToUnicodeN)(WCHAR *, DWORD, DWORD *, const char *, DWORD);
typedef NTSTATUS (NTAPI *fn_RtlUnicodeToOemN)(char *, DWORD, DWORD *, const WCHAR *, DWORD);
typedef struct { ULONG SizeOfBitMap; ULONG *Buffer; } MY_RTL_BITMAP;
typedef ULONG (NTAPI *fn_RtlFindLongestRunSet)(const MY_RTL_BITMAP *, ULONG *);
typedef ULONG (NTAPI *fn_RtlFindLongestRunClear)(const MY_RTL_BITMAP *, ULONG *);
typedef void (NTAPI *fn_RtlInitMemoryStream)(void *);
typedef NTSTATUS (NTAPI *fn_NtThawTransactions)(void);
typedef HRESULT (WINAPI *fn_WinBioAcquireFocus)(void);
typedef HRESULT (WINAPI *fn_WinBioReleaseFocus)(void);
typedef int (__cdecl *fn_vsscanf_t)(const char *, const char *, va_list);

static int call_vsscanf_wrap(fn_vsscanf_t fn, const char *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(s, fmt, ap);
    va_end(ap);
    return r;
}

static void test_siblings(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleW(ntdll)");

    /* SIB-REG-01: RtlLookupEntryHashTable & RtlGetNextEntryHashTable */
    fn_RtlCreateHashTable pCreateHT = (fn_RtlCreateHashTable)GetProcAddress(ntdll, "RtlCreateHashTable");
    fn_RtlDeleteHashTable pDeleteHT = (fn_RtlDeleteHashTable)GetProcAddress(ntdll, "RtlDeleteHashTable");
    fn_RtlInsertEntryHashTable pInsHT = (fn_RtlInsertEntryHashTable)GetProcAddress(ntdll, "RtlInsertEntryHashTable");
    fn_RtlLookupEntryHashTable pLkpHT = (fn_RtlLookupEntryHashTable)GetProcAddress(ntdll, "RtlLookupEntryHashTable");
    fn_RtlGetNextEntryHashTable pNxtHT = (fn_RtlGetNextEntryHashTable)GetProcAddress(ntdll, "RtlGetNextEntryHashTable");
    fn_RtlRemoveEntryHashTable pRemHT = (fn_RtlRemoveEntryHashTable)GetProcAddress(ntdll, "RtlRemoveEntryHashTable");
    if (pCreateHT && pDeleteHT && pInsHT && pLkpHT && pNxtHT && pRemHT) {
        void *ht = NULL;
        CHECK(pCreateHT(&ht, 0, 0) && ht != NULL, "RtlCreateHashTable");
        MY_HT_ENTRY e1 = { {0, 0}, 0 }, e2 = { {0, 0}, 0 };
        CHECK(pInsHT(ht, &e1, 0x4242, NULL), "RtlInsertEntryHashTable 1");
        CHECK(pInsHT(ht, &e2, 0x4242, NULL), "RtlInsertEntryHashTable 2");
        MY_HT_CTX ctx = {0};
        XMM_GUARD_BEGIN();
        MY_HT_ENTRY *f1 = pLkpHT(ht, 0x4242, &ctx);
        MY_HT_ENTRY *f2 = pNxtHT(ht, &ctx);
        MY_HT_ENTRY *f3 = pNxtHT(ht, &ctx);
        XMM_GUARD_END("RtlLookup/GetNextEntryHashTable");
        CHECK((f1 == &e1 && f2 == &e2) || (f1 == &e2 && f2 == &e1), "HT lookup+next found both");
        CHECK(f3 == NULL, "HT next end == NULL");
        CHECK(pRemHT(ht, &e1, NULL) && pRemHT(ht, &e2, NULL), "RtlRemoveEntryHashTable");
        pDeleteHT(ht);
    }

    /* SIB-CLN-02: RtlCopyContext */
    fn_RtlCopyContext pCopyCtx = (fn_RtlCopyContext)GetProcAddress(ntdll, "RtlCopyContext");
    if (pCopyCtx) {
        CONTEXT src = {0}, dst = {0};
        src.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        dst.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        RtlCaptureContext(&src);
        XMM_GUARD_BEGIN();
        NTSTATUS st = pCopyCtx(&dst, CONTEXT_CONTROL | CONTEXT_INTEGER, &src);
        XMM_GUARD_END("RtlCopyContext");
        CHECK(st == 0, "RtlCopyContext");
    }

    /* SIB-CLN-11: RtlOemToUnicodeN / RtlUnicodeToOemN */
    fn_RtlOemToUnicodeN pO2U = (fn_RtlOemToUnicodeN)GetProcAddress(ntdll, "RtlOemToUnicodeN");
    fn_RtlUnicodeToOemN pU2O = (fn_RtlUnicodeToOemN)GetProcAddress(ntdll, "RtlUnicodeToOemN");
    if (pO2U && pU2O) {
        WCHAR wb[16] = {0};
        char ab[16] = {0};
        DWORD wn = 0, an = 0;
        XMM_GUARD_BEGIN();
        NTSTATUS s1 = pO2U(wb, sizeof(wb), &wn, "Hunt60", 6);
        NTSTATUS s2 = pU2O(ab, sizeof(ab), &an, wb, wn);
        XMM_GUARD_END("RtlOem<->UnicodeN");
        CHECK(s1 == 0 && wn == 12 && s2 == 0 && an == 6 && memcmp(ab, "Hunt60", 6) == 0, "RtlOem<->UnicodeN");
    }

    /* SIB-CLN-17: RtlFindLongestRunSet/Clear */
    fn_RtlFindLongestRunSet pLSet = (fn_RtlFindLongestRunSet)GetProcAddress(ntdll, "RtlFindLongestRunSet");
    fn_RtlFindLongestRunClear pLClr = (fn_RtlFindLongestRunClear)GetProcAddress(ntdll, "RtlFindLongestRunClear");
    if (pLSet && pLClr) {
        ULONG bits = 0x00FF0F00u; /* 8 set at bit 16..23; 8 clear at 0..7 & 24..31 */
        MY_RTL_BITMAP bm = { 32, &bits };
        ULONG st1 = 0, st2 = 0;
        XMM_GUARD_BEGIN();
        ULONG r1 = pLSet(&bm, &st1);
        ULONG r2 = pLClr(&bm, &st2);
        XMM_GUARD_END("RtlFindLongestRun");
        CHECK(r1 == 8 && st1 == 16 && r2 == 8, "RtlFindLongestRunSet/Clear");
    }

    /* SIB-CLN-22: RtlInitMemoryStream */
    fn_RtlInitMemoryStream pInitMS = (fn_RtlInitMemoryStream)GetProcAddress(ntdll, "RtlInitMemoryStream");
    if (pInitMS) {
        void *ms_buf[16];
        memset(ms_buf, 0xCC, sizeof(ms_buf));
        XMM_GUARD_BEGIN();
        pInitMS(ms_buf);
        XMM_GUARD_END("RtlInitMemoryStream");
        CHECK(ms_buf[0] != NULL && ms_buf[0] != (void *)(uintptr_t)0xCCCCCCCCu, "RtlInitMemoryStream vtbl");
    }

    /* SIB-GRD-01: NtThawTransactions */
    fn_NtThawTransactions pThaw = (fn_NtThawTransactions)GetProcAddress(ntdll, "NtThawTransactions");
    if (pThaw) {
        XMM_GUARD_BEGIN();
        (void)pThaw();
        XMM_GUARD_END("NtThawTransactions");
    }

    /* SIB-GRD-06: GetStartupInfoA */
    STARTUPINFOA sia = {0};
    XMM_GUARD_BEGIN();
    GetStartupInfoA(&sia);
    XMM_GUARD_END("GetStartupInfoA");
    CHECK(sia.cb == sizeof(STARTUPINFOA), "GetStartupInfoA cb");

    /* SIB-REG-03: GetMonitorInfoA */
    POINT pt = { 0, 0 };
    HMONITOR mon = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    if (mon) {
        MONITORINFOEXA mia;
        memset(&mia, 0, sizeof(mia));
        mia.cbSize = sizeof(mia);
        XMM_GUARD_BEGIN();
        BOOL ok = GetMonitorInfoA(mon, (LPMONITORINFO)&mia);
        XMM_GUARD_END("GetMonitorInfoA");
        CHECK(ok && mia.szDevice[0] != 0, "GetMonitorInfoA");
    }

    /* SIB-REG-06: LCMapStringA */
    char mapped[32] = {0};
    XMM_GUARD_BEGIN();
    int len0 = LCMapStringA(LOCALE_INVARIANT, LCMAP_UPPERCASE, "AbCdEf0123456789xyz", -1, NULL, 0);
    int len1 = LCMapStringA(LOCALE_INVARIANT, LCMAP_UPPERCASE, "AbCdEf0123456789xyz", -1, mapped, sizeof(mapped));
    XMM_GUARD_END("LCMapStringA");
    CHECK(len0 == 20 && len1 == 20 && strcmp(mapped, "ABCDEF0123456789XYZ") == 0, "LCMapStringA uppercase");

    /* SIB-CLN-14 & SIB-REG-05: sscanf / swscanf / vsscanf */
    int a = 0, b = 0;
    XMM_GUARD_BEGIN();
    int sr1 = sscanf("123 456", "%d %d", &a, &b);
    int sr2 = swscanf(L"789 101", L"%d %d", &a, &b);
    XMM_GUARD_END("sscanf/swscanf");
    CHECK(sr1 == 2 && sr2 == 2 && a == 789 && b == 101, "sscanf/swscanf");
    HMODULE crt = GetModuleHandleW(L"msvcrt.dll");
    if (crt) {
        fn_vsscanf_t pvs = (fn_vsscanf_t)GetProcAddress(crt, "vsscanf");
        if (pvs) {
            int x = 0, y = 0;
            int sr3 = call_vsscanf_wrap(pvs, "42 99", "%d %d", &x, &y);
            CHECK(sr3 == 2 && x == 42 && y == 99, "vsscanf");
        }
    }

    /* SIB-REG-02 & SIB-CLN-05: mbstowcs, strcoll, wcscoll, _wcslwr, _wcsupr */
    WCHAR wout[32] = {0};
    XMM_GUARD_BEGIN();
    size_t ml = mbstowcs(wout, "HelloWorld123456", 32);
    int c1 = strcoll("abc", "abd");
    int c2 = wcscoll(L"abc", L"abc");
    _wcsupr(wout);
    XMM_GUARD_END("crt_locale+mbstowcs");
    CHECK(ml == 16 && c1 < 0 && c2 == 0 && wcscmp(wout, L"HELLOWORLD123456") == 0, "mbstowcs/coll/_wcsupr");
    _wcslwr(wout);
    CHECK(wcscmp(wout, L"helloworld123456") == 0, "_wcslwr");

    /* SIB-CLN-12: CharToOemA / OemToCharA */
    char obuf[16] = {0}, abuf[16] = {0};
    XMM_GUARD_BEGIN();
    BOOL co1 = CharToOemA("Hello", obuf);
    BOOL co2 = OemToCharA(obuf, abuf);
    XMM_GUARD_END("CharToOem/OemToChar");
    CHECK(co1 && co2 && strcmp(abuf, "Hello") == 0, "CharToOemA/OemToCharA");

    /* SIB-CLN-09: CoGetApartmentType */
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx(MTA)");
    typedef HRESULT (WINAPI *fn_CoGetApt)(int *, int *);
    HMODULE ole32 = GetModuleHandleW(L"ole32.dll");
    fn_CoGetApt pApt = ole32 ? (fn_CoGetApt)GetProcAddress(ole32, "CoGetApartmentType") : NULL;
    if (pApt) {
        int at = -1, aq = -1;
        XMM_GUARD_BEGIN();
        HRESULT hr = pApt(&at, &aq);
        XMM_GUARD_END("CoGetApartmentType");
        CHECK(SUCCEEDED(hr) && at == 1 /* APTTYPE_MTA */, "CoGetApartmentType");
    }
    CoUninitialize();

    /* SIB-CLN-08: ImageList_Draw / ImageList_DrawIndirect */
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32, 1, 1);
    CHECK(il != NULL, "ImageList_Create");
    if (il) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(dc, 16, 16);
        int idx = ImageList_Add(il, bmp, NULL);
        CHECK(idx == 0, "ImageList_Add");
        if (idx == 0 && dc) {
            HBITMAP dst = CreateCompatibleBitmap(dc, 16, 16);
            HGDIOBJ old = SelectObject(dc, dst);
            XMM_GUARD_BEGIN();
            BOOL d1 = ImageList_Draw(il, 0, dc, 0, 0, ILD_NORMAL);
            IMAGELISTDRAWPARAMS dp = {0};
            dp.cbSize = sizeof(dp);
            dp.himl = il;
            dp.i = 0;
            dp.hdcDst = dc;
            dp.fStyle = ILD_NORMAL;
            BOOL d2 = ImageList_DrawIndirect(&dp);
            XMM_GUARD_END("ImageList_Draw/Indirect");
            CHECK(d1 && d2, "ImageList_Draw/DrawIndirect");
            SelectObject(dc, old);
            DeleteObject(dst);
        }
        DeleteObject(bmp);
        if (dc) DeleteDC(dc);
        ImageList_Destroy(il);
    }

    /* SIB-CLN-07: BCryptGenerateSymmetricKey */
    BCRYPT_ALG_HANDLE alg = NULL;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 && alg) {
        BCRYPT_KEY_HANDLE key = NULL;
        UCHAR rawkey[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        XMM_GUARD_BEGIN();
        NTSTATUS st = BCryptGenerateSymmetricKey(alg, &key, NULL, 0, rawkey, sizeof(rawkey), 0);
        XMM_GUARD_END("BCryptGenerateSymmetricKey");
        CHECK(st == 0 && key != NULL, "BCryptGenerateSymmetricKey");
        if (key) BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
    }

    /* SIB-GRD-08: winbio.dll wb_state() */
    HMODULE wb = LoadLibraryW(L"winbio.dll");
    if (wb) {
        fn_WinBioAcquireFocus pAcq = (fn_WinBioAcquireFocus)GetProcAddress(wb, "WinBioAcquireFocus");
        fn_WinBioReleaseFocus pRel = (fn_WinBioReleaseFocus)GetProcAddress(wb, "WinBioReleaseFocus");
        if (pAcq && pRel) {
            XMM_GUARD_BEGIN();
            HRESULT h1 = pAcq();
            HRESULT h2 = pRel();
            XMM_GUARD_END("WinBioAcquire/ReleaseFocus");
            CHECK(SUCCEEDED(h1) && SUCCEEDED(h2), "WinBioAcquire/ReleaseFocus");
        }
    }

    /* H60-PRF-03: d3d10.dll state block mask ABI */
    HMODULE d3d10 = LoadLibraryW(L"d3d10.dll");
    if (d3d10) {
        typedef HRESULT (WINAPI *fn_SBME)(void *);
        fn_SBME pEn = (fn_SBME)GetProcAddress(d3d10, "D3D10StateBlockMaskEnableAll");
        if (pEn) {
            BYTE mask[128] = {0};
            XMM_GUARD_BEGIN();
            HRESULT hr = pEn(mask);
            XMM_GUARD_END("D3D10StateBlockMaskEnableAll");
            CHECK(SUCCEEDED(hr), "D3D10StateBlockMaskEnableAll");
        }
    }
}

int main(void)
{
    test_vm_fast();
    test_seh_and_hooks();
    test_mflock_contention();
    test_ws2_socknames();
    test_siblings();

    if (g_fail) {
        printf("TEST_H60_P1_PERF_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H60_P1_PERF_1440 OK\n");
    return 0;
}

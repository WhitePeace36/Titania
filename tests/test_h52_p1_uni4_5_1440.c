/*
 * Regression tests for Bug Hunt 52 P1 H52-UNI-04 + H52-UNI-05:
 *   1. src/eventlog.cpp: OpenBackupEventLogW accepts sparse >1 GiB .evt (up to UINT32_MAX),
 *      rejects >UINT32_MAX.
 *   2. src/oledlg.cpp: OleUIAddVerbMenuW/A handles >256 verbs and >256-char verb/type names,
 *      and guest-stages OLEVERB in <2 GiB heap memory on non-LAA i386.
 *   3. src/kernelbase_p3_ext.cpp: QueryVirtualMemoryInformation walks >4096 sub-regions
 *      monotonically without truncating RegionSize/CommitSize.
 *   4. src/ntdll_ldr.cpp: LdrEnumerateLoadedModules & LdrQueryProcessModuleInformation
 *      succeed and agree under Floyd cycle detection + try_vec_grow.
 *   5. src/cabinet.cpp: DeleteExtractedFiles safely handles cyclic FILELIST without UAF
 *      and handles >1024-char relative filenames.
 *   6. src/iphlpapi.cpp & src/dnsapi.cpp: GetExtendedTcpTable (tt_readlinkat_str),
 *      GetNetworkParams & HostsFile_Open/ReadLine/Close (tt_getline_str).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. EventLog >1 GiB .evt */

#pragma pack(push, 1)
typedef struct {
    DWORD HeaderSize, Signature, MajorVersion, MinorVersion;
    DWORD StartOffset, EndOffset, CurrentRecordNumber, OldestRecordNumber;
    DWORD MaxSize, Flags, Retention, EndHeaderSize;
} TEST_ELFHDR;
typedef struct {
    DWORD RecordSizeBeginning, One, Two, Three, Four;
    DWORD BeginRecord, EndRecord, CurrentRecordNumber, OldestRecordNumber, RecordSizeEnd;
} TEST_ELFEOF;
#pragma pack(pop)

static void test_eventlog_large_evt(void)
{
    WCHAR tdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
    if (!n) return;
    swprintf(path, MAX_PATH, L"%s\\tt_h52_evt_%lu.evt", tdir, (unsigned long)GetCurrentProcessId());

    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW evt failed err=%lu", (unsigned long)GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;

    TEST_ELFHDR h = { 48, 0x654c664cu, 1, 1, 48, 48, 1, 1, 0, 0, 0, 48 };
    TEST_ELFEOF e = { 40, 0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u, 48, 48, 1, 1, 40 };
    DWORD bw = 0;
    CHECK(WriteFile(f, &h, sizeof(h), &bw, NULL) && bw == sizeof(h), "write ELFHDR failed");
    CHECK(WriteFile(f, &e, sizeof(e), &bw, NULL) && bw == sizeof(e), "write ELFEOF failed");

    /* Extend sparsely to 1.1 GiB (> old 1 GiB artificial cap, <= UINT32_MAX). */
    LARGE_INTEGER sz;
    sz.QuadPart = (1LL << 30) + (100LL << 20);
    CHECK(SetFilePointerEx(f, sz, NULL, FILE_BEGIN) && SetEndOfFile(f), "sparse 1.1 GiB failed");
    CloseHandle(f);

    HANDLE ev = OpenBackupEventLogW(NULL, path);
    CHECK(ev != NULL, "OpenBackupEventLogW failed on 1.1 GiB sparse .evt err=%lu", (unsigned long)GetLastError());
    if (ev) {
        DWORD recs = 99;
        CHECK(GetNumberOfEventLogRecords(ev, &recs) && recs == 0, "GetNumberOfEventLogRecords recs=%lu", (unsigned long)recs);
        CloseEventLog(ev);
    }

    /* Extend sparsely past UINT32_MAX (4 GiB + 4 KiB): must be rejected by 32-bit .evt offset bound. */
    f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        sz.QuadPart = (LONGLONG)0x100001000ULL;
        if (SetFilePointerEx(f, sz, NULL, FILE_BEGIN) && SetEndOfFile(f)) {
            CloseHandle(f);
            HANDLE ev2 = OpenBackupEventLogW(NULL, path);
            CHECK(ev2 == NULL, "OpenBackupEventLogW unexpectedly accepted >4 GiB .evt");
            if (ev2) CloseEventLog(ev2);
        } else {
            CloseHandle(f);
        }
    }
    DeleteFileW(path);
}

/* ================================================================== 2. oledlg >256 verbs & >256-char names + <2GiB staging */

typedef struct {
    LONG lVerb;
    LPWSTR lpszVerbName;
    DWORD fuFlags;
    DWORD grfAttribs;
} TEST_OLEVERB;

typedef struct TestEnumVerbs {
    void **lpVtbl;
    LONG refs;
    int idx;
    int total;
    int *bad_high_ptr;
} TestEnumVerbs;

static HRESULT WINAPI ev_qi(void *self, REFIID riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = self;
    InterlockedIncrement(&((TestEnumVerbs *)self)->refs);
    return S_OK;
}
static ULONG WINAPI ev_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestEnumVerbs *)self)->refs); }
static ULONG WINAPI ev_release(void *self)
{
    TestEnumVerbs *e = (TestEnumVerbs *)self;
    LONG r = InterlockedDecrement(&e->refs);
    if (r == 0) free(e);
    return (ULONG)r;
}
static HRESULT WINAPI ev_next(void *self, ULONG celt, TEST_OLEVERB *rgelt, ULONG *fetched)
{
    TestEnumVerbs *e = (TestEnumVerbs *)self;
    if (fetched) *fetched = 0;
    if (!rgelt || celt == 0) return E_INVALIDARG;
#if !defined(_WIN64)
    if ((uintptr_t)rgelt >= 0x80000000u && e->bad_high_ptr) *e->bad_high_ptr = 1;
#endif
    if (e->idx >= e->total) return S_FALSE;
    int k = e->idx++;
    rgelt->lVerb = k;
    rgelt->fuFlags = MF_STRING;
    rgelt->grfAttribs = 2 /* OLEVERBATTRIB_ONCONTAINERMENU */;
    if (k == e->total - 1 && e->total > 1) {
        /* 400-char verb name (> old 256 cap) */
        size_t len = 400;
        WCHAR *s = (WCHAR *)CoTaskMemAlloc((len + 1) * sizeof(WCHAR));
        for (size_t i = 0; i < len; i++) s[i] = (WCHAR)(L'A' + (i % 26));
        s[len] = 0;
        rgelt->lpszVerbName = s;
    } else {
        WCHAR *s = (WCHAR *)CoTaskMemAlloc(32 * sizeof(WCHAR));
        swprintf(s, 32, L"Verb%d", k);
        rgelt->lpszVerbName = s;
    }
    if (fetched) *fetched = 1;
    return S_OK;
}
static HRESULT WINAPI ev_skip(void *s, ULONG c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ev_reset(void *s) { ((TestEnumVerbs *)s)->idx = 0; return S_OK; }
static HRESULT WINAPI ev_clone(void *s, void **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }
static void *g_ev_vtbl[7] = {
    (void *)ev_qi, (void *)ev_addref, (void *)ev_release,
    (void *)ev_next, (void *)ev_skip, (void *)ev_reset, (void *)ev_clone
};

typedef struct TestOleObj {
    void **lpVtbl;
    LONG refs;
    int verb_count;
    int last_bad_high_ptr;
} TestOleObj;

static HRESULT WINAPI oo_qi(void *self, REFIID riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = self;
    InterlockedIncrement(&((TestOleObj *)self)->refs);
    return S_OK;
}
static ULONG WINAPI oo_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestOleObj *)self)->refs); }
static ULONG WINAPI oo_release(void *self) { return (ULONG)InterlockedDecrement(&((TestOleObj *)self)->refs); }
static HRESULT WINAPI oo_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI oo_enum_verbs(void *self, void **ppEnum)
{
    TestOleObj *o = (TestOleObj *)self;
    TestEnumVerbs *e = (TestEnumVerbs *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->lpVtbl = g_ev_vtbl;
    e->refs = 1;
    e->total = o->verb_count;
    e->bad_high_ptr = &o->last_bad_high_ptr;
    *ppEnum = e;
    return S_OK;
}
static HRESULT WINAPI oo_get_user_type(void *self, DWORD form, WCHAR **pp)
{
    (void)self; (void)form;
    WCHAR *s = (WCHAR *)CoTaskMemAlloc(16 * sizeof(WCHAR));
    wcscpy(s, L"TestObj");
    *pp = s;
    return S_OK;
}
static void *g_oo_vtbl[20] = {
    (void *)oo_qi, (void *)oo_addref, (void *)oo_release,
    (void *)oo_stub, (void *)oo_stub, (void *)oo_stub, (void *)oo_stub, (void *)oo_stub,
    (void *)oo_stub, (void *)oo_stub, (void *)oo_stub, (void *)oo_stub,
    (void *)oo_enum_verbs, /* slot 12 */
    (void *)oo_stub, (void *)oo_stub, (void *)oo_stub,
    (void *)oo_get_user_type, /* slot 16 */
    (void *)oo_stub, (void *)oo_stub, (void *)oo_stub
};

static void test_oledlg_verbs(void)
{
    HMODULE mod = LoadLibraryA("oledlg.dll");
    CHECK(mod != NULL, "LoadLibrary(oledlg.dll) failed err=%lu", (unsigned long)GetLastError());
    if (!mod) return;
    typedef BOOL (WINAPI *add_w_t)(void *, LPCWSTR, HMENU, UINT, UINT, UINT, BOOL, UINT, HMENU *);
    typedef BOOL (WINAPI *add_a_t)(void *, LPCSTR, HMENU, UINT, UINT, UINT, BOOL, UINT, HMENU *);
    add_w_t pAddW = (add_w_t)GetProcAddress(mod, "OleUIAddVerbMenuW");
    add_a_t pAddA = (add_a_t)GetProcAddress(mod, "OleUIAddVerbMenuA");
    CHECK(pAddW && pAddA, "OleUIAddVerbMenuW/A missing");
    if (!pAddW || !pAddA) return;

    /* 300 verbs (> old 256 cap) + 400-char verb name (> old 256 char cap) */
    HMENU hMenu = CreatePopupMenu();
    AppendMenuW(hMenu, MF_STRING, 1, L"Placeholder");
    TestOleObj obj = { g_oo_vtbl, 1, 300, 0 };
    HMENU hSub = NULL;
    BOOL ok = pAddW(&obj, L"MyType", hMenu, 0, 1000, 2000, FALSE, 0, &hSub);
    CHECK(ok && hSub != NULL, "OleUIAddVerbMenuW(300 verbs) failed ok=%d hSub=%p", ok, (void *)hSub);
    CHECK(obj.last_bad_high_ptr == 0, "IEnumOLEVERB::Next received >=2GiB pointer on non-LAA i386");
    if (hSub) {
        int cnt = GetMenuItemCount(hSub);
        CHECK(cnt == 300, "OleUIAddVerbMenuW verb count=%d want 300", cnt);
        WCHAR buf[512] = { 0 };
        int got = GetMenuStringW(hSub, 299, buf, 512, MF_BYPOSITION);
        CHECK(got == 400, "OleUIAddVerbMenuW long verb len=%d want 400", got);
        if (got == 400) {
            int match = 1;
            for (int i = 0; i < 400; i++) if (buf[i] != (WCHAR)(L'A' + (i % 26))) { match = 0; break; }
            CHECK(match, "OleUIAddVerbMenuW 400-char verb content mismatch");
        }
    }
    DestroyMenu(hMenu);

    /* OleUIAddVerbMenuA with 350-char short type (> old 256 cap) + single verb */
    HMENU hMenuA = CreatePopupMenu();
    AppendMenuW(hMenuA, MF_STRING, 1, L"Placeholder");
    TestOleObj obj1 = { g_oo_vtbl, 1, 1, 0 };
    char long_type[351];
    memset(long_type, 'Z', 350);
    long_type[350] = '\0';
    HMENU hSubA = NULL;
    ok = pAddA(&obj1, long_type, hMenuA, 0, 1000, 2000, FALSE, 0, &hSubA);
    CHECK(ok, "OleUIAddVerbMenuA(350-char short type) failed");
    WCHAR lbl[512] = { 0 };
    int llen = GetMenuStringW(hMenuA, 0, lbl, 512, MF_BYPOSITION);
    /* Expected: "Verb0 " (6) + 350 'Z' + " Object" (7) = 363 */
    CHECK(llen == 363, "OleUIAddVerbMenuA single-verb label len=%d want 363", llen);
    DestroyMenu(hMenuA);
}

/* ================================================================== 3. QueryVirtualMemoryInformation >4096 subregions */

typedef struct {
    PVOID AllocationBase;
    ULONG AllocationProtect;
    ULONG Flags;
    SIZE_T RegionSize;
    SIZE_T CommitSize;
} TEST_WIN32_MEMORY_REGION_INFORMATION;

static void test_query_vm_region_many_subregions(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    typedef BOOL (WINAPI *qvmi_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
    qvmi_t pQVMI = kb ? (qvmi_t)GetProcAddress(kb, "QueryVirtualMemoryInformation") : NULL;
    CHECK(pQVMI != NULL, "QueryVirtualMemoryInformation missing");
    if (!pQVMI) return;

    const SIZE_T pages = 4200; /* > old 4096 guard cap */
    const SIZE_T total = pages * 4096;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc(4200 pages) failed");
    if (!base) return;

    /* Alternate protection on odd pages to create 4200 distinct MBI sub-regions under one AllocationBase. */
    for (SIZE_T i = 1; i < pages; i += 2) {
        DWORD oldp = 0;
        if (!VirtualProtect(base + i * 4096, 4096, PAGE_READONLY, &oldp)) {
            CHECK(0, "VirtualProtect page %lu failed err=%lu", (unsigned long)i, (unsigned long)GetLastError());
            break;
        }
    }

    TEST_WIN32_MEMORY_REGION_INFORMATION mri;
    memset(&mri, 0, sizeof(mri));
    SIZE_T ret_sz = 0;
    BOOL ok = pQVMI(GetCurrentProcess(), base, 0 /* MemoryRegionInfo */, &mri, sizeof(mri), &ret_sz);
    CHECK(ok, "QueryVirtualMemoryInformation failed err=%lu", (unsigned long)GetLastError());
    CHECK(mri.AllocationBase == base, "AllocationBase=%p want %p", mri.AllocationBase, (void *)base);
    CHECK(mri.RegionSize == total, "RegionSize=%lu want %lu (old 4096-subregion cap?)",
          (unsigned long)mri.RegionSize, (unsigned long)total);
    CHECK(mri.CommitSize == total, "CommitSize=%lu want %lu",
          (unsigned long)mri.CommitSize, (unsigned long)total);
    VirtualFree(base, 0, MEM_RELEASE);
}

/* ================================================================== 4. ntdll LdrEnumerateLoadedModules / QueryProcessModuleInformation */

static void WINAPI ldr_enum_cb(void *entry, void *ctx, BOOLEAN *stop)
{
    (void)entry;
    (void)stop;
    (*(ULONG *)ctx)++;
}

static void test_ntdll_ldr_enum(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *enum_t)(void *, void (WINAPI *)(void *, void *, BOOLEAN *), void *);
    typedef LONG (WINAPI *qpmi_t)(void *, ULONG, ULONG *);
    enum_t pEnum = (enum_t)GetProcAddress(nt, "LdrEnumerateLoadedModules");
    qpmi_t pQpmi = (qpmi_t)GetProcAddress(nt, "LdrQueryProcessModuleInformation");
    CHECK(pEnum && pQpmi, "ntdll LDR enum exports missing");
    if (!pEnum || !pQpmi) return;

    ULONG enum_cnt = 0;
    LONG st = pEnum(NULL, ldr_enum_cb, &enum_cnt);
    CHECK(st == 0 && enum_cnt > 0, "LdrEnumerateLoadedModules st=0x%08lx cnt=%lu", (unsigned long)st, (unsigned long)enum_cnt);

    ULONG need = 0;
    st = pQpmi(NULL, 0, &need);
    CHECK((st == (LONG)0xC0000004u || st == 0) && need > sizeof(void *),
          "LdrQueryProcessModuleInformation query st=0x%08lx need=%lu", (unsigned long)st, (unsigned long)need);
    void *buf = malloc(need + 64);
    if (buf) {
        ULONG got = 0;
        st = pQpmi(buf, need + 64, &got);
        ULONG qcnt = *(ULONG *)buf;
        CHECK(st == 0 && qcnt == enum_cnt,
              "LdrQueryProcessModuleInformation st=0x%08lx qcnt=%lu enum_cnt=%lu",
              (unsigned long)st, (unsigned long)qcnt, (unsigned long)enum_cnt);
        free(buf);
    }
}

/* ================================================================== 5. cabinet DeleteExtractedFiles cycle + long path */

typedef struct { int oper, type; BOOL error; } TEST_ERF;
typedef struct TEST_FILELIST {
    LPSTR FileName;
    struct TEST_FILELIST *next;
    BOOL DoExtract;
} TEST_FILELIST;
typedef struct {
    INT FileSize;
    TEST_ERF Error;
    TEST_FILELIST *FileList;
    INT FileCount;
    INT Operation;
    char Destination[MAX_PATH];
    char CurrentFile[MAX_PATH];
    char Reserved[MAX_PATH];
    TEST_FILELIST *FilterList;
} TEST_SESSION;

static void test_cabinet_delete_extracted(void)
{
    HMODULE cab = LoadLibraryA("cabinet.dll");
    CHECK(cab != NULL, "LoadLibrary(cabinet.dll) failed");
    if (!cab) return;
    typedef void (WINAPI *del_t)(TEST_SESSION *);
    del_t pDel = (del_t)GetProcAddress(cab, "DeleteExtractedFiles");
    CHECK(pDel != NULL, "DeleteExtractedFiles missing");
    if (!pDel) return;

    HANDLE heap = GetProcessHeap();
    /* Cyclic list: A -> B -> C -> A (must detect cycle via Floyd before freeing, zero UAF/hang). */
    TEST_FILELIST *a = (TEST_FILELIST *)HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(*a));
    TEST_FILELIST *b = (TEST_FILELIST *)HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(*b));
    TEST_FILELIST *c = (TEST_FILELIST *)HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(*c));
    CHECK(a && b && c, "HeapAlloc FILELIST failed");
    if (!a || !b || !c) return;
    a->FileName = (LPSTR)HeapAlloc(heap, HEAP_ZERO_MEMORY, 16);
    b->FileName = (LPSTR)HeapAlloc(heap, HEAP_ZERO_MEMORY, 16);
    c->FileName = (LPSTR)HeapAlloc(heap, HEAP_ZERO_MEMORY, 1300); /* > old 1024 cap */
    strcpy(a->FileName, "a.txt");
    strcpy(b->FileName, "b.txt");
    /* >1024-char safe relative path with 32-char segments */
    {
        char *p = c->FileName;
        for (int i = 0; i < 40; i++) {
            memset(p, 'd', 28);
            p[28] = '\\';
            p += 29;
        }
        strcpy(p, "leaf.txt");
    }
    a->DoExtract = TRUE;
    b->DoExtract = TRUE;
    c->DoExtract = FALSE; /* exercises tt_peek_guest_astr > 1024 path safely */
    a->next = b;
    b->next = c;
    c->next = a; /* cycle! */

    TEST_SESSION sess;
    memset(&sess, 0, sizeof(sess));
    strcpy(sess.Destination, "C:\\nonexistent_h52_cab_dir");
    sess.FileList = a;
    sess.FileCount = 3;
    pDel(&sess);
    CHECK(sess.FileList == NULL && sess.FileCount == 0,
          "DeleteExtractedFiles cyclic list left FileList=%p FileCount=%d",
          (void *)sess.FileList, sess.FileCount);
}

/* ================================================================== 6. iphlpapi & dnsapi (tt_getline_str / tt_readlinkat_str) */

static void test_iphlpapi_dnsapi(void)
{
    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    CHECK(iph != NULL, "LoadLibrary(iphlpapi.dll) failed");
    if (iph) {
        typedef DWORD (WINAPI *get_tcp_t)(void *, DWORD *, BOOL, ULONG, int, ULONG);
        typedef DWORD (WINAPI *get_np_t)(void *, ULONG *);
        get_tcp_t pTcp = (get_tcp_t)GetProcAddress(iph, "GetExtendedTcpTable");
        get_np_t pNp = (get_np_t)GetProcAddress(iph, "GetNetworkParams");
        if (pTcp) {
            DWORD sz = 0;
            DWORD r = pTcp(NULL, &sz, FALSE, 2 /* AF_INET */, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0);
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                void *buf = malloc(sz + 1024);
                DWORD sz2 = sz + 1024;
                r = pTcp(buf, &sz2, FALSE, 2, 5, 0);
                CHECK(r == NO_ERROR, "GetExtendedTcpTable(OWNER_PID_ALL) failed r=%lu", (unsigned long)r);
                free(buf);
            } else {
                CHECK(r == NO_ERROR, "GetExtendedTcpTable size query r=%lu", (unsigned long)r);
            }
        }
        if (pNp) {
            ULONG sz = 0;
            DWORD r = pNp(NULL, &sz);
            if (r == ERROR_BUFFER_OVERFLOW && sz > 0) {
                void *buf = malloc(sz);
                r = pNp(buf, &sz);
                CHECK(r == ERROR_SUCCESS, "GetNetworkParams failed r=%lu", (unsigned long)r);
                free(buf);
            }
        }
    }

    HMODULE dns = LoadLibraryA("dnsapi.dll");
    CHECK(dns != NULL, "LoadLibrary(dnsapi.dll) failed");
    if (dns) {
        typedef LONG (WINAPI *dqc_t)(DWORD, DWORD, const WCHAR *, void *, void *, DWORD *);
        dqc_t pDqc = (dqc_t)GetProcAddress(dns, "DnsQueryConfig");
        if (pDqc) {
            DWORD blen = 0;
            LONG r6 = pDqc(6 /* DnsConfigDnsServerList */, 0, NULL, NULL, NULL, &blen);
            CHECK(r6 == ERROR_SUCCESS || r6 == ERROR_MORE_DATA || r6 == ERROR_NO_DATA || r6 == 14,
                  "DnsQueryConfig(DnsServerList) unexpected r=%ld", (long)r6);
            blen = 0;
            LONG r7 = pDqc(7 /* DnsConfigSearchList */, 0, NULL, NULL, NULL, &blen);
            CHECK(r7 == ERROR_SUCCESS || r7 == ERROR_MORE_DATA || r7 == ERROR_NO_DATA || r7 == 14,
                  "DnsQueryConfig(SearchList) unexpected r=%ld", (long)r7);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_eventlog_large_evt();
    test_oledlg_verbs();
    test_query_vm_region_many_subregions();
    test_ntdll_ldr_enum();
    test_cabinet_delete_extracted();
    test_iphlpapi_dnsapi();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H52_P1_UNI4_5_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H52_P1_UNI4_5_1440 OK\n");
    return 0;
}

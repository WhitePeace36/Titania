/*
 * Regression test for Hunt-17 sync / handle / resource fixes (w1440-h17-sync-hdl):
 *   1. H17E-2: CRITICAL_SECTION FORCE_DEBUG_INFO allocates in guest heap (not host glibc)
 *              and frees cleanly on DeleteCriticalSection from worker threads (no x64 arena leak).
 *   2. SIB-H17HR-1: DuplicateHandle fast & slow paths pin o->handles across concurrent last CloseHandle
 *              (never resurrect handles 0 -> 1 after name_last_close / tt_iocp_last_close).
 *   3. SIB-H17HR-7 (sync.cpp): DuplicateHandle(-1, -1, -1, ...) atomically publishes inherit flag & rights
 *              and enforces ACCESS_SYSTEM_SECURITY before publishing.
 *   4. SIB-H17HR-9: CreateConsoleScreenBuffer & \Device\Afd atomically publish inherit flag & access.
 *   5. SIB-FCAP-5: GetFileMUIInfo (>64 MiB) & BeginUpdateResource/UpdateResource/EndUpdateResource (>256 MiB)
 *              work on large sparse PEs (last .rsrc, middle .rsrc, and no .rsrc) via targeted pread & streaming.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H17E-2: CRITICAL_SECTION FORCE_DEBUG_INFO in guest heap ---- */
typedef struct {
    int ok;
} cs_worker_ctx_t;

static DWORD WINAPI cs_debug_worker(LPVOID arg)
{
    cs_worker_ctx_t *ctx = (cs_worker_ctx_t *)arg;
    ctx->ok = 1;

    CRITICAL_SECTION cs;
    memset(&cs, 0, sizeof(cs));
    BOOL ok = InitializeCriticalSectionEx(&cs, 100, 0x10000000u /* RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO */);
    if (!ok) {
        fprintf(stderr, "FAIL: InitializeCriticalSectionEx(FORCE_DEBUG_INFO) failed err=%lu\n", GetLastError());
        ctx->ok = 0;
        return 1;
    }

    void *dbg = (void *)cs.DebugInfo;
    uintptr_t addr = (uintptr_t)dbg;
    if (!dbg || addr == (uintptr_t)-1) {
        fprintf(stderr, "FAIL: cs.DebugInfo invalid (%p)\n", dbg);
        ctx->ok = 0;
    } else {
#ifdef _WIN64
        if (addr >= (uintptr_t)0x7FFFFFFEFFFFull) {
            fprintf(stderr, "FAIL: H17E-2 host non-main arena pointer in cs.DebugInfo (%p)\n", dbg);
            ctx->ok = 0;
        }
#endif
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        SIZE_T vq = VirtualQuery(dbg, &mbi, sizeof(mbi));
        if (vq == 0 || mbi.State != MEM_COMMIT) {
            fprintf(stderr, "FAIL: H17E-2 cs.DebugInfo (%p) is not in guest VM (VirtualQuery=%lu err=%lu)\n",
                    dbg, (unsigned long)vq, GetLastError());
            ctx->ok = 0;
        }
        if (!HeapValidate(GetProcessHeap(), 0, dbg)) {
            fprintf(stderr, "FAIL: H17E-2 cs.DebugInfo (%p) is not a valid guest process heap block (host calloc leak!)\n", dbg);
            ctx->ok = 0;
        }
        SIZE_T hsz = HeapSize(GetProcessHeap(), 0, dbg);
        if (hsz == (SIZE_T)-1 || hsz < 72) {
            fprintf(stderr, "FAIL: H17E-2 cs.DebugInfo (%p) not in guest process heap (HeapSize=%lu)\n",
                    dbg, (unsigned long)hsz);
            ctx->ok = 0;
        }
        if (((void **)dbg)[1] != (void *)&cs) {
            fprintf(stderr, "FAIL: cs.DebugInfo backpointer mismatch\n");
            ctx->ok = 0;
        }
    }

    EnterCriticalSection(&cs);
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);

    /* Verify worker-thread init/delete frees blocks (reuse of addresses over 1024 iterations). */
    void *first_dbg = NULL;
    int reused = 0;
    for (int i = 0; i < 1024; i++) {
        CRITICAL_SECTION c2;
        if (!InitializeCriticalSectionEx(&c2, 10, 0x10000000u)) {
            ctx->ok = 0;
            break;
        }
        void *d2 = (void *)c2.DebugInfo;
        if (i == 0) first_dbg = d2;
        else if (d2 == first_dbg) reused = 1;
        DeleteCriticalSection(&c2);
    }
    if (!reused) {
        fprintf(stderr, "FAIL: H17E-2 FORCE_DEBUG_INFO blocks were never freed/reused on worker thread\n");
        ctx->ok = 0;
    }
    return 0;
}

static void test_h17e2_cs_debug_info(void)
{
    cs_worker_ctx_t ctx[4];
    HANDLE th[4];
    memset(ctx, 0, sizeof(ctx));
    memset(th, 0, sizeof(th));
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, cs_debug_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread[%d] for H17E-2 failed", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            WaitForSingleObject(th[i], 10000);
            CloseHandle(th[i]);
        }
        CHECK(ctx[i].ok == 1, "H17E-2 worker[%d] checks failed", i);
    }
}

/* ---- 2. SIB-H17HR-1: DuplicateHandle fast & slow vs concurrent last CloseHandle ---- */
typedef struct {
    volatile LONG round;
    volatile LONG done;
    volatile LONG dup_ok;
    volatile LONG resurrect_err;
    HANDLE volatile target;
    DWORD access;
    DWORD opts;
    int is_iocp;
    WCHAR ev_name[64];
} dup_race_ctx_t;

static DWORD WINAPI dup_race_worker(LPVOID arg)
{
    dup_race_ctx_t *c = (dup_race_ctx_t *)arg;
    LONG last = 0;
    for (;;) {
        LONG r;
        while ((r = InterlockedCompareExchange(&c->round, 0, 0)) == last) {
            if (InterlockedCompareExchange(&c->done, 0, 0)) return 0;
        }
        last = r;
        HANDLE h = c->target;
        HANDLE dup = NULL;
        if (DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup,
                            c->access, FALSE, c->opts)) {
            InterlockedIncrement(&c->dup_ok);
            if (c->is_iocp) {
                if (!PostQueuedCompletionStatus(dup, 1, 0x55AAu, NULL)) {
                    InterlockedIncrement(&c->resurrect_err);
                } else {
                    DWORD bytes = 0;
                    ULONG_PTR key = 0;
                    LPOVERLAPPED ov = NULL;
                    if (!GetQueuedCompletionStatus(dup, &bytes, &key, &ov, 1000) || key != 0x55AAu) {
                        InterlockedIncrement(&c->resurrect_err);
                    }
                }
            } else {
                HANDLE chk = OpenEventW(SYNCHRONIZE, FALSE, c->ev_name);
                if (!chk) {
                    InterlockedIncrement(&c->resurrect_err);
                } else {
                    CloseHandle(chk);
                }
            }
            CloseHandle(dup);
        }
    }
}

static void run_dup_race(int is_iocp, int fast_path, int iters)
{
    dup_race_ctx_t c;
    memset(&c, 0, sizeof(c));
    c.is_iocp = is_iocp;
    c.access = fast_path ? 0 : (is_iocp ? 0x001F0003u : EVENT_ALL_ACCESS);
    c.opts = fast_path ? DUPLICATE_SAME_ACCESS : 0;
    swprintf(c.ev_name, 64, L"Local\\TitaniaH17HR1_%lu_%d_%d", GetCurrentProcessId(), is_iocp, fast_path);

    HANDLE th = CreateThread(NULL, 0, dup_race_worker, &c, 0, NULL);
    CHECK(th != NULL, "CreateThread dup_race failed");
    if (!th) return;

    for (int i = 1; i <= iters; i++) {
        HANDLE h = is_iocp
            ? CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1)
            : CreateEventW(NULL, TRUE, FALSE, c.ev_name);
        if (!h) { CHECK(0, "create obj failed err=%lu", GetLastError()); break; }
        c.target = h;
        InterlockedExchange(&c.round, i);
        /* Tiny jitter so CloseHandle overlaps both lookup and alloc windows */
        for (volatile int spin = 0; spin < (i & 31); spin++) {}
        CloseHandle(h);
        /* Wait briefly until worker finishes this round so event name doesn't collide */
        if (!is_iocp) {
            HANDLE probe;
            int tries = 0;
            while ((probe = OpenEventW(SYNCHRONIZE, FALSE, c.ev_name)) != NULL && tries++ < 5000) {
                CloseHandle(probe);
                SwitchToThread();
            }
            if (probe) CloseHandle(probe);
        }
    }
    InterlockedExchange(&c.done, 1);
    WaitForSingleObject(th, 10000);
    CloseHandle(th);

    CHECK(c.resurrect_err == 0, "SIB-H17HR-1 handle resurrection detected (is_iocp=%d fast=%d errs=%ld dup_ok=%ld)",
          is_iocp, fast_path, (long)c.resurrect_err, (long)c.dup_ok);
}

static void test_sib_h17hr1_dup_resurrection(void)
{
    run_dup_race(1, 1, 2000); /* IOCP fast path */
    run_dup_race(1, 0, 2000); /* IOCP slow path */
    run_dup_race(0, 1, 1500); /* Named event fast path */
    run_dup_race(0, 0, 1500); /* Named event slow path */
}

/* ---- 3. SIB-H17HR-7 (sync.cpp): DuplicateHandle(-1, -1, -1, ...) ---- */
static void test_sib_h17hr7_dup_self_proc(void)
{
    HANDLE h = NULL;
    DWORD fl = 0;
    BOOL ok = DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                              &h, PROCESS_QUERY_LIMITED_INFORMATION, TRUE, 0);
    CHECK(ok && h != NULL, "DuplicateHandle(-1, inherit=TRUE) failed err=%lu", GetLastError());
    if (h) {
        CHECK(GetHandleInformation(h, &fl) && fl == HANDLE_FLAG_INHERIT,
              "DuplicateHandle(-1, inherit=TRUE) flags=%lu (want 1)", (unsigned long)fl);
        CloseHandle(h);
    }

    h = NULL;
    ok = DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                         &h, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(ok && h != NULL, "DuplicateHandle(-1, SAME_ACCESS, inherit=FALSE) failed err=%lu", GetLastError());
    if (h) {
        CHECK(GetHandleInformation(h, &fl) && fl == 0,
              "DuplicateHandle(-1, inherit=FALSE) flags=%lu (want 0)", (unsigned long)fl);
        CloseHandle(h);
    }

    /* DUPLICATE_SAME_ATTRIBUTES on pseudo-handle strips inherit (Win11) */
    h = NULL;
    ok = DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                         &h, 0, TRUE, DUPLICATE_SAME_ACCESS | 4u /* DUPLICATE_SAME_ATTRIBUTES */);
    CHECK(ok && h != NULL, "DuplicateHandle(-1, SAME_ATTRIBUTES) failed");
    if (h) {
        CHECK(GetHandleInformation(h, &fl) && fl == 0,
              "DuplicateHandle(-1, SAME_ATTRIBUTES) flags=%lu (want 0)", (unsigned long)fl);
        CloseHandle(h);
    }

    /* ACCESS_SYSTEM_SECURITY without SeSecurityPrivilege fails with ERROR_PRIVILEGE_NOT_HELD (1314) */
    h = (HANDLE)(uintptr_t)0x1234;
    SetLastError(0);
    ok = DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                         &h, ACCESS_SYSTEM_SECURITY | PROCESS_QUERY_LIMITED_INFORMATION, TRUE, 0);
    CHECK(!ok && GetLastError() == ERROR_PRIVILEGE_NOT_HELD && h == NULL,
          "DuplicateHandle(-1, ACCESS_SYSTEM_SECURITY) ok=%d err=%lu h=%p", ok, GetLastError(), h);
}

/* ---- 4. SIB-H17HR-9: Console screen buffer & \Device\Afd atomic flags/access ---- */
typedef NTSTATUS (NTAPI *pNtCreateFile_t)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

static void test_sib_h17hr9_console_and_afd(void)
{
    /* Console screen buffer inherit + access */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE csb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                                           &sa, CONSOLE_TEXTMODE_BUFFER, NULL);
    if (csb != INVALID_HANDLE_VALUE) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(csb, &fl) && fl == HANDLE_FLAG_INHERIT,
              "CreateConsoleScreenBuffer(inherit=TRUE) flags=%lu", (unsigned long)fl);
        CloseHandle(csb);
    }
    HANDLE csb_ro = CreateConsoleScreenBuffer(GENERIC_READ,
                                              FILE_SHARE_READ | FILE_SHARE_WRITE,
                                              NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    if (csb_ro != INVALID_HANDLE_VALUE) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(csb_ro, &fl) && fl == 0,
              "CreateConsoleScreenBuffer(inherit=FALSE) flags=%lu", (unsigned long)fl);
        SetLastError(0);
        BOOL act = SetConsoleActiveScreenBuffer(csb_ro);
        CHECK(!act && GetLastError() == ERROR_ACCESS_DENIED,
              "SetConsoleActiveScreenBuffer(GENERIC_READ) ok=%d err=%lu", act, GetLastError());
        CloseHandle(csb_ro);
    }

    /* \Device\Afd with OBJ_INHERIT vs without */
    pNtCreateFile_t pNtCreateFile = (pNtCreateFile_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile");
    CHECK(pNtCreateFile != NULL, "GetProcAddress(NtCreateFile) failed");
    if (pNtCreateFile) {
        static const WCHAR afd_path[] = L"\\Device\\Afd\\AsyncConnectHlp";
        UNICODE_STRING us;
        us.Buffer = (PWSTR)afd_path;
        us.Length = (USHORT)(wcslen(afd_path) * sizeof(WCHAR));
        us.MaximumLength = us.Length + sizeof(WCHAR);

        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &us, OBJ_INHERIT | OBJ_CASE_INSENSITIVE, NULL, NULL);
        IO_STATUS_BLOCK iosb;
        memset(&iosb, 0, sizeof(iosb));
        HANDLE afd = NULL;
        NTSTATUS st = pNtCreateFile(&afd, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
                                    NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN_IF, 0, NULL, 0);
        CHECK(st == 0 && afd != NULL, "NtCreateFile(\\Device\\Afd, OBJ_INHERIT) st=0x%lx", (unsigned long)st);
        if (st == 0 && afd) {
            DWORD fl = 0;
            CHECK(GetHandleInformation(afd, &fl) && fl == HANDLE_FLAG_INHERIT,
                  "\\Device\\Afd(OBJ_INHERIT) flags=%lu", (unsigned long)fl);
            CloseHandle(afd);
        }

        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        afd = NULL;
        st = pNtCreateFile(&afd, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
                           NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN_IF, 0, NULL, 0);
        CHECK(st == 0 && afd != NULL, "NtCreateFile(\\Device\\Afd, no inherit) st=0x%lx", (unsigned long)st);
        if (st == 0 && afd) {
            DWORD fl = 0;
            CHECK(GetHandleInformation(afd, &fl) && fl == 0,
                  "\\Device\\Afd(no inherit) flags=%lu", (unsigned long)fl);
            CloseHandle(afd);
        }
    }
}

/* ---- 5. SIB-FCAP-5: Large (>256 MiB) sparse PE GetFileMUIInfo & Begin/Update/EndUpdateResource ---- */
static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static uint16_t get16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t get32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static int write_at(HANDLE f, uint64_t off, const void *buf, DWORD len)
{
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(f, li, NULL, FILE_BEGIN)) return 0;
    DWORD w = 0;
    return WriteFile(f, buf, len, &w, NULL) && w == len;
}

static int read_at(HANDLE f, uint64_t off, void *buf, DWORD len)
{
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(f, li, NULL, FILE_BEGIN)) return 0;
    DWORD r = 0;
    return ReadFile(f, buf, len, &r, NULL) && r == len;
}

/* Build a minimal valid .rsrc blob containing:
 *   - Type="MUI", Name=1, Lang=0x0409 -> 132-byte MuiResHdr_ (sig=0xFECDFECD, ver=0x10000, file_type=1)
 *   - Type=10 (MAKEINTRESOURCEW(10)), Name=42, Lang=0x0409 -> "OLD_RES_42" (10 bytes)
 */
static DWORD build_test_rsrc(uint8_t *buf, DWORD cap, uint32_t rsrc_rva)
{
    memset(buf, 0, cap);
    /* Root dir at 0x000: 1 named ("MUI") + 1 id (10) -> 16 + 16 = 32 bytes */
    put16(buf + 0x00C, 1); /* NumberOfNamedEntries */
    put16(buf + 0x00E, 1); /* NumberOfIdEntries */
    /* Entry 0: "MUI" string at 0x0B0 -> NameDir at 0x020 */
    put32(buf + 0x010, 0x80000000u | 0x0B0u);
    put32(buf + 0x014, 0x80000000u | 0x020u);
    /* Entry 1: ID 10 (MAKEINTRESOURCEW(10)) -> NameDir at 0x038 */
    put32(buf + 0x018, 10u);
    put32(buf + 0x01C, 0x80000000u | 0x038u);

    /* NameDir for "MUI" at 0x020: 1 id (1) -> LangDir at 0x050 */
    put16(buf + 0x02E, 1);
    put32(buf + 0x030, 1u);
    put32(buf + 0x034, 0x80000000u | 0x050u);

    /* NameDir for MAKEINTRESOURCEW(10) at 0x038: 1 id (42) -> LangDir at 0x068 */
    put16(buf + 0x046, 1);
    put32(buf + 0x048, 42u);
    put32(buf + 0x04C, 0x80000000u | 0x068u);

    /* LangDir for MUI/1 at 0x050: 1 id (0x0409) -> DataEntry at 0x080 */
    put16(buf + 0x05E, 1);
    put32(buf + 0x060, 0x0409u);
    put32(buf + 0x064, 0x080u);

    /* LangDir for MAKEINTRESOURCEW(10)/42 at 0x068: 1 id (0x0409) -> DataEntry at 0x090 */
    put16(buf + 0x076, 1);
    put32(buf + 0x078, 0x0409u);
    put32(buf + 0x07C, 0x090u);

    /* DataEntry for MUI at 0x080 -> payload at 0x0C0, size 132 */
    put32(buf + 0x080, rsrc_rva + 0x0C0u);
    put32(buf + 0x084, 132u);

    /* DataEntry for MAKEINTRESOURCEW(10)/42 at 0x090 -> payload at 0x150, size 10 */
    put32(buf + 0x090, rsrc_rva + 0x150u);
    put32(buf + 0x094, 10u);

    /* String "MUI" at 0x0B0 */
    put16(buf + 0x0B0, 3);
    put16(buf + 0x0B2, 'M');
    put16(buf + 0x0B4, 'U');
    put16(buf + 0x0B6, 'I');

    /* MuiResHdr_ at 0x0C0 (132 bytes) */
    put32(buf + 0x0C0 + 0, 0xFECDFECDu); /* signature */
    put32(buf + 0x0C0 + 4, 132u);        /* size */
    put32(buf + 0x0C0 + 8, 0x00010000u); /* version */
    put32(buf + 0x0C0 + 16, 1u);         /* file_type = 1 -> MUI_FILETYPE_LANGUAGE_NEUTRAL_MAIN (2) */

    /* MAKEINTRESOURCEW(10)/42 payload at 0x150 */
    memcpy(buf + 0x150, "OLD_RES_42", 10);

    return 0x200u;
}

/* mode: 0 = .rsrc last, 1 = .rsrc middle (followed by .tail), 2 = no .rsrc */
static int create_large_sparse_pe(const WCHAR *path, int mode, uint32_t text_raw_sz)
{
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;

    uint8_t hdr[0x400];
    memset(hdr, 0, sizeof(hdr));
    /* DOS header */
    hdr[0] = 'M'; hdr[1] = 'Z';
    put32(hdr + 0x3C, 0x80u); /* e_lfanew */
    /* PE signature + COFF header at 0x80 */
    memcpy(hdr + 0x80, "PE\0\0", 4);
    put16(hdr + 0x84, 0x014Cu); /* IMAGE_FILE_MACHINE_I386 */
    uint16_t nsec = (mode == 0) ? 2 : (mode == 1) ? 3 : 1;
    put16(hdr + 0x86, nsec);
    put16(hdr + 0x94, 0xE0u); /* SizeOfOptionalHeader (PE32) */
    put16(hdr + 0x96, 0x0102u);

    /* Optional header at 0x98 */
    uint8_t *opt = hdr + 0x98;
    put16(opt + 0, 0x010Bu);     /* PE32 */
    put32(opt + 28, 0x00400000u);/* ImageBase */
    put32(opt + 32, 0x1000u);    /* SectionAlignment */
    put32(opt + 36, 0x0200u);    /* FileAlignment */
    put32(opt + 60, 0x0400u);    /* SizeOfHeaders */
    put32(opt + 92, 16u);        /* NumberOfRvaAndSizes */

    uint32_t text_va = 0x1000u;
    uint32_t text_raw = 0x0400u;
    uint32_t rsrc_va = text_va + ((text_raw_sz + 0xFFFu) & ~0xFFFu);
    uint32_t rsrc_raw = text_raw + text_raw_sz;
    uint32_t rsrc_sz = 0x0200u;
    uint32_t tail_va = rsrc_va + 0x1000u;
    uint32_t tail_raw = rsrc_raw + rsrc_sz;
    uint32_t tail_sz = 0x0200u;

    uint32_t img_sz = (mode == 2) ? rsrc_va : (mode == 0) ? tail_va : (tail_va + 0x1000u);
    put32(opt + 56, img_sz);
    if (mode != 2) {
        /* DataDirectory[2] = RESOURCE */
        put32(opt + 96 + 2 * 8, rsrc_va);
        put32(opt + 96 + 2 * 8 + 4, rsrc_sz);
    }

    /* Section table at 0x98 + 0xE0 = 0x178 */
    uint8_t *sec = hdr + 0x178;
    /* Section 0: .text */
    memcpy(sec, ".text\0\0\0", 8);
    put32(sec + 8, text_raw_sz);
    put32(sec + 12, text_va);
    put32(sec + 16, text_raw_sz);
    put32(sec + 20, text_raw);
    put32(sec + 36, 0x60000020u);

    if (mode != 2) {
        /* Section 1: .rsrc */
        uint8_t *s1 = sec + 40;
        memcpy(s1, ".rsrc\0\0\0", 8);
        put32(s1 + 8, rsrc_sz);
        put32(s1 + 12, rsrc_va);
        put32(s1 + 16, rsrc_sz);
        put32(s1 + 20, rsrc_raw);
        put32(s1 + 36, 0x40000040u);
    }
    if (mode == 1) {
        /* Section 2: .tail */
        uint8_t *s2 = sec + 80;
        memcpy(s2, ".tail\0\0\0", 8);
        put32(s2 + 8, tail_sz);
        put32(s2 + 12, tail_va);
        put32(s2 + 16, tail_sz);
        put32(s2 + 20, tail_raw);
        put32(s2 + 36, 0x40000040u);
    }

    int ok = write_at(f, 0, hdr, sizeof(hdr));
    /* Sentinels at start and near end of sparse .text */
    if (ok) ok = write_at(f, text_raw, "TEXT_HEAD_1440!!", 16);
    if (ok) ok = write_at(f, (uint64_t)text_raw + text_raw_sz - 0x100u, "TEXT_END_1440!!!", 16);

    if (ok && mode != 2) {
        uint8_t rsrc[0x200];
        build_test_rsrc(rsrc, sizeof(rsrc), rsrc_va);
        ok = write_at(f, rsrc_raw, rsrc, sizeof(rsrc));
    }
    if (ok && mode == 1) {
        uint8_t tail[0x200];
        memset(tail, 0, sizeof(tail));
        memcpy(tail, "TAIL_MAGIC_1440!", 16);
        ok = write_at(f, tail_raw, tail, sizeof(tail));
    }
    if (ok && mode == 2) {
        /* Ensure exact file size = text_raw + text_raw_sz */
        LARGE_INTEGER end_pos;
        end_pos.QuadPart = (LONGLONG)text_raw + (LONGLONG)text_raw_sz;
        ok = SetFilePointerEx(f, end_pos, NULL, FILE_BEGIN) && SetEndOfFile(f);
    }
    CloseHandle(f);
    return ok;
}

typedef BOOL (WINAPI *pGetFileMUIInfo_t)(DWORD, PCWSTR, PVOID, DWORD *);

typedef struct {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFileType;
    BYTE  pChecksum[16];
    BYTE  pServiceChecksum[16];
    DWORD dwLanguageNameOffset;
    DWORD dwTypeIDMainSize;
    DWORD dwTypeIDMainOffset;
    DWORD dwTypeNameMainOffset;
    DWORD dwTypeIDMUISize;
    DWORD dwTypeIDMUIOffset;
    DWORD dwTypeNameMUIOffset;
    BYTE  abBuffer[8];
} FILEMUIINFO_T_;

/* Simple check: search .rsrc section of PE on disk for a byte needle */
static int pe_rsrc_contains(const WCHAR *path, const char *needle, size_t nlen, uint32_t *tail_raw_out)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    uint8_t hdr[0x400];
    int found = 0;
    if (read_at(f, 0, hdr, sizeof(hdr)) && hdr[0] == 'M' && hdr[1] == 'Z') {
        uint32_t pe = get32(hdr + 0x3C);
        uint16_t nsec = get16(hdr + pe + 6);
        uint16_t optsz = get16(hdr + pe + 20);
        uint32_t sec_off = pe + 24u + optsz;
        for (uint16_t i = 0; i < nsec; i++) {
            uint8_t *s = hdr + sec_off + i * 40u;
            if (tail_raw_out && memcmp(s, ".tail\0\0\0", 8) == 0)
                *tail_raw_out = get32(s + 20);
            if (memcmp(s, ".rsrc\0\0\0", 8) == 0) {
                uint32_t rsz = get32(s + 16);
                uint32_t rptr = get32(s + 20);
                if (rsz > 0 && rsz <= 0x100000u) {
                    uint8_t *buf = (uint8_t *)malloc(rsz);
                    if (buf && read_at(f, rptr, buf, rsz)) {
                        for (uint32_t j = 0; j + nlen <= rsz; j++) {
                            if (memcmp(buf + j, needle, nlen) == 0) { found = 1; break; }
                        }
                    }
                    free(buf);
                }
            }
        }
    }
    CloseHandle(f);
    return found;
}

static void test_sib_fcap5_large_pe_mui_and_rsrc(void)
{
    WCHAR tdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW failed");

    pGetFileMUIInfo_t pGetFileMUIInfo = (pGetFileMUIInfo_t)GetProcAddress(
        GetModuleHandleW(L"kernel32.dll"), "GetFileMUIInfo");
    if (!pGetFileMUIInfo) {
        HMODULE kb = LoadLibraryW(L"kernelbase.dll");
        if (kb) pGetFileMUIInfo = (pGetFileMUIInfo_t)GetProcAddress(kb, "GetFileMUIInfo");
    }
    CHECK(pGetFileMUIInfo != NULL, "GetFileMUIInfo not found");

    const uint32_t BIG_TEXT_SZ = 0x12B00000u; /* ~299 MiB -> total PE ~300 MiB (>64 MiB and >256 MiB!) */

    /* Case A: 300 MiB PE with .rsrc as last section */
    swprintf(path, MAX_PATH, L"%s\\h17_fcap5_last_%lu.exe", tdir, GetCurrentProcessId());
    CHECK(create_large_sparse_pe(path, 0, BIG_TEXT_SZ), "create_large_sparse_pe(last) failed");

    if (pGetFileMUIInfo) {
        uint8_t buf[512];
        memset(buf, 0, sizeof(buf));
        FILEMUIINFO_T_ *mi = (FILEMUIINFO_T_ *)buf;
        mi->dwSize = sizeof(buf);
        mi->dwVersion = 1u;
        DWORD sz = sizeof(buf);
        BOOL ok = pGetFileMUIInfo(1u /* MUI_QUERY_TYPE */, path, mi, &sz);
        CHECK(ok && mi->dwFileType == 2u /* MUI_FILETYPE_LANGUAGE_NEUTRAL_MAIN */,
              "SIB-FCAP-5 GetFileMUIInfo(300 MiB PE) ok=%d type=%lu (want 2) err=%lu",
              ok, (unsigned long)mi->dwFileType, GetLastError());
    }

    HANDLE hupd = BeginUpdateResourceW(path, FALSE);
    CHECK(hupd != NULL, "SIB-FCAP-5 BeginUpdateResourceW(300 MiB PE) failed err=%lu", GetLastError());
    if (hupd) {
        static const char payload[] = "NEW_RES_1440_LAST";
        CHECK(UpdateResourceW(hupd, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(99), 0x0409,
                              (LPVOID)payload, (DWORD)strlen(payload)),
              "UpdateResourceW(last) failed err=%lu", GetLastError());
        CHECK(EndUpdateResourceW(hupd, FALSE), "EndUpdateResourceW(last) failed err=%lu", GetLastError());

        /* Verify untouched .text sentinels + preserved old resource + new resource + MUI still works */
        HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "reopen updated 300 MiB PE failed");
        if (f != INVALID_HANDLE_VALUE) {
            char s1[17] = {0}, s2[17] = {0};
            CHECK(read_at(f, 0x0400u, s1, 16) && memcmp(s1, "TEXT_HEAD_1440!!", 16) == 0,
                  "updated PE .text head corrupted");
            CHECK(read_at(f, 0x0400u + BIG_TEXT_SZ - 0x100u, s2, 16) && memcmp(s2, "TEXT_END_1440!!!", 16) == 0,
                  "updated PE .text tail corrupted");
            CloseHandle(f);
        }
        CHECK(pe_rsrc_contains(path, "OLD_RES_42", 10, NULL), "preserved OLD_RES_42 missing after update");
        CHECK(pe_rsrc_contains(path, "NEW_RES_1440_LAST", 17, NULL), "added NEW_RES_1440_LAST missing after update");
        if (pGetFileMUIInfo) {
            uint8_t buf[512];
            memset(buf, 0, sizeof(buf));
            FILEMUIINFO_T_ *mi = (FILEMUIINFO_T_ *)buf;
            mi->dwSize = sizeof(buf);
            mi->dwVersion = 1u;
            DWORD sz = sizeof(buf);
            BOOL ok = pGetFileMUIInfo(1u, path, mi, &sz);
            CHECK(ok && mi->dwFileType == 2u, "GetFileMUIInfo after EndUpdateResource failed type=%lu", (unsigned long)mi->dwFileType);
        }
    }
    DeleteFileW(path);

    /* Case B: 300 MiB PE with .rsrc in middle (followed by .tail) + growth shifting .tail */
    swprintf(path, MAX_PATH, L"%s\\h17_fcap5_mid_%lu.exe", tdir, GetCurrentProcessId());
    CHECK(create_large_sparse_pe(path, 1, BIG_TEXT_SZ), "create_large_sparse_pe(mid) failed");
    hupd = BeginUpdateResourceW(path, FALSE);
    CHECK(hupd != NULL, "SIB-FCAP-5 BeginUpdateResourceW(300 MiB mid) failed err=%lu", GetLastError());
    if (hupd) {
        char big_res[2048];
        memset(big_res, 'Z', sizeof(big_res));
        memcpy(big_res, "MID_GROW_1440!", 14);
        CHECK(UpdateResourceW(hupd, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(101), 0x0409, big_res, sizeof(big_res)),
              "UpdateResourceW(mid) failed");
        CHECK(EndUpdateResourceW(hupd, FALSE), "EndUpdateResourceW(mid) failed err=%lu", GetLastError());

        uint32_t tail_raw = 0;
        CHECK(pe_rsrc_contains(path, "MID_GROW_1440!", 14, &tail_raw), "mid updated resource missing");
        CHECK(tail_raw > 0x0400u + BIG_TEXT_SZ + 0x0200u, "mid .tail PointerToRawData did not shift (0x%x)", tail_raw);
        HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            char tbuf[17] = {0};
            CHECK(read_at(f, tail_raw, tbuf, 16) && memcmp(tbuf, "TAIL_MAGIC_1440!", 16) == 0,
                  "mid .tail data corrupted at shifted offset 0x%x", tail_raw);
            CloseHandle(f);
        }
    }
    DeleteFileW(path);

    /* Case C: 300 MiB PE with NO existing .rsrc section -> appends new .rsrc section */
    swprintf(path, MAX_PATH, L"%s\\h17_fcap5_none_%lu.exe", tdir, GetCurrentProcessId());
    CHECK(create_large_sparse_pe(path, 2, BIG_TEXT_SZ), "create_large_sparse_pe(none) failed");
    hupd = BeginUpdateResourceW(path, TRUE);
    CHECK(hupd != NULL, "SIB-FCAP-5 BeginUpdateResourceW(300 MiB none) failed err=%lu", GetLastError());
    if (hupd) {
        static const char p3[] = "ADDED_NEW_RSRC_SEC";
        CHECK(UpdateResourceW(hupd, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(7), 0x0409, (LPVOID)p3, (DWORD)strlen(p3)),
              "UpdateResourceW(none) failed");
        CHECK(EndUpdateResourceW(hupd, FALSE), "EndUpdateResourceW(none) failed err=%lu", GetLastError());
        CHECK(pe_rsrc_contains(path, "ADDED_NEW_RSRC_SEC", 18, NULL), "new .rsrc section data missing");
    }
    DeleteFileW(path);
}

int main(void)
{
    test_h17e2_cs_debug_info();
    test_sib_h17hr1_dup_resurrection();
    test_sib_h17hr7_dup_self_proc();
    test_sib_h17hr9_console_and_afd();
    test_sib_fcap5_large_pe_mui_and_rsrc();

    if (g_fail) {
        printf("TEST_H17_SYNCHDL_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H17_SYNCHDL_1440 OK\n");
    return 0;
}

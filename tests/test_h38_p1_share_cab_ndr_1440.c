/*
 * Bug Hunt 38 P1 Share + Cabinet + NDR Ext regression test (w1440-h38-p1-share-cab-ndr):
 *   1. src/share.cpp (H38-FS-01, H38-FS-08, H37-DLK-05):
 *      - others_range() EINTR retry under heavy SIG_SUSPEND traffic (share conflicts preserved)
 *      - init_lock_dir() suspend-safe blocking OFD lock (SuspendThread never stalls)
 *      - tt_share_link() symlink hardlink + concurrent rename stress (tt_file_path_dup, no UAF)
 *   2. src/cabinet.cpp & src/cab.cpp (H38-COM-09):
 *      - FDIIsCabinet post-AppCall raw write hardening (VirtualProtect RO / VirtualFree inside callback)
 *        + RW->RO page-straddling zero-clobber check
 *      - fci_emit_one_cabinet SEH unwind from pfnfcis & pfnwrite (cab vector + strings freed via UnwindUndo)
 *      - cab.cpp round-trip extraction + malformed high-count truncated header safety
 *   3. src/ndr_ext.cpp (H38-COM-10):
 *      - All 12+ flagged NDR exports probed against NOACCESS, RO, and RW->RO page-straddling pointers
 *        with zero host SIGSEGV and zero partial RW clobbers, plus happy-path parity checks.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ---- Dual-arch SEH helper (triggers real RtlUnwindEx/RtlUnwind -> tt::UnwindUndo) ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static BYTE *g_na_page = NULL;
static BYTE *g_ro_page = NULL;
static BYTE *g_straddle = NULL; /* 2 pages: [0..4095] RW (0xA5), [4096..8191] RO (0x5A) */

static void reset_straddle(void)
{
    memset(g_straddle, 0xA5, 4096);
}

static int straddle_rw_untouched(void)
{
    for (int i = 0; i < 4096; i++) {
        if (g_straddle[i] != 0xA5) return 0;
    }
    return 1;
}

/* ============================================================================
 * 1. share.cpp: H38-FS-01, H38-FS-08, H37-DLK-05
 * ============================================================================ */
struct share_ctx {
    WCHAR dir[MAX_PATH];
    WCHAR file_a[MAX_PATH];
    WCHAR file_b[MAX_PATH];
    volatile LONG stop;
    volatile LONG conflict_misses;
    volatile LONG ops;
};

static DWORD WINAPI share_worker(LPVOID arg)
{
    struct share_ctx *ctx = (struct share_ctx *)arg;
    HANDLE h_excl = CreateFileW(ctx->file_a, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h_excl == INVALID_HANDLE_VALUE) {
        InterlockedIncrement(&ctx->conflict_misses);
        return 1;
    }
    for (int i = 0; i < 120 && !InterlockedCompareExchange(&ctx->stop, 0, 0); i++) {
        HANDLE h2 = CreateFileW(ctx->file_a, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h2 != INVALID_HANDLE_VALUE) {
            CloseHandle(h2);
            InterlockedIncrement(&ctx->conflict_misses);
        }
        HANDLE h3 = CreateFileW(ctx->file_a, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h3 != INVALID_HANDLE_VALUE) CloseHandle(h3);
        else InterlockedIncrement(&ctx->conflict_misses);
        InterlockedIncrement(&ctx->ops);
    }
    CloseHandle(h_excl);
    return 0;
}

struct link_ctx {
    WCHAR dir[MAX_PATH];
    WCHAR src[MAX_PATH];
    volatile LONG stop;
};

static DWORD WINAPI link_renamer(LPVOID arg)
{
    struct link_ctx *ctx = (struct link_ctx *)arg;
    WCHAR alt[MAX_PATH];
    wsprintfW(alt, L"%ls\\sym_alt", ctx->dir);
    for (int i = 0; i < 80 && !InterlockedCompareExchange(&ctx->stop, 0, 0); i++) {
        MoveFileExW(ctx->src, alt, MOVEFILE_REPLACE_EXISTING);
        MoveFileExW(alt, ctx->src, MOVEFILE_REPLACE_EXISTING);
    }
    return 0;
}

static void test_share(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW failed");
    struct share_ctx sctx;
    memset(&sctx, 0, sizeof(sctx));
    wsprintfW(sctx.dir, L"%ls\\tt_h38_share_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sctx.dir, NULL);
    wsprintfW(sctx.file_a, L"%ls\\a.dat", sctx.dir);
    wsprintfW(sctx.file_b, L"%ls\\b.dat", sctx.dir);

    HANDLE hf = CreateFileW(sctx.file_a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create a.dat failed (%lu)", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "hello", 5, &wr, NULL);
        CloseHandle(hf);
    }

    /* Hammer worker with SuspendThread/ResumeThread (SIG_SUSPEND -> EINTR) during share checks */
    HANDLE th = CreateThread(NULL, 0, share_worker, &sctx, 0, NULL);
    CHECK(th != NULL, "CreateThread share_worker failed");
    if (th) {
        for (int i = 0; i < 40; i++) {
            if (WaitForSingleObject(th, 0) == WAIT_OBJECT_0) break;
            DWORD sc = SuspendThread(th);
            if (sc != (DWORD)-1) {
                Sleep(1);
                ResumeThread(th);
            }
        }
        DWORD wr = WaitForSingleObject(th, 10000);
        CHECK(wr == WAIT_OBJECT_0, "share_worker stalled (wr=%lu)", (unsigned long)wr);
        CloseHandle(th);
    }
    CHECK(sctx.conflict_misses == 0, "share conflict enforcement missed %ld times under SIG_SUSPEND",
          (long)sctx.conflict_misses);
    CHECK(sctx.ops >= 120, "share_worker ops=%ld", (long)sctx.ops);

    /* H38-FS-08: symlink hard-link vs concurrent rename stress */
    struct link_ctx lctx;
    memset(&lctx, 0, sizeof(lctx));
    lstrcpyW(lctx.dir, sctx.dir);
    wsprintfW(lctx.src, L"%ls\\sym_src", sctx.dir);
    /* Create symlink (fallback to regular file if unprivileged on real Windows) */
    if (!CreateSymbolicLinkW(lctx.src, sctx.file_a, 0x2 /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */)) {
        HANDLE h = CreateFileW(lctx.src, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    HANDLE rth = CreateThread(NULL, 0, link_renamer, &lctx, 0, NULL);
    WCHAR dst[MAX_PATH];
    for (int i = 0; i < 60; i++) {
        wsprintfW(dst, L"%ls\\lnk_%d", sctx.dir, i & 7);
        DeleteFileW(dst);
        CreateHardLinkW(dst, lctx.src, NULL);
        DeleteFileW(dst);
    }
    InterlockedExchange(&lctx.stop, 1);
    if (rth) {
        CHECK(WaitForSingleObject(rth, 10000) == WAIT_OBJECT_0, "link_renamer stalled");
        CloseHandle(rth);
    }

    WCHAR alt[MAX_PATH];
    wsprintfW(alt, L"%ls\\sym_alt", sctx.dir);
    DeleteFileW(alt);
    DeleteFileW(lctx.src);
    DeleteFileW(sctx.file_a);
    DeleteFileW(sctx.file_b);
    RemoveDirectoryW(sctx.dir);
}

/* ============================================================================
 * 2. cabinet.cpp & cab.cpp: H38-COM-09
 * ============================================================================ */
typedef struct { int erfOper, erfType; BOOL fError; } MY_ERF;
typedef struct {
    LONG cb;
    LONG cbFolderThresh;
    UINT cbReserveCFHeader;
    UINT cbReserveCFFolder;
    UINT cbReserveCFData;
    int iCab;
    int iDisk;
    int fFailOnIncompressible;
    USHORT setID;
    char szDisk[256];
    char szCab[256];
    char szCabPath[256];
} MY_CCAB;
typedef struct {
    LONG cbCabinet;
    USHORT cFolders, cFiles, setID, iCabinet;
    BOOL fReserve, hasprev, hasnext;
} MY_FDICABINETINFO;
typedef struct {
    LONG cb;
    char *psz1, *psz2, *psz3;
    void *pv;
    INT_PTR hf;
    USHORT date, time, attribs, setID, iCabinet, iFolder;
    int fdie;
} MY_FDINOTIFICATION;

typedef void *(__cdecl *pfn_fdi_alloc)(ULONG);
typedef void (__cdecl *pfn_fdi_free)(void *);
typedef INT_PTR (__cdecl *pfn_fdi_open)(char *, int, int);
typedef UINT (__cdecl *pfn_fdi_rw)(INT_PTR, void *, UINT);
typedef int (__cdecl *pfn_fdi_close)(INT_PTR);
typedef LONG (__cdecl *pfn_fdi_seek)(INT_PTR, LONG, int);
typedef INT_PTR (__cdecl *pfn_fdi_notify)(int, MY_FDINOTIFICATION *);

typedef void *(__cdecl *pfn_FDICreate)(pfn_fdi_alloc, pfn_fdi_free, pfn_fdi_open, pfn_fdi_rw, pfn_fdi_rw, pfn_fdi_close, pfn_fdi_seek, int, MY_ERF *);
typedef BOOL (__cdecl *pfn_FDIIsCabinet)(void *, INT_PTR, MY_FDICABINETINFO *);
typedef BOOL (__cdecl *pfn_FDICopy)(void *, char *, char *, int, pfn_fdi_notify, void *, void *);
typedef BOOL (__cdecl *pfn_FDIDestroy)(void *);

typedef int (__cdecl *pfn_fci_file_placed)(MY_CCAB *, char *, LONG, BOOL, void *);
typedef void *(__cdecl *pfn_fci_alloc)(ULONG);
typedef void (__cdecl *pfn_fci_free)(void *);
typedef INT_PTR (__cdecl *pfn_fci_open)(char *, int, int, int *, void *);
typedef UINT (__cdecl *pfn_fci_rw)(INT_PTR, void *, UINT, int *, void *);
typedef int (__cdecl *pfn_fci_close)(INT_PTR, int *, void *);
typedef LONG (__cdecl *pfn_fci_seek)(INT_PTR, LONG, int, int *, void *);
typedef int (__cdecl *pfn_fci_delete)(char *, int *, void *);
typedef BOOL (__cdecl *pfn_fci_temp)(char *, int, void *);
typedef BOOL (__cdecl *pfn_fci_gnc)(MY_CCAB *, ULONG, void *);
typedef LONG (__cdecl *pfn_fci_status)(UINT, ULONG, ULONG, void *);
typedef INT_PTR (__cdecl *pfn_fci_oi)(char *, USHORT *, USHORT *, USHORT *, int *, void *);

typedef void *(__cdecl *pfn_FCICreate)(MY_ERF *, pfn_fci_file_placed, pfn_fci_alloc, pfn_fci_free,
                                       pfn_fci_open, pfn_fci_rw, pfn_fci_rw, pfn_fci_close,
                                       pfn_fci_seek, pfn_fci_delete, pfn_fci_temp, MY_CCAB *, void *);
typedef BOOL (__cdecl *pfn_FCIAddFile)(void *, char *, char *, BOOL, pfn_fci_gnc, pfn_fci_status, pfn_fci_oi, USHORT);
typedef BOOL (__cdecl *pfn_FCIFlushCabinet)(void *, BOOL, pfn_fci_gnc, pfn_fci_status);
typedef BOOL (__cdecl *pfn_FCIDestroy)(void *);

struct mem_cab {
    BYTE *data;
    size_t len;
    size_t cap;
    size_t pos;
    int close_count;
    int open_count;
    int raise_on_status_cab;
    int status_cab_count;
    int raise_on_write;
    /* FDI callback side-effects on info pointer */
    void *protect_info_page;
    int free_info_page;
    int did_side_effect;
    /* Input file payload for FCIAddFile */
    const BYTE *src_data;
    size_t src_len;
    size_t src_pos;
    /* Extracted output for FDICopy */
    BYTE *ext_data;
    size_t ext_len;
    size_t ext_cap;
};

static struct mem_cab g_cab;

static void *__cdecl cb_alloc(ULONG cb) { return malloc(cb ? cb : 1); }
static void __cdecl cb_free(void *p) { free(p); }

static int __cdecl cb_fci_placed(MY_CCAB *pccab, char *name, LONG cb, BOOL cont, void *pv)
{
    (void)pccab; (void)name; (void)cb; (void)cont; (void)pv;
    return 0;
}
static INT_PTR __cdecl cb_fci_open(char *name, int oflag, int pmode, int *err, void *pv)
{
    (void)oflag; (void)pmode; (void)err; (void)pv;
    if (strcmp(name, "SRC_IN") == 0) {
        g_cab.src_pos = 0;
        return 100;
    }
    g_cab.open_count++;
    g_cab.len = 0;
    g_cab.pos = 0;
    return 200;
}
static UINT __cdecl cb_fci_read(INT_PTR hf, void *buf, UINT cb, int *err, void *pv)
{
    (void)err; (void)pv;
    if (hf == 100) {
        size_t rem = g_cab.src_len - g_cab.src_pos;
        UINT take = cb < rem ? cb : (UINT)rem;
        if (take) memcpy(buf, g_cab.src_data + g_cab.src_pos, take);
        g_cab.src_pos += take;
        return take;
    }
    return 0;
}
static UINT __cdecl cb_fci_write(INT_PTR hf, void *buf, UINT cb, int *err, void *pv)
{
    (void)err; (void)pv;
    if (hf == 200) {
        if (g_cab.raise_on_write) {
            RaiseException(0xE0001440u, 0, 0, NULL);
        }
        if (g_cab.pos + cb > g_cab.cap) {
            size_t ncap = (g_cab.pos + cb) * 2 + 4096;
            BYTE *nb = (BYTE *)realloc(g_cab.data, ncap);
            if (!nb) return (UINT)-1;
            g_cab.data = nb;
            g_cab.cap = ncap;
        }
        memcpy(g_cab.data + g_cab.pos, buf, cb);
        g_cab.pos += cb;
        if (g_cab.pos > g_cab.len) g_cab.len = g_cab.pos;
        return cb;
    }
    return cb;
}
static int __cdecl cb_fci_close(INT_PTR hf, int *err, void *pv)
{
    (void)err; (void)pv;
    if (hf == 200) g_cab.close_count++;
    return 0;
}
static LONG __cdecl cb_fci_seek(INT_PTR hf, LONG dist, int seektype, int *err, void *pv)
{
    (void)err; (void)pv;
    if (hf == 100) {
        size_t np = (seektype == 0) ? (size_t)dist : (seektype == 1 ? g_cab.src_pos + dist : g_cab.src_len + dist);
        g_cab.src_pos = np;
        return (LONG)np;
    }
    return 0;
}
static int __cdecl cb_fci_delete(char *name, int *err, void *pv) { (void)name; (void)err; (void)pv; return 0; }
static BOOL __cdecl cb_fci_temp(char *name, int cb, void *pv)
{
    (void)pv;
    if (cb > 8) strcpy(name, "TMP0");
    return TRUE;
}
static BOOL __cdecl cb_fci_gnc(MY_CCAB *pccab, ULONG cbPrev, void *pv)
{
    (void)cbPrev; (void)pv;
    strcpy(pccab->szCab, "next.cab");
    strcpy(pccab->szDisk, "Disk2");
    return TRUE;
}
static LONG __cdecl cb_fci_status(UINT type, ULONG cb1, ULONG cb2, void *pv)
{
    (void)cb1; (void)cb2; (void)pv;
    if (type == 2 /* statusCabinet */) {
        g_cab.status_cab_count++;
        if (g_cab.raise_on_status_cab && g_cab.status_cab_count >= g_cab.raise_on_status_cab) {
            RaiseException(0xE0001440u, 0, 0, NULL);
        }
    }
    return 0;
}
static INT_PTR __cdecl cb_fci_oi(char *name, USHORT *date, USHORT *time, USHORT *attribs, int *err, void *pv)
{
    *date = 0x5421; *time = 0x0000; *attribs = 0;
    return cb_fci_open(name, 0, 0, err, pv);
}

static INT_PTR __cdecl cb_fdi_open(char *name, int oflag, int pmode)
{
    (void)name; (void)oflag; (void)pmode;
    g_cab.pos = 0;
    return 300;
}
static UINT __cdecl cb_fdi_read(INT_PTR hf, void *buf, UINT cb)
{
    (void)hf;
    if (g_cab.protect_info_page && !g_cab.did_side_effect) {
        g_cab.did_side_effect = 1;
        if (g_cab.free_info_page) {
            VirtualFree(g_cab.protect_info_page, 0, MEM_RELEASE);
        } else {
            DWORD old = 0;
            VirtualProtect(g_cab.protect_info_page, 4096, PAGE_READONLY, &old);
        }
    }
    if (g_cab.pos >= g_cab.len) return 0;
    size_t rem = g_cab.len - g_cab.pos;
    UINT take = cb < rem ? cb : (UINT)rem;
    memcpy(buf, g_cab.data + g_cab.pos, take);
    g_cab.pos += take;
    return take;
}
static UINT __cdecl cb_fdi_write(INT_PTR hf, void *buf, UINT cb)
{
    (void)hf;
    if (g_cab.ext_len + cb > g_cab.ext_cap) {
        size_t ncap = (g_cab.ext_len + cb) * 2 + 4096;
        BYTE *nb = (BYTE *)realloc(g_cab.ext_data, ncap);
        if (!nb) return (UINT)-1;
        g_cab.ext_data = nb;
        g_cab.ext_cap = ncap;
    }
    memcpy(g_cab.ext_data + g_cab.ext_len, buf, cb);
    g_cab.ext_len += cb;
    return cb;
}
static int __cdecl cb_fdi_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl cb_fdi_seek(INT_PTR hf, LONG dist, int seektype)
{
    (void)hf;
    size_t np = (seektype == 0) ? (size_t)dist : (seektype == 1 ? g_cab.pos + dist : g_cab.len + dist);
    g_cab.pos = np;
    return (LONG)np;
}
static INT_PTR __cdecl cb_fdi_notify(int fdint, MY_FDINOTIFICATION *pfdin)
{
    (void)pfdin;
    if (fdint == 2 /* fdintCOPY_FILE */) return 400;
    if (fdint == 3 /* fdintCLOSE_FILE_INFO */) return TRUE;
    return 0;
}

struct fci_unwind_arg {
    pfn_FCIFlushCabinet flush_fn;
    void *hfci;
};
static void call_fci_flush(void *p)
{
    struct fci_unwind_arg *a = (struct fci_unwind_arg *)p;
    a->flush_fn(a->hfci, FALSE, cb_fci_gnc, cb_fci_status);
}

static void test_cabinet(void)
{
    HMODULE mod = LoadLibraryA("cabinet.dll");
    CHECK(mod != NULL, "LoadLibrary(cabinet.dll) failed");
    if (!mod) return;

    pfn_FCICreate pFCICreate = (pfn_FCICreate)GetProcAddress(mod, "FCICreate");
    pfn_FCIAddFile pFCIAddFile = (pfn_FCIAddFile)GetProcAddress(mod, "FCIAddFile");
    pfn_FCIFlushCabinet pFCIFlushCabinet = (pfn_FCIFlushCabinet)GetProcAddress(mod, "FCIFlushCabinet");
    pfn_FCIDestroy pFCIDestroy = (pfn_FCIDestroy)GetProcAddress(mod, "FCIDestroy");
    pfn_FDICreate pFDICreate = (pfn_FDICreate)GetProcAddress(mod, "FDICreate");
    pfn_FDIIsCabinet pFDIIsCabinet = (pfn_FDIIsCabinet)GetProcAddress(mod, "FDIIsCabinet");
    pfn_FDICopy pFDICopy = (pfn_FDICopy)GetProcAddress(mod, "FDICopy");
    pfn_FDIDestroy pFDIDestroy = (pfn_FDIDestroy)GetProcAddress(mod, "FDIDestroy");
    CHECK(pFCICreate && pFCIAddFile && pFCIFlushCabinet && pFCIDestroy &&
          pFDICreate && pFDIIsCabinet && pFDICopy && pFDIDestroy, "cabinet exports missing");
    if (!pFCICreate || !pFDICreate) return;

    /* Prepare 128 KiB deterministic payload */
    const size_t payload_len = 128 * 1024;
    BYTE *payload = (BYTE *)malloc(payload_len);
    CHECK(payload != NULL, "malloc payload failed");
    for (size_t i = 0; i < payload_len; i++) payload[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

    memset(&g_cab, 0, sizeof(g_cab));
    g_cab.src_data = payload;
    g_cab.src_len = payload_len;

    /* 2a. fci_emit_one_cabinet & fci_flush_cabinet_impl split SEH unwind (cab + split state UnwindUndo) */
    for (int mode = 0; mode < 3; mode++) {
        MY_ERF erf;
        MY_CCAB ccab;
        memset(&erf, 0, sizeof(erf));
        memset(&ccab, 0, sizeof(ccab));
        ccab.cb = (mode == 2) ? 4096 : 0x7FFFFFFF;
        ccab.cbFolderThresh = 0x7FFFFFFF;
        ccab.setID = 1440;
        strcpy(ccab.szCab, "unwind_test_cabinet_long_name_0123456789.cab");
        strcpy(ccab.szCabPath, "C:\\tmp\\cab_unwind_path_0123456789\\");
        strcpy(ccab.szDisk, "Disk_Unwind_0123456789");

        void *hfci = pFCICreate(&erf, cb_fci_placed, cb_alloc, cb_free,
                                cb_fci_open, cb_fci_read, cb_fci_write, cb_fci_close,
                                cb_fci_seek, cb_fci_delete, cb_fci_temp, &ccab, NULL);
        CHECK(hfci != NULL, "FCICreate (mode=%d) failed", mode);
        if (hfci) {
            g_cab.raise_on_status_cab = 0;
            g_cab.status_cab_count = 0;
            g_cab.raise_on_write = 0;
            CHECK(pFCIAddFile(hfci, (char *)"SRC_IN", (char *)"payload.bin", FALSE, cb_fci_gnc, cb_fci_status, cb_fci_oi,
                              (mode == 2) ? 0 /* NONE -> 4 x 32KiB blocks */ : 1 /* MSZIP */),
                  "FCIAddFile (mode=%d) failed", mode);
            g_cab.open_count = 0;
            g_cab.close_count = 0;
            g_cab.status_cab_count = 0;
            g_cab.raise_on_status_cab = (mode == 0) ? 1 : (mode == 2) ? 2 : 0;
            g_cab.raise_on_write = (mode == 1);
            struct fci_unwind_arg uarg = { pFCIFlushCabinet, hfci };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_fci_flush, &uarg, &sn);
            CHECK(caught == 1 && sn.code == 0xE0001440u,
                  "FCI flush SEH unwind (mode=%d): caught=%d code=0x%lx", mode, caught, (unsigned long)sn.code);
            if (mode == 1) {
                CHECK(g_cab.open_count == 1 && g_cab.close_count == 1,
                      "FCI write SEH unwind handle cleanup: open=%d close=%d", g_cab.open_count, g_cab.close_count);
            }
            if (mode == 2) {
                CHECK(g_cab.status_cab_count == 2 && g_cab.open_count == 1 && g_cab.close_count == 1,
                      "FCI split SEH unwind: status_cab=%d open=%d close=%d",
                      g_cab.status_cab_count, g_cab.open_count, g_cab.close_count);
            }
            g_cab.raise_on_status_cab = 0;
            g_cab.raise_on_write = 0;
            CHECK(pFCIDestroy(hfci), "FCIDestroy after SEH unwind (mode=%d) failed", mode);
        }
    }

    /* 2b. Normal FCI emit -> valid cabinet bytes in g_cab.data */
    {
        MY_ERF erf;
        MY_CCAB ccab;
        memset(&erf, 0, sizeof(erf));
        memset(&ccab, 0, sizeof(ccab));
        ccab.cb = 0x7FFFFFFF;
        ccab.cbFolderThresh = 0x7FFFFFFF;
        ccab.setID = 1440;
        ccab.cbReserveCFHeader = 16;
        ccab.cbReserveCFFolder = 4;
        ccab.cbReserveCFData = 4;
        strcpy(ccab.szCab, "good.cab");
        strcpy(ccab.szCabPath, "");
        strcpy(ccab.szDisk, "Disk1");
        void *hfci = pFCICreate(&erf, cb_fci_placed, cb_alloc, cb_free,
                                cb_fci_open, cb_fci_read, cb_fci_write, cb_fci_close,
                                cb_fci_seek, cb_fci_delete, cb_fci_temp, &ccab, NULL);
        CHECK(hfci != NULL, "FCICreate normal failed");
        if (hfci) {
            CHECK(pFCIAddFile(hfci, (char *)"SRC_IN", (char *)"payload.bin", FALSE, cb_fci_gnc, cb_fci_status, cb_fci_oi, 1),
                  "FCIAddFile normal failed");
            CHECK(pFCIFlushCabinet(hfci, FALSE, cb_fci_gnc, cb_fci_status), "FCIFlushCabinet normal failed");
            CHECK(pFCIDestroy(hfci), "FCIDestroy normal failed");
        }
        CHECK(g_cab.len > 64 && memcmp(g_cab.data, "MSCF", 4) == 0, "emitted cab invalid (len=%u)", (unsigned)g_cab.len);
    }

    /* 2c. FDIIsCabinet normal, RW->RO straddle zero-clobber, and post-AppCall VirtualProtect/VirtualFree */
    {
        MY_ERF erf;
        memset(&erf, 0, sizeof(erf));
        void *hfdi = pFDICreate(cb_alloc, cb_free, cb_fdi_open, cb_fdi_read, cb_fdi_write, cb_fdi_close, cb_fdi_seek, 1, &erf);
        CHECK(hfdi != NULL, "FDICreate failed");
        if (hfdi) {
            /* Normal */
            MY_FDICABINETINFO info;
            memset(&info, 0, sizeof(info));
            g_cab.pos = 0;
            g_cab.protect_info_page = NULL;
            g_cab.did_side_effect = 0;
            BOOL ok = pFDIIsCabinet(hfdi, 300, &info);
            CHECK(ok == TRUE && info.cbCabinet == (LONG)g_cab.len && info.cFolders == 1 && info.cFiles == 1 &&
                  info.setID == 1440 && info.fReserve == TRUE,
                  "FDIIsCabinet normal mismatch: ok=%d cb=%ld f=%u files=%u set=%u res=%d",
                  ok, (long)info.cbCabinet, info.cFolders, info.cFiles, info.setID, info.fReserve);

            /* RW->RO page straddle: must fail with ZERO clobber in RW half */
            reset_straddle();
            MY_FDICABINETINFO *straddle_info = (MY_FDICABINETINFO *)(g_straddle + 4096 - 8);
            g_cab.pos = 0;
            ok = pFDIIsCabinet(hfdi, 300, straddle_info);
            CHECK(ok == FALSE, "FDIIsCabinet straddle unexpectedly succeeded");
            CHECK(straddle_rw_untouched(), "FDIIsCabinet straddle clobbered RW half!");

            /* Post-AppCall VirtualProtect -> PAGE_READONLY inside read callback */
            BYTE *vp_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(vp_page != NULL, "VirtualAlloc vp_page failed");
            if (vp_page) {
                memset(vp_page, 0xA5, 4096);
                g_cab.pos = 0;
                g_cab.protect_info_page = vp_page;
                g_cab.free_info_page = 0;
                g_cab.did_side_effect = 0;
                ok = pFDIIsCabinet(hfdi, 300, (MY_FDICABINETINFO *)vp_page);
                CHECK(ok == FALSE && g_cab.did_side_effect == 1,
                      "FDIIsCabinet post-AppCall RO: ok=%d side=%d", ok, g_cab.did_side_effect);
                CHECK(vp_page[0] == 0xA5 && vp_page[sizeof(MY_FDICABINETINFO) - 1] == 0xA5,
                      "FDIIsCabinet post-AppCall RO clobbered page!");
                VirtualFree(vp_page, 0, MEM_RELEASE);
            }

            /* Post-AppCall VirtualFree inside read callback */
            BYTE *vf_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(vf_page != NULL, "VirtualAlloc vf_page failed");
            if (vf_page) {
                g_cab.pos = 0;
                g_cab.protect_info_page = vf_page;
                g_cab.free_info_page = 1;
                g_cab.did_side_effect = 0;
                ok = pFDIIsCabinet(hfdi, 300, (MY_FDICABINETINFO *)vf_page);
                CHECK(ok == FALSE && g_cab.did_side_effect == 1,
                      "FDIIsCabinet post-AppCall VirtualFree: ok=%d side=%d", ok, g_cab.did_side_effect);
            }
            g_cab.protect_info_page = NULL;
            g_cab.free_info_page = 0;

            /* FDICopy full extraction round-trip */
            g_cab.pos = 0;
            g_cab.ext_len = 0;
            ok = pFDICopy(hfdi, (char *)"good.cab", (char *)"", 0, cb_fdi_notify, NULL, NULL);
            CHECK(ok == TRUE && g_cab.ext_len == payload_len && memcmp(g_cab.ext_data, payload, payload_len) == 0,
                  "FDICopy round-trip mismatch: ok=%d ext_len=%u", ok, (unsigned)g_cab.ext_len);

            /* Truncated cab claiming 65535 folders & 65535 files (exercises cab.cpp try_vec_grow paths cleanly) */
            BYTE bad_hdr[36];
            memset(bad_hdr, 0, sizeof(bad_hdr));
            memcpy(bad_hdr, "MSCF", 4);
            bad_hdr[8] = 36;
            bad_hdr[16] = 36;
            bad_hdr[24] = 3;
            bad_hdr[25] = 1;
            bad_hdr[26] = 0xFF; bad_hdr[27] = 0xFF; /* 65535 folders */
            bad_hdr[28] = 0xFF; bad_hdr[29] = 0xFF; /* 65535 files */
            BYTE *saved_data = g_cab.data;
            size_t saved_len = g_cab.len;
            g_cab.data = bad_hdr;
            g_cab.len = sizeof(bad_hdr);
            g_cab.pos = 0;
            ok = pFDIIsCabinet(hfdi, 300, &info);
            CHECK(ok == FALSE, "FDIIsCabinet on truncated 65535-folder cab should fail");
            g_cab.data = saved_data;
            g_cab.len = saved_len;

            CHECK(pFDIDestroy(hfdi), "FDIDestroy failed");
        }
    }

    free(g_cab.data);
    free(g_cab.ext_data);
    free(payload);
}

/* ============================================================================
 * 3. ndr_ext.cpp: H38-COM-10 (12+ NDR exports)
 * ============================================================================ */
typedef void (WINAPI *pfn_NdrFixedArrayBufferSize)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
typedef ULONG (WINAPI *pfn_NdrFixedArrayMemorySize)(PMIDL_STUB_MESSAGE, PFORMAT_STRING);
typedef unsigned char *(WINAPI *pfn_NdrConformantArrayUnmarshall)(PMIDL_STUB_MESSAGE, unsigned char **, PFORMAT_STRING, unsigned char);
typedef unsigned char *(WINAPI *pfn_NdrNonConformantStringUnmarshall)(PMIDL_STUB_MESSAGE, unsigned char **, PFORMAT_STRING, unsigned char);
typedef void (WINAPI *pfn_NdrByteCountPointerBufferSize)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
typedef void (WINAPI *pfn_NdrConvert2)(PMIDL_STUB_MESSAGE, PFORMAT_STRING, LONG);
typedef void (WINAPI *pfn_NdrConvert)(PMIDL_STUB_MESSAGE, PFORMAT_STRING);
typedef void (WINAPI *pfn_NdrCorrelationInitialize)(PMIDL_STUB_MESSAGE, void *, ULONG, ULONG);
typedef void (WINAPI *pfn_NdrCorrelationPass)(PMIDL_STUB_MESSAGE);
typedef void (WINAPI *pfn_NdrCorrelationFree)(PMIDL_STUB_MESSAGE);
typedef RPC_STATUS (WINAPI *pfn_NdrMapCommAndFaultStatus)(PMIDL_STUB_MESSAGE, ULONG *, ULONG *, RPC_STATUS);
typedef void (WINAPI *pfn_NdrClientInitializeNew)(PRPC_MESSAGE, PMIDL_STUB_MESSAGE, PMIDL_STUB_DESC, unsigned int);
typedef unsigned char *(WINAPI *pfn_NdrServerInitializeNew)(PRPC_MESSAGE, PMIDL_STUB_MESSAGE, PMIDL_STUB_DESC);
typedef unsigned char *(WINAPI *pfn_NdrGetBuffer)(PMIDL_STUB_MESSAGE, ULONG, RPC_BINDING_HANDLE);
typedef void (WINAPI *pfn_NdrFreeBuffer)(PMIDL_STUB_MESSAGE);
typedef unsigned char *(WINAPI *pfn_NdrSendReceive)(PMIDL_STUB_MESSAGE, unsigned char *);
typedef void (WINAPI *pfn_NdrSimpleTypeMarshall)(PMIDL_STUB_MESSAGE, unsigned char *, unsigned char);
typedef void (WINAPI *pfn_NdrSimpleTypeUnmarshall)(PMIDL_STUB_MESSAGE, unsigned char *, unsigned char);
typedef void (WINAPI *pfn_NdrPointerBufferSize)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
typedef unsigned char *(WINAPI *pfn_NdrPointerUnmarshall)(PMIDL_STUB_MESSAGE, unsigned char **, PFORMAT_STRING, unsigned char);
typedef ULONG (WINAPI *pfn_NdrPointerMemorySize)(PMIDL_STUB_MESSAGE, PFORMAT_STRING);
typedef void (WINAPI *pfn_NdrPointerFree)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
typedef void (WINAPI *pfn_NdrSimpleStructBufferSize)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
typedef ULONG (WINAPI *pfn_NdrSimpleStructMemorySize)(PMIDL_STUB_MESSAGE, PFORMAT_STRING);
typedef ULONG (WINAPI *pfn_NdrUserMarshalMemorySize)(PMIDL_STUB_MESSAGE, PFORMAT_STRING);
typedef void *(WINAPI *pfn_NdrAllocate)(PMIDL_STUB_MESSAGE, size_t);

static BYTE *g_alloc_protect_sm = NULL;
static void *WINAPI cb_ndr_alloc_protect_ro(size_t sz)
{
    void *p = HeapAlloc(GetProcessHeap(), 0, sz ? sz : 1);
    if (g_alloc_protect_sm) {
        DWORD oldp = 0;
        VirtualProtect(g_alloc_protect_sm, 4096, PAGE_READONLY, &oldp);
    }
    return p;
}

struct ndr_call_ctx {
    int op;
    void *fn;
    void *a1, *a2, *a3;
    ULONG u1, u2;
};

static void ndr_trampoline(void *p)
{
    struct ndr_call_ctx *c = (struct ndr_call_ctx *)p;
    switch (c->op) {
    case 1: ((pfn_NdrFixedArrayBufferSize)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (unsigned char *)c->a2, (PFORMAT_STRING)c->a3); break;
    case 2: ((pfn_NdrFixedArrayMemorySize)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (PFORMAT_STRING)c->a2); break;
    case 3: ((pfn_NdrConformantArrayUnmarshall)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (unsigned char **)c->a2, (PFORMAT_STRING)c->a3, (unsigned char)c->u1); break;
    case 4: ((pfn_NdrNonConformantStringUnmarshall)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (unsigned char **)c->a2, (PFORMAT_STRING)c->a3, (unsigned char)c->u1); break;
    case 5: ((pfn_NdrByteCountPointerBufferSize)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (unsigned char *)c->a2, (PFORMAT_STRING)c->a3); break;
    case 6: ((pfn_NdrClientInitializeNew)c->fn)((PRPC_MESSAGE)c->a1, (PMIDL_STUB_MESSAGE)c->a2, (PMIDL_STUB_DESC)c->a3, (unsigned int)c->u1); break;
    case 7: ((pfn_NdrServerInitializeNew)c->fn)((PRPC_MESSAGE)c->a1, (PMIDL_STUB_MESSAGE)c->a2, (PMIDL_STUB_DESC)c->a3); break;
    case 8: ((pfn_NdrGetBuffer)c->fn)((PMIDL_STUB_MESSAGE)c->a1, c->u1, (RPC_BINDING_HANDLE)c->a2); break;
    case 9: ((pfn_NdrSendReceive)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (unsigned char *)c->a2); break;
    case 10: ((pfn_NdrSimpleTypeMarshall)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (unsigned char *)c->a2, (unsigned char)c->u1); break;
    case 11: ((pfn_NdrSimpleTypeUnmarshall)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (unsigned char *)c->a2, (unsigned char)c->u1); break;
    case 12: ((pfn_NdrPointerBufferSize)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (unsigned char *)c->a2, (PFORMAT_STRING)c->a3); break;
    case 13: ((pfn_NdrPointerUnmarshall)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (unsigned char **)c->a2, (PFORMAT_STRING)c->a3, (unsigned char)c->u1); break;
    case 14: ((pfn_NdrPointerMemorySize)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (PFORMAT_STRING)c->a2); break;
    case 15: ((pfn_NdrSimpleStructBufferSize)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (unsigned char *)c->a2, (PFORMAT_STRING)c->a3); break;
    case 16: ((pfn_NdrSimpleStructMemorySize)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (PFORMAT_STRING)c->a2); break;
    case 17: ((pfn_NdrUserMarshalMemorySize)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (PFORMAT_STRING)c->a2); break;
    case 18: ((pfn_NdrAllocate)c->fn)((PMIDL_STUB_MESSAGE)c->a1, (size_t)c->u1); break;
    default: break;
    }
}

static DWORD call_ndr_expect_raise(int op, void *fn, void *a1, void *a2, void *a3, ULONG u1)
{
    struct ndr_call_ctx ctx = { op, fn, a1, a2, a3, u1, 0 };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(ndr_trampoline, &ctx, &sn);
    return caught ? sn.code : 0;
}

static void test_ndr(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary(rpcrt4.dll) failed");
    if (!rpc) return;

    pfn_NdrFixedArrayBufferSize pFixedBufSz = (pfn_NdrFixedArrayBufferSize)GetProcAddress(rpc, "NdrFixedArrayBufferSize");
    pfn_NdrFixedArrayMemorySize pFixedMemSz = (pfn_NdrFixedArrayMemorySize)GetProcAddress(rpc, "NdrFixedArrayMemorySize");
    pfn_NdrConformantArrayUnmarshall pCArrayUnm = (pfn_NdrConformantArrayUnmarshall)GetProcAddress(rpc, "NdrConformantArrayUnmarshall");
    pfn_NdrNonConformantStringUnmarshall pNCStrUnm = (pfn_NdrNonConformantStringUnmarshall)GetProcAddress(rpc, "NdrNonConformantStringUnmarshall");
    pfn_NdrByteCountPointerBufferSize pByteCntBufSz = (pfn_NdrByteCountPointerBufferSize)GetProcAddress(rpc, "NdrByteCountPointerBufferSize");
    pfn_NdrConvert2 pConvert2 = (pfn_NdrConvert2)GetProcAddress(rpc, "NdrConvert2");
    pfn_NdrConvert pConvert = (pfn_NdrConvert)GetProcAddress(rpc, "NdrConvert");
    pfn_NdrCorrelationInitialize pCorrInit = (pfn_NdrCorrelationInitialize)GetProcAddress(rpc, "NdrCorrelationInitialize");
    pfn_NdrCorrelationPass pCorrPass = (pfn_NdrCorrelationPass)GetProcAddress(rpc, "NdrCorrelationPass");
    pfn_NdrCorrelationFree pCorrFree = (pfn_NdrCorrelationFree)GetProcAddress(rpc, "NdrCorrelationFree");
    pfn_NdrMapCommAndFaultStatus pMapCF = (pfn_NdrMapCommAndFaultStatus)GetProcAddress(rpc, "NdrMapCommAndFaultStatus");
    pfn_NdrClientInitializeNew pClientInit = (pfn_NdrClientInitializeNew)GetProcAddress(rpc, "NdrClientInitializeNew");
    pfn_NdrServerInitializeNew pServerInit = (pfn_NdrServerInitializeNew)GetProcAddress(rpc, "NdrServerInitializeNew");
    pfn_NdrGetBuffer pGetBuf = (pfn_NdrGetBuffer)GetProcAddress(rpc, "NdrGetBuffer");
    pfn_NdrFreeBuffer pFreeBuf = (pfn_NdrFreeBuffer)GetProcAddress(rpc, "NdrFreeBuffer");
    pfn_NdrSendReceive pSendRecv = (pfn_NdrSendReceive)GetProcAddress(rpc, "NdrSendReceive");
    pfn_NdrSimpleTypeMarshall pSimpleMar = (pfn_NdrSimpleTypeMarshall)GetProcAddress(rpc, "NdrSimpleTypeMarshall");
    pfn_NdrSimpleTypeUnmarshall pSimpleUnm = (pfn_NdrSimpleTypeUnmarshall)GetProcAddress(rpc, "NdrSimpleTypeUnmarshall");
    pfn_NdrPointerBufferSize pPtrBufSz = (pfn_NdrPointerBufferSize)GetProcAddress(rpc, "NdrPointerBufferSize");
    pfn_NdrPointerUnmarshall pPtrUnm = (pfn_NdrPointerUnmarshall)GetProcAddress(rpc, "NdrPointerUnmarshall");
    pfn_NdrPointerMemorySize pPtrMemSz = (pfn_NdrPointerMemorySize)GetProcAddress(rpc, "NdrPointerMemorySize");
    pfn_NdrPointerFree pPtrFree = (pfn_NdrPointerFree)GetProcAddress(rpc, "NdrPointerFree");
    pfn_NdrSimpleStructBufferSize pSSBufSz = (pfn_NdrSimpleStructBufferSize)GetProcAddress(rpc, "NdrSimpleStructBufferSize");
    pfn_NdrSimpleStructMemorySize pSSMemSz = (pfn_NdrSimpleStructMemorySize)GetProcAddress(rpc, "NdrSimpleStructMemorySize");
    pfn_NdrUserMarshalMemorySize pUMMemSz = (pfn_NdrUserMarshalMemorySize)GetProcAddress(rpc, "NdrUserMarshalMemorySize");
    pfn_NdrAllocate pNdrAlloc = (pfn_NdrAllocate)GetProcAddress(rpc, "NdrAllocate");

    CHECK(pFixedBufSz && pFixedMemSz && pCArrayUnm && pNCStrUnm && pByteCntBufSz &&
          pConvert2 && pConvert && pCorrInit && pCorrPass && pCorrFree &&
          pMapCF && pClientInit && pServerInit && pGetBuf && pFreeBuf && pSendRecv &&
          pSimpleMar && pSimpleUnm && pPtrBufSz && pPtrUnm && pPtrMemSz && pPtrFree &&
          pSSBufSz && pSSMemSz && pUMMemSz && pNdrAlloc,
          "one or more NDR exports missing");
    if (!pFixedBufSz || !pClientInit) return;

    MIDL_STUB_MESSAGE sm;
    RPC_MESSAGE msg;
    MIDL_STUB_DESC desc;
    memset(&sm, 0, sizeof(sm));
    memset(&msg, 0, sizeof(msg));
    memset(&desc, 0, sizeof(desc));

    const unsigned char fmt_zero[4] = { 0, 0, 0, 0 };
    const unsigned char fmt_carray[16] = {
        0x1b /* FC_CARRAY */, 0x03 /* align4 */, 0x04, 0x00 /* esize=4 */,
        0x28, 0x00, 0x00, 0x00 /* corr */, 0x08 /* FC_LONG */, 0x5b /* FC_END */
    };
    unsigned char wire[32];
    memset(wire, 0, sizeof(wire));
    wire[0] = 2; /* count = 2 */
    wire[4] = 0x11; wire[8] = 0x22;

    /* 3a. NdrFixedArrayBufferSize & NdrByteCountPointerBufferSize */
    CHECK(call_ndr_expect_raise(1, (void *)pFixedBufSz, &sm, wire, g_na_page, 0) == RPC_S_INVALID_ARG,
          "NdrFixedArrayBufferSize(na fmt) should raise RPC_S_INVALID_ARG");
    CHECK(call_ndr_expect_raise(1, (void *)pFixedBufSz, g_na_page, wire, (void *)fmt_zero, 0) == RPC_S_INVALID_ARG,
          "NdrFixedArrayBufferSize(na m) should raise RPC_S_INVALID_ARG");
    CHECK(call_ndr_expect_raise(1, (void *)pFixedBufSz, g_ro_page, wire, (void *)fmt_zero, 0) == RPC_S_INVALID_ARG,
          "NdrFixedArrayBufferSize(ro m) should raise RPC_S_INVALID_ARG");
    CHECK(call_ndr_expect_raise(5, (void *)pByteCntBufSz, &sm, wire, g_na_page, 0) == RPC_S_INVALID_ARG,
          "NdrByteCountPointerBufferSize(na fmt) should raise RPC_S_INVALID_ARG");
    pFixedBufSz(&sm, wire, fmt_zero); /* happy path: fc==0 returns cleanly */

    /* 3b. NdrFixedArrayMemorySize */
    CHECK(call_ndr_expect_raise(2, (void *)pFixedMemSz, g_na_page, (void *)fmt_zero, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrFixedArrayMemorySize(na m) should raise RPC_S_INVALID_ARG");
    CHECK(call_ndr_expect_raise(2, (void *)pFixedMemSz, &sm, g_na_page, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrFixedArrayMemorySize(na fmt) should raise RPC_S_INVALID_ARG");
    sm.Buffer = NULL;
    sm.MemorySize = 123;
    CHECK(pFixedMemSz(&sm, fmt_zero) == 123, "NdrFixedArrayMemorySize happy path failed");

    /* 3c. NdrConformantArrayUnmarshall */
    memset(&sm, 0, sizeof(sm));
    sm.Buffer = wire;
    sm.BufferStart = wire;
    sm.BufferEnd = wire + sizeof(wire);
    sm.IsClient = 0;
    unsigned char *arr_out = NULL;
    CHECK(call_ndr_expect_raise(3, (void *)pCArrayUnm, g_na_page, &arr_out, (void *)fmt_carray, 0) == RPC_S_INVALID_ARG,
          "NdrConformantArrayUnmarshall(na m) failed");
    CHECK(call_ndr_expect_raise(3, (void *)pCArrayUnm, &sm, g_na_page, (void *)fmt_carray, 0) == RPC_S_INVALID_ARG,
          "NdrConformantArrayUnmarshall(na pp) failed");
    CHECK(call_ndr_expect_raise(3, (void *)pCArrayUnm, &sm, &arr_out, g_na_page, 0) == RPC_S_INVALID_ARG,
          "NdrConformantArrayUnmarshall(na f) failed");
    reset_straddle();
    CHECK(call_ndr_expect_raise(3, (void *)pCArrayUnm, &sm, g_straddle + 4096 - 2, (void *)fmt_carray, 0) == RPC_S_INVALID_ARG,
          "NdrConformantArrayUnmarshall(straddle pp) failed");
    CHECK(straddle_rw_untouched(), "NdrConformantArrayUnmarshall clobbered straddle RW half");
    /* Truncated format string right before NOACCESS page (pp_loc unreadable) */
    BYTE *fmt_edge = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (fmt_edge) {
        DWORD oldp = 0;
        VirtualProtect(fmt_edge + 4096, 4096, PAGE_NOACCESS, &oldp);
        fmt_edge[4095] = 0x1b; /* FC_CARRAY at very last byte before NOACCESS */
        sm.Buffer = wire;
        sm.BufferStart = wire;
        sm.BufferEnd = wire + sizeof(wire);
        arr_out = NULL;
        CHECK(call_ndr_expect_raise(3, (void *)pCArrayUnm, &sm, &arr_out, fmt_edge + 4095, 0) == RPC_S_INVALID_ARG,
              "NdrConformantArrayUnmarshall(edge fmt) should raise RPC_S_INVALID_ARG");
        VirtualFree(fmt_edge, 0, MEM_RELEASE);
    }
    /* Happy path */
    sm.Buffer = wire;
    sm.BufferStart = wire;
    sm.BufferEnd = wire + sizeof(wire);
    arr_out = NULL;
    pCArrayUnm(&sm, &arr_out, fmt_carray, 0);
    CHECK(arr_out == wire + 4 && sm.Buffer == wire + 12, "NdrConformantArrayUnmarshall happy path mismatch");

    /* 3d. NdrNonConformantStringUnmarshall */
    CHECK(call_ndr_expect_raise(4, (void *)pNCStrUnm, &sm, g_na_page, (void *)fmt_zero, 1) == RPC_S_INVALID_ARG,
          "NdrNonConformantStringUnmarshall(na pp) failed");
    reset_straddle();
    CHECK(call_ndr_expect_raise(4, (void *)pNCStrUnm, &sm, g_straddle + 4096 - 2, (void *)fmt_zero, 1) == RPC_S_INVALID_ARG,
          "NdrNonConformantStringUnmarshall(straddle pp) failed");
    CHECK(straddle_rw_untouched(), "NdrNonConformantStringUnmarshall clobbered straddle RW half");

    /* 3e. NdrConvert2 / NdrConvert */
    pConvert2((PMIDL_STUB_MESSAGE)g_na_page, fmt_zero, 1);
    pConvert((PMIDL_STUB_MESSAGE)g_na_page, fmt_zero);
    sm.RpcMsg = (PRPC_MESSAGE)g_na_page;
    pConvert2(&sm, fmt_zero, 1);
    msg.DataRepresentation = 0x00000010u;
    sm.RpcMsg = &msg;
    pConvert2(&sm, fmt_zero, 1);
    CHECK(1, "NdrConvert2/NdrConvert survived invalid pointers");

    /* 3f. NdrCorrelationInitialize / Pass / Free */
    pCorrInit((PMIDL_STUB_MESSAGE)g_na_page, NULL, 0, 0);
    pCorrInit((PMIDL_STUB_MESSAGE)g_ro_page, NULL, 0, 0);
    reset_straddle();
    pCorrInit((PMIDL_STUB_MESSAGE)(g_straddle + 4096 - 8), NULL, 0, 0);
    CHECK(straddle_rw_untouched(), "NdrCorrelationInitialize clobbered straddle m");
    memset(&sm, 0, sizeof(sm));
    reset_straddle();
    pCorrInit(&sm, g_straddle + 4096 - 4, 64, 1);
    CHECK(straddle_rw_untouched() && sm.CorrDespIncrement == 0 && sm.pCorrInfo == NULL,
          "NdrCorrelationInitialize clobbered straddle mem or mutated m");
    pCorrPass((PMIDL_STUB_MESSAGE)g_na_page);
    pCorrFree((PMIDL_STUB_MESSAGE)g_na_page);
    pCorrFree((PMIDL_STUB_MESSAGE)g_ro_page);
    reset_straddle();
    pCorrFree((PMIDL_STUB_MESSAGE)(g_straddle + 4096 - 8));
    CHECK(straddle_rw_untouched(), "NdrCorrelationFree clobbered straddle m");
    /* Happy path */
    BYTE corr_buf[64];
    memset(corr_buf, 0, sizeof(corr_buf));
    memset(&sm, 0, sizeof(sm));
    pCorrInit(&sm, corr_buf, sizeof(corr_buf), 7);
    CHECK(sm.CorrDespIncrement == 2 && sm.pCorrInfo == (void *)corr_buf, "NdrCorrelationInitialize happy path failed");
    pCorrPass(&sm);
    pCorrFree(&sm);
    CHECK(sm.pCorrInfo == NULL, "NdrCorrelationFree happy path failed");

    /* 3g. NdrMapCommAndFaultStatus */
    CHECK(pMapCF(&sm, (ULONG *)g_na_page, NULL, 1722 /* RPC_S_SERVER_UNAVAILABLE */) == RPC_S_INVALID_ARG,
          "NdrMapCommAndFaultStatus(na comm) failed");
    CHECK(pMapCF(&sm, NULL, (ULONG *)g_na_page, (RPC_STATUS)0x80004005u) == RPC_S_INVALID_ARG,
          "NdrMapCommAndFaultStatus(na fault) failed");
    reset_straddle();
    CHECK(pMapCF(&sm, (ULONG *)(g_straddle + 4096 - 2), NULL, 1722) == RPC_S_INVALID_ARG,
          "NdrMapCommAndFaultStatus(straddle comm) failed");
    CHECK(straddle_rw_untouched(), "NdrMapCommAndFaultStatus clobbered straddle comm RW half!");
    reset_straddle();
    CHECK(pMapCF(&sm, NULL, (ULONG *)(g_straddle + 4096 - 2), (RPC_STATUS)0x80004005u) == RPC_S_INVALID_ARG,
          "NdrMapCommAndFaultStatus(straddle fault) failed");
    CHECK(straddle_rw_untouched(), "NdrMapCommAndFaultStatus clobbered straddle fault RW half!");
    ULONG comm_out = 0, fault_out = 0;
    CHECK(pMapCF(&sm, &comm_out, &fault_out, 1722) == RPC_S_OK && comm_out == 1722 && fault_out == 0,
          "NdrMapCommAndFaultStatus happy comm failed");
    CHECK(pMapCF(&sm, &comm_out, &fault_out, (RPC_STATUS)0x80004005u) == RPC_S_OK && fault_out == 0x80004005u,
          "NdrMapCommAndFaultStatus happy fault failed");

    /* 3h. NdrClientInitializeNew */
    CHECK(call_ndr_expect_raise(6, (void *)pClientInit, g_na_page, &sm, &desc, 1) == RPC_S_INVALID_ARG,
          "NdrClientInitializeNew(na msg) failed");
    CHECK(call_ndr_expect_raise(6, (void *)pClientInit, &msg, g_na_page, &desc, 1) == RPC_S_INVALID_ARG,
          "NdrClientInitializeNew(na sm) failed");
    CHECK(call_ndr_expect_raise(6, (void *)pClientInit, &msg, &sm, g_na_page, 1) == RPC_S_INVALID_ARG,
          "NdrClientInitializeNew(na desc) failed");
    reset_straddle();
    CHECK(call_ndr_expect_raise(6, (void *)pClientInit, g_straddle + 4096 - 8, &sm, &desc, 1) == RPC_S_INVALID_ARG,
          "NdrClientInitializeNew(straddle msg) failed");
    CHECK(straddle_rw_untouched(), "NdrClientInitializeNew clobbered straddle msg!");
    /* Also verify msg is NOT clobbered when sm is RO/straddle */
    memset(&msg, 0xCC, sizeof(msg));
    reset_straddle();
    CHECK(call_ndr_expect_raise(6, (void *)pClientInit, &msg, g_straddle + 4096 - 8, &desc, 1) == RPC_S_INVALID_ARG,
          "NdrClientInitializeNew(straddle sm) failed");
    CHECK(straddle_rw_untouched() && msg.DataRepresentation == 0xCCCCCCCCu,
          "NdrClientInitializeNew clobbered msg or straddle sm!");
    /* Happy path */
    memset(&msg, 0, sizeof(msg));
    memset(&sm, 0, sizeof(sm));
    memset(&desc, 0, sizeof(desc));
    desc.RpcInterfaceInformation = (void *)(uintptr_t)0x12340000u;
    pClientInit(&msg, &sm, &desc, 5);
    CHECK(msg.ProcNum == (5u | 0x8000u) && msg.DataRepresentation == 0x10u &&
          msg.RpcInterfaceInformation == desc.RpcInterfaceInformation &&
          sm.RpcMsg == &msg && sm.IsClient == 1 && sm.StubDesc == &desc,
          "NdrClientInitializeNew happy path mismatch");

    /* 3i. NdrServerInitializeNew */
    CHECK(call_ndr_expect_raise(7, (void *)pServerInit, g_na_page, &sm, &desc, 0) == RPC_S_INVALID_ARG,
          "NdrServerInitializeNew(na msg) failed");
    CHECK(call_ndr_expect_raise(7, (void *)pServerInit, &msg, g_na_page, &desc, 0) == RPC_S_INVALID_ARG,
          "NdrServerInitializeNew(na sm) failed");
    CHECK(call_ndr_expect_raise(7, (void *)pServerInit, &msg, &sm, g_na_page, 0) == RPC_S_INVALID_ARG,
          "NdrServerInitializeNew(na desc) failed");
    reset_straddle();
    CHECK(call_ndr_expect_raise(7, (void *)pServerInit, &msg, g_straddle + 4096 - 8, &desc, 0) == RPC_S_INVALID_ARG,
          "NdrServerInitializeNew(straddle sm) failed");
    CHECK(straddle_rw_untouched(), "NdrServerInitializeNew clobbered straddle sm!");
    memset(&msg, 0, sizeof(msg));
    msg.Buffer = wire;
    msg.BufferLength = sizeof(wire);
    pServerInit(&msg, &sm, &desc);
    CHECK(sm.IsClient == 0 && sm.Buffer == wire && sm.BufferEnd == wire + sizeof(wire),
          "NdrServerInitializeNew happy path mismatch");

    /* 3j. NdrGetBuffer / NdrFreeBuffer / NdrSendReceive */
    CHECK(call_ndr_expect_raise(8, (void *)pGetBuf, g_na_page, NULL, NULL, 16) == RPC_S_INVALID_ARG,
          "NdrGetBuffer(na sm) failed");
    sm.RpcMsg = (PRPC_MESSAGE)g_na_page;
    CHECK(call_ndr_expect_raise(8, (void *)pGetBuf, &sm, NULL, NULL, 16) == RPC_S_INVALID_ARG,
          "NdrGetBuffer(na RpcMsg) failed");
    reset_straddle();
    sm.RpcMsg = (PRPC_MESSAGE)(g_straddle + 4096 - 8);
    CHECK(call_ndr_expect_raise(8, (void *)pGetBuf, &sm, NULL, NULL, 16) == RPC_S_INVALID_ARG,
          "NdrGetBuffer(straddle RpcMsg) failed");
    CHECK(straddle_rw_untouched(), "NdrGetBuffer clobbered straddle RpcMsg!");

    pFreeBuf((PMIDL_STUB_MESSAGE)g_na_page);
    pFreeBuf((PMIDL_STUB_MESSAGE)g_ro_page);
    reset_straddle();
    pFreeBuf((PMIDL_STUB_MESSAGE)(g_straddle + 4096 - 8));
    CHECK(straddle_rw_untouched(), "NdrFreeBuffer clobbered straddle sm!");
    memset(&sm, 0, sizeof(sm));
    sm.RpcMsg = (PRPC_MESSAGE)g_na_page;
    pFreeBuf(&sm);

    CHECK(call_ndr_expect_raise(9, (void *)pSendRecv, g_na_page, NULL, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrSendReceive(na sm) failed");
    sm.RpcMsg = (PRPC_MESSAGE)g_na_page;
    CHECK(call_ndr_expect_raise(9, (void *)pSendRecv, &sm, NULL, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrSendReceive(na RpcMsg) failed");
    reset_straddle();
    sm.RpcMsg = (PRPC_MESSAGE)(g_straddle + 4096 - 8);
    CHECK(call_ndr_expect_raise(9, (void *)pSendRecv, &sm, NULL, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrSendReceive(straddle RpcMsg) failed");
    CHECK(straddle_rw_untouched(), "NdrSendReceive clobbered straddle RpcMsg!");

    /* 3k. Review siblings: SimpleType, Pointer, SimpleStruct, UserMarshal, NdrAllocate */
    const unsigned char fmt_rp_long[4] = { 0x11 /* FC_RP */, 0x08 /* FC_SIMPLE_POINTER */, 0x08 /* FC_LONG */, 0x5b };
    memset(&sm, 0, sizeof(sm));
    sm.Buffer = wire;
    sm.BufferStart = wire;
    sm.BufferEnd = wire + sizeof(wire);
    CHECK(call_ndr_expect_raise(10, (void *)pSimpleMar, g_na_page, wire, NULL, 0x08) == RPC_S_INVALID_ARG,
          "NdrSimpleTypeMarshall(na m) failed");
    CHECK(call_ndr_expect_raise(10, (void *)pSimpleMar, &sm, g_na_page, NULL, 0x08) == RPC_S_INVALID_ARG,
          "NdrSimpleTypeMarshall(na mem) failed");
    CHECK(call_ndr_expect_raise(11, (void *)pSimpleUnm, g_na_page, wire, NULL, 0x08) == RPC_S_INVALID_ARG,
          "NdrSimpleTypeUnmarshall(na m) failed");
    reset_straddle();
    CHECK(call_ndr_expect_raise(11, (void *)pSimpleUnm, &sm, g_straddle + 4096 - 2, NULL, 0x08) == RPC_S_INVALID_ARG,
          "NdrSimpleTypeUnmarshall(straddle mem) failed");
    CHECK(straddle_rw_untouched(), "NdrSimpleTypeUnmarshall clobbered straddle mem!");

    CHECK(call_ndr_expect_raise(12, (void *)pPtrBufSz, g_na_page, wire, (void *)fmt_rp_long, 0) == RPC_S_INVALID_ARG,
          "NdrPointerBufferSize(na m) failed");
    CHECK(call_ndr_expect_raise(12, (void *)pPtrBufSz, &sm, wire, g_na_page, 0) == RPC_S_INVALID_ARG,
          "NdrPointerBufferSize(na f) failed");
    CHECK(call_ndr_expect_raise(13, (void *)pPtrUnm, g_na_page, &arr_out, (void *)fmt_rp_long, 0) == RPC_S_INVALID_ARG,
          "NdrPointerUnmarshall(na m) failed");
    CHECK(call_ndr_expect_raise(13, (void *)pPtrUnm, &sm, g_na_page, (void *)fmt_rp_long, 0) == RPC_S_INVALID_ARG,
          "NdrPointerUnmarshall(na pp) failed");
    CHECK(call_ndr_expect_raise(13, (void *)pPtrUnm, &sm, &arr_out, g_na_page, 0) == RPC_S_INVALID_ARG,
          "NdrPointerUnmarshall(na f) failed");
    reset_straddle();
    CHECK(call_ndr_expect_raise(13, (void *)pPtrUnm, &sm, g_straddle + 4096 - 2, (void *)fmt_rp_long, 0) == RPC_S_INVALID_ARG,
          "NdrPointerUnmarshall(straddle pp) failed");
    CHECK(straddle_rw_untouched(), "NdrPointerUnmarshall clobbered straddle pp!");
    CHECK(call_ndr_expect_raise(14, (void *)pPtrMemSz, g_na_page, (void *)fmt_rp_long, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrPointerMemorySize(na m) failed");
    CHECK(call_ndr_expect_raise(14, (void *)pPtrMemSz, &sm, g_na_page, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrPointerMemorySize(na f) failed");
    pPtrFree((PMIDL_STUB_MESSAGE)g_na_page, wire, fmt_rp_long);
    pPtrFree(&sm, wire, g_na_page);

    CHECK(call_ndr_expect_raise(15, (void *)pSSBufSz, g_na_page, wire, (void *)fmt_zero, 0) == RPC_S_INVALID_ARG,
          "NdrSimpleStructBufferSize(na m) failed");
    CHECK(call_ndr_expect_raise(15, (void *)pSSBufSz, &sm, wire, g_na_page, 0) == RPC_S_INVALID_ARG,
          "NdrSimpleStructBufferSize(na f) failed");
    CHECK(call_ndr_expect_raise(16, (void *)pSSMemSz, g_na_page, (void *)fmt_zero, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrSimpleStructMemorySize(na m) failed");
    CHECK(call_ndr_expect_raise(16, (void *)pSSMemSz, &sm, g_na_page, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrSimpleStructMemorySize(na f) failed");
    CHECK(call_ndr_expect_raise(17, (void *)pUMMemSz, g_na_page, (void *)fmt_zero, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrUserMarshalMemorySize(na m) failed");
    CHECK(call_ndr_expect_raise(17, (void *)pUMMemSz, &sm, g_na_page, NULL, 0) == RPC_S_INVALID_ARG,
          "NdrUserMarshalMemorySize(na f) failed");

    CHECK(call_ndr_expect_raise(18, (void *)pNdrAlloc, g_na_page, NULL, NULL, 32) == RPC_S_INVALID_ARG,
          "NdrAllocate(na m) failed");
    CHECK(call_ndr_expect_raise(18, (void *)pNdrAlloc, g_ro_page, NULL, NULL, 32) == RPC_S_INVALID_ARG,
          "NdrAllocate(ro m) failed");
    /* NdrAllocate post-AppCall reprotect RO of m */
    BYTE *sm_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (sm_page) {
        PMIDL_STUB_MESSAGE psm = (PMIDL_STUB_MESSAGE)sm_page;
        memset(psm, 0, sizeof(*psm));
        psm->pfnAllocate = cb_ndr_alloc_protect_ro;
        g_alloc_protect_sm = sm_page;
        CHECK(call_ndr_expect_raise(18, (void *)pNdrAlloc, psm, NULL, NULL, 32) == RPC_S_INVALID_ARG,
              "NdrAllocate(post-AppCall RO m) failed");
        g_alloc_protect_sm = NULL;
        VirtualFree(sm_page, 0, MEM_RELEASE);
    }
    /* NdrAllocate happy path */
    memset(&sm, 0, sizeof(sm));
    void *ap = pNdrAlloc(&sm, 32);
    CHECK(ap != NULL && sm.pMemoryList != NULL, "NdrAllocate happy path failed");
}

int main(void)
{
    DWORD oldp = 0;
    g_na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_straddle = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_na_page && g_ro_page && g_straddle, "VirtualAlloc setup failed");
    if (!g_na_page || !g_ro_page || !g_straddle) return 1;

    memset(g_ro_page, 0x5A, 4096);
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    memset(g_straddle, 0xA5, 4096);
    memset(g_straddle + 4096, 0x5A, 4096);
    VirtualProtect(g_straddle + 4096, 4096, PAGE_READONLY, &oldp);

    test_share();
    test_cabinet();
    test_ndr();

    VirtualFree(g_na_page, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_straddle, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H38_P1_SHARE_CAB_NDR_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H38_P1_SHARE_CAB_NDR_1440 OK (%d checks)\n", g_checks);
    return 0;
}

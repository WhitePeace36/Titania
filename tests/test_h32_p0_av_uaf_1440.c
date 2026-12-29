/*
 * Dual-arch regression tests for Bug Hunt 32 P0/P1 AV/UAF/Unwind wave w1440-h32-p0-av-uaf:
 *   1. src/xps.cpp (H32-AV-01 P0 + H32-UNIFY-06 P2):
 *      - FileHandleStream::CopyTo pins `this` across guest IStream::Write AppCalls
 *        (release-last-ref during chunk 1 completes multi-chunk copy without UAF;
 *         SEH unwind after release-last-ref exits cleanly).
 *      - SeekableBufferStream::SetSize rejects impossible overcommit sizes with E_OUTOFMEMORY.
 *   2. src/dbghelp.cpp (H32-AV-03 P1 + H32-SC-10 P2):
 *      - _NT_SYMBOL_PATH > 1400 chars preserved in default_search_path (no 1024-char truncation).
 *      - USERPROFILE > MAX_PATH & SymSetHomeDirectory{,W} > 1200 chars preserved without truncation.
 *      - SymLoadModuleExW, SymGetFileLineOffsets64, SymGetSource{Var,File}FromToken{,W}
 *        concurrent PAGE_NOACCESS/PAGE_READONLY stress without host-fatal fault or deadlock.
 *   3. src/opcservices.cpp (H32-AV-03 P1):
 *      - PartContentStream::Stat, PartSet::PartExists, RelationshipSet::RelationshipExists
 *        concurrent PAGE_READONLY stress without host-fatal fault or deadlock.
 *   4. src/qmgr.cpp (H32-AV-03 P1):
 *      - BitsJob::GetProperty invalid-id default branch writes off-lock under concurrent PAGE_READONLY stress.
 *   5. src/snmp_net_ext.cpp (H32-AV-03 P1 + H32-UNIFY-02 P1):
 *      - SnmpStartup / SnmpGetTranslateMode / SnmpGetRetransmitMode off-lock writes under PAGE_READONLY stress.
 *      - WSDCreateDeviceHost / WSDCreateHttpTransport reject non-executable COM vtable slots and
 *        survive guest Release() SEH unwind in Terminate() and host Release() without leaking sibling services.
 *   6. src/dmusic.cpp (H32-AV-06 P1):
 *      - DirectMusicSegment8::GetParam & SetParam SEH unwind inside guest track callback releases all track refs.
 *   7. src/cabinet.cpp (H32-AV-06 P1):
 *      - FCIDestroy SEH unwind inside fn_close with long heap temp_path still runs fn_free cleanly.
 *      - Compress SEH unwind inside custom guest Free callback cleans up without leaking CompObj.
 *   8. src/directml.cpp (H32-AV-06 P1):
 *      - RecordDispatch staging readback/upload paths: BoxVec offs + DispatchState staged vectors +
 *        SEH unwind inside staging CopyBufferRegion leaves Map/Unmap balanced.
 *   9. src/msvfw32.cpp (H32-AV-06 P1):
 *      - DrawDibBegin & DrawDibDraw SEH unwind inside guest ICM codec unlocks op_mtx and does not leak headers.
 *  10. src/user32_pointer.cpp (H32-AV-07 P1):
 *      - InjectTouchInput & InjectSyntheticPointerInput handle invalid pointers (ERROR_NOACCESS) and valid inputs.
 *  11. src/odbc32.cpp (H32-AV-07 P1 + H32-UNIFY-08 P2):
 *      - SQLGetInstalledDrivers probes lpszBuf upfront (unmapped/RO -> FALSE without abort).
 *      - Registry ODBC driver values > 1200 chars & long driver names > 600 chars are not silently dropped.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <initguid.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H32_TEST 0xE0003201u

/* ---- Dual-arch real SEH unwind helper (RtlUnwindEx / RtlUnwind) ---- */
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

/* ---- Concurrent VirtualProtect flipper helper for H32-AV-03 ---- */
typedef struct {
    void *page;
    DWORD ro_prot;
    volatile LONG stop;
} ProtFlipCtx;

static DWORD WINAPI prot_flip_thread(void *arg)
{
    ProtFlipCtx *c = (ProtFlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, c->ro_prot, &oldp);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ============================================================================
 * 1. src/xps.cpp: H32-AV-01 P0 (FileHandleStream::CopyTo this-pin) + H32-UNIFY-06
 * ============================================================================ */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    IStream *src_to_release;
    int chunks_seen;
    ULONG bytes_written;
    int throw_on_chunk;
} XpsDestStream;

static HRESULT WINAPI xds_qi(IStream *s, REFIID r, void **o)
{
    (void)r;
    if (!o) return E_POINTER;
    *o = s;
    InterlockedIncrement(&((XpsDestStream *)s)->refs);
    return S_OK;
}
static ULONG WINAPI xds_add(IStream *s) { return (ULONG)InterlockedIncrement(&((XpsDestStream *)s)->refs); }
static ULONG WINAPI xds_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((XpsDestStream *)s)->refs); }
static HRESULT WINAPI xds_read(IStream *s, void *pv, ULONG cb, ULONG *r) { (void)s; (void)pv; (void)cb; if (r) *r = 0; return E_NOTIMPL; }
static HRESULT WINAPI xds_write(IStream *s, const void *pv, ULONG cb, ULONG *pw)
{
    XpsDestStream *d = (XpsDestStream *)s;
    (void)pv;
    d->chunks_seen++;
    if (d->src_to_release) {
        /* Release caller's LAST reference on FileHandleStream mid-CopyTo! */
        IStream *victim = d->src_to_release;
        d->src_to_release = NULL;
        IStream_Release(victim);
    }
    if (d->throw_on_chunk && d->chunks_seen == d->throw_on_chunk) {
        RaiseException(EXC_H32_TEST, 0, 0, NULL);
    }
    d->bytes_written += cb;
    if (pw) *pw = cb;
    return S_OK;
}
static HRESULT WINAPI xds_seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np) { (void)s; (void)m; (void)o; (void)np; return E_NOTIMPL; }
static HRESULT WINAPI xds_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI xds_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *pr, ULARGE_INTEGER *pw) { (void)s; (void)p; (void)cb; (void)pr; (void)pw; return E_NOTIMPL; }
static HRESULT WINAPI xds_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI xds_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI xds_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI xds_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI xds_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI xds_clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }

static IStreamVtbl g_xds_vtbl = {
    xds_qi, xds_add, xds_rel, xds_read, xds_write, xds_seek, xds_setsize,
    xds_copyto, xds_commit, xds_revert, xds_lock, xds_unlock, xds_stat, xds_clone
};

typedef struct {
    IStream *src;
    IStream *dst;
    ULARGE_INTEGER cb;
} XpsCopyArg;

static void xps_copy_seh_fn(void *arg)
{
    XpsCopyArg *a = (XpsCopyArg *)arg;
    ULARGE_INTEGER rd = {0}, wr = {0};
    IStream_CopyTo(a->src, a->dst, a->cb, &rd, &wr);
}

static void test_xps(void)
{
    HMODULE hxps = LoadLibraryW(L"xpssvcs.dll");
    CHECK(hxps != NULL, "xpssvcs.dll loaded");
    if (!hxps) return;

    typedef HRESULT (WINAPI *pCreateRecv)(HANDLE, void **);
    typedef HRESULT (WINAPI *pCreateSeekBuf)(IUnknown *, void **);
    pCreateRecv fnRecv = (pCreateRecv)(void *)GetProcAddress(hxps, "CreateStreamReceiverOnFileHandle");
    pCreateSeekBuf fnSeekBuf = (pCreateSeekBuf)(void *)GetProcAddress(hxps, "CreateSeekableBuffer");
    CHECK(fnRecv && fnSeekBuf, "xpssvcs exports resolved");

    /* Create a 192 KiB temp file (3 x 64 KiB CopyTo iterations) */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmpdir, L"x32", 0, tmpfile) != 0, "GetTempFileNameW");
    HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW xps temp");
    if (hf != INVALID_HANDLE_VALUE) {
        const DWORD total_sz = 192 * 1024;
        BYTE *data = (BYTE *)malloc(total_sz);
        CHECK(data != NULL, "malloc 192K");
        if (data) {
            for (DWORD i = 0; i < total_sz; i++) data[i] = (BYTE)(i & 0xFF);
            DWORD wr = 0;
            CHECK(WriteFile(hf, data, total_sz, &wr, NULL) && wr == total_sz, "WriteFile 192K");
            free(data);
        }

        /* 1a. Normal multi-chunk CopyTo where guest Write releases last ref on chunk 1 */
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        IStream *fstm = NULL;
        HRESULT hr = fnRecv(hf, (void **)&fstm);
        CHECK(SUCCEEDED(hr) && fstm != NULL, "CreateStreamReceiverOnFileHandle hr=0x%08lx", (unsigned long)hr);
        if (fstm) {
            XpsDestStream dst = { &g_xds_vtbl, 1, fstm, 0, 0, 0 };
            ULARGE_INTEGER cb, rd = {0}, wr = {0};
            cb.QuadPart = total_sz;
            hr = IStream_CopyTo(fstm, (IStream *)&dst, cb, &rd, &wr);
            CHECK(hr == S_OK, "H32-AV-01 CopyTo self-release hr=0x%08lx", (unsigned long)hr);
            CHECK(dst.src_to_release == NULL, "H32-AV-01 last ref released in chunk 1");
            CHECK(dst.chunks_seen == 3, "H32-AV-01 all 3 chunks copied (got %d)", dst.chunks_seen);
            CHECK(rd.QuadPart == total_sz && wr.QuadPart == total_sz && dst.bytes_written == total_sz,
                  "H32-AV-01 bytes copied=%lu/%lu", (unsigned long)rd.QuadPart, (unsigned long)wr.QuadPart);
        }

        /* 1b. SEH unwind during CopyTo after releasing last ref on chunk 1 */
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        fstm = NULL;
        hr = fnRecv(hf, (void **)&fstm);
        CHECK(SUCCEEDED(hr) && fstm != NULL, "CreateStreamReceiverOnFileHandle #2");
        if (fstm) {
            XpsDestStream dst = { &g_xds_vtbl, 1, fstm, 0, 0, 1 };
            XpsCopyArg carg = { fstm, (IStream *)&dst, { .QuadPart = total_sz } };
            struct seh_node sn = {0, 0};
            int caught = seh_call(xps_copy_seh_fn, &carg, &sn);
            CHECK(caught == 1 && sn.code == EXC_H32_TEST, "H32-AV-01 CopyTo SEH caught=%d code=0x%08lx",
                  caught, (unsigned long)sn.code);
            CHECK(dst.src_to_release == NULL, "H32-AV-01 SEH last ref released");
        }
        CloseHandle(hf);
    }
    DeleteFileW(tmpfile);

    /* 1c. H32-UNIFY-06: SeekableBufferStream::SetSize rejects impossible overcommit sizes */
    IStream *sbuf = NULL;
    HRESULT hr = fnSeekBuf(NULL, (void **)&sbuf);
    CHECK(SUCCEEDED(hr) && sbuf != NULL, "CreateSeekableBuffer hr=0x%08lx", (unsigned long)hr);
    if (sbuf) {
        ULARGE_INTEGER huge;
        huge.QuadPart = 0x7FFFFFFFFFFFFFFFULL;
        hr = IStream_SetSize(sbuf, huge);
        CHECK(hr == E_OUTOFMEMORY, "H32-UNIFY-06 SetSize(huge) -> E_OUTOFMEMORY (got 0x%08lx)", (unsigned long)hr);
        ULARGE_INTEGER small_sz;
        small_sz.QuadPart = 64;
        hr = IStream_SetSize(sbuf, small_sz);
        CHECK(hr == S_OK, "SeekableBufferStream SetSize(64) -> S_OK");
        IStream_Release(sbuf);
    }
}

/* ============================================================================
 * 2. src/dbghelp.cpp: H32-AV-03 P1 + H32-SC-10 P2
 * ============================================================================ */
static void test_dbghelp(void)
{
    HMODULE hd = LoadLibraryW(L"dbghelp.dll");
    CHECK(hd != NULL, "dbghelp.dll loaded");
    if (!hd) return;

    typedef BOOL    (WINAPI *pSymInitW)(HANDLE, const WCHAR *, BOOL);
    typedef BOOL    (WINAPI *pSymClean)(HANDLE);
    typedef BOOL    (WINAPI *pSymGetSPW)(HANDLE, WCHAR *, DWORD);
    typedef char   *(WINAPI *pSymSetHomeA)(HANDLE, const char *);
    typedef WCHAR  *(WINAPI *pSymSetHomeW)(HANDLE, const WCHAR *);
    typedef char   *(WINAPI *pSymGetHomeA)(DWORD, char *, size_t);
    typedef WCHAR  *(WINAPI *pSymGetHomeW)(DWORD, WCHAR *, size_t);
    typedef DWORD64 (WINAPI *pSymLoadExW)(HANDLE, HANDLE, const WCHAR *, const WCHAR *, DWORD64, DWORD, void *, DWORD);
    typedef ULONG   (WINAPI *pSymLineOff)(HANDLE, const char *, const char *, DWORD64 *, ULONG);
    typedef BOOL    (WINAPI *pSymSrcFileA)(HANDLE, void *, const char *, char *, DWORD);
    typedef BOOL    (WINAPI *pSymSrcFileW)(HANDLE, void *, const WCHAR *, WCHAR *, DWORD);

    pSymInitW    fnInitW    = (pSymInitW)(void *)GetProcAddress(hd, "SymInitializeW");
    pSymClean    fnClean    = (pSymClean)(void *)GetProcAddress(hd, "SymCleanup");
    pSymGetSPW   fnGetSPW   = (pSymGetSPW)(void *)GetProcAddress(hd, "SymGetSearchPathW");
    pSymSetHomeA fnSetHomeA = (pSymSetHomeA)(void *)GetProcAddress(hd, "SymSetHomeDirectory");
    pSymSetHomeW fnSetHomeW = (pSymSetHomeW)(void *)GetProcAddress(hd, "SymSetHomeDirectoryW");
    pSymGetHomeA fnGetHomeA = (pSymGetHomeA)(void *)GetProcAddress(hd, "SymGetHomeDirectory");
    pSymGetHomeW fnGetHomeW = (pSymGetHomeW)(void *)GetProcAddress(hd, "SymGetHomeDirectoryW");
    pSymLoadExW  fnLoadExW  = (pSymLoadExW)(void *)GetProcAddress(hd, "SymLoadModuleExW");
    pSymLineOff  fnLineOff  = (pSymLineOff)(void *)GetProcAddress(hd, "SymGetFileLineOffsets64");
    pSymSrcFileA fnSrcFileA = (pSymSrcFileA)(void *)GetProcAddress(hd, "SymGetSourceFileFromToken");
    pSymSrcFileW fnSrcFileW = (pSymSrcFileW)(void *)GetProcAddress(hd, "SymGetSourceFileFromTokenW");
    CHECK(fnInitW && fnClean && fnGetSPW && fnSetHomeA && fnSetHomeW && fnGetHomeA && fnGetHomeW &&
          fnLoadExW && fnLineOff && fnSrcFileA && fnSrcFileW, "dbghelp exports resolved");

    /* 2a. H32-SC-10: _NT_SYMBOL_PATH > 1400 chars preserved in default_search_path */
    WCHAR long_sp[1600];
    wcscpy(long_sp, L"C:\\symroot");
    while (wcslen(long_sp) < 1420) wcscat(long_sp, L";C:\\syms_long_subdir_0123456789");
    SetEnvironmentVariableW(L"_NT_SYMBOL_PATH", long_sp);

    HANDLE hp = (HANDLE)(uintptr_t)0x3210;
    CHECK(fnInitW(hp, NULL, FALSE) == TRUE, "SymInitializeW(long _NT_SYMBOL_PATH)");
    WCHAR got_sp[2048] = {0};
    CHECK(fnGetSPW(hp, got_sp, 2048) == TRUE, "SymGetSearchPathW");
    CHECK(wcsstr(got_sp, long_sp) != NULL, "H32-SC-10 _NT_SYMBOL_PATH > 1400 preserved (got len=%u, want>=%u)",
          (unsigned)wcslen(got_sp), (unsigned)wcslen(long_sp));
    SetEnvironmentVariableW(L"_NT_SYMBOL_PATH", NULL);

    /* 2b. H32-SC-10: USERPROFILE > MAX_PATH (300+ chars) default home dir */
    WCHAR orig_up[512] = {0};
    DWORD orig_up_len = GetEnvironmentVariableW(L"USERPROFILE", orig_up, 512);
    WCHAR long_up[400];
    wcscpy(long_up, L"C:\\Users\\long_profile");
    while (wcslen(long_up) < 310) wcscat(long_up, L"\\sub_0123456789_abcd");
    SetEnvironmentVariableW(L"USERPROFILE", long_up);
    WCHAR *def_home = fnSetHomeW(hp, NULL);
    CHECK(def_home != NULL && wcscmp(def_home, long_up) == 0,
          "H32-SC-10 USERPROFILE > MAX_PATH preserved (len=%u)", def_home ? (unsigned)wcslen(def_home) : 0);
    if (orig_up_len > 0 && orig_up_len < 512) SetEnvironmentVariableW(L"USERPROFILE", orig_up);

    /* 2c. H32-SC-10: SymSetHomeDirectory / SymGetHomeDirectory > 1200 chars (exceeds old 1024 cap) */
    char long_ha[1400];
    strcpy(long_ha, "C:\\home_a");
    while (strlen(long_ha) < 1220) strcat(long_ha, "\\dir_0123456789_abcdef");
    char *ret_ha = fnSetHomeA(NULL, long_ha);
    CHECK(ret_ha != NULL && strcmp(ret_ha, long_ha) == 0, "H32-SC-10 SymSetHomeDirectory > 1200");
    char got_ha[1500] = {0};
    CHECK(fnGetHomeA(0, got_ha, sizeof(got_ha)) == got_ha && strcmp(got_ha, long_ha) == 0,
          "H32-SC-10 SymGetHomeDirectory > 1200");

    WCHAR long_hw[1400];
    wcscpy(long_hw, L"C:\\home_w");
    while (wcslen(long_hw) < 1220) wcscat(long_hw, L"\\dir_0123456789_abcdef");
    WCHAR *ret_hw = fnSetHomeW(NULL, long_hw);
    CHECK(ret_hw != NULL && wcscmp(ret_hw, long_hw) == 0, "H32-SC-10 SymSetHomeDirectoryW > 1200");
    WCHAR got_hw[1500] = {0};
    CHECK(fnGetHomeW(0, got_hw, 1500) == got_hw && wcscmp(got_hw, long_hw) == 0,
          "H32-SC-10 SymGetHomeDirectoryW > 1200");

    /* 2d. H32-AV-03: concurrent VirtualProtect stress on dbghelp in-lock guest pointers */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc dbghelp stress page");
    if (page) {
        ProtFlipCtx fc = { page, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
        for (int i = 0; i < 400; i++) {
            fnLineOff(hp, NULL, "foo.c", (DWORD64 *)page, 32);
            fnSrcFileA(hp, (void *)"foo.c*bar", NULL, (char *)page, 64);
            fnSrcFileW(hp, (void *)L"foo.c*bar", NULL, (WCHAR *)page, 64);
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);

        /* Verify no deadlock and clean post-stress calls */
        WCHAR out_sf[64] = {0};
        CHECK(fnSrcFileW(hp, (void *)L"src\\test.c*rev1", NULL, out_sf, 64) == TRUE &&
              wcscmp(out_sf, L"src\\test.c") == 0, "H32-AV-03 SymGetSourceFileFromTokenW post-stress");

        /* Also stress SymLoadModuleExW with PAGE_NOACCESS flipping on image/modname */
        wcscpy((WCHAR *)page, L"virtual_mod_h32.dll");
        ProtFlipCtx fc2 = { page, PAGE_NOACCESS, 0 };
        HANDLE th2 = CreateThread(NULL, 0, prot_flip_thread, &fc2, 0, NULL);
        for (int i = 0; i < 200; i++) {
            fnLoadExW(hp, NULL, (const WCHAR *)page, (const WCHAR *)page, 0x10000000ULL + (DWORD64)i * 0x10000ULL, 0x1000, NULL, 1 /* SLMFLAG_VIRTUAL */);
        }
        InterlockedExchange(&fc2.stop, 1);
        WaitForSingleObject(th2, 5000);
        CloseHandle(th2);
        VirtualFree(page, 0, MEM_RELEASE);
    }
    CHECK(fnClean(hp) == TRUE, "SymCleanup post-stress");
}

/* ============================================================================
 * 3. src/opcservices.cpp: H32-AV-03 P1
 * ============================================================================ */
DEFINE_GUID(CLSID_OpcFactory_t, 0x6B2D6BA0, 0x9F3E, 0x4F27, 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E);
DEFINE_GUID(IID_IOpcFactory_t,  0x6D0B4446, 0xCD73, 0x4AB3, 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54);

typedef struct IOpcPartVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
    HRESULT (WINAPI *GetContentStream)(void *, IStream **);
    HRESULT (WINAPI *GetName)(void *, void **);
    HRESULT (WINAPI *GetContentType)(void *, WCHAR **);
    HRESULT (WINAPI *GetCompressionOptions)(void *, int *);
} IOpcPartVtbl_t;
typedef struct { IOpcPartVtbl_t *lpVtbl; } IOpcPart_t;

typedef struct IOpcPartSetVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPart)(void *, void *, IOpcPart_t **);
    HRESULT (WINAPI *CreatePart)(void *, void *, const WCHAR *, int, IOpcPart_t **);
    HRESULT (WINAPI *DeletePart)(void *, void *);
    HRESULT (WINAPI *PartExists)(void *, void *, BOOL *);
    HRESULT (WINAPI *GetEnumerator)(void *, void **);
} IOpcPartSetVtbl_t;
typedef struct { IOpcPartSetVtbl_t *lpVtbl; } IOpcPartSet_t;

typedef struct IOpcRelSetVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetRelationship)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *CreateRelationship)(void *, const WCHAR *, const WCHAR *, void *, DWORD, void **);
    HRESULT (WINAPI *DeleteRelationship)(void *, const WCHAR *);
    HRESULT (WINAPI *RelationshipExists)(void *, const WCHAR *, BOOL *);
    HRESULT (WINAPI *GetEnumerator)(void *, void **);
} IOpcRelSetVtbl_t;
typedef struct { IOpcRelSetVtbl_t *lpVtbl; } IOpcRelSet_t;

typedef struct IOpcPackageVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPartSet)(void *, IOpcPartSet_t **);
    HRESULT (WINAPI *GetRelationshipSet)(void *, IOpcRelSet_t **);
} IOpcPackageVtbl_t;
typedef struct { IOpcPackageVtbl_t *lpVtbl; } IOpcPackage_t;

typedef struct IOpcFactoryVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreatePackageRootUri)(void *, void **);
    HRESULT (WINAPI *CreatePartUri)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *CreateStreamOnFile)(void *, const WCHAR *, DWORD, void *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(void *, IOpcPackage_t **);
} IOpcFactoryVtbl_t;
typedef struct { IOpcFactoryVtbl_t *lpVtbl; } IOpcFactory_t;

static void test_opcservices(void)
{
    IOpcFactory_t *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OpcFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_t, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(OpcFactory) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    IOpcPackage_t *pkg = NULL;
    IUnknown *puri = NULL;
    IOpcPartSet_t *pset = NULL;
    IOpcRelSet_t *rset = NULL;
    IOpcPart_t *part = NULL;
    IStream *cstm = NULL;

    CHECK(SUCCEEDED(fac->lpVtbl->CreatePackage(fac, &pkg)) && pkg, "OPC CreatePackage");
    CHECK(SUCCEEDED(fac->lpVtbl->CreatePartUri(fac, L"/doc.xml", (void **)&puri)) && puri, "OPC CreatePartUri");
    if (pkg && puri) {
        CHECK(SUCCEEDED(pkg->lpVtbl->GetPartSet(pkg, &pset)) && pset, "OPC GetPartSet");
        CHECK(SUCCEEDED(pkg->lpVtbl->GetRelationshipSet(pkg, &rset)) && rset, "OPC GetRelationshipSet");
        if (pset && rset) {
            CHECK(SUCCEEDED(pset->lpVtbl->CreatePart(pset, puri, L"application/xml", 0, &part)) && part, "OPC CreatePart");
            if (part) {
                CHECK(SUCCEEDED(part->lpVtbl->GetContentStream(part, &cstm)) && cstm, "OPC GetContentStream");
                if (cstm) {
                    const char payload[] = "<root/>";
                    ULONG wr = 0;
                    IStream_Write(cstm, payload, (ULONG)(sizeof(payload) - 1), &wr);
                }
            }
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(page != NULL, "VirtualAlloc opc stress page");
            if (page) {
                ProtFlipCtx fc = { page, PAGE_READONLY, 0 };
                HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
                for (int i = 0; i < 400; i++) {
                    if (cstm) IStream_Stat(cstm, (STATSTG *)page, STATFLAG_NONAME);
                    pset->lpVtbl->PartExists(pset, puri, (BOOL *)page);
                    rset->lpVtbl->RelationshipExists(rset, L"rId1", (BOOL *)page);
                }
                InterlockedExchange(&fc.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                VirtualFree(page, 0, MEM_RELEASE);
            }
            /* Post-stress sanity: zero deadlock */
            BOOL ex = FALSE;
            CHECK(pset->lpVtbl->PartExists(pset, puri, &ex) == S_OK && ex == TRUE, "H32-AV-03 OPC PartExists post-stress");
            CHECK(rset->lpVtbl->RelationshipExists(rset, L"rId1", &ex) == S_OK && ex == FALSE, "H32-AV-03 OPC RelExists post-stress");
            if (cstm) {
                STATSTG st = {0};
                CHECK(IStream_Stat(cstm, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 7,
                      "H32-AV-03 OPC PartContentStream::Stat post-stress");
                IStream_Release(cstm);
            }
            if (part) part->lpVtbl->Release(part);
        }
        if (rset) rset->lpVtbl->Release(rset);
        if (pset) pset->lpVtbl->Release(pset);
    }
    if (puri) IUnknown_Release(puri);
    if (pkg) pkg->lpVtbl->Release(pkg);
    fac->lpVtbl->Release(fac);
}

/* ============================================================================
 * 4. src/qmgr.cpp: H32-AV-03 P1 (BitsJob::GetProperty default branch off-lock)
 * ============================================================================ */
DEFINE_GUID(CLSID_BCM_t,  0x4991D34B, 0x80A1, 0x4291, 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97);
DEFINE_GUID(IID_IBCM_t,   0x5CE34C0D, 0x0DC9, 0x4C1F, 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C);
DEFINE_GUID(IID_IBCJ5_t,  0xE847030C, 0xBBBA, 0x4657, 0xAF, 0x6D, 0x48, 0x4A, 0xA4, 0x2B, 0xF1, 0xFE);

typedef union {
    DWORD Dword;
    GUID ClsID;
    BOOL Enable;
    UINT64 Uint64;
    DWORD Target;
} BITS_PROP_VAL_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateJob)(void *, LPCWSTR, DWORD, GUID *, IUnknown **);
} IBCMVtbl_t;
typedef struct { IBCMVtbl_t *lpVtbl; } IBCM_t;

static void test_qmgr(void)
{
    IBCM_t *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BCM_t, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER, &IID_IBCM_t, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL, "CoCreateInstance(BITS) hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    GUID jid = {0};
    IUnknown *job = NULL;
    hr = mgr->lpVtbl->CreateJob(mgr, L"h32_qmgr_test", 0 /* BG_JOB_TYPE_DOWNLOAD */, &jid, &job);
    CHECK(SUCCEEDED(hr) && job != NULL, "BITS CreateJob hr=0x%08lx", (unsigned long)hr);
    if (job) {
        void **job5 = NULL;
        hr = IUnknown_QueryInterface(job, &IID_IBCJ5_t, (void **)&job5);
        CHECK(SUCCEEDED(hr) && job5 != NULL, "QI IBackgroundCopyJob5 hr=0x%08lx", (unsigned long)hr);
        if (job5) {
            typedef HRESULT (WINAPI *pGetProp)(void *, DWORD, BITS_PROP_VAL_t *);
            typedef HRESULT (WINAPI *pCancel)(void *);
            void **vtbl = (void **)(*job5);
            pGetProp fnGetProp = (pGetProp)vtbl[54]; /* IBackgroundCopyJob5::GetProperty */
            pCancel  fnCancel  = (pCancel)vtbl[8];   /* IBackgroundCopyJob::Cancel */

            BITS_PROP_VAL_t val;
            memset(&val, 0xAA, sizeof(val));
            hr = fnGetProp(job5, 9999u, &val);
            CHECK(hr == E_INVALIDARG && val.Uint64 == 0,
                  "H32-AV-03 BitsJob::GetProperty(9999) hr=0x%08lx val=%llu",
                  (unsigned long)hr, (unsigned long long)val.Uint64);

            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(page != NULL, "VirtualAlloc qmgr stress page");
            if (page) {
                ProtFlipCtx fc = { page, PAGE_READONLY, 0 };
                HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
                for (int i = 0; i < 400; i++) {
                    fnGetProp(job5, 9999u, (BITS_PROP_VAL_t *)page);
                    fnGetProp(job5, 1u, (BITS_PROP_VAL_t *)page);
                }
                InterlockedExchange(&fc.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                VirtualFree(page, 0, MEM_RELEASE);
            }
            CHECK(fnGetProp(job5, 1u, &val) == S_OK, "H32-AV-03 BitsJob::GetProperty(1) post-stress");
            fnCancel(job5);
            IUnknown_Release((IUnknown *)job5);
        }
        IUnknown_Release(job);
    }
    mgr->lpVtbl->Release(mgr);
}

/* ============================================================================
 * 5. src/snmp_net_ext.cpp: H32-AV-03 P1 + H32-UNIFY-02 P1
 * ============================================================================ */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    LONG release_calls;
    int throw_on_release;
} WsdGuestSvc;

static HRESULT WINAPI wgs_qi(void *p, REFIID r, void **o) { (void)r; if (!o) return E_POINTER; *o = p; InterlockedIncrement(&((WsdGuestSvc *)p)->refs); return S_OK; }
static ULONG WINAPI wgs_add(void *p) { return (ULONG)InterlockedIncrement(&((WsdGuestSvc *)p)->refs); }
static ULONG WINAPI wgs_rel(void *p)
{
    WsdGuestSvc *s = (WsdGuestSvc *)p;
    LONG r = InterlockedDecrement(&s->refs);
    InterlockedIncrement(&s->release_calls);
    if (s->throw_on_release) RaiseException(EXC_H32_TEST, 0, 0, NULL);
    return (ULONG)r;
}
static const void *g_wgs_vtbl[3] = { (const void *)wgs_qi, (const void *)wgs_add, (const void *)wgs_rel };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, const WCHAR *, void *, void **, DWORD);
    HRESULT (WINAPI *Start)(void *, ULONGLONG, const void *, void *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Terminate)(void *);
    HRESULT (WINAPI *RegisterPortType)(void *, const void *);
    HRESULT (WINAPI *SetMetadata)(void *, const void *, const void *, const void *, const void *);
    HRESULT (WINAPI *RegisterService)(void *, const WCHAR *, void *);
    HRESULT (WINAPI *RetireService)(void *, const WCHAR *);
} IWSDDeviceHostVtbl_t;
typedef struct { IWSDDeviceHostVtbl_t *lpVtbl; } IWSDDeviceHost_t;

static void wsd_term_fn(void *arg) { IWSDDeviceHost_t *h = (IWSDDeviceHost_t *)arg; h->lpVtbl->Terminate(h); }
static void wsd_rel_fn(void *arg)  { IWSDDeviceHost_t *h = (IWSDDeviceHost_t *)arg; h->lpVtbl->Release(h); }

static void test_snmp_wsd(void)
{
    /* 5a. H32-AV-03: wsnmp32!SnmpStartup / SnmpGetTranslateMode / SnmpGetRetransmitMode */
    HMODULE hsnmp = LoadLibraryW(L"wsnmp32.dll");
    CHECK(hsnmp != NULL, "wsnmp32.dll loaded");
    if (hsnmp) {
        typedef DWORD (WINAPI *pSnmpStartup)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
        typedef DWORD (WINAPI *pSnmpGetMode)(DWORD *);
        pSnmpStartup fnStart = (pSnmpStartup)(void *)GetProcAddress(hsnmp, "SnmpStartup");
        pSnmpGetMode fnTr    = (pSnmpGetMode)(void *)GetProcAddress(hsnmp, "SnmpGetTranslateMode");
        pSnmpGetMode fnRet   = (pSnmpGetMode)(void *)GetProcAddress(hsnmp, "SnmpGetRetransmitMode");
        CHECK(fnStart && fnTr && fnRet, "wsnmp32 exports resolved");
        if (fnStart && fnTr && fnRet) {
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(page != NULL, "VirtualAlloc wsnmp stress page");
            if (page) {
                DWORD *d = (DWORD *)page;
                ProtFlipCtx fc = { page, PAGE_READONLY, 0 };
                HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
                for (int i = 0; i < 400; i++) {
                    fnStart(&d[0], &d[1], &d[2], &d[3], &d[4]);
                    fnTr(&d[5]);
                    fnRet(&d[6]);
                }
                InterlockedExchange(&fc.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                VirtualFree(page, 0, MEM_RELEASE);
            }
            DWORD maj = 0, min = 0, lvl = 0, tr = 99, ret = 99;
            CHECK(fnStart(&maj, &min, &lvl, &tr, &ret) == 1 && maj == 2 && lvl == 2,
                  "H32-AV-03 SnmpStartup post-stress");
        }
    }

    /* 5b. H32-UNIFY-02: wsdapi WsdComBox -> tt::ComBoxNode safety & SEH unwind */
    HMODULE hwsd = LoadLibraryW(L"wsdapi.dll");
    CHECK(hwsd != NULL, "wsdapi.dll loaded");
    if (!hwsd) return;

    typedef HRESULT (WINAPI *pCreateHost)(const WCHAR *, void *, void **);
    pCreateHost fnHost = (pCreateHost)(void *)GetProcAddress(hwsd, "WSDCreateDeviceHost");
    CHECK(fnHost != NULL, "WSDCreateDeviceHost resolved");
    if (!fnHost) return;

    IWSDDeviceHost_t *host = NULL;
    HRESULT hr = fnHost(L"urn:uuid:h32-host-1", NULL, (void **)&host);
    CHECK(SUCCEEDED(hr) && host != NULL, "WSDCreateDeviceHost hr=0x%08lx", (unsigned long)hr);
    if (host) {
        /* Non-executable vtable slots must be rejected instead of faulting */
        void *nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(nx_page != NULL, "VirtualAlloc non-exec vtable");
        if (nx_page) {
            void **bad_vtbl = (void **)nx_page;
            bad_vtbl[0] = (char *)nx_page + 64;
            bad_vtbl[1] = (char *)nx_page + 64;
            bad_vtbl[2] = (char *)nx_page + 64;
            void *bad_obj = (char *)nx_page + 128;
            *(void **)bad_obj = bad_vtbl;
            hr = host->lpVtbl->RegisterService(host, L"badsvc", bad_obj);
            CHECK(FAILED(hr), "H32-UNIFY-02 non-exec COM vtable rejected (hr=0x%08lx)", (unsigned long)hr);
            VirtualFree(nx_page, 0, MEM_RELEASE);
        }

        /* SEH throw in guest Release() during Terminate() must still release sibling services */
        WsdGuestSvc s1 = { g_wgs_vtbl, 1, 0, 1 };
        WsdGuestSvc s2 = { g_wgs_vtbl, 1, 0, 0 };
        CHECK(host->lpVtbl->RegisterService(host, L"svc_throw", &s1) == S_OK, "RegisterService s1");
        CHECK(host->lpVtbl->RegisterService(host, L"svc_clean", &s2) == S_OK, "RegisterService s2");
        CHECK(s1.refs == 2 && s2.refs == 2, "WSD AddRef via tt::ComBoxNode");

        struct seh_node sn = {0, 0};
        int caught = seh_call(wsd_term_fn, host, &sn);
        CHECK(caught == 1 && sn.code == EXC_H32_TEST, "H32-UNIFY-02 Terminate SEH caught=%d", caught);
        CHECK(s1.refs == 1 && s2.refs == 1, "H32-UNIFY-02 Terminate released BOTH services (s1=%ld s2=%ld)",
              (long)s1.refs, (long)s2.refs);

        /* Same test on host Release() */
        WsdGuestSvc s3 = { g_wgs_vtbl, 1, 0, 1 };
        WsdGuestSvc s4 = { g_wgs_vtbl, 1, 0, 0 };
        CHECK(host->lpVtbl->RegisterService(host, L"svc_throw2", &s3) == S_OK, "RegisterService s3");
        CHECK(host->lpVtbl->RegisterService(host, L"svc_clean2", &s4) == S_OK, "RegisterService s4");
        sn.asked = 0; sn.code = 0;
        caught = seh_call(wsd_rel_fn, host, &sn);
        CHECK(caught == 1 && sn.code == EXC_H32_TEST, "H32-UNIFY-02 Host::Release SEH caught=%d", caught);
        CHECK(s3.refs == 1 && s4.refs == 1, "H32-UNIFY-02 Host::Release released BOTH services (s3=%ld s4=%ld)",
              (long)s3.refs, (long)s4.refs);
    }
}

/* ============================================================================
 * 6. src/dmusic.cpp: H32-AV-06 P1 (DirectMusicSegment8 GetParam/SetParam SEH unwind)
 * ============================================================================ */
DEFINE_GUID(CLSID_DMSeg_t,  0xd2ac2882, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(IID_IDMSeg8_t,  0xc6784488, 0x41a3, 0x418f, 0xaa, 0x15, 0xb3, 0x50, 0x93, 0xba, 0x42, 0xd4);
DEFINE_GUID(GUID_ParamT_t,  0x11223344, 0x5566, 0x7788, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01);

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int throw_where; /* 1=IsParamSupported, 2=GetParam, 3=SetParam */
} DmGuestTrack;

static HRESULT WINAPI dmt_qi(void *p, REFIID r, void **o) { (void)r; if (!o) return E_POINTER; *o = p; InterlockedIncrement(&((DmGuestTrack *)p)->refs); return S_OK; }
static ULONG   WINAPI dmt_add(void *p) { return (ULONG)InterlockedIncrement(&((DmGuestTrack *)p)->refs); }
static ULONG   WINAPI dmt_rel(void *p) { return (ULONG)InterlockedDecrement(&((DmGuestTrack *)p)->refs); }
static HRESULT WINAPI dmt_init(void *p, void *s) { (void)p; (void)s; return S_OK; }
static HRESULT WINAPI dmt_noop(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI dmt_getp(void *p, const GUID *g, LONG t, LONG *n, void *pv)
{
    (void)g; (void)t; (void)n; (void)pv;
    if (((DmGuestTrack *)p)->throw_where == 2) RaiseException(EXC_H32_TEST, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI dmt_setp(void *p, const GUID *g, LONG t, void *pv)
{
    (void)g; (void)t; (void)pv;
    if (((DmGuestTrack *)p)->throw_where == 3) RaiseException(EXC_H32_TEST, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI dmt_issup(void *p, const GUID *g)
{
    (void)g;
    if (((DmGuestTrack *)p)->throw_where == 1) RaiseException(EXC_H32_TEST, 0, 0, NULL);
    return S_OK;
}
static const void *g_dmt_vtbl[18] = {
    (const void *)dmt_qi, (const void *)dmt_add, (const void *)dmt_rel,
    (const void *)dmt_init, (const void *)dmt_noop, (const void *)dmt_noop, (const void *)dmt_noop,
    (const void *)dmt_getp, (const void *)dmt_setp, (const void *)dmt_issup,
    (const void *)dmt_noop, (const void *)dmt_noop, (const void *)dmt_noop,
    (const void *)dmt_noop, (const void *)dmt_noop, (const void *)dmt_noop, (const void *)dmt_noop, (const void *)dmt_noop
};

typedef struct {
    void **seg;
    int do_set;
} DmCallArg;

static void dm_param_fn(void *arg)
{
    DmCallArg *a = (DmCallArg *)arg;
    void **vtbl = (void **)(*a->seg);
    if (!a->do_set) {
        typedef HRESULT (WINAPI *pGetParam)(void *, const GUID *, DWORD, DWORD, LONG, LONG *, void *);
        ((pGetParam)vtbl[18])(a->seg, &GUID_ParamT_t, 0xFFFFFFFFu, 0, 0, NULL, NULL);
    } else {
        typedef HRESULT (WINAPI *pSetParam)(void *, const GUID *, DWORD, DWORD, LONG, void *);
        ((pSetParam)vtbl[19])(a->seg, &GUID_ParamT_t, 0xFFFFFFFFu, 0, 0, NULL);
    }
}

static void test_dmusic(void)
{
    void **seg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DMSeg_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDMSeg8_t, (void **)&seg);
#ifdef _WIN64
    /* Win11 26100: dmime.dll (CLSID_DirectMusicSegment) is 32-bit WOW64-only; full SEH unwind runs on i386. */
    CHECK(hr == REGDB_E_CLASSNOTREG && seg == NULL, "DirectMusicSegment8 x64 WOW64-only hr=0x%08lx", (unsigned long)hr);
    return;
#else
    CHECK(SUCCEEDED(hr) && seg != NULL, "CoCreateInstance(DirectMusicSegment8) hr=0x%08lx", (unsigned long)hr);
    if (!seg) return;
#endif

    void **vtbl = (void **)(*seg);
    typedef HRESULT (WINAPI *pInsertTrack)(void *, void *, DWORD);
    typedef HRESULT (WINAPI *pRemoveTrack)(void *, void *);
    pInsertTrack fnIns = (pInsertTrack)vtbl[11];
    pRemoveTrack fnRem = (pRemoveTrack)vtbl[12];

    DmGuestTrack trk = { g_dmt_vtbl, 1, 2 };
    hr = fnIns(seg, &trk, 1u);
    CHECK(SUCCEEDED(hr), "DirectMusicSegment::InsertTrack hr=0x%08lx", (unsigned long)hr);
    LONG base_refs = trk.refs;

    for (int i = 0; i < 10; i++) {
        trk.throw_where = (i % 2 == 0) ? 1 : 2;
        DmCallArg ca = { seg, 0 };
        struct seh_node sn = {0, 0};
        int caught = seh_call(dm_param_fn, &ca, &sn);
        CHECK(caught == 1 && sn.code == EXC_H32_TEST, "H32-AV-06 dmusic GetParam SEH iter %d", i);
    }
    for (int i = 0; i < 10; i++) {
        trk.throw_where = (i % 2 == 0) ? 1 : 3;
        DmCallArg ca = { seg, 1 };
        struct seh_node sn = {0, 0};
        int caught = seh_call(dm_param_fn, &ca, &sn);
        CHECK(caught == 1 && sn.code == EXC_H32_TEST, "H32-AV-06 dmusic SetParam SEH iter %d", i);
    }
    CHECK(trk.refs == base_refs, "H32-AV-06 dmusic zero track ref leak across 20 SEH unwinds (refs=%ld base=%ld)",
          (long)trk.refs, (long)base_refs);

    CHECK(SUCCEEDED(fnRem(seg, &trk)), "DirectMusicSegment::RemoveTrack");
    CHECK(trk.refs == 1, "H32-AV-06 dmusic track back to caller ref 1 (got %ld)", (long)trk.refs);
    IUnknown_Release((IUnknown *)seg);
}

/* ============================================================================
 * 7. src/cabinet.cpp: H32-AV-06 P1 (FCIDestroy & comp_unwind_work SEH unwind)
 * ============================================================================ */
typedef struct {
    int erfOper;
    int erfType;
    BOOL fError;
} FCI_ERF_t;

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
} FCI_CCAB_t;

static volatile LONG g_fci_free_called = 0;
static volatile LONG g_fci_close_called = 0;
static void *__cdecl fci_alloc(ULONG cb) { return malloc(cb); }
static void  __cdecl fci_free(void *p) { InterlockedIncrement(&g_fci_free_called); free(p); }
static INT_PTR __cdecl fci_open(char *pszFile, int oflag, int pmode, int *err, void *pv)
{
    (void)pszFile; (void)oflag; (void)pmode; (void)pv;
    if (err) *err = 0;
    return (INT_PTR)42;
}
static UINT __cdecl fci_read(INT_PTR hf, void *mem, UINT cb, int *err, void *pv) { (void)hf; (void)mem; (void)cb; (void)pv; if (err) *err = 0; return 0; }
static UINT __cdecl fci_write(INT_PTR hf, void *mem, UINT cb, int *err, void *pv) { (void)hf; (void)mem; (void)pv; if (err) *err = 0; return cb; }
static int  __cdecl fci_close_throw(INT_PTR hf, int *err, void *pv)
{
    (void)hf; (void)pv;
    if (err) *err = 0;
    InterlockedIncrement(&g_fci_close_called);
    RaiseException(EXC_H32_TEST, 0, 0, NULL);
    return 0;
}
static LONG __cdecl fci_seek(INT_PTR hf, LONG dist, int seektype, int *err, void *pv) { (void)hf; (void)dist; (void)seektype; (void)pv; if (err) *err = 0; return 0; }
static int  __cdecl fci_delete(char *pszFile, int *err, void *pv) { (void)pszFile; (void)pv; if (err) *err = 0; return 0; }
static BOOL __cdecl fci_get_temp(char *pszTempName, int cbTempName, void *pv)
{
    (void)pv;
    /* Long > 64-char temp path to ensure std::string heap allocation (exceeding SSO) */
    const char *long_name = "C:\\temp\\fci_long_temp_path_exceeding_sso_capacity_0123456789_abcdefghijklm.tmp";
    if (cbTempName > (int)strlen(long_name)) {
        strcpy(pszTempName, long_name);
        return TRUE;
    }
    return FALSE;
}
static int __cdecl fci_file_placed(FCI_CCAB_t *pccab, char *pszFile, LONG cbFile, BOOL fContinuation, void *pv)
{ (void)pccab; (void)pszFile; (void)cbFile; (void)fContinuation; (void)pv; return 0; }

static BOOL (WINAPI *g_fn_fci_destroy)(void *) = NULL;
static void fci_destroy_fn(void *arg) { g_fn_fci_destroy(arg); }

typedef struct {
    void *(WINAPI *Allocate)(void *, SIZE_T);
    void  (WINAPI *Free)(void *, void *);
    void *UserContext;
} COMP_ALLOC_t;

static volatile LONG g_comp_free_hits = 0;
static void *WINAPI comp_alloc_cb(void *ctx, SIZE_T sz) { (void)ctx; return malloc(sz ? sz : 1); }
static void  WINAPI comp_free_cb_throw(void *ctx, void *p)
{
    (void)ctx;
    free(p);
    if (InterlockedIncrement(&g_comp_free_hits) == 1)
        RaiseException(EXC_H32_TEST, 0, 0, NULL);
}

typedef struct {
    BOOL (WINAPI *fnCompress)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    void *h;
} CompCallArg;

static void comp_call_fn(void *arg)
{
    CompCallArg *a = (CompCallArg *)arg;
    BYTE in[64] = {1, 2, 3, 4};
    BYTE out[256] = {0};
    SIZE_T out_sz = 0;
    a->fnCompress(a->h, in, sizeof(in), out, sizeof(out), &out_sz);
}

static void test_cabinet(void)
{
    HMODULE hcab = LoadLibraryW(L"cabinet.dll");
    CHECK(hcab != NULL, "cabinet.dll loaded");
    if (!hcab) return;

    typedef void *(__cdecl *pFCICreate)(FCI_ERF_t *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, FCI_CCAB_t *, void *);
    typedef BOOL  (__cdecl *pFCIDestroy)(void *);
    pFCICreate fnCreate = (pFCICreate)(void *)GetProcAddress(hcab, "FCICreate");
    pFCIDestroy fnDestroy = (pFCIDestroy)(void *)GetProcAddress(hcab, "FCIDestroy");
    CHECK(fnCreate && fnDestroy, "FCI exports resolved");

    if (fnCreate && fnDestroy) {
        g_fci_free_called = 0;
        g_fci_close_called = 0;
        FCI_ERF_t erf = {0};
        FCI_CCAB_t ccab = {0};
        ccab.cb = 0x100000;
        ccab.cbFolderThresh = 0x100000;
        strcpy(ccab.szCab, "test.cab");
        strcpy(ccab.szCabPath, "C:\\");
        void *hfci = fnCreate(&erf, (void *)fci_file_placed, (void *)fci_alloc, (void *)fci_free,
                              (void *)fci_open, (void *)fci_read, (void *)fci_write, (void *)fci_close_throw,
                              (void *)fci_seek, (void *)fci_delete, (void *)fci_get_temp, &ccab, NULL);
        CHECK(hfci != NULL, "FCICreate succeeded");
        if (hfci) {
            g_fn_fci_destroy = (BOOL (WINAPI *)(void *))(void *)fnDestroy;
            struct seh_node sn = {0, 0};
            /* Note: FCIDestroy is __cdecl on both arches; wrap directly */
            int caught = seh_call(fci_destroy_fn, hfci, &sn);
            CHECK(caught == 1 && sn.code == EXC_H32_TEST, "H32-AV-06 FCIDestroy SEH caught=%d", caught);
            CHECK(g_fci_close_called >= 1 && g_fci_free_called >= 1,
                  "H32-AV-06 FCIDestroy unwind ran fn_free (close=%ld free=%ld)",
                  (long)g_fci_close_called, (long)g_fci_free_called);
        }
    }

    typedef BOOL (WINAPI *pCreateComp)(DWORD, COMP_ALLOC_t *, void **);
    typedef BOOL (WINAPI *pCompress)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    typedef BOOL (WINAPI *pCloseComp)(void *);
    pCreateComp fnCC = (pCreateComp)(void *)GetProcAddress(hcab, "CreateCompressor");
    pCompress   fnCm = (pCompress)(void *)GetProcAddress(hcab, "Compress");
    pCloseComp  fnCl = (pCloseComp)(void *)GetProcAddress(hcab, "CloseCompressor");
    if (fnCC && fnCm && fnCl) {
        g_comp_free_hits = 0;
        COMP_ALLOC_t ca = { comp_alloc_cb, comp_free_cb_throw, NULL };
        void *hc = NULL;
        CHECK(fnCC(2 /* COMPRESS_ALGORITHM_MSZIP */, &ca, &hc) == TRUE && hc != NULL, "CreateCompressor(MSZIP)");
        if (hc) {
            CompCallArg arg = { fnCm, hc };
            struct seh_node sn = {0, 0};
            int caught = seh_call(comp_call_fn, &arg, &sn);
            CHECK(caught == 1 && sn.code == EXC_H32_TEST, "H32-AV-06 comp_unwind_work SEH caught=%d", caught);
            CHECK(fnCl(hc) == TRUE, "CloseCompressor post-SEH");
        }
    }
}

/* ============================================================================
 * 8. src/directml.cpp: H32-AV-06 P1 (staging offs BoxVec + UnwindUndo Unmap)
 * ============================================================================ */
DEFINE_GUID(IID_IDMLDevice_h32,           0x6dbd6437, 0x96fd, 0x423f, 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f);
DEFINE_GUID(IID_IDMLOperator_h32,         0x26caae7a, 0x3081, 0x4633, 0x95, 0x81, 0x22, 0x6f, 0xbe, 0x57, 0x69, 0x4d);
DEFINE_GUID(IID_IDMLCompiledOperator_h32, 0x6b15e56a, 0xbf5c, 0x4902, 0x92, 0xd8, 0xda, 0x3a, 0x65, 0x0a, 0xfe, 0xa4);
DEFINE_GUID(IID_IDMLBindingTable_h32,     0x29c687dc, 0xde74, 0x4e3b, 0xab, 0x00, 0x11, 0x68, 0xf2, 0xfc, 0x3c, 0xfc);
DEFINE_GUID(IID_IDMLCommandRecorder_h32,  0xe6857a76, 0x2e3e, 0x4fdd, 0xbf, 0xf4, 0x5d, 0x2b, 0xa1, 0x0f, 0xb4, 0x53);

typedef struct { UINT32 DataType, Flags, DimensionCount; const UINT32 *Sizes; const UINT32 *Strides; UINT64 TotalBytes; UINT32 Align; } DML_BTD_t;
typedef struct { UINT32 Type; const void *Desc; } DML_TD_t;
typedef struct { const DML_TD_t *In, *Out; const void *SB; } DML_ID_t;
typedef struct { UINT32 Type; const void *Desc; } DML_OD_t;
typedef struct { void *Disp; SIZE_T Cpu; UINT64 Gpu; UINT32 Size; } DML_BTDESC_t;
typedef struct { void *Buf; UINT64 Off, Sz; } DML_BB_t;
typedef struct { UINT32 Type; const void *Desc; } DML_BD_t;

typedef struct { const void *lpVtbl; LONG refs; } DmlMock;
static float g_dml_stg_rb[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
static float g_dml_stg_up[4] = { 0 };
static volatile LONG g_dml_map_cnt = 0;
static volatile LONG g_dml_unmap_cnt = 0;
static int g_dml_throw_on_copy = 0;
static int g_dml_copy_calls = 0;

static HRESULT WINAPI dm_qi(void *p, REFIID r, void **o) { (void)r; *o = p; InterlockedIncrement(&((DmlMock *)p)->refs); return S_OK; }
static ULONG   WINAPI dm_add(void *p) { return (ULONG)InterlockedIncrement(&((DmlMock *)p)->refs); }
static ULONG   WINAPI dm_rel(void *p) { return (ULONG)InterlockedDecrement(&((DmlMock *)p)->refs); }
static HRESULT WINAPI dm_ok(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI dm_map_fail(void *p, UINT s, const void *r, void **o) { (void)p; (void)s; (void)r; if (o) *o = NULL; return E_INVALIDARG; }
static HRESULT WINAPI dm_map_rb(void *p, UINT s, const void *r, void **o) { (void)p; (void)s; (void)r; InterlockedIncrement(&g_dml_map_cnt); *o = g_dml_stg_rb; return S_OK; }
static HRESULT WINAPI dm_map_up(void *p, UINT s, const void *r, void **o) { (void)p; (void)s; (void)r; InterlockedIncrement(&g_dml_map_cnt); *o = g_dml_stg_up; return S_OK; }
static void    WINAPI dm_unmap(void *p, UINT s, const void *r) { (void)p; (void)s; (void)r; InterlockedIncrement(&g_dml_unmap_cnt); }
static void    WINAPI dm_exec_cl(void *p, UINT n, void *const *l) { (void)p; (void)n; (void)l; }
static HRESULT WINAPI dm_sig(void *p, void *f, UINT64 v) { (void)p; (void)f; (void)v; return S_OK; }
static UINT64  WINAPI dm_fen_val(void *p) { (void)p; return 0xFFFFFFFFULL; }
static HRESULT WINAPI dm_fen_ev(void *p, UINT64 v, HANDLE e) { (void)p; (void)v; if (e) SetEvent(e); return S_OK; }
static HRESULT WINAPI dm_cl_reset(void *p, void *a, void *pso) { (void)p; (void)a; (void)pso; return S_OK; }
static void    WINAPI dm_cl_copy(void *p, void *dst, UINT64 doff, void *src, UINT64 soff, UINT64 sz)
{
    (void)p; (void)dst; (void)doff; (void)src; (void)soff; (void)sz;
    g_dml_copy_calls++;
    if (g_dml_throw_on_copy && g_dml_copy_calls == g_dml_throw_on_copy)
        RaiseException(EXC_H32_TEST, 0, 0, NULL);
}

static const void *g_dm_def_res_vtbl[10] = {
    (const void *)dm_qi, (const void *)dm_add, (const void *)dm_rel,
    (const void *)dm_ok, (const void *)dm_ok, (const void *)dm_ok, (const void *)dm_ok,
    (const void *)dm_ok, (const void *)dm_map_fail, (const void *)dm_unmap
};
static const void *g_dm_rb_res_vtbl[10] = {
    (const void *)dm_qi, (const void *)dm_add, (const void *)dm_rel,
    (const void *)dm_ok, (const void *)dm_ok, (const void *)dm_ok, (const void *)dm_ok,
    (const void *)dm_ok, (const void *)dm_map_rb, (const void *)dm_unmap
};
static const void *g_dm_up_res_vtbl[10] = {
    (const void *)dm_qi, (const void *)dm_add, (const void *)dm_rel,
    (const void *)dm_ok, (const void *)dm_ok, (const void *)dm_ok, (const void *)dm_ok,
    (const void *)dm_ok, (const void *)dm_map_up, (const void *)dm_unmap
};
static const void *g_dm_q_vtbl[16];
static const void *g_dm_alloc_vtbl[10];
static const void *g_dm_cl_vtbl[20];
static const void *g_dm_fen_vtbl[12];
static const void *g_dm_dev_vtbl[40];

static DmlMock g_dm_q, g_dm_alloc, g_dm_cl, g_dm_fen, g_dm_rb, g_dm_up;

static HRESULT WINAPI dm_dev_cq(void *p, const void *d, REFIID r, void **o) { (void)p; (void)d; (void)r; InterlockedIncrement(&g_dm_q.refs); *o = &g_dm_q; return S_OK; }
static HRESULT WINAPI dm_dev_ca(void *p, UINT t, REFIID r, void **o) { (void)p; (void)t; (void)r; InterlockedIncrement(&g_dm_alloc.refs); *o = &g_dm_alloc; return S_OK; }
static HRESULT WINAPI dm_dev_cl(void *p, UINT m, UINT t, void *a, void *pso, REFIID r, void **o) { (void)p; (void)m; (void)t; (void)a; (void)pso; (void)r; InterlockedIncrement(&g_dm_cl.refs); *o = &g_dm_cl; return S_OK; }
static HRESULT WINAPI dm_dev_fen(void *p, UINT64 v, UINT f, REFIID r, void **o) { (void)p; (void)v; (void)f; (void)r; InterlockedIncrement(&g_dm_fen.refs); *o = &g_dm_fen; return S_OK; }
static HRESULT WINAPI dm_dev_cr(void *p, const UINT32 *hp, UINT hf, const void *rd, UINT st, const void *cv, REFIID r, void **o)
{
    (void)p; (void)hf; (void)rd; (void)st; (void)cv; (void)r;
    /* hp[0] == D3D12_HEAP_TYPE: 2=UPLOAD, 3=READBACK */
    DmlMock *m = (hp && hp[0] == 2) ? &g_dm_up : &g_dm_rb;
    InterlockedIncrement(&m->refs);
    *o = m;
    return S_OK;
}

typedef struct {
    void **rec;
    void *cl;
    void *co;
    void *bt;
} DmlDispArg;

static void dml_disp_fn(void *arg)
{
    DmlDispArg *a = (DmlDispArg *)arg;
    typedef void (WINAPI *pRecDisp)(void *, void *, void *, void *);
    void **vtbl = (void **)(*a->rec);
    ((pRecDisp)vtbl[8])(a->rec, a->cl, a->co, a->bt);
}

static void test_directml(void)
{
    HMODULE hdml = LoadLibraryW(L"directml.dll");
    CHECK(hdml != NULL, "directml.dll loaded");
    if (!hdml) return;
    typedef HRESULT (WINAPI *pDmlCreate)(void *, UINT32, REFIID, void **);
    pDmlCreate fnCreate = (pDmlCreate)(void *)GetProcAddress(hdml, "DMLCreateDevice");
    CHECK(fnCreate != NULL, "DMLCreateDevice resolved");
    if (!fnCreate) return;

    for (int i = 0; i < 16; i++) g_dm_q_vtbl[i] = (const void *)dm_ok;
    g_dm_q_vtbl[0] = (const void *)dm_qi; g_dm_q_vtbl[1] = (const void *)dm_add; g_dm_q_vtbl[2] = (const void *)dm_rel;
    g_dm_q_vtbl[10] = (const void *)dm_exec_cl; g_dm_q_vtbl[14] = (const void *)dm_sig;

    for (int i = 0; i < 10; i++) g_dm_alloc_vtbl[i] = (const void *)dm_ok;
    g_dm_alloc_vtbl[0] = (const void *)dm_qi; g_dm_alloc_vtbl[1] = (const void *)dm_add; g_dm_alloc_vtbl[2] = (const void *)dm_rel;

    for (int i = 0; i < 20; i++) g_dm_cl_vtbl[i] = (const void *)dm_ok;
    g_dm_cl_vtbl[0] = (const void *)dm_qi; g_dm_cl_vtbl[1] = (const void *)dm_add; g_dm_cl_vtbl[2] = (const void *)dm_rel;
    g_dm_cl_vtbl[9] = (const void *)dm_ok; /* Close */
    g_dm_cl_vtbl[10] = (const void *)dm_cl_reset;
    g_dm_cl_vtbl[15] = (const void *)dm_cl_copy; /* CopyBufferRegion */

    for (int i = 0; i < 12; i++) g_dm_fen_vtbl[i] = (const void *)dm_ok;
    g_dm_fen_vtbl[0] = (const void *)dm_qi; g_dm_fen_vtbl[1] = (const void *)dm_add; g_dm_fen_vtbl[2] = (const void *)dm_rel;
    g_dm_fen_vtbl[8] = (const void *)dm_fen_val; g_dm_fen_vtbl[9] = (const void *)dm_fen_ev;

    for (int i = 0; i < 40; i++) g_dm_dev_vtbl[i] = (const void *)dm_ok;
    g_dm_dev_vtbl[0] = (const void *)dm_qi; g_dm_dev_vtbl[1] = (const void *)dm_add; g_dm_dev_vtbl[2] = (const void *)dm_rel;
    g_dm_dev_vtbl[8] = (const void *)dm_dev_cq;
    g_dm_dev_vtbl[9] = (const void *)dm_dev_ca;
    g_dm_dev_vtbl[12] = (const void *)dm_dev_cl;
    g_dm_dev_vtbl[27] = (const void *)dm_dev_cr;
    g_dm_dev_vtbl[36] = (const void *)dm_dev_fen;

    g_dm_q.lpVtbl = g_dm_q_vtbl; g_dm_q.refs = 1;
    g_dm_alloc.lpVtbl = g_dm_alloc_vtbl; g_dm_alloc.refs = 1;
    g_dm_cl.lpVtbl = g_dm_cl_vtbl; g_dm_cl.refs = 1;
    g_dm_fen.lpVtbl = g_dm_fen_vtbl; g_dm_fen.refs = 1;
    g_dm_rb.lpVtbl = g_dm_rb_res_vtbl; g_dm_rb.refs = 1;
    g_dm_up.lpVtbl = g_dm_up_res_vtbl; g_dm_up.refs = 1;
    DmlMock dev_m = { g_dm_dev_vtbl, 1 };
    DmlMock res_in = { g_dm_def_res_vtbl, 1 };
    DmlMock res_out = { g_dm_def_res_vtbl, 1 };

    void **dml = NULL;
    CHECK(SUCCEEDED(fnCreate(&dev_m, 0, &IID_IDMLDevice_h32, (void **)&dml)) && dml, "DMLCreateDevice(mock)");
    if (!dml) return;
    void **dvt = (void **)(*dml);
    typedef HRESULT (WINAPI *pCrOp)(void *, const DML_OD_t *, REFIID, void **);
    typedef HRESULT (WINAPI *pCpOp)(void *, void *, UINT32, REFIID, void **);
    typedef HRESULT (WINAPI *pCrRec)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *pCrBt)(void *, const DML_BTDESC_t *, REFIID, void **);

    UINT32 sizes[4] = { 1, 1, 1, 4 };
    DML_BTD_t btd = { 1, 0, 4, sizes, NULL, 16, 0 };
    DML_TD_t td = { 1, &btd };
    DML_ID_t idd = { &td, &td, NULL };
    DML_OD_t od = { 1, &idd };
    void *op = NULL, *co = NULL;
    void **bt = NULL, **rec = NULL;
    if (SUCCEEDED(((pCrOp)dvt[8])(dml, &od, &IID_IDMLOperator_h32, &op)) && op &&
        SUCCEEDED(((pCpOp)dvt[9])(dml, op, 0, &IID_IDMLCompiledOperator_h32, &co)) && co) {
        DML_BTDESC_t btdesc = { co, 0, 0, 4 };
        if (SUCCEEDED(((pCrBt)dvt[12])(dml, &btdesc, &IID_IDMLBindingTable_h32, (void **)&bt)) && bt &&
            SUCCEEDED(((pCrRec)dvt[11])(dml, &IID_IDMLCommandRecorder_h32, (void **)&rec)) && rec) {
            typedef void (WINAPI *pBind)(void *, UINT32, const DML_BD_t *);
            void **btv = (void **)(*bt);
            DML_BB_t bbi = { &res_in, 0, 16 }, bbo = { &res_out, 0, 16 };
            DML_BD_t bdi = { 1, &bbi }, bdo = { 1, &bbo };
            ((pBind)btv[8])(bt, 1, &bdi);
            ((pBind)btv[9])(bt, 1, &bdo);

            /* Normal staging dispatch */
            g_dml_map_cnt = 0; g_dml_unmap_cnt = 0; g_dml_copy_calls = 0; g_dml_throw_on_copy = 0;
            memset(g_dml_stg_up, 0, sizeof(g_dml_stg_up));
            DmlDispArg da = { rec, &g_dm_cl, co, bt };
            dml_disp_fn(&da);
            CHECK(g_dml_map_cnt == 2 && g_dml_unmap_cnt == 2,
                  "H32-AV-06 DirectML staging Map/Unmap balanced (map=%ld unmap=%ld)",
                  (long)g_dml_map_cnt, (long)g_dml_unmap_cnt);
            CHECK(g_dml_stg_up[0] == 1.0f && g_dml_stg_up[3] == 4.0f,
                  "H32-AV-06 DirectML identity output copied via staging");

            /* SEH unwind mid-staging (during upload CopyBufferRegion) */
            g_dml_map_cnt = 0; g_dml_unmap_cnt = 0; g_dml_copy_calls = 0; g_dml_throw_on_copy = 2;
            struct seh_node sn = {0, 0};
            int caught = seh_call(dml_disp_fn, &da, &sn);
            CHECK(caught == 1 && sn.code == EXC_H32_TEST, "H32-AV-06 DirectML staging SEH caught=%d", caught);
            CHECK(g_dml_map_cnt == g_dml_unmap_cnt, "H32-AV-06 DirectML SEH Map/Unmap balanced (%ld==%ld)",
                  (long)g_dml_map_cnt, (long)g_dml_unmap_cnt);

            IUnknown_Release((IUnknown *)rec);
            IUnknown_Release((IUnknown *)bt);
        }
        IUnknown_Release((IUnknown *)co);
        IUnknown_Release((IUnknown *)op);
    }
    IUnknown_Release((IUnknown *)dml);
}

/* ============================================================================
 * 9. src/msvfw32.cpp: H32-AV-06 P1 (DrawDibBegin / DrawDibDraw SEH unwind)
 * ============================================================================ */
#define FOURCC_H32T mmioFOURCC('H','3','2','T')
#define ICM_DECOMPRESS_GET_FORMAT_ 0x4004u
#define ICM_DECOMPRESS_QUERY_      0x400Bu
#define ICM_DECOMPRESS_BEGIN_      0x400Cu
#define ICM_DECOMPRESS_            0x400Du

static int g_vfw_throw_msg = 0;
static LRESULT WINAPI h32_vfw_drvproc(DWORD_PTR id, HANDLE hdrvr, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)hdrvr;
    if ((int)msg == g_vfw_throw_msg) RaiseException(EXC_H32_TEST, 0, 0, NULL);
    switch (msg) {
    case 0x0001: /* DRV_LOAD */ return 1;
    case 0x0003: /* DRV_OPEN */ return 1;
    case 0x0004: /* DRV_CLOSE */ return 1;
    case 0x0006: /* DRV_FREE */ return 1;
    case ICM_DECOMPRESS_QUERY_: return 0; /* ICERR_OK */
    case ICM_DECOMPRESS_GET_FORMAT_: {
        BITMAPINFOHEADER *in = (BITMAPINFOHEADER *)(uintptr_t)l1;
        BITMAPINFOHEADER *out = (BITMAPINFOHEADER *)(uintptr_t)l2;
        if (!out) return sizeof(BITMAPINFOHEADER);
        memset(out, 0, sizeof(*out));
        out->biSize = sizeof(*out);
        out->biWidth = in ? in->biWidth : 4;
        out->biHeight = in ? in->biHeight : 4;
        out->biPlanes = 1;
        out->biBitCount = 32;
        out->biCompression = BI_RGB;
        out->biSizeImage = (DWORD)(out->biWidth * out->biHeight * 4);
        return 0;
    }
    case ICM_DECOMPRESS_BEGIN_: return 0;
    case ICM_DECOMPRESS_: return 0;
    default: return 0;
    }
}

typedef struct {
    BOOL (WINAPI *fnBegin)(HANDLE, HDC, int, int, BITMAPINFOHEADER *, int, int, UINT);
    BOOL (WINAPI *fnDraw)(HANDLE, HDC, int, int, int, int, BITMAPINFOHEADER *, void *, int, int, int, int, UINT);
    HANDLE hdd;
    HDC hdc;
    BITMAPINFOHEADER *bi;
    void *bits;
    int do_draw;
} VfwCallArg;

static void vfw_call_fn(void *arg)
{
    VfwCallArg *a = (VfwCallArg *)arg;
    if (!a->do_draw) a->fnBegin(a->hdd, a->hdc, 4, 4, a->bi, 4, 4, 0);
    else a->fnDraw(a->hdd, a->hdc, 0, 0, 4, 4, a->bi, a->bits, 0, 0, 4, 4, 0);
}

static void test_msvfw32(void)
{
    HMODULE hvfw = LoadLibraryW(L"msvfw32.dll");
    CHECK(hvfw != NULL, "msvfw32.dll loaded");
    if (!hvfw) return;

    typedef BOOL   (WINAPI *pICInstall)(DWORD, DWORD, LPARAM, LPSTR, UINT);
    typedef BOOL   (WINAPI *pICRemove)(DWORD, DWORD, UINT);
    typedef HANDLE (WINAPI *pDDOpen)(void);
    typedef BOOL   (WINAPI *pDDClose)(HANDLE);
    typedef BOOL   (WINAPI *pDDBegin)(HANDLE, HDC, int, int, BITMAPINFOHEADER *, int, int, UINT);
    typedef BOOL   (WINAPI *pDDDraw)(HANDLE, HDC, int, int, int, int, BITMAPINFOHEADER *, void *, int, int, int, int, UINT);

    pICInstall fnInst  = (pICInstall)(void *)GetProcAddress(hvfw, "ICInstall");
    pICRemove  fnRem   = (pICRemove)(void *)GetProcAddress(hvfw, "ICRemove");
    pDDOpen    fnOpen  = (pDDOpen)(void *)GetProcAddress(hvfw, "DrawDibOpen");
    pDDClose   fnClose = (pDDClose)(void *)GetProcAddress(hvfw, "DrawDibClose");
    pDDBegin   fnBegin = (pDDBegin)(void *)GetProcAddress(hvfw, "DrawDibBegin");
    pDDDraw    fnDraw  = (pDDDraw)(void *)GetProcAddress(hvfw, "DrawDibDraw");
    CHECK(fnInst && fnRem && fnOpen && fnClose && fnBegin && fnDraw, "msvfw32 exports resolved");
    if (!fnInst || !fnRem || !fnOpen || !fnClose || !fnBegin || !fnDraw) return;

    CHECK(fnInst(mmioFOURCC('V','I','D','C'), FOURCC_H32T, (LPARAM)(uintptr_t)h32_vfw_drvproc, NULL, 0x0001 /* ICINSTALL_FUNCTION */) == TRUE,
          "ICInstall custom H32T codec");

    HANDLE hdd = fnOpen();
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdd != NULL && hdc != NULL, "DrawDibOpen & CreateCompatibleDC");
    if (hdd && hdc) {
        BITMAPINFOHEADER bi_comp = {0};
        bi_comp.biSize = sizeof(bi_comp);
        bi_comp.biWidth = 4;
        bi_comp.biHeight = 4;
        bi_comp.biPlanes = 1;
        bi_comp.biBitCount = 24;
        bi_comp.biCompression = FOURCC_H32T;
        bi_comp.biSizeImage = 64;
        BYTE bits[64] = {0};

        /* SEH unwind inside DrawDibBegin -> ICM_DECOMPRESS_BEGIN */
        g_vfw_throw_msg = (int)ICM_DECOMPRESS_BEGIN_;
        VfwCallArg ca = { fnBegin, fnDraw, hdd, hdc, &bi_comp, bits, 0 };
        struct seh_node sn = {0, 0};
        int caught = seh_call(vfw_call_fn, &ca, &sn);
        CHECK(caught == 1 && sn.code == EXC_H32_TEST, "H32-AV-06 DrawDibBegin SEH caught=%d", caught);

        /* SEH unwind inside DrawDibDraw -> ICM_DECOMPRESS */
        g_vfw_throw_msg = (int)ICM_DECOMPRESS_;
        ca.do_draw = 1;
        sn.asked = 0; sn.code = 0;
        caught = seh_call(vfw_call_fn, &ca, &sn);
        CHECK(caught == 1 && sn.code == EXC_H32_TEST, "H32-AV-06 DrawDibDraw SEH caught=%d", caught);

        /* Verify op_mtx was unlocked: subsequent uncompressed DrawDibBegin succeeds */
        g_vfw_throw_msg = 0;
        BITMAPINFOHEADER bi_rgb = {0};
        bi_rgb.biSize = sizeof(bi_rgb);
        bi_rgb.biWidth = 4;
        bi_rgb.biHeight = 4;
        bi_rgb.biPlanes = 1;
        bi_rgb.biBitCount = 32;
        bi_rgb.biCompression = BI_RGB;
        CHECK(fnBegin(hdd, hdc, 4, 4, &bi_rgb, 4, 4, 0) == TRUE, "H32-AV-06 DrawDibBegin post-SEH unlocked");
    }
    if (hdc) DeleteDC(hdc);
    if (hdd) CHECK(fnClose(hdd) == TRUE, "DrawDibClose");
    fnRem(mmioFOURCC('V','I','D','C'), FOURCC_H32T, 0);
}

/* ============================================================================
 * 10. src/user32_pointer.cpp: H32-AV-07 P1
 * ============================================================================ */
static void test_user32_pointer(void)
{
    HMODULE hu = GetModuleHandleW(L"user32.dll");
    CHECK(hu != NULL, "user32.dll loaded");
    if (!hu) return;

    typedef BOOL   (WINAPI *pInitTouch)(UINT32, DWORD);
    typedef BOOL   (WINAPI *pInjTouch)(UINT32, const void *);
    typedef HANDLE (WINAPI *pCrSynth)(DWORD, ULONG, DWORD);
    typedef BOOL   (WINAPI *pInjSynth)(HANDLE, const void *, UINT32);
    typedef void   (WINAPI *pDstSynth)(HANDLE);

    pInitTouch fnInit = (pInitTouch)(void *)GetProcAddress(hu, "InitializeTouchInjection");
    pInjTouch  fnInjT = (pInjTouch)(void *)GetProcAddress(hu, "InjectTouchInput");
    pCrSynth   fnCrS  = (pCrSynth)(void *)GetProcAddress(hu, "CreateSyntheticPointerDevice");
    pInjSynth  fnInjS = (pInjSynth)(void *)GetProcAddress(hu, "InjectSyntheticPointerInput");
    pDstSynth  fnDstS = (pDstSynth)(void *)GetProcAddress(hu, "DestroySyntheticPointerDevice");
    CHECK(fnInit && fnInjT && fnCrS && fnInjS && fnDstS, "user32 pointer exports resolved");

    if (fnInit && fnInjT) {
        CHECK(fnInit(10, 1 /* TOUCH_FEEDBACK_DEFAULT */) == TRUE, "InitializeTouchInjection");
        SetLastError(0);
        CHECK(fnInjT(2, (const void *)(uintptr_t)0x1000) == FALSE && GetLastError() == ERROR_NOACCESS,
              "H32-AV-07 InjectTouchInput bad ptr -> ERROR_NOACCESS (err=%lu)", (unsigned long)GetLastError());
    }
    if (fnCrS && fnInjS && fnDstS) {
        HANDLE hs = fnCrS(2 /* PT_TOUCH */, 10, 1 /* POINTER_FEEDBACK_DEFAULT */);
        CHECK(hs != NULL, "CreateSyntheticPointerDevice");
        if (hs) {
            SetLastError(0);
            CHECK(fnInjS(hs, (const void *)(uintptr_t)0x1000, 2) == FALSE && GetLastError() == ERROR_NOACCESS,
                  "H32-AV-07 InjectSyntheticPointerInput bad ptr -> ERROR_NOACCESS (err=%lu)", (unsigned long)GetLastError());
            fnDstS(hs);
        }
    }
}

/* ============================================================================
 * 11. src/odbc32.cpp: H32-AV-07 P1 + H32-UNIFY-08 P2
 * ============================================================================ */
static void test_odbc32(void)
{
    HMODULE hcp = LoadLibraryW(L"odbccp32.dll");
    CHECK(hcp != NULL, "odbccp32.dll loaded");
    if (!hcp) return;

    typedef BOOL (WINAPI *pGetDrvA)(LPSTR, WORD, WORD *);
    typedef BOOL (WINAPI *pGetDrvW)(LPWSTR, WORD, WORD *);
    pGetDrvA fnDrvA = (pGetDrvA)(void *)GetProcAddress(hcp, "SQLGetInstalledDrivers");
    pGetDrvW fnDrvW = (pGetDrvW)(void *)GetProcAddress(hcp, "SQLGetInstalledDriversW");
    CHECK(fnDrvA && fnDrvW, "odbccp32 SQLGetInstalledDrivers{,W} resolved");

    /* 11a. H32-AV-07: unmapped / read-only lpszBuf with large cbBufMax rejected upfront */
    WORD out_len = 0;
    CHECK(fnDrvA((LPSTR)(uintptr_t)0x1000, 65535, &out_len) == FALSE,
          "H32-AV-07 SQLGetInstalledDrivers(unmapped, 65535) -> FALSE");
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO page for odbc");
    if (ro) {
        CHECK(fnDrvA((LPSTR)ro, 4096, &out_len) == FALSE,
              "H32-AV-07 SQLGetInstalledDrivers(RO, 4096) -> FALSE");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* 11b. H32-UNIFY-08: registry value > 1200 WCHARs & driver name > 600 WCHARs not silently dropped */
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ODBC\\ODBCINST.INI\\ODBC Drivers",
                        0, NULL, 0, KEY_WRITE | KEY_READ, NULL, &hk, NULL) == ERROR_SUCCESS) {
        WCHAR long_name[700];
        wcscpy(long_name, L"H32_LongOdbcDriver_");
        while (wcslen(long_name) < 620) wcscat(long_name, L"0123456789ABCDEF");
        WCHAR long_val[1300];
        wcscpy(long_val, L"Installed_");
        while (wcslen(long_val) < 1220) wcscat(long_val, L"VALUE_0123456789_");

        LONG rset = RegSetValueExW(hk, long_name, 0, REG_SZ, (const BYTE *)long_val,
                                   (DWORD)((wcslen(long_val) + 1) * sizeof(WCHAR)));
        CHECK(rset == ERROR_SUCCESS, "RegSetValueExW long ODBC driver entry");

        WCHAR bufW[4096] = {0};
        WORD gotW = 0;
        CHECK(fnDrvW(bufW, 4096, &gotW) == TRUE && gotW > 620,
              "H32-UNIFY-08 SQLGetInstalledDriversW succeeded (gotW=%u)", (unsigned)gotW);
        int found = 0;
        for (const WCHAR *p = bufW; *p; p += wcslen(p) + 1) {
            if (wcscmp(p, long_name) == 0) { found = 1; break; }
        }
        CHECK(found == 1, "H32-UNIFY-08 >600-char driver with >1200-char value NOT dropped");

        char bufA[4096] = {0};
        WORD gotA = 0;
        CHECK(fnDrvA(bufA, 4096, &gotA) == TRUE && gotA > 620,
              "H32-UNIFY-08 SQLGetInstalledDrivers(ANSI) succeeded (gotA=%u)", (unsigned)gotA);

        RegDeleteValueW(hk, long_name);
        RegCloseKey(hk);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");

    test_xps();
    test_dbghelp();
    test_opcservices();
    test_qmgr();
    test_snmp_wsd();
    test_dmusic();
    test_cabinet();
    test_directml();
    test_msvfw32();
    test_user32_pointer();
    test_odbc32();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H32_P0_AV_UAF_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H32_P0_AV_UAF_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}

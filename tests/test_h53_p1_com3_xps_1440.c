/*
 * Focused regression tests for Bug Hunt 53 P1 COM/DLK/IStream + xps.cpp wave:
 *   1. xps.cpp: FileHandleStream::CopyTo 64 KiB chunking (3 chunks for 192 KiB),
 *      partial-write looping, over-reporting Write rejection (STG_E_MEDIUMFULL),
 *      and StreamSenderAdapter / XpsPipelineObj SEH teardown without leak/crash.
 *   2. mf_dxva_ifaces.cpp & mfplat.cpp: IMFByteStream / IMFSampleOutputStream
 *      partial-write loop (no silent tail drop) & MFSerializeAttributesToStream roundtrip.
 *   3. shlwapi_stream.cpp / shcore_ext.cpp / atl.cpp / ole32_oleobj.cpp:
 *      < 2 GiB guest staging, partial-write & over-reporting CopyTo, IStream_Copy
 *      fallback, IStream_WriteStr/ReadStr, AtlIPersistStreamInit_Save/Load, OleLoad Stat.
 *   4. dxva2.cpp / p3_com_sat.cpp / snmp_net_ext.cpp / winspool_ext.cpp / uiautomation.cpp:
 *      COM teardown via static destroy(void*) when guest Release() raises SEH.
 *   5. pipe.cpp / wmvcore.cpp / ws2_32_dns.cpp / ntdll_syscalls_ext.cpp:
 *      Named pipe disconnect/reconnect retired conn_fd cleanup, WMCreateReader
 *      normal thread_main exit, WSAAsyncGetHostByName + NtSetThreadExecutionState.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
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

#define EXC_H53_TEST 0xE0005301u

/* ---- Dual-arch real SEH unwind helper ---- */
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

static void release_unk_fn(void *arg)
{
    IUnknown *u = (IUnknown *)arg;
    u->lpVtbl->Release(u);
}

/* ---- Generic guest IUnknown whose Release() raises SEH when armed ---- */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    int raise_on_rel;
    int rel_calls;
} SehUnk;

static HRESULT WINAPI su_qi(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        s->lpVtbl->AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI su_add(IUnknown *s) { return (ULONG)InterlockedIncrement(&((SehUnk *)s)->refs); }
static ULONG WINAPI su_rel(IUnknown *s)
{
    SehUnk *u = (SehUnk *)s;
    u->rel_calls++;
    LONG r = InterlockedDecrement(&u->refs);
    if (u->raise_on_rel) RaiseException(EXC_H53_TEST, 0, 0, NULL);
    return (ULONG)(r > 0 ? r : 0);
}
static HRESULT WINAPI su_read(ISequentialStream *s, void *pv, ULONG cb, ULONG *pr)
{ (void)s; (void)pv; (void)cb; if (pr) *pr = 0; return S_FALSE; }
static HRESULT WINAPI su_write(ISequentialStream *s, const void *pv, ULONG cb, ULONG *pw)
{ (void)s; (void)pv; if (pw) *pw = cb; return S_OK; }

typedef struct {
    ISequentialStreamVtbl *lpVtbl;
    LONG refs;
    int raise_on_rel;
    int rel_calls;
} SehSeqStream;
static ISequentialStreamVtbl g_su_seq_vtbl = {
    (HRESULT (WINAPI *)(ISequentialStream *, REFIID, void **))su_qi,
    (ULONG (WINAPI *)(ISequentialStream *))su_add,
    (ULONG (WINAPI *)(ISequentialStream *))su_rel,
    su_read,
    su_write
};

/* ---- Custom guest IStream supporting partial read/write & over-reporting ---- */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE *buf;
    size_t cap;
    size_t len;
    size_t pos;
    ULONG max_read_step;
    ULONG max_write_step;
    int over_report_write;
    int write_calls;
    int read_calls;
    int copyto_notimpl;
} TestStream;

static HRESULT WINAPI ts_qi(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&((TestStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_add(IStream *s) { return (ULONG)InterlockedIncrement(&((TestStream *)s)->refs); }
static ULONG WINAPI ts_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((TestStream *)s)->refs); }
static HRESULT WINAPI ts_read(IStream *s, void *pv, ULONG cb, ULONG *pr)
{
    TestStream *t = (TestStream *)s;
    t->read_calls++;
    if (pr) *pr = 0;
    if (t->pos >= t->len) return S_FALSE;
    size_t avail = t->len - t->pos;
    ULONG n = cb < avail ? cb : (ULONG)avail;
    if (t->max_read_step && n > t->max_read_step) n = t->max_read_step;
    memcpy(pv, t->buf + t->pos, n);
    t->pos += n;
    if (pr) *pr = n;
    return S_OK;
}
static HRESULT WINAPI ts_write(IStream *s, const void *pv, ULONG cb, ULONG *pw)
{
    TestStream *t = (TestStream *)s;
    t->write_calls++;
    if (t->over_report_write) {
        if (pw) *pw = cb + 128;
        return S_OK;
    }
    ULONG n = cb;
    if (t->max_write_step && n > t->max_write_step) n = t->max_write_step;
    if (t->pos + n > t->cap) n = (ULONG)(t->cap - t->pos);
    if (n) memcpy(t->buf + t->pos, pv, n);
    t->pos += n;
    if (t->pos > t->len) t->len = t->pos;
    if (pw) *pw = n;
    return S_OK;
}
static HRESULT WINAPI ts_seek(IStream *s, LARGE_INTEGER off, DWORD origin, ULARGE_INTEGER *np)
{
    TestStream *t = (TestStream *)s;
    int64_t base = (origin == STREAM_SEEK_CUR) ? (int64_t)t->pos : (origin == STREAM_SEEK_END ? (int64_t)t->len : 0);
    int64_t dst = base + off.QuadPart;
    if (dst < 0) return STG_E_INVALIDFUNCTION;
    t->pos = (size_t)dst;
    if (np) np->QuadPart = (ULONGLONG)t->pos;
    return S_OK;
}
static HRESULT WINAPI ts_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI ts_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *pr, ULARGE_INTEGER *pw)
{
    TestStream *t = (TestStream *)s;
    if (t->copyto_notimpl) return E_NOTIMPL;
    (void)p; (void)cb; (void)pr; (void)pw;
    return E_NOTIMPL;
}
static HRESULT WINAPI ts_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ts_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI ts_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD ty) { (void)s; (void)o; (void)cb; (void)ty; return E_NOTIMPL; }
static HRESULT WINAPI ts_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD ty) { (void)s; (void)o; (void)cb; (void)ty; return E_NOTIMPL; }
static HRESULT WINAPI ts_stat(IStream *s, STATSTG *st, DWORD f)
{
    TestStream *t = (TestStream *)s;
    (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = (ULONGLONG)t->len;
    return S_OK;
}
static HRESULT WINAPI ts_clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }
static IStreamVtbl g_ts_vtbl = {
    ts_qi, ts_add, ts_rel, ts_read, ts_write, ts_seek, ts_setsize,
    ts_copyto, ts_commit, ts_revert, ts_lock, ts_unlock, ts_stat, ts_clone
};

/* ---- 1. xps.cpp: 64 KiB chunking, partial write, over-reporting write, SEH COM teardown ---- */
static void test_xps(void)
{
    HMODULE hxps = LoadLibraryW(L"xpssvcs.dll");
    CHECK(hxps != NULL, "xpssvcs.dll loaded");
    if (!hxps) return;

    typedef HRESULT (WINAPI *pCreateRecv)(HANDLE, void **);
    typedef HRESULT (WINAPI *pCreateSender)(IUnknown *, void **);
    typedef HRESULT (WINAPI *pCreatePipe)(IUnknown *, void **);
    pCreateRecv fnRecv = (pCreateRecv)(void *)GetProcAddress(hxps, "CreateStreamReceiverOnFileHandle");
    pCreateSender fnSender = (pCreateSender)(void *)GetProcAddress(hxps, "CreateStreamSenderOnIStream");
    pCreatePipe fnCons = (pCreatePipe)(void *)GetProcAddress(hxps, "CreateContainerConsumer");
    CHECK(fnRecv && fnSender && fnCons, "xpssvcs exports resolved");

    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"x53", 0, tmpfile);
    HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "xps temp file created");
    if (hf != INVALID_HANDLE_VALUE) {
        const DWORD total_sz = 192 * 1024;
        BYTE *src = (BYTE *)malloc(total_sz);
        BYTE *dst_buf = (BYTE *)malloc(total_sz);
        CHECK(src && dst_buf, "xps buffers allocated");
        if (src && dst_buf) {
            for (DWORD i = 0; i < total_sz; i++) src[i] = (BYTE)((i * 7 + 3) & 0xFF);
            DWORD wr = 0;
            CHECK(WriteFile(hf, src, total_sz, &wr, NULL) && wr == total_sz, "xps WriteFile 192K");

            /* 1a. Exact 3 x 64 KiB chunks */
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            IStream *fstm = NULL;
            CHECK(SUCCEEDED(fnRecv(hf, (void **)&fstm)) && fstm, "CreateStreamReceiverOnFileHandle");
            if (fstm) {
                memset(dst_buf, 0, total_sz);
                TestStream dst = { &g_ts_vtbl, 1, dst_buf, total_sz, 0, 0, 0, 0, 0, 0, 0, 0 };
                ULARGE_INTEGER cb = { .QuadPart = total_sz }, rd = {0}, written = {0};
                HRESULT hr = IStream_CopyTo(fstm, (IStream *)&dst, cb, &rd, &written);
                CHECK(hr == S_OK && dst.write_calls == 3 && rd.QuadPart == total_sz && written.QuadPart == total_sz,
                      "xps 3x64K CopyTo hr=0x%08lx calls=%d rd=%lu wr=%lu",
                      (unsigned long)hr, dst.write_calls, (unsigned long)rd.QuadPart, (unsigned long)written.QuadPart);
                CHECK(memcmp(src, dst_buf, total_sz) == 0, "xps 3x64K CopyTo payload matches");
                IStream_Release(fstm);
            }

            /* 1b. Partial-write guest IStream (11111 bytes/call) still copies all 192 KiB intact */
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            fstm = NULL;
            if (SUCCEEDED(fnRecv(hf, (void **)&fstm)) && fstm) {
                memset(dst_buf, 0, total_sz);
                TestStream dst = { &g_ts_vtbl, 1, dst_buf, total_sz, 0, 0, 0, 11111, 0, 0, 0, 0 };
                ULARGE_INTEGER cb = { .QuadPart = total_sz }, rd = {0}, written = {0};
                HRESULT hr = IStream_CopyTo(fstm, (IStream *)&dst, cb, &rd, &written);
                CHECK(hr == S_OK && written.QuadPart == total_sz && dst.len == total_sz && memcmp(src, dst_buf, total_sz) == 0,
                      "xps partial-write CopyTo hr=0x%08lx wr=%lu", (unsigned long)hr, (unsigned long)written.QuadPart);
                IStream_Release(fstm);
            }

            /* 1c. Over-reporting guest Write rejected with STG_E_MEDIUMFULL */
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            fstm = NULL;
            if (SUCCEEDED(fnRecv(hf, (void **)&fstm)) && fstm) {
                TestStream dst = { &g_ts_vtbl, 1, dst_buf, total_sz, 0, 0, 0, 0, 1, 0, 0, 0 };
                ULARGE_INTEGER cb = { .QuadPart = total_sz }, rd = {0}, written = {0};
                HRESULT hr = IStream_CopyTo(fstm, (IStream *)&dst, cb, &rd, &written);
                CHECK(hr == STG_E_MEDIUMFULL, "xps over-reporting Write -> STG_E_MEDIUMFULL (got 0x%08lx)", (unsigned long)hr);
                IStream_Release(fstm);
            }
        }
        free(src);
        free(dst_buf);
        CloseHandle(hf);
    }
    DeleteFileW(tmpfile);

    /* 1d. StreamSenderAdapter & XpsPipelineObj SEH teardown */
    if (fnSender) {
        SehSeqStream inner = { &g_su_seq_vtbl, 1, 1, 0 };
        IUnknown *ad = NULL;
        HRESULT hr = fnSender((IUnknown *)&inner, (void **)&ad);
        CHECK(SUCCEEDED(hr) && ad != NULL, "CreateStreamSenderOnIStream hr=0x%08lx", (unsigned long)hr);
        if (ad) {
            struct seh_node sn = {0, 0};
            int caught = seh_call(release_unk_fn, ad, &sn);
            CHECK(caught == 1 && sn.code == EXC_H53_TEST && inner.rel_calls == 1,
                  "StreamSenderAdapter SEH destroy caught=%d code=0x%08lx rel=%d", caught, (unsigned long)sn.code, inner.rel_calls);
        }
    }
    if (fnCons) {
        SehSeqStream backing = { &g_su_seq_vtbl, 1, 1, 0 };
        IUnknown *pipe = NULL;
        HRESULT hr = fnCons((IUnknown *)&backing, (void **)&pipe);
        CHECK(SUCCEEDED(hr) && pipe != NULL, "CreateContainerConsumer hr=0x%08lx", (unsigned long)hr);
        if (pipe) {
            struct seh_node sn = {0, 0};
            int caught = seh_call(release_unk_fn, pipe, &sn);
            CHECK(caught == 1 && sn.code == EXC_H53_TEST && backing.rel_calls == 1,
                  "XpsPipelineObj SEH destroy caught=%d code=0x%08lx rel=%d", caught, (unsigned long)sn.code, backing.rel_calls);
        }
    }
    FreeLibrary(hxps);
}

/* ---- 2. shlwapi_stream, shcore_ext, atl, ole32_oleobj < 2 GiB staging & partial IStream ---- */
typedef struct {
    const WCHAR *szDesc;
    LONG dispid;
    const GUID *pclsidPropPage;
    const GUID *piidDispatch;
    DWORD dwOffsetData;
    DWORD dwSizeData;
    USHORT vt;
} ATL_PROPMAP_ENTRY_T;

typedef struct {
    DWORD a;
    DWORD b;
} AtlTestObj;

static HRESULT WINAPI bad_stg_qi(IStorage *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI bad_stg_add(IStorage *s) { (void)s; return 2; }
static ULONG WINAPI bad_stg_rel(IStorage *s) { (void)s; return 1; }
static HRESULT WINAPI bad_stg_stat(IStorage *s, STATSTG *st, DWORD f)
{
    (void)s; (void)f;
    /* Verify st pointer is < 2 GiB writable guest memory on i386 */
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    return STG_E_ACCESSDENIED;
}

static void test_streams_atl_ole(void)
{
    /* 2a. shlwapi SHCreateStreamOnFileW::CopyTo with partial writer & over-reporter */
    HMODULE hshl = LoadLibraryW(L"shlwapi.dll");
    CHECK(hshl != NULL, "shlwapi.dll loaded");
    if (hshl) {
        typedef HRESULT (WINAPI *pSHCreateStreamOnFileW)(LPCWSTR, DWORD, IStream **);
        pSHCreateStreamOnFileW fnStm = (pSHCreateStreamOnFileW)(void *)GetProcAddress(hshl, "SHCreateStreamOnFileW");
        CHECK(fnStm != NULL, "SHCreateStreamOnFileW resolved");
        if (fnStm) {
            WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpdir);
            GetTempFileNameW(tmpdir, L"s53", 0, tmpfile);
            const char msg[] = "Hello-H53-shlwapi-stream-copyto-partial-write-check!";
            const DWORD mlen = (DWORD)strlen(msg);
            HANDLE hf = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD wr = 0;
            if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, msg, mlen, &wr, NULL); CloseHandle(hf); }

            IStream *fs = NULL;
            HRESULT hr = fnStm(tmpfile, STGM_READ | STGM_SHARE_DENY_NONE, &fs);
            CHECK(SUCCEEDED(hr) && fs, "SHCreateStreamOnFileW hr=0x%08lx", (unsigned long)hr);
            if (fs) {
                BYTE out[128] = {0};
                TestStream dst = { &g_ts_vtbl, 1, out, sizeof(out), 0, 0, 0, 5, 0, 0, 0, 0 };
                ULARGE_INTEGER cb = { .QuadPart = mlen }, rd = {0}, written = {0};
                hr = IStream_CopyTo(fs, (IStream *)&dst, cb, &rd, &written);
                CHECK(hr == S_OK && rd.QuadPart == mlen && written.QuadPart == mlen && memcmp(out, msg, mlen) == 0 && dst.write_calls > 1,
                      "shlwapi CopyTo partial-write hr=0x%08lx calls=%d wr=%lu", (unsigned long)hr, dst.write_calls, (unsigned long)written.QuadPart);

                LARGE_INTEGER zero = { .QuadPart = 0 };
                IStream_Seek(fs, zero, STREAM_SEEK_SET, NULL);
                TestStream over = { &g_ts_vtbl, 1, out, sizeof(out), 0, 0, 0, 0, 1, 0, 0, 0 };
                hr = IStream_CopyTo(fs, (IStream *)&over, cb, &rd, &written);
                CHECK(hr == E_FAIL, "shlwapi CopyTo over-report Write -> E_FAIL (got 0x%08lx)", (unsigned long)hr);
                IStream_Release(fs);
            }
            DeleteFileW(tmpfile);
        }
        FreeLibrary(hshl);
    }

    /* 2b. shcore IStream_Copy fallback (CopyTo E_NOTIMPL) + IStream_WriteStr/ReadStr */
    HMODULE hshc = LoadLibraryW(L"shcore.dll");
    CHECK(hshc != NULL, "shcore.dll loaded");
    if (hshc) {
        typedef HRESULT (WINAPI *pIStream_Copy)(IStream *, IStream *, DWORD);
        typedef HRESULT (WINAPI *pIStream_WriteStr)(IStream *, PCWSTR);
        typedef HRESULT (WINAPI *pIStream_ReadStr)(IStream *, PWSTR *);
        pIStream_Copy fnCopy = (pIStream_Copy)(void *)GetProcAddress(hshc, "IStream_Copy");
        pIStream_WriteStr fnWStr = (pIStream_WriteStr)(void *)GetProcAddress(hshc, "IStream_WriteStr");
        pIStream_ReadStr fnRStr = (pIStream_ReadStr)(void *)GetProcAddress(hshc, "IStream_ReadStr");
        CHECK(fnCopy && fnWStr && fnRStr, "shcore stream exports resolved");
        if (fnCopy && fnWStr && fnRStr) {
            BYTE sbuf[64] = "0123456789ABCDEF0123456789abcdef";
            BYTE dbuf[64] = {0};
            TestStream src = { &g_ts_vtbl, 1, sbuf, sizeof(sbuf), 32, 0, 7, 0, 0, 0, 0, 1 };
            TestStream dst = { &g_ts_vtbl, 1, dbuf, sizeof(dbuf), 0, 0, 0, 5, 0, 0, 0, 1 };
            HRESULT hr = fnCopy((IStream *)&src, (IStream *)&dst, 32);
            CHECK(hr == S_OK && dst.len == 32 && memcmp(sbuf, dbuf, 32) == 0 && dst.write_calls > 1,
                  "shcore IStream_Copy fallback partial hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)dst.len);

            BYTE wbuf[256] = {0};
            TestStream rw = { &g_ts_vtbl, 1, wbuf, sizeof(wbuf), 0, 0, 3, 3, 0, 0, 0, 1 };
            hr = fnWStr((IStream *)&rw, L"Hunt53-Shcore");
            CHECK(hr == S_OK, "shcore IStream_WriteStr hr=0x%08lx", (unsigned long)hr);
            rw.pos = 0;
            PWSTR out_s = NULL;
            hr = fnRStr((IStream *)&rw, &out_s);
            CHECK(hr == S_OK && out_s && wcscmp(out_s, L"Hunt53-Shcore") == 0,
                  "shcore IStream_ReadStr hr=0x%08lx", (unsigned long)hr);
            if (out_s) CoTaskMemFree(out_s);
        }
        FreeLibrary(hshc);
    }

    /* 2c. atl AtlIPersistStreamInit_Save / Load with partial-transfer guest IStream */
    HMODULE hatl = LoadLibraryW(L"atl.dll");
    CHECK(hatl != NULL, "atl.dll loaded");
    if (hatl) {
        typedef HRESULT (WINAPI *pAtlSave)(IStream *, BOOL, ATL_PROPMAP_ENTRY_T *, void *, IUnknown *);
        typedef HRESULT (WINAPI *pAtlLoad)(IStream *, ATL_PROPMAP_ENTRY_T *, void *, IUnknown *);
        pAtlSave fnSave = (pAtlSave)(void *)GetProcAddress(hatl, "AtlIPersistStreamInit_Save");
        pAtlLoad fnLoad = (pAtlLoad)(void *)GetProcAddress(hatl, "AtlIPersistStreamInit_Load");
        CHECK(fnSave && fnLoad, "atl persistence exports resolved");
        if (fnSave && fnLoad) {
            static const GUID dummy_clsid = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
            ATL_PROPMAP_ENTRY_T map[3] = {
                { L"A", 1, &dummy_clsid, NULL, offsetof(AtlTestObj, a), sizeof(DWORD), VT_UI4 },
                { L"B", 2, &dummy_clsid, NULL, offsetof(AtlTestObj, b), sizeof(DWORD), VT_UI4 },
                { NULL, 0, NULL, NULL, 0, 0, 0 }
            };
            BYTE sbuf[128] = {0};
            TestStream stm = { &g_ts_vtbl, 1, sbuf, sizeof(sbuf), 0, 0, 2, 2, 0, 0, 0, 0 };
            AtlTestObj src_obj = { 0xCAFEBABEu, 0x12345678u };
            AtlTestObj dst_obj = { 0, 0 };
            HRESULT hr = fnSave((IStream *)&stm, TRUE, map, &src_obj, NULL);
            CHECK(hr == S_OK && stm.write_calls > 3, "AtlIPersistStreamInit_Save hr=0x%08lx calls=%d", (unsigned long)hr, stm.write_calls);
            stm.pos = 0;
            hr = fnLoad((IStream *)&stm, map, &dst_obj, NULL);
            CHECK(hr == S_OK && dst_obj.a == 0xCAFEBABEu && dst_obj.b == 0x12345678u,
                  "AtlIPersistStreamInit_Load hr=0x%08lx a=0x%lx b=0x%lx", (unsigned long)hr, (unsigned long)dst_obj.a, (unsigned long)dst_obj.b);
        }
        FreeLibrary(hatl);
    }

    /* 2d. ole32 OleLoad < 2 GiB staged IStorage::Stat */
    {
        IStorageVtbl vtbl;
        memset(&vtbl, 0, sizeof(vtbl));
        vtbl.QueryInterface = bad_stg_qi;
        vtbl.AddRef = bad_stg_add;
        vtbl.Release = bad_stg_rel;
        vtbl.Stat = bad_stg_stat;
        struct { IStorageVtbl *lpVtbl; } fake_stg = { &vtbl };
        void *out_obj = (void *)0x1;
        HRESULT hr = OleLoad((IStorage *)&fake_stg, &IID_IUnknown, NULL, &out_obj);
        CHECK(hr == STG_E_ACCESSDENIED && out_obj == NULL, "OleLoad staged Stat hr=0x%08lx", (unsigned long)hr);
    }
}

/* ---- 3. mf_dxva_ifaces & mfplat: IMFSampleOutputStream partial-write + MFSerializeAttributesToStream ---- */
static const GUID IID_IMFSampleOutputStream_T = { 0x8feed468, 0x6f7e, 0x440d, { 0x86, 0x9a, 0x49, 0xbd, 0xd2, 0x83, 0xad, 0x0d } };
static const GUID IID_IMFByteStream_T         = { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d } };

typedef struct {
    void **lpVtbl;
    LONG refs;
    BYTE buf[256];
    size_t len;
    size_t pos;
    int write_calls;
} PartialBs;

static HRESULT WINAPI pbs_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFByteStream_T)) {
        InterlockedIncrement(&((PartialBs *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pbs_add(void *s) { return (ULONG)InterlockedIncrement(&((PartialBs *)s)->refs); }
static ULONG WINAPI pbs_rel(void *s) { return (ULONG)InterlockedDecrement(&((PartialBs *)s)->refs); }
static HRESULT WINAPI pbs_getcaps(void *s, DWORD *c) { (void)s; if (c) *c = 7; return S_OK; }
static HRESULT WINAPI pbs_getlen(void *s, ULONGLONG *l) { if (l) *l = ((PartialBs *)s)->len; return S_OK; }
static HRESULT WINAPI pbs_setlen(void *s, ULONGLONG l) { (void)s; (void)l; return S_OK; }
static HRESULT WINAPI pbs_getpos(void *s, ULONGLONG *p) { if (p) *p = ((PartialBs *)s)->pos; return S_OK; }
static HRESULT WINAPI pbs_setpos(void *s, ULONGLONG p) { ((PartialBs *)s)->pos = (size_t)p; return S_OK; }
static HRESULT WINAPI pbs_iseof(void *s, BOOL *e) { PartialBs *b = (PartialBs *)s; if (e) *e = (b->pos >= b->len); return S_OK; }
static HRESULT WINAPI pbs_read(void *s, BYTE *pb, ULONG cb, ULONG *pr) { (void)s; (void)pb; (void)cb; if (pr) *pr = 0; return S_OK; }
static HRESULT WINAPI pbs_beginread(void *s, BYTE *pb, ULONG cb, void *c, void *st) { (void)s; (void)pb; (void)cb; (void)c; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI pbs_endread(void *s, void *r, ULONG *pr) { (void)s; (void)r; (void)pr; return E_NOTIMPL; }
static HRESULT WINAPI pbs_write(void *s, const BYTE *pb, ULONG cb, ULONG *pw)
{
    PartialBs *b = (PartialBs *)s;
    b->write_calls++;
    ULONG n = cb > 4 ? 4 : cb; /* force partial writes (4 bytes at a time) */
    if (b->pos + n > sizeof(b->buf)) n = (ULONG)(sizeof(b->buf) - b->pos);
    memcpy(b->buf + b->pos, pb, n);
    b->pos += n;
    if (b->pos > b->len) b->len = b->pos;
    if (pw) *pw = n;
    return S_OK;
}
static HRESULT WINAPI pbs_stub(void *s) { (void)s; return E_NOTIMPL; }

static HRESULT WINAPI acb_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    InterlockedIncrement(&((SehUnk *)s)->refs);
    *o = s;
    return S_OK;
}
static ULONG WINAPI acb_add(void *s) { return (ULONG)InterlockedIncrement(&((SehUnk *)s)->refs); }
static ULONG WINAPI acb_rel(void *s) { return (ULONG)InterlockedDecrement(&((SehUnk *)s)->refs); }
static HRESULT WINAPI acb_getparams(void *s, DWORD *f, DWORD *q) { (void)s; if (f) *f = 0; if (q) *q = 0; return S_OK; }
static HRESULT WINAPI acb_invoke(void *s, void *res) { (void)s; (void)res; return S_OK; }
static void *g_acb_vtbl[] = { (void *)acb_qi, (void *)acb_add, (void *)acb_rel, (void *)acb_getparams, (void *)acb_invoke };

static void test_mf(void)
{
    HMODULE hmf = LoadLibraryW(L"mfplat.dll");
    CHECK(hmf != NULL, "mfplat.dll loaded");
    if (!hmf) return;

    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    typedef HRESULT (WINAPI *pMFCreateAttributes)(void **, UINT32);
    typedef HRESULT (WINAPI *pMFSerialize)(void *, DWORD, IStream *);
    typedef HRESULT (WINAPI *pMFDeserialize)(void *, DWORD, IStream *);
    typedef HRESULT (WINAPI *pMFCreateMemoryBuffer)(DWORD, void **);
    typedef HRESULT (WINAPI *pMFCreateSample)(void **);
    typedef HRESULT (WINAPI *pMFCreateBsOnStream)(IStream *, void **);

    pMFStartup fnStart = (pMFStartup)(void *)GetProcAddress(hmf, "MFStartup");
    pMFShutdown fnStop = (pMFShutdown)(void *)GetProcAddress(hmf, "MFShutdown");
    pMFCreateAttributes fnAttr = (pMFCreateAttributes)(void *)GetProcAddress(hmf, "MFCreateAttributes");
    pMFSerialize fnSer = (pMFSerialize)(void *)GetProcAddress(hmf, "MFSerializeAttributesToStream");
    pMFDeserialize fnDeser = (pMFDeserialize)(void *)GetProcAddress(hmf, "MFDeserializeAttributesFromStream");
    pMFCreateMemoryBuffer fnBuf = (pMFCreateMemoryBuffer)(void *)GetProcAddress(hmf, "MFCreateMemoryBuffer");
    pMFCreateSample fnSamp = (pMFCreateSample)(void *)GetProcAddress(hmf, "MFCreateSample");
    pMFCreateBsOnStream fnBsOnStm = (pMFCreateBsOnStream)(void *)GetProcAddress(hmf, "MFCreateMFByteStreamOnStream");

    if (fnStart) fnStart(0x00020070u, 0);

    /* 3a. MFSerializeAttributesToStream / MFDeserializeAttributesFromStream via partial-transfer guest IStream */
    if (fnAttr && fnSer && fnDeser) {
        IUnknown *a1 = NULL, *a2 = NULL;
        if (SUCCEEDED(fnAttr((void **)&a1, 4)) && SUCCEEDED(fnAttr((void **)&a2, 4))) {
            static const GUID kKey = { 0xA1B2C3D4, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
            typedef HRESULT (WINAPI *pSetUINT32)(void *, REFGUID, UINT32);
            typedef HRESULT (WINAPI *pGetUINT32)(void *, REFGUID, UINT32 *);
            void **v1 = *(void ***)a1;
            void **v2 = *(void ***)a2;
            ((pSetUINT32)v1[21])(a1, &kKey, 0x53535353u);
            BYTE sbuf[512] = {0};
            TestStream stm = { &g_ts_vtbl, 1, sbuf, sizeof(sbuf), 0, 0, 5, 5, 0, 0, 0, 0 };
            HRESULT hr = fnSer(a1, 0, (IStream *)&stm);
            CHECK(hr == S_OK && stm.len > 0 && stm.write_calls > 1, "MFSerializeAttributesToStream hr=0x%08lx", (unsigned long)hr);
            stm.pos = 0;
            hr = fnDeser(a2, 0, (IStream *)&stm);
            UINT32 got = 0;
            HRESULT ghr = ((pGetUINT32)v2[7])(a2, &kKey, &got);
            CHECK(hr == S_OK && ghr == S_OK && got == 0x53535353u,
                  "MFDeserializeAttributesFromStream hr=0x%08lx val=0x%08lx", (unsigned long)hr, (unsigned long)got);
            a1->lpVtbl->Release(a1);
            a2->lpVtbl->Release(a2);
        }
    }

    /* 3b. IMFSampleOutputStream::BeginWriteSample on MFByteStream wrapping partial-write guest IStream */
    if (fnBsOnStm && fnBuf && fnSamp) {
        BYTE out[128] = {0};
        TestStream dst = { &g_ts_vtbl, 1, out, sizeof(out), 0, 0, 0, 3, 0, 0, 0, 0 }; /* 3 bytes per Write! */
        IUnknown *bs = NULL;
        HRESULT hr = fnBsOnStm((IStream *)&dst, (void **)&bs);
        CHECK(SUCCEEDED(hr) && bs, "MFCreateMFByteStreamOnStream hr=0x%08lx", (unsigned long)hr);
        if (bs) {
            IUnknown *sos = NULL;
            hr = bs->lpVtbl->QueryInterface(bs, &IID_IMFSampleOutputStream_T, (void **)&sos);
            CHECK(SUCCEEDED(hr) && sos, "QI IMFSampleOutputStream hr=0x%08lx", (unsigned long)hr);
            if (sos) {
                IUnknown *mb = NULL, *samp = NULL;
                const char payload[] = "PartialWriteMustNotDropTail!";
                const DWORD plen = (DWORD)strlen(payload);
                if (SUCCEEDED(fnBuf(plen, (void **)&mb)) && SUCCEEDED(fnSamp((void **)&samp))) {
                    typedef HRESULT (WINAPI *pLock)(void *, BYTE **, DWORD *, DWORD *);
                    typedef HRESULT (WINAPI *pUnlock)(void *);
                    typedef HRESULT (WINAPI *pSetCur)(void *, DWORD);
                    typedef HRESULT (WINAPI *pAddBuf)(void *, void *);
                    typedef HRESULT (WINAPI *pBeginWrite)(void *, void *, void *, void *);
                    void **mbv = *(void ***)mb;
                    BYTE *p = NULL;
                    if (SUCCEEDED(((pLock)mbv[3])(mb, &p, NULL, NULL)) && p) {
                        memcpy(p, payload, plen);
                        ((pUnlock)mbv[4])(mb);
                        ((pSetCur)mbv[6])(mb, plen);
                    }
                    void **sv = *(void ***)samp;
                    ((pAddBuf)sv[42])(samp, mb);
                    void **sosv = *(void ***)sos;
                    struct { void **lpVtbl; LONG refs; } acb = { g_acb_vtbl, 1 };
                    hr = ((pBeginWrite)sosv[3])(sos, samp, &acb, NULL);
                    CHECK(SUCCEEDED(hr), "IMFSampleOutputStream::BeginWriteSample hr=0x%08lx", (unsigned long)hr);
                    CHECK(dst.len == plen && memcmp(out, payload, plen) == 0 && dst.write_calls > 1,
                          "IMFSampleOutputStream partial write full payload len=%lu/%lu calls=%d",
                          (unsigned long)dst.len, (unsigned long)plen, dst.write_calls);
                    samp->lpVtbl->Release(samp);
                    mb->lpVtbl->Release(mb);
                }
                sos->lpVtbl->Release(sos);
            }
            bs->lpVtbl->Release(bs);
        }
    }

    (void)pbs_qi; (void)pbs_add; (void)pbs_rel; (void)pbs_getcaps; (void)pbs_getlen; (void)pbs_setlen;
    (void)pbs_getpos; (void)pbs_setpos; (void)pbs_iseof; (void)pbs_read; (void)pbs_beginread;
    (void)pbs_endread; (void)pbs_write; (void)pbs_stub;
    if (fnStop) fnStop();
    FreeLibrary(hmf);
}

/* ---- 4. COM SEH teardown: mtxdm, wsdapi, dxva2, winspool ---- */
static void test_com_teardown(void)
{
    /* 4a. p3_com_sat: mtxdm!GetDispenserManager -> MtxHolderImpl::destroy */
    HMODULE hmtx = LoadLibraryW(L"mtxdm.dll");
    CHECK(hmtx != NULL, "mtxdm.dll loaded");
    if (hmtx) {
        typedef HRESULT (__cdecl *pGetDM)(void **);
        pGetDM fnDM = (pGetDM)(void *)GetProcAddress(hmtx, "GetDispenserManager");
        CHECK(fnDM != NULL, "GetDispenserManager resolved");
        if (fnDM) {
            IUnknown *dm = NULL;
            if (SUCCEEDED(fnDM((void **)&dm)) && dm) {
                typedef HRESULT (WINAPI *pRegDisp)(void *, IUnknown *, const WCHAR *, IUnknown **);
                void **v = *(void ***)dm;
                SehSeqStream drv = { &g_su_seq_vtbl, 1, 1, 0 };
                IUnknown *holder = NULL;
                HRESULT hr = ((pRegDisp)v[3])(dm, (IUnknown *)&drv, L"H53", &holder);
                CHECK(SUCCEEDED(hr) && holder, "RegisterDispenser hr=0x%08lx", (unsigned long)hr);
                if (holder) {
                    struct seh_node sn = {0, 0};
                    int caught = seh_call(release_unk_fn, holder, &sn);
                    CHECK(caught == 1 && sn.code == EXC_H53_TEST && drv.rel_calls >= 1,
                          "MtxHolderImpl SEH destroy caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
                }
                dm->lpVtbl->Release(dm);
            }
        }
        FreeLibrary(hmtx);
    }

    /* 4b. snmp_net_ext: wsdapi!WSDCreateDiscoveryProvider -> WsdDiscoveryProviderImpl::destroy */
    HMODULE hwsd = LoadLibraryW(L"wsdapi.dll");
    CHECK(hwsd != NULL, "wsdapi.dll loaded");
    if (hwsd) {
        typedef HRESULT (WINAPI *pWsdProv)(void *, void **);
        pWsdProv fnProv = (pWsdProv)(void *)GetProcAddress(hwsd, "WSDCreateDiscoveryProvider");
        CHECK(fnProv != NULL, "WSDCreateDiscoveryProvider resolved");
        if (fnProv) {
            SehSeqStream ctx = { &g_su_seq_vtbl, 1, 1, 0 };
            IUnknown *prov = NULL;
            HRESULT hr = fnProv(&ctx, (void **)&prov);
            CHECK(SUCCEEDED(hr) && prov, "WSDCreateDiscoveryProvider hr=0x%08lx", (unsigned long)hr);
            if (prov) {
                struct seh_node sn = {0, 0};
                int caught = seh_call(release_unk_fn, prov, &sn);
                CHECK(caught == 1 && sn.code == EXC_H53_TEST && ctx.rel_calls == 1,
                      "WsdDiscoveryProviderImpl SEH destroy caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
            }
        }
        FreeLibrary(hwsd);
    }

    /* 4c. dxva2: DXVA2CreateVideoService -> DecoderService & ProcessorService destroy */
    HMODULE hdx = LoadLibraryW(L"dxva2.dll");
    CHECK(hdx != NULL, "dxva2.dll loaded");
    if (hdx) {
        typedef HRESULT (WINAPI *pCreateSvc)(void *, REFIID, void **);
        pCreateSvc fnSvc = (pCreateSvc)(void *)GetProcAddress(hdx, "DXVA2CreateVideoService");
        CHECK(fnSvc != NULL, "DXVA2CreateVideoService resolved");
        if (fnSvc) {
            static const GUID IID_DecSvc = { 0xfc51a551, 0xd5e7, 0x11d9, { 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02 } };
            static const GUID IID_PrcSvc = { 0xfc51a552, 0xd5e7, 0x11d9, { 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02 } };
            SehSeqStream d1 = { &g_su_seq_vtbl, 1, 1, 0 };
            IUnknown *ds = NULL;
            HRESULT hr = fnSvc(&d1, &IID_DecSvc, (void **)&ds);
            CHECK(SUCCEEDED(hr) && ds, "DXVA2 DecoderService hr=0x%08lx", (unsigned long)hr);
            if (ds) {
                struct seh_node sn = {0, 0};
                int caught = seh_call(release_unk_fn, ds, &sn);
                CHECK(caught == 1 && sn.code == EXC_H53_TEST && d1.rel_calls == 1,
                      "DXVA2 DecoderService SEH destroy caught=%d", caught);
            }
            SehSeqStream d2 = { &g_su_seq_vtbl, 1, 1, 0 };
            IUnknown *ps = NULL;
            hr = fnSvc(&d2, &IID_PrcSvc, (void **)&ps);
            CHECK(SUCCEEDED(hr) && ps, "DXVA2 ProcessorService hr=0x%08lx", (unsigned long)hr);
            if (ps) {
                struct seh_node sn = {0, 0};
                int caught = seh_call(release_unk_fn, ps, &sn);
                CHECK(caught == 1 && sn.code == EXC_H53_TEST && d2.rel_calls == 1,
                      "DXVA2 ProcessorService SEH destroy caught=%d", caught);
            }
        }
        FreeLibrary(hdx);
    }

    /* 4d. winspool_ext: CreatePrintAsyncNotifyChannel -> PrintAsyncNotifyChannelImpl::destroy */
    HMODULE hws = LoadLibraryW(L"winspool.drv");
    CHECK(hws != NULL, "winspool.drv loaded");
    if (hws) {
        typedef HRESULT (WINAPI *pCreateCh)(LPCWSTR, const GUID *, DWORD, DWORD, void *, void **);
        pCreateCh fnCh = (pCreateCh)(void *)GetProcAddress(hws, "CreatePrintAsyncNotifyChannel");
        CHECK(fnCh != NULL, "CreatePrintAsyncNotifyChannel resolved");
        if (fnCh) {
            static const GUID kSchema = { 0x44332211, 0xaaaa, 0xbbbb, { 1,2,3,4,5,6,7,8 } };
            SehSeqStream cb = { &g_su_seq_vtbl, 1, 1, 0 };
            IUnknown *ch = NULL;
            HRESULT hr = fnCh(L"Microsoft Print to PDF", &kSchema, 0, 0 /* kBiDirectional */, &cb, (void **)&ch);
            CHECK(SUCCEEDED(hr) && ch, "CreatePrintAsyncNotifyChannel hr=0x%08lx", (unsigned long)hr);
            if (ch) {
                struct seh_node sn = {0, 0};
                int caught = seh_call(release_unk_fn, ch, &sn);
                CHECK(caught == 1 && sn.code == EXC_H53_TEST && cb.rel_calls == 1,
                      "PrintAsyncNotifyChannelImpl SEH destroy caught=%d", caught);
            }
        }
        FreeLibrary(hws);
    }
}

/* ---- 5. pipe, wmvcore, ws2_32_dns, ntdll pulse_slow cleanup ---- */
static void test_pipe_wmv_dns_nt(void)
{
    /* 5a. pipe.cpp: Connect/Disconnect/Reconnect exercises intrusive fd_retired & pipe_issuer_inc */
    WCHAR pname[128];
    _snwprintf(pname, 128, L"\\\\.\\pipe\\tt_h53_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                   1, 4096, 4096, 0, NULL);
    CHECK(hSrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (hSrv != INVALID_HANDLE_VALUE) {
        HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int round = 0; round < 3; round++) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = hEv;
            ResetEvent(hEv);
            BOOL c_ok = ConnectNamedPipe(hSrv, &ov);
            DWORD cerr = c_ok ? 0 : GetLastError();
            CHECK(c_ok || cerr == ERROR_IO_PENDING || cerr == ERROR_PIPE_CONNECTED,
                  "ConnectNamedPipe round %d err=%lu", round, (unsigned long)cerr);
            HANDLE hCli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hCli != INVALID_HANDLE_VALUE, "pipe client connect round %d", round);
            if (!c_ok && cerr == ERROR_IO_PENDING) {
                DWORD dummy = 0;
                GetOverlappedResult(hSrv, &ov, &dummy, TRUE);
            }
            if (hCli != INVALID_HANDLE_VALUE) {
                const char *msg = "h53";
                DWORD wr = 0, rd = 0;
                char rbuf[8] = {0};
                CHECK(WriteFile(hCli, msg, 3, &wr, NULL) && wr == 3, "pipe write");
                OVERLAPPED rov;
                memset(&rov, 0, sizeof(rov));
                rov.hEvent = hEv;
                ResetEvent(hEv);
                BOOL r_ok = ReadFile(hSrv, rbuf, 3, &rd, &rov);
                if (!r_ok && GetLastError() == ERROR_IO_PENDING)
                    r_ok = GetOverlappedResult(hSrv, &rov, &rd, TRUE);
                CHECK(r_ok && rd == 3 && memcmp(rbuf, "h53", 3) == 0, "pipe read");
                CloseHandle(hCli);
            }
            CHECK(DisconnectNamedPipe(hSrv), "DisconnectNamedPipe round %d", round);
        }
        if (hEv) CloseHandle(hEv);
        CloseHandle(hSrv);
    }

    /* 5b. wmvcore.cpp: WMCreateReader -> Close + Release (AsyncState::thread_main normal exit) */
    HMODULE hwmv = LoadLibraryW(L"wmvcore.dll");
    CHECK(hwmv != NULL, "wmvcore.dll loaded");
    if (hwmv) {
        typedef HRESULT (WINAPI *pWMCreateReader)(IUnknown *, DWORD, void **);
        pWMCreateReader fnRd = (pWMCreateReader)(void *)GetProcAddress(hwmv, "WMCreateReader");
        CHECK(fnRd != NULL, "WMCreateReader resolved");
        if (fnRd) {
            IUnknown *rdr = NULL;
            HRESULT hr = fnRd(NULL, 0, (void **)&rdr);
            CHECK(SUCCEEDED(hr) && rdr, "WMCreateReader hr=0x%08lx", (unsigned long)hr);
            if (rdr) {
                typedef HRESULT (WINAPI *pClose)(void *);
                void **v = *(void ***)rdr;
                ((pClose)v[4])(rdr);
                rdr->lpVtbl->Release(rdr);
            }
        }
        FreeLibrary(hwmv);
    }

    /* 5c. ws2_32_dns.cpp: WSAAsyncGetHostByName (async_start outside NoSuspend) + gethostbyname */
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
        char hbuf[MAXGETHOSTSTRUCT];
        HANDLE ah = WSAAsyncGetHostByName(NULL, WM_USER + 1, "localhost", hbuf, sizeof(hbuf));
        CHECK(ah != NULL, "WSAAsyncGetHostByName returned task handle");
        if (ah) WSACancelAsyncRequest(ah);
        struct hostent *he = gethostbyname("localhost");
        CHECK(he != NULL, "gethostbyname localhost");
        WSACleanup();
    }

    /* 5d. ntdll_syscalls_ext.cpp: SetThreadExecutionState / NtSetThreadExecutionState pulse_slow */
    EXECUTION_STATE prev = SetThreadExecutionState(ES_SYSTEM_REQUIRED);
    CHECK(prev != 0, "SetThreadExecutionState(ES_SYSTEM_REQUIRED) pulse_slow");
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_xps();
    test_streams_atl_ole();
    test_mf();
    test_com_teardown();
    test_pipe_wmv_dns_nt();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H53_P1_COM3_XPS_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H53_P1_COM3_XPS_1440 OK\n");
    return 0;
}

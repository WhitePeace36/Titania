/*
 * Regression test for Bug Hunt 18 Slice 6 (Shell / MSHTML / Shdocvw / MSXML / Launcher / MIME):
 *   - H18F-8  (shell32_pidl.cpp, shell_ext.cpp, p4_satellites.cpp):
 *             ShellItemArrayImpl::BindToHandler SelfPin + raw_pidls unwind guard;
 *             AgileRef::Resolve fast-path SelfPin (is_agile & DELAYEDMARSHAL);
 *             MimeBody::SaveToFile SelfPin + tt::AppCall + slot probe + 64 KiB guest-heap streaming
 *   - H18F-9  (mshtml_script.cpp, shdocvw.cpp):
 *             mshtml_script .rodata IIDs & host-heap &ep->prop/&ep->parse passed to guest COM;
 *             shdocvw IShellLinkW::SetRelativePath guest deref off-lock & >32768 chars
 *   - H18F-12 (shell_ext.cpp, msxml_http.cpp, p2_launcher_ui_classes.cpp):
 *             .rodata IIDs/SIDs copied to guest stack before guest QueryInterface/QueryService
 *   - H18F-13 (p2_launcher_ui_classes.cpp, msxml_http.cpp):
 *             ACLMultiImpl::{Reset,Expand} SEH unwind safety; msxml_http get_responseStream chunking
 *   - H18F-14 (shell32_pidl.cpp, shell_ext.cpp, p4_satellites.cpp, shdocvw.cpp, msxml_http.cpp):
 *             Removal of artificial caps (TEMP_PROPS_MAX, MAX_SAT_STREAM_BYTES, 32768 path caps, etc.)
 */
#define CINTERFACE
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oleidl.h>
#include <ocidl.h>
#include <mshtml.h>
#include <dispex.h>
#include <shlobj.h>
#include <propsys.h>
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

#define H18_SEH_CODE 0xE0181440u

/* ==== Dual-arch SEH helper ==== */
struct seh_node {
    volatile DWORD code;
};
#ifdef __x86_64__
int h18_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h18_seh_land[];
__asm__(
    ".text\n.globl h18_seh_call\n.def h18_seh_call; .scl 2; .type 32; .endef\n.seh_proc h18_seh_call\nh18_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h18_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h18_seh_land\nh18_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h18_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, h18_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h18_seh_frame {
    struct h18_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h18_seh_handler(
    EXCEPTION_RECORD *r, struct h18_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h18_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct h18_seh_frame f;
    f.prev = (struct h18_seh_frame *)__readfsdword(0);
    f.handler = h18_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int is_on_guest_stack(const void *p)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    uintptr_t a = (uintptr_t)p;
    uintptr_t lo = (uintptr_t)tib->StackLimit;
    uintptr_t hi = (uintptr_t)tib->StackBase;
    if (!a || a < lo || a >= hi) return 0;
#ifndef __x86_64__
    if (a >= 0x80000000u) return 0;
#endif
    return 1;
}

/* =========================================================================
 * Test 1: shell_ext.cpp — H18F-8 (AgileRef::Resolve SelfPin) + H18F-12 (.rodata IID)
 * ========================================================================= */
static const GUID kIID_IAgileReference = { 0xC03F6A43, 0x65A4, 0x9818, { 0x98,0x7E,0xE0,0xB8,0x10,0xD2,0xA6,0xF2 } };
static const GUID kIID_IAgileObject    = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90 } };
static const GUID kIID_INoMarshal      = { 0xECC8691B, 0xC1DB, 0x4DC0, { 0x85,0x5E,0x65,0xF6,0xC5,0x51,0xAF,0x49 } };
static const GUID kIID_TestCustom      = { 0x18180001, 0x1440, 0x4123, { 0x80,0x01,0x00,0x11,0x22,0x33,0x44,0x55 } };

typedef struct IAgileRef_t IAgileRef_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAgileRef_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAgileRef_t *);
    ULONG   (WINAPI *Release)(IAgileRef_t *);
    HRESULT (WINAPI *Resolve)(IAgileRef_t *, REFIID, void **);
} IAgileRef_v;
struct IAgileRef_t { IAgileRef_v *lpVtbl; };

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    int agile;
    int qi_calls;
    int qi_bad_iid_ptr;
    IAgileRef_t *release_on_resolve;
    LONG refs_after_release_in_qi;
} ProbeObj;

static HRESULT WINAPI probe_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    ProbeObj *o = (ProbeObj *)iface;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    o->qi_calls++;
    if (!is_on_guest_stack(riid)) o->qi_bad_iid_ptr++;
    if (o->release_on_resolve && IsEqualGUID(riid, &kIID_TestCustom)) {
        IAgileRef_t *ar = o->release_on_resolve;
        o->release_on_resolve = NULL;
        ar->lpVtbl->Release(ar);
        /* AgileRef MUST still pin itself (and thus o) until Resolve returns! */
        o->refs_after_release_in_qi = o->refs;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_TestCustom) ||
        (o->agile && IsEqualGUID(riid, &kIID_IAgileObject))) {
        InterlockedIncrement(&o->refs);
        *ppv = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI probe_ar(IUnknown *iface) { return (ULONG)InterlockedIncrement(&((ProbeObj *)iface)->refs); }
static ULONG WINAPI probe_rl(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((ProbeObj *)iface)->refs); }
static IUnknownVtbl g_probe_vtbl = { probe_qi, probe_ar, probe_rl };

static void test_shell_ext(void)
{
    /* H18F-12: CoAllowSetForegroundWindow must pass stack IID_IForegroundTransfer */
    ProbeObj fg = { &g_probe_vtbl, 1, 0, 0, 0, NULL, -1 };
    HRESULT hr = CoAllowSetForegroundWindow((IUnknown *)&fg, NULL);
    CHECK(hr == E_NOINTERFACE, "CoAllowSetForegroundWindow hr=%#lx", (unsigned long)hr);
    CHECK(fg.qi_calls >= 1 && fg.qi_bad_iid_ptr == 0,
          "H18F-12 CoAllowSetForegroundWindow .rodata IID (calls=%d bad=%d)", fg.qi_calls, fg.qi_bad_iid_ptr);

    /* H18F-8 + H18F-12: RoGetAgileReference & AgileRef::Resolve fast paths */
    typedef HRESULT (WINAPI *rgaf_t)(int, REFIID, IUnknown *, IAgileRef_t **);
    HMODULE hcb = LoadLibraryA("combase.dll");
    rgaf_t pRoGetAgileRef = hcb ? (rgaf_t)GetProcAddress(hcb, "RoGetAgileReference") : NULL;
    CHECK(pRoGetAgileRef != NULL, "RoGetAgileReference missing");
    if (pRoGetAgileRef) {
        /* Case A: is_agile fast path */
        ProbeObj a = { &g_probe_vtbl, 1, 1, 0, 0, NULL, -1 };
        IAgileRef_t *ar = NULL;
        hr = pRoGetAgileRef(0 /* DEFAULT */, &IID_IUnknown, (IUnknown *)&a, &ar);
        CHECK(hr == S_OK && ar != NULL, "RoGetAgileReference(agile) hr=%#lx", (unsigned long)hr);
        CHECK(a.qi_bad_iid_ptr == 0, "H18F-12 RoGetAgileReference(agile) .rodata IID bad=%d", a.qi_bad_iid_ptr);
        if (ar) {
            a.release_on_resolve = ar;
            IUnknown *out = NULL;
            hr = ar->lpVtbl->Resolve(ar, &kIID_TestCustom, (void **)&out);
            CHECK(hr == S_OK && out == (IUnknown *)&a, "AgileRef::Resolve(agile) hr=%#lx", (unsigned long)hr);
            /* Before out is AddRef'd inside QI: refs started at 2 (caller + AgileRef).
             * If AgileRef lacked SelfPin, Release() inside QI dropped AgileRef->obj ref -> refs became 1!
             * With SelfPin, AgileRef holds its ref until Resolve returns -> refs stays 2! */
            CHECK(a.refs_after_release_in_qi == 2,
                  "H18F-8 AgileRef::Resolve(agile) UAF: refs inside QI=%ld (expected 2)", (long)a.refs_after_release_in_qi);
            if (out) out->lpVtbl->Release(out);
            CHECK(a.refs == 1, "AgileRef(agile) ref leak: refs=%ld", (long)a.refs);
        }

        /* Case B: AGILEREFERENCE_DELAYEDMARSHAL origin-thread fast path */
        ProbeObj d = { &g_probe_vtbl, 1, 0, 0, 0, NULL, -1 };
        ar = NULL;
        hr = pRoGetAgileRef(1 /* DELAYEDMARSHAL */, &IID_IUnknown, (IUnknown *)&d, &ar);
        CHECK(hr == S_OK && ar != NULL, "RoGetAgileReference(delayed) hr=%#lx", (unsigned long)hr);
        CHECK(d.qi_bad_iid_ptr == 0, "H18F-12 RoGetAgileReference(delayed) .rodata IID bad=%d", d.qi_bad_iid_ptr);
        if (ar) {
            d.release_on_resolve = ar;
            IUnknown *out = NULL;
            hr = ar->lpVtbl->Resolve(ar, &kIID_TestCustom, (void **)&out);
            CHECK(hr == S_OK && out == (IUnknown *)&d, "AgileRef::Resolve(delayed) hr=%#lx", (unsigned long)hr);
            CHECK(d.refs_after_release_in_qi == 2,
                  "H18F-8 AgileRef::Resolve(delayed) UAF: refs inside QI=%ld (expected 2)", (long)d.refs_after_release_in_qi);
            if (out) out->lpVtbl->Release(out);
            CHECK(d.refs == 1, "AgileRef(delayed) ref leak: refs=%ld", (long)d.refs);
        }
    }
}

/* =========================================================================
 * Test 2: p4_satellites.cpp — H18F-8 (MimeBody::SaveToFile) + H18F-14 (VirtualStream)
 * ========================================================================= */
static const GUID kCLSID_MimeBody = { 0xfd853cdb, 0x7f86, 0x11d0, { 0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4 } };
static const GUID kIID_IMimeBody  = { 0xc558834c, 0x7f86, 0x11d0, { 0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4 } };

typedef struct MimeBodyObj MimeBodyObj;
typedef struct {
    HRESULT (WINAPI *QI)(MimeBodyObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MimeBodyObj *);
    ULONG   (WINAPI *Release)(MimeBodyObj *);
    void *ps[25];
    void *body_pre[9];
    HRESULT (WINAPI *SetData)(MimeBodyObj *, DWORD, LPCSTR, LPCSTR, REFIID, void *);
    void *body_mid[3];
    HRESULT (WINAPI *SaveToFile)(MimeBodyObj *, DWORD, LPCSTR);
} MimeBodyV;
struct MimeBodyObj { MimeBodyV *v; };

typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    ULONG total;
    ULONG pos;
    ULONG first_cb;
    int bad_pv_addr;
    MimeBodyObj *release_body_on_read;
    LONG refs_after_body_release;
    int raise_on_chunk2;
    int chunk_count;
} MimeMockStm;

static HRESULT WINAPI mms_qi(IStream *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ISequentialStream) || IsEqualGUID(r, &IID_IStream)) {
        InterlockedIncrement(&((MimeMockStm *)s)->refs);
        *p = s;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mms_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((MimeMockStm *)s)->refs); }
static ULONG WINAPI mms_rl(IStream *s) { return (ULONG)InterlockedDecrement(&((MimeMockStm *)s)->refs); }
static HRESULT WINAPI mms_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MimeMockStm *m = (MimeMockStm *)s;
    m->chunk_count++;
    if (m->chunk_count == 1) m->first_cb = cb;
#ifndef __x86_64__
    if ((uintptr_t)pv >= 0x80000000u) m->bad_pv_addr++;
#endif
    if (m->release_body_on_read) {
        MimeBodyObj *b = m->release_body_on_read;
        m->release_body_on_read = NULL;
        b->v->Release(b);
        /* With SelfPin in SaveToFile, body (and its src_stream_ ref to m) MUST still be alive! */
        m->refs_after_body_release = m->refs;
    }
    if (m->raise_on_chunk2 && m->chunk_count == 2) {
        RaiseException(H18_SEH_CODE, 0, 0, NULL);
    }
    ULONG avail = m->pos < m->total ? m->total - m->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    BYTE *dst = (BYTE *)pv;
    for (ULONG i = 0; i < n; i++) dst[i] = (BYTE)((m->pos + i) * 31u + 7u);
    m->pos += n;
    if (pcbRead) *pcbRead = n;
    return n < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI mms_write(IStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s; (void)pv; (void)cb; if (w) *w = 0; return E_NOTIMPL; }
static HRESULT WINAPI mms_seek(IStream *s, LARGE_INTEGER mv, DWORD org, ULARGE_INTEGER *np)
{
    MimeMockStm *m = (MimeMockStm *)s;
    LONGLONG base = org == 0 ? 0 : org == 1 ? (LONGLONG)m->pos : (LONGLONG)m->total;
    LONGLONG t = base + mv.QuadPart;
    if (t < 0) return STG_E_SEEKERROR;
    m->pos = (ULONG)t;
    if (np) np->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI mms_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI mms_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI mms_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mms_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI mms_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI mms_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI mms_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)f;
    MimeMockStm *m = (MimeMockStm *)s;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = m->total;
    return S_OK;
}
static HRESULT WINAPI mms_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }
static IStreamVtbl g_mms_vtbl = {
    mms_qi, mms_ar, mms_rl, mms_read, mms_write, mms_seek, mms_setsize,
    mms_copyto, mms_commit, mms_revert, mms_lock, mms_unlock, mms_stat, mms_clone
};

struct mime_seh_arg {
    MimeBodyObj *body;
    const char *path;
};
static void call_mime_save(void *p)
{
    struct mime_seh_arg *a = (struct mime_seh_arg *)p;
    a->body->v->SaveToFile(a->body, 4 /* IET_BINARY */, a->path);
}

static void test_p4_satellites(void)
{
    char tmp_dir[MAX_PATH], path1[MAX_PATH], path2[MAX_PATH];
    GetTempPathA(sizeof(tmp_dir), tmp_dir);
    snprintf(path1, sizeof(path1), "%sh18_mime_stream.bin", tmp_dir);
    snprintf(path2, sizeof(path2), "%sh18_mime_seh.bin", tmp_dir);
    DeleteFileA(path1);
    DeleteFileA(path2);

    /* T2a: SaveToFile SelfPin + 64 KiB guest-heap staging + 160 KiB stream */
    MimeBodyObj *body = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MimeBody, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody, (void **)&body);
    CHECK(SUCCEEDED(hr) && body, "CoCreateInstance IMimeBody hr=%#lx", (unsigned long)hr);
    if (body) {
        MimeMockStm stm = { &g_mms_vtbl, 1, 160u * 1024u, 0, 0, 0, NULL, -1, 0, 0 };
        hr = body->v->SetData(body, 4 /* IET_BINARY */, "application", "octet-stream", &IID_IStream, &stm);
        CHECK(SUCCEEDED(hr) && stm.refs == 2, "IMimeBody::SetData hr=%#lx refs=%ld", (unsigned long)hr, (long)stm.refs);
        stm.release_body_on_read = body;
        hr = body->v->SaveToFile(body, 4, path1);
        CHECK(hr == S_OK, "MimeBody::SaveToFile(160KiB) hr=%#lx", (unsigned long)hr);
        CHECK(stm.first_cb == 65536u, "H18F-8 SaveToFile chunk expected 65536 got %lu", (unsigned long)stm.first_cb);
        CHECK(stm.bad_pv_addr == 0, "H18F-8 SaveToFile non-guest pv addr count=%d", stm.bad_pv_addr);
        /* stm refs: 1 (caller) + 1 (body->src_stream_) + 1 (MimeSubStreamImpl) = 3 while pinned;
         * if SaveToFile lacked SelfPin, body->Release() dropped body->src_stream_ -> refs became 2! */
        CHECK(stm.refs_after_body_release == 3,
              "H18F-8 SaveToFile missing SelfPin: stm.refs inside Read=%ld (expected 3)", (long)stm.refs_after_body_release);
        /* body was already released inside Read, so now stm.refs must be back to 1 */
        CHECK(stm.refs == 1, "SaveToFile ref leak: stm.refs=%ld", (long)stm.refs);

        /* Verify exact 160 KiB bytes on disk */
        HANDLE hf = CreateFileA(path1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open saved 160KiB file failed");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD sz = GetFileSize(hf, NULL);
            CHECK(sz == 160u * 1024u, "saved size=%lu expected %u", (unsigned long)sz, 160u * 1024u);
            BYTE *rd = (BYTE *)malloc(160u * 1024u);
            DWORD got = 0;
            if (rd && ReadFile(hf, rd, 160u * 1024u, &got, NULL) && got == 160u * 1024u) {
                int bad = 0;
                for (ULONG i = 0; i < 160u * 1024u; i++) {
                    if (rd[i] != (BYTE)(i * 31u + 7u)) { bad = 1; break; }
                }
                CHECK(!bad, "saved 160KiB content mismatch");
            }
            free(rd);
            CloseHandle(hf);
        }
        DeleteFileA(path1);
    }

    /* T2b: SaveToFile SEH unwind preserves old file and leaks zero refs/handles */
    {
        HANDLE hf = CreateFileA(path2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hf, "KEEP_OLD_CONTENT", 16, &w, NULL);
            CloseHandle(hf);
        }
        MimeBodyObj *b2 = NULL;
        hr = CoCreateInstance(&kCLSID_MimeBody, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody, (void **)&b2);
        CHECK(SUCCEEDED(hr) && b2, "CoCreateInstance IMimeBody #2");
        if (b2) {
            MimeMockStm stm2 = { &g_mms_vtbl, 1, 160u * 1024u, 0, 0, 0, NULL, -1, 1, 0 };
            hr = b2->v->SetData(b2, 4, "application", "octet-stream", &IID_IStream, &stm2);
            CHECK(SUCCEEDED(hr), "SetData #2");
            struct mime_seh_arg arg = { b2, path2 };
            struct seh_node sn = { 0 };
            int caught = h18_seh_call(call_mime_save, &arg, &sn);
            CHECK(caught == 1 && sn.code == H18_SEH_CODE, "SaveToFile SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
            b2->v->Release(b2);
            CHECK(stm2.refs == 1, "SaveToFile SEH ref leak: stm2.refs=%ld", (long)stm2.refs);

            /* Old content must remain intact and file must not be held open */
            HANDLE hchk = CreateFileA(path2, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hchk != INVALID_HANDLE_VALUE, "SEH target file leaked open handle");
            if (hchk != INVALID_HANDLE_VALUE) {
                char buf[32] = { 0 };
                DWORD got = 0;
                ReadFile(hchk, buf, sizeof(buf) - 1, &got, NULL);
                CloseHandle(hchk);
                CHECK(got == 16 && memcmp(buf, "KEEP_OLD_CONTENT", 16) == 0,
                      "SaveToFile SEH clobbered old file (got=%lu '%.16s')", (unsigned long)got, buf);
            }
            CHECK(DeleteFileA(path2), "DeleteFileA after SaveToFile SEH failed");
        }
    }

    /* T2b2 (R1 #2a): SaveToFile to a non-existent path must NOT leave a partial file on SEH/error */
    {
        char path3[MAX_PATH];
        snprintf(path3, sizeof(path3), "%sh18_mime_new_seh.bin", tmp_dir);
        DeleteFileA(path3);
        MimeBodyObj *b3 = NULL;
        hr = CoCreateInstance(&kCLSID_MimeBody, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody, (void **)&b3);
        CHECK(SUCCEEDED(hr) && b3, "CoCreateInstance IMimeBody #3");
        if (b3) {
            MimeMockStm stm3 = { &g_mms_vtbl, 1, 160u * 1024u, 0, 0, 0, NULL, -1, 1, 0 };
            hr = b3->v->SetData(b3, 4, "application", "octet-stream", &IID_IStream, &stm3);
            CHECK(SUCCEEDED(hr), "SetData #3");
            struct mime_seh_arg arg = { b3, path3 };
            struct seh_node sn = { 0 };
            int caught = h18_seh_call(call_mime_save, &arg, &sn);
            CHECK(caught == 1 && sn.code == H18_SEH_CODE, "SaveToFile new-file SEH caught=%d", caught);
            b3->v->Release(b3);
            CHECK(stm3.refs == 1, "SaveToFile new-file SEH ref leak: refs=%ld", (long)stm3.refs);
            CHECK(GetFileAttributesA(path3) == INVALID_FILE_ATTRIBUTES,
                  "R1 #2a SaveToFile leaked newly created file on SEH unwind");
            DeleteFileA(path3);
        }
    }

    /* T2b3 (R1 #2b): SaveToFile over a FILE_ATTRIBUTE_READONLY target must fail and preserve content */
    {
        char path4[MAX_PATH];
        snprintf(path4, sizeof(path4), "%sh18_mime_ro.bin", tmp_dir);
        SetFileAttributesA(path4, FILE_ATTRIBUTE_NORMAL);
        DeleteFileA(path4);
        HANDLE hf = CreateFileA(path4, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hf, "READONLY_CONTENT", 16, &w, NULL);
            CloseHandle(hf);
        }
        SetFileAttributesA(path4, FILE_ATTRIBUTE_READONLY);
        MimeBodyObj *b4 = NULL;
        hr = CoCreateInstance(&kCLSID_MimeBody, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody, (void **)&b4);
        CHECK(SUCCEEDED(hr) && b4, "CoCreateInstance IMimeBody #4");
        if (b4) {
            MimeMockStm stm4 = { &g_mms_vtbl, 1, 1024u, 0, 0, 0, NULL, -1, 0, 0 };
            hr = b4->v->SetData(b4, 4, "application", "octet-stream", &IID_IStream, &stm4);
            CHECK(SUCCEEDED(hr), "SetData #4");
            hr = b4->v->SaveToFile(b4, 4, path4);
            CHECK(hr == (HRESULT)0x80070005u, "R1 #2b SaveToFile(READONLY) expected E_ACCESSDENIED got %#lx", (unsigned long)hr);
            b4->v->Release(b4);
        }
        HANDLE hchk = CreateFileA(path4, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hchk != INVALID_HANDLE_VALUE) {
            char buf[32] = { 0 };
            DWORD got = 0;
            ReadFile(hchk, buf, sizeof(buf) - 1, &got, NULL);
            CloseHandle(hchk);
            CHECK(got == 16 && memcmp(buf, "READONLY_CONTENT", 16) == 0,
                  "R1 #2b SaveToFile(READONLY) clobbered file");
        }
        SetFileAttributesA(path4, FILE_ATTRIBUTE_NORMAL);
        DeleteFileA(path4);
    }

    /* T2c: VirtualStream::Seek past old 64 MiB MAX_SAT_STREAM_BYTES cap */
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    typedef HRESULT (WINAPI *vstm_t)(IStream **);
    vstm_t pVStm = hic ? (vstm_t)GetProcAddress(hic, "MimeOleCreateVirtualStream") : NULL;
    CHECK(pVStm != NULL, "MimeOleCreateVirtualStream missing");
    if (pVStm) {
        IStream *vs = NULL;
        hr = pVStm(&vs);
        CHECK(hr == S_OK && vs != NULL, "MimeOleCreateVirtualStream hr=%#lx", (unsigned long)hr);
        if (vs) {
            LARGE_INTEGER li;
            ULARGE_INTEGER np = { { 0, 0 } };
            li.QuadPart = 65LL * 1024LL * 1024LL;
            hr = IStream_Seek(vs, li, STREAM_SEEK_SET, &np);
            CHECK(hr == S_OK && np.QuadPart == (ULONGLONG)li.QuadPart,
                  "H18F-14 VirtualStream::Seek(65MiB) expected S_OK got %#lx", (unsigned long)hr);
            IStream_Release(vs);
        }
    }
}

/* =========================================================================
 * Test 3: mshtml_script.cpp — H18F-9 (.rodata IIDs & host-heap &ep->prop/&ep->parse)
 * ========================================================================= */
static const GUID kCLSID_HTMLDocument   = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_H18_Script     = { 0xB1801440, 0x1440, 0x4E8A, { 0x92,0x18,0x3C,0x6F,0x4A,0x81,0xD2,0x9B } };
static const GUID kIID_IActiveScript    = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kIID_IObjectSafety    = { 0xCB5BDC81, 0x93C1, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kIID_IASProperty      = { 0x4954E0D0, 0xFBC7, 0x11D1, { 0x84,0x10,0x00,0x60,0x08,0xC3,0xFB,0xFC } };
static const GUID kIID_IASGC            = { 0x6AA2C4A0, 0x2B53, 0x11D4, { 0xA2,0xA0,0x00,0x10,0x4B,0xD3,0x50,0x90 } };
#ifdef __x86_64__
static const GUID kIID_IASParse         = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
static const GUID kIID_IASParseProc2    = { 0xFE7C4271, 0x210C, 0x448D, { 0x9F,0x54,0x76,0xDA,0xB7,0x04,0x7B,0x28 } };
#else
static const GUID kIID_IASParse         = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kIID_IASParseProc2    = { 0x71EE5B20, 0xFB04, 0x11D1, { 0xB3,0xA8,0x00,0xA0,0xC9,0x11,0xE8,0xB2 } };
#endif

typedef struct {
    void **as_vtbl;
    void **asp_vtbl;
    void **os_vtbl;
    void **prop_vtbl;
    void **disp_vtbl;
    LONG refs;
    int qi_calls;
    int bad_qi_iid;
    int bad_qi_ppv;
    int safety_calls;
    int bad_safety_iid;
    int name_calls;
    int bad_name_ptr;
    int disp_qi_calls;
    int bad_disp_qi_iid;
    int parse_calls;
    int bad_parse_ptrs;
} H18ScriptEng;

static H18ScriptEng g_h18_eng;

static HRESULT WINAPI h18s_qi_core(H18ScriptEng *e, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    e->qi_calls++;
    if (!is_on_guest_stack(r)) e->bad_qi_iid++;
    if (!is_on_guest_stack(ppv)) e->bad_qi_ppv++;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IActiveScript)) {
        InterlockedIncrement(&e->refs); *ppv = &e->as_vtbl; return S_OK;
    }
    if (IsEqualGUID(r, &kIID_IASParse)) {
        InterlockedIncrement(&e->refs); *ppv = &e->asp_vtbl; return S_OK;
    }
    if (IsEqualGUID(r, &kIID_IObjectSafety)) {
        InterlockedIncrement(&e->refs); *ppv = &e->os_vtbl; return S_OK;
    }
    if (IsEqualGUID(r, &kIID_IASProperty)) {
        InterlockedIncrement(&e->refs); *ppv = &e->prop_vtbl; return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI h18s_as_qi(void *s, REFIID r, void **p) { (void)s; return h18s_qi_core(&g_h18_eng, r, p); }
static ULONG   WINAPI h18s_ar(void *s) { (void)s; return (ULONG)InterlockedIncrement(&g_h18_eng.refs); }
static ULONG   WINAPI h18s_rl(void *s) { (void)s; return (ULONG)InterlockedDecrement(&g_h18_eng.refs); }
static HRESULT WINAPI h18s_ok0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI h18s_ok1(void *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI h18s_ok2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI h18s_ok3(void *s, void *a, void *b, void *c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI h18s_get_state(void *s, DWORD *st) { (void)s; if (st) *st = 5; return S_OK; }
static HRESULT WINAPI h18s_add_named(void *s, LPCOLESTR name, DWORD f)
{
    (void)s; (void)f;
    g_h18_eng.name_calls++;
    if (name && !is_on_guest_stack(name)) g_h18_eng.bad_name_ptr++;
    return S_OK;
}
static HRESULT WINAPI h18s_get_sd(void *s, LPCOLESTR name, IDispatch **ppd)
{
    (void)s;
    if (name) {
        g_h18_eng.name_calls++;
        if (!is_on_guest_stack(name)) g_h18_eng.bad_name_ptr++;
    }
    InterlockedIncrement(&g_h18_eng.refs);
    *ppd = (IDispatch *)&g_h18_eng.disp_vtbl;
    return S_OK;
}
static HRESULT WINAPI h18s_parse_text(void *s, LPCOLESTR code, LPCOLESTR item, IUnknown *ctx,
                                      LPCOLESTR delim, DWORD_PTR sc, ULONG sl, DWORD flags,
                                      VARIANT *res, EXCEPINFO *ei)
{
    (void)s; (void)ctx; (void)sc; (void)sl; (void)flags; (void)ei;
    g_h18_eng.parse_calls++;
    if (!code) g_h18_eng.bad_parse_ptrs++;
    else {
        /* code must live in guest heap (VirtualQuery succeeds & < 0x80000000 on i386) */
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(code, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT) g_h18_eng.bad_parse_ptrs++;
#ifndef __x86_64__
        if ((uintptr_t)code >= 0x80000000u) g_h18_eng.bad_parse_ptrs++;
#endif
    }
    if (item && !is_on_guest_stack(item)) g_h18_eng.bad_parse_ptrs++;
    if (delim && !is_on_guest_stack(delim)) g_h18_eng.bad_parse_ptrs++;
    if (res) { VariantInit(res); res->vt = VT_I4; res->lVal = 42; }
    return S_OK;
}
static HRESULT WINAPI h18s_get_safety(void *s, REFIID r, DWORD *sup, DWORD *ena)
{
    (void)s;
    g_h18_eng.safety_calls++;
    if (!is_on_guest_stack(r)) g_h18_eng.bad_safety_iid++;
    if (sup) *sup = 3;
    if (ena) *ena = 0;
    return S_OK;
}
static HRESULT WINAPI h18s_set_safety(void *s, REFIID r, DWORD mask, DWORD ena)
{
    (void)s; (void)mask; (void)ena;
    g_h18_eng.safety_calls++;
    if (!is_on_guest_stack(r)) g_h18_eng.bad_safety_iid++;
    return S_OK;
}
static HRESULT WINAPI h18s_disp_qi(void *s, REFIID r, void **p)
{
    (void)s;
    if (!p) return E_POINTER;
    *p = NULL;
    g_h18_eng.disp_qi_calls++;
    if (!is_on_guest_stack(r)) g_h18_eng.bad_disp_qi_iid++;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        InterlockedIncrement(&g_h18_eng.refs); *p = &g_h18_eng.disp_vtbl; return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI h18s_disp_gtc(void *s, UINT *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI h18s_disp_gti(void *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h18s_disp_gids(void *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI h18s_disp_inv(void *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) { (void)s; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae; return DISP_E_MEMBERNOTFOUND; }

static void *g_h18s_as_vtbl[16] = {
    (void *)h18s_as_qi, (void *)h18s_ar, (void *)h18s_rl,
    (void *)h18s_ok1,       /* SetScriptSite */
    (void *)h18s_ok2,       /* GetScriptSite */
    (void *)h18s_ok1,       /* SetScriptState */
    (void *)h18s_get_state, /* GetScriptState */
    (void *)h18s_ok0,       /* Close */
    (void *)h18s_add_named, /* AddNamedItem */
    (void *)h18s_ok2,       /* AddTypeLib */
    (void *)h18s_get_sd,    /* GetScriptDispatch */
    (void *)h18s_ok1, (void *)h18s_ok1, (void *)h18s_ok1, (void *)h18s_ok1, (void *)h18s_ok1
};
static void *g_h18s_asp_vtbl[8] = {
    (void *)h18s_as_qi, (void *)h18s_ar, (void *)h18s_rl,
    (void *)h18s_ok0,        /* InitNew */
    (void *)h18s_ok1,        /* AddScriptlet */
    (void *)h18s_parse_text, /* ParseScriptText */
    (void *)h18s_ok0, (void *)h18s_ok0
};
static void *g_h18s_os_vtbl[5] = {
    (void *)h18s_as_qi, (void *)h18s_ar, (void *)h18s_rl,
    (void *)h18s_get_safety, (void *)h18s_set_safety
};
static void *g_h18s_prop_vtbl[5] = {
    (void *)h18s_as_qi, (void *)h18s_ar, (void *)h18s_rl,
    (void *)h18s_ok3, (void *)h18s_ok3
};
static void *g_h18s_disp_vtbl[7] = {
    (void *)h18s_disp_qi, (void *)h18s_ar, (void *)h18s_rl,
    (void *)h18s_disp_gtc, (void *)h18s_disp_gti, (void *)h18s_disp_gids, (void *)h18s_disp_inv
};

typedef struct { IClassFactory cf; } H18CF;
static HRESULT WINAPI h18cf_qi(IClassFactory *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) { *v = p; return S_OK; }
    *v = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI h18cf_ref(IClassFactory *p) { (void)p; return 2; }
static HRESULT WINAPI h18cf_ci(IClassFactory *p, IUnknown *outer, REFIID r, void **v)
{
    (void)p;
    if (outer) return CLASS_E_NOAGGREGATION;
    /* CoCreateInstance passes caller's IID directly — skip stack check for CF::CreateInstance, check during mshtml_script QIs */
    if (!v) return E_POINTER;
    *v = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IActiveScript)) {
        InterlockedIncrement(&g_h18_eng.refs);
        *v = &g_h18_eng.as_vtbl;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI h18cf_ls(IClassFactory *p, BOOL f) { (void)p; (void)f; return S_OK; }
static IClassFactoryVtbl g_h18cf_vtbl = { h18cf_qi, h18cf_ref, h18cf_ref, h18cf_ci, h18cf_ls };

static void test_mshtml_script(void)
{
    memset(&g_h18_eng, 0, sizeof(g_h18_eng));
    g_h18_eng.as_vtbl = g_h18s_as_vtbl;
    g_h18_eng.asp_vtbl = g_h18s_asp_vtbl;
    g_h18_eng.os_vtbl = g_h18s_os_vtbl;
    g_h18_eng.prop_vtbl = g_h18s_prop_vtbl;
    g_h18_eng.disp_vtbl = g_h18s_disp_vtbl;
    g_h18_eng.refs = 1;

    HKEY hk = NULL;
    const WCHAR *prog_sub = L"Software\\Classes\\TitaniaH18Script\\CLSID";
    const WCHAR *clsid_w = L"{B1801440-1440-4E8A-9218-3C6F4A81D29B}";
    if (RegCreateKeyExW(HKEY_CURRENT_USER, prog_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_w, (DWORD)((wcslen(clsid_w) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    H18CF cf = { { &g_h18cf_vtbl } };
    DWORD reg = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_H18_Script, (IUnknown *)&cf.cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject TitaniaH18Script hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IHTMLDocument2 *doc = NULL;
        hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
        CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance HTMLDocument hr=%#lx", (unsigned long)hr);
        if (doc) {
            IHTMLWindow2 *win = NULL;
            hr = IHTMLDocument2_get_parentWindow(doc, &win);
            CHECK(SUCCEEDED(hr) && win != NULL, "get_parentWindow hr=%#lx", (unsigned long)hr);
            if (win) {
                BSTR code = SysAllocString(L"1");
                BSTR lang = SysAllocString(L"TitaniaH18Script");
                VARIANT ret; VariantInit(&ret);
                hr = IHTMLWindow2_execScript(win, code, lang, &ret);
                VariantClear(&ret);
                SysFreeString(code);
                SysFreeString(lang);
                CHECK(SUCCEEDED(hr), "execScript TitaniaH18Script hr=%#lx", (unsigned long)hr);
                IHTMLWindow2_Release(win);
            }
            IHTMLDocument2_Release(doc);
        }
        CoRevokeClassObject(reg);
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, prog_sub);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaH18Script");

    CHECK(g_h18_eng.qi_calls >= 5, "mshtml_script expected >=5 engine QIs got %d", g_h18_eng.qi_calls);
    CHECK(g_h18_eng.bad_qi_iid == 0, "H18F-9 mshtml_script .rodata IID in engine QI (bad=%d/%d)", g_h18_eng.bad_qi_iid, g_h18_eng.qi_calls);
    CHECK(g_h18_eng.bad_qi_ppv == 0, "H18F-9 mshtml_script host-heap ppv in engine QI (bad=%d/%d)", g_h18_eng.bad_qi_ppv, g_h18_eng.qi_calls);
    CHECK(g_h18_eng.safety_calls >= 2 && g_h18_eng.bad_safety_iid == 0,
          "H18F-9 mshtml_script .rodata IID in IObjectSafety (calls=%d bad=%d)", g_h18_eng.safety_calls, g_h18_eng.bad_safety_iid);
    CHECK(g_h18_eng.name_calls >= 2 && g_h18_eng.bad_name_ptr == 0,
          "H18F-9 mshtml_script .rodata kWindow (calls=%d bad=%d)", g_h18_eng.name_calls, g_h18_eng.bad_name_ptr);
    CHECK(g_h18_eng.disp_qi_calls >= 1 && g_h18_eng.bad_disp_qi_iid == 0,
          "H18F-9 mshtml_script .rodata IID_IDispatchEx (calls=%d bad=%d)", g_h18_eng.disp_qi_calls, g_h18_eng.bad_disp_qi_iid);
    CHECK(g_h18_eng.parse_calls >= 1 && g_h18_eng.bad_parse_ptrs == 0,
          "R1 #5 mshtml_script ParseScriptText host-heap code/delim ptr (calls=%d bad=%d)", g_h18_eng.parse_calls, g_h18_eng.bad_parse_ptrs);
}

/* =========================================================================
 * Test 4: shdocvw.cpp — H18F-9 (SetRelativePath off-lock) + H18F-14 (>32768 chars)
 * ========================================================================= */
static const GUID kCLSID_InternetShortcut = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84,0x88,0x00,0xaa,0x00,0x3e,0x56,0xf8 } };

static void test_shdocvw(void)
{
    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    CHECK(SUCCEEDED(hr) && sl != NULL, "CoCreateInstance InternetShortcut IShellLinkW hr=%#lx", (unsigned long)hr);
    if (!sl) return;

    /* H18F-14: > 32768 WCHAR strings must succeed in SetRelativePath & SetIconLocation */
    WCHAR *long_s = (WCHAR *)malloc(40001 * sizeof(WCHAR));
    CHECK(long_s != NULL, "malloc 40001 WCHARs");
    if (long_s) {
        for (int i = 0; i < 40000; i++) long_s[i] = L'a';
        long_s[40000] = 0;
        hr = IShellLinkW_SetRelativePath(sl, long_s, 0);
        CHECK(hr == S_OK, "H18F-14 SetRelativePath(40000 chars) expected S_OK got %#lx", (unsigned long)hr);
        hr = IShellLinkW_SetIconLocation(sl, long_s, 3);
        CHECK(hr == S_OK, "H18F-14 SetIconLocation(40000 chars) expected S_OK got %#lx", (unsigned long)hr);
        free(long_s);
    }

    /* H18F-9: unterminated string abutting PAGE_NOACCESS must fail cleanly off-lock without deadlock */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD old = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old);
        WCHAR *edge = (WCHAR *)(pages + 4096 - 16 * sizeof(WCHAR));
        for (int i = 0; i < 16; i++) edge[i] = L'z';
        hr = IShellLinkW_SetRelativePath(sl, edge, 0);
        CHECK(hr == E_INVALIDARG, "H18F-9 SetRelativePath faulting tail expected E_INVALIDARG got %#lx", (unsigned long)hr);
        /* Verify owner->lock_ was NOT leaked/wedged */
        hr = IShellLinkW_SetRelativePath(sl, L"ok.lnk", 0);
        CHECK(hr == S_OK, "H18F-9 SetRelativePath after fault expected S_OK got %#lx", (unsigned long)hr);
        VirtualFree(pages, 0, MEM_RELEASE);
    }
    IShellLinkW_Release(sl);
}

/* =========================================================================
 * Test 5: p2_launcher_ui_classes.cpp — H18F-13 (ACLMulti SEH) + H18F-12 (guest_qi IID)
 * ========================================================================= */
static const GUID kCLSID_ACLMulti  = { 0x00bb2765, 0x6a77, 0x11d0, { 0xa5,0x35,0x00,0xc0,0x4f,0xd7,0xd0,0x62 } };
static const GUID kIID_IObjMgr_t   = { 0x00bb2761, 0x6a77, 0x11d0, { 0xa5,0x35,0x00,0xc0,0x4f,0xd7,0xd0,0x62 } };
static const GUID kIID_IACList_t   = { 0x77a130b0, 0x94fd, 0x11d0, { 0xa5,0x44,0x00,0xc0,0x4f,0xd7,0xd0,0x62 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Append)(void *, IUnknown *);
    HRESULT (WINAPI *Remove)(void *, IUnknown *);
} IObjMgr_v;
typedef struct { IObjMgr_v *v; } IObjMgr_o;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Expand)(void *, LPCWSTR);
} IACList_v;
typedef struct { IACList_v *v; } IACList_o;

typedef struct {
    IEnumStringVtbl *es_vtbl;
    IACList_v *acl_vtbl;
    LONG refs;
    int qi_calls;
    int bad_qi_iid;
    int raise_reset;
    int raise_expand;
} MockACLItem;

static MockACLItem g_acl_item;

static HRESULT WINAPI macl_qi(void *s, REFIID r, void **p)
{
    (void)s;
    if (!p) return E_POINTER;
    *p = NULL;
    g_acl_item.qi_calls++;
    if (!is_on_guest_stack(r)) g_acl_item.bad_qi_iid++;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IEnumString)) {
        InterlockedIncrement(&g_acl_item.refs); *p = &g_acl_item.es_vtbl; return S_OK;
    }
    if (IsEqualGUID(r, &kIID_IACList_t)) {
        InterlockedIncrement(&g_acl_item.refs); *p = &g_acl_item.acl_vtbl; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI macl_ar(void *s) { (void)s; return (ULONG)InterlockedIncrement(&g_acl_item.refs); }
static ULONG WINAPI macl_rl(void *s) { (void)s; return (ULONG)InterlockedDecrement(&g_acl_item.refs); }
static HRESULT WINAPI macl_next(IEnumString *s, ULONG c, LPOLESTR *rg, ULONG *f) { (void)s; (void)c; (void)rg; if (f) *f = 0; return S_FALSE; }
static HRESULT WINAPI macl_skip(IEnumString *s, ULONG c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI macl_reset(IEnumString *s)
{
    (void)s;
    if (g_acl_item.raise_reset) RaiseException(H18_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI macl_clone(IEnumString *s, IEnumString **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI macl_expand(void *s, LPCWSTR psz)
{
    (void)s; (void)psz;
    if (g_acl_item.raise_expand) RaiseException(H18_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

static IEnumStringVtbl g_macl_es_vtbl = {
    (HRESULT (WINAPI *)(IEnumString *, REFIID, void **))macl_qi,
    (ULONG (WINAPI *)(IEnumString *))macl_ar,
    (ULONG (WINAPI *)(IEnumString *))macl_rl,
    macl_next, macl_skip, macl_reset, macl_clone
};
static IACList_v g_macl_acl_vtbl = { macl_qi, macl_ar, macl_rl, macl_expand };

static void call_acl_reset(void *p) { IEnumString_Reset((IEnumString *)p); }
static void call_acl_expand(void *p) { IACList_o *a = (IACList_o *)p; a->v->Expand(a, L"C:\\test"); }

static void test_p2_launcher(void)
{
    memset(&g_acl_item, 0, sizeof(g_acl_item));
    g_acl_item.es_vtbl = &g_macl_es_vtbl;
    g_acl_item.acl_vtbl = &g_macl_acl_vtbl;
    g_acl_item.refs = 1;

    IObjMgr_o *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ACLMulti, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjMgr_t, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL, "CoCreateInstance ACLMulti hr=%#lx", (unsigned long)hr);
    if (!mgr) return;

    hr = mgr->v->Append(mgr, (IUnknown *)&g_acl_item.es_vtbl);
    CHECK(hr == S_OK && g_acl_item.refs == 2, "ACLMulti::Append hr=%#lx refs=%ld", (unsigned long)hr, (long)g_acl_item.refs);

    IEnumString *es = NULL;
    IACList_o *acl = NULL;
    mgr->v->QI(mgr, &IID_IEnumString, (void **)&es);
    mgr->v->QI(mgr, &kIID_IACList_t, (void **)&acl);
    CHECK(es != NULL && acl != NULL, "ACLMulti QI IEnumString/IACList");

    if (es) {
        CHECK(IEnumString_Reset(es) == S_OK, "ACLMulti::Reset normal");
        g_acl_item.raise_reset = 1;
        struct seh_node sn = { 0 };
        int caught = h18_seh_call(call_acl_reset, es, &sn);
        g_acl_item.raise_reset = 0;
        CHECK(caught == 1 && sn.code == H18_SEH_CODE, "ACLMulti::Reset SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(g_acl_item.refs == 2, "H18F-13 ACLMulti::Reset SEH ref leak: refs=%ld", (long)g_acl_item.refs);
        IEnumString_Release(es);
    }
    if (acl) {
        CHECK(acl->v->Expand(acl, L"C:\\ok") == S_OK, "ACLMulti::Expand normal");
        g_acl_item.raise_expand = 1;
        struct seh_node sn = { 0 };
        int caught = h18_seh_call(call_acl_expand, acl, &sn);
        g_acl_item.raise_expand = 0;
        CHECK(caught == 1 && sn.code == H18_SEH_CODE, "ACLMulti::Expand SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(g_acl_item.refs == 2, "H18F-13 ACLMulti::Expand SEH ref leak: refs=%ld", (long)g_acl_item.refs);
        acl->v->Release(acl);
    }

    CHECK(g_acl_item.qi_calls >= 4 && g_acl_item.bad_qi_iid == 0,
          "H18F-12 p2_launcher guest_qi .rodata IID (calls=%d bad=%d)", g_acl_item.qi_calls, g_acl_item.bad_qi_iid);
    mgr->v->Release(mgr);
    CHECK(g_acl_item.refs == 1, "ACLMulti final ref leak: refs=%ld", (long)g_acl_item.refs);
}

/* =========================================================================
 * Test 6: msxml_http.cpp — H18F-12 (SetSite .rodata IIDs/SIDs)
 * ========================================================================= */
static const GUID kCLSID_XMLHTTP60        = { 0x88d96a0a, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID kIID_IObjectWithSite_t  = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2,0x29,0x00,0xaa,0x00,0x3d,0x73,0x52 } };
static const GUID kIID_IServiceProvider_t = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80,0x34,0x00,0xaa,0x00,0x60,0x09,0xfa } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetSite)(void *, IUnknown *);
    HRESULT (WINAPI *GetSite)(void *, REFIID, void **);
} IOWS_v;
typedef struct { IOWS_v *v; } IOWS_o;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryService)(void *, REFGUID, REFIID, void **);
} ISP_v;
typedef struct {
    ISP_v *v;
    LONG refs;
    int qi_calls;
    int bad_qi_iid;
    int qs_calls;
    int bad_qs_sid;
    int bad_qs_iid;
} MockSite;

static HRESULT WINAPI msite_qi(void *s, REFIID r, void **p)
{
    MockSite *m = (MockSite *)s;
    if (!p) return E_POINTER;
    *p = NULL;
    m->qi_calls++;
    if (!is_on_guest_stack(r)) m->bad_qi_iid++;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IServiceProvider_t)) {
        InterlockedIncrement(&m->refs); *p = m; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msite_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockSite *)s)->refs); }
static ULONG WINAPI msite_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockSite *)s)->refs); }
static HRESULT WINAPI msite_qs(void *s, REFGUID sid, REFIID riid, void **ppv)
{
    MockSite *m = (MockSite *)s;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    m->qs_calls++;
    if (!is_on_guest_stack(sid)) m->bad_qs_sid++;
    if (!is_on_guest_stack(riid)) m->bad_qs_iid++;
    return E_NOINTERFACE;
}
static ISP_v g_msite_vtbl = { msite_qi, msite_ar, msite_rl, msite_qs };

static void test_msxml_http(void)
{
    IOWS_o *ows = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjectWithSite_t, (void **)&ows);
    CHECK(SUCCEEDED(hr) && ows != NULL, "CoCreateInstance XMLHTTP60 IObjectWithSite hr=%#lx", (unsigned long)hr);
    if (!ows) return;

    MockSite site = { &g_msite_vtbl, 1, 0, 0, 0, 0, 0 };
    hr = ows->v->SetSite(ows, (IUnknown *)&site);
    CHECK(hr == S_OK, "XMLHTTP60::SetSite hr=%#lx", (unsigned long)hr);
    CHECK(site.qi_calls >= 3 && site.bad_qi_iid == 0,
          "H18F-12 msxml_http SetSite .rodata IID in QI (calls=%d bad=%d)", site.qi_calls, site.bad_qi_iid);
    CHECK(site.qs_calls >= 4 && site.bad_qs_sid == 0 && site.bad_qs_iid == 0,
          "H18F-12 msxml_http SetSite .rodata GUID in QueryService (calls=%d bad_sid=%d bad_iid=%d)",
          site.qs_calls, site.bad_qs_sid, site.bad_qs_iid);

    ows->v->SetSite(ows, NULL);
    ows->v->Release(ows);
    CHECK(site.refs == 1, "XMLHTTP60 site ref leak: refs=%ld", (long)site.refs);
}

/* =========================================================================
 * Test 7: shell32_pidl.cpp — H18F-8 (BindToHandler) + H18F-14 (TEMP_PROPS_MAX > 1024)
 * ========================================================================= */
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BindToHandler)(void *, void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetParent)(void *, void **);
    HRESULT (WINAPI *GetDisplayName)(void *, DWORD, WCHAR **);
    HRESULT (WINAPI *GetAttributes)(void *, ULONG, ULONG *);
    HRESULT (WINAPI *Compare)(void *, void *, DWORD, int *);
} FakeSIVtbl;
typedef struct { FakeSIVtbl *v; WCHAR path[64]; } FakeSI;

static HRESULT WINAPI fsi_qi(void *s, REFIID r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fsi_ar(void *s) { (void)s; return 2; }
static ULONG WINAPI fsi_rl(void *s) { (void)s; return 1; }
static HRESULT WINAPI fsi_bh(void *s, void *b, REFGUID g, REFIID r, void **p) { (void)s; (void)b; (void)g; (void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fsi_gp(void *s, void **p) { (void)s; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fsi_dn(void *s, DWORD sigdn, WCHAR **out)
{
    (void)sigdn;
    FakeSI *it = (FakeSI *)s;
    size_t cb = (wcslen(it->path) + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)CoTaskMemAlloc(cb);
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, it->path, cb);
    *out = p;
    return S_OK;
}
static HRESULT WINAPI fsi_ga(void *s, ULONG m, ULONG *o) { (void)s; (void)m; if (o) *o = 0; return S_OK; }
static HRESULT WINAPI fsi_cm(void *s, void *o, DWORD h, int *r) { (void)s; (void)o; (void)h; if (r) *r = 0; return S_OK; }
static FakeSIVtbl g_fsi_v = { fsi_qi, fsi_ar, fsi_rl, fsi_bh, fsi_gp, fsi_dn, fsi_ga, fsi_cm };

static void test_shell32_pidl(void)
{
    HMODULE hs32 = GetModuleHandleA("shell32.dll");
    if (!hs32) hs32 = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *set_tp_t)(void *, const PROPERTYKEY *, const PROPVARIANT *);
    typedef HRESULT (WINAPI *get_tp_t)(void *, const PROPERTYKEY *, PROPVARIANT *);
    set_tp_t pSet = hs32 ? (set_tp_t)GetProcAddress(hs32, "SHSetTemporaryPropertyForItem") : NULL;
    get_tp_t pGet = hs32 ? (get_tp_t)GetProcAddress(hs32, "SHGetTemporaryPropertyForItem") : NULL;
    CHECK(pSet && pGet, "SHSet/GetTemporaryPropertyForItem missing");
    if (pSet && pGet) {
        PROPERTYKEY pk = { { 0x18181440, 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } }, 101 };
        FakeSI it = { &g_fsi_v, { 0 } };
        for (int i = 0; i < 1050; i++) {
            swprintf(it.path, 64, L"C:\\h18_tp_%d", i);
            PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_UI4;
            pv.ulVal = (ULONG)(i + 1);
            CHECK(SUCCEEDED(pSet(&it, &pk, &pv)), "SHSetTemporaryPropertyForItem(%d)", i);
        }
        /* Oldest entry (0) MUST still be retained (no artificial 1024-entry eviction cap!) */
        swprintf(it.path, 64, L"C:\\h18_tp_%d", 0);
        PROPVARIANT out;
        memset(&out, 0, sizeof(out));
        HRESULT hr = pGet(&it, &pk, &out);
        CHECK(SUCCEEDED(hr) && out.vt == VT_UI4 && out.ulVal == 1,
              "H18F-14 oldest temp prop evicted: hr=%#lx vt=%u val=%lu", (unsigned long)hr, out.vt, (unsigned long)out.ulVal);
    }

    /* ShellItemArrayImpl::BindToHandler (BHID_DataObject & single-item delegation) */
    LPITEMIDLIST pidl = ILCreateFromPathW(L"C:\\Windows");
    if (pidl) {
        IShellItemArray *arr = NULL;
        LPCITEMIDLIST list[1] = { pidl };
        HRESULT hr = SHCreateShellItemArrayFromIDLists(1, list, &arr);
        CHECK(SUCCEEDED(hr) && arr != NULL, "SHCreateShellItemArrayFromIDLists hr=%#lx", (unsigned long)hr);
        if (arr) {
            static const GUID kBHID_DataObject = { 0xb8c0bd9f, 0xed24, 0x455c, { 0x83,0xe6,0xd5,0x39,0x0c,0x4f,0xe8,0xc4 } };
            static const GUID kBHID_SFObject   = { 0x3981e224, 0xf559, 0x11d3, { 0x8e,0x3a,0x00,0xc0,0x4f,0x68,0x37,0xd5 } };
            IDataObject *dob = NULL;
            hr = IShellItemArray_BindToHandler(arr, NULL, &kBHID_DataObject, &IID_IDataObject, (void **)&dob);
            CHECK(SUCCEEDED(hr) && dob != NULL, "ShellItemArray::BindToHandler(DataObject) hr=%#lx", (unsigned long)hr);
            if (dob) IDataObject_Release(dob);
            IShellFolder *sf = NULL;
            hr = IShellItemArray_BindToHandler(arr, NULL, &kBHID_SFObject, &IID_IShellFolder, (void **)&sf);
            CHECK(SUCCEEDED(hr) && sf != NULL, "ShellItemArray::BindToHandler(SFObject) hr=%#lx", (unsigned long)hr);
            if (sf) IShellFolder_Release(sf);
            IShellItemArray_Release(arr);
        }
        ILFree(pidl);
    }
}

int main(void)
{
    int local_canary = 0;
    CHECK(is_on_guest_stack(&local_canary), "is_on_guest_stack self-check failed");

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_shell_ext();
    test_p4_satellites();
    test_mshtml_script();
    test_shdocvw();
    test_p2_launcher();
    test_msxml_http();
    test_shell32_pidl();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H18_SHLWEB_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H18_SHLWEB_1440 OK\n");
    return 0;
}

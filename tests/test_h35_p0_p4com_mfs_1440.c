/*
 * test_h35_p0_p4com_mfs_1440.c — Bug Hunt 34+35 P0/P1/P2 regression test (dual-arch x86_64 & i386):
 *   1. src/p4_com_classes.cpp:
 *      - H34-AV-01: DmoObj::ProcessInput SelfPin against reentrant Release() inside guest IMediaBuffer::GetBufferAndLength.
 *      - H34-AV-04 / H35-AV-05 / H35-UNIFY-08: try_vec_grow OOM guards on DmoObj::{SetInputType,SetOutputType,ProcessInput},
 *        SpDataKey::SetData, and SourcesRowset::Accessor::CreateAccessor (huge guest counts -> E_OUTOFMEMORY / E_INVALIDARG, no abort).
 *      - H35-AV-07: SourcesRowset::Accessor::CreateAccessor RO ph rollback + RO rgStatus probe.
 *      - H35-UNIFY-09: SpStream::CopyTo chunked 64 KiB streaming (200 KiB > 3 chunks, no single-shot alloc) + self-copy via tt_copy_in_stream.
 *   2. src/wic_codecs.cpp:
 *      - H34-AV-02: PixelFormatInfo::GetColorContext RO/NOACCESS out-pointer probe & local-object poke + valid sRGB context.
 *      - PinCom::qi, InfoBase/PixelFormatInfo/CodecInfoBase/DecoderInfo out-pointer & MatchesMimeType probes.
 *   3. src/mfsinks.cpp:
 *      - H35-AV-01: Grabber::supports SEH unwind across guest CompareItem (VT_UNKNOWN refcount conserved via CallRefs prop_clear),
 *        TypeHandler::IsMediaTypeSupported Sink SelfPin against reentrant Release() + RO closest probe,
 *        and Grabber::~Grabber / supports corrupt-vtable safety via tt_probe_com_iface / com_release_safe.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0144035u

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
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

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p); }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }

/* =========================================================================
 * 1. p4_com_classes.cpp tests
 * ========================================================================= */
static const GUID CLSID_CColorControlDmo_  = { 0x798059F0, 0x89CA, 0x4160, { 0xB3, 0x25, 0xAE, 0xB4, 0x8E, 0xFE, 0x4F, 0x9A } };
static const GUID IID_IMediaObject_        = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID CLSID_MSDASQLEnumerator_ = { 0xC8B522CD, 0x5CF3, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID IID_ISourcesRowset_      = { 0x0C733A1E, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID IID_IAccessor_           = { 0x0C733A8C, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID CLSID_SpObjectTokenCat_  = { 0xA910187F, 0x0C7A, 0x45AC, { 0x92, 0xCC, 0x59, 0xED, 0xAF, 0xB7, 0x7B, 0x53 } };
static const GUID IID_ISpObjectTokenCat_   = { 0x2D3D3845, 0x39AF, 0x4850, { 0xBB, 0xF9, 0x40, 0xB4, 0x97, 0x80, 0x01, 0x1D } };
static const GUID IID_ISpDataKey_          = { 0x14056581, 0xE16C, 0x11D2, { 0xBB, 0x90, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0 } };
static const GUID CLSID_SpStream_          = { 0x715D9C59, 0x4442, 0x11D2, { 0x96, 0x05, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28 } };
static const GUID IID_ISpStream_           = { 0x12E3CCA9, 0x7518, 0x44C5, { 0xA5, 0xE7, 0xBA, 0x5A, 0x79, 0xCB, 0x92, 0x9E } };

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_;

typedef struct {
    ULONG_PTR iOrdinal;
    ULONG_PTR obValue;
    ULONG_PTR obLength;
    ULONG_PTR obStatus;
    IUnknown *pTypeInfo;
    void *pObject;
    void *pBindExt;
    DWORD dwPart;
    DWORD dwMemOwner;
    DWORD eParamIO;
    ULONG_PTR cbMaxLen;
    DWORD dwFlags;
    WORD wType;
    BYTE bPrecision;
    BYTE bScale;
} DBBINDING_T;

typedef struct {
    void **vtbl;
    LONG refs;
    BYTE data[16];
    DWORD report_len;
    void *drop_dmo;
} FakeMediaBuf;

static HRESULT WINAPI fmb_qi(FakeMediaBuf *m, REFIID r, void **out) { (void)m; (void)r; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fmb_addref(FakeMediaBuf *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI fmb_release(FakeMediaBuf *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI fmb_set_len(FakeMediaBuf *m, DWORD cb) { (void)m; (void)cb; return S_OK; }
static HRESULT WINAPI fmb_get_max(FakeMediaBuf *m, DWORD *pcb) { (void)m; *pcb = 16; return S_OK; }
static HRESULT WINAPI fmb_get_buf(FakeMediaBuf *m, BYTE **pp, DWORD *pcb)
{
    if (m->drop_dmo) {
        void *d = m->drop_dmo;
        m->drop_dmo = NULL;
        com_rel(d);
    }
    if (pp) *pp = m->data;
    if (pcb) *pcb = m->report_len;
    return S_OK;
}
static void *g_fmb_vt[6] = {
    (void *)fmb_qi, (void *)fmb_addref, (void *)fmb_release,
    (void *)fmb_set_len, (void *)fmb_get_max, (void *)fmb_get_buf
};

typedef struct {
    void **vtbl;
    LONG refs;
    BYTE *buf;
    size_t cap;
    size_t len;
    ULONG max_chunk;
    ULONG write_calls;
} ChunkSinkStream;

static HRESULT WINAPI cs_qi(ChunkSinkStream *s, REFIID r, void **out) { (void)s; (void)r; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cs_addref(ChunkSinkStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI cs_release(ChunkSinkStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI cs_read(ChunkSinkStream *s, void *pv, ULONG cb, ULONG *r) { (void)s; (void)pv; (void)cb; if (r) *r = 0; return E_NOTIMPL; }
static HRESULT WINAPI cs_write(ChunkSinkStream *s, const void *pv, ULONG cb, ULONG *w)
{
    s->write_calls++;
    if (cb > s->max_chunk) s->max_chunk = cb;
    if (s->len + cb > s->cap) return E_OUTOFMEMORY;
    memcpy(s->buf + s->len, pv, cb);
    s->len += cb;
    if (w) *w = cb;
    return S_OK;
}
static void *g_cs_vt[5] = {
    (void *)cs_qi, (void *)cs_addref, (void *)cs_release,
    (void *)cs_read, (void *)cs_write
};

static void test_p4_com_classes(void *ro_page, void *na_page)
{
    /* 1a. DmoObj::ProcessInput SelfPin (H34-AV-01) + try_vec_grow OOM (H34-AV-04) */
    void *dmo = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CColorControlDmo_, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject_, &dmo);
    CHECK(SUCCEEDED(hr) && dmo != NULL, "CoCreate CColorControlDmo hr=%#lx", (unsigned long)hr);
    if (dmo) {
        typedef HRESULT (WINAPI *set_mt_t)(void *, DWORD, const DMO_MT_ *, DWORD);
        typedef HRESULT (WINAPI *proc_in_t)(void *, DWORD, void *, DWORD, LONGLONG, LONGLONG);
        set_mt_t pSetIn = (set_mt_t)vt_slot(dmo, 8);
        set_mt_t pSetOut = (set_mt_t)vt_slot(dmo, 9);
        proc_in_t pProcIn = (proc_in_t)vt_slot(dmo, 21);

        BYTE dummy = 0x5A;
        DMO_MT_ mt;
        memset(&mt, 0, sizeof(mt));
        mt.cbFormat = 0xFFFFFF00u; /* > PTRDIFF_MAX on i386 (E_OUTOFMEMORY); unreadable probe on x64 (E_INVALIDARG/E_OUTOFMEMORY) */
        mt.pbFormat = &dummy;
        hr = pSetIn(dmo, 0, &mt, 0);
#if !defined(__x86_64__)
        CHECK(hr == E_OUTOFMEMORY, "DmoObj::SetInputType(huge cbFormat i386) hr=%#lx", (unsigned long)hr);
#else
        CHECK(hr == E_OUTOFMEMORY || hr == E_INVALIDARG, "DmoObj::SetInputType(huge cbFormat x64) hr=%#lx", (unsigned long)hr);
#endif
        hr = pSetOut(dmo, 0, &mt, 0);
#if !defined(__x86_64__)
        CHECK(hr == E_OUTOFMEMORY, "DmoObj::SetOutputType(huge cbFormat i386) hr=%#lx", (unsigned long)hr);
#else
        CHECK(hr == E_OUTOFMEMORY || hr == E_INVALIDARG, "DmoObj::SetOutputType(huge cbFormat x64) hr=%#lx", (unsigned long)hr);
#endif

        FakeMediaBuf fmb;
        memset(&fmb, 0, sizeof(fmb));
        fmb.vtbl = g_fmb_vt;
        fmb.refs = 1;
        fmb.report_len = 0xFFFFFF00u;
        hr = pProcIn(dmo, 0, &fmb, 0, 0, 0);
#if !defined(__x86_64__)
        CHECK(hr == E_OUTOFMEMORY, "DmoObj::ProcessInput(huge cb i386) hr=%#lx", (unsigned long)hr);
#else
        CHECK(hr == E_OUTOFMEMORY || hr == E_INVALIDARG, "DmoObj::ProcessInput(huge cb x64) hr=%#lx", (unsigned long)hr);
#endif

        /* Reentrant final Release() of DMO inside IMediaBuffer::GetBufferAndLength */
        fmb.report_len = 8;
        fmb.drop_dmo = dmo;
        hr = pProcIn(dmo, 0, &fmb, 0, 100, 50);
        CHECK(hr == S_OK && fmb.drop_dmo == NULL, "DmoObj::ProcessInput(reentrant self-drop) hr=%#lx", (unsigned long)hr);
        /* dmo already released inside callback and safely destroyed when SelfPin exited */
        dmo = NULL;
    }

    /* 1b. SourcesRowset::Accessor::CreateAccessor (H35-AV-05 + H35-AV-07) */
    void *sr = NULL;
    hr = CoCreateInstance(&CLSID_MSDASQLEnumerator_, NULL, CLSCTX_INPROC_SERVER, &IID_ISourcesRowset_, &sr);
    CHECK(SUCCEEDED(hr) && sr != NULL, "CoCreate MSDASQLEnumerator hr=%#lx", (unsigned long)hr);
    if (sr) {
        typedef HRESULT (WINAPI *get_sr_t)(void *, IUnknown *, const GUID *, ULONG, void *, IUnknown **);
        IUnknown *rowset = NULL;
        hr = ((get_sr_t)vt_slot(sr, 3))(sr, NULL, &IID_IUnknown, 0, NULL, &rowset);
        CHECK(SUCCEEDED(hr) && rowset != NULL, "GetSourcesRowset hr=%#lx", (unsigned long)hr);
        if (rowset) {
            void *acc = NULL;
            hr = com_qi(rowset, &IID_IAccessor_, &acc);
            CHECK(SUCCEEDED(hr) && acc != NULL, "QI IAccessor hr=%#lx", (unsigned long)hr);
            if (acc) {
                typedef HRESULT (WINAPI *create_acc_t)(void *, DWORD, ULONG_PTR, const DBBINDING_T *, ULONG_PTR, ULONG_PTR *, DWORD *);
                typedef HRESULT (WINAPI *rel_acc_t)(void *, ULONG_PTR, DWORD *);
                create_acc_t pCreate = (create_acc_t)vt_slot(acc, 4);
                rel_acc_t pRel = (rel_acc_t)vt_slot(acc, 6);

                DBBINDING_T b;
                memset(&b, 0, sizeof(b));
                b.iOrdinal = 1;
                ULONG_PTR hacc = 0;
                DWORD st = 0xDEADBEEFu;

                /* RO ph must fail with E_INVALIDARG and not crash */
                hr = pCreate(acc, 2, 1, &b, 0, (ULONG_PTR *)ro_page, &st);
                CHECK(hr == E_INVALIDARG, "CreateAccessor(ro ph) hr=%#lx", (unsigned long)hr);

                /* RO rgStatus must fail with E_INVALIDARG and not crash */
                hr = pCreate(acc, 2, 1, &b, 0, &hacc, (DWORD *)ro_page);
                CHECK(hr == E_INVALIDARG, "CreateAccessor(ro rgStatus) hr=%#lx", (unsigned long)hr);

                /* Huge cBindings must not abort */
                hr = pCreate(acc, 2, (ULONG_PTR)0x10000000u, &b, 0, &hacc, NULL);
                CHECK(hr == E_INVALIDARG || hr == E_OUTOFMEMORY, "CreateAccessor(huge cBindings) hr=%#lx", (unsigned long)hr);

                /* Valid call succeeds and releases cleanly */
                hr = pCreate(acc, 2, 1, &b, 0, &hacc, &st);
                CHECK(hr == S_OK && hacc != 0 && st == 0, "CreateAccessor(valid) hr=%#lx h=%lu st=%lu", (unsigned long)hr, (unsigned long)hacc, (unsigned long)st);
                if (SUCCEEDED(hr) && hacc) {
                    DWORD rc = 99;
                    hr = pRel(acc, hacc, &rc);
                    CHECK(hr == S_OK && rc == 0, "ReleaseAccessor hr=%#lx rc=%lu", (unsigned long)hr, (unsigned long)rc);
                }
                com_rel(acc);
            }
            com_rel(rowset);
        }
        com_rel(sr);
    }

    /* 1c. SpDataKey::SetData OOM guard on in-memory SpDataKeyNode (H34-AV-04) */
    void *cat = NULL;
    hr = CoCreateInstance(&CLSID_SpObjectTokenCat_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpObjectTokenCat_, &cat);
    CHECK(SUCCEEDED(hr) && cat != NULL, "CoCreate SpObjectTokenCategory hr=%#lx", (unsigned long)hr);
    if (cat) {
        typedef HRESULT (WINAPI *set_id_t)(void *, const WCHAR *, BOOL);
        typedef HRESULT (WINAPI *get_dk_t)(void *, DWORD, void **);
        hr = ((set_id_t)vt_slot(cat, 15))(cat, L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\Voices", FALSE);
        CHECK(SUCCEEDED(hr), "SpObjectTokenCategory::SetId hr=%#lx", (unsigned long)hr);
        void *dk = NULL;
        hr = ((get_dk_t)vt_slot(cat, 17))(cat, 0, &dk);
        CHECK(SUCCEEDED(hr) && dk != NULL, "SpObjectTokenCategory::GetDataKey hr=%#lx", (unsigned long)hr);
        if (dk) {
            typedef HRESULT (WINAPI *set_data_t)(void *, const WCHAR *, ULONG, const BYTE *);
            typedef HRESULT (WINAPI *get_data_t)(void *, const WCHAR *, ULONG *, BYTE *);
            BYTE payload[4] = { 1, 2, 3, 4 };
            hr = ((set_data_t)vt_slot(dk, 3))(dk, L"k", 0xFFFFFF00u, payload);
            CHECK(hr == E_INVALIDARG || hr == E_OUTOFMEMORY, "SpDataKey::SetData(huge) hr=%#lx", (unsigned long)hr);
            hr = ((set_data_t)vt_slot(dk, 3))(dk, L"k", 4, payload);
            CHECK(hr == S_OK, "SpDataKey::SetData(valid) hr=%#lx", (unsigned long)hr);
            BYTE outb[4] = { 0 };
            ULONG outsz = 4;
            hr = ((get_data_t)vt_slot(dk, 4))(dk, L"k", &outsz, outb);
            CHECK(hr == S_OK && outsz == 4 && memcmp(outb, payload, 4) == 0, "SpDataKey::GetData hr=%#lx", (unsigned long)hr);
            com_rel(dk);
        }
        com_rel(cat);
    }

    /* 1d. SpStream::CopyTo chunked 64 KiB streaming + self-copy (H35-UNIFY-09) */
    void *sp = NULL;
    hr = CoCreateInstance(&CLSID_SpStream_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpStream_, &sp);
    CHECK(SUCCEEDED(hr) && sp != NULL, "CoCreate SpStream hr=%#lx", (unsigned long)hr);
    if (sp) {
        typedef HRESULT (WINAPI *read_t)(void *, void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *write_t)(void *, const void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *seek_t)(void *, LONGLONG, DWORD, ULONGLONG *);
        typedef HRESULT (WINAPI *copy_to_t)(void *, void *, ULONGLONG, ULONGLONG *, ULONGLONG *);
        typedef HRESULT (WINAPI *bind_t)(void *, const WCHAR *, DWORD, const GUID *, const void *, ULONGLONG);

        hr = ((bind_t)vt_slot(sp, 17))(sp, L"mem_h35.wav", 3, NULL, NULL, 0);
        CHECK(hr == S_OK, "SpStream::BindToFile hr=%#lx", (unsigned long)hr);

        const size_t total = 200000u; /* > 3 * 65536 chunks */
        BYTE *src_data = (BYTE *)malloc(total);
        BYTE *dst_data = (BYTE *)malloc(total);
        CHECK(src_data && dst_data, "malloc 200 KiB");
        if (src_data && dst_data) {
            for (size_t i = 0; i < total; i++) src_data[i] = (BYTE)((i * 37u + 13u) & 0xFFu);
            ULONG wr = 0;
            hr = ((write_t)vt_slot(sp, 4))(sp, src_data, (ULONG)total, &wr);
            CHECK(hr == S_OK && wr == (ULONG)total, "SpStream::Write 200K hr=%#lx wr=%lu", (unsigned long)hr, (unsigned long)wr);

            ULONGLONG np = 99;
            hr = ((seek_t)vt_slot(sp, 5))(sp, 0, 0, &np);
            CHECK(hr == S_OK && np == 0, "SpStream::Seek(0) hr=%#lx", (unsigned long)hr);

            ChunkSinkStream sink;
            memset(&sink, 0, sizeof(sink));
            sink.vtbl = g_cs_vt;
            sink.refs = 1;
            sink.buf = dst_data;
            sink.cap = total;

            ULONGLONG cr = 0, cw = 0;
            hr = ((copy_to_t)vt_slot(sp, 7))(sp, &sink, (ULONGLONG)total, &cr, &cw);
            CHECK(hr == S_OK && cr == total && cw == total, "SpStream::CopyTo 200K hr=%#lx r=%llu w=%llu",
                  (unsigned long)hr, (unsigned long long)cr, (unsigned long long)cw);
            CHECK(sink.write_calls >= 4 && sink.max_chunk <= 65536u, "SpStream::CopyTo chunked calls=%lu max=%lu",
                  (unsigned long)sink.write_calls, (unsigned long)sink.max_chunk);
            CHECK(sink.len == total && memcmp(dst_data, src_data, total) == 0, "SpStream::CopyTo data match");

            /* Self-copy via tt_copy_in_stream */
            hr = ((seek_t)vt_slot(sp, 5))(sp, 0, 0, &np);
            cr = 0; cw = 0;
            hr = ((copy_to_t)vt_slot(sp, 7))(sp, sp, 1024u, &cr, &cw);
            CHECK(hr == S_OK && cr == 1024u && cw == 1024u, "SpStream::CopyTo(self) hr=%#lx r=%llu w=%llu",
                  (unsigned long)hr, (unsigned long long)cr, (unsigned long long)cw);
            /* Verify bytes [1024..2048) match original [0..1024) */
            hr = ((seek_t)vt_slot(sp, 5))(sp, 1024, 0, &np);
            BYTE check_buf[1024];
            ULONG got = 0;
            hr = ((read_t)vt_slot(sp, 3))(sp, check_buf, 1024, &got);
            CHECK(hr == S_OK && got == 1024 && memcmp(check_buf, src_data, 1024) == 0, "SpStream::CopyTo(self) bytes match");

            /* RO out-pointers rejected cleanly */
            hr = ((copy_to_t)vt_slot(sp, 7))(sp, &sink, 16, (ULONGLONG *)ro_page, NULL);
            CHECK(hr == (HRESULT)0x80030009u /* STG_E_INVALIDPOINTER */, "SpStream::CopyTo(ro r) hr=%#lx", (unsigned long)hr);
        }
        free(src_data);
        free(dst_data);
        com_rel(sp);
    }
    (void)na_page;
}

/* =========================================================================
 * 2. wic_codecs.cpp tests (H34-AV-02 + PinCom/Info probes)
 * ========================================================================= */
static const GUID CLSID_WICImagingFactory_      = { 0xCACAF262, 0x9370, 0x4615, { 0xA1, 0x3B, 0x9F, 0x55, 0x39, 0xDA, 0x4C, 0x0A } };
static const GUID IID_IWICImagingFactory_       = { 0xEC5EC8A9, 0xC395, 0x4314, { 0x9C, 0x77, 0x54, 0xD7, 0xA9, 0x35, 0xFF, 0x70 } };
static const GUID IID_IWICPixelFormatInfo_      = { 0xE8EDA601, 0x3D48, 0x431A, { 0xAB, 0x44, 0x69, 0x05, 0x9B, 0xE8, 0x8B, 0xBE } };
static const GUID IID_IWICBitmapDecoderInfo_    = { 0xD8CD007F, 0xD08F, 0x4191, { 0x9B, 0xFC, 0x23, 0x6E, 0xA7, 0xF0, 0xE4, 0xB5 } };
static const GUID GUID_WICPixelFormat32bppBGRA_ = { 0x6FDDC324, 0x4E03, 0x4BFE, { 0xB1, 0x85, 0x3D, 0x77, 0x76, 0x8D, 0xC9, 0x0F } };
static const GUID CLSID_WICPngDecoder_          = { 0x389EA17B, 0x5078, 0x4CDE, { 0xB6, 0xEF, 0x25, 0xC1, 0x51, 0x75, 0xC7, 0x51 } };

static void test_wic_codecs(void *ro_page, void *na_page)
{
    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory_, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreate WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* CreateComponentInfo is slot 6 on IWICImagingFactory */
    typedef HRESULT (WINAPI *create_ci_t)(void *, const GUID *, void **);
    create_ci_t pCreateCI = (create_ci_t)vt_slot(fac, 6);

    /* Unwritable out pointer rejected cleanly */
    hr = pCreateCI(fac, &GUID_WICPixelFormat32bppBGRA_, (void **)ro_page);
    CHECK(hr == E_INVALIDARG, "CreateComponentInfo(ro) hr=%#lx", (unsigned long)hr);

    void *ci = NULL;
    hr = pCreateCI(fac, &GUID_WICPixelFormat32bppBGRA_, &ci);
    CHECK(SUCCEEDED(hr) && ci != NULL, "CreateComponentInfo(BGRA32) hr=%#lx", (unsigned long)hr);
    if (ci) {
        /* PinCom::qi probe checks */
        void *qout = (void *)(uintptr_t)0x1234;
        hr = com_qi(ci, &IID_IUnknown, (void **)ro_page);
        CHECK(hr == E_POINTER, "PinCom::qi(ro out) hr=%#lx", (unsigned long)hr);
        hr = com_qi(ci, (const GUID *)na_page, &qout);
        CHECK(hr == E_POINTER && qout == NULL, "PinCom::qi(na iid) hr=%#lx", (unsigned long)hr);

        void *pfi = NULL;
        hr = com_qi(ci, &IID_IWICPixelFormatInfo_, &pfi);
        CHECK(SUCCEEDED(hr) && pfi != NULL, "QI IWICPixelFormatInfo hr=%#lx", (unsigned long)hr);
        if (pfi) {
            /* IWICPixelFormatInfo vtable:
             * 0..2 IUnknown, 3..10 IWICComponentInfo,
             * 11 GetFormatGUID, 12 GetColorContext, 13 GetBitsPerPixel, 14 GetChannelCount, 15 GetChannelMask */
            typedef HRESULT (WINAPI *get_guid_t)(void *, GUID *);
            typedef HRESULT (WINAPI *get_cc_t)(void *, void **);
            typedef HRESULT (WINAPI *get_uint_t)(void *, UINT *);
            typedef HRESULT (WINAPI *get_mask_t)(void *, UINT, UINT, BYTE *, UINT *);

            /* H34-AV-02: GetColorContext RO & NOACCESS must fail cleanly with E_INVALIDARG */
            hr = ((get_cc_t)vt_slot(pfi, 12))(pfi, (void **)ro_page);
            CHECK(hr == E_INVALIDARG, "PixelFormatInfo::GetColorContext(ro) hr=%#lx", (unsigned long)hr);
            hr = ((get_cc_t)vt_slot(pfi, 12))(pfi, (void **)na_page);
            CHECK(hr == E_INVALIDARG, "PixelFormatInfo::GetColorContext(na) hr=%#lx", (unsigned long)hr);

            /* Valid GetColorContext returns sRGB EXIF color context */
            void *cc = NULL;
            hr = ((get_cc_t)vt_slot(pfi, 12))(pfi, &cc);
            CHECK(hr == S_OK && cc != NULL, "PixelFormatInfo::GetColorContext(valid) hr=%#lx", (unsigned long)hr);
            if (cc) {
                /* IWICColorContext: 3 InitFromFilename, 4 InitFromMemory, 5 InitFromExif, 6 GetType, 7 GetProfileBytes, 8 GetExifColorSpace */
                DWORD ty = 0;
                UINT cs = 0;
                hr = ((HRESULT (WINAPI *)(void *, DWORD *))vt_slot(cc, 6))(cc, &ty);
                CHECK(hr == S_OK && ty == 2u /* WICColorContextExifColorSpace */, "ColorContext::GetType hr=%#lx ty=%lu", (unsigned long)hr, (unsigned long)ty);
                hr = ((HRESULT (WINAPI *)(void *, UINT *))vt_slot(cc, 8))(cc, &cs);
                CHECK(hr == S_OK && cs == 1u, "ColorContext::GetExifColorSpace hr=%#lx cs=%u", (unsigned long)hr, cs);
                com_rel(cc);
            }

            /* Additional probed getters */
            hr = ((get_guid_t)vt_slot(pfi, 11))(pfi, (GUID *)ro_page);
            CHECK(hr == E_INVALIDARG, "PixelFormatInfo::GetFormatGUID(ro) hr=%#lx", (unsigned long)hr);
            hr = ((get_uint_t)vt_slot(pfi, 13))(pfi, (UINT *)ro_page);
            CHECK(hr == E_INVALIDARG, "PixelFormatInfo::GetBitsPerPixel(ro) hr=%#lx", (unsigned long)hr);
            UINT act = 0;
            hr = ((get_mask_t)vt_slot(pfi, 15))(pfi, 0, 4, (BYTE *)ro_page, &act);
            CHECK(hr == E_INVALIDARG, "PixelFormatInfo::GetChannelMask(ro) hr=%#lx", (unsigned long)hr);
            com_rel(pfi);
        }
        com_rel(ci);
    }

    /* DecoderInfo MatchesMimeType & GetPatterns probes */
    void *dci = NULL;
    hr = pCreateCI(fac, &CLSID_WICPngDecoder_, &dci);
    CHECK(SUCCEEDED(hr) && dci != NULL, "CreateComponentInfo(PNG decoder) hr=%#lx", (unsigned long)hr);
    if (dci) {
        void *di = NULL;
        hr = com_qi(dci, &IID_IWICBitmapDecoderInfo_, &di);
        CHECK(SUCCEEDED(hr) && di != NULL, "QI IWICBitmapDecoderInfo hr=%#lx", (unsigned long)hr);
        if (di) {
            /* IWICBitmapCodecInfo: 11 GetContainerFormat .. 22 MatchesMimeType; IWICBitmapDecoderInfo: 23 GetPatterns */
            typedef HRESULT (WINAPI *match_mime_t)(void *, const WCHAR *, BOOL *);
            typedef HRESULT (WINAPI *get_pat_t)(void *, UINT, void *, UINT *, UINT *);
            BOOL matched = FALSE;
            hr = ((match_mime_t)vt_slot(di, 22))(di, (const WCHAR *)na_page, &matched);
            CHECK(hr == E_INVALIDARG, "MatchesMimeType(na mime) hr=%#lx", (unsigned long)hr);
            hr = ((match_mime_t)vt_slot(di, 22))(di, L"image/png", (BOOL *)ro_page);
            CHECK(hr == E_INVALIDARG, "MatchesMimeType(ro out) hr=%#lx", (unsigned long)hr);
            hr = ((match_mime_t)vt_slot(di, 22))(di, L"image/png", &matched);
            CHECK(hr == S_OK && matched == TRUE, "MatchesMimeType(image/png) hr=%#lx m=%d", (unsigned long)hr, (int)matched);

            UINT cnt = 0, act = 0;
            hr = ((get_pat_t)vt_slot(di, 23))(di, 256, ro_page, &cnt, &act);
            CHECK(hr == E_INVALIDARG, "GetPatterns(ro buf) hr=%#lx", (unsigned long)hr);
            BYTE pbuf[256];
            hr = ((get_pat_t)vt_slot(di, 23))(di, sizeof(pbuf), pbuf, &cnt, &act);
            CHECK(hr == S_OK && cnt >= 1 && act > 0, "GetPatterns(valid) hr=%#lx cnt=%u act=%u", (unsigned long)hr, cnt, act);
            com_rel(di);
        }
        com_rel(dci);
    }
    com_rel(fac);
}

/* =========================================================================
 * 3. mfsinks.cpp tests (H35-AV-01: Grabber supports/SEH/SelfPin/~Grabber)
 * ========================================================================= */
static const GUID IID_IMFMediaSink_        = { 0x6EF2A660, 0x47C0, 0x4666, { 0xB1, 0x3D, 0xCB, 0xB7, 0x17, 0xF2, 0xFA, 0x2C } };
static const GUID MF_MT_MAJOR_TYPE_        = { 0x48EBA18E, 0xF8C9, 0x4687, { 0xBF, 0x11, 0x0A, 0x74, 0xC9, 0xF9, 0x6A, 0x8F } };
static const GUID MFMediaType_Audio_       = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID TEST_ATTR_UNK_KEY_       = { 0x14403501, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };

typedef struct {
    void **vtbl;
    LONG refs;
} TrackUnk;

static HRESULT WINAPI tu_qi(TrackUnk *u, REFIID r, void **out)
{
    if (memcmp(r, &IID_IUnknown, sizeof(GUID)) == 0) { InterlockedIncrement(&u->refs); *out = u; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(TrackUnk *u) { return (ULONG)InterlockedIncrement(&u->refs); }
static ULONG WINAPI tu_release(TrackUnk *u) { return (ULONG)InterlockedDecrement(&u->refs); }
static void *g_tu_vt[3] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release };

typedef struct {
    void **vtbl;
    LONG refs;
} DummyGrabberCb;

static HRESULT WINAPI dcb_qi(DummyGrabberCb *c, REFIID r, void **out)
{
    if (memcmp(r, &IID_IUnknown, sizeof(GUID)) == 0) { InterlockedIncrement(&c->refs); *out = c; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dcb_addref(DummyGrabberCb *c) { return (ULONG)InterlockedIncrement(&c->refs); }
static ULONG WINAPI dcb_release(DummyGrabberCb *c) { return (ULONG)InterlockedDecrement(&c->refs); }
static HRESULT WINAPI dcb_ok0(DummyGrabberCb *c) { (void)c; return S_OK; }
static HRESULT WINAPI dcb_ok1(DummyGrabberCb *c, void *a) { (void)c; (void)a; return S_OK; }
static HRESULT WINAPI dcb_ok2(DummyGrabberCb *c, LONGLONG a, LONGLONG b) { (void)c; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dcb_rate(DummyGrabberCb *c, LONGLONG a, float b) { (void)c; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dcb_sample(DummyGrabberCb *c, GUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *p, DWORD n)
{ (void)c; (void)m; (void)f; (void)t; (void)d; (void)p; (void)n; return S_OK; }
static void *g_dcb_vt[11] = {
    (void *)dcb_qi, (void *)dcb_addref, (void *)dcb_release,
    (void *)dcb_ok2, (void *)dcb_ok1, (void *)dcb_ok1, (void *)dcb_ok2, (void *)dcb_rate,
    (void *)dcb_ok1, (void *)dcb_sample, (void *)dcb_ok0
};

typedef struct {
    void **vtbl;
    LONG refs;
    int mode; /* 0 = normal false, 1 = raise SEH, 2 = drop sink/stream/handler */
    void *drop1;
    void *drop2;
    void *drop3;
} HostileMediaType;

static HRESULT WINAPI hmt_qi(HostileMediaType *m, REFIID r, void **out) { (void)m; (void)r; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI hmt_addref(HostileMediaType *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI hmt_release(HostileMediaType *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI hmt_stub(HostileMediaType *m) { (void)m; return E_NOTIMPL; }
static HRESULT WINAPI hmt_compare_item(HostileMediaType *m, const GUID *key, const PROPVARIANT *val, BOOL *res)
{
    (void)key; (void)val;
    if (m->mode == 1) {
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    if (m->mode == 2) {
        void *d1 = m->drop1, *d2 = m->drop2, *d3 = m->drop3;
        m->drop1 = m->drop2 = m->drop3 = NULL;
        if (d1) com_rel(d1);
        if (d2) com_rel(d2);
        if (d3) com_rel(d3);
    }
    if (res) *res = FALSE;
    return S_OK;
}
static HRESULT WINAPI hmt_get_guid(HostileMediaType *m, const GUID *key, GUID *val)
{
    (void)m; (void)key;
    if (val) *val = MFMediaType_Audio_;
    return S_OK;
}
static HRESULT WINAPI hmt_get_count(HostileMediaType *m, UINT *cnt) { (void)m; if (cnt) *cnt = 0; return S_OK; }

static void *g_hmt_vt[38];

struct seh_is_sup_arg {
    void *th;
    void *mt;
    HRESULT hr;
};
static void call_is_supported(void *p)
{
    struct seh_is_sup_arg *a = (struct seh_is_sup_arg *)p;
    typedef HRESULT (WINAPI *is_sup_t)(void *, void *, void **);
    a->hr = ((is_sup_t)vt_slot(a->th, 3))(a->th, a->mt, NULL);
}

static void test_mfsinks_grabber(void *ro_page, void *na_page)
{
    HMODULE hmfplat = LoadLibraryW(L"mfplat.dll");
    HMODULE hmf = LoadLibraryW(L"mf.dll");
    CHECK(hmfplat != NULL && hmf != NULL, "LoadLibrary mfplat/mf");
    if (!hmfplat || !hmf) return;

    typedef HRESULT (WINAPI *fn_startup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_shutdown)(void);
    typedef HRESULT (WINAPI *fn_create_mt)(void **);
    typedef HRESULT (WINAPI *fn_create_grab)(void *, void *, void **);

    fn_startup pStartup = (fn_startup)GetProcAddress(hmfplat, "MFStartup");
    fn_shutdown pShutdown = (fn_shutdown)GetProcAddress(hmfplat, "MFShutdown");
    fn_create_mt pCreateMT = (fn_create_mt)GetProcAddress(hmfplat, "MFCreateMediaType");
    fn_create_grab pCreateGrab = (fn_create_grab)GetProcAddress(hmf, "MFCreateSampleGrabberSinkActivate");
    CHECK(pStartup && pShutdown && pCreateMT && pCreateGrab, "MF procs resolved");
    if (!pStartup || !pShutdown || !pCreateMT || !pCreateGrab) return;

    HRESULT hr = pStartup(0x00020070u, 0);
    CHECK(SUCCEEDED(hr), "MFStartup hr=%#lx", (unsigned long)hr);

    for (int i = 0; i < 38; i++) g_hmt_vt[i] = (void *)hmt_stub;
    g_hmt_vt[0] = (void *)hmt_qi;
    g_hmt_vt[1] = (void *)hmt_addref;
    g_hmt_vt[2] = (void *)hmt_release;
    g_hmt_vt[5] = (void *)hmt_compare_item; /* IMFAttributes::CompareItem = slot 5 */
    g_hmt_vt[10] = (void *)hmt_get_guid;    /* IMFAttributes::GetGUID = slot 10 */
    g_hmt_vt[30] = (void *)hmt_get_count;   /* IMFAttributes::GetCount = slot 30 */

    /* 3a. SEH unwind during Grabber::supports(t->CompareItem): VT_UNKNOWN refcount conserved */
    void *mt = NULL;
    hr = pCreateMT(&mt);
    CHECK(SUCCEEDED(hr) && mt != NULL, "MFCreateMediaType hr=%#lx", (unsigned long)hr);
    if (mt) {
        /* IMFAttributes: SetGUID = slot 24, SetUnknown = slot 27 */
        typedef HRESULT (WINAPI *set_guid_t)(void *, const GUID *, const GUID *);
        typedef HRESULT (WINAPI *set_unk_t)(void *, const GUID *, void *);
        hr = ((set_guid_t)vt_slot(mt, 24))(mt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_);
        CHECK(SUCCEEDED(hr), "SetGUID(MAJOR_TYPE) hr=%#lx", (unsigned long)hr);

        TrackUnk unk = { g_tu_vt, 1 };
        hr = ((set_unk_t)vt_slot(mt, 27))(mt, &TEST_ATTR_UNK_KEY_, &unk);
        CHECK(SUCCEEDED(hr) && unk.refs == 2, "SetUnknown hr=%#lx refs=%ld", (unsigned long)hr, (long)unk.refs);

        DummyGrabberCb cb = { g_dcb_vt, 1 };
        void *act = NULL;
        hr = pCreateGrab(mt, &cb, &act);
        CHECK(SUCCEEDED(hr) && act != NULL, "MFCreateSampleGrabberSinkActivate hr=%#lx", (unsigned long)hr);
        if (act) {
            /* IMFActivate::ActivateObject = slot 33 */
            typedef HRESULT (WINAPI *act_obj_t)(void *, const GUID *, void **);
            void *sink = NULL;
            hr = ((act_obj_t)vt_slot(act, 33))(act, &IID_IMFMediaSink_, &sink);
            CHECK(SUCCEEDED(hr) && sink != NULL, "ActivateObject(IMFMediaSink) hr=%#lx", (unsigned long)hr);
            if (sink) {
                /* IMFMediaSink: 3 GetChars, 4 AddStream, 5 RemoveStream, 6 GetStreamCount, 7 GetStreamSinkByIndex */
                typedef HRESULT (WINAPI *get_ss_t)(void *, DWORD, void **);
                typedef HRESULT (WINAPI *get_th_t)(void *, void **);
                void *ss = NULL;
                hr = ((get_ss_t)vt_slot(sink, 7))(sink, 0, &ss);
                CHECK(SUCCEEDED(hr) && ss != NULL, "GetStreamSinkByIndex hr=%#lx", (unsigned long)hr);
                if (ss) {
                    /* IMFStreamSink: 7 GetMediaSink, 8 GetIdentifier, 9 GetMediaTypeHandler */
                    void *th = NULL;
                    hr = ((get_th_t)vt_slot(ss, 9))(ss, &th);
                    CHECK(SUCCEEDED(hr) && th != NULL, "GetMediaTypeHandler hr=%#lx", (unsigned long)hr);
                    if (th) {
                        /* Test 3a: SEH unwind in CompareItem must clear pv & release VT_UNKNOWN */
                        HostileMediaType hmt;
                        memset(&hmt, 0, sizeof(hmt));
                        hmt.vtbl = g_hmt_vt;
                        hmt.refs = 1;
                        hmt.mode = 1;
                        LONG refs_before = unk.refs;
                        struct seh_is_sup_arg arg = { th, &hmt, S_OK };
                        struct seh_node sn = { 0, 0 };
                        int caught = seh_call(call_is_supported, &arg, &sn);
                        CHECK(caught == 1 && sn.code == TEST_EXC_CODE, "Grabber::supports SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
                        CHECK(unk.refs == refs_before, "Grabber::supports SEH VT_UNKNOWN ref conserved (%ld == %ld)", (long)unk.refs, (long)refs_before);

                        /* Test 3b: RO closest out-pointer returns E_POINTER */
                        typedef HRESULT (WINAPI *is_sup_t)(void *, void *, void **);
                        hmt.mode = 0;
                        hr = ((is_sup_t)vt_slot(th, 3))(th, &hmt, (void **)ro_page);
                        CHECK(hr == E_POINTER, "IsMediaTypeSupported(ro closest) hr=%#lx", (unsigned long)hr);

                        /* Test 3c: Reentrant final Release of th+ss+sink inside CompareItem (Sink SelfPin) */
                        /* Shutdown activate so activate doesn't hold an extra ref to sink */
                        ((HRESULT (WINAPI *)(void *))vt_slot(act, 34))(act); /* ShutdownObject */
                        hmt.mode = 2;
                        hmt.drop1 = th;
                        hmt.drop2 = ss;
                        hmt.drop3 = sink;
                        hr = ((is_sup_t)vt_slot(th, 3))(th, &hmt, NULL);
                        CHECK(hr == (HRESULT)0xC00D36B4u /* MF_E_INVALIDMEDIATYPE */ && hmt.drop1 == NULL,
                              "IsMediaTypeSupported(reentrant self-drop) hr=%#lx", (unsigned long)hr);
                        th = ss = sink = NULL;
                    }
                    if (ss) com_rel(ss);
                }
                if (sink) com_rel(sink);
            }
            com_rel(act);
        }
        com_rel(mt);
        CHECK(unk.refs == 1, "TrackUnk final refs=%ld (expected 1)", (long)unk.refs);
    }

    /* 3d. Corrupt guest type_ vtable before Grabber::supports & ~Grabber (tt_probe_com_iface / com_release_safe) */
    {
        HostileMediaType gtype;
        memset(&gtype, 0, sizeof(gtype));
        gtype.vtbl = g_hmt_vt;
        gtype.refs = 1;
        DummyGrabberCb cb = { g_dcb_vt, 1 };
        void *act = NULL;
        hr = pCreateGrab(&gtype, &cb, &act);
        CHECK(SUCCEEDED(hr) && act != NULL, "MFCreateSampleGrabberSinkActivate(guest type) hr=%#lx", (unsigned long)hr);
        if (act) {
            typedef HRESULT (WINAPI *act_obj_t)(void *, const GUID *, void **);
            typedef HRESULT (WINAPI *get_ss_t)(void *, DWORD, void **);
            typedef HRESULT (WINAPI *get_th_t)(void *, void **);
            typedef HRESULT (WINAPI *is_sup_t)(void *, void *, void **);
            void *sink = NULL;
            hr = ((act_obj_t)vt_slot(act, 33))(act, &IID_IMFMediaSink_, &sink);
            CHECK(SUCCEEDED(hr) && sink != NULL, "ActivateObject(guest type) hr=%#lx", (unsigned long)hr);
            if (sink) {
                void *ss = NULL, *th = NULL;
                hr = ((get_ss_t)vt_slot(sink, 7))(sink, 0, &ss);
                if (SUCCEEDED(hr) && ss) hr = ((get_th_t)vt_slot(ss, 9))(ss, &th);
                CHECK(th != NULL, "GetMediaTypeHandler(guest type)");

                /* Corrupt gtype's vtable to NOACCESS page before supports() and ~Grabber() */
                gtype.vtbl = (void **)na_page;
                if (th) {
                    HostileMediaType probe_mt;
                    memset(&probe_mt, 0, sizeof(probe_mt));
                    probe_mt.vtbl = g_hmt_vt;
                    probe_mt.refs = 1;
                    hr = ((is_sup_t)vt_slot(th, 3))(th, &probe_mt, NULL);
                    CHECK(hr == (HRESULT)0xC00D36B4u /* MF_E_INVALIDMEDIATYPE */,
                          "Grabber::supports(corrupt type_ vtbl) hr=%#lx", (unsigned long)hr);
                    com_rel(th);
                }
                if (ss) com_rel(ss);
                ((HRESULT (WINAPI *)(void *))vt_slot(act, 34))(act); /* ShutdownObject */
                com_rel(sink); /* triggers ~Grabber() with corrupt type_->vtbl */
            }
            com_rel(act);
            CHECK(1, "Grabber::~Grabber survived corrupt guest type_ vtable");
        }
    }

    pShutdown();
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");
    if (ro_page && na_page) {
        test_p4_com_classes(ro_page, na_page);
        test_wic_codecs(ro_page, na_page);
        test_mfsinks_grabber(ro_page, na_page);
        VirtualFree(ro_page, 0, MEM_RELEASE);
        VirtualFree(na_page, 0, MEM_RELEASE);
    }

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H35_P0_P4COM_MFS_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H35_P0_P4COM_MFS_1440 OK (%d checks)\n", g_checks);
    return 0;
}

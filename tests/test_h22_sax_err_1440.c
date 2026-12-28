/*
 * Bug Hunt 22 SAX + ErrorRecords + ADO sibling regression test (test_h22_sax_err_1440), dual-arch:
 *   1. src/p2_web_script_classes.cpp:
 *      - SAXXMLReader (MSXML6 + MSXML3): SEH unwind in endElement, endPrefixMapping, characters
 *        (plain, \r\n & standalone \r normalized chunks, CDATA, entity-split), processingInstruction,
 *        ISAXLexicalHandler::comment (normalized, \r-chunked, non-normalized), and putProperty QI;
 *        normal end-to-end parse balances callbacks & delivers exact text/PI/comment.
 *      - MXXMLWriter60: SEH unwind in IStream::Write during flush_internal/on_start_elem/on_chars
 *        and in ISAXAttributes::getValue during on_start_elem; normal write works cleanly.
 *   2. src/p4_com_classes.cpp:
 *      - IErrorRecords::GetErrorParameters: O(1) refcounted RecParams (no vector copy under mu_),
 *        SEH unwind in VariantCopy (VT_UNKNOWN AddRef) cleans up prior copied VARIANTs + RecParams +
 *        CoTaskMem buffers with zero ref leaks, SelfPin keeps object alive if AddRef releases last ref,
 *        plus concurrent GetErrorParameters + normal round-trip + DB_E_BADRECORDNUM.
 *      - ADORecordset::GetRows: SEH unwind in VariantCopy/SafeArrayPutElement (VT_UNKNOWN AddRef)
 *        releases prior cell copies & snapshot refs with zero leaks.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <msxml2.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0002211u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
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
static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

#define VT(obj) (*(void ***)(obj))
typedef ULONG (WINAPI *rel_t)(void *);
static ULONG com_release(void *o) { return ((rel_t)VT(o)[2])(o); }

/* ================================================================== 1. SAX Reader callbacks */
static const GUID MY_CLSID_SAXXMLReader60 = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID MY_CLSID_SAXXMLReader30 = { 0x3124C396, 0xFB13, 0x4836, { 0xA6,0xAD,0x13,0x17,0xF1,0x71,0x36,0x88 } };
static const GUID MY_IID_ISAXXMLReader    = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };
static const GUID MY_IID_ISAXLexical      = { 0x7F85D5F5, 0x47A8, 0x4497, { 0xBD,0xA5,0x84,0xBA,0x04,0x81,0x9E,0xA6 } };

enum {
    RAISE_NONE = 0,
    RAISE_EE = 1,
    RAISE_EPM = 2,
    RAISE_CHARS = 3,
    RAISE_PI = 4,
    RAISE_COMMENT = 5,
    RAISE_LEX_QI = 6,
};

typedef struct {
    void **vt;
    LONG refs;
    int mode;
    int spm, epm, se, ee, chars, pi;
    WCHAR text_acc[256];
    int text_len;
    WCHAR pi_tgt[64], pi_dat[64];
} SaxCh;

static HRESULT WINAPI ch_qi(SaxCh *h, REFIID r, void **o) { (void)r; InterlockedIncrement(&h->refs); *o = h; return S_OK; }
static ULONG WINAPI ch_addref(SaxCh *h) { return InterlockedIncrement(&h->refs); }
static ULONG WINAPI ch_release(SaxCh *h) { return InterlockedDecrement(&h->refs); }
static HRESULT WINAPI ch_locator(SaxCh *h, void *l) { (void)h; (void)l; return S_OK; }
static HRESULT WINAPI ch_void(SaxCh *h) { (void)h; return S_OK; }
static HRESULT WINAPI ch_spm(SaxCh *h, const WCHAR *p, int pl, const WCHAR *u, int ul)
{ (void)p; (void)pl; (void)u; (void)ul; h->spm++; return S_OK; }
static HRESULT WINAPI ch_epm(SaxCh *h, const WCHAR *p, int pl)
{ (void)p; (void)pl; if (h->mode == RAISE_EPM) raise_it(); h->epm++; return S_OK; }
static HRESULT WINAPI ch_se(SaxCh *h, const WCHAR *u, int ul, const WCHAR *l, int ll, const WCHAR *q, int ql, void *a)
{ (void)u; (void)ul; (void)l; (void)ll; (void)q; (void)ql; (void)a; h->se++; return S_OK; }
static HRESULT WINAPI ch_ee(SaxCh *h, const WCHAR *u, int ul, const WCHAR *l, int ll, const WCHAR *q, int ql)
{ (void)u; (void)ul; (void)l; (void)ll; (void)q; (void)ql; if (h->mode == RAISE_EE) raise_it(); h->ee++; return S_OK; }
static HRESULT WINAPI ch_chars(SaxCh *h, const WCHAR *c, int n)
{
    if (h->mode == RAISE_CHARS) raise_it();
    h->chars++;
    if (c && n > 0 && h->text_len + n < (int)(sizeof(h->text_acc) / sizeof(WCHAR)) - 1) {
        memcpy(h->text_acc + h->text_len, c, (size_t)n * sizeof(WCHAR));
        h->text_len += n;
        h->text_acc[h->text_len] = 0;
    }
    return S_OK;
}
static HRESULT WINAPI ch_pi(SaxCh *h, const WCHAR *t, int tl, const WCHAR *d, int dl)
{
    if (h->mode == RAISE_PI) raise_it();
    h->pi++;
    if (t && tl > 0 && tl < 63) { memcpy(h->pi_tgt, t, (size_t)tl * sizeof(WCHAR)); h->pi_tgt[tl] = 0; }
    if (d && dl > 0 && dl < 63) { memcpy(h->pi_dat, d, (size_t)dl * sizeof(WCHAR)); h->pi_dat[dl] = 0; }
    return S_OK;
}
static void *g_ch_vt[14] = {
    (void *)ch_qi, (void *)ch_addref, (void *)ch_release, (void *)ch_locator, (void *)ch_void, (void *)ch_void,
    (void *)ch_spm, (void *)ch_epm, (void *)ch_se, (void *)ch_ee, (void *)ch_chars, (void *)ch_chars, (void *)ch_pi,
    (void *)ch_chars,
};

typedef struct {
    void **vt;
    LONG refs;
    int mode;
    int comments;
    WCHAR acc[256];
    int len;
} SaxLex;

static HRESULT WINAPI lex_qi(SaxLex *l, REFIID r, void **o)
{
    if (l->mode == RAISE_LEX_QI) raise_it();
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &MY_IID_ISAXLexical)) {
        InterlockedIncrement(&l->refs);
        *o = l;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI lex_addref(SaxLex *l) { return InterlockedIncrement(&l->refs); }
static ULONG WINAPI lex_release(SaxLex *l) { return InterlockedDecrement(&l->refs); }
static HRESULT WINAPI lex_dtd(SaxLex *l, const WCHAR *a, int al, const WCHAR *b, int bl, const WCHAR *c, int cl)
{ (void)l; (void)a; (void)al; (void)b; (void)bl; (void)c; (void)cl; return S_OK; }
static HRESULT WINAPI lex_void(SaxLex *l) { (void)l; return S_OK; }
static HRESULT WINAPI lex_ent(SaxLex *l, const WCHAR *a, int al) { (void)l; (void)a; (void)al; return S_OK; }
static HRESULT WINAPI lex_comment(SaxLex *l, const WCHAR *c, int n)
{
    if (l->mode == RAISE_COMMENT) raise_it();
    l->comments++;
    if (c && n > 0 && l->len + n < (int)(sizeof(l->acc) / sizeof(WCHAR)) - 1) {
        memcpy(l->acc + l->len, c, (size_t)n * sizeof(WCHAR));
        l->len += n;
        l->acc[l->len] = 0;
    }
    return S_OK;
}
static void *g_lex_vt[10] = {
    (void *)lex_qi, (void *)lex_addref, (void *)lex_release,
    (void *)lex_dtd, (void *)lex_void, (void *)lex_ent, (void *)lex_ent,
    (void *)lex_void, (void *)lex_void, (void *)lex_comment,
};

struct parse_ctx { ISAXXMLReader *r; VARIANT v; };
static void parse_call(void *p) { struct parse_ctx *c = p; ISAXXMLReader_parse(c->r, c->v); }
struct putprop_ctx { ISAXXMLReader *r; const WCHAR *prop; VARIANT v; };
static void putprop_call(void *p) { struct putprop_ctx *c = p; ISAXXMLReader_putProperty(c->r, c->prop, c->v); }

static void test_sax_reader_version(const GUID *clsid, int is_v6, const char *tag)
{
    ISAXXMLReader *r = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISAXXMLReader, (void **)&r);
    CHECK(hr == S_OK && r, "%s: CoCreateInstance hr=0x%08lx", tag, (unsigned long)hr);
    if (!r) return;

    SaxCh h;
    memset(&h, 0, sizeof h);
    h.vt = g_ch_vt;
    h.refs = 1;
    SaxLex lx;
    memset(&lx, 0, sizeof lx);
    lx.vt = g_lex_vt;
    lx.refs = 1;

    CHECK(ISAXXMLReader_putContentHandler(r, (ISAXContentHandler *)&h) == S_OK, "%s: putContentHandler", tag);

    /* putProperty QI unwind */
    lx.mode = RAISE_LEX_QI;
    struct putprop_ctx pc;
    pc.r = r;
    pc.prop = L"http://xml.org/sax/properties/lexical-handler";
    VariantInit(&pc.v);
    pc.v.vt = VT_UNKNOWN;
    pc.v.punkVal = (IUnknown *)&lx;
    CHECK(unwinds(putprop_call, &pc), "%s: putProperty QI unwind not caught", tag);
    CHECK(lx.refs == 1, "%s: putProperty QI unwind leaked lex ref (%ld)", tag, (long)lx.refs);

    lx.mode = RAISE_NONE;
    hr = ISAXXMLReader_putProperty(r, pc.prop, pc.v);
    CHECK(hr == S_OK, "%s: putProperty(lexical-handler) hr=0x%08lx", tag, (unsigned long)hr);

    LONG ch_base = h.refs, lx_base = lx.refs;

    /* XML exercising prefixes (endElement + endPrefixMapping), CRLF + standalone CR text, entity split, CDATA, PI, and CRLF comment */
    static const WCHAR kXml[] =
        L"<r xmlns:p='urn:p' xmlns:q='urn:q'>"
        L"<?my-pi payload-long-string-0123456789?>"
        L"<!--comment-line1\r\ncomment-line2\rcomment-line3-->"
        L"<p:c>plain-chunk-0123456789&amp;line1\r\nline2\rline3<![CDATA[cd-text\r\nmore]]></p:c>"
        L"</r>";

    struct parse_ctx c;
    VariantInit(&c.v);
    c.r = r;
    c.v.vt = VT_BSTR;
    c.v.bstrVal = SysAllocString(kXml);

    /* Unwind inside each callback: endElement, endPrefixMapping, characters, processingInstruction, comment */
    int modes[] = { RAISE_EE, RAISE_EPM, RAISE_CHARS, RAISE_PI, RAISE_COMMENT };
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        h.mode = (modes[i] == RAISE_COMMENT) ? RAISE_NONE : modes[i];
        lx.mode = (modes[i] == RAISE_COMMENT) ? RAISE_COMMENT : RAISE_NONE;
        CHECK(unwinds(parse_call, &c), "%s: mode %d unwind not caught", tag, modes[i]);
        CHECK(h.refs == ch_base && lx.refs == lx_base,
              "%s: mode %d refs leaked (ch=%ld/%ld lx=%ld/%ld)", tag, modes[i],
              (long)h.refs, (long)ch_base, (long)lx.refs, (long)lx_base);
    }

    /* MSXML3: also exercise normalize-line-breaks = false (non-normalized comment + chars) */
    if (!is_v6) {
        CHECK(ISAXXMLReader_putFeature(r, L"normalize-line-breaks", VARIANT_FALSE) == S_OK, "%s: putFeature norm-lb", tag);
        h.mode = RAISE_NONE;
        lx.mode = RAISE_COMMENT;
        CHECK(unwinds(parse_call, &c), "%s: non-norm comment unwind not caught", tag);
        CHECK(h.refs == ch_base && lx.refs == lx_base, "%s: non-norm comment refs leaked", tag);
        h.mode = RAISE_CHARS;
        lx.mode = RAISE_NONE;
        CHECK(unwinds(parse_call, &c), "%s: non-norm chars unwind not caught", tag);
        CHECK(ISAXXMLReader_putFeature(r, L"normalize-line-breaks", VARIANT_TRUE) == S_OK, "%s: restore norm-lb", tag);
    }

    /* Normal end-to-end parse after unwinds: balanced elements/prefixes, intact text/PI/comment */
    h.mode = RAISE_NONE;
    lx.mode = RAISE_NONE;
    h.spm = h.epm = h.se = h.ee = h.chars = h.pi = h.text_len = 0;
    h.text_acc[0] = h.pi_tgt[0] = h.pi_dat[0] = 0;
    lx.comments = lx.len = 0;
    lx.acc[0] = 0;
    hr = ISAXXMLReader_parse(r, c.v);
    CHECK(hr == S_OK && h.spm == 2 && h.epm == 2 && h.se == 2 && h.ee == 2 && h.pi == 1 && lx.comments >= 1,
          "%s: normal parse hr=0x%08lx spm=%d epm=%d se=%d ee=%d pi=%d cmt=%d",
          tag, (unsigned long)hr, h.spm, h.epm, h.se, h.ee, h.pi, lx.comments);
    CHECK(wcscmp(h.pi_tgt, L"my-pi") == 0 && wcscmp(h.pi_dat, L"payload-long-string-0123456789") == 0,
          "%s: PI tgt='%ls' dat='%ls'", tag, h.pi_tgt, h.pi_dat);
    CHECK(wcscmp(h.text_acc, L"plain-chunk-0123456789&line1\nline2\nline3cd-text\nmore") == 0,
          "%s: chars='%ls'", tag, h.text_acc);
    CHECK(wcscmp(lx.acc, L"comment-line1\ncomment-line2\ncomment-line3") == 0,
          "%s: comment='%ls'", tag, lx.acc);
    CHECK(h.refs == ch_base && lx.refs == lx_base, "%s: post-parse refs mismatch", tag);

    SysFreeString(c.v.bstrVal);
    ISAXXMLReader_Release(r);
    CHECK(h.refs == 1 && lx.refs == 1, "%s: reader release left refs ch=%ld lx=%ld", tag, (long)h.refs, (long)lx.refs);
}

/* ================================================================== 2. MXXMLWriter */
static const GUID MY_CLSID_MXXMLWriter60 = { 0x88D96A0F, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID MY_IID_IMXWriter       = { 0x4D7FF4BA, 0x1565, 0x4EA8, { 0x94,0xE1,0x6E,0x72,0x4A,0x46,0xF9,0x8D } };
static const GUID MY_IID_ISAXContent     = { 0x1545CDFA, 0x9E4E, 0x4497, { 0xA8,0xA4,0x2B,0xF7,0xD0,0x11,0x2C,0x44 } };

typedef struct { void **vt; LONG refs; int raise_write; ULONG written; } FakeStm;
static HRESULT WINAPI fstm_qi(FakeStm *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ISequentialStream) || IsEqualGUID(r, &IID_IStream)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fstm_addref(FakeStm *s) { return InterlockedIncrement(&s->refs); }
static ULONG WINAPI fstm_release(FakeStm *s) { return InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fstm_read(FakeStm *s, void *b, ULONG n, ULONG *g) { (void)s; (void)b; (void)n; if (g) *g = 0; return S_FALSE; }
static HRESULT WINAPI fstm_write(FakeStm *s, const void *b, ULONG n, ULONG *w)
{
    (void)b;
    if (s->raise_write) raise_it();
    s->written += n;
    if (w) *w = n;
    return S_OK;
}
static void *g_fstm_vt[14] = { (void *)fstm_qi, (void *)fstm_addref, (void *)fstm_release, (void *)fstm_read, (void *)fstm_write };

typedef struct { void **vt; LONG refs; int raise_val; } FakeAttrs;
static HRESULT WINAPI fa_qi(FakeAttrs *a, REFIID r, void **o) { (void)r; InterlockedIncrement(&a->refs); *o = a; return S_OK; }
static ULONG WINAPI fa_addref(FakeAttrs *a) { return InterlockedIncrement(&a->refs); }
static ULONG WINAPI fa_release(FakeAttrs *a) { return InterlockedDecrement(&a->refs); }
static HRESULT WINAPI fa_len(FakeAttrs *a, int *n) { (void)a; *n = 2; return S_OK; }
static HRESULT WINAPI fa_qname(FakeAttrs *a, int i, const WCHAR **q, int *ql)
{ (void)a; *q = (i == 0) ? L"k1" : L"k2"; *ql = 2; return S_OK; }
static HRESULT WINAPI fa_val(FakeAttrs *a, int i, const WCHAR **v, int *vl)
{ if (i == 1 && a->raise_val) raise_it(); *v = L"value-0123456789-abcdef"; *vl = 23; return S_OK; }
static HRESULT WINAPI fa_notimpl(void) { return E_NOTIMPL; }
static void *g_fa_vt[15];

struct wr_chars_ctx { ISAXContentHandler *ch; const WCHAR *s; int n; };
static void wr_chars_call(void *p) { struct wr_chars_ctx *c = p; ISAXContentHandler_characters(c->ch, c->s, c->n); }
struct wr_se_ctx { ISAXContentHandler *ch; ISAXAttributes *att; };
static void wr_se_call(void *p) { struct wr_se_ctx *c = p; ISAXContentHandler_startElement(c->ch, L"", 0, L"e", 1, L"e", 1, c->att); }

static void test_mx_writer(void)
{
    for (int i = 0; i < 15; i++) g_fa_vt[i] = (void *)fa_notimpl;
    g_fa_vt[0] = (void *)fa_qi; g_fa_vt[1] = (void *)fa_addref; g_fa_vt[2] = (void *)fa_release;
    g_fa_vt[3] = (void *)fa_len; g_fa_vt[6] = (void *)fa_qname; g_fa_vt[13] = (void *)fa_val;

    IMXWriter *w = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IMXWriter, (void **)&w);
    CHECK(hr == S_OK && w, "CoCreateInstance(MXXMLWriter60) hr=0x%08lx", (unsigned long)hr);
    if (!w) return;
    ISAXContentHandler *ch = NULL;
    hr = IMXWriter_QueryInterface(w, &MY_IID_ISAXContent, (void **)&ch);
    CHECK(hr == S_OK && ch, "QI ISAXContentHandler on MXXMLWriter60");
    if (!ch) { IMXWriter_Release(w); return; }

    FakeStm stm = { g_fstm_vt, 1, 0, 0 };
    VARIANT outv;
    VariantInit(&outv);
    outv.vt = VT_UNKNOWN;
    outv.punkVal = (IUnknown *)&stm;
    CHECK(IMXWriter_put_output(w, outv) == S_OK, "put_output(stream)");
    LONG stm_base = stm.refs;

    /* startElement unwind inside pAttr->getValue */
    FakeAttrs fa = { g_fa_vt, 1, 1 };
    struct wr_se_ctx sc = { ch, (ISAXAttributes *)&fa };
    CHECK(unwinds(wr_se_call, &sc), "MXWriter startElement attr unwind not caught");
    CHECK(fa.refs == 1 && stm.refs == stm_base, "MXWriter startElement attr unwind refs fa=%ld stm=%ld/%ld",
          (long)fa.refs, (long)stm.refs, (long)stm_base);

    /* Large characters() (>1024) triggers flush_internal -> IStream::Write unwind */
    static WCHAR big[1400];
    for (int i = 0; i < 1300; i++) big[i] = L'x';
    big[1300] = 0;
    stm.raise_write = 1;
    struct wr_chars_ctx cc = { ch, big, 1300 };
    CHECK(unwinds(wr_chars_call, &cc), "MXWriter characters flush Write unwind not caught");
    CHECK(stm.refs == stm_base, "MXWriter flush unwind leaked stream ref (%ld/%ld)", (long)stm.refs, (long)stm_base);

    /* Normal write after unwinds succeeds */
    stm.raise_write = 0;
    stm.written = 0;
    fa.raise_val = 0;
    CHECK(ISAXContentHandler_startDocument(ch) == S_OK, "MXWriter startDocument");
    CHECK(ISAXContentHandler_startElement(ch, L"", 0, L"root", 4, L"root", 4, (ISAXAttributes *)&fa) == S_OK, "MXWriter startElement");
    CHECK(ISAXContentHandler_characters(ch, L"ok", 2) == S_OK, "MXWriter characters");
    CHECK(ISAXContentHandler_endElement(ch, L"", 0, L"root", 4, L"root", 4) == S_OK, "MXWriter endElement");
    CHECK(ISAXContentHandler_endDocument(ch) == S_OK, "MXWriter endDocument");
    CHECK(stm.written > 0, "MXWriter wrote %lu bytes", (unsigned long)stm.written);

    ISAXContentHandler_Release(ch);
    IMXWriter_Release(w);
    CHECK(stm.refs == 1, "MXWriter release leaked stream ref (%ld)", (long)stm.refs);
}

/* ================================================================== 3. IErrorRecords::GetErrorParameters */
static const GUID MY_CLSID_OLEDB_EXTERR = { 0xC8B522CF, 0x5CF3, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID MY_IID_IErrorRecords  = { 0x0C733A67, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
typedef struct { HRESULT hrError; DWORD dwMinor; GUID clsid; GUID iid; DISPID dispid; } ERRINFO_T;
typedef HRESULT (WINAPI *add_er_t)(void *, ERRINFO_T *, DWORD, DISPPARAMS *, void *, DWORD);
typedef HRESULT (WINAPI *get_params_t)(void *, ULONG, DISPPARAMS *);

typedef struct { void **vt; LONG refs; int raise_addref; void *drop_on_addref; } Unk;
static HRESULT WINAPI unk_qi(Unk *u, REFIID r, void **o) { (void)r; InterlockedIncrement(&u->refs); *o = u; return S_OK; }
static ULONG WINAPI unk_addref(Unk *u)
{
    if (u->drop_on_addref) {
        void *t = u->drop_on_addref;
        u->drop_on_addref = NULL;
        com_release(t);
    }
    if (u->raise_addref) {
        u->raise_addref = 0;
        raise_it();
    }
    return InterlockedIncrement(&u->refs);
}
static ULONG WINAPI unk_release(Unk *u) { return InterlockedDecrement(&u->refs); }
static void *g_unk_vt[3] = { (void *)unk_qi, (void *)unk_addref, (void *)unk_release };

struct get_params_ctx { void *er; ULONG idx; DISPPARAMS out; };
static void get_params_call(void *p) { struct get_params_ctx *c = p; ((get_params_t)VT(c->er)[7])(c->er, c->idx, &c->out); }

struct er_thr_ctx { void *er; volatile LONG bad; };
static DWORD WINAPI er_reader_thread(void *p)
{
    struct er_thr_ctx *tc = p;
    for (int i = 0; i < 100; i++) {
        DISPPARAMS out = { 0 };
        HRESULT hr = ((get_params_t)VT(tc->er)[7])(tc->er, 0, &out);
        if (hr != S_OK || out.cArgs != 2 || out.cNamedArgs != 2 || !out.rgvarg || !out.rgdispidNamedArgs ||
            out.rgdispidNamedArgs[0] != 11 || out.rgdispidNamedArgs[1] != 22 ||
            out.rgvarg[0].vt != VT_UNKNOWN || out.rgvarg[1].vt != VT_UNKNOWN) {
            InterlockedIncrement(&tc->bad);
        }
        if (out.rgvarg) {
            for (UINT k = 0; k < out.cArgs; k++) VariantClear(&out.rgvarg[k]);
            CoTaskMemFree(out.rgvarg);
        }
        if (out.rgdispidNamedArgs) CoTaskMemFree(out.rgdispidNamedArgs);
    }
    return 0;
}

static void test_error_records_get_params(void)
{
    void *er = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_OLEDB_EXTERR, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IErrorRecords, &er);
    CHECK(hr == S_OK && er, "CoCreateInstance(ErrorRecords) hr=0x%08lx", (unsigned long)hr);
    if (!er) return;

    ERRINFO_T ei;
    memset(&ei, 0, sizeof ei);

    /* Record 1 (older, will be index 1): NULL dispparams */
    CHECK(((add_er_t)VT(er)[3])(er, &ei, 0, NULL, NULL, 0) == S_OK, "AddErrorRecord(NULL params)");

    /* Record 2 (newest, index 0): two VT_UNKNOWN args + two named DISPIDs */
    Unk objA = { g_unk_vt, 1, 0, NULL }, objB = { g_unk_vt, 1, 0, NULL };
    VARIANT args[2];
    VariantInit(&args[0]); args[0].vt = VT_UNKNOWN; args[0].punkVal = (IUnknown *)&objA;
    VariantInit(&args[1]); args[1].vt = VT_UNKNOWN; args[1].punkVal = (IUnknown *)&objB;
    DISPID ids[2] = { 11, 22 };
    DISPPARAMS dp = { args, ids, 2, 2 };
    CHECK(((add_er_t)VT(er)[3])(er, &ei, 1, &dp, NULL, 0) == S_OK, "AddErrorRecord(2 unk)");
    CHECK(objA.refs == 2 && objB.refs == 2, "post-Add refs A=%ld B=%ld", (long)objA.refs, (long)objB.refs);

    /* Bad record index */
    DISPPARAMS out = { 0 };
    hr = ((get_params_t)VT(er)[7])(er, 99, &out);
    CHECK(hr == (HRESULT)0x80040E42u /* DB_E_BADRECORDNUM */, "GetErrorParameters(99) hr=0x%08lx", (unsigned long)hr);

    /* Empty record index 1 */
    hr = ((get_params_t)VT(er)[7])(er, 1, &out);
    CHECK(hr == S_OK && out.cArgs == 0 && out.cNamedArgs == 0 && !out.rgvarg && !out.rgdispidNamedArgs,
          "GetErrorParameters(empty) hr=0x%08lx", (unsigned long)hr);

    /* SEH unwind during VariantCopy of arg 1 (objB): arg 0 (objA) copy AND RecParams ref MUST be cleaned up! */
    objB.raise_addref = 1;
    struct get_params_ctx gpc = { er, 0, { 0 } };
    CHECK(unwinds(get_params_call, &gpc), "GetErrorParameters unwind not caught");
    CHECK(objA.refs == 2 && objB.refs == 2,
          "GetErrorParameters unwind leaked refs A=%ld B=%ld (want 2,2)", (long)objA.refs, (long)objB.refs);

    /* Concurrent readers exercising O(1) refcounted RecParams without copying vectors under mu_ */
    struct er_thr_ctx tc = { er, 0 };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, er_reader_thread, &tc, 0, NULL);
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 4000);
    CHECK(w < WAIT_OBJECT_0 + 4 && tc.bad == 0, "GetErrorParameters concurrent wait=0x%lx bad=%ld", (unsigned long)w, (long)tc.bad);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(objA.refs == 2 && objB.refs == 2, "post-concurrent refs A=%ld B=%ld", (long)objA.refs, (long)objB.refs);

    /* SelfPin test: objB->AddRef drops caller's last ref to er AND unwinds -> er stays alive during unwind, then frees cleanly */
    objB.drop_on_addref = er;
    objB.raise_addref = 1;
    CHECK(unwinds(get_params_call, &gpc), "GetErrorParameters drop+unwind not caught");
    CHECK(objA.refs == 1 && objB.refs == 1,
          "GetErrorParameters drop+unwind leaked refs A=%ld B=%ld (want 1,1)", (long)objA.refs, (long)objB.refs);
}

/* ================================================================== 4. ADORecordset::GetRows */
static const GUID MY_CLSID_ADORecordset = { 0x00000535, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID MY_IID__Recordset     = { 0x00000556, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
typedef HRESULT (WINAPI *rs_get_fields_t)(void *, void **);
typedef HRESULT (WINAPI *rs_open_t)(void *, VARIANT, VARIANT, LONG, LONG, LONG);
typedef HRESULT (WINAPI *rs_addnew_t)(void *, VARIANT, VARIANT);
typedef HRESULT (WINAPI *rs_movefirst_t)(void *);
typedef HRESULT (WINAPI *rs_getrows_t)(void *, LONG, VARIANT, VARIANT, VARIANT *);
typedef HRESULT (WINAPI *rs_put_collect_t)(void *, VARIANT, VARIANT);
typedef HRESULT (WINAPI *flds_append_t)(void *, BSTR, LONG, LONG_PTR, LONG);

struct getrows_ctx { void *rs; VARIANT empty; VARIANT out; };
static void getrows_call(void *p)
{
    struct getrows_ctx *c = p;
    ((rs_getrows_t)VT(c->rs)[34])(c->rs, -1, c->empty, c->empty, &c->out);
}

static void test_ado_getrows_unwind(void)
{
    void *rs = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_ADORecordset, NULL, CLSCTX_INPROC_SERVER, &MY_IID__Recordset, &rs);
    CHECK(hr == S_OK && rs, "CoCreateInstance(ADORecordset) hr=0x%08lx", (unsigned long)hr);
    if (!rs) return;

    void *flds = NULL;
    hr = ((rs_get_fields_t)VT(rs)[21])(rs, &flds);
    CHECK(hr == S_OK && flds, "Recordset::get_Fields hr=0x%08lx", (unsigned long)hr);
    if (!flds) { com_release(rs); return; }

    BSTR c0 = SysAllocString(L"c0");
    BSTR c1 = SysAllocString(L"c1");
    CHECK(((flds_append_t)VT(flds)[11])(flds, c0, 12 /* adVariant */, 0, 0) == S_OK, "Fields::_Append c0");
    CHECK(((flds_append_t)VT(flds)[11])(flds, c1, 12 /* adVariant */, 0, 0) == S_OK, "Fields::_Append c1");
    com_release(flds);

    VARIANT empty;
    VariantInit(&empty);
    CHECK(((rs_open_t)VT(rs)[40])(rs, empty, empty, 3, 3, 0) == S_OK, "Recordset::Open");

    Unk objA = { g_unk_vt, 1, 0, NULL }, objB = { g_unk_vt, 1, 0, NULL };
    VARIANT v0, v1, idx0, idx1;
    VariantInit(&v0); v0.vt = VT_UNKNOWN; v0.punkVal = (IUnknown *)&objA;
    VariantInit(&v1); v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)&objB;
    VariantInit(&idx0); idx0.vt = VT_I4; idx0.lVal = 0;
    VariantInit(&idx1); idx1.vt = VT_I4; idx1.lVal = 1;

    CHECK(((rs_addnew_t)VT(rs)[30])(rs, empty, empty) == S_OK, "Recordset::AddNew");
    CHECK(((rs_put_collect_t)VT(rs)[64])(rs, idx0, v0) == S_OK, "put_Collect(0)");
    CHECK(((rs_put_collect_t)VT(rs)[64])(rs, idx1, v1) == S_OK, "put_Collect(1)");
    CHECK(((rs_movefirst_t)VT(rs)[38])(rs) == S_OK, "MoveFirst");
    CHECK(objA.refs == 2 && objB.refs == 2, "ADO pre-GetRows refs A=%ld B=%ld", (long)objA.refs, (long)objB.refs);

    /* Unwind on col 1's VariantCopy: col 0's SAFEARRAY copy + ctx->snap + ctx->cell MUST be released! */
    objB.raise_addref = 1;
    struct getrows_ctx gc;
    gc.rs = rs;
    gc.empty = empty;
    VariantInit(&gc.out);
    CHECK(unwinds(getrows_call, &gc), "ADO GetRows unwind not caught");
    CHECK(objA.refs == 2 && objB.refs == 2,
          "ADO GetRows unwind leaked refs A=%ld B=%ld (want 2,2)", (long)objA.refs, (long)objB.refs);

    /* Normal GetRows works */
    CHECK(((rs_movefirst_t)VT(rs)[38])(rs) == S_OK, "MoveFirst 2");
    VARIANT out;
    VariantInit(&out);
    hr = ((rs_getrows_t)VT(rs)[34])(rs, -1, empty, empty, &out);
    CHECK(hr == S_OK && out.vt == (VT_ARRAY | VT_VARIANT), "ADO GetRows normal hr=0x%08lx vt=%u", (unsigned long)hr, out.vt);
    VariantClear(&out);
    CHECK(objA.refs == 2 && objB.refs == 2, "ADO post-GetRows refs A=%ld B=%ld", (long)objA.refs, (long)objB.refs);

    SysFreeString(c0);
    SysFreeString(c1);
    com_release(rs);
    CHECK(objA.refs == 1 && objB.refs == 1, "ADO release refs A=%ld B=%ld", (long)objA.refs, (long)objB.refs);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_sax_reader_version(&MY_CLSID_SAXXMLReader60, 1, "msxml6");
    test_sax_reader_version(&MY_CLSID_SAXXMLReader30, 0, "msxml3");
    test_mx_writer();
    test_error_records_get_params();
    test_ado_getrows_unwind();
    CoUninitialize();
    if (g_fails) { printf("TEST_H22_SAX_ERR_1440 FAILED (%d)\n", g_fails); return 1; }
    printf("TEST_H22_SAX_ERR_1440 OK\n");
    return 0;
}

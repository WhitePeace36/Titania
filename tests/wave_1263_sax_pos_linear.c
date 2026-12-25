/*
 * wave_1263_sax_pos_linear: Regression test for AoE3:DE SAXXMLReader60 O(N^2)
 * hang in SaxParseCtx::pos_at() on multi-MB CRLF XML files, plus exact
 * ISAXLocator line/column parity across SAXXMLReader60 and SAXXMLReader30
 * (CRLF, multi-CRLF, standalone CR/LF, UTF-8 2/3/4-byte chars, entities,
 * comments, CDATA, self-closing tags, and normalize-line-breaks=false).
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const GUID kCLSID_SAXXMLReader30   = { 0x3124C396, 0xFB13, 0x4836, { 0xA6,0xAD,0x13,0x17,0xF1,0x71,0x36,0x88 } };
static const GUID kCLSID_SAXXMLReader60   = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kIID_ISAXXMLReader      = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };
static const GUID kIID_ISAXContentHandler = { 0x1545CDFA, 0x9E4E, 0x4497, { 0xA8,0xA4,0x2B,0xF7,0xD0,0x11,0x2C,0x44 } };
static const GUID kIID_ISAXLexicalHandler = { 0x7F85D5F5, 0x47A8, 0x4497, { 0xBD,0xA5,0x84,0xBA,0x04,0x81,0x9E,0xA6 } };

typedef struct ISAXLocator_t ISAXLocator_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISAXLocator_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXLocator_t *);
    ULONG   (WINAPI *Release)(ISAXLocator_t *);
    HRESULT (WINAPI *getColumnNumber)(ISAXLocator_t *, int *);
    HRESULT (WINAPI *getLineNumber)(ISAXLocator_t *, int *);
    HRESULT (WINAPI *getPublicId)(ISAXLocator_t *, const WCHAR **);
    HRESULT (WINAPI *getSystemId)(ISAXLocator_t *, const WCHAR **);
} ISAXLocatorVtbl_t;
struct ISAXLocator_t { const ISAXLocatorVtbl_t *lpVtbl; };

typedef struct ISAXXMLReader_t ISAXXMLReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISAXXMLReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXXMLReader_t *);
    ULONG   (WINAPI *Release)(ISAXXMLReader_t *);
    HRESULT (WINAPI *getFeature)(ISAXXMLReader_t *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(ISAXXMLReader_t *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(ISAXXMLReader_t *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(ISAXXMLReader_t *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(ISAXXMLReader_t *, void **);
    HRESULT (WINAPI *putEntityResolver)(ISAXXMLReader_t *, void *);
    HRESULT (WINAPI *getContentHandler)(ISAXXMLReader_t *, void **);
    HRESULT (WINAPI *putContentHandler)(ISAXXMLReader_t *, void *);
    HRESULT (WINAPI *getDTDHandler)(ISAXXMLReader_t *, void **);
    HRESULT (WINAPI *putDTDHandler)(ISAXXMLReader_t *, void *);
    HRESULT (WINAPI *getErrorHandler)(ISAXXMLReader_t *, void **);
    HRESULT (WINAPI *putErrorHandler)(ISAXXMLReader_t *, void *);
    HRESULT (WINAPI *getBaseURL)(ISAXXMLReader_t *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(ISAXXMLReader_t *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(ISAXXMLReader_t *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(ISAXXMLReader_t *, const WCHAR *);
    HRESULT (WINAPI *parse)(ISAXXMLReader_t *, VARIANT);
    HRESULT (WINAPI *parseURL)(ISAXXMLReader_t *, const WCHAR *);
} ISAXXMLReaderVtbl_t;
struct ISAXXMLReader_t { const ISAXXMLReaderVtbl_t *lpVtbl; };

/* ---- Event log for exact locator verification ---- */

enum EvKind { EV_START = 1, EV_END = 2, EV_CHARS = 3, EV_COMMENT = 4, EV_START_CD = 5, EV_END_CD = 6 };

typedef struct {
    int kind;
    int line;
    int col;
    char text[64];
} SaxEv;

#define MAX_EVS 256

typedef struct RecHandler RecHandler;
typedef struct {
    const void *lpVtbl;
    RecHandler *owner;
} LexTearOff;

struct RecHandler {
    const void *lpVtbl;
    LexTearOff lex;
    LONG refs;
    ISAXLocator_t *loc;
    int record_evs;
    SaxEv evs[MAX_EVS];
    int n_evs;
    /* Streaming counters for large-file perf test */
    int n_start;
    int n_end;
    int n_chars;
    int item_idx;
    int bad_item_pos;
    int first_item_line, first_item_col;
    int mid_item_line, mid_item_col;
    int last_item_line, last_item_col;
    int last_item_end_line, last_item_end_col;
    int root_end_line, root_end_col;
    int expected_items;
    int is_v6;
};

static void read_loc(ISAXLocator_t *loc, int *line, int *col)
{
    *line = -1;
    *col = -1;
    if (loc) {
        loc->lpVtbl->getLineNumber(loc, line);
        loc->lpVtbl->getColumnNumber(loc, col);
    }
}

static void w_to_ascii_preview(const WCHAR *w, int nw, char *out, int cap)
{
    int o = 0;
    for (int i = 0; i < nw && o + 2 < cap; i++) {
        WCHAR c = w[i];
        if (c == '\r') { out[o++] = '\\'; out[o++] = 'r'; }
        else if (c == '\n') { out[o++] = '\\'; out[o++] = 'n'; }
        else if (c >= 0x20 && c < 0x7F) { out[o++] = (char)c; }
        else { out[o++] = '?'; }
    }
    out[o] = 0;
}

static void push_ev(RecHandler *s, int kind, const WCHAR *w, int nw)
{
    if (!s->record_evs || s->n_evs >= MAX_EVS) return;
    SaxEv *e = &s->evs[s->n_evs++];
    e->kind = kind;
    read_loc(s->loc, &e->line, &e->col);
    if (w && nw > 0) w_to_ascii_preview(w, nw, e->text, (int)sizeof(e->text));
    else e->text[0] = 0;
}

static HRESULT WINAPI rh_QI(RecHandler *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_ISAXContentHandler)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualIID(iid, &kIID_ISAXLexicalHandler)) {
        InterlockedIncrement(&s->refs);
        *out = &s->lex;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rh_AddRef(RecHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rh_Release(RecHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rh_putLoc(RecHandler *s, ISAXLocator_t *loc) { s->loc = loc; return S_OK; }
static HRESULT WINAPI rh_startDoc(RecHandler *s) { (void)s; return S_OK; }
static HRESULT WINAPI rh_endDoc(RecHandler *s) { (void)s; return S_OK; }
static HRESULT WINAPI rh_startPfx(RecHandler *s, const WCHAR *p, int np, const WCHAR *u, int nu)
{ (void)s; (void)p; (void)np; (void)u; (void)nu; return S_OK; }
static HRESULT WINAPI rh_endPfx(RecHandler *s, const WCHAR *p, int np) { (void)s; (void)p; (void)np; return S_OK; }

static HRESULT WINAPI rh_startElem(RecHandler *s, const WCHAR *u, int nu, const WCHAR *ln, int nln,
                                   const WCHAR *qn, int nqn, void *atts)
{
    (void)u; (void)nu; (void)qn; (void)nqn; (void)atts;
    s->n_start++;
    if (s->record_evs) {
        push_ev(s, EV_START, ln, nln);
    } else if (ln && nln == 4 && memcmp(ln, L"item", 8) == 0) {
        int line = 0, col = 0;
        read_loc(s->loc, &line, &col);
        int idx = s->item_idx++;
        int exp_line = idx + 2;
        int exp_col = s->is_v6 ? 19 : 20; /* "  <item id=\"00000\">": '>' at 18 -> v6 off-1=18 (col 19), v3 off=19 (col 20) */
        if (line != exp_line || col != exp_col) s->bad_item_pos++;
        if (idx == 0) { s->first_item_line = line; s->first_item_col = col; }
        if (idx == s->expected_items / 2) { s->mid_item_line = line; s->mid_item_col = col; }
        if (idx == s->expected_items - 1) { s->last_item_line = line; s->last_item_col = col; }
    }
    return S_OK;
}

static HRESULT WINAPI rh_endElem(RecHandler *s, const WCHAR *u, int nu, const WCHAR *ln, int nln,
                                 const WCHAR *qn, int nqn)
{
    (void)u; (void)nu; (void)qn; (void)nqn;
    s->n_end++;
    if (s->record_evs) {
        push_ev(s, EV_END, ln, nln);
    } else if (ln && nln == 4 && memcmp(ln, L"item", 8) == 0) {
        int line = 0, col = 0;
        read_loc(s->loc, &line, &col);
        int idx = s->item_idx - 1;
        int exp_line = idx + 2;
        /* "  <item id=\"00000\">payload_01234567</item>\r\n":
         * len("  <item id=\"00000\">payload_01234567") = 19 + 16 = 35; "</item>" at [35..42)
         * v6: off-1 = 41 -> col 42; v3: lt+2 = 37 -> col 38 */
        int exp_col = s->is_v6 ? 42 : 38;
        if (line != exp_line || col != exp_col) s->bad_item_pos++;
        if (idx == s->expected_items - 1) { s->last_item_end_line = line; s->last_item_end_col = col; }
    } else if (ln && nln == 4 && memcmp(ln, L"root", 8) == 0) {
        read_loc(s->loc, &s->root_end_line, &s->root_end_col);
    }
    return S_OK;
}

static HRESULT WINAPI rh_chars(RecHandler *s, const WCHAR *c, int n)
{
    s->n_chars++;
    if (s->record_evs) push_ev(s, EV_CHARS, c, n);
    return S_OK;
}
static HRESULT WINAPI rh_ignWs(RecHandler *s, const WCHAR *c, int n) { (void)s; (void)c; (void)n; return S_OK; }
static HRESULT WINAPI rh_pi(RecHandler *s, const WCHAR *t, int nt, const WCHAR *d, int nd)
{ (void)s; (void)t; (void)nt; (void)d; (void)nd; return S_OK; }
static HRESULT WINAPI rh_skip(RecHandler *s, const WCHAR *n, int nn) { (void)s; (void)n; (void)nn; return S_OK; }

static HRESULT WINAPI lex_QI(LexTearOff *l, REFIID iid, void **out) { return rh_QI(l->owner, iid, out); }
static ULONG   WINAPI lex_AddRef(LexTearOff *l) { return rh_AddRef(l->owner); }
static ULONG   WINAPI lex_Release(LexTearOff *l) { return rh_Release(l->owner); }
static HRESULT WINAPI lex_startDTD(LexTearOff *l, const WCHAR *a, int na, const WCHAR *b, int nb, const WCHAR *c, int nc)
{ (void)l; (void)a; (void)na; (void)b; (void)nb; (void)c; (void)nc; return S_OK; }
static HRESULT WINAPI lex_endDTD(LexTearOff *l) { (void)l; return S_OK; }
static HRESULT WINAPI lex_startEnt(LexTearOff *l, const WCHAR *a, int na) { (void)l; (void)a; (void)na; return S_OK; }
static HRESULT WINAPI lex_endEnt(LexTearOff *l, const WCHAR *a, int na) { (void)l; (void)a; (void)na; return S_OK; }
static HRESULT WINAPI lex_startCD(LexTearOff *l) { push_ev(l->owner, EV_START_CD, NULL, 0); return S_OK; }
static HRESULT WINAPI lex_endCD(LexTearOff *l) { push_ev(l->owner, EV_END_CD, NULL, 0); return S_OK; }
static HRESULT WINAPI lex_comment(LexTearOff *l, const WCHAR *c, int n) { push_ev(l->owner, EV_COMMENT, c, n); return S_OK; }

static const void *const kChVtbl[] = {
    (const void *)rh_QI, (const void *)rh_AddRef, (const void *)rh_Release,
    (const void *)rh_putLoc, (const void *)rh_startDoc, (const void *)rh_endDoc,
    (const void *)rh_startPfx, (const void *)rh_endPfx, (const void *)rh_startElem,
    (const void *)rh_endElem, (const void *)rh_chars, (const void *)rh_ignWs,
    (const void *)rh_pi, (const void *)rh_skip
};

static const void *const kLexVtbl[] = {
    (const void *)lex_QI, (const void *)lex_AddRef, (const void *)lex_Release,
    (const void *)lex_startDTD, (const void *)lex_endDTD,
    (const void *)lex_startEnt, (const void *)lex_endEnt,
    (const void *)lex_startCD, (const void *)lex_endCD, (const void *)lex_comment
};

static void init_handler(RecHandler *h, int record_evs, int is_v6, int expected_items)
{
    memset(h, 0, sizeof(*h));
    h->lpVtbl = kChVtbl;
    h->lex.lpVtbl = kLexVtbl;
    h->lex.owner = h;
    h->refs = 1;
    h->record_evs = record_evs;
    h->is_v6 = is_v6;
    h->expected_items = expected_items;
}

/* Reference fresh-from-0 scanner matching original SaxParseCtx::pos_at semantics */
static void ref_pos_at(const char *d, size_t off, int *out_line, int *out_col)
{
    int line = 1, col = 1;
    size_t i = 0;
    while (i < off) {
        unsigned char c = (unsigned char)d[i];
        if (c == '\r') {
            line++;
            col = 1;
            i++;
            if (i < off && d[i] == '\n') i++;
        } else if (c == '\n') {
            line++;
            col = 1;
            i++;
        } else {
            if ((c & 0xC0u) != 0x80u) col++;
            i++;
        }
    }
    *out_line = line;
    *out_col = col;
}

static HRESULT parse_utf8_bytes(ISAXXMLReader_t *r, const char *data, size_t len)
{
    SAFEARRAYBOUND sb;
    sb.lLbound = 0;
    sb.cElements = (ULONG)len;
    SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &sb);
    if (!sa) return E_OUTOFMEMORY;
    void *pv = NULL;
    HRESULT hr = SafeArrayAccessData(sa, &pv);
    if (SUCCEEDED(hr)) {
        memcpy(pv, data, len);
        SafeArrayUnaccessData(sa);
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_ARRAY | VT_UI1;
        v.parray = sa;
        hr = r->lpVtbl->parse(r, v);
    }
    SafeArrayDestroy(sa);
    return hr;
}

static void attach_handlers(ISAXXMLReader_t *r, RecHandler *h, int with_lex)
{
    HRESULT hr = r->lpVtbl->putContentHandler(r, h);
    CHECK(hr == S_OK, "putContentHandler failed: 0x%08lx", (unsigned long)hr);
    if (with_lex) {
        VARIANT lv;
        VariantInit(&lv);
        lv.vt = VT_UNKNOWN;
        lv.punkVal = (IUnknown *)&h->lex;
        hr = r->lpVtbl->putProperty(r, L"http://xml.org/sax/properties/lexical-handler", lv);
        CHECK(hr == S_OK, "putProperty(lexical-handler) failed: 0x%08lx", (unsigned long)hr);
    }
}

static void test_large_crlf_perf(const GUID *clsid, int is_v6, int n_items, const char *label)
{
    /* Each item line is 44 bytes: "  <item id=\"00000\">payload_01234567</item>\r\n"
     * For 55,000 items: ~2.42 MB CRLF XML with 55,001 elements and 55,001 CRLF text splits. */
    size_t cap = 64 + (size_t)n_items * 48;
    char *buf = (char *)malloc(cap);
    CHECK(buf != NULL, "%s: malloc failed", label);
    if (!buf) return;

    size_t pos = 0;
    pos += (size_t)sprintf(buf + pos, "<root>\r\n");
    for (int i = 0; i < n_items; i++) {
        pos += (size_t)sprintf(buf + pos, "  <item id=\"%05d\">payload_01234567</item>\r\n", i);
    }
    pos += (size_t)sprintf(buf + pos, "</root>\r\n");

    ISAXXMLReader_t *r = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&r);
    CHECK(hr == S_OK && r != NULL, "%s: CoCreateInstance failed: 0x%08lx", label, (unsigned long)hr);
    if (!r) { free(buf); return; }

    RecHandler h;
    init_handler(&h, 0, is_v6, n_items);
    attach_handlers(r, &h, 0);

    ULONGLONG t0 = GetTickCount64();
    hr = parse_utf8_bytes(r, buf, pos);
    ULONGLONG elapsed = GetTickCount64() - t0;

    printf("%s: bytes=%lu items=%d elapsed=%llu ms\n", label, (unsigned long)pos, n_items, (unsigned long long)elapsed);
    CHECK(hr == S_OK, "%s: parse failed: 0x%08lx", label, (unsigned long)hr);
    CHECK(elapsed < 1500, "%s: O(N^2) regression! took %llu ms (>= 1500 ms)", label, (unsigned long long)elapsed);
    CHECK(h.n_start == n_items + 1 && h.n_end == n_items + 1, "%s: elem count %d/%d != %d",
          label, h.n_start, h.n_end, n_items + 1);
    CHECK(h.bad_item_pos == 0, "%s: %d items had wrong (line,col)", label, h.bad_item_pos);
    CHECK(h.first_item_line == 2 && h.first_item_col == (is_v6 ? 19 : 20),
          "%s: first item pos (%d,%d)", label, h.first_item_line, h.first_item_col);
    CHECK(h.mid_item_line == n_items / 2 + 2 && h.mid_item_col == (is_v6 ? 19 : 20),
          "%s: mid item pos (%d,%d)", label, h.mid_item_line, h.mid_item_col);
    CHECK(h.last_item_line == n_items + 1 && h.last_item_col == (is_v6 ? 19 : 20),
          "%s: last item pos (%d,%d)", label, h.last_item_line, h.last_item_col);
    CHECK(h.last_item_end_line == n_items + 1 && h.last_item_end_col == (is_v6 ? 42 : 38),
          "%s: last item end pos (%d,%d)", label, h.last_item_end_line, h.last_item_end_col);
    /* "</root>" is on line (n_items + 2): v6 '>' at col 7, v3 after "</" at col 3 */
    CHECK(h.root_end_line == n_items + 2 && h.root_end_col == (is_v6 ? 7 : 3),
          "%s: </root> pos (%d,%d) != (%d,%d)", label, h.root_end_line, h.root_end_col,
          n_items + 2, is_v6 ? 7 : 3);

    r->lpVtbl->Release(r);
    free(buf);
}

static size_t find_off(const char *xml, const char *needle)
{
    const char *p = strstr(xml, needle);
    CHECK(p != NULL, "internal test error: needle not found: %s", needle);
    return p ? (size_t)(p - xml) : 0;
}

static const SaxEv *find_ev(const RecHandler *h, int kind, const char *text_sub, int nth)
{
    int seen = 0;
    for (int i = 0; i < h->n_evs; i++) {
        if (h->evs[i].kind == kind && (!text_sub || strstr(h->evs[i].text, text_sub))) {
            if (seen == nth) return &h->evs[i];
            seen++;
        }
    }
    return NULL;
}

static void check_ev_pos(const RecHandler *h, int kind, const char *sub, int nth,
                         const char *xml, size_t ref_off, const char *tag)
{
    const SaxEv *e = find_ev(h, kind, sub, nth);
    CHECK(e != NULL, "%s: missing event kind=%d sub=%s nth=%d", tag, kind, sub ? sub : "", nth);
    if (!e) return;
    int rl = 0, rc = 0;
    ref_pos_at(xml, ref_off, &rl, &rc);
    CHECK(e->line == rl && e->col == rc, "%s: got (%d,%d), expected (%d,%d) [text='%s']",
          tag, e->line, e->col, rl, rc, e->text);
}

static void test_locator_parity(const GUID *clsid, int is_v6, int normalize_lb, const char *label)
{
    /* Rich edge-case XML exercising:
     *  - Multi-CRLF & mixed CR/LF/CRLF inside text nodes
     *  - UTF-8 2-byte (é = C3 A9), 3-byte (€ = E2 82 AC), 4-byte astral (😀 = F0 9F 98 80)
     *  - Entity-bearing CRLF text
     *  - Comments & CDATA with CRLF (backward pos_at queries!)
     *  - Self-closing tag followed by comment */
    static const char kXml[] =
        "<doc>\r\n"
        "  <a1>hi\r\n\r\nmid\r\nend</a1>\r\n"
        "  <utf>\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80\r\nline2\xF0\x9F\x98\x80</utf>\r\n"
        "  <cr>x\ry\nz\r\nw</cr>\r\n"
        "  <ent>L1 &amp; L2\r\nL3</ent>\r\n"
        "  <!--cmt\r\nline-->\r\n"
        "  <cd><![CDATA[c1\r\nc2\r\nc3]]></cd>\r\n"
        "  <sc/><!--after_sc-->\r\n"
        "</doc>\r\n";

    ISAXXMLReader_t *r = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&r);
    CHECK(hr == S_OK && r != NULL, "%s: CoCreateInstance failed: 0x%08lx", label, (unsigned long)hr);
    if (!r) return;

    hr = r->lpVtbl->putFeature(r, L"normalize-line-breaks", normalize_lb ? VARIANT_TRUE : VARIANT_FALSE);
    if (is_v6) {
        CHECK(hr == E_INVALIDARG, "%s: v6 putFeature(normalize-line-breaks) expected E_INVALIDARG, got 0x%08lx", label, (unsigned long)hr);
    } else {
        CHECK(hr == S_OK, "%s: putFeature(normalize-line-breaks=%d) failed: 0x%08lx", label, normalize_lb, (unsigned long)hr);
    }

    RecHandler h;
    init_handler(&h, 1, is_v6, 0);
    attach_handlers(r, &h, 1);

    hr = parse_utf8_bytes(r, kXml, sizeof(kXml) - 1);
    CHECK(hr == S_OK, "%s: parse failed: 0x%08lx", label, (unsigned long)hr);

    /* 1. <a1> start & end */
    size_t a1_open_end = find_off(kXml, "<a1>") + 4;
    check_ev_pos(&h, EV_START, "a1", 0, kXml, is_v6 ? a1_open_end - 1 : a1_open_end, label);
    size_t a1_close = find_off(kXml, "</a1>");
    check_ev_pos(&h, EV_END, "a1", 0, kXml, is_v6 ? a1_close + 4 : a1_close + 2, label);

    /* 2. Multi-CRLF split characters inside <a1>: libxml2 flushes "hi" before \r,
     * then delivers "\r\n\r\nmid\r\nend" (split into "\n", "\n", "mid\n", "end" when normalize_lb). */
    {
        size_t hi_start = find_off(kXml, "hi\r\n");
        size_t crlf_start = hi_start + 2;
        size_t mid_start = find_off(kXml, "mid\r\n");
        size_t end_start = find_off(kXml, "end</a1>");
        size_t a1_txt_end = find_off(kXml, "</a1>");
        check_ev_pos(&h, EV_CHARS, "hi", 0, kXml, is_v6 ? crlf_start : hi_start, label);
        if (normalize_lb || is_v6) {
            if (is_v6) {
                check_ev_pos(&h, EV_CHARS, "mid", 0, kXml, mid_start + 3, label);
                check_ev_pos(&h, EV_CHARS, "end", 0, kXml, end_start + 3, label);
            } else {
                /* v3 reports initial line of the CRLF chunk + running col advance */
                const SaxEv *e_mid = find_ev(&h, EV_CHARS, "mid\\n", 0);
                int rl = 0, rc = 0;
                ref_pos_at(kXml, crlf_start, &rl, &rc);
                /* two leading "\r\n" splits advance col by +4 on cur_sl */
                CHECK(e_mid && e_mid->line == rl && e_mid->col == rc + 4, "%s: v3 mid chars (%d,%d) != (%d,%d)",
                      label, e_mid ? e_mid->line : -1, e_mid ? e_mid->col : -1, rl, rc + 4);
            }
        } else {
            /* Raw un-normalized single chunk starts at hi_start (Win11 26100 own-tests/run6: (2,7)) */
            check_ev_pos(&h, EV_CHARS, "\\r\\n\\r\\nmid\\r\\nend", 0, kXml,
                         is_v6 ? a1_txt_end : hi_start, label);
        }
    }

    /* 3. UTF-8 2/3/4-byte chars element <utf> + </utf> (verifies code-point column counting) */
    size_t utf_close = find_off(kXml, "</utf>");
    check_ev_pos(&h, EV_END, "utf", 0, kXml, is_v6 ? utf_close + 5 : utf_close + 2, label);
    /* Line after <utf>'s \r\n has "line2" (5 ASCII) + 1 4-byte emoji (1 col, NOT 4 bytes!) -> </utf> starts at col 7 */
    {
        const SaxEv *e = find_ev(&h, EV_END, "utf", 0);
        int exp_col = is_v6 ? 12 : 9; /* "line2😀</utf>": '>' is 12th char (col 12); "</" + 2 is 'u' (col 9) */
        CHECK(e && e->col == exp_col, "%s: </utf> UTF-8 col=%d != %d", label, e ? e->col : -1, exp_col);
    }

    /* 4. Mixed standalone \r, \n, \r\n inside <cr> */
    size_t cr_close = find_off(kXml, "</cr>");
    check_ev_pos(&h, EV_END, "cr", 0, kXml, is_v6 ? cr_close + 4 : cr_close + 2, label);

    /* 5. Entity-bearing CRLF inside <ent> (libxml2 splits around &amp; and \r) */
    {
        size_t ent_start = find_off(kXml, "L1 &amp;");
        size_t amp_start = find_off(kXml, "&amp;");
        size_t l3_start = find_off(kXml, "\r\nL3</ent>");
        size_t ent_close = find_off(kXml, "</ent>");
        check_ev_pos(&h, EV_CHARS, "L1 ", 0, kXml, is_v6 ? amp_start : ent_start, label);
        check_ev_pos(&h, EV_CHARS, "&", 0, kXml, is_v6 ? amp_start + 5 : amp_start, label);
        if (is_v6) {
            check_ev_pos(&h, EV_CHARS, "L3", 0, kXml, ent_close, label);
        } else {
            const SaxEv *e_l3 = find_ev(&h, EV_CHARS, "L3", 0);
            int rl = 0, rc = 0;
            ref_pos_at(kXml, normalize_lb ? l3_start : amp_start + 5, &rl, &rc);
            int exp_col = normalize_lb ? rc + 2 : rc; /* Win11 26100 (run6): norm splits at col 21; raw keeps " L2\r\nL3" at col 16 */
            CHECK(e_l3 && e_l3->line == rl && e_l3->col == exp_col, "%s: v3 L3 chars (%d,%d) != (%d,%d)",
                  label, e_l3 ? e_l3->line : -1, e_l3 ? e_l3->col : -1, rl, exp_col);
        }
        check_ev_pos(&h, EV_END, "ent", 0, kXml, is_v6 ? ent_close + 5 : ent_close + 2, label);
    }

    /* 6. Comment (Win11 26100 own-tests/run6: v6 at closing '>', v3 at first char after "<!--") */
    size_t cmt_prev_end = is_v6 ? find_off(kXml, "line-->") + 6 : find_off(kXml, "<!--cmt") + 4;
    check_ev_pos(&h, EV_COMMENT, "cmt", 0, kXml, cmt_prev_end, label);

    /* 7. CDATA with CRLF (calls pos_at(data_start-1), split CRLF pos_at, pos_at(off-1)) */
    size_t cd_data = find_off(kXml, "c1\r\nc2");
    size_t cd_end = find_off(kXml, "]]>") + 3;
    check_ev_pos(&h, EV_START_CD, NULL, 0, kXml, is_v6 ? cd_data - 1 : cd_data, label);
    if (is_v6) {
        check_ev_pos(&h, EV_END_CD, NULL, 0, kXml, cd_end - 1, label);
    }
    if (normalize_lb && is_v6) {
        check_ev_pos(&h, EV_CHARS, "c1", 0, kXml, cd_data + 2, label);
        check_ev_pos(&h, EV_CHARS, "c2", 0, kXml, cd_data + 6, label);
        check_ev_pos(&h, EV_CHARS, "c3", 0, kXml, cd_end - 1, label);
    }

    /* 8. Self-closing <sc/> followed immediately by <!--after_sc--> */
    size_t sc_open_end = find_off(kXml, "<sc/>") + 5;
    check_ev_pos(&h, EV_START, "sc", 0, kXml, is_v6 ? sc_open_end - 1 : sc_open_end, label);
    check_ev_pos(&h, EV_END, "sc", 0, kXml, is_v6 ? sc_open_end - 1 : sc_open_end, label);
    check_ev_pos(&h, EV_COMMENT, "after_sc", 0, kXml, is_v6 ? find_off(kXml, "after_sc-->") + 10 : sc_open_end + 4, label);

    /* 9. Final </doc> */
    size_t doc_close = find_off(kXml, "</doc>");
    check_ev_pos(&h, EV_END, "doc", 0, kXml, is_v6 ? doc_close + 5 : doc_close + 2, label);

    r->lpVtbl->Release(r);
}

/* Exercises libxml2 push-parser multi-callback chunking across 4KB boundaries
 * with CRLF pairs straddling chunk edges, verifying exact closing tag (line,col). */
static void test_long_crlf_text_node(const GUID *clsid, int is_v6, const char *label)
{
    const int n_lines = 400; /* ~12 KB single text node spanning multiple 4KB libxml2 chunks */
    size_t cap = 64 + (size_t)n_lines * 36;
    char *buf = (char *)malloc(cap);
    CHECK(buf != NULL, "%s: malloc failed", label);
    if (!buf) return;

    size_t pos = 0;
    pos += (size_t)sprintf(buf + pos, "<root><big>");
    for (int i = 0; i < n_lines; i++) {
        /* 31 bytes per line so \r\n lands across odd/even chunk boundaries */
        pos += (size_t)sprintf(buf + pos, "line_%04d_0123456789abcdef_\r\n", i);
    }
    size_t big_close = pos;
    pos += (size_t)sprintf(buf + pos, "</big></root>");

    ISAXXMLReader_t *r = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&r);
    CHECK(hr == S_OK && r != NULL, "%s: CoCreateInstance failed: 0x%08lx", label, (unsigned long)hr);
    if (!r) { free(buf); return; }

    RecHandler h;
    init_handler(&h, 0, is_v6, 0);
    attach_handlers(r, &h, 0);

    hr = parse_utf8_bytes(r, buf, pos);
    CHECK(hr == S_OK, "%s: parse failed: 0x%08lx", label, (unsigned long)hr);
    int rl = 0, rc = 0;
    size_t root_close = big_close + 6; /* "</root>" */
    ref_pos_at(buf, is_v6 ? root_close + 6 : root_close + 2, &rl, &rc);
    CHECK(h.root_end_line == rl && h.root_end_col == rc,
          "%s: </root> pos (%d,%d) != ref (%d,%d)", label, h.root_end_line, h.root_end_col, rl, rc);

    r->lpVtbl->Release(r);
    free(buf);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    /* 1. Large CRLF performance + exact line/col on SAXXMLReader60 (~2.4 MB, 55,000 items) */
    test_large_crlf_perf(&kCLSID_SAXXMLReader60, 1, 55000, "SAXXMLReader60_2.4MB");

    /* 2. Large CRLF performance + exact line/col on SAXXMLReader30 (~1.1 MB, 25,000 items) */
    test_large_crlf_perf(&kCLSID_SAXXMLReader30, 0, 25000, "SAXXMLReader30_1.1MB");

    /* 3. Exact ISAXLocator parity across all line-break / UTF-8 / entity / CDATA / comment / backward-query edge cases */
    test_locator_parity(&kCLSID_SAXXMLReader60, 1, 1, "SAXXMLReader60_norm");
    test_locator_parity(&kCLSID_SAXXMLReader60, 1, 0, "SAXXMLReader60_raw");
    test_locator_parity(&kCLSID_SAXXMLReader30, 0, 1, "SAXXMLReader30_norm");
    test_locator_parity(&kCLSID_SAXXMLReader30, 0, 0, "SAXXMLReader30_raw");

    /* 4. Multi-chunk 12 KB CRLF text node across libxml2 4KB boundaries */
    test_long_crlf_text_node(&kCLSID_SAXXMLReader60, 1, "SAXXMLReader60_12KB_text");
    test_long_crlf_text_node(&kCLSID_SAXXMLReader30, 0, "SAXXMLReader30_12KB_text");

    CoUninitialize();

    if (g_fails == 0) {
        printf("WAVE_1263 OK\n");
        return 0;
    }
    printf("WAVE_1263 FAILED (%d failures)\n", g_fails);
    return 1;
}

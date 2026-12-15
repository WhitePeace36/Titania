/*
 * oracle_pass23.h: Oracle Pass 23 — XML, Embedded DB, ICU, ASN.1, HTTP/WebSocket,
 * and Web/PAC/URL/Cache Stateful Roundtrips (~220 probes across 12 subsystems).
 *
 *   p23.xmllite.*  xmllite.dll streaming reader/writer roundtrip, BOMs, WC_E_* errors
 *   p23.msxml.*    msxml6.dll (+ msxml3.dll) DOM, XPath, XSLT 1.0, XSD, SAX60
 *   p23.ws.*       webservices.dll error, heap, XML buffer, text & binary XML, message
 *   p23.sqlite.*   winsqlite3.dll memory DB, params/BLOB, tx rollback/commit, constraints
 *   p23.esent.*    esent.dll Jet Blue ESE lifecycle, DDL/DML, rollback/commit, JET_err*
 *   p23.icu.*      icu.dll (fallback icuuc/icuin) case/Turkish-I, NFC, ucol, ucnv, ubrk
 *   p23.asn1.*     msasn1.dll module/encoder/decoder BER/DER roundtrips & truncation
 *   p23.httpws.*   httpapi.dll v2 session/urlgroup/queue + websocket.dll RFC 6455 RT
 *   p23.web.*      jsproxy.dll PAC, urlmon.dll MIME/SecMgr/URI/Moniker, wininet.dll URL/time/cache
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass23_all()
 */

#define P23_N(a)          (sizeof(a) / sizeof((a)[0]))
#define P23_VTBL(p)       (*(void ***)(p))
#define P23_M(p, s, r, a) ((r (WINAPI *) a)(P23_VTBL(p)[s]))

static void p23_skip(const char *id, const char *reason)
{
    printf("%s\tSKIP\t-\t-\t%s\n", id, reason ? reason : "");
    fflush(stdout);
}

static void p23_rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        P23_M(p, 2, ULONG, (void *))(p);
    }
}

static const char *p23_wa(const WCHAR *w, size_t maxc)
{
    static char buf[4][80];
    static unsigned idx;
    char *d = buf[idx++ & 3];
    size_t i = 0, lim = (maxc && maxc < 79) ? maxc : 79;
    if (!w) return "(null)";
    for (; i < lim && w[i]; i++)
        d[i] = (w[i] >= 32 && w[i] < 127) ? (char)w[i] : '.';
    d[i] = 0;
    return d;
}

static const char *p23_ca(const char *s, size_t maxc)
{
    static char buf[4][80];
    static unsigned idx;
    char *d = buf[idx++ & 3];
    size_t i = 0, lim = (maxc && maxc < 79) ? maxc : 79;
    if (!s) return "(null)";
    for (; i < lim && s[i]; i++)
        d[i] = (s[i] >= 32 && s[i] < 127) ? s[i] : '.';
    d[i] = 0;
    return d;
}

typedef WCHAR *P23_BSTR;
typedef SHORT  P23_VBOOL;

typedef struct {
    WORD vt, r1, r2, r3;
    union {
        LONG      lVal;
        P23_VBOOL boolVal;
        P23_BSTR  bstrVal;
        void     *punkVal;
        double    dblVal;
        struct { void *a, *b; } pad;
    } u;
} P23_VARIANT;

typedef char p23_assert_var_size[(sizeof(P23_VARIANT) == (sizeof(void *) == 8 ? 24 : 16)) ? 1 : -1];

static const GUID p23_iid_unknown = {0x00000000,0x0000,0x0000,{0xC0,0,0,0,0,0,0,0x46}};

static void p23_rm_tree_files(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], fp[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE fh;
    swprintf(pat, MAX_PATH, L"%ls\\*", dir);
    fh = FindFirstFileW(pat, &fd);
    if (fh != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            swprintf(fp, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName);
            DeleteFileW(fp);
        } while (FindNextFileW(fh, &fd));
        FindClose(fh);
    }
    RemoveDirectoryW(dir);
}

/* ================================================================== 1. xmllite.dll */

static const GUID p23_iid_ixmlreader = {0x7279fc81,0x709d,0x4095,{0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30}};
static const GUID p23_iid_ixmlwriter = {0x7279fc88,0x709d,0x4095,{0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30}};

static HRESULT p23_stm_seek0(void *stm)
{
    LARGE_INTEGER z = {0};
    ULARGE_INTEGER np = {0};
    return P23_M(stm, 5, HRESULT, (void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *))(stm, z, 0 /* STREAM_SEEK_SET */, &np);
}

static HRESULT p23_stm_read_all(void *stm, BYTE *buf, ULONG cap, ULONG *out_len)
{
    HRESULT hr = p23_stm_seek0(stm);
    ULONG rd = 0;
    if (out_len) *out_len = 0;
    if (FAILED(hr)) return hr;
    hr = P23_M(stm, 3, HRESULT, (void *, void *, ULONG, ULONG *))(stm, buf, cap, &rd);
    if (out_len) *out_len = rd;
    return hr;
}

static void probe_p23_xmllite(void)
{
    typedef HRESULT (WINAPI *fn_CreateXmlReader)(const GUID *, void **, void *);
    typedef HRESULT (WINAPI *fn_CreateXmlWriter)(const GUID *, void **, void *);
    typedef void *  (WINAPI *fn_SHCreateMemStream)(const BYTE *, UINT);

    fn_CreateXmlReader pCreateR = (fn_CreateXmlReader)gpa("xmllite.dll", "CreateXmlReader");
    fn_CreateXmlWriter pCreateW = (fn_CreateXmlWriter)gpa("xmllite.dll", "CreateXmlWriter");
    fn_SHCreateMemStream pMemStm = (fn_SHCreateMemStream)gpa("shlwapi.dll", "SHCreateMemStream");

    if (!pCreateR || !pCreateW || !pMemStm) {
        p23_skip("p23.xmllite.all", "xmllite/shlwapi missing");
        return;
    }

    void *writer = NULL, *reader = NULL, *stm = NULL;
    BYTE out_xml[1024];
    ULONG out_len = 0;

    PROBE_BEGIN("p23.xmllite.create_writer");
        _ret = (uint32_t)pCreateW(&p23_iid_ixmlwriter, &writer, NULL);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", writer != NULL);
    PROBE_END();

    stm = pMemStm(NULL, 0);
    if (writer && stm) {
        PROBE_BEGIN("p23.xmllite.writer_set_output");
            _ret = (uint32_t)P23_M(writer, 3, HRESULT, (void *, void *))(writer, stm);
        PROBE_END();

        PROBE_BEGIN("p23.xmllite.writer_set_indent");
            LONG_PTR v = 0;
            HRESULT hr = P23_M(writer, 5, HRESULT, (void *, UINT, LONG_PTR))(writer, 1 /* Indent */, 1);
            HRESULT hr2 = P23_M(writer, 4, HRESULT, (void *, UINT, LONG_PTR *))(writer, 1, &v);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "get=0x%lx v=%ld", (unsigned long)hr2, (long)v);
        PROBE_END();

        PROBE_BEGIN("p23.xmllite.writer_start_doc");
            _ret = (uint32_t)P23_M(writer, 26, HRESULT, (void *, UINT))(writer, 0 /* XmlStandalone_Omit */);
        PROBE_END();

        PROBE_BEGIN("p23.xmllite.writer_pi");
            _ret = (uint32_t)P23_M(writer, 22, HRESULT, (void *, LPCWSTR, LPCWSTR))(writer, L"app", L"v=1");
        PROBE_END();

        PROBE_BEGIN("p23.xmllite.writer_comment");
            _ret = (uint32_t)P23_M(writer, 11, HRESULT, (void *, LPCWSTR))(writer, L"hdr");
        PROBE_END();

        PROBE_BEGIN("p23.xmllite.writer_elem_ns");
            _ret = (uint32_t)P23_M(writer, 27, HRESULT, (void *, LPCWSTR, LPCWSTR, LPCWSTR))(
                writer, L"p", L"root", L"urn:p23");
        PROBE_END();

        PROBE_BEGIN("p23.xmllite.writer_attr");
            _ret = (uint32_t)P23_M(writer, 7, HRESULT, (void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR))(
                writer, NULL, L"id", NULL, L"42");
        PROBE_END();

        PROBE_BEGIN("p23.xmllite.writer_child_text");
            HRESULT h1 = P23_M(writer, 27, HRESULT, (void *, LPCWSTR, LPCWSTR, LPCWSTR))(writer, NULL, L"item", NULL);
            HRESULT h2 = P23_M(writer, 28, HRESULT, (void *, LPCWSTR))(writer, L"hello&world");
            HRESULT h3 = P23_M(writer, 15, HRESULT, (void *))(writer);
            _ret = (uint32_t)(FAILED(h1) ? h1 : FAILED(h2) ? h2 : h3);
        PROBE_END();

        PROBE_BEGIN("p23.xmllite.writer_cdata");
            HRESULT h1 = P23_M(writer, 27, HRESULT, (void *, LPCWSTR, LPCWSTR, LPCWSTR))(writer, NULL, L"raw", NULL);
            HRESULT h2 = P23_M(writer, 8, HRESULT, (void *, LPCWSTR))(writer, L"<a&b>");
            HRESULT h3 = P23_M(writer, 15, HRESULT, (void *))(writer);
            _ret = (uint32_t)(FAILED(h1) ? h1 : FAILED(h2) ? h2 : h3);
        PROBE_END();

        PROBE_BEGIN("p23.xmllite.writer_end_flush");
            HRESULT h1 = P23_M(writer, 14, HRESULT, (void *))(writer);
            HRESULT h2 = P23_M(writer, 31, HRESULT, (void *))(writer);
            memset(out_xml, 0, sizeof(out_xml));
            p23_stm_read_all(stm, out_xml, sizeof(out_xml) - 1, &out_len);
            int has_esc = strstr((char *)out_xml, "hello&amp;world") != NULL;
            int has_cd = strstr((char *)out_xml, "<![CDATA[<a&b>]]>") != NULL;
            _ret = (uint32_t)(FAILED(h1) ? h1 : h2);
            snprintf(_extra, sizeof(_extra), "gt0=%d esc=%d cd=%d", out_len > 0, has_esc, has_cd);
        PROBE_END();
    }

    PROBE_BEGIN("p23.xmllite.create_reader");
        _ret = (uint32_t)pCreateR(&p23_iid_ixmlreader, &reader, NULL);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", reader != NULL);
    PROBE_END();

    if (reader) {
        PROBE_BEGIN("p23.xmllite.reader_set_props");
            LONG_PTR dtd = -1, depth = -1;
            HRESULT h1 = P23_M(reader, 5, HRESULT, (void *, UINT, LONG_PTR))(reader, 4 /* DtdProcessing */, 0);
            HRESULT h2 = P23_M(reader, 5, HRESULT, (void *, UINT, LONG_PTR))(reader, 6 /* MaxElementDepth */, 16);
            P23_M(reader, 4, HRESULT, (void *, UINT, LONG_PTR *))(reader, 4, &dtd);
            P23_M(reader, 4, HRESULT, (void *, UINT, LONG_PTR *))(reader, 6, &depth);
            _ret = (uint32_t)(FAILED(h1) ? h1 : h2);
            snprintf(_extra, sizeof(_extra), "dtd=%ld depth=%ld", (long)dtd, (long)depth);
        PROBE_END();

        if (stm && out_len > 0) {
            p23_stm_seek0(stm);
            P23_M(reader, 3, HRESULT, (void *, void *))(reader, stm);

            UINT nt = 0;
            HRESULT hr = 0;
            /* Helper loop: skip Whitespace (13) */
            PROBE_BEGIN("p23.xmllite.reader_roundtrip_decl");
                hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "nt=%u", nt);
            PROBE_END();

            PROBE_BEGIN("p23.xmllite.reader_roundtrip_pi");
                LPCWSTR ln = NULL, val = NULL;
                do { hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt); } while (hr == 0 && nt == 13);
                if (hr == 0) {
                    P23_M(reader, 14, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &ln, NULL);
                    P23_M(reader, 16, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &val, NULL);
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "nt=%u ln=%s val=%s", nt, p23_wa(ln, 16), p23_wa(val, 16));
            PROBE_END();

            PROBE_BEGIN("p23.xmllite.reader_roundtrip_comment");
                LPCWSTR val = NULL;
                do { hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt); } while (hr == 0 && nt == 13);
                if (hr == 0) P23_M(reader, 16, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &val, NULL);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "nt=%u val=%s", nt, p23_wa(val, 16));
            PROBE_END();

            PROBE_BEGIN("p23.xmllite.reader_roundtrip_root");
                LPCWSTR pfx = NULL, ln = NULL, ns = NULL;
                UINT depth = 99;
                do { hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt); } while (hr == 0 && nt == 13);
                if (hr == 0) {
                    P23_M(reader, 15, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &pfx, NULL);
                    P23_M(reader, 14, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &ln, NULL);
                    P23_M(reader, 13, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &ns, NULL);
                    P23_M(reader, 24, HRESULT, (void *, UINT *))(reader, &depth);
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "nt=%u %s:%s ns=%s d=%u",
                         nt, p23_wa(pfx, 8), p23_wa(ln, 12), p23_wa(ns, 16), depth);
            PROBE_END();

            PROBE_BEGIN("p23.xmllite.reader_roundtrip_attr");
                LPCWSTR val = NULL;
                HRESULT hm = P23_M(reader, 10, HRESULT, (void *, LPCWSTR, LPCWSTR))(reader, L"id", NULL);
                if (hm == 0) P23_M(reader, 16, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &val, NULL);
                HRESULT he = P23_M(reader, 11, HRESULT, (void *))(reader);
                _ret = (uint32_t)hm;
                snprintf(_extra, sizeof(_extra), "val=%s back=0x%lx", p23_wa(val, 16), (unsigned long)he);
            PROBE_END();

            PROBE_BEGIN("p23.xmllite.reader_roundtrip_text");
                LPCWSTR ln = NULL, val = NULL;
                for (int i = 0; i < 16; i++) {
                    hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
                    if (hr != 0) break;
                    if (nt == 1) {
                        P23_M(reader, 14, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &ln, NULL);
                        if (ln && wcscmp(ln, L"item") == 0) {
                            hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
                            if (hr == 0) P23_M(reader, 16, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &val, NULL);
                            break;
                        }
                    }
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "nt=%u val=%s", nt, p23_wa(val, 24));
            PROBE_END();

            PROBE_BEGIN("p23.xmllite.reader_roundtrip_cdata");
                LPCWSTR ln = NULL, val = NULL;
                for (int i = 0; i < 16; i++) {
                    hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
                    if (hr != 0) break;
                    if (nt == 1) {
                        P23_M(reader, 14, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &ln, NULL);
                        if (ln && wcscmp(ln, L"raw") == 0) {
                            hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
                            if (hr == 0) P23_M(reader, 16, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &val, NULL);
                            break;
                        }
                    }
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "nt=%u val=%s", nt, p23_wa(val, 24));
            PROBE_END();

            PROBE_BEGIN("p23.xmllite.reader_roundtrip_eof");
                for (int i = 0; i < 32; i++) {
                    hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
                    if (hr != 0) break;
                }
                BOOL eof = P23_M(reader, 25, BOOL, (void *))(reader);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "eof=%d", eof ? 1 : 0);
            PROBE_END();
        }

        /* UTF-8 BOM with non-ASCII (caf\xC3\xA9) */
        PROBE_BEGIN("p23.xmllite.utf8_bom");
            static const BYTE u8[] = {
                0xEF,0xBB,0xBF,'<','u','>','c','a','f',0xC3,0xA9,'<','/','u','>'
            };
            void *s8 = pMemStm(u8, sizeof(u8));
            UINT nt = 0;
            LPCWSTR val = NULL;
            UINT vlen = 0;
            HRESULT hr = P23_M(reader, 3, HRESULT, (void *, void *))(reader, s8);
            while (hr == 0) {
                hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
                if (hr == 0 && nt == 3) {
                    P23_M(reader, 16, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &val, &vlen);
                    break;
                }
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "len=%u c3=0x%04x", vlen, (val && vlen >= 4) ? val[3] : 0u);
            p23_rel(&s8);
        PROBE_END();

        /* UTF-16LE BOM */
        PROBE_BEGIN("p23.xmllite.utf16le_bom");
            static const WCHAR u16[] = { 0xFEFF, L'<',L'w',L'>',L'o',L'k',L'<',L'/',L'w',L'>' };
            void *s16 = pMemStm((const BYTE *)u16, sizeof(u16));
            UINT nt = 0;
            LPCWSTR ln = NULL, val = NULL;
            char ln_copy[16] = {0};
            HRESULT hr = P23_M(reader, 3, HRESULT, (void *, void *))(reader, s16);
            if (hr == 0) hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
            if (hr == 0) {
                P23_M(reader, 14, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &ln, NULL);
                snprintf(ln_copy, sizeof(ln_copy), "%s", p23_wa(ln, 8));
            }
            if (hr == 0) hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
            if (hr == 0) P23_M(reader, 16, HRESULT, (void *, LPCWSTR *, UINT *))(reader, &val, NULL);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ln=%s val=%s", ln_copy, p23_wa(val, 8));
            p23_rel(&s16);
        PROBE_END();

        /* Malformed: mismatched tags -> WC_E_ELEMENTMATCH (0xC00CEE3B) */
        PROBE_BEGIN("p23.xmllite.err_mismatch");
            static const char bad[] = "<a></b>";
            void *sb = pMemStm((const BYTE *)bad, (UINT)(sizeof(bad) - 1));
            UINT nt = 0;
            HRESULT hr = P23_M(reader, 3, HRESULT, (void *, void *))(reader, sb);
            for (int i = 0; i < 8 && hr == 0; i++)
                hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
            _ret = (uint32_t)hr;
            p23_rel(&sb);
        PROBE_END();

        /* Malformed: duplicate attribute -> WC_E_UNIQUEATTRIBUTE (0xC00CEE3C) */
        PROBE_BEGIN("p23.xmllite.err_dup_attr");
            static const char bad[] = "<a x=\"1\" x=\"2\"/>";
            void *sb = pMemStm((const BYTE *)bad, (UINT)(sizeof(bad) - 1));
            UINT nt = 0;
            HRESULT hr = P23_M(reader, 3, HRESULT, (void *, void *))(reader, sb);
            for (int i = 0; i < 8 && hr == 0; i++)
                hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
            _ret = (uint32_t)hr;
            p23_rel(&sb);
        PROBE_END();

        /* MaxElementDepth exceeded */
        PROBE_BEGIN("p23.xmllite.err_max_depth");
            static const char deep[] = "<a><b><c/></b></a>";
            void *sb = pMemStm((const BYTE *)deep, (UINT)(sizeof(deep) - 1));
            UINT nt = 0;
            P23_M(reader, 5, HRESULT, (void *, UINT, LONG_PTR))(reader, 6 /* MaxElementDepth */, 2);
            HRESULT hr = P23_M(reader, 3, HRESULT, (void *, void *))(reader, sb);
            for (int i = 0; i < 8 && hr == 0; i++)
                hr = P23_M(reader, 6, HRESULT, (void *, UINT *))(reader, &nt);
            _ret = (uint32_t)hr;
            p23_rel(&sb);
        PROBE_END();
    }

    p23_rel(&reader);
    p23_rel(&writer);
    p23_rel(&stm);
}

/* ================================================================== 2. msxml6.dll */

static const GUID p23_clsid_dom60  = {0x88d96a05,0xf192,0x11d4,{0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5}};
static const GUID p23_clsid_dom30  = {0xf5078f32,0xc551,0x11d3,{0x89,0xb9,0x00,0x00,0xf8,0x1f,0xe2,0x21}};
static const GUID p23_clsid_xsd60  = {0x88d96a07,0xf192,0x11d4,{0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5}};
static const GUID p23_clsid_sax60  = {0x88d96a0c,0xf192,0x11d4,{0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5}};
static const GUID p23_iid_domdoc3  = {0x2933bf96,0x7b36,0x11d2,{0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60}};
static const GUID p23_iid_domdoc2  = {0x2933bf95,0x7b36,0x11d2,{0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60}};
static const GUID p23_iid_xsdcol2  = {0x50ea08b0,0xdd1b,0x4664,{0x9a,0x50,0xc2,0xf4,0x0f,0x4b,0xd7,0x9a}};
static const GUID p23_iid_saxrdr   = {0xa4f96ed0,0xf829,0x476e,{0x81,0xc0,0xcd,0xc7,0xbd,0x2a,0x08,0x02}};
static const GUID p23_iid_saxch    = {0x1545cdfa,0x9e4e,0x4497,{0xa8,0xa4,0x2b,0xf7,0xd0,0x11,0x2c,0x44}};

typedef struct P23_SAX_CH P23_SAX_CH;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(P23_SAX_CH *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(P23_SAX_CH *);
    ULONG   (WINAPI *Release)(P23_SAX_CH *);
    HRESULT (WINAPI *putDocumentLocator)(P23_SAX_CH *, void *);
    HRESULT (WINAPI *startDocument)(P23_SAX_CH *);
    HRESULT (WINAPI *endDocument)(P23_SAX_CH *);
    HRESULT (WINAPI *startPrefixMapping)(P23_SAX_CH *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *endPrefixMapping)(P23_SAX_CH *, const WCHAR *, int);
    HRESULT (WINAPI *startElement)(P23_SAX_CH *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int, void *);
    HRESULT (WINAPI *endElement)(P23_SAX_CH *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *characters)(P23_SAX_CH *, const WCHAR *, int);
    HRESULT (WINAPI *ignorableWhitespace)(P23_SAX_CH *, const WCHAR *, int);
    HRESULT (WINAPI *processingInstruction)(P23_SAX_CH *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *skippedEntity)(P23_SAX_CH *, const WCHAR *, int);
} P23_SAX_CH_VTBL;

struct P23_SAX_CH {
    const P23_SAX_CH_VTBL *lpVtbl;
    int start_doc, end_doc, start_el, end_el;
    char text[32];
    size_t text_len;
};

static HRESULT WINAPI p23_sax_qi(P23_SAX_CH *s, const GUID *riid, void **ppv)
{
    if (!ppv) return (HRESULT)0x80004003u;
    if (memcmp(riid, &p23_iid_unknown, sizeof(GUID)) == 0 ||
        memcmp(riid, &p23_iid_saxch, sizeof(GUID)) == 0) {
        *ppv = s;
        return 0;
    }
    *ppv = NULL;
    return (HRESULT)0x80004002u;
}
static ULONG   WINAPI p23_sax_addref(P23_SAX_CH *s) { (void)s; return 1; }
static ULONG   WINAPI p23_sax_release(P23_SAX_CH *s) { (void)s; return 1; }
static HRESULT WINAPI p23_sax_loc(P23_SAX_CH *s, void *l) { (void)s; (void)l; return 0; }
static HRESULT WINAPI p23_sax_sdoc(P23_SAX_CH *s) { s->start_doc++; return 0; }
static HRESULT WINAPI p23_sax_edoc(P23_SAX_CH *s) { s->end_doc++; return 0; }
static HRESULT WINAPI p23_sax_spfx(P23_SAX_CH *s, const WCHAR *a, int b, const WCHAR *c, int d)
    { (void)s;(void)a;(void)b;(void)c;(void)d; return 0; }
static HRESULT WINAPI p23_sax_epfx(P23_SAX_CH *s, const WCHAR *a, int b) { (void)s;(void)a;(void)b; return 0; }
static HRESULT WINAPI p23_sax_sel(P23_SAX_CH *s, const WCHAR *a, int b, const WCHAR *c, int d, const WCHAR *e, int f, void *g)
    { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; s->start_el++; return 0; }
static HRESULT WINAPI p23_sax_eel(P23_SAX_CH *s, const WCHAR *a, int b, const WCHAR *c, int d, const WCHAR *e, int f)
    { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f; s->end_el++; return 0; }
static HRESULT WINAPI p23_sax_chars(P23_SAX_CH *s, const WCHAR *ch, int n)
{
    for (int i = 0; i < n && s->text_len < sizeof(s->text) - 1; i++)
        s->text[s->text_len++] = (ch[i] >= 32 && ch[i] < 127) ? (char)ch[i] : '.';
    s->text[s->text_len] = 0;
    return 0;
}
static HRESULT WINAPI p23_sax_ws(P23_SAX_CH *s, const WCHAR *a, int b) { (void)s;(void)a;(void)b; return 0; }
static HRESULT WINAPI p23_sax_pi(P23_SAX_CH *s, const WCHAR *a, int b, const WCHAR *c, int d)
    { (void)s;(void)a;(void)b;(void)c;(void)d; return 0; }
static HRESULT WINAPI p23_sax_skip(P23_SAX_CH *s, const WCHAR *a, int b) { (void)s;(void)a;(void)b; return 0; }

static const P23_SAX_CH_VTBL g_p23_sax_vtbl = {
    p23_sax_qi, p23_sax_addref, p23_sax_release, p23_sax_loc,
    p23_sax_sdoc, p23_sax_edoc, p23_sax_spfx, p23_sax_epfx,
    p23_sax_sel, p23_sax_eel, p23_sax_chars, p23_sax_ws, p23_sax_pi, p23_sax_skip
};

static void probe_p23_msxml(void)
{
    typedef HRESULT  (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef P23_BSTR (WINAPI *fn_SysAllocString)(const WCHAR *);
    typedef void     (WINAPI *fn_SysFreeString)(P23_BSTR);
    typedef HRESULT  (WINAPI *fn_VariantClear)(P23_VARIANT *);

    fn_CoCreateInstance pCCI = (fn_CoCreateInstance)gpa("ole32.dll", "CoCreateInstance");
    fn_SysAllocString   pBStr = (fn_SysAllocString)gpa("oleaut32.dll", "SysAllocString");
    fn_SysFreeString    pBFree = (fn_SysFreeString)gpa("oleaut32.dll", "SysFreeString");
    fn_VariantClear     pVClear = (fn_VariantClear)gpa("oleaut32.dll", "VariantClear");

    if (!pCCI || !pBStr || !pBFree || !pVClear) {
        p23_skip("p23.msxml.all", "ole32/oleaut32 missing");
        return;
    }

    void *doc = NULL, *doc30 = NULL;
    PROBE_BEGIN("p23.msxml.dom60_create");
        _ret = (uint32_t)pCCI(&p23_clsid_dom60, NULL, 1 /* CLSCTX_INPROC_SERVER */, &p23_iid_domdoc3, &doc);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", doc != NULL);
    PROBE_END();

    PROBE_BEGIN("p23.msxml.dom30_create");
        HRESULT hr = pCCI(&p23_clsid_dom30, NULL, 1, &p23_iid_domdoc2, &doc30);
        P23_VBOOL ok = 0;
        if (SUCCEEDED(hr) && doc30) {
            P23_BSTR xml = pBStr(L"<d3>ok</d3>");
            P23_M(doc30, 65, HRESULT, (void *, P23_BSTR, P23_VBOOL *))(doc30, xml, &ok);
            pBFree(xml);
        }
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", (int)ok);
        p23_rel(&doc30);
    PROBE_END();

    if (doc) {
        P23_M(doc, 63, HRESULT, (void *, P23_VBOOL))(doc, 0 /* put_async FALSE */);

        PROBE_BEGIN("p23.msxml.loadxml_valid");
            P23_VBOOL ok = 0;
            P23_BSTR xml = pBStr(L"<r xmlns:n='urn:t'><n:a k='1'>one</n:a><n:a k='2'>two</n:a></r>");
            _ret = (uint32_t)P23_M(doc, 65, HRESULT, (void *, P23_BSTR, P23_VBOOL *))(doc, xml, &ok);
            snprintf(_extra, sizeof(_extra), "ok=%d", (int)ok);
            pBFree(xml);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.set_sel_ns");
            P23_BSTR prop = pBStr(L"SelectionNamespaces");
            P23_VARIANT v = {0};
            v.vt = 8 /* VT_BSTR */;
            v.u.bstrVal = pBStr(L"xmlns:x='urn:t'");
            _ret = (uint32_t)P23_M(doc, 80, HRESULT, (void *, P23_BSTR, P23_VARIANT))(doc, prop, v);
            pBFree(v.u.bstrVal);
            pBFree(prop);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.select_single");
            void *node = NULL;
            P23_BSTR xp = pBStr(L"/r/x:a[@k='2']");
            P23_BSTR txt = NULL;
            HRESULT hr = P23_M(doc, 37, HRESULT, (void *, P23_BSTR, void **))(doc, xp, &node);
            if (hr == 0 && node)
                P23_M(node, 26, HRESULT, (void *, P23_BSTR *))(node, &txt);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "txt=%s", p23_wa(txt, 24));
            if (txt) pBFree(txt);
            pBFree(xp);
            p23_rel(&node);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.select_nodes");
            void *nl = NULL, *n0 = NULL, *n1 = NULL;
            P23_BSTR xp = pBStr(L"/r/x:a");
            P23_BSTR t0 = NULL, t1 = NULL;
            LONG cnt = -1;
            HRESULT hr = P23_M(doc, 36, HRESULT, (void *, P23_BSTR, void **))(doc, xp, &nl);
            if (hr == 0 && nl) {
                P23_M(nl, 8, HRESULT, (void *, LONG *))(nl, &cnt);
                if (cnt >= 2) {
                    P23_M(nl, 7, HRESULT, (void *, LONG, void **))(nl, 0, &n0);
                    P23_M(nl, 7, HRESULT, (void *, LONG, void **))(nl, 1, &n1);
                    if (n0) P23_M(n0, 26, HRESULT, (void *, P23_BSTR *))(n0, &t0);
                    if (n1) P23_M(n1, 26, HRESULT, (void *, P23_BSTR *))(n1, &t1);
                }
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "n=%ld t0=%s t1=%s", (long)cnt, p23_wa(t0, 12), p23_wa(t1, 12));
            if (t0) pBFree(t0);
            if (t1) pBFree(t1);
            p23_rel(&n0); p23_rel(&n1); p23_rel(&nl);
            pBFree(xp);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.select_miss");
            void *node = (void *)(uintptr_t)1;
            P23_BSTR xp = pBStr(L"/r/x:a[@k='9']");
            _ret = (uint32_t)P23_M(doc, 37, HRESULT, (void *, P23_BSTR, void **))(doc, xp, &node);
            snprintf(_extra, sizeof(_extra), "null=%d", node == NULL);
            if (node && node != (void *)(uintptr_t)1) p23_rel(&node);
            pBFree(xp);
        PROBE_END();

        void *elem = NULL;
        PROBE_BEGIN("p23.msxml.dom_create_elem");
            P23_BSTR tag = pBStr(L"child");
            P23_BSTR aname = pBStr(L"v");
            P23_VARIANT av = {0};
            av.vt = 8;
            av.u.bstrVal = pBStr(L"99");
            HRESULT h1 = P23_M(doc, 47, HRESULT, (void *, P23_BSTR, void **))(doc, tag, &elem);
            HRESULT h2 = elem ? P23_M(elem, 45, HRESULT, (void *, P23_BSTR, P23_VARIANT))(elem, aname, av) : (HRESULT)0x80004005u;
            _ret = (uint32_t)(FAILED(h1) ? h1 : h2);
            pBFree(av.u.bstrVal); pBFree(aname); pBFree(tag);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.dom_get_attr");
            P23_BSTR aname = pBStr(L"v");
            P23_VARIANT av = {0};
            HRESULT hr = elem ? P23_M(elem, 44, HRESULT, (void *, P23_BSTR, P23_VARIANT *))(elem, aname, &av) : (HRESULT)0x80004005u;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "vt=%u val=%s", av.vt, av.vt == 8 ? p23_wa(av.u.bstrVal, 16) : "-");
            pVClear(&av);
            pBFree(aname);
        PROBE_END();

        void *root = NULL;
        P23_M(doc, 45, HRESULT, (void *, void **))(doc, &root);

        PROBE_BEGIN("p23.msxml.dom_append_xml");
            void *appended = NULL;
            P23_BSTR xout = NULL;
            HRESULT hr = (root && elem) ? P23_M(root, 21, HRESULT, (void *, void *, void **))(root, elem, &appended) : (HRESULT)0x80004005u;
            if (SUCCEEDED(hr)) P23_M(doc, 34, HRESULT, (void *, P23_BSTR *))(doc, &xout);
            int has_child = xout && wcsstr(xout, L"<child v=\"99\"") != NULL;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "has_child=%d", has_child);
            if (xout) pBFree(xout);
            p23_rel(&appended);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.dom_remove_child");
            void *removed = NULL, *check = NULL;
            P23_BSTR xp = pBStr(L"/r/child");
            HRESULT h1 = (root && elem) ? P23_M(root, 20, HRESULT, (void *, void *, void **))(root, elem, &removed) : (HRESULT)0x80004005u;
            HRESULT h2 = P23_M(doc, 37, HRESULT, (void *, P23_BSTR, void **))(doc, xp, &check);
            _ret = (uint32_t)h1;
            snprintf(_extra, sizeof(_extra), "after=0x%lx null=%d", (unsigned long)h2, check == NULL);
            p23_rel(&removed); p23_rel(&check);
            pBFree(xp);
        PROBE_END();
        p23_rel(&root);
        p23_rel(&elem);

        /* XSLT 1.0 transformNode */
        void *xsl = NULL;
        pCCI(&p23_clsid_dom60, NULL, 1, &p23_iid_domdoc3, &xsl);
        if (xsl) {
            P23_M(xsl, 63, HRESULT, (void *, P23_VBOOL))(xsl, 0);
            PROBE_BEGIN("p23.msxml.xslt_load");
                P23_VBOOL ok = 0;
                P23_BSTR ss = pBStr(
                    L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform' xmlns:n='urn:t'>"
                    L"<xsl:output method='text'/>"
                    L"<xsl:template match='/r'><xsl:for-each select='n:a'><xsl:value-of select='.'/>"
                    L"<xsl:if test='position()!=last()'>|</xsl:if></xsl:for-each></xsl:template>"
                    L"</xsl:stylesheet>");
                _ret = (uint32_t)P23_M(xsl, 65, HRESULT, (void *, P23_BSTR, P23_VBOOL *))(xsl, ss, &ok);
                snprintf(_extra, sizeof(_extra), "ok=%d", (int)ok);
                pBFree(ss);
            PROBE_END();

            PROBE_BEGIN("p23.msxml.xslt_transform");
                P23_BSTR res = NULL;
                _ret = (uint32_t)P23_M(doc, 35, HRESULT, (void *, void *, P23_BSTR *))(doc, xsl, &res);
                snprintf(_extra, sizeof(_extra), "out=%s", p23_wa(res, 32));
                if (res) pBFree(res);
            PROBE_END();
            p23_rel(&xsl);
        } else {
            p23_skip("p23.msxml.xslt_load", "dom60 alloc failed");
            p23_skip("p23.msxml.xslt_transform", "dom60 alloc failed");
        }

        /* Invalid XML + parseError */
        PROBE_BEGIN("p23.msxml.loadxml_invalid");
            P23_VBOOL ok = -1;
            P23_BSTR bad = pBStr(L"<r>\n  <a></r>");
            _ret = (uint32_t)P23_M(doc, 65, HRESULT, (void *, P23_BSTR, P23_VBOOL *))(doc, bad, &ok);
            snprintf(_extra, sizeof(_extra), "ok=%d", (int)ok);
            pBFree(bad);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.parse_error_info");
            void *pe = NULL;
            LONG ec = 0, ln = 0, lp = 0;
            HRESULT hr = P23_M(doc, 60, HRESULT, (void *, void **))(doc, &pe);
            if (SUCCEEDED(hr) && pe) {
                P23_M(pe, 7, HRESULT, (void *, LONG *))(pe, &ec);
                P23_M(pe, 11, HRESULT, (void *, LONG *))(pe, &ln);
                P23_M(pe, 12, HRESULT, (void *, LONG *))(pe, &lp);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ec=0x%lx line=%ld pos=%ld", (unsigned long)(uint32_t)ec, (long)ln, (long)lp);
            p23_rel(&pe);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.dom_null_arg");
            _ret = (uint32_t)P23_M(doc, 65, HRESULT, (void *, P23_BSTR, P23_VBOOL *))(doc, NULL, NULL);
        PROBE_END();
    }

    /* XSD Schema Cache validation */
    void *sc = NULL, *sdoc = NULL, *vdoc = NULL;
    PROBE_BEGIN("p23.msxml.xsd_cache_create");
        _ret = (uint32_t)pCCI(&p23_clsid_xsd60, NULL, 1, &p23_iid_xsdcol2, &sc);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", sc != NULL);
    PROBE_END();

    if (sc) {
        pCCI(&p23_clsid_dom60, NULL, 1, &p23_iid_domdoc3, &sdoc);
        pCCI(&p23_clsid_dom60, NULL, 1, &p23_iid_domdoc3, &vdoc);
        if (sdoc && vdoc) {
            P23_M(sdoc, 63, HRESULT, (void *, P23_VBOOL))(sdoc, 0);
            P23_M(vdoc, 63, HRESULT, (void *, P23_VBOOL))(vdoc, 0);
            P23_VBOOL sok = 0;
            P23_BSTR xsd = pBStr(
                L"<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:v' elementFormDefault='qualified'>"
                L"<xs:element name='item'><xs:complexType><xs:sequence>"
                L"<xs:element name='n' type='xs:int'/>"
                L"</xs:sequence></xs:complexType></xs:element></xs:schema>");
            P23_M(sdoc, 65, HRESULT, (void *, P23_BSTR, P23_VBOOL *))(sdoc, xsd, &sok);
            pBFree(xsd);

            PROBE_BEGIN("p23.msxml.xsd_cache_add");
                P23_BSTR uri = pBStr(L"urn:v");
                P23_VARIANT sv = {0};
                LONG len = -1;
                sv.vt = 13 /* VT_UNKNOWN */;
                sv.u.punkVal = sdoc;
                HRESULT hr = P23_M(sc, 7, HRESULT, (void *, P23_BSTR, P23_VARIANT))(sc, uri, sv);
                P23_M(sc, 10, HRESULT, (void *, LONG *))(sc, &len);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "len=%ld", (long)len);
                pBFree(uri);
            PROBE_END();

            P23_VARIANT scv = {0};
            scv.vt = 13 /* VT_UNKNOWN */;
            scv.u.punkVal = sc;
            P23_M(vdoc, 78, HRESULT, (void *, P23_VARIANT))(vdoc, scv); /* putref_schemas */

            PROBE_BEGIN("p23.msxml.xsd_valid_doc");
                P23_VBOOL ok = 0;
                void *pe = NULL;
                LONG ec = -1;
                P23_BSTR x = pBStr(L"<item xmlns='urn:v'><n>7</n></item>");
                HRESULT h1 = P23_M(vdoc, 65, HRESULT, (void *, P23_BSTR, P23_VBOOL *))(vdoc, x, &ok);
                HRESULT h2 = P23_M(vdoc, 79, HRESULT, (void *, void **))(vdoc, &pe);
                if (pe) P23_M(pe, 7, HRESULT, (void *, LONG *))(pe, &ec);
                _ret = (uint32_t)h1;
                snprintf(_extra, sizeof(_extra), "ok=%d vhr=0x%lx ec=%ld", (int)ok, (unsigned long)h2, (long)ec);
                p23_rel(&pe); pBFree(x);
            PROBE_END();

            PROBE_BEGIN("p23.msxml.xsd_invalid_doc");
                P23_VBOOL ok = -1;
                void *pe = NULL;
                LONG ec = 0;
                P23_BSTR x = pBStr(L"<item xmlns='urn:v'><n>notanint</n></item>");
                HRESULT h1 = P23_M(vdoc, 65, HRESULT, (void *, P23_BSTR, P23_VBOOL *))(vdoc, x, &ok);
                P23_M(vdoc, 60, HRESULT, (void *, void **))(vdoc, &pe);
                if (pe) P23_M(pe, 7, HRESULT, (void *, LONG *))(pe, &ec);
                _ret = (uint32_t)h1;
                snprintf(_extra, sizeof(_extra), "ok=%d fail=%d", (int)ok, ec != 0);
                p23_rel(&pe); pBFree(x);
            PROBE_END();
        }
        p23_rel(&vdoc); p23_rel(&sdoc); p23_rel(&sc);
    }

    /* SAXXMLReader60 */
    void *sax = NULL;
    PROBE_BEGIN("p23.msxml.sax_create");
        _ret = (uint32_t)pCCI(&p23_clsid_sax60, NULL, 1, &p23_iid_saxrdr, &sax);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", sax != NULL);
    PROBE_END();

    if (sax) {
        P23_SAX_CH ch = {0};
        ch.lpVtbl = &g_p23_sax_vtbl;

        PROBE_BEGIN("p23.msxml.sax_put_handler");
            _ret = (uint32_t)P23_M(sax, 10, HRESULT, (void *, void *))(sax, &ch);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.sax_feature");
            P23_VBOOL fv = 0;
            _ret = (uint32_t)P23_M(sax, 3, HRESULT, (void *, LPCWSTR, P23_VBOOL *))(
                sax, L"http://xml.org/sax/features/namespaces", &fv);
            snprintf(_extra, sizeof(_extra), "fv=%d", (int)fv);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.sax_parse_valid");
            P23_VARIANT vin = {0};
            vin.vt = 8;
            vin.u.bstrVal = pBStr(L"<s a='1'><c>hi</c></s>");
            _ret = (uint32_t)P23_M(sax, 19, HRESULT, (void *, P23_VARIANT))(sax, vin);
            snprintf(_extra, sizeof(_extra), "sd=%d ed=%d se=%d ee=%d txt=%s",
                     ch.start_doc, ch.end_doc, ch.start_el, ch.end_el, ch.text);
            pBFree(vin.u.bstrVal);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.sax_parse_malformed");
            P23_VARIANT vin = {0};
            vin.vt = 8;
            vin.u.bstrVal = pBStr(L"<s><c></s>");
            HRESULT hr = P23_M(sax, 19, HRESULT, (void *, P23_VARIANT))(sax, vin);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "failed=%d", FAILED(hr) ? 1 : 0);
            pBFree(vin.u.bstrVal);
        PROBE_END();

        PROBE_BEGIN("p23.msxml.sax_parse_null");
            P23_VARIANT vin = {0};
            vin.vt = 0 /* VT_EMPTY */;
            _ret = (uint32_t)P23_M(sax, 19, HRESULT, (void *, P23_VARIANT))(sax, vin);
        PROBE_END();

        P23_M(sax, 10, HRESULT, (void *, void *))(sax, NULL);
        p23_rel(&sax);
    }

    p23_rel(&doc);
}

/* ================================================================== 3. webservices.dll */

typedef struct {
    ULONG length;
    BYTE *bytes;
    void *dictionary;
    ULONG id;
} P23_WS_STR;

typedef struct {
    ULONG length;
    BYTE *bytes;
} P23_WS_BYTES;

typedef struct {
    ULONG encodingType;
    ULONG charSet;
} P23_WS_WRITER_TEXT_ENC;

typedef struct {
    ULONG encodingType;
    void *staticDictionary;
    void *dynamicStringCallback;
    void *dynamicStringCallbackState;
} P23_WS_WRITER_BIN_ENC;

typedef struct {
    ULONG outputType;
} P23_WS_WRITER_BUF_OUT;

typedef struct {
    ULONG encodingType;
    ULONG charSet;
} P23_WS_READER_TEXT_ENC;

typedef struct {
    ULONG encodingType;
    void *staticDictionary;
    void *dynamicDictionary;
} P23_WS_READER_BIN_ENC;

typedef struct {
    ULONG inputType;
    void *encodedData;
    ULONG encodedDataSize;
} P23_WS_READER_BUF_IN;

typedef struct {
    ULONG nodeType;
} P23_WS_XML_NODE;

typedef struct {
    P23_WS_XML_NODE node;
    P23_WS_STR     *prefix;
    P23_WS_STR     *localName;
    P23_WS_STR     *ns;
    ULONG           attributeCount;
    void          **attributes;
    BOOL            isEmpty;
} P23_WS_XML_ELEM_NODE;

static void probe_p23_webservices(void)
{
    typedef HRESULT (WINAPI *fn_WsCreateError)(const void *, ULONG, void **);
    typedef HRESULT (WINAPI *fn_WsGetErrorProperty)(void *, ULONG, void *, ULONG);
    typedef HRESULT (WINAPI *fn_WsResetError)(void *);
    typedef void    (WINAPI *fn_WsFreeError)(void *);
    typedef HRESULT (WINAPI *fn_WsCreateHeap)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *fn_WsAlloc)(void *, SIZE_T, void **, void *);
    typedef HRESULT (WINAPI *fn_WsResetHeap)(void *, void *);
    typedef void    (WINAPI *fn_WsFreeHeap)(void *);
    typedef HRESULT (WINAPI *fn_WsCreateXmlBuffer)(void *, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *fn_WsCreateWriter)(const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *fn_WsSetOutput)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_WsSetOutputToBuffer)(void *, void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_WsWriteStartElement)(void *, const P23_WS_STR *, const P23_WS_STR *, const P23_WS_STR *, void *);
    typedef HRESULT (WINAPI *fn_WsWriteChars)(void *, const WCHAR *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_WsWriteEndElement)(void *, void *);
    typedef HRESULT (WINAPI *fn_WsFlushWriter)(void *, ULONG, const void *, void *);
    typedef HRESULT (WINAPI *fn_WsGetWriterProperty)(void *, ULONG, void *, ULONG, void *);
    typedef void    (WINAPI *fn_WsFreeWriter)(void *);
    typedef HRESULT (WINAPI *fn_WsCreateReader)(const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *fn_WsSetInput)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_WsSetInputToBuffer)(void *, void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_WsMoveReader)(void *, ULONG, BOOL *, void *);
    typedef HRESULT (WINAPI *fn_WsReadToStartElement)(void *, const P23_WS_STR *, const P23_WS_STR *, BOOL *, void *);
    typedef HRESULT (WINAPI *fn_WsGetReaderNode)(void *, const P23_WS_XML_NODE **, void *);
    typedef HRESULT (WINAPI *fn_WsReadStartElement)(void *, void *);
    typedef HRESULT (WINAPI *fn_WsReadChars)(void *, WCHAR *, ULONG, ULONG *, void *);
    typedef HRESULT (WINAPI *fn_WsReadEndElement)(void *, void *);
    typedef HRESULT (WINAPI *fn_WsReadNode)(void *, void *);
    typedef void    (WINAPI *fn_WsFreeReader)(void *);
    typedef HRESULT (WINAPI *fn_WsCreateMessage)(ULONG, ULONG, const void *, ULONG, void **, void *);
    typedef void    (WINAPI *fn_WsFreeMessage)(void *);

    fn_WsCreateError       pCreateErr  = (fn_WsCreateError)gpa("webservices.dll", "WsCreateError");
    fn_WsGetErrorProperty  pGetErrProp = (fn_WsGetErrorProperty)gpa("webservices.dll", "WsGetErrorProperty");
    fn_WsResetError        pResetErr   = (fn_WsResetError)gpa("webservices.dll", "WsResetError");
    fn_WsFreeError         pFreeErr    = (fn_WsFreeError)gpa("webservices.dll", "WsFreeError");
    fn_WsCreateHeap        pCreateHeap = (fn_WsCreateHeap)gpa("webservices.dll", "WsCreateHeap");
    fn_WsAlloc             pAlloc      = (fn_WsAlloc)gpa("webservices.dll", "WsAlloc");
    fn_WsResetHeap         pResetHeap  = (fn_WsResetHeap)gpa("webservices.dll", "WsResetHeap");
    fn_WsFreeHeap          pFreeHeap   = (fn_WsFreeHeap)gpa("webservices.dll", "WsFreeHeap");
    fn_WsCreateXmlBuffer   pCreateXBuf = (fn_WsCreateXmlBuffer)gpa("webservices.dll", "WsCreateXmlBuffer");
    fn_WsCreateWriter      pCreateW    = (fn_WsCreateWriter)gpa("webservices.dll", "WsCreateWriter");
    fn_WsSetOutput         pSetOut     = (fn_WsSetOutput)gpa("webservices.dll", "WsSetOutput");
    fn_WsSetOutputToBuffer pSetOutBuf  = (fn_WsSetOutputToBuffer)gpa("webservices.dll", "WsSetOutputToBuffer");
    fn_WsWriteStartElement pWStartEl   = (fn_WsWriteStartElement)gpa("webservices.dll", "WsWriteStartElement");
    fn_WsWriteChars        pWChars     = (fn_WsWriteChars)gpa("webservices.dll", "WsWriteChars");
    fn_WsWriteEndElement   pWEndEl     = (fn_WsWriteEndElement)gpa("webservices.dll", "WsWriteEndElement");
    fn_WsFlushWriter       pFlushW     = (fn_WsFlushWriter)gpa("webservices.dll", "WsFlushWriter");
    fn_WsGetWriterProperty pGetWProp   = (fn_WsGetWriterProperty)gpa("webservices.dll", "WsGetWriterProperty");
    fn_WsFreeWriter        pFreeW      = (fn_WsFreeWriter)gpa("webservices.dll", "WsFreeWriter");
    fn_WsCreateReader      pCreateR    = (fn_WsCreateReader)gpa("webservices.dll", "WsCreateReader");
    fn_WsSetInput          pSetIn      = (fn_WsSetInput)gpa("webservices.dll", "WsSetInput");
    fn_WsSetInputToBuffer  pSetInBuf   = (fn_WsSetInputToBuffer)gpa("webservices.dll", "WsSetInputToBuffer");
    fn_WsMoveReader        pMoveR      = (fn_WsMoveReader)gpa("webservices.dll", "WsMoveReader");
    fn_WsReadToStartElement pReadToStart = (fn_WsReadToStartElement)gpa("webservices.dll", "WsReadToStartElement");
    fn_WsGetReaderNode     pGetNode    = (fn_WsGetReaderNode)gpa("webservices.dll", "WsGetReaderNode");
    fn_WsReadStartElement  pRStartEl   = (fn_WsReadStartElement)gpa("webservices.dll", "WsReadStartElement");
    fn_WsReadChars         pRChars     = (fn_WsReadChars)gpa("webservices.dll", "WsReadChars");
    fn_WsReadEndElement    pREndEl     = (fn_WsReadEndElement)gpa("webservices.dll", "WsReadEndElement");
    fn_WsReadNode          pReadNode   = (fn_WsReadNode)gpa("webservices.dll", "WsReadNode");
    fn_WsFreeReader        pFreeR      = (fn_WsFreeReader)gpa("webservices.dll", "WsFreeReader");
    fn_WsCreateMessage     pCreateMsg  = (fn_WsCreateMessage)gpa("webservices.dll", "WsCreateMessage");
    fn_WsFreeMessage       pFreeMsg    = (fn_WsFreeMessage)gpa("webservices.dll", "WsFreeMessage");

    if (!pCreateErr || !pCreateHeap || !pCreateW || !pCreateR || !pCreateMsg) {
        p23_skip("p23.ws.all", "webservices.dll missing");
        return;
    }

    void *err = NULL, *heap = NULL, *xbuf = NULL, *w = NULL, *r = NULL;

    PROBE_BEGIN("p23.ws.error_create");
        _ret = (uint32_t)pCreateErr(NULL, 0, &err);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", err != NULL);
    PROBE_END();

    PROBE_BEGIN("p23.ws.error_null_out");
        _ret = (uint32_t)pCreateErr(NULL, 0, NULL);
    PROBE_END();

    if (err) {
        PROBE_BEGIN("p23.ws.error_prop_count0");
            ULONG cnt = 99;
            _ret = (uint32_t)pGetErrProp(err, 0 /* STRING_COUNT */, &cnt, sizeof(cnt));
            snprintf(_extra, sizeof(_extra), "cnt=%lu", (unsigned long)cnt);
        PROBE_END();

        PROBE_BEGIN("p23.ws.error_reset");
            _ret = (uint32_t)pResetErr(err);
        PROBE_END();

        PROBE_BEGIN("p23.ws.error_bad_prop");
            ULONG cnt = 0;
            _ret = (uint32_t)pGetErrProp(err, 999, &cnt, sizeof(cnt));
        PROBE_END();
    }

    PROBE_BEGIN("p23.ws.heap_create");
        _ret = (uint32_t)pCreateHeap(65536, 0, NULL, 0, &heap, err);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", heap != NULL);
    PROBE_END();

    if (heap) {
        PROBE_BEGIN("p23.ws.heap_alloc");
            void *p = NULL;
            HRESULT hr = pAlloc(heap, 128, &p, err);
            int ok = 0;
            if (SUCCEEDED(hr) && p) {
                memset(p, 0x5A, 128);
                ok = (((BYTE *)p)[0] == 0x5A && ((BYTE *)p)[127] == 0x5A);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
        PROBE_END();

        PROBE_BEGIN("p23.ws.heap_alloc_too_big");
            void *p = NULL;
            _ret = (uint32_t)pAlloc(heap, 1024 * 1024, &p, err);
            if (err) pResetErr(err);
        PROBE_END();

        PROBE_BEGIN("p23.ws.heap_reset");
            void *p = NULL;
            HRESULT h1 = pResetHeap(heap, err);
            HRESULT h2 = pAlloc(heap, 64, &p, err);
            _ret = (uint32_t)(FAILED(h1) ? h1 : h2);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", p != NULL);
        PROBE_END();

        PROBE_BEGIN("p23.ws.xmlbuf_create");
            _ret = (uint32_t)pCreateXBuf(heap, NULL, 0, &xbuf, err);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", xbuf != NULL);
        PROBE_END();
    }

    PROBE_BEGIN("p23.ws.writer_null_out");
        _ret = (uint32_t)pCreateW(NULL, 0, NULL, err);
        if (err) pResetErr(err);
    PROBE_END();

    pCreateW(NULL, 0, &w, err);
    pCreateR(NULL, 0, &r, err);

    if (w && r && xbuf) {
        static BYTE s_doc[] = "doc", s_ns[] = "urn:w", s_msg[] = "msg", s_bin[] = "bin";
        P23_WS_STR ws_doc = { 3, s_doc, NULL, 0 };
        P23_WS_STR ws_ns  = { 5, s_ns,  NULL, 0 };
        P23_WS_STR ws_empty = { 0, NULL, NULL, 0 };
        P23_WS_STR ws_msg = { 3, s_msg, NULL, 0 };
        P23_WS_STR ws_bin = { 3, s_bin, NULL, 0 };

        PROBE_BEGIN("p23.ws.buf_write");
            HRESULT h1 = pSetOutBuf(w, xbuf, NULL, 0, err);
            HRESULT h2 = SUCCEEDED(h1) ? pWStartEl(w, NULL, &ws_doc, &ws_ns, err) : h1;
            HRESULT h3 = SUCCEEDED(h2) ? pWChars(w, L"payload", 7, err) : h2;
            HRESULT h4 = SUCCEEDED(h3) ? pWEndEl(w, err) : h3;
            HRESULT h5 = SUCCEEDED(h4) ? pFlushW(w, 0, NULL, err) : h4;
            _ret = (uint32_t)h5;
        PROBE_END();

        PROBE_BEGIN("p23.ws.buf_read_elem");
            BOOL found = FALSE;
            const P23_WS_XML_NODE *nd = NULL;
            HRESULT h1 = pSetInBuf(r, xbuf, NULL, 0, err);
            HRESULT h2 = SUCCEEDED(h1) ? pMoveR(r, 0 /* ROOT_ELEMENT */, &found, err) : h1;
            HRESULT h3 = SUCCEEDED(h2) ? pGetNode(r, &nd, err) : h2;
            _ret = (uint32_t)h3;
            if (SUCCEEDED(h3) && nd && nd->nodeType == 1) {
                const P23_WS_XML_ELEM_NODE *en = (const P23_WS_XML_ELEM_NODE *)nd;
                snprintf(_extra, sizeof(_extra), "found=%d t=%lu ln=%s ns=%s",
                         found ? 1 : 0, (unsigned long)nd->nodeType,
                         en->localName ? p23_ca((const char *)en->localName->bytes, en->localName->length) : "-",
                         en->ns ? p23_ca((const char *)en->ns->bytes, en->ns->length) : "-");
            } else {
                snprintf(_extra, sizeof(_extra), "found=%d t=%lu", found ? 1 : 0, nd ? (unsigned long)nd->nodeType : 0ul);
            }
        PROBE_END();

        PROBE_BEGIN("p23.ws.buf_read_chars");
            WCHAR cbuf[32] = {0};
            ULONG nch = 0;
            HRESULT h1 = pRStartEl(r, err);
            HRESULT h2 = SUCCEEDED(h1) ? pRChars(r, cbuf, 31, &nch, err) : h1;
            HRESULT h3 = SUCCEEDED(h2) ? pREndEl(r, err) : h2;
            _ret = (uint32_t)h3;
            snprintf(_extra, sizeof(_extra), "n=%lu txt=%s", (unsigned long)nch, p23_wa(cbuf, nch));
        PROBE_END();

        /* Text XML encoding roundtrip */
        P23_WS_BYTES txt_bytes = {0};
        BYTE txt_copy[256] = {0};
        ULONG txt_len = 0;
        PROBE_BEGIN("p23.ws.text_write");
            P23_WS_WRITER_TEXT_ENC tenc = { 1 /* TEXT */, 1 /* UTF8 */ };
            P23_WS_WRITER_BUF_OUT  bout = { 1 /* BUFFER */ };
            HRESULT h1 = pSetOut(w, &tenc, &bout, NULL, 0, err);
            HRESULT h2 = SUCCEEDED(h1) ? pWStartEl(w, NULL, &ws_msg, &ws_empty, err) : h1;
            HRESULT h3 = SUCCEEDED(h2) ? pWChars(w, L"hello", 5, err) : h2;
            HRESULT h4 = SUCCEEDED(h3) ? pWEndEl(w, err) : h3;
            HRESULT h5 = SUCCEEDED(h4) ? pFlushW(w, 0, NULL, err) : h4;
            HRESULT h6 = SUCCEEDED(h5) ? pGetWProp(w, 9 /* BYTES */, &txt_bytes, sizeof(txt_bytes), err) : h5;
            if (SUCCEEDED(h6) && txt_bytes.bytes && txt_bytes.length < sizeof(txt_copy)) {
                memcpy(txt_copy, txt_bytes.bytes, txt_bytes.length);
                txt_len = txt_bytes.length;
            }
            _ret = (uint32_t)h6;
            snprintf(_extra, sizeof(_extra), "len=%lu xml=%s", (unsigned long)txt_len, p23_ca((char *)txt_copy, txt_len));
        PROBE_END();

        PROBE_BEGIN("p23.ws.text_read");
            P23_WS_READER_TEXT_ENC renc = { 1 /* TEXT */, 1 /* UTF8 */ };
            P23_WS_READER_BUF_IN   rin  = { 1 /* BUFFER */, txt_copy, txt_len };
            WCHAR cbuf[32] = {0};
            ULONG nch = 0;
            BOOL found = FALSE;
            void *r2 = NULL;
            HRESULT h0 = pCreateR(NULL, 0, &r2, err);
            HRESULT h1 = SUCCEEDED(h0) ? pSetIn(r2, &renc, &rin, NULL, 0, err) : h0;
            /* WsSetInput is forward-only; WsMoveReader fails with WS_E_INVALID_OPERATION */
            HRESULT h2 = SUCCEEDED(h1) ? (pReadToStart ? pReadToStart(r2, NULL, NULL, &found, err) : pReadNode(r2, err)) : h1;
            HRESULT h3 = SUCCEEDED(h2) ? pRStartEl(r2, err) : h2;
            HRESULT h4 = SUCCEEDED(h3) ? pRChars(r2, cbuf, 31, &nch, err) : h3;
            HRESULT h5 = SUCCEEDED(h4) ? pREndEl(r2, err) : h4;
            _ret = (uint32_t)h5;
            snprintf(_extra, sizeof(_extra), "n=%lu txt=%s", (unsigned long)nch, p23_wa(cbuf, nch));
            if (r2) pFreeR(r2);
            if (FAILED(h5) && err) pResetErr(err);
        PROBE_END();

        /* Binary XML encoding roundtrip (WS_XML_WRITER_BINARY_ENCODING) */
        P23_WS_BYTES bin_bytes = {0};
        BYTE bin_copy[256] = {0};
        ULONG bin_len = 0;
        PROBE_BEGIN("p23.ws.bin_write");
            P23_WS_WRITER_BIN_ENC benc = { 2 /* BINARY */, NULL, NULL, NULL };
            P23_WS_WRITER_BUF_OUT bout = { 1 /* BUFFER */ };
            HRESULT h1 = pSetOut(w, &benc, &bout, NULL, 0, err);
            HRESULT h2 = SUCCEEDED(h1) ? pWStartEl(w, NULL, &ws_bin, &ws_empty, err) : h1;
            HRESULT h3 = SUCCEEDED(h2) ? pWChars(w, L"data123", 7, err) : h2;
            HRESULT h4 = SUCCEEDED(h3) ? pWEndEl(w, err) : h3;
            HRESULT h5 = SUCCEEDED(h4) ? pFlushW(w, 0, NULL, err) : h4;
            HRESULT h6 = SUCCEEDED(h5) ? pGetWProp(w, 9 /* BYTES */, &bin_bytes, sizeof(bin_bytes), err) : h5;
            if (SUCCEEDED(h6) && bin_bytes.bytes && bin_bytes.length < sizeof(bin_copy)) {
                memcpy(bin_copy, bin_bytes.bytes, bin_bytes.length);
                bin_len = bin_bytes.length;
            }
            _ret = (uint32_t)h6;
            snprintf(_extra, sizeof(_extra), "gt0=%d not_lt=%d", bin_len > 0, (bin_len > 0 && bin_copy[0] != '<'));
            if (FAILED(h6) && err) pResetErr(err);
        PROBE_END();

        PROBE_BEGIN("p23.ws.bin_read");
            P23_WS_READER_BIN_ENC renc = { 2 /* BINARY */, NULL, NULL };
            P23_WS_READER_BUF_IN  rin  = { 1 /* BUFFER */, bin_copy, bin_len };
            WCHAR cbuf[32] = {0};
            ULONG nch = 0;
            BOOL found = FALSE;
            void *r2 = NULL;
            HRESULT h0 = pCreateR(NULL, 0, &r2, err);
            HRESULT h1 = SUCCEEDED(h0) ? pSetIn(r2, &renc, &rin, NULL, 0, err) : h0;
            HRESULT h2 = SUCCEEDED(h1) ? (pReadToStart ? pReadToStart(r2, NULL, NULL, &found, err) : pReadNode(r2, err)) : h1;
            HRESULT h3 = SUCCEEDED(h2) ? pRStartEl(r2, err) : h2;
            HRESULT h4 = SUCCEEDED(h3) ? pRChars(r2, cbuf, 31, &nch, err) : h3;
            HRESULT h5 = SUCCEEDED(h4) ? pREndEl(r2, err) : h4;
            _ret = (uint32_t)h5;
            snprintf(_extra, sizeof(_extra), "n=%lu txt=%s", (unsigned long)nch, p23_wa(cbuf, nch));
            if (r2) pFreeR(r2);
            if (FAILED(h5) && err) pResetErr(err);
        PROBE_END();

        /* Malformed text XML -> WS_E_INVALID_FORMAT */
        PROBE_BEGIN("p23.ws.text_malformed");
            static char bad[] = "<a></b>";
            P23_WS_READER_TEXT_ENC renc = { 1, 1 };
            P23_WS_READER_BUF_IN   rin  = { 1, bad, (ULONG)(sizeof(bad) - 1) };
            void *r2 = NULL;
            HRESULT hr = pCreateR(NULL, 0, &r2, err);
            if (SUCCEEDED(hr)) hr = pSetIn(r2, &renc, &rin, NULL, 0, err);
            for (int i = 0; i < 6 && SUCCEEDED(hr); i++) hr = pReadNode(r2, err);
            _ret = (uint32_t)hr;
            if (r2) pFreeR(r2);
            if (err) pResetErr(err);
        PROBE_END();
    }

    PROBE_BEGIN("p23.ws.msg_create_soap12");
        void *msg = NULL;
        _ret = (uint32_t)pCreateMsg(2 /* SOAP_1_2 */, 2 /* ADDR_1_0 */, NULL, 0, &msg, err);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", msg != NULL);
        if (msg) pFreeMsg(msg);
    PROBE_END();

    PROBE_BEGIN("p23.ws.msg_create_none");
        void *msg = NULL;
        _ret = (uint32_t)pCreateMsg(3 /* NONE */, 3 /* TRANSPORT */, NULL, 0, &msg, err);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", msg != NULL);
        if (msg) pFreeMsg(msg);
    PROBE_END();

    PROBE_BEGIN("p23.ws.msg_bad_ver");
        void *msg = NULL;
        _ret = (uint32_t)pCreateMsg(99, 99, NULL, 0, &msg, err);
        if (msg) pFreeMsg(msg);
        if (err) pResetErr(err);
    PROBE_END();

    if (r) pFreeR(r);
    if (w) pFreeW(w);
    if (heap) pFreeHeap(heap);
    if (err) pFreeErr(err);
}

/* ================================================================== 4. winsqlite3.dll */

static void probe_p23_sqlite(void)
{
    typedef int          (WINAPI *fn_libver)(void);
    typedef int          (WINAPI *fn_open)(const char *, void **);
    typedef int          (WINAPI *fn_close)(void *);
    typedef int          (WINAPI *fn_exec)(void *, const char *, void *, void *, char **);
    typedef void         (WINAPI *fn_free)(void *);
    typedef int          (WINAPI *fn_prep)(void *, const char *, int, void **, const char **);
    typedef int          (WINAPI *fn_bind_int)(void *, int, int);
    typedef int          (WINAPI *fn_bind_text)(void *, int, const char *, int, void *);
    typedef int          (WINAPI *fn_bind_blob)(void *, int, const void *, int, void *);
    typedef int          (WINAPI *fn_step)(void *);
    typedef int          (WINAPI *fn_reset)(void *);
    typedef int          (WINAPI *fn_finalize)(void *);
    typedef int          (WINAPI *fn_col_int)(void *, int);
    typedef const BYTE * (WINAPI *fn_col_text)(void *, int);
    typedef const void * (WINAPI *fn_col_blob)(void *, int);
    typedef int          (WINAPI *fn_col_bytes)(void *, int);
    typedef int          (WINAPI *fn_changes)(void *);
    typedef int          (WINAPI *fn_ext_err)(void *);

    fn_libver    pVer   = (fn_libver)gpa("winsqlite3.dll", "sqlite3_libversion_number");
    fn_open      pOpen  = (fn_open)gpa("winsqlite3.dll", "sqlite3_open");
    fn_close     pClose = (fn_close)gpa("winsqlite3.dll", "sqlite3_close");
    fn_exec      pExec  = (fn_exec)gpa("winsqlite3.dll", "sqlite3_exec");
    fn_free      pFree  = (fn_free)gpa("winsqlite3.dll", "sqlite3_free");
    fn_prep      pPrep  = (fn_prep)gpa("winsqlite3.dll", "sqlite3_prepare_v2");
    fn_bind_int  pBInt  = (fn_bind_int)gpa("winsqlite3.dll", "sqlite3_bind_int");
    fn_bind_text pBTxt  = (fn_bind_text)gpa("winsqlite3.dll", "sqlite3_bind_text");
    fn_bind_blob pBBlob = (fn_bind_blob)gpa("winsqlite3.dll", "sqlite3_bind_blob");
    fn_step      pStep  = (fn_step)gpa("winsqlite3.dll", "sqlite3_step");
    fn_reset     pReset = (fn_reset)gpa("winsqlite3.dll", "sqlite3_reset");
    fn_finalize  pFin   = (fn_finalize)gpa("winsqlite3.dll", "sqlite3_finalize");
    fn_col_int   pCInt  = (fn_col_int)gpa("winsqlite3.dll", "sqlite3_column_int");
    fn_col_text  pCTxt  = (fn_col_text)gpa("winsqlite3.dll", "sqlite3_column_text");
    fn_col_blob  pCBlob = (fn_col_blob)gpa("winsqlite3.dll", "sqlite3_column_blob");
    fn_col_bytes pCByt  = (fn_col_bytes)gpa("winsqlite3.dll", "sqlite3_column_bytes");
    fn_changes   pChg   = (fn_changes)gpa("winsqlite3.dll", "sqlite3_changes");
    fn_ext_err   pExtE  = (fn_ext_err)gpa("winsqlite3.dll", "sqlite3_extended_errcode");

    if (!pVer || !pOpen || !pClose || !pExec || !pPrep || !pStep || !pFin) {
        p23_skip("p23.sqlite.all", "winsqlite3.dll missing");
        return;
    }

    PROBE_BEGIN("p23.sqlite.version");
        int v = pVer();
        _ret = (uint32_t)(v >= 3000000);
        snprintf(_extra, sizeof(_extra), "ge3m=%d", v >= 3000000);
    PROBE_END();

    void *db = NULL;
    PROBE_BEGIN("p23.sqlite.open_mem");
        _ret = (uint32_t)pOpen(":memory:", &db);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", db != NULL);
    PROBE_END();

    if (db) {
        char *emsg = NULL;
        PROBE_BEGIN("p23.sqlite.create_table");
            _ret = (uint32_t)pExec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT UNIQUE, raw BLOB);", NULL, NULL, &emsg);
            if (emsg && pFree) { pFree(emsg); emsg = NULL; }
        PROBE_END();

        void *st = NULL;
        static const BYTE blob4[4] = { 0xDE, 0xAD, 0xBE, 0xEF };

        PROBE_BEGIN("p23.sqlite.prepare_insert");
            _ret = (uint32_t)pPrep(db, "INSERT INTO t(id, name, raw) VALUES(?, ?, ?);", -1, &st, NULL);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", st != NULL);
        PROBE_END();

        if (st) {
            PROBE_BEGIN("p23.sqlite.bind_int");
                _ret = (uint32_t)pBInt(st, 1, 10);
            PROBE_END();

            PROBE_BEGIN("p23.sqlite.bind_text");
                _ret = (uint32_t)pBTxt(st, 2, "alpha", -1, NULL);
            PROBE_END();

            PROBE_BEGIN("p23.sqlite.bind_blob");
                _ret = (uint32_t)pBBlob(st, 3, blob4, 4, NULL);
            PROBE_END();

            PROBE_BEGIN("p23.sqlite.step_insert");
                _ret = (uint32_t)pStep(st);
                snprintf(_extra, sizeof(_extra), "chg=%d", pChg(db));
            PROBE_END();

            PROBE_BEGIN("p23.sqlite.unique_violation");
                pReset(st);
                pBInt(st, 1, 11);
                pBTxt(st, 2, "alpha", -1, NULL);
                pBBlob(st, 3, blob4, 4, NULL);
                _ret = (uint32_t)pStep(st);
                snprintf(_extra, sizeof(_extra), "ext=%d", pExtE ? pExtE(db) : 0);
            PROBE_END();

            PROBE_BEGIN("p23.sqlite.bind_range");
                pReset(st);
                _ret = (uint32_t)pBInt(st, 99, 1);
            PROBE_END();

            pFin(st);
            st = NULL;
        }

        PROBE_BEGIN("p23.sqlite.select_row");
            int r1 = pPrep(db, "SELECT id, name, raw FROM t WHERE id=?;", -1, &st, NULL);
            int r2 = (r1 == 0 && st) ? pBInt(st, 1, 10) : r1;
            _ret = (uint32_t)((r2 == 0 && st) ? pStep(st) : r2);
        PROBE_END();

        if (st) {
            PROBE_BEGIN("p23.sqlite.col_values");
                int id = pCInt(st, 0);
                const char *nm = (const char *)pCTxt(st, 1);
                int bl = pCByt(st, 2);
                const void *bp = pCBlob(st, 2);
                int bmatch = (bl == 4 && bp && memcmp(bp, blob4, 4) == 0);
                _ret = (uint32_t)(id == 10 && nm && strcmp(nm, "alpha") == 0 && bmatch);
                snprintf(_extra, sizeof(_extra), "id=%d nm=%s bl=%d bm=%d", id, p23_ca(nm, 16), bl, bmatch);
            PROBE_END();

            PROBE_BEGIN("p23.sqlite.select_done");
                _ret = (uint32_t)pStep(st);
            PROBE_END();

            pFin(st);
            st = NULL;
        }

        PROBE_BEGIN("p23.sqlite.tx_rollback");
            pExec(db, "BEGIN; INSERT INTO t(id,name) VALUES(20,'tmp'); ROLLBACK;", NULL, NULL, NULL);
            int cnt = -1;
            if (pPrep(db, "SELECT COUNT(*) FROM t;", -1, &st, NULL) == 0 && st) {
                if (pStep(st) == 100) cnt = pCInt(st, 0);
                pFin(st); st = NULL;
            }
            _ret = (uint32_t)cnt;
        PROBE_END();

        PROBE_BEGIN("p23.sqlite.tx_commit");
            pExec(db, "BEGIN; INSERT INTO t(id,name) VALUES(21,'beta'); COMMIT;", NULL, NULL, NULL);
            int cnt = -1;
            if (pPrep(db, "SELECT COUNT(*) FROM t;", -1, &st, NULL) == 0 && st) {
                if (pStep(st) == 100) cnt = pCInt(st, 0);
                pFin(st); st = NULL;
            }
            _ret = (uint32_t)cnt;
        PROBE_END();

        PROBE_BEGIN("p23.sqlite.changes_multi");
            int rc = pExec(db, "UPDATE t SET name = name || '!';", NULL, NULL, NULL);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "chg=%d", pChg(db));
        PROBE_END();

        PROBE_BEGIN("p23.sqlite.syntax_err");
            void *badst = NULL;
            _ret = (uint32_t)pPrep(db, "SELEC * FROM t;", -1, &badst, NULL);
            if (badst) pFin(badst);
        PROBE_END();

        PROBE_BEGIN("p23.sqlite.no_such_table");
            void *badst = NULL;
            _ret = (uint32_t)pPrep(db, "SELECT * FROM nope;", -1, &badst, NULL);
            if (badst) pFin(badst);
        PROBE_END();

        /* Unfinalized statement -> sqlite3_close returns SQLITE_BUSY (5) */
        void *hold = NULL;
        pPrep(db, "SELECT id FROM t;", -1, &hold, NULL);
        PROBE_BEGIN("p23.sqlite.close_busy");
            _ret = (uint32_t)pClose(db);
        PROBE_END();

        PROBE_BEGIN("p23.sqlite.finalize_and_close");
            int f1 = hold ? pFin(hold) : 0;
            int f2 = pClose(db);
            db = NULL;
            _ret = (uint32_t)(f1 ? f1 : f2);
        PROBE_END();
    }

    PROBE_BEGIN("p23.sqlite.close_null");
        _ret = (uint32_t)pClose(NULL);
    PROBE_END();

    PROBE_BEGIN("p23.sqlite.exec_null_db");
        _ret = (uint32_t)pExec(NULL, "SELECT 1;", NULL, NULL, NULL);
    PROBE_END();
}

/* ================================================================== 5. esent.dll */

typedef ULONG_PTR P23_JET_INST;
typedef ULONG_PTR P23_JET_SES;
typedef ULONG_PTR P23_JET_TBL;
typedef ULONG     P23_JET_DB;
typedef ULONG     P23_JET_COL;
typedef LONG      P23_JET_ERR;

typedef struct {
    ULONG       cbStruct;
    P23_JET_COL columnid;
    ULONG       coltyp;
    USHORT      wCountry;
    USHORT      langid;
    USHORT      cp;
    USHORT      wCollate;
    ULONG       cbMax;
    ULONG       grbit;
} P23_JET_COLUMNDEF;

static void probe_p23_esent(void)
{
    typedef P23_JET_ERR (WINAPI *fn_CreateInst)(P23_JET_INST *, LPCWSTR);
    typedef P23_JET_ERR (WINAPI *fn_SetSysParam)(P23_JET_INST *, P23_JET_SES, ULONG, ULONG_PTR, LPCWSTR);
    typedef P23_JET_ERR (WINAPI *fn_Init)(P23_JET_INST *);
    typedef P23_JET_ERR (WINAPI *fn_BeginSes)(P23_JET_INST, P23_JET_SES *, LPCWSTR, LPCWSTR);
    typedef P23_JET_ERR (WINAPI *fn_CreateDb)(P23_JET_SES, LPCWSTR, LPCWSTR, P23_JET_DB *, ULONG);
    typedef P23_JET_ERR (WINAPI *fn_BeginTx)(P23_JET_SES);
    typedef P23_JET_ERR (WINAPI *fn_CommitTx)(P23_JET_SES, ULONG);
    typedef P23_JET_ERR (WINAPI *fn_Rollback)(P23_JET_SES, ULONG);
    typedef P23_JET_ERR (WINAPI *fn_CreateTbl)(P23_JET_SES, P23_JET_DB, LPCWSTR, ULONG, ULONG, P23_JET_TBL *);
    typedef P23_JET_ERR (WINAPI *fn_OpenTbl)(P23_JET_SES, P23_JET_DB, LPCWSTR, const void *, ULONG, ULONG, P23_JET_TBL *);
    typedef P23_JET_ERR (WINAPI *fn_AddCol)(P23_JET_SES, P23_JET_TBL, LPCWSTR, const P23_JET_COLUMNDEF *, const void *, ULONG, P23_JET_COL *);
    typedef P23_JET_ERR (WINAPI *fn_CreateIdx)(P23_JET_SES, P23_JET_TBL, LPCWSTR, ULONG, LPCWSTR, ULONG, ULONG);
    typedef P23_JET_ERR (WINAPI *fn_PrepUpd)(P23_JET_SES, P23_JET_TBL, ULONG);
    typedef P23_JET_ERR (WINAPI *fn_SetCol)(P23_JET_SES, P23_JET_TBL, P23_JET_COL, const void *, ULONG, ULONG, void *);
    typedef P23_JET_ERR (WINAPI *fn_Update)(P23_JET_SES, P23_JET_TBL, void *, ULONG, ULONG *);
    typedef P23_JET_ERR (WINAPI *fn_Move)(P23_JET_SES, P23_JET_TBL, LONG, ULONG);
    typedef P23_JET_ERR (WINAPI *fn_RetrCol)(P23_JET_SES, P23_JET_TBL, P23_JET_COL, void *, ULONG, ULONG *, ULONG, void *);
    typedef P23_JET_ERR (WINAPI *fn_CloseTbl)(P23_JET_SES, P23_JET_TBL);
    typedef P23_JET_ERR (WINAPI *fn_CloseDb)(P23_JET_SES, P23_JET_DB, ULONG);
    typedef P23_JET_ERR (WINAPI *fn_EndSes)(P23_JET_SES, ULONG);
    typedef P23_JET_ERR (WINAPI *fn_Term)(P23_JET_INST);

    fn_CreateInst  pCreateInst = (fn_CreateInst)gpa("esent.dll", "JetCreateInstanceW");
    fn_SetSysParam pSetParam   = (fn_SetSysParam)gpa("esent.dll", "JetSetSystemParameterW");
    fn_Init        pInit       = (fn_Init)gpa("esent.dll", "JetInit");
    fn_BeginSes    pBeginSes   = (fn_BeginSes)gpa("esent.dll", "JetBeginSessionW");
    fn_CreateDb    pCreateDb   = (fn_CreateDb)gpa("esent.dll", "JetCreateDatabaseW");
    fn_BeginTx     pBeginTx    = (fn_BeginTx)gpa("esent.dll", "JetBeginTransaction");
    fn_CommitTx    pCommitTx   = (fn_CommitTx)gpa("esent.dll", "JetCommitTransaction");
    fn_Rollback    pRollback   = (fn_Rollback)gpa("esent.dll", "JetRollback");
    fn_CreateTbl   pCreateTbl  = (fn_CreateTbl)gpa("esent.dll", "JetCreateTableW");
    fn_OpenTbl     pOpenTbl    = (fn_OpenTbl)gpa("esent.dll", "JetOpenTableW");
    fn_AddCol      pAddCol     = (fn_AddCol)gpa("esent.dll", "JetAddColumnW");
    fn_CreateIdx   pCreateIdx  = (fn_CreateIdx)gpa("esent.dll", "JetCreateIndexW");
    fn_PrepUpd     pPrepUpd    = (fn_PrepUpd)gpa("esent.dll", "JetPrepareUpdate");
    fn_SetCol      pSetCol     = (fn_SetCol)gpa("esent.dll", "JetSetColumn");
    fn_Update      pUpdate     = (fn_Update)gpa("esent.dll", "JetUpdate");
    fn_Move        pMove       = (fn_Move)gpa("esent.dll", "JetMove");
    fn_RetrCol     pRetrCol    = (fn_RetrCol)gpa("esent.dll", "JetRetrieveColumn");
    fn_CloseTbl    pCloseTbl   = (fn_CloseTbl)gpa("esent.dll", "JetCloseTable");
    fn_CloseDb     pCloseDb    = (fn_CloseDb)gpa("esent.dll", "JetCloseDatabase");
    fn_EndSes      pEndSes     = (fn_EndSes)gpa("esent.dll", "JetEndSession");
    fn_Term        pTerm       = (fn_Term)gpa("esent.dll", "JetTerm");

    if (!pCreateInst || !pSetParam || !pInit || !pBeginSes || !pCreateDb || !pTerm) {
        p23_skip("p23.esent.all", "esent.dll missing");
        return;
    }

    WCHAR dir[MAX_PATH], dir_slash[MAX_PATH], dbpath[MAX_PATH];
    swprintf(dir, MAX_PATH, L"%ls\\p23_ese_%lu", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    p23_rm_tree_files(dir);
    CreateDirectoryW(dir, NULL);
    swprintf(dir_slash, MAX_PATH, L"%ls\\", dir);
    swprintf(dbpath, MAX_PATH, L"%ls\\p23.edb", dir);

    P23_JET_INST inst = 0;
    P23_JET_SES  ses = 0;
    P23_JET_DB   dbid = 0;
    P23_JET_TBL  tbl = 0;
    P23_JET_COL  col_id = 0, col_nm = 0;
    int inited = 0;

    PROBE_BEGIN("p23.esent.create_instance");
        _ret = (uint32_t)pCreateInst(&inst, L"p23_inst");
    PROBE_END();

    if (inst) {
        PROBE_BEGIN("p23.esent.set_params");
            P23_JET_ERR e1 = pSetParam(&inst, 0, 0 /* SystemPath */, 0, dir_slash);
            P23_JET_ERR e2 = pSetParam(&inst, 0, 1 /* TempPath */, 0, dir_slash);
            P23_JET_ERR e3 = pSetParam(&inst, 0, 2 /* LogFilePath */, 0, dir_slash);
            P23_JET_ERR e4 = pSetParam(&inst, 0, 3 /* BaseName */, 0, L"p23");
            P23_JET_ERR e5 = pSetParam(&inst, 0, 17 /* CircularLog */, 1, NULL);
            P23_JET_ERR e6 = pSetParam(&inst, 0, 100 /* CreatePathIfNotExist */, 1, NULL);
            _ret = (uint32_t)(e1 ? e1 : e2 ? e2 : e3 ? e3 : e4 ? e4 : e5 ? e5 : e6);
        PROBE_END();

        PROBE_BEGIN("p23.esent.init");
            P23_JET_ERR e = pInit(&inst);
            if (e >= 0) inited = 1;
            _ret = (uint32_t)e;
        PROBE_END();
    }

    if (inited) {
        PROBE_BEGIN("p23.esent.begin_session");
            _ret = (uint32_t)pBeginSes(inst, &ses, NULL, NULL);
        PROBE_END();

        if (ses) {
            PROBE_BEGIN("p23.esent.create_db");
                _ret = (uint32_t)pCreateDb(ses, dbpath, NULL, &dbid, 0x00000200u /* OverwriteExisting */);
            PROBE_END();

            PROBE_BEGIN("p23.esent.begin_tx1");
                _ret = (uint32_t)pBeginTx(ses);
            PROBE_END();

            PROBE_BEGIN("p23.esent.create_table");
                _ret = (uint32_t)pCreateTbl(ses, dbid, L"items", 1, 100, &tbl);
            PROBE_END();

            if (tbl) {
                PROBE_BEGIN("p23.esent.add_col_id");
                    P23_JET_COLUMNDEF cd = {0};
                    cd.cbStruct = sizeof(cd);
                    cd.coltyp = 4 /* JET_coltypLong */;
                    cd.cbMax = 4;
                    _ret = (uint32_t)pAddCol(ses, tbl, L"id", &cd, NULL, 0, &col_id);
                PROBE_END();

                PROBE_BEGIN("p23.esent.add_col_name");
                    P23_JET_COLUMNDEF cd = {0};
                    cd.cbStruct = sizeof(cd);
                    cd.coltyp = 10 /* JET_coltypText */;
                    cd.cp = 1252;
                    cd.cbMax = 64;
                    _ret = (uint32_t)pAddCol(ses, tbl, L"name", &cd, NULL, 0, &col_nm);
                PROBE_END();

                PROBE_BEGIN("p23.esent.create_index");
                    static const WCHAR key[] = L"+id\0";
                    _ret = (uint32_t)pCreateIdx(ses, tbl, L"pk_id", 0x3u /* Primary|Unique */,
                                                key, (ULONG)sizeof(key), 100);
                PROBE_END();

                PROBE_BEGIN("p23.esent.commit_ddl");
                    _ret = (uint32_t)pCommitTx(ses, 0);
                PROBE_END();

                PROBE_BEGIN("p23.esent.insert_commit");
                    LONG v_id = 101;
                    static const char v_nm[] = "one";
                    P23_JET_ERR e = pBeginTx(ses);
                    if (e >= 0) e = pPrepUpd(ses, tbl, 0 /* JET_prepInsert */);
                    if (e >= 0) e = pSetCol(ses, tbl, col_id, &v_id, sizeof(v_id), 0, NULL);
                    if (e >= 0) e = pSetCol(ses, tbl, col_nm, v_nm, 3, 0, NULL);
                    if (e >= 0) e = pUpdate(ses, tbl, NULL, 0, NULL);
                    if (e >= 0) e = pCommitTx(ses, 0);
                    _ret = (uint32_t)e;
                PROBE_END();

                PROBE_BEGIN("p23.esent.insert_rollback");
                    LONG v_id = 202;
                    static const char v_nm[] = "rolled";
                    P23_JET_ERR e = pBeginTx(ses);
                    if (e >= 0) e = pPrepUpd(ses, tbl, 0);
                    if (e >= 0) e = pSetCol(ses, tbl, col_id, &v_id, sizeof(v_id), 0, NULL);
                    if (e >= 0) e = pSetCol(ses, tbl, col_nm, v_nm, 6, 0, NULL);
                    if (e >= 0) e = pUpdate(ses, tbl, NULL, 0, NULL);
                    if (e >= 0) e = pRollback(ses, 0);
                    _ret = (uint32_t)e;
                PROBE_END();

                PROBE_BEGIN("p23.esent.move_first");
                    _ret = (uint32_t)pMove(ses, tbl, (LONG)0x80000000u /* JET_MoveFirst */, 0);
                PROBE_END();

                PROBE_BEGIN("p23.esent.retrieve_row");
                    LONG got_id = 0;
                    char got_nm[32] = {0};
                    ULONG a1 = 0, a2 = 0;
                    P23_JET_ERR e1 = pRetrCol(ses, tbl, col_id, &got_id, sizeof(got_id), &a1, 0, NULL);
                    P23_JET_ERR e2 = pRetrCol(ses, tbl, col_nm, got_nm, sizeof(got_nm) - 1, &a2, 0, NULL);
                    _ret = (uint32_t)(e1 ? e1 : e2);
                    snprintf(_extra, sizeof(_extra), "id=%ld nm=%s", (long)got_id, p23_ca(got_nm, a2));
                PROBE_END();

                PROBE_BEGIN("p23.esent.move_next_eof");
                    _ret = (uint32_t)pMove(ses, tbl, 1 /* JET_MoveNext */, 0);
                PROBE_END();

                PROBE_BEGIN("p23.esent.close_table");
                    _ret = (uint32_t)pCloseTbl(ses, tbl);
                    tbl = 0;
                PROBE_END();
            }

            PROBE_BEGIN("p23.esent.open_missing_table");
                P23_JET_TBL t2 = 0;
                _ret = (uint32_t)pOpenTbl(ses, dbid, L"no_such_tbl", NULL, 0, 0, &t2);
                if (t2) pCloseTbl(ses, t2);
            PROBE_END();

            PROBE_BEGIN("p23.esent.bad_param");
                P23_JET_TBL t2 = 0;
                _ret = (uint32_t)pCreateTbl(ses, dbid, NULL, 1, 100, &t2);
            PROBE_END();

            PROBE_BEGIN("p23.esent.bad_sesid");
                _ret = (uint32_t)pBeginTx((P23_JET_SES)(~(P23_JET_SES)0) /* JET_sesidNil */);
            PROBE_END();

            PROBE_BEGIN("p23.esent.close_db_ses");
                P23_JET_ERR e1 = pCloseDb(ses, dbid, 0);
                P23_JET_ERR e2 = pEndSes(ses, 0);
                ses = 0;
                _ret = (uint32_t)(e1 ? e1 : e2);
            PROBE_END();
        }

        PROBE_BEGIN("p23.esent.term");
            _ret = (uint32_t)pTerm(inst);
            inst = 0;
        PROBE_END();
    } else if (inst) {
        pTerm(inst);
    }

    p23_rm_tree_files(dir);
}

/* ================================================================== 6. icu.dll */

static void *p23_icu_gpa(const char *fn, int is_in)
{
    void *p = gpa("icu.dll", fn);
    if (!p) p = gpa(is_in ? "icuin.dll" : "icuuc.dll", fn);
    return p;
}

static void probe_p23_icu(void)
{
    typedef int32_t ( __cdecl *fn_strCase)(WCHAR *, int32_t, const WCHAR *, int32_t, const char *, int32_t *);
    typedef int32_t ( __cdecl *fn_strFold)(WCHAR *, int32_t, const WCHAR *, int32_t, uint32_t, int32_t *);
    typedef const void * ( __cdecl *fn_nfc)(int32_t *);
    typedef int32_t ( __cdecl *fn_norm)(const void *, const WCHAR *, int32_t, WCHAR *, int32_t, int32_t *);
    typedef void *  ( __cdecl *fn_ucol_open)(const char *, int32_t *);
    typedef int32_t ( __cdecl *fn_ucol_cmp)(const void *, const WCHAR *, int32_t, const WCHAR *, int32_t);
    typedef void    ( __cdecl *fn_ucol_close)(void *);
    typedef void *  ( __cdecl *fn_ucnv_open)(const char *, int32_t *);
    typedef int32_t ( __cdecl *fn_ucnv_toU)(void *, WCHAR *, int32_t, const char *, int32_t, int32_t *);
    typedef int32_t ( __cdecl *fn_ucnv_fromU)(void *, char *, int32_t, const WCHAR *, int32_t, int32_t *);
    typedef void    ( __cdecl *fn_ucnv_close)(void *);
    typedef void *  ( __cdecl *fn_ubrk_open)(int32_t, const char *, const WCHAR *, int32_t, int32_t *);
    typedef int32_t ( __cdecl *fn_ubrk_pos)(void *);
    typedef void    ( __cdecl *fn_ubrk_close)(void *);

    fn_strCase    pUpper  = (fn_strCase)p23_icu_gpa("u_strToUpper", 0);
    fn_strCase    pLower  = (fn_strCase)p23_icu_gpa("u_strToLower", 0);
    fn_strFold    pFold   = (fn_strFold)p23_icu_gpa("u_strFoldCase", 0);
    fn_nfc        pNFC    = (fn_nfc)p23_icu_gpa("unorm2_getNFCInstance", 0);
    fn_norm       pNorm   = (fn_norm)p23_icu_gpa("unorm2_normalize", 0);
    fn_ucol_open  pColO   = (fn_ucol_open)p23_icu_gpa("ucol_open", 1);
    fn_ucol_cmp   pColC   = (fn_ucol_cmp)p23_icu_gpa("ucol_strcoll", 1);
    fn_ucol_close pColX   = (fn_ucol_close)p23_icu_gpa("ucol_close", 1);
    fn_ucnv_open  pCnvO   = (fn_ucnv_open)p23_icu_gpa("ucnv_open", 0);
    fn_ucnv_toU   pCnvToU = (fn_ucnv_toU)p23_icu_gpa("ucnv_toUChars", 0);
    fn_ucnv_fromU pCnvFrU = (fn_ucnv_fromU)p23_icu_gpa("ucnv_fromUChars", 0);
    fn_ucnv_close pCnvX   = (fn_ucnv_close)p23_icu_gpa("ucnv_close", 0);
    fn_ubrk_open  pBrkO   = (fn_ubrk_open)p23_icu_gpa("ubrk_open", 0);
    fn_ubrk_pos   pBrkF   = (fn_ubrk_pos)p23_icu_gpa("ubrk_first", 0);
    fn_ubrk_pos   pBrkN   = (fn_ubrk_pos)p23_icu_gpa("ubrk_next", 0);
    fn_ubrk_close pBrkX   = (fn_ubrk_close)p23_icu_gpa("ubrk_close", 0);

    if (!pUpper || !pLower || !pFold || !pNFC || !pNorm || !pColO || !pCnvO || !pBrkO) {
        p23_skip("p23.icu.all", "icu.dll/icuuc/icuin missing");
        return;
    }

    PROBE_BEGIN("p23.icu.upper_en");
        WCHAR dst[16] = {0};
        int32_t err = 0;
        int32_t n = pUpper(dst, 16, L"istanbul", -1, "en", &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "n=%d c0=0x%04x s=%s", n, dst[0], p23_wa(dst, 12));
    PROBE_END();

    PROBE_BEGIN("p23.icu.upper_tr");
        WCHAR dst[16] = {0};
        int32_t err = 0;
        int32_t n = pUpper(dst, 16, L"istanbul", -1, "tr", &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "n=%d c0=0x%04x", n, dst[0]);
    PROBE_END();

    PROBE_BEGIN("p23.icu.lower_en");
        WCHAR dst[8] = {0};
        int32_t err = 0;
        int32_t n = pLower(dst, 8, L"I", 1, "en", &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "n=%d c0=0x%04x", n, dst[0]);
    PROBE_END();

    PROBE_BEGIN("p23.icu.lower_tr");
        WCHAR dst[8] = {0};
        int32_t err = 0;
        int32_t n = pLower(dst, 8, L"I", 1, "tr", &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "n=%d c0=0x%04x", n, dst[0]);
    PROBE_END();

    PROBE_BEGIN("p23.icu.fold_default");
        static const WCHAR src[] = { L'I', 0x00DF, 0 };
        WCHAR dst[8] = {0};
        int32_t err = 0;
        int32_t n = pFold(dst, 8, src, 2, 0, &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "n=%d s=%s", n, p23_wa(dst, 8));
    PROBE_END();

    PROBE_BEGIN("p23.icu.fold_turkic");
        WCHAR dst[8] = {0};
        int32_t err = 0;
        int32_t n = pFold(dst, 8, L"I", 1, 1 /* U_FOLD_CASE_EXCLUDE_SPECIAL_I */, &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "n=%d c0=0x%04x", n, dst[0]);
    PROBE_END();

    PROBE_BEGIN("p23.icu.upper_overflow");
        WCHAR dst[2] = {0};
        int32_t err = 0;
        int32_t n = pUpper(dst, 2, L"hello", 5, "en", &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "req=%d", n);
    PROBE_END();

    PROBE_BEGIN("p23.icu.upper_preflight");
        int32_t err = 0;
        int32_t n = pUpper(NULL, 0, L"hello", 5, "en", &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "req=%d", n);
    PROBE_END();

    const void *nfc = NULL;
    PROBE_BEGIN("p23.icu.nfc_instance");
        int32_t err = 0;
        nfc = pNFC(&err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "nonnull=%d", nfc != NULL);
    PROBE_END();

    if (nfc) {
        PROBE_BEGIN("p23.icu.nfc_normalize");
            static const WCHAR nfd[] = { L'e', 0x0301 };
            WCHAR dst[8] = {0};
            int32_t err = 0;
            int32_t n = pNorm(nfc, nfd, 2, dst, 8, &err);
            _ret = (uint32_t)err;
            snprintf(_extra, sizeof(_extra), "n=%d c0=0x%04x", n, dst[0]);
        PROBE_END();

        PROBE_BEGIN("p23.icu.nfc_overflow");
            static const WCHAR nfd[] = { L'e', 0x0301, L'a', 0x0300 };
            WCHAR dst[1] = {0};
            int32_t err = 0;
            int32_t n = pNorm(nfc, nfd, 4, dst, 1, &err);
            _ret = (uint32_t)err;
            snprintf(_extra, sizeof(_extra), "req=%d", n);
        PROBE_END();
    }

    void *col = NULL;
    PROBE_BEGIN("p23.icu.ucol_open_en");
        int32_t err = 0;
        col = pColO("en_US", &err);
        _ret = (uint32_t)(err <= 0 ? 0 : err);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", col != NULL);
    PROBE_END();

    if (col) {
        PROBE_BEGIN("p23.icu.ucol_less");
            _ret = (uint32_t)pColC(col, L"apple", -1, L"banana", -1);
        PROBE_END();

        PROBE_BEGIN("p23.icu.ucol_equal");
            _ret = (uint32_t)pColC(col, L"alpha", -1, L"alpha", -1);
        PROBE_END();

        PROBE_BEGIN("p23.icu.ucol_greater");
            _ret = (uint32_t)pColC(col, L"zebra", -1, L"alpha", -1);
        PROBE_END();

        pColX(col);
    }

    void *cnv = NULL;
    PROBE_BEGIN("p23.icu.ucnv_open_utf8");
        int32_t err = 0;
        cnv = pCnvO("UTF-8", &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "nonnull=%d", cnv != NULL);
    PROBE_END();

    if (cnv) {
        static const char u8[] = "caf\xC3\xA9";
        static const WCHAR u16[] = { L'c', L'a', L'f', 0x00E9 };

        PROBE_BEGIN("p23.icu.ucnv_to_uchars");
            WCHAR dst[16] = {0};
            int32_t err = 0;
            int32_t n = pCnvToU(cnv, dst, 16, u8, 5, &err);
            _ret = (uint32_t)err;
            snprintf(_extra, sizeof(_extra), "n=%d c3=0x%04x", n, dst[3]);
        PROBE_END();

        PROBE_BEGIN("p23.icu.ucnv_from_uchars");
            char dst[16] = {0};
            int32_t err = 0;
            int32_t n = pCnvFrU(cnv, dst, 16, u16, 4, &err);
            _ret = (uint32_t)err;
            snprintf(_extra, sizeof(_extra), "n=%d eq=%d", n, (n == 5 && memcmp(dst, u8, 5) == 0));
        PROBE_END();

        PROBE_BEGIN("p23.icu.ucnv_overflow");
            char dst[2] = {0};
            int32_t err = 0;
            int32_t n = pCnvFrU(cnv, dst, 2, u16, 4, &err);
            _ret = (uint32_t)err;
            snprintf(_extra, sizeof(_extra), "req=%d", n);
        PROBE_END();

        pCnvX(cnv);
    }

    PROBE_BEGIN("p23.icu.ucnv_bad_name");
        int32_t err = 0;
        void *bad = pCnvO("NO-SUCH-CHARSET-999", &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "null=%d", bad == NULL);
        if (bad) pCnvX(bad);
    PROBE_END();

    PROBE_BEGIN("p23.icu.ubrk_word");
        int32_t err = 0;
        void *bi = pBrkO(1 /* UBRK_WORD */, "en_US", L"one two, three", -1, &err);
        int pos[12], cnt = 0;
        if (bi && err <= 0) {
            int32_t p = pBrkF(bi);
            while (p != -1 && cnt < 12) {
                pos[cnt++] = p;
                p = pBrkN(bi);
            }
            pBrkX(bi);
        }
        _ret = (uint32_t)(err <= 0 ? 0 : err);
        snprintf(_extra, sizeof(_extra), "cnt=%d seq=%d,%d,%d,%d,%d,%d,%d",
                 cnt, cnt > 0 ? pos[0] : -1, cnt > 1 ? pos[1] : -1, cnt > 2 ? pos[2] : -1,
                 cnt > 3 ? pos[3] : -1, cnt > 4 ? pos[4] : -1, cnt > 5 ? pos[5] : -1,
                 cnt > 6 ? pos[6] : -1);
    PROBE_END();

    PROBE_BEGIN("p23.icu.ubrk_bad_type");
        int32_t err = 0;
        void *bi = pBrkO(99, "en_US", L"a", 1, &err);
        _ret = (uint32_t)err;
        snprintf(_extra, sizeof(_extra), "null=%d", bi == NULL);
        if (bi) pBrkX(bi);
    PROBE_END();
}

/* ================================================================== 7. msasn1.dll */

typedef struct {
    UINT32 length;
    BYTE  *value;
} P23_ASN1_OCT;

typedef struct {
    USHORT count;
    UINT32 value[16];
} P23_ASN1_OID2;

typedef struct {
    UINT32 magic;
    UINT32 version;
    void  *module;
    BYTE  *buf;
    UINT32 size;
    UINT32 len;
    INT32  err;
    UINT32 bit;
    BYTE  *pos;
    UINT32 cbExtraHeader;
    INT32  eRule;
    UINT32 dwFlags;
} P23_ASN1_ENC;

typedef struct {
    UINT32 magic;
    UINT32 version;
    void  *module;
    BYTE  *buf;
    UINT32 size;
    UINT32 len;
    INT32  err;
    UINT32 bit;
    BYTE  *pos;
    INT32  eRule;
    UINT32 dwFlags;
} P23_ASN1_DEC;

typedef int  (WINAPI *p23_fn_ber_enc_u32)(P23_ASN1_ENC *, UINT32, UINT32);
typedef int  (WINAPI *p23_fn_ber_dec_u32)(P23_ASN1_DEC *, UINT32, UINT32 *);
typedef int  (WINAPI *p23_fn_ber_enc_s32)(P23_ASN1_ENC *, UINT32, INT32);
typedef int  (WINAPI *p23_fn_ber_dec_s32)(P23_ASN1_DEC *, UINT32, INT32 *);
typedef int  (WINAPI *p23_fn_ber_enc_oct)(P23_ASN1_ENC *, UINT32, UINT32, BYTE *);
typedef int  (WINAPI *p23_fn_ber_dec_oct)(P23_ASN1_DEC *, UINT32, P23_ASN1_OCT *);
typedef int  (WINAPI *p23_fn_ber_enc_oid2)(P23_ASN1_ENC *, UINT32, P23_ASN1_OID2 *);
typedef int  (WINAPI *p23_fn_ber_dec_oid2)(P23_ASN1_DEC *, UINT32, P23_ASN1_OID2 *);
typedef int  (WINAPI *p23_fn_ber_enc_bool)(P23_ASN1_ENC *, UINT32, BYTE);
typedef int  (WINAPI *p23_fn_ber_dec_bool)(P23_ASN1_DEC *, UINT32, BYTE *);
typedef void (WINAPI *p23_fn_oct_free)(P23_ASN1_OCT *);

static struct {
    p23_fn_ber_enc_u32  enc_u32;
    p23_fn_ber_dec_u32  dec_u32;
    p23_fn_ber_enc_s32  enc_s32;
    p23_fn_ber_dec_s32  dec_s32;
    p23_fn_ber_enc_oct  enc_oct;
    p23_fn_ber_dec_oct  dec_oct;
    p23_fn_ber_enc_oid2 enc_oid2;
    p23_fn_ber_dec_oid2 dec_oid2;
    p23_fn_ber_enc_bool enc_bool;
    p23_fn_ber_dec_bool dec_bool;
    p23_fn_oct_free     oct_free;
} g_p23_asn1;

static INT32 WINAPI p23_pdu_enc_u32(P23_ASN1_ENC *e, UINT32 t, void *d)
    { return g_p23_asn1.enc_u32(e, t ? t : 0x02u, *(UINT32 *)d); }
static INT32 WINAPI p23_pdu_dec_u32(P23_ASN1_DEC *c, UINT32 t, void *d)
    { return g_p23_asn1.dec_u32(c, t ? t : 0x02u, (UINT32 *)d); }
static INT32 WINAPI p23_pdu_enc_s32(P23_ASN1_ENC *e, UINT32 t, void *d)
    { return g_p23_asn1.enc_s32(e, t ? t : 0x02u, *(INT32 *)d); }
static INT32 WINAPI p23_pdu_dec_s32(P23_ASN1_DEC *c, UINT32 t, void *d)
    { return g_p23_asn1.dec_s32(c, t ? t : 0x02u, (INT32 *)d); }
static INT32 WINAPI p23_pdu_enc_oct(P23_ASN1_ENC *e, UINT32 t, void *d)
    { P23_ASN1_OCT *o = (P23_ASN1_OCT *)d; return g_p23_asn1.enc_oct(e, t ? t : 0x04u, o->length, o->value); }
static INT32 WINAPI p23_pdu_dec_oct(P23_ASN1_DEC *c, UINT32 t, void *d)
    { return g_p23_asn1.dec_oct(c, t ? t : 0x04u, (P23_ASN1_OCT *)d); }
static INT32 WINAPI p23_pdu_enc_oid2(P23_ASN1_ENC *e, UINT32 t, void *d)
    { return g_p23_asn1.enc_oid2(e, t ? t : 0x06u, (P23_ASN1_OID2 *)d); }
static INT32 WINAPI p23_pdu_dec_oid2(P23_ASN1_DEC *c, UINT32 t, void *d)
    { return g_p23_asn1.dec_oid2(c, t ? t : 0x06u, (P23_ASN1_OID2 *)d); }
static INT32 WINAPI p23_pdu_enc_bool(P23_ASN1_ENC *e, UINT32 t, void *d)
    { return g_p23_asn1.enc_bool(e, t ? t : 0x01u, *(BYTE *)d); }
static INT32 WINAPI p23_pdu_dec_bool(P23_ASN1_DEC *c, UINT32 t, void *d)
    { return g_p23_asn1.dec_bool(c, t ? t : 0x01u, (BYTE *)d); }
static void  WINAPI p23_pdu_free_noop(void *d) { (void)d; }
static void  WINAPI p23_pdu_free_oct(void *d) { if (g_p23_asn1.oct_free) g_p23_asn1.oct_free((P23_ASN1_OCT *)d); }

static void p23_hex_fmt(char *dst, size_t cap, const BYTE *b, size_t n)
{
    size_t o = 0;
    for (size_t i = 0; i < n && o + 2 < cap; i++) {
        static const char hx[] = "0123456789abcdef";
        dst[o++] = hx[(b[i] >> 4) & 0xF];
        dst[o++] = hx[b[i] & 0xF];
    }
    dst[o] = 0;
}

static void probe_p23_asn1(void)
{
    typedef void * (WINAPI *fn_CreateMod)(UINT32, INT32, UINT32, UINT32, const void *const *, const void *const *, const void *const *, const UINT32 *, UINT32);
    typedef void   (WINAPI *fn_CloseMod)(void *);
    typedef INT32  (WINAPI *fn_CreateEnc)(void *, P23_ASN1_ENC **, BYTE *, UINT32, P23_ASN1_ENC *);
    typedef void   (WINAPI *fn_CloseEnc)(P23_ASN1_ENC *);
    typedef INT32  (WINAPI *fn_Encode)(P23_ASN1_ENC *, void *, UINT32, UINT32, BYTE *, UINT32);
    typedef void   (WINAPI *fn_FreeEnc)(P23_ASN1_ENC *, void *);
    typedef INT32  (WINAPI *fn_CreateDec)(void *, P23_ASN1_DEC **, BYTE *, UINT32, P23_ASN1_DEC *);
    typedef void   (WINAPI *fn_CloseDec)(P23_ASN1_DEC *);
    typedef INT32  (WINAPI *fn_Decode)(P23_ASN1_DEC *, void **, UINT32, UINT32, BYTE *, UINT32);
    typedef void   (WINAPI *fn_FreeDec)(P23_ASN1_DEC *, void *, UINT32);

    fn_CreateMod pCreateMod = (fn_CreateMod)gpa("msasn1.dll", "ASN1_CreateModule");
    fn_CloseMod  pCloseMod  = (fn_CloseMod)gpa("msasn1.dll", "ASN1_CloseModule");
    fn_CreateEnc pCreateEnc = (fn_CreateEnc)gpa("msasn1.dll", "ASN1_CreateEncoder");
    fn_CloseEnc  pCloseEnc  = (fn_CloseEnc)gpa("msasn1.dll", "ASN1_CloseEncoder");
    fn_Encode    pEncode    = (fn_Encode)gpa("msasn1.dll", "ASN1_Encode");
    fn_FreeEnc   pFreeEnc   = (fn_FreeEnc)gpa("msasn1.dll", "ASN1_FreeEncoded");
    fn_CreateDec pCreateDec = (fn_CreateDec)gpa("msasn1.dll", "ASN1_CreateDecoder");
    fn_CloseDec  pCloseDec  = (fn_CloseDec)gpa("msasn1.dll", "ASN1_CloseDecoder");
    fn_Decode    pDecode    = (fn_Decode)gpa("msasn1.dll", "ASN1_Decode");
    fn_FreeDec   pFreeDec   = (fn_FreeDec)gpa("msasn1.dll", "ASN1_FreeDecoded");

    g_p23_asn1.enc_u32  = (p23_fn_ber_enc_u32)gpa("msasn1.dll", "ASN1BEREncU32");
    g_p23_asn1.dec_u32  = (p23_fn_ber_dec_u32)gpa("msasn1.dll", "ASN1BERDecU32Val");
    g_p23_asn1.enc_s32  = (p23_fn_ber_enc_s32)gpa("msasn1.dll", "ASN1BEREncS32");
    g_p23_asn1.dec_s32  = (p23_fn_ber_dec_s32)gpa("msasn1.dll", "ASN1BERDecS32Val");
    g_p23_asn1.enc_oct  = (p23_fn_ber_enc_oct)gpa("msasn1.dll", "ASN1BEREncOctetString");
    g_p23_asn1.dec_oct  = (p23_fn_ber_dec_oct)gpa("msasn1.dll", "ASN1BERDecOctetString");
    g_p23_asn1.enc_oid2 = (p23_fn_ber_enc_oid2)gpa("msasn1.dll", "ASN1BEREncObjectIdentifier2");
    g_p23_asn1.dec_oid2 = (p23_fn_ber_dec_oid2)gpa("msasn1.dll", "ASN1BERDecObjectIdentifier2");
    g_p23_asn1.enc_bool = (p23_fn_ber_enc_bool)gpa("msasn1.dll", "ASN1BEREncBool");
    g_p23_asn1.dec_bool = (p23_fn_ber_dec_bool)gpa("msasn1.dll", "ASN1BERDecBool");
    g_p23_asn1.oct_free = (p23_fn_oct_free)gpa("msasn1.dll", "ASN1octetstring_free");

    if (!pCreateMod || !pCreateEnc || !pCreateDec || !pEncode || !pDecode ||
        !g_p23_asn1.enc_u32 || !g_p23_asn1.dec_u32 || !g_p23_asn1.enc_oid2 || !g_p23_asn1.dec_oid2) {
        p23_skip("p23.asn1.all", "msasn1.dll missing");
        return;
    }

    const void *encs[5] = {
        (const void *)(uintptr_t)p23_pdu_enc_u32,
        (const void *)(uintptr_t)p23_pdu_enc_s32,
        (const void *)(uintptr_t)p23_pdu_enc_oct,
        (const void *)(uintptr_t)p23_pdu_enc_oid2,
        (const void *)(uintptr_t)p23_pdu_enc_bool
    };
    const void *decs[5] = {
        (const void *)(uintptr_t)p23_pdu_dec_u32,
        (const void *)(uintptr_t)p23_pdu_dec_s32,
        (const void *)(uintptr_t)p23_pdu_dec_oct,
        (const void *)(uintptr_t)p23_pdu_dec_oid2,
        (const void *)(uintptr_t)p23_pdu_dec_bool
    };
    const void *frees[5] = {
        (const void *)(uintptr_t)p23_pdu_free_noop,
        (const void *)(uintptr_t)p23_pdu_free_noop,
        (const void *)(uintptr_t)p23_pdu_free_oct,
        (const void *)(uintptr_t)p23_pdu_free_noop,
        (const void *)(uintptr_t)p23_pdu_free_noop
    };
    static const UINT32 sizes[5] = {
        sizeof(UINT32), sizeof(INT32), sizeof(P23_ASN1_OCT), sizeof(P23_ASN1_OID2), sizeof(BYTE)
    };

    void *mod = NULL;
    P23_ASN1_ENC *enc = NULL;
    P23_ASN1_DEC *dec = NULL;

    PROBE_BEGIN("p23.asn1.create_module");
        mod = pCreateMod(0x00010000u, 0x0400 /* DER */, 0, 5, encs, decs, frees, sizes, 0x33325054u);
        _ret = (uint32_t)(mod != NULL);
    PROBE_END();

    PROBE_BEGIN("p23.asn1.create_enc_null");
        P23_ASN1_ENC *e2 = NULL;
        _ret = (uint32_t)pCreateEnc(NULL, &e2, NULL, 0, NULL);
    PROBE_END();

    if (mod) {
        PROBE_BEGIN("p23.asn1.create_encoder");
            _ret = (uint32_t)pCreateEnc(mod, &enc, NULL, 0, NULL);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", enc != NULL);
        PROBE_END();

        PROBE_BEGIN("p23.asn1.create_decoder");
            _ret = (uint32_t)pCreateDec(mod, &dec, NULL, 0, NULL);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", dec != NULL);
        PROBE_END();
    }

    if (enc && dec) {
        char hx[48];

        /* U32 0x123456 */
        UINT32 u32_in = 0x123456u;
        BYTE u32_der[16] = {0};
        UINT32 u32_len = 0;
        PROBE_BEGIN("p23.asn1.u32_enc");
            INT32 rc = pEncode(enc, &u32_in, 0, 0x10 /* ALLOCATEBUFFER */, NULL, 0);
            if (rc == 0 && enc->buf && enc->len <= sizeof(u32_der)) {
                memcpy(u32_der, enc->buf, enc->len);
                u32_len = enc->len;
                p23_hex_fmt(hx, sizeof(hx), u32_der, u32_len);
                pFreeEnc(enc, enc->buf);
            } else { hx[0] = 0; }
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "len=%u hex=%s", u32_len, hx);
        PROBE_END();

        PROBE_BEGIN("p23.asn1.u32_dec");
            void *out = NULL;
            INT32 rc = pDecode(dec, &out, 0, 0x08 /* SETBUFFER */, u32_der, u32_len);
            UINT32 got = (rc == 0 && out) ? *(UINT32 *)out : 0;
            if (out) pFreeDec(dec, out, 0);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "val=0x%x", got);
        PROBE_END();

        /* U32 high-bit 0x80 -> 02 02 00 80 */
        PROBE_BEGIN("p23.asn1.u32_highbit");
            UINT32 v80 = 0x80u, got = 0;
            void *out = NULL;
            INT32 rc = pEncode(enc, &v80, 0, 0x10, NULL, 0);
            hx[0] = 0;
            if (rc == 0 && enc->buf) {
                p23_hex_fmt(hx, sizeof(hx), enc->buf, enc->len);
                rc = pDecode(dec, &out, 0, 0x08, enc->buf, enc->len);
                if (rc == 0 && out) got = *(UINT32 *)out;
                if (out) pFreeDec(dec, out, 0);
                pFreeEnc(enc, enc->buf);
            }
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "hex=%s val=0x%x", hx, got);
        PROBE_END();

        /* S32 negative -129 -> 02 02 ff 7f */
        INT32 s32_in = -129;
        BYTE s32_der[16] = {0};
        UINT32 s32_len = 0;
        PROBE_BEGIN("p23.asn1.s32_neg_enc");
            INT32 rc = pEncode(enc, &s32_in, 1, 0x10, NULL, 0);
            hx[0] = 0;
            if (rc == 0 && enc->buf && enc->len <= sizeof(s32_der)) {
                memcpy(s32_der, enc->buf, enc->len);
                s32_len = enc->len;
                p23_hex_fmt(hx, sizeof(hx), s32_der, s32_len);
                pFreeEnc(enc, enc->buf);
            }
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "len=%u hex=%s", s32_len, hx);
        PROBE_END();

        PROBE_BEGIN("p23.asn1.s32_neg_dec");
            void *out = NULL;
            INT32 rc = pDecode(dec, &out, 1, 0x08, s32_der, s32_len);
            INT32 got = (rc == 0 && out) ? *(INT32 *)out : 0;
            if (out) pFreeDec(dec, out, 1);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "val=%d", got);
        PROBE_END();

        /* OctetString */
        static BYTE oct_raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        P23_ASN1_OCT oct_in = { 4, oct_raw };
        BYTE oct_der[16] = {0};
        UINT32 oct_len = 0;
        PROBE_BEGIN("p23.asn1.oct_enc");
            INT32 rc = pEncode(enc, &oct_in, 2, 0x10, NULL, 0);
            hx[0] = 0;
            if (rc == 0 && enc->buf && enc->len <= sizeof(oct_der)) {
                memcpy(oct_der, enc->buf, enc->len);
                oct_len = enc->len;
                p23_hex_fmt(hx, sizeof(hx), oct_der, oct_len);
                pFreeEnc(enc, enc->buf);
            }
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "len=%u hex=%s", oct_len, hx);
        PROBE_END();

        PROBE_BEGIN("p23.asn1.oct_dec");
            void *out = NULL;
            INT32 rc = pDecode(dec, &out, 2, 0x08, oct_der, oct_len);
            int eq = 0;
            UINT32 gl = 0;
            if (rc == 0 && out) {
                P23_ASN1_OCT *o = (P23_ASN1_OCT *)out;
                gl = o->length;
                eq = (gl == 4 && o->value && memcmp(o->value, oct_raw, 4) == 0);
            }
            if (out) pFreeDec(dec, out, 2);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "len=%u eq=%d", gl, eq);
        PROBE_END();

        /* OID2: 1.2.840.113549.1.1.1 (rsaEncryption) */
        P23_ASN1_OID2 oid_in = { 7, { 1, 2, 840, 113549, 1, 1, 1 } };
        BYTE oid_der[32] = {0};
        UINT32 oid_len = 0;
        PROBE_BEGIN("p23.asn1.oid2_enc");
            INT32 rc = pEncode(enc, &oid_in, 3, 0x10, NULL, 0);
            hx[0] = 0;
            if (rc == 0 && enc->buf && enc->len <= sizeof(oid_der)) {
                memcpy(oid_der, enc->buf, enc->len);
                oid_len = enc->len;
                p23_hex_fmt(hx, sizeof(hx), oid_der, oid_len);
                pFreeEnc(enc, enc->buf);
            }
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "len=%u hex=%s", oid_len, hx);
        PROBE_END();

        PROBE_BEGIN("p23.asn1.oid2_dec");
            void *out = NULL;
            INT32 rc = pDecode(dec, &out, 3, 0x08, oid_der, oid_len);
            USHORT cnt = 0;
            UINT32 a2 = 0, a3 = 0, a6 = 0;
            if (rc == 0 && out) {
                P23_ASN1_OID2 *o = (P23_ASN1_OID2 *)out;
                cnt = o->count;
                if (cnt >= 7) { a2 = o->value[2]; a3 = o->value[3]; a6 = o->value[6]; }
            }
            if (out) pFreeDec(dec, out, 3);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "cnt=%u a2=%u a3=%u a6=%u", cnt, a2, a3, a6);
        PROBE_END();

        /* Bool true & false */
        PROBE_BEGIN("p23.asn1.bool_true_rt");
            BYTE b = 1, got = 0;
            void *out = NULL;
            INT32 rc = pEncode(enc, &b, 4, 0x10, NULL, 0);
            hx[0] = 0;
            if (rc == 0 && enc->buf) {
                p23_hex_fmt(hx, sizeof(hx), enc->buf, enc->len);
                rc = pDecode(dec, &out, 4, 0x08, enc->buf, enc->len);
                if (rc == 0 && out) got = *(BYTE *)out;
                if (out) pFreeDec(dec, out, 4);
                pFreeEnc(enc, enc->buf);
            }
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "hex=%s nz=%d", hx, got != 0);
        PROBE_END();

        PROBE_BEGIN("p23.asn1.bool_false_rt");
            BYTE b = 0, got = 1;
            void *out = NULL;
            INT32 rc = pEncode(enc, &b, 4, 0x10, NULL, 0);
            hx[0] = 0;
            if (rc == 0 && enc->buf) {
                p23_hex_fmt(hx, sizeof(hx), enc->buf, enc->len);
                rc = pDecode(dec, &out, 4, 0x08, enc->buf, enc->len);
                if (rc == 0 && out) got = *(BYTE *)out;
                if (out) pFreeDec(dec, out, 4);
                pFreeEnc(enc, enc->buf);
            }
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "hex=%s v=%u", hx, got);
        PROBE_END();

        /* Truncated & malformed DER error codes */
        PROBE_BEGIN("p23.asn1.dec_trunc_u32");
            BYTE tr[3] = { 0x02, 0x03, 0x12 };
            void *out = NULL;
            _ret = (uint32_t)pDecode(dec, &out, 0, 0x08, tr, sizeof(tr));
            if (out) pFreeDec(dec, out, 0);
        PROBE_END();

        PROBE_BEGIN("p23.asn1.dec_trunc_oct");
            BYTE tr[4] = { 0x04, 0x05, 0xAA, 0xBB };
            void *out = NULL;
            _ret = (uint32_t)pDecode(dec, &out, 2, 0x08, tr, sizeof(tr));
            if (out) pFreeDec(dec, out, 2);
        PROBE_END();

        PROBE_BEGIN("p23.asn1.dec_bad_tag");
            BYTE bt[3] = { 0x04, 0x01, 0x00 };
            void *out = NULL;
            _ret = (uint32_t)pDecode(dec, &out, 0, 0x08, bt, sizeof(bt));
            if (out) pFreeDec(dec, out, 0);
        PROBE_END();

        PROBE_BEGIN("p23.asn1.dec_empty");
            BYTE b0[1] = { 0 };
            void *out = NULL;
            _ret = (uint32_t)pDecode(dec, &out, 0, 0x08, b0, 0);
            if (out) pFreeDec(dec, out, 0);
        PROBE_END();

        PROBE_BEGIN("p23.asn1.enc_bad_pdu");
            UINT32 v = 1;
            _ret = (uint32_t)pEncode(enc, &v, 99, 0x10, NULL, 0);
        PROBE_END();
    }

    if (dec) pCloseDec(dec);
    if (enc) pCloseEnc(enc);
    if (mod) pCloseMod(mod);
}

/* ================================================================== 8. httpapi + websocket */

typedef struct { USHORT major, minor; } P23_HTTPAPI_VER;

typedef struct {
    ULONG  Flags;
    HANDLE RequestQueueHandle;
} P23_HTTP_BINDING;

typedef struct {
    char *pcName;
    ULONG ulNameLength;
    char *pcValue;
    ULONG ulValueLength;
} P23_WS_HDR;

typedef union {
    struct {
        BYTE *pbBuffer;
        ULONG ulBufferLength;
    } Data;
    struct {
        BYTE  *pbReason;
        ULONG  ulReasonLength;
        USHORT usStatus;
    } CloseStatus;
} P23_WS_BUF;

static void probe_p23_httpws(void)
{
    /* ---- 8a. httpapi.dll ---- */
    typedef ULONG (WINAPI *fn_HttpInit)(P23_HTTPAPI_VER, ULONG, void *);
    typedef ULONG (WINAPI *fn_HttpTerm)(ULONG, void *);
    typedef ULONG (WINAPI *fn_CreateSS)(P23_HTTPAPI_VER, uint64_t *, ULONG);
    typedef ULONG (WINAPI *fn_CloseSS)(uint64_t);
    typedef ULONG (WINAPI *fn_CreateUG)(uint64_t, uint64_t *, ULONG);
    typedef ULONG (WINAPI *fn_CloseUG)(uint64_t);
    typedef ULONG (WINAPI *fn_SetUGProp)(uint64_t, ULONG, void *, ULONG);
    typedef ULONG (WINAPI *fn_AddUrlUG)(uint64_t, LPCWSTR, uint64_t, ULONG);
    typedef ULONG (WINAPI *fn_CreateRQ)(P23_HTTPAPI_VER, LPCWSTR, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *fn_ShutRQ)(HANDLE);
    typedef ULONG (WINAPI *fn_CloseRQ)(HANDLE);

    fn_HttpInit  pHInit = (fn_HttpInit)gpa("httpapi.dll", "HttpInitialize");
    fn_HttpTerm  pHTerm = (fn_HttpTerm)gpa("httpapi.dll", "HttpTerminate");
    fn_CreateSS  pCSS   = (fn_CreateSS)gpa("httpapi.dll", "HttpCreateServerSession");
    fn_CloseSS   pClSS  = (fn_CloseSS)gpa("httpapi.dll", "HttpCloseServerSession");
    fn_CreateUG  pCUG   = (fn_CreateUG)gpa("httpapi.dll", "HttpCreateUrlGroup");
    fn_CloseUG   pClUG  = (fn_CloseUG)gpa("httpapi.dll", "HttpCloseUrlGroup");
    fn_SetUGProp pSetUG = (fn_SetUGProp)gpa("httpapi.dll", "HttpSetUrlGroupProperty");
    fn_AddUrlUG  pAddU  = (fn_AddUrlUG)gpa("httpapi.dll", "HttpAddUrlToUrlGroup");
    fn_CreateRQ  pCRQ   = (fn_CreateRQ)gpa("httpapi.dll", "HttpCreateRequestQueue");
    fn_ShutRQ    pSRQ   = (fn_ShutRQ)gpa("httpapi.dll", "HttpShutdownRequestQueue");
    fn_CloseRQ   pClRQ  = (fn_CloseRQ)gpa("httpapi.dll", "HttpCloseRequestQueue");

    if (!pHInit || !pHTerm || !pCSS || !pCUG || !pCRQ) {
        p23_skip("p23.httpws.http_all", "httpapi.dll missing");
    } else {
        P23_HTTPAPI_VER v2 = { 2, 0 }, vbad = { 9, 9 };
        uint64_t sid = 0, gid = 0;
        HANDLE rq = NULL;
        ULONG init_rc = 1;

        PROBE_BEGIN("p23.httpws.http_init_badver");
            _ret = pHInit(vbad, 1, NULL);
        PROBE_END();

        PROBE_BEGIN("p23.httpws.http_init");
            init_rc = pHInit(v2, 3 /* SERVER|CONFIG */, NULL);
            _ret = init_rc;
        PROBE_END();

        if (init_rc == 0) {
            PROBE_BEGIN("p23.httpws.http_create_session");
                _ret = pCSS(v2, &sid, 0);
                snprintf(_extra, sizeof(_extra), "nz=%d", sid != 0);
            PROBE_END();

            if (sid) {
                PROBE_BEGIN("p23.httpws.http_create_urlgroup");
                    _ret = pCUG(sid, &gid, 0);
                    snprintf(_extra, sizeof(_extra), "nz=%d", gid != 0);
                PROBE_END();
            }

            PROBE_BEGIN("p23.httpws.http_create_rq");
                _ret = pCRQ(v2, NULL, NULL, 0, &rq);
                snprintf(_extra, sizeof(_extra), "nonnull=%d", rq != NULL);
            PROBE_END();

            if (gid && rq) {
                PROBE_BEGIN("p23.httpws.http_bind_urlgroup");
                    P23_HTTP_BINDING bi = { 1 /* Present */, rq };
                    _ret = pSetUG(gid, 7 /* HttpServerBindingProperty */, &bi, sizeof(bi));
                PROBE_END();
            }

            if (gid) {
                PROBE_BEGIN("p23.httpws.http_add_bad_url");
                    _ret = pAddU(gid, L"not_a_valid_url", 0, 0);
                PROBE_END();

                PROBE_BEGIN("p23.httpws.http_add_missing_slash");
                    _ret = pAddU(gid, L"http://127.0.0.1:18080", 0, 0);
                PROBE_END();
            }

            if (rq) {
                PROBE_BEGIN("p23.httpws.http_shutdown_rq");
                    _ret = pSRQ(rq);
                PROBE_END();
            }

            PROBE_BEGIN("p23.httpws.http_close_all");
                ULONG r1 = rq  ? pClRQ(rq) : 0;
                ULONG r2 = gid ? pClUG(gid) : 0;
                ULONG r3 = sid ? pClSS(sid) : 0;
                _ret = r1 ? r1 : r2 ? r2 : r3;
            PROBE_END();

            PROBE_BEGIN("p23.httpws.http_term");
                _ret = pHTerm(3, NULL);
            PROBE_END();
        }
    }

    /* ---- 8b. websocket.dll ---- */
    typedef HRESULT (WINAPI *fn_WsCreateCli)(const void *, ULONG, HANDLE *);
    typedef HRESULT (WINAPI *fn_WsCreateSrv)(const void *, ULONG, HANDLE *);
    typedef void    (WINAPI *fn_WsDelete)(HANDLE);
    typedef HRESULT (WINAPI *fn_WsBegCli)(HANDLE, const char **, ULONG, const char **, ULONG, const P23_WS_HDR *, ULONG, P23_WS_HDR **, ULONG *);
    typedef HRESULT (WINAPI *fn_WsEndCli)(HANDLE, const P23_WS_HDR *, ULONG, ULONG *, ULONG *, ULONG *);
    typedef HRESULT (WINAPI *fn_WsBegSrv)(HANDLE, const char *, const char **, ULONG, const P23_WS_HDR *, ULONG, P23_WS_HDR **, ULONG *);
    typedef HRESULT (WINAPI *fn_WsEndSrv)(HANDLE);
    typedef HRESULT (WINAPI *fn_WsSend)(HANDLE, ULONG, P23_WS_BUF *, void *);
    typedef HRESULT (WINAPI *fn_WsRecv)(HANDLE, P23_WS_BUF *, void *);
    typedef HRESULT (WINAPI *fn_WsGetAct)(HANDLE, INT32, P23_WS_BUF *, ULONG *, INT32 *, ULONG *, void **, void **);
    typedef void    (WINAPI *fn_WsCompAct)(HANDLE, void *, ULONG);

    fn_WsCreateCli pWCli   = (fn_WsCreateCli)gpa("websocket.dll", "WebSocketCreateClientHandle");
    fn_WsCreateSrv pWSrv   = (fn_WsCreateSrv)gpa("websocket.dll", "WebSocketCreateServerHandle");
    fn_WsDelete    pWDel   = (fn_WsDelete)gpa("websocket.dll", "WebSocketDeleteHandle");
    fn_WsBegCli    pWBegC  = (fn_WsBegCli)gpa("websocket.dll", "WebSocketBeginClientHandshake");
    fn_WsEndCli    pWEndC  = (fn_WsEndCli)gpa("websocket.dll", "WebSocketEndClientHandshake");
    fn_WsBegSrv    pWBegS  = (fn_WsBegSrv)gpa("websocket.dll", "WebSocketBeginServerHandshake");
    fn_WsEndSrv    pWEndS  = (fn_WsEndSrv)gpa("websocket.dll", "WebSocketEndServerHandshake");
    fn_WsSend      pWSend  = (fn_WsSend)gpa("websocket.dll", "WebSocketSend");
    fn_WsRecv      pWRecv  = (fn_WsRecv)gpa("websocket.dll", "WebSocketReceive");
    fn_WsGetAct    pWAct   = (fn_WsGetAct)gpa("websocket.dll", "WebSocketGetAction");
    fn_WsCompAct   pWComp  = (fn_WsCompAct)gpa("websocket.dll", "WebSocketCompleteAction");

    if (!pWCli || !pWSrv || !pWBegC || !pWEndC || !pWBegS || !pWEndS || !pWSend || !pWRecv || !pWAct || !pWComp) {
        p23_skip("p23.httpws.ws_all", "websocket.dll missing");
        return;
    }

    PROBE_BEGIN("p23.httpws.ws_null_handle");
        _ret = (uint32_t)pWCli(NULL, 0, NULL);
    PROBE_END();

    HANDLE cli = NULL, srv = NULL;
    PROBE_BEGIN("p23.httpws.ws_create_client");
        _ret = (uint32_t)pWCli(NULL, 0, &cli);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", cli != NULL);
    PROBE_END();

    PROBE_BEGIN("p23.httpws.ws_create_server");
        _ret = (uint32_t)pWSrv(NULL, 0, &srv);
        snprintf(_extra, sizeof(_extra), "nonnull=%d", srv != NULL);
    PROBE_END();

    if (cli && srv) {
        static const char *subp[1] = { "chat" };
        P23_WS_HDR *cli_hdrs = NULL, *srv_hdrs = NULL;
        ULONG cli_cnt = 0, srv_cnt = 0;

        PROBE_BEGIN("p23.httpws.ws_cli_begin_hs");
            HRESULT hr = pWBegC(cli, subp, 1, NULL, 0, NULL, 0, &cli_hdrs, &cli_cnt);
            ULONG klen = 0;
            int has_v13 = 0;
            for (ULONG i = 0; SUCCEEDED(hr) && i < cli_cnt; i++) {
                if (cli_hdrs[i].ulNameLength == 17 && _strnicmp(cli_hdrs[i].pcName, "Sec-WebSocket-Key", 17) == 0)
                    klen = cli_hdrs[i].ulValueLength;
                if (cli_hdrs[i].ulNameLength == 21 && _strnicmp(cli_hdrs[i].pcName, "Sec-WebSocket-Version", 21) == 0 &&
                    cli_hdrs[i].ulValueLength == 2 && memcmp(cli_hdrs[i].pcValue, "13", 2) == 0)
                    has_v13 = 1;
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "klen=%lu v13=%d", (unsigned long)klen, has_v13);
        PROBE_END();

        PROBE_BEGIN("p23.httpws.ws_srv_begin_hs");
            /* Combine client additional headers with Host/Upgrade/Connection if missing */
            P23_WS_HDR req_hdrs[16];
            ULONG req_cnt = 0;
            int has_host = 0, has_upg = 0, has_conn = 0;
            for (ULONG i = 0; i < cli_cnt && req_cnt < 13; i++) {
                req_hdrs[req_cnt++] = cli_hdrs[i];
                if (cli_hdrs[i].ulNameLength == 4 && _strnicmp(cli_hdrs[i].pcName, "Host", 4) == 0) has_host = 1;
                if (cli_hdrs[i].ulNameLength == 7 && _strnicmp(cli_hdrs[i].pcName, "Upgrade", 7) == 0) has_upg = 1;
                if (cli_hdrs[i].ulNameLength == 10 && _strnicmp(cli_hdrs[i].pcName, "Connection", 10) == 0) has_conn = 1;
            }
            if (!has_host) { P23_WS_HDR h = { "Host", 4, "localhost", 9 }; req_hdrs[req_cnt++] = h; }
            if (!has_upg)  { P23_WS_HDR h = { "Upgrade", 7, "websocket", 9 }; req_hdrs[req_cnt++] = h; }
            if (!has_conn) { P23_WS_HDR h = { "Connection", 10, "Upgrade", 7 }; req_hdrs[req_cnt++] = h; }
            HRESULT hr = pWBegS(srv, "chat", NULL, 0, req_hdrs, req_cnt, &srv_hdrs, &srv_cnt);
            ULONG alen = 0;
            for (ULONG i = 0; SUCCEEDED(hr) && i < srv_cnt; i++) {
                if (srv_hdrs[i].ulNameLength == 20 && _strnicmp(srv_hdrs[i].pcName, "Sec-WebSocket-Accept", 20) == 0)
                    alen = srv_hdrs[i].ulValueLength;
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "alen=%lu", (unsigned long)alen);
        PROBE_END();

        PROBE_BEGIN("p23.httpws.ws_cli_end_hs");
            P23_WS_HDR resp_hdrs[16];
            ULONG resp_cnt = 0;
            int has_upg = 0, has_conn = 0;
            for (ULONG i = 0; i < srv_cnt && resp_cnt < 14; i++) {
                resp_hdrs[resp_cnt++] = srv_hdrs[i];
                if (srv_hdrs[i].ulNameLength == 7 && _strnicmp(srv_hdrs[i].pcName, "Upgrade", 7) == 0) has_upg = 1;
                if (srv_hdrs[i].ulNameLength == 10 && _strnicmp(srv_hdrs[i].pcName, "Connection", 10) == 0) has_conn = 1;
            }
            if (!has_upg)  { P23_WS_HDR h = { "Upgrade", 7, "websocket", 9 }; resp_hdrs[resp_cnt++] = h; }
            if (!has_conn) { P23_WS_HDR h = { "Connection", 10, "Upgrade", 7 }; resp_hdrs[resp_cnt++] = h; }
            ULONG sel_sub = 99;
            HRESULT hr = pWEndC(cli, resp_hdrs, resp_cnt, NULL, NULL, &sel_sub);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "sub=%lu", (unsigned long)sel_sub);
        PROBE_END();

        PROBE_BEGIN("p23.httpws.ws_srv_end_hs");
            _ret = (uint32_t)pWEndS(srv);
        PROBE_END();

        /* Client -> Server masked UTF-8 text frame roundtrip */
        BYTE wire_c2s[64] = {0};
        ULONG wire_c2s_len = 0;
        PROBE_BEGIN("p23.httpws.ws_cli_send_text");
            static BYTE msg[] = "HelloWS!";
            P23_WS_BUF sb = {0};
            sb.Data.pbBuffer = msg;
            sb.Data.ulBufferLength = 8;
            HRESULT hr = pWSend(cli, 0x80000000u /* UTF8_MESSAGE */, &sb, (void *)(uintptr_t)0x11);
            INT32 act = 0;
            ULONG bcnt = 2, btype = 0;
            P23_WS_BUF db[2];
            void *appc = NULL, *actc = NULL;
            if (SUCCEEDED(hr)) hr = pWAct(cli, 1 /* SEND */, db, &bcnt, &act, &btype, &appc, &actc);
            if (SUCCEEDED(hr) && act == 1 /* SEND_TO_NETWORK */) {
                for (ULONG i = 0; i < bcnt && wire_c2s_len + db[i].Data.ulBufferLength <= sizeof(wire_c2s); i++) {
                    memcpy(wire_c2s + wire_c2s_len, db[i].Data.pbBuffer, db[i].Data.ulBufferLength);
                    wire_c2s_len += db[i].Data.ulBufferLength;
                }
                pWComp(cli, actc, wire_c2s_len);
                /* Drain INDICATE_SEND_COMPLETE */
                bcnt = 2;
                if (SUCCEEDED(pWAct(cli, 1, db, &bcnt, &act, &btype, &appc, &actc)) && act == 2)
                    pWComp(cli, actc, 0);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "wlen=%lu b0=0x%02x masked=%d plen=%u",
                     (unsigned long)wire_c2s_len, wire_c2s[0], (wire_c2s[1] & 0x80) ? 1 : 0, wire_c2s[1] & 0x7F);
        PROBE_END();

        PROBE_BEGIN("p23.httpws.ws_srv_recv_text");
            BYTE rbuf[64] = {0};
            ULONG rlen = 0, rtype = 0;
            HRESULT hr = pWRecv(srv, NULL, (void *)(uintptr_t)0x22);
            INT32 act = 0;
            ULONG bcnt = 2;
            P23_WS_BUF db[2];
            void *appc = NULL, *actc = NULL;
            if (SUCCEEDED(hr)) hr = pWAct(srv, 2 /* RECEIVE */, db, &bcnt, &act, &rtype, &appc, &actc);
            if (SUCCEEDED(hr) && act == 3 /* RECEIVE_FROM_NETWORK */ && bcnt >= 1 && db[0].Data.ulBufferLength >= wire_c2s_len) {
                memcpy(db[0].Data.pbBuffer, wire_c2s, wire_c2s_len);
                pWComp(srv, actc, wire_c2s_len);
                bcnt = 2;
                hr = pWAct(srv, 2, db, &bcnt, &act, &rtype, &appc, &actc);
                if (SUCCEEDED(hr) && act == 4 /* INDICATE_RECEIVE_COMPLETE */ && bcnt >= 1) {
                    rlen = db[0].Data.ulBufferLength < sizeof(rbuf) - 1 ? db[0].Data.ulBufferLength : sizeof(rbuf) - 1;
                    memcpy(rbuf, db[0].Data.pbBuffer, rlen);
                    pWComp(srv, actc, 0);
                }
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "act=%d type=0x%lx txt=%s", act, (unsigned long)rtype, p23_ca((char *)rbuf, rlen));
        PROBE_END();

        /* Server -> Client unmasked binary frame roundtrip */
        BYTE wire_s2c[64] = {0};
        ULONG wire_s2c_len = 0;
        PROBE_BEGIN("p23.httpws.ws_srv_send_bin");
            static BYTE bin4[4] = { 1, 2, 3, 4 };
            P23_WS_BUF sb = {0};
            sb.Data.pbBuffer = bin4;
            sb.Data.ulBufferLength = 4;
            HRESULT hr = pWSend(srv, 0x80000002u /* BINARY_MESSAGE */, &sb, NULL);
            INT32 act = 0;
            ULONG bcnt = 2, btype = 0;
            P23_WS_BUF db[2];
            void *appc = NULL, *actc = NULL;
            if (SUCCEEDED(hr)) hr = pWAct(srv, 1, db, &bcnt, &act, &btype, &appc, &actc);
            if (SUCCEEDED(hr) && act == 1) {
                for (ULONG i = 0; i < bcnt && wire_s2c_len + db[i].Data.ulBufferLength <= sizeof(wire_s2c); i++) {
                    memcpy(wire_s2c + wire_s2c_len, db[i].Data.pbBuffer, db[i].Data.ulBufferLength);
                    wire_s2c_len += db[i].Data.ulBufferLength;
                }
                pWComp(srv, actc, wire_s2c_len);
                bcnt = 2;
                if (SUCCEEDED(pWAct(srv, 1, db, &bcnt, &act, &btype, &appc, &actc)) && act == 2)
                    pWComp(srv, actc, 0);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "wlen=%lu b0=0x%02x masked=%d",
                     (unsigned long)wire_s2c_len, wire_s2c[0], (wire_s2c[1] & 0x80) ? 1 : 0);
        PROBE_END();

        PROBE_BEGIN("p23.httpws.ws_cli_recv_bin");
            BYTE rbuf[16] = {0};
            ULONG rlen = 0, rtype = 0;
            HRESULT hr = pWRecv(cli, NULL, NULL);
            INT32 act = 0;
            ULONG bcnt = 2;
            P23_WS_BUF db[2];
            void *appc = NULL, *actc = NULL;
            if (SUCCEEDED(hr)) hr = pWAct(cli, 2, db, &bcnt, &act, &rtype, &appc, &actc);
            if (SUCCEEDED(hr) && act == 3 && bcnt >= 1 && db[0].Data.ulBufferLength >= wire_s2c_len) {
                memcpy(db[0].Data.pbBuffer, wire_s2c, wire_s2c_len);
                pWComp(cli, actc, wire_s2c_len);
                bcnt = 2;
                hr = pWAct(cli, 2, db, &bcnt, &act, &rtype, &appc, &actc);
                if (SUCCEEDED(hr) && act == 4 && bcnt >= 1) {
                    rlen = db[0].Data.ulBufferLength < sizeof(rbuf) ? db[0].Data.ulBufferLength : sizeof(rbuf);
                    memcpy(rbuf, db[0].Data.pbBuffer, rlen);
                    pWComp(cli, actc, 0);
                }
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "type=0x%lx len=%lu eq=%d",
                     (unsigned long)rtype, (unsigned long)rlen,
                     (rlen == 4 && rbuf[0] == 1 && rbuf[1] == 2 && rbuf[2] == 3 && rbuf[3] == 4));
        PROBE_END();

        /* Client CLOSE frame */
        PROBE_BEGIN("p23.httpws.ws_cli_send_close");
            P23_WS_BUF cb = {0};
            cb.CloseStatus.usStatus = 1000;
            HRESULT hr = pWSend(cli, 0x80000004u /* CLOSE */, &cb, NULL);
            INT32 act = 0;
            ULONG bcnt = 2, btype = 0;
            P23_WS_BUF db[2];
            void *appc = NULL, *actc = NULL;
            BYTE b0 = 0;
            if (SUCCEEDED(hr)) hr = pWAct(cli, 1, db, &bcnt, &act, &btype, &appc, &actc);
            if (SUCCEEDED(hr) && act == 1 && bcnt >= 1 && db[0].Data.ulBufferLength >= 1) {
                b0 = db[0].Data.pbBuffer[0];
                pWComp(cli, actc, db[0].Data.ulBufferLength);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "act=%d b0=0x%02x", act, b0);
        PROBE_END();
    }

    /* Bad Sec-WebSocket-Accept -> E_INVALID_PROTOCOL_FORMAT */
    PROBE_BEGIN("p23.httpws.ws_bad_accept");
        HANDLE c2 = NULL;
        HRESULT hr = pWCli(NULL, 0, &c2);
        if (SUCCEEDED(hr) && c2) {
            P23_WS_HDR *ch = NULL;
            ULONG cc = 0;
            hr = pWBegC(c2, NULL, 0, NULL, 0, NULL, 0, &ch, &cc);
            if (SUCCEEDED(hr)) {
                P23_WS_HDR bad[3] = {
                    { "Connection", 10, "Upgrade", 7 },
                    { "Upgrade", 7, "websocket", 9 },
                    { "Sec-WebSocket-Accept", 20, "AAAAAAAAAAAAAAAAAAAAAAAAAAAA", 28 }
                };
                hr = pWEndC(c2, bad, 3, NULL, NULL, NULL);
            }
            pWDel(c2);
        }
        _ret = (uint32_t)hr;
    PROBE_END();

    if (cli) pWDel(cli);
    if (srv) pWDel(srv);
}

/* ================================================================== 9. jsproxy + urlmon + wininet */

typedef struct {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;
    DWORD  dwSchemeLength;
    INT    nScheme;
    LPWSTR lpszHostName;
    DWORD  dwHostNameLength;
    WORD   nPort;
    LPWSTR lpszUserName;
    DWORD  dwUserNameLength;
    LPWSTR lpszPassword;
    DWORD  dwPasswordLength;
    LPWSTR lpszUrlPath;
    DWORD  dwUrlPathLength;
    LPWSTR lpszExtraInfo;
    DWORD  dwExtraInfoLength;
} P23_URL_COMPONENTSW;

typedef struct {
    DWORD    dwStructSize;
    LPWSTR   lpszSourceUrlName;
    LPWSTR   lpszLocalFileName;
    DWORD    CacheEntryType;
    DWORD    dwUseCount;
    DWORD    dwHitRate;
    DWORD    dwSizeLow;
    DWORD    dwSizeHigh;
    FILETIME LastModifiedTime;
    FILETIME ExpireTime;
    FILETIME LastAccessTime;
    FILETIME LastSyncTime;
    LPWSTR   lpHeaderInfo;
    DWORD    dwHeaderInfoSize;
    LPWSTR   lpszFileExtension;
    DWORD    dwReserved;
} P23_CACHE_ENTRYW;

static void probe_p23_web(void)
{
    /* ---- 9a. jsproxy.dll ---- */
    typedef BOOL (WINAPI *fn_PacInit)(DWORD, char *, char *, void *, void *);
    typedef BOOL (WINAPI *fn_PacDeinit)(char *, DWORD);
    typedef BOOL (WINAPI *fn_PacGet)(const char *, DWORD, char *, DWORD, char **, DWORD *);

    fn_PacInit   pPacInit   = (fn_PacInit)gpa("jsproxy.dll", "InternetInitializeAutoProxyDll");
    fn_PacDeinit pPacDeinit = (fn_PacDeinit)gpa("jsproxy.dll", "InternetDeInitializeAutoProxyDll");
    fn_PacGet    pPacGet    = (fn_PacGet)gpa("jsproxy.dll", "InternetGetProxyInfo");

    if (!pPacInit || !pPacDeinit || !pPacGet) {
        p23_skip("p23.web.pac_all", "jsproxy.dll missing");
    } else {
        char pac_path[MAX_PATH];
        char tmp_a[MAX_PATH] = {0};
        GetTempPathA(MAX_PATH, tmp_a);
        snprintf(pac_path, sizeof(pac_path), "%sp23_pac_%lu.pac", tmp_a, (unsigned long)GetCurrentProcessId());
        {
            static const char pac_js[] =
                "function FindProxyForURL(url, host) {\n"
                "  if (host == \"localhost\" || isPlainHostName(host)) return \"DIRECT\";\n"
                "  return \"PROXY 127.0.0.1:8080\";\n"
                "}\n";
            HANDLE hf = CreateFileA(pac_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, pac_js, (DWORD)(sizeof(pac_js) - 1), &wr, NULL);
                CloseHandle(hf);
            }
        }

        PROBE_BEGIN("p23.web.pac_null_err");
            _ret = (uint32_t)pPacInit(0, NULL, NULL, NULL, NULL);
        PROBE_END();

        BOOL pac_ok = FALSE;
        PROBE_BEGIN("p23.web.pac_init_file");
            pac_ok = pPacInit(0, pac_path, NULL, NULL, NULL);
            _ret = (uint32_t)pac_ok;
        PROBE_END();

        if (pac_ok) {
            PROBE_BEGIN("p23.web.pac_direct");
                char *out = NULL;
                DWORD olen = 0;
                char host[] = "localhost";
                _ret = (uint32_t)pPacGet("http://localhost/test", 21, host, 9, &out, &olen);
                snprintf(_extra, sizeof(_extra), "res=%s", p23_ca(out, 32));
                if (out) GlobalFree(out);
            PROBE_END();

            PROBE_BEGIN("p23.web.pac_proxy");
                char *out = NULL;
                DWORD olen = 0;
                char host[] = "example.com";
                _ret = (uint32_t)pPacGet("http://example.com/a", 20, host, 11, &out, &olen);
                snprintf(_extra, sizeof(_extra), "res=%s", p23_ca(out, 32));
                if (out) GlobalFree(out);
            PROBE_END();

            PROBE_BEGIN("p23.web.pac_plain_host");
                char *out = NULL;
                DWORD olen = 0;
                char host[] = "intranet";
                _ret = (uint32_t)pPacGet("http://intranet/x", 17, host, 8, &out, &olen);
                snprintf(_extra, sizeof(_extra), "res=%s", p23_ca(out, 32));
                if (out) GlobalFree(out);
            PROBE_END();

            PROBE_BEGIN("p23.web.pac_deinit");
                _ret = (uint32_t)pPacDeinit(NULL, 0);
            PROBE_END();
        }
        DeleteFileA(pac_path);
    }

    /* ---- 9b. urlmon.dll ---- */
    typedef HRESULT (WINAPI *fn_FindMime)(void *, LPCWSTR, void *, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
    typedef HRESULT (WINAPI *fn_CreateSecMgr)(void *, void **, DWORD);
    typedef HRESULT (WINAPI *fn_ParseUrl)(LPCWSTR, ULONG, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
    typedef HRESULT (WINAPI *fn_CombineUrlEx)(void *, LPCWSTR, DWORD, void **, DWORD_PTR);
    typedef HRESULT (WINAPI *fn_CreateUrlMkEx)(void *, LPCWSTR, void **, DWORD);
    typedef void    (WINAPI *fn_CoTaskMemFree)(void *);
    typedef void    (WINAPI *fn_SysFreeString)(P23_BSTR);

    fn_FindMime     pMime   = (fn_FindMime)gpa("urlmon.dll", "FindMimeFromData");
    fn_CreateSecMgr pSecMgr = (fn_CreateSecMgr)gpa("urlmon.dll", "CoInternetCreateSecurityManager");
    fn_ParseUrl     pParse  = (fn_ParseUrl)gpa("urlmon.dll", "CoInternetParseUrl");
    fn_CreateUri    pCUri   = (fn_CreateUri)gpa("urlmon.dll", "CreateUri");
    fn_CombineUrlEx pCombEx = (fn_CombineUrlEx)gpa("urlmon.dll", "CoInternetCombineUrlEx");
    fn_CreateUrlMkEx pMkEx  = (fn_CreateUrlMkEx)gpa("urlmon.dll", "CreateURLMonikerEx");
    fn_CoTaskMemFree pCTMF  = (fn_CoTaskMemFree)gpa("ole32.dll", "CoTaskMemFree");
    fn_SysFreeString pBFree = (fn_SysFreeString)gpa("oleaut32.dll", "SysFreeString");

    if (!pMime || !pSecMgr || !pParse || !pMkEx || !pCTMF) {
        p23_skip("p23.web.urlmon_all", "urlmon.dll missing");
    } else {
        static const struct {
            const char *id;
            const BYTE  data[32];
            DWORD       len;
            LPCWSTR     proposed;
        } mime_cases[] = {
            { "p23.web.mime_html", "<html><body>hi</body></html>", 28, NULL },
            { "p23.web.mime_xml",  "<?xml version=\"1.0\"?><a/>", 25, NULL },
            { "p23.web.mime_png",  { 0x89,'P','N','G',0x0D,0x0A,0x1A,0x0A,0,0,0,13,'I','H','D','R' }, 16, NULL },
            { "p23.web.mime_jpeg", { 0xFF,0xD8,0xFF,0xE0,0x00,0x10,'J','F','I','F',0,1,1,0,0,1 }, 16, NULL },
            { "p23.web.mime_text", "plain utf8 text\n", 16, NULL },
            { "p23.web.mime_octet",{ 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 }, 16, NULL },
            { "p23.web.mime_proposed", "{\"a\":1}", 7, L"application/json" }
        };
        for (size_t i = 0; i < P23_N(mime_cases); i++) {
            PROBE_BEGIN(mime_cases[i].id);
                BYTE wbuf[64];
                WCHAR wprop[64];
                LPCWSTR prop = NULL;
                LPWSTR out = NULL;
                memset(wbuf, 0, sizeof(wbuf));
                memcpy(wbuf, mime_cases[i].data, mime_cases[i].len);
                if (mime_cases[i].proposed) {
                    size_t plen = wcslen(mime_cases[i].proposed);
                    if (plen > 63) plen = 63;
                    memcpy(wprop, mime_cases[i].proposed, plen * sizeof(WCHAR));
                    wprop[plen] = 0;
                    prop = wprop;
                }
                _ret = (uint32_t)pMime(NULL, NULL, wbuf, mime_cases[i].len,
                                       prop, 0, &out, 0);
                snprintf(_extra, sizeof(_extra), "mime=%s", p23_wa(out, 32));
                if (out) pCTMF(out);
            PROBE_END();
        }

        void *sm = NULL;
        PROBE_BEGIN("p23.web.secmgr_create");
            _ret = (uint32_t)pSecMgr(NULL, &sm, 0);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", sm != NULL);
        PROBE_END();

        if (sm) {
            static const struct { const char *id; LPCWSTR url; } zones[] = {
                { "p23.web.secmgr_zone_file",     L"file:///C:/test.txt" },
                { "p23.web.secmgr_zone_loopback", L"http://127.0.0.1/" },
                { "p23.web.secmgr_zone_inet",     L"http://example.com/" },
                { "p23.web.secmgr_zone_about",    L"about:blank" }
            };
            for (size_t i = 0; i < P23_N(zones); i++) {
                PROBE_BEGIN(zones[i].id);
                    DWORD z = 99;
                    _ret = (uint32_t)P23_M(sm, 5, HRESULT, (void *, LPCWSTR, DWORD *, DWORD))(sm, zones[i].url, &z, 0);
                    snprintf(_extra, sizeof(_extra), "zone=%lu", (unsigned long)z);
                PROBE_END();
            }

            PROBE_BEGIN("p23.web.secmgr_action");
                DWORD pol = 0xdead;
                _ret = (uint32_t)P23_M(sm, 7, HRESULT, (void *, LPCWSTR, DWORD, BYTE *, DWORD, BYTE *, DWORD, DWORD, DWORD))(
                    sm, L"http://example.com/", 0x1400 /* URLACTION_SCRIPT_RUN */,
                    (BYTE *)&pol, sizeof(pol), NULL, 0, 1 /* PUAF_NOUI */, 0);
                snprintf(_extra, sizeof(_extra), "pol=0x%lx", (unsigned long)pol);
            PROBE_END();

            p23_rel(&sm);
        }

        PROBE_BEGIN("p23.web.parse_url_parts");
            WCHAR sch[32] = {0}, dom[64] = {0}, can[128] = {0};
            DWORD c1 = 0, c2 = 0, c3 = 0;
            LPCWSTR u = L"https://sub.example.com:8443/a/../b?q=1";
            HRESULT h1 = pParse(u, 13 /* PARSE_SCHEMA */, 0, sch, 32, &c1, 0);
            HRESULT h2 = pParse(u, 15 /* PARSE_DOMAIN */, 0, dom, 64, &c2, 0);
            HRESULT h3 = pParse(u, 1  /* PARSE_CANONICALIZE */, 0, can, 128, &c3, 0);
            _ret = (uint32_t)(FAILED(h1) ? h1 : FAILED(h2) ? h2 : h3);
            snprintf(_extra, sizeof(_extra), "s=%s d=%s c=%s", p23_wa(sch, 10), p23_wa(dom, 20), p23_wa(can, 36));
        PROBE_END();

        if (pCUri && pCombEx && pBFree) {
            PROBE_BEGIN("p23.web.combine_url_ex");
                void *u1 = NULL, *u2 = NULL;
                P23_BSTR abs = NULL;
                HRESULT h1 = pCUri(L"https://example.com/dir/page.html", 0, 0, &u1);
                HRESULT h2 = (SUCCEEDED(h1) && u1) ? pCombEx(u1, L"../sub/x.txt", 0, &u2, 0) : h1;
                if (SUCCEEDED(h2) && u2) P23_M(u2, 7, HRESULT, (void *, P23_BSTR *))(u2, &abs);
                _ret = (uint32_t)h2;
                snprintf(_extra, sizeof(_extra), "uri=%s", p23_wa(abs, 48));
                if (abs) pBFree(abs);
                p23_rel(&u2); p23_rel(&u1);
            PROBE_END();
        } else {
            p23_skip("p23.web.combine_url_ex", "CreateUri/CoInternetCombineUrlEx missing");
        }

        PROBE_BEGIN("p23.web.moniker_rt");
            void *mk1 = NULL, *mk2 = NULL;
            LPWSTR dn = NULL;
            HRESULT h1 = pMkEx(NULL, L"https://example.com/a/b", &mk1, 1 /* URL_MK_UNIFORM */);
            HRESULT h2 = (SUCCEEDED(h1) && mk1) ? pMkEx(mk1, L"../c", &mk2, 1) : h1;
            HRESULT hd = (SUCCEEDED(h2) && mk2) ? P23_M(mk2, 20, HRESULT, (void *, void *, void *, LPWSTR *))(mk2, NULL, NULL, &dn) : h2;
            HRESULT eq1 = (mk1 && mk2) ? P23_M(mk1, 13, HRESULT, (void *, void *))(mk1, mk2) : -1;
            HRESULT eq2 = mk1 ? P23_M(mk1, 13, HRESULT, (void *, void *))(mk1, mk1) : -1;
            _ret = (uint32_t)hd;
            snprintf(_extra, sizeof(_extra), "dn=%s eq12=0x%lx eq11=0x%lx",
                     p23_wa(dn, 32), (unsigned long)eq1, (unsigned long)eq2);
            if (dn) pCTMF(dn);
            p23_rel(&mk2); p23_rel(&mk1);
        PROBE_END();
    }

    /* ---- 9c. wininet.dll ---- */
    typedef BOOL (WINAPI *fn_CanonW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_CombW)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_TimeFrom)(const SYSTEMTIME *, DWORD, LPWSTR, DWORD);
    typedef BOOL (WINAPI *fn_TimeTo)(LPCWSTR, SYSTEMTIME *, DWORD);
    typedef BOOL (WINAPI *fn_CrackW)(LPCWSTR, DWORD, DWORD, P23_URL_COMPONENTSW *);
    typedef BOOL (WINAPI *fn_CreateCache)(LPCWSTR, DWORD, LPCWSTR, LPWSTR, DWORD);
    typedef BOOL (WINAPI *fn_CommitCache)(LPCWSTR, LPCWSTR, FILETIME, FILETIME, DWORD, LPCWSTR, DWORD, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *fn_GetCache)(LPCWSTR, P23_CACHE_ENTRYW *, DWORD *);
    typedef BOOL (WINAPI *fn_DelCache)(LPCWSTR);

    fn_CanonW      pCanon = (fn_CanonW)gpa("wininet.dll", "InternetCanonicalizeUrlW");
    fn_CombW       pComb  = (fn_CombW)gpa("wininet.dll", "InternetCombineUrlW");
    fn_TimeFrom    pTFrom = (fn_TimeFrom)gpa("wininet.dll", "InternetTimeFromSystemTimeW");
    fn_TimeTo      pTTo   = (fn_TimeTo)gpa("wininet.dll", "InternetTimeToSystemTimeW");
    fn_CrackW      pCrack = (fn_CrackW)gpa("wininet.dll", "InternetCrackUrlW");
    fn_CreateCache pCCac  = (fn_CreateCache)gpa("wininet.dll", "CreateUrlCacheEntryW");
    fn_CommitCache pMCac  = (fn_CommitCache)gpa("wininet.dll", "CommitUrlCacheEntryW");
    fn_GetCache    pGCac  = (fn_GetCache)gpa("wininet.dll", "GetUrlCacheEntryInfoW");
    fn_DelCache    pDCac  = (fn_DelCache)gpa("wininet.dll", "DeleteUrlCacheEntryW");

    if (!pCanon || !pComb || !pTFrom || !pTTo || !pCrack) {
        p23_skip("p23.web.wininet_all", "wininet.dll missing");
        return;
    }

    PROBE_BEGIN("p23.web.inet_canon_rel");
        WCHAR out[128] = {0}; DWORD len = 128;
        _ret = (uint32_t)pCanon(L"http://example.com/a/b/../c", out, &len, 0);
        snprintf(_extra, sizeof(_extra), "u=%s", p23_wa(out, 48));
    PROBE_END();

    PROBE_BEGIN("p23.web.inet_canon_enc_pct");
        WCHAR out[128] = {0}; DWORD len = 128;
        _ret = (uint32_t)pCanon(L"http://example.com/a b%20c", out, &len, 0x00001000u /* ICU_ENCODE_PERCENT */);
        snprintf(_extra, sizeof(_extra), "u=%s", p23_wa(out, 48));
    PROBE_END();

    PROBE_BEGIN("p23.web.inet_canon_no_enc");
        WCHAR out[128] = {0}; DWORD len = 128;
        _ret = (uint32_t)pCanon(L"http://example.com/a b", out, &len, 0x20000000u /* ICU_NO_ENCODE */);
        snprintf(_extra, sizeof(_extra), "u=%s", p23_wa(out, 48));
    PROBE_END();

    PROBE_BEGIN("p23.web.inet_canon_decode");
        WCHAR out[128] = {0}; DWORD len = 128;
        _ret = (uint32_t)pCanon(L"http://example.com/a%20b", out, &len, 0x10000000u /* ICU_DECODE */);
        snprintf(_extra, sizeof(_extra), "u=%s", p23_wa(out, 48));
    PROBE_END();

    PROBE_BEGIN("p23.web.inet_combine");
        WCHAR out[128] = {0}; DWORD len = 128;
        _ret = (uint32_t)pComb(L"https://example.com/x/y/z.html", L"../w.txt?k=1", out, &len, 0);
        snprintf(_extra, sizeof(_extra), "u=%s", p23_wa(out, 48));
    PROBE_END();

    WCHAR rfc_time[64] = {0};
    PROBE_BEGIN("p23.web.inet_time_from");
        SYSTEMTIME st = {0};
        st.wYear = 2024; st.wMonth = 6; st.wDayOfWeek = 6; st.wDay = 15;
        st.wHour = 12; st.wMinute = 30; st.wSecond = 45;
        _ret = (uint32_t)pTFrom(&st, 0 /* INTERNET_RFC1123_FORMAT */, rfc_time, sizeof(rfc_time));
        snprintf(_extra, sizeof(_extra), "t=%s", p23_wa(rfc_time, 48));
    PROBE_END();

    PROBE_BEGIN("p23.web.inet_time_to");
        SYSTEMTIME st = {0};
        _ret = (uint32_t)pTTo(rfc_time[0] ? rfc_time : L"Sat, 15 Jun 2024 12:30:45 GMT", &st, 0);
        snprintf(_extra, sizeof(_extra), "%u-%02u-%02u d=%u %02u:%02u:%02u",
                 st.wYear, st.wMonth, st.wDay, st.wDayOfWeek, st.wHour, st.wMinute, st.wSecond);
    PROBE_END();

    PROBE_BEGIN("p23.web.inet_time_bad");
        SYSTEMTIME st = {0};
        _ret = (uint32_t)pTTo(L"not-a-date", &st, 0);
    PROBE_END();

    PROBE_BEGIN("p23.web.inet_crack_ipv6");
        WCHAR host[64] = {0}, path[64] = {0}, xtra[64] = {0};
        P23_URL_COMPONENTSW uc = {0};
        uc.dwStructSize = sizeof(uc);
        uc.lpszHostName = host; uc.dwHostNameLength = 64;
        uc.lpszUrlPath  = path; uc.dwUrlPathLength  = 64;
        uc.lpszExtraInfo = xtra; uc.dwExtraInfoLength = 64;
        _ret = (uint32_t)pCrack(L"https://[::1]:8080/path/file?a=1#frag", 0, 0, &uc);
        snprintf(_extra, sizeof(_extra), "h=%s p=%u path=%s ex=%s",
                 p23_wa(host, 16), uc.nPort, p23_wa(path, 16), p23_wa(xtra, 16));
    PROBE_END();

    PROBE_BEGIN("p23.web.inet_crack_userpass");
        WCHAR host[64] = {0}, usr[32] = {0}, pwd[32] = {0}, path[32] = {0};
        P23_URL_COMPONENTSW uc = {0};
        uc.dwStructSize = sizeof(uc);
        uc.lpszHostName = host; uc.dwHostNameLength = 64;
        uc.lpszUserName = usr;  uc.dwUserNameLength = 32;
        uc.lpszPassword = pwd;  uc.dwPasswordLength = 32;
        uc.lpszUrlPath  = path; uc.dwUrlPathLength  = 32;
        _ret = (uint32_t)pCrack(L"http://alice:sec@example.com:81/p?q=2", 0, 0, &uc);
        snprintf(_extra, sizeof(_extra), "u=%s pw=%s h=%s p=%u",
                 p23_wa(usr, 12), p23_wa(pwd, 12), p23_wa(host, 16), uc.nPort);
    PROBE_END();

    if (pCCac && pMCac && pGCac && pDCac) {
        WCHAR curl[128], local[MAX_PATH] = {0};
        swprintf(curl, 128, L"http://p23.oracle.invalid/entry_%lu.txt", (unsigned long)GetCurrentProcessId());
        BOOL cok = FALSE;

        PROBE_BEGIN("p23.web.inet_cache_create");
            cok = pCCac(curl, 12, L"txt", local, 0);
            _ret = (uint32_t)cok;
            snprintf(_extra, sizeof(_extra), "path_ok=%d", local[0] != 0);
        PROBE_END();

        if (cok && local[0]) {
            HANDLE hf = CreateFileW(local, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, "p23cachedata", 12, &wr, NULL);
                CloseHandle(hf);
            }
        }

        if (cok) {
            PROBE_BEGIN("p23.web.inet_cache_commit");
                FILETIME zft = {0};
                _ret = (uint32_t)pMCac(curl, local, zft, zft, 1 /* NORMAL_CACHE_ENTRY */, NULL, 0, L"txt", NULL);
            PROBE_END();

            PROBE_BEGIN("p23.web.inet_cache_query");
                BYTE ibuf[2048];
                P23_CACHE_ENTRYW *ci = (P23_CACHE_ENTRYW *)ibuf;
                DWORD cb = sizeof(ibuf);
                memset(ibuf, 0, sizeof(ibuf));
                ci->dwStructSize = sizeof(*ci);
                BOOL ok = pGCac(curl, ci, &cb);
                int umatch = (ok && ci->lpszSourceUrlName && wcscmp(ci->lpszSourceUrlName, curl) == 0);
                _ret = (uint32_t)ok;
                snprintf(_extra, sizeof(_extra), "match=%d sz=%lu", umatch, ok ? (unsigned long)ci->dwSizeLow : 0ul);
            PROBE_END();

            PROBE_BEGIN("p23.web.inet_cache_delete");
                BOOL del_ok = pDCac(curl);
                DWORD del_gle = GetLastError();
                BYTE ibuf[512];
                P23_CACHE_ENTRYW *ci = (P23_CACHE_ENTRYW *)ibuf;
                DWORD cb = sizeof(ibuf);
                memset(ibuf, 0, sizeof(ibuf));
                ci->dwStructSize = sizeof(*ci);
                BOOL after = pGCac(curl, ci, &cb);
                DWORD after_gle = after ? 0 : GetLastError();
                _ret = (uint32_t)del_ok;
                snprintf(_extra, sizeof(_extra), "after=%d gle=%lu", after ? 1 : 0, (unsigned long)after_gle);
                SetLastError(del_gle);
            PROBE_END();
        }
        DeleteFileW(local);
    } else {
        p23_skip("p23.web.inet_cache_all", "wininet cache exports missing");
    }
}

/* ================================================================== Entry point */

static void probe_pass23_all(void)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    fn_CoInitEx pCoInit = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit pCoUninit = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    HRESULT com_hr = pCoInit ? pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */) : (HRESULT)0x80004005u;

    probe_p23_xmllite();
    probe_p23_msxml();
    probe_p23_webservices();
    probe_p23_sqlite();
    probe_p23_esent();
    probe_p23_icu();
    probe_p23_asn1();
    probe_p23_httpws();
    probe_p23_web();

    if (SUCCEEDED(com_hr) && pCoUninit) pCoUninit();
}

/*
 * Regression test for Wave 1440 Artificial Limits removal:
 *   SIB-ALIM-14: ole32_ole1.cpp (64 MiB PRES_MAX), ole32_propset.cpp (64 MiB MAX_SET & 0x100000 caps),
 *                combase_ext.cpp (32 MiB HSTRING_UserUnmarshal & 4 MiB InternalIrot caps)
 *   SIB-ALIM-16: winmm_wave.cpp (128 MiB MAX_PCM PlaySound cap)
 *   SIB-ALIM-17: xmllite.cpp (1 MiB MAX_XML_STR_LEN, 64 MiB MAX_XML_STREAM_SZ streaming, 64M kMaxExpandedChars)
 *   SIB-ALIM-19/20: odbc32.cpp (65,536-char SQL string cap),
 *                   combase_internal_ext.cpp, ws2_32_ws1.cpp (dynamic table caps)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

/* ==================================================================
 * 1. ole32_ole1.cpp: OleConvertOLESTREAMToIStorageEx > 64 MiB
 * ================================================================== */

typedef struct {
    OLESTREAM os;
    BYTE hdr[128];
    DWORD hdr_len;
    uint64_t total_len;
    uint64_t pos;
} BigOleStream;

static DWORD CALLBACK big_os_get(LPOLESTREAM s, void *buf, DWORD n)
{
    BigOleStream *b = (BigOleStream *)s;
    if (b->pos >= b->total_len) return 0;
    uint64_t rem = b->total_len - b->pos;
    DWORD take = (rem < n) ? (DWORD)rem : n;
    DWORD out = 0;
    while (out < take) {
        if (b->pos < b->hdr_len) {
            DWORD c = (DWORD)(b->hdr_len - b->pos);
            if (c > take - out) c = take - out;
            memcpy((BYTE *)buf + out, b->hdr + b->pos, c);
            b->pos += c;
            out += c;
        } else {
            DWORD c = take - out;
            memset((BYTE *)buf + out, 0x5A, c);
            b->pos += c;
            out += c;
        }
    }
    return out;
}

static DWORD CALLBACK big_os_put(LPOLESTREAM s, const void *buf, DWORD n)
{
    (void)s; (void)buf; (void)n;
    return 0;
}

static OLESTREAMVTBL g_big_os_vtbl = { big_os_get, big_os_put };

typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    uint64_t written;
} SinkStream;

static HRESULT WINAPI sink_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        ((SinkStream *)s)->refs++;
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sink_addref(IStream *s) { return (ULONG)++((SinkStream *)s)->refs; }
static ULONG WINAPI sink_release(IStream *s) { return (ULONG)--((SinkStream *)s)->refs; }
static HRESULT WINAPI sink_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)s; (void)pv; (void)cb;
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI sink_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)pv;
    ((SinkStream *)s)->written += cb;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI sink_seek(IStream *s, LARGE_INTEGER d, DWORD orig, ULARGE_INTEGER *np)
{
    (void)s; (void)d; (void)orig;
    if (np) np->QuadPart = 0;
    return S_OK;
}
static HRESULT WINAPI sink_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI sink_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI sink_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI sink_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI sink_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return S_OK; }
static HRESULT WINAPI sink_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return S_OK; }
static HRESULT WINAPI sink_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)f;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = ((SinkStream *)s)->written;
    return S_OK;
}
static HRESULT WINAPI sink_clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }

static IStreamVtbl g_sink_vtbl = {
    sink_qi, sink_addref, sink_release,
    sink_read, sink_write, sink_seek, sink_setsize,
    sink_copyto, sink_commit, sink_revert, sink_lock, sink_unlock, sink_stat, sink_clone
};

static DWORD put32(BYTE *b, DWORD at, DWORD v) { memcpy(b + at, &v, 4); return at + 4; }
static DWORD put_str(BYTE *b, DWORD at, const char *s)
{
    DWORD n = (DWORD)strlen(s) + 1;
    at = put32(b, at, n);
    memcpy(b + at, s, n);
    return at + n;
}

static void test_ole1_pres_65m(HMODULE hOle32)
{
    typedef HRESULT (WINAPI *pfn_ConvEx)(OLESTREAM *, IStorage *, CLIPFORMAT *, LONG *, LONG *, DWORD *, STGMEDIUM *);
    pfn_ConvEx pConvEx = (pfn_ConvEx)(void *)GetProcAddress(hOle32, "OleConvertOLESTREAMToIStorageEx");
    CHECK(pConvEx != NULL, "OleConvertOLESTREAMToIStorageEx export");
    if (!pConvEx) return;

    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb, "ole1: CreateILockBytesOnHGlobal");
    CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg, "ole1: StgCreateDocfileOnILockBytes");
    if (!stg) { if (lb) ILockBytes_Release(lb); return; }

    DWORD pres_sz = 65u * 1024u * 1024u;
    BigOleStream os;
    memset(&os, 0, sizeof os);
    os.os.lpstbl = &g_big_os_vtbl;
    DWORD at = 0;
    at = put32(os.hdr, at, 0x501);
    at = put32(os.hdr, at, 2);
    at = put_str(os.hdr, at, "Pkg");
    at = put32(os.hdr, at, 0);
    at = put32(os.hdr, at, 0);
    at = put32(os.hdr, at, 4);
    memcpy(os.hdr + at, "NATV", 4); at += 4;
    at = put32(os.hdr, at, 0x501);
    at = put32(os.hdr, at, 5);
    at = put_str(os.hdr, at, "DIB");
    at = put32(os.hdr, at, 100);
    at = put32(os.hdr, at, 200);
    at = put32(os.hdr, at, pres_sz);
    os.hdr_len = at;
    os.total_len = (uint64_t)at + (uint64_t)pres_sz;
    os.pos = 0;

    SinkStream sink = { &g_sink_vtbl, 1, 0 };
    STGMEDIUM med;
    memset(&med, 0, sizeof med);
    med.tymed = TYMED_ISTREAM;
    med.pstm = (IStream *)&sink;
    CLIPFORMAT cf = 0;
    LONG w = 0, h = 0;
    DWORD out_sz = 0;
    HRESULT hr = pConvEx(&os.os, stg, &cf, &w, &h, &out_sz, &med);
    CHECK(hr == S_OK, "ole1: OleConvertOLESTREAMToIStorageEx 65 MiB returns S_OK");
    CHECK(cf == CF_DIB && out_sz == pres_sz && sink.written == pres_sz, "ole1: 65 MiB presentation streamed intact");

    IStorage_Release(stg);
    ILockBytes_Release(lb);
}

/* ==================================================================
 * 2. ole32_propset.cpp: > 1 MiB strings, > 0x100000 count, > 64 MiB stream
 * ================================================================== */

typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE hdr[96];
    DWORD hdr_len;
    uint64_t total_len;
    uint64_t pos;
} BigPropStream;

static HRESULT WINAPI bp_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        ((BigPropStream *)s)->refs++;
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bp_addref(IStream *s) { return (ULONG)++((BigPropStream *)s)->refs; }
static ULONG WINAPI bp_release(IStream *s) { return (ULONG)--((BigPropStream *)s)->refs; }
static HRESULT WINAPI bp_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    BigPropStream *b = (BigPropStream *)s;
    if (b->pos >= b->total_len) {
        if (pcbRead) *pcbRead = 0;
        return S_FALSE;
    }
    uint64_t rem = b->total_len - b->pos;
    ULONG take = (rem < cb) ? (ULONG)rem : cb;
    ULONG out = 0;
    while (out < take) {
        if (b->pos < b->hdr_len) {
            ULONG c = (ULONG)(b->hdr_len - b->pos);
            if (c > take - out) c = take - out;
            memcpy((BYTE *)pv + out, b->hdr + b->pos, c);
            b->pos += c;
            out += c;
        } else {
            ULONG c = take - out;
            memset((BYTE *)pv + out, 0x33, c);
            b->pos += c;
            out += c;
        }
    }
    if (pcbRead) *pcbRead = out;
    return (out == cb) ? S_OK : S_FALSE;
}
static HRESULT WINAPI bp_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{ (void)s; (void)pv; (void)cb; (void)pcbWritten; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI bp_seek(IStream *s, LARGE_INTEGER d, DWORD orig, ULARGE_INTEGER *np)
{
    BigPropStream *b = (BigPropStream *)s;
    int64_t base = (orig == STREAM_SEEK_SET) ? 0 : (orig == STREAM_SEEK_CUR ? (int64_t)b->pos : (int64_t)b->total_len);
    int64_t target = base + d.QuadPart;
    if (target < 0) return STG_E_INVALIDFUNCTION;
    b->pos = (uint64_t)target;
    if (np) np->QuadPart = b->pos;
    return S_OK;
}
static HRESULT WINAPI bp_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI bp_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)f;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = ((BigPropStream *)s)->total_len;
    return S_OK;
}

static IStreamVtbl g_bp_vtbl = {
    bp_qi, bp_addref, bp_release,
    bp_read, bp_write, bp_seek, bp_setsize,
    sink_copyto, sink_commit, sink_revert, sink_lock, sink_unlock, bp_stat, sink_clone
};

static const GUID FMTID_TEST_ALIM = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };

static void test_ole32_propset_caps(HMODULE hOle32)
{
    typedef HRESULT (WINAPI *pfn_StgCreatePropStg)(IUnknown *, REFFMTID, const CLSID *, DWORD, DWORD, IPropertyStorage **);
    typedef HRESULT (WINAPI *pfn_StgOpenPropStg)(IUnknown *, REFFMTID, DWORD, DWORD, IPropertyStorage **);
    pfn_StgCreatePropStg pCreate = (pfn_StgCreatePropStg)(void *)GetProcAddress(hOle32, "StgCreatePropStg");
    pfn_StgOpenPropStg pOpen = (pfn_StgOpenPropStg)(void *)GetProcAddress(hOle32, "StgOpenPropStg");
    CHECK(pCreate && pOpen, "propset: StgCreatePropStg/StgOpenPropStg exports");
    if (!pCreate || !pOpen) return;

    /* (a) > 0x100000 WCHAR VT_LPWSTR and > 0x100000 DeletePropertyNames count */
    IStream *stm = NULL;
    IPropertyStorage *ps = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "propset: CreateStreamOnHGlobal");
    if (stm) {
        HRESULT hr = pCreate((IUnknown *)stm, &FMTID_TEST_ALIM, NULL, PROPSETFLAG_DEFAULT, 0, &ps);
        CHECK(hr == S_OK && ps, "propset: StgCreatePropStg");
        if (ps) {
            size_t big_cch = 0x100010u; /* > 0x100000 */
            WCHAR *big_w = (WCHAR *)malloc((big_cch + 1) * sizeof(WCHAR));
            CHECK(big_w != NULL, "propset: malloc big_w");
            if (big_w) {
                for (size_t i = 0; i < big_cch; i++) big_w[i] = L'A';
                big_w[big_cch] = 0;
                PROPSPEC sp = { PRSPEC_PROPID, { 2 } };
                PROPVARIANT pv;
                PropVariantInit(&pv);
                pv.vt = VT_LPWSTR;
                pv.pwszVal = big_w;
                hr = IPropertyStorage_WriteMultiple(ps, 1, &sp, &pv, PID_FIRST_USABLE);
                CHECK(hr == S_OK, "propset: WriteMultiple VT_LPWSTR > 0x100000 chars");
                PROPVARIANT out;
                PropVariantInit(&out);
                hr = IPropertyStorage_ReadMultiple(ps, 1, &sp, &out);
                CHECK(hr == S_OK && out.vt == VT_LPWSTR && out.pwszVal && wcslen(out.pwszVal) == big_cch,
                      "propset: ReadMultiple VT_LPWSTR > 0x100000 chars");
                PropVariantClear(&out);
                free(big_w);
            }

            ULONG big_n = 0x100001u;
            PROPID *ids = (PROPID *)calloc(big_n, sizeof(PROPID));
            CHECK(ids != NULL, "propset: calloc ids");
            if (ids) {
                for (ULONG i = 0; i < big_n; i++) ids[i] = 1000u + (i & 3u);
                hr = IPropertyStorage_DeletePropertyNames(ps, big_n, ids);
                CHECK(hr == S_OK, "propset: DeletePropertyNames(0x100001) succeeds without 0x100000 cap");
                free(ids);
            }
            IPropertyStorage_Release(ps);
        }
        IStream_Release(stm);
    }

    /* (b) Load a 65 MiB property set stream (> MAX_SET = 64 MiB) */
    DWORD blob_sz = 65u * 1024u * 1024u;
    DWORD sec_off = 48u;
    DWORD prop_off = 16u; /* section hdr (8) + 1 id/off pair (8) */
    DWORD sec_sz = prop_off + 8u + blob_sz; /* VT_BLOB (4) + cb (4) + data */
    BigPropStream bps;
    memset(&bps, 0, sizeof bps);
    bps.lpVtbl = &g_bp_vtbl;
    bps.refs = 1;
    /* PropertySetStream header (28 bytes) + 1 FormatIdOffset (20 bytes) = 48 bytes */
    BYTE *h = bps.hdr;
    h[0] = 0xFE; h[1] = 0xFF; /* byte order */
    h[2] = 0x00; h[3] = 0x00; /* format v0 */
    put32(h, 4, 0x00020A00u); /* osver */
    /* clsid 16 bytes zero at 8..23 */
    put32(h, 24, 1u);         /* cSections = 1 */
    memcpy(h + 28, &FMTID_TEST_ALIM, 16);
    put32(h, 44, sec_off);
    /* Section header at 48 */
    put32(h, 48, sec_sz);
    put32(h, 52, 1u);         /* cProperties = 1 */
    put32(h, 56, 2u);         /* PROPID = 2 */
    put32(h, 60, prop_off);   /* offset = 16 */
    /* Property value at 64: VT_BLOB (65), pad 0, cbSize = blob_sz */
    put32(h, 64, VT_BLOB);
    put32(h, 68, blob_sz);
    bps.hdr_len = 72u;
    bps.total_len = (uint64_t)sec_off + (uint64_t)sec_sz;
    bps.pos = 0;

    IPropertyStorage *ps65 = NULL;
    HRESULT hr65 = pOpen((IUnknown *)&bps, &FMTID_TEST_ALIM, PROPSETFLAG_DEFAULT, 0, &ps65);
    CHECK(hr65 == S_OK && ps65 != NULL, "propset: StgOpenPropStg 65 MiB stream succeeds (> MAX_SET)");
    if (ps65) {
        PROPSPEC sp = { PRSPEC_PROPID, { 2 } };
        PROPVARIANT out;
        PropVariantInit(&out);
        CHECK(IPropertyStorage_ReadMultiple(ps65, 1, &sp, &out) == S_OK && out.vt == VT_BLOB &&
              out.blob.cbSize == blob_sz && out.blob.pBlobData &&
              out.blob.pBlobData[0] == 0x33 && out.blob.pBlobData[blob_sz - 1] == 0x33,
              "propset: 65 MiB VT_BLOB round-trip");
        PropVariantClear(&out);
        IPropertyStorage_Release(ps65);
    }
}

/* ==================================================================
 * 3. combase_ext.cpp: HSTRING_UserUnmarshal > 32 MiB & InternalIrot > 4 MiB
 * ================================================================== */

typedef struct { ULONG ulCntData; BYTE abData[1]; } IrotBuf_;

static void test_combase_ext_caps(HMODULE hCombase)
{
    typedef unsigned char *(WINAPI *pfn_HstrUnmarshal)(ULONG *, unsigned char *, void **);
    typedef const WCHAR *(WINAPI *pfn_WinGetRaw)(void *, UINT32 *);
    typedef HRESULT (WINAPI *pfn_WinDel)(void *);
    pfn_HstrUnmarshal pUnmarshal = (pfn_HstrUnmarshal)(void *)GetProcAddress(hCombase, "HSTRING_UserUnmarshal");
    pfn_WinGetRaw pGetRaw = (pfn_WinGetRaw)(void *)GetProcAddress(hCombase, "WindowsGetStringRawBuffer");
    pfn_WinDel pDel = (pfn_WinDel)(void *)GetProcAddress(hCombase, "WindowsDeleteString");
    CHECK(pUnmarshal && pGetRaw && pDel, "combase: HSTRING exports");
    if (pUnmarshal && pGetRaw && pDel) {
        DWORD bytes = 33u * 1024u * 1024u; /* > 32 MiB, even */
        BYTE *wire = (BYTE *)VirtualAlloc(NULL, (size_t)bytes + 16u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(wire != NULL, "combase: VirtualAlloc 33 MiB wire");
        if (wire) {
            BYTE *p = wire; /* page-aligned -> 8-byte aligned */
            DWORD tag = 0x48746457u;
            memcpy(p, &tag, 4);
            memcpy(p + 4, &bytes, 4);
            WCHAR *wp = (WCHAR *)(p + 8);
            wp[0] = L'X';
            wp[bytes / 2u - 1u] = L'Z';
            ULONG flags = 0; /* MSHCTX_LOCAL */
            void *hstr = NULL;
            unsigned char *end = pUnmarshal(&flags, p, &hstr);
            CHECK(end == p + 8u + bytes && hstr != NULL, "combase: HSTRING_UserUnmarshal 33 MiB");
            if (hstr) {
                UINT32 len = 0;
                const WCHAR *raw = pGetRaw(hstr, &len);
                CHECK(len == bytes / 2u && raw && raw[0] == L'X' && raw[len - 1] == L'Z',
                      "combase: 33 MiB HSTRING content intact");
                pDel(hstr);
            }
            VirtualFree(wire, 0, MEM_RELEASE);
        }
    }

    typedef HRESULT (WINAPI *pfn_IrotReg)(const void *, const void *, const void *, const FILETIME *, DWORD, DWORD *, void **);
    typedef HRESULT (WINAPI *pfn_IrotRun)(const void *);
    typedef HRESULT (WINAPI *pfn_IrotRev)(DWORD, void **, void **, void **);
    pfn_IrotReg pReg = (pfn_IrotReg)(void *)GetProcAddress(hCombase, "InternalIrotRegister");
    pfn_IrotRun pRun = (pfn_IrotRun)(void *)GetProcAddress(hCombase, "InternalIrotIsRunning");
    pfn_IrotRev pRev = (pfn_IrotRev)(void *)GetProcAddress(hCombase, "InternalIrotRevoke");
    CHECK(pReg && pRun && pRev, "combase: InternalIrot exports");
    if (pReg && pRun && pRev) {
        ULONG big_sz = 5u * 1024u * 1024u; /* > 4 MiB */
        IrotBuf_ *key = (IrotBuf_ *)calloc(1, sizeof(ULONG) + 16u);
        IrotBuf_ *obj = (IrotBuf_ *)malloc(sizeof(ULONG) + big_sz);
        IrotBuf_ *mk = (IrotBuf_ *)calloc(1, sizeof(ULONG) + 16u);
        if (key && obj && mk) {
            key->ulCntData = 8; memcpy(key->abData, "ALIMKEY1", 8);
            obj->ulCntData = big_sz; obj->abData[0] = 0xAB; obj->abData[big_sz - 1] = 0xCD;
            mk->ulCntData = 8; memcpy(mk->abData, "ALIMMK01", 8);
            DWORD cookie = 0;
            void *ctxt = NULL;
            HRESULT hr = pReg(key, obj, mk, NULL, 0, &cookie, &ctxt);
            CHECK(hr == S_OK && cookie != 0, "combase: InternalIrotRegister 5 MiB blob (> 4 MiB)");
            if (hr == S_OK) {
                CHECK(pRun(key) == S_OK, "combase: InternalIrotIsRunning 5 MiB entry");
                void *ro = NULL, *rm = NULL;
                CHECK(pRev(cookie, &ctxt, &ro, &rm) == S_OK, "combase: InternalIrotRevoke 5 MiB entry");
                if (ro) CoTaskMemFree(ro);
                if (rm) CoTaskMemFree(rm);
            }
        }
        free(key); free(obj); free(mk);
    }
}

/* ==================================================================
 * 4. xmllite.cpp: > 64 MiB stream, > 1 MiB writer string, > 64M entity expansion
 * ================================================================== */

static const GUID IID_IXmlReader_t = { 0x7279FC81, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
static const GUID IID_IXmlWriter_t = { 0x7279FC88, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };

typedef struct IXmlReader_t IXmlReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXmlReader_t *);
    ULONG   (WINAPI *Release)(IXmlReader_t *);
    HRESULT (WINAPI *SetInput)(IXmlReader_t *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlReader_t *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlReader_t *, UINT, LONG_PTR);
    HRESULT (WINAPI *Read)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetNodeType)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *MoveToFirstAttribute)(IXmlReader_t *);
    HRESULT (WINAPI *MoveToNextAttribute)(IXmlReader_t *);
    HRESULT (WINAPI *MoveToAttributeByName)(IXmlReader_t *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *MoveToElement)(IXmlReader_t *);
    HRESULT (WINAPI *GetQualifiedName)(IXmlReader_t *, LPCWSTR *, UINT *);
    HRESULT (WINAPI *GetNamespaceUri)(IXmlReader_t *, LPCWSTR *, UINT *);
    HRESULT (WINAPI *GetLocalName)(IXmlReader_t *, LPCWSTR *, UINT *);
    HRESULT (WINAPI *GetPrefix)(IXmlReader_t *, LPCWSTR *, UINT *);
    HRESULT (WINAPI *GetValue)(IXmlReader_t *, LPCWSTR *, UINT *);
    HRESULT (WINAPI *ReadValueChunk)(IXmlReader_t *, WCHAR *, UINT, UINT *);
    HRESULT (WINAPI *GetBaseUri)(IXmlReader_t *, LPCWSTR *, UINT *);
    BOOL    (WINAPI *IsDefault)(IXmlReader_t *);
    BOOL    (WINAPI *IsEmptyElement)(IXmlReader_t *);
    HRESULT (WINAPI *GetLineNumber)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetLinePosition)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetAttributeCount)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetDepth)(IXmlReader_t *, UINT *);
    BOOL    (WINAPI *IsEOF)(IXmlReader_t *);
} IXmlReaderVtbl_t;
struct IXmlReader_t { IXmlReaderVtbl_t *lpVtbl; };

typedef struct IXmlWriter_t IXmlWriter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlWriter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXmlWriter_t *);
    ULONG   (WINAPI *Release)(IXmlWriter_t *);
    HRESULT (WINAPI *SetOutput)(IXmlWriter_t *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlWriter_t *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlWriter_t *, UINT, LONG_PTR);
    HRESULT (WINAPI *WriteAttributes)(IXmlWriter_t *, IXmlReader_t *, BOOL);
    HRESULT (WINAPI *WriteAttributeString)(IXmlWriter_t *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteCData)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteCharEntity)(IXmlWriter_t *, WCHAR);
    HRESULT (WINAPI *WriteChars)(IXmlWriter_t *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteComment)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteDocType)(IXmlWriter_t *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteElementString)(IXmlWriter_t *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteEndDocument)(IXmlWriter_t *);
    HRESULT (WINAPI *WriteEndElement)(IXmlWriter_t *);
    HRESULT (WINAPI *WriteEntityRef)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteFullEndElement)(IXmlWriter_t *);
    HRESULT (WINAPI *WriteName)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteNmToken)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteNode)(IXmlWriter_t *, IXmlReader_t *, BOOL);
    HRESULT (WINAPI *WriteNodeShallow)(IXmlWriter_t *, IXmlReader_t *, BOOL);
    HRESULT (WINAPI *WriteProcessingInstruction)(IXmlWriter_t *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteQualifiedName)(IXmlWriter_t *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteRaw)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteRawChars)(IXmlWriter_t *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteStartDocument)(IXmlWriter_t *, UINT);
    HRESULT (WINAPI *WriteStartElement)(IXmlWriter_t *, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *WriteString)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *WriteSurrogateCharEntity)(IXmlWriter_t *, WCHAR, WCHAR);
    HRESULT (WINAPI *WriteWhitespace)(IXmlWriter_t *, LPCWSTR);
    HRESULT (WINAPI *Flush)(IXmlWriter_t *);
} IXmlWriterVtbl_t;
struct IXmlWriter_t { IXmlWriterVtbl_t *lpVtbl; };

/* Zero-allocation generator ISequentialStream producing > 65 MiB of valid XML */
typedef struct {
    ISequentialStreamVtbl *lpVtbl;
    LONG refs;
    int stage;      /* 0 = header, 1 = body chunks, 2 = footer, 3 = EOF */
    int chunks_left;
    const char *hdr;
    size_t hdr_len;
    const char *body;
    size_t body_len;
    const char *ftr;
    size_t ftr_len;
    size_t cur_off;
} GenXmlStream;

static HRESULT WINAPI gxs_qi(ISequentialStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream)) {
        ((GenXmlStream *)s)->refs++;
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gxs_addref(ISequentialStream *s) { return (ULONG)++((GenXmlStream *)s)->refs; }
static ULONG WINAPI gxs_release(ISequentialStream *s) { return (ULONG)--((GenXmlStream *)s)->refs; }
static HRESULT WINAPI gxs_read(ISequentialStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    GenXmlStream *g = (GenXmlStream *)s;
    ULONG out = 0;
    while (out < cb && g->stage < 3) {
        const char *src = NULL;
        size_t slen = 0;
        if (g->stage == 0) { src = g->hdr; slen = g->hdr_len; }
        else if (g->stage == 1) { src = g->body; slen = g->body_len; }
        else { src = g->ftr; slen = g->ftr_len; }
        size_t rem = slen - g->cur_off;
        ULONG take = (rem < (size_t)(cb - out)) ? (ULONG)rem : (cb - out);
        if (take) {
            memcpy((BYTE *)pv + out, src + g->cur_off, take);
            g->cur_off += take;
            out += take;
        }
        if (g->cur_off >= slen) {
            g->cur_off = 0;
            if (g->stage == 0) g->stage = (g->chunks_left > 0) ? 1 : 2;
            else if (g->stage == 1) {
                g->chunks_left--;
                if (g->chunks_left <= 0) g->stage = 2;
            } else {
                g->stage = 3;
            }
        }
    }
    if (pcbRead) *pcbRead = out;
    return (out == cb) ? S_OK : S_FALSE;
}
static HRESULT WINAPI gxs_write(ISequentialStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{ (void)s; (void)pv; (void)cb; (void)pcbWritten; return E_NOTIMPL; }

static ISequentialStreamVtbl g_gxs_vtbl = { gxs_qi, gxs_addref, gxs_release, gxs_read, gxs_write };

typedef struct {
    ISequentialStreamVtbl *lpVtbl;
    LONG refs;
    int step;
    const char *const *parts;
    int nparts;
} PendingXmlStream;

static HRESULT WINAPI pxs_qi(ISequentialStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream)) {
        ((PendingXmlStream *)s)->refs++;
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pxs_addref(ISequentialStream *s) { return (ULONG)++((PendingXmlStream *)s)->refs; }
static ULONG WINAPI pxs_release(ISequentialStream *s) { return (ULONG)--((PendingXmlStream *)s)->refs; }
static HRESULT WINAPI pxs_read(ISequentialStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    PendingXmlStream *p = (PendingXmlStream *)s;
    if (pcbRead) *pcbRead = 0;
    if (p->step >= p->nparts) return S_FALSE;
    const char *src = p->parts[p->step++];
    if (!src) return (HRESULT)0x8000000A; /* E_PENDING */
    ULONG n = (ULONG)strlen(src);
    if (n > cb) n = cb;
    memcpy(pv, src, n);
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static ISequentialStreamVtbl g_pxs_vtbl = { pxs_qi, pxs_addref, pxs_release, pxs_read, gxs_write };

static void test_xmllite_caps(void)
{
    HMODULE hXml = LoadLibraryA("xmllite.dll");
    CHECK(hXml != NULL, "xmllite: LoadLibrary");
    if (!hXml) return;
    typedef HRESULT (WINAPI *pfn_CreateReader)(REFIID, void **, void *);
    typedef HRESULT (WINAPI *pfn_CreateWriter)(REFIID, void **, void *);
    pfn_CreateReader pCR = (pfn_CreateReader)(void *)GetProcAddress(hXml, "CreateXmlReader");
    pfn_CreateWriter pCW = (pfn_CreateWriter)(void *)GetProcAddress(hXml, "CreateXmlWriter");
    CHECK(pCR && pCW, "xmllite: CreateXmlReader/Writer exports");
    if (!pCR || !pCW) { FreeLibrary(hXml); return; }

    /* (a) Stream > 64 MiB XML document through IXmlReader (66 MiB = 4224 x 16 KiB <c>...</c> elements) */
    size_t elem_sz = 16384u;
    char *elem = (char *)malloc(elem_sz + 1);
    CHECK(elem != NULL, "xmllite: malloc elem");
    if (elem) {
        memcpy(elem, "<c>", 3);
        memset(elem + 3, 'x', elem_sz - 7);
        memcpy(elem + elem_sz - 4, "</c>", 4);
        elem[elem_sz] = 0;

        GenXmlStream gxs = { &g_gxs_vtbl, 1, 0, 4224, "<r>", 3, elem, elem_sz, "</r>", 4, 0 };
        IXmlReader_t *rd = NULL;
        CHECK(pCR(&IID_IXmlReader_t, (void **)&rd, NULL) == S_OK && rd, "xmllite: CreateXmlReader (66 MiB)");
        if (rd) {
            CHECK(rd->lpVtbl->SetInput(rd, (IUnknown *)&gxs) == S_OK, "xmllite: SetInput 66 MiB");
            UINT nt = 0;
            HRESULT hr = S_OK;
            int c_elems = 0;
            while ((hr = rd->lpVtbl->Read(rd, &nt)) == S_OK) {
                if (nt == 1 /* XmlNodeType_Element */) c_elems++;
            }
            CHECK(hr == S_FALSE && c_elems == 4225, "xmllite: streamed 66 MiB XML (> 64 MiB MAX_XML_STREAM_SZ)");
            rd->lpVtbl->Release(rd);
        }
        free(elem);
    }

    /* (b) IXmlWriter::WriteString & WriteChars > 1 MiB (MAX_XML_STR_LEN = 0x100000) */
    size_t big_cch = 0x120000u; /* 1,179,648 WCHARs > 1 MiB */
    WCHAR *big_s = (WCHAR *)malloc((big_cch + 1) * sizeof(WCHAR));
    CHECK(big_s != NULL, "xmllite: malloc big_s");
    if (big_s) {
        for (size_t i = 0; i < big_cch; i++) big_s[i] = L'Z';
        big_s[big_cch] = 0;
        SinkStream sink = { &g_sink_vtbl, 1, 0 };
        IXmlWriter_t *wr = NULL;
        CHECK(pCW(&IID_IXmlWriter_t, (void **)&wr, NULL) == S_OK && wr, "xmllite: CreateXmlWriter");
        if (wr) {
            CHECK(wr->lpVtbl->SetOutput(wr, (IUnknown *)&sink) == S_OK, "xmllite: SetOutput");
            CHECK(wr->lpVtbl->WriteStartElement(wr, NULL, L"t", NULL) == S_OK, "xmllite: WriteStartElement");
            CHECK(wr->lpVtbl->WriteString(wr, big_s) == S_OK, "xmllite: WriteString > 1 MiB WCHARs");
            CHECK(wr->lpVtbl->WriteChars(wr, big_s, (UINT)big_cch) == S_OK, "xmllite: WriteChars > 1 MiB WCHARs");
            CHECK(wr->lpVtbl->WriteEndElement(wr) == S_OK, "xmllite: WriteEndElement");
            CHECK(wr->lpVtbl->Flush(wr) == S_OK, "xmllite: Flush");
            CHECK(sink.written >= big_cch * 2u, "xmllite: writer flushed > 2M chars");
            wr->lpVtbl->Release(wr);
        }
        free(big_s);
    }

    /* (c) Cumulative entity expansion > 64M chars with MaxEntityExpansion = 0 (unlimited) */
    size_t ent_len = 1024u * 1024u; /* 1M chars */
    size_t dtd_len = 64u + ent_len;
    char *dtd = (char *)malloc(dtd_len);
    CHECK(dtd != NULL, "xmllite: malloc dtd");
    if (dtd) {
        const char *pre = "<!DOCTYPE r [<!ENTITY e \"";
        const char *post = "\">]><r>";
        size_t plen = strlen(pre), postlen = strlen(post);
        memcpy(dtd, pre, plen);
        memset(dtd + plen, 'a', ent_len);
        memcpy(dtd + plen + ent_len, post, postlen);
        size_t hdr_len = plen + ent_len + postlen;
        const char *ref_chunk = "<x>&e;</x>";
        GenXmlStream gxs2 = { &g_gxs_vtbl, 1, 0, 66, dtd, hdr_len, ref_chunk, strlen(ref_chunk), "</r>", 4, 0 };
        IXmlReader_t *rd2 = NULL;
        CHECK(pCR(&IID_IXmlReader_t, (void **)&rd2, NULL) == S_OK && rd2, "xmllite: CreateXmlReader (entity)");
        if (rd2) {
            CHECK(rd2->lpVtbl->SetProperty(rd2, 4 /* XmlReaderProperty_DtdProcessing */, 1 /* Parse */) == S_OK, "xmllite: DtdProcessing=Parse");
            CHECK(rd2->lpVtbl->SetProperty(rd2, 7 /* XmlReaderProperty_MaxEntityExpansion */, 0) == S_OK, "xmllite: MaxEntityExpansion=0");
            CHECK(rd2->lpVtbl->SetInput(rd2, (IUnknown *)&gxs2) == S_OK, "xmllite: SetInput entity");
            UINT nt = 0;
            HRESULT hr = S_OK;
            int text_nodes = 0;
            while ((hr = rd2->lpVtbl->Read(rd2, &nt)) == S_OK) {
                if (nt == 3 /* XmlNodeType_Text */) {
                    UINT vlen = 0;
                    const WCHAR *v = NULL;
                    if (rd2->lpVtbl->GetValue(rd2, &v, &vlen) == S_OK && vlen == ent_len)
                        text_nodes++;
                }
            }
            CHECK(hr == S_FALSE && text_nodes == 66, "xmllite: 66M cumulative entity expansion succeeds (> kMaxExpandedChars)");
            rd2->lpVtbl->Release(rd2);
        }
        free(dtd);
    }

    /* (d) Streaming E_PENDING mid-node resume + > 64-char entity name */
    {
        static const char *const kPartsD[] = {
            "<!DOCTYPE r [<!ENTITY long_entity_name_exceeding_sixty_four_characters_1234567890_abcdef \"OK\">]><r><a ",
            NULL,
            "k=\"v\">&long_entity_name_exceeding_sixty_four_characters_1234567890_abcdef;</a></r>"
        };
        PendingXmlStream pxs = { &g_pxs_vtbl, 1, 0, kPartsD, 3 };
        IXmlReader_t *rd3 = NULL;
        CHECK(pCR(&IID_IXmlReader_t, (void **)&rd3, NULL) == S_OK && rd3, "xmllite: CreateXmlReader (pending/long-ent)");
        if (rd3) {
            CHECK(rd3->lpVtbl->SetProperty(rd3, 4 /* XmlReaderProperty_DtdProcessing */, 1 /* Parse */) == S_OK, "xmllite: DtdProcessing=Parse (d)");
            CHECK(rd3->lpVtbl->SetInput(rd3, (IUnknown *)&pxs) == S_OK, "xmllite: SetInput (d)");
            UINT nt = 0;
            HRESULT hr = S_OK;
            int saw_pending = 0, saw_ok = 0;
            for (int iter = 0; iter < 32; iter++) {
                hr = rd3->lpVtbl->Read(rd3, &nt);
                if (hr == (HRESULT)0x8000000A) { saw_pending++; continue; }
                if (hr == S_FALSE) break;
                if (FAILED(hr)) break;
                if (nt == 3) {
                    const WCHAR *v = NULL; UINT vlen = 0;
                    if (rd3->lpVtbl->GetValue(rd3, &v, &vlen) == S_OK && vlen == 2 && v && v[0] == L'O' && v[1] == L'K')
                        saw_ok = 1;
                }
            }
            CHECK(hr == S_FALSE && saw_pending == 1 && saw_ok == 1,
                  "xmllite: mid-node E_PENDING resume + >64-char entity name");
            rd3->lpVtbl->Release(rd3);
        }
    }

    /* (e) R1 #1 pin: ']' / "]x" right across a 64 KiB chunk boundary (no UAF) + "]]>" outside root -> WC_E_SYNTAX */
    {
        size_t p1_len = 65536u;
        char *p1 = (char *)malloc(p1_len + 1);
        CHECK(p1 != NULL, "xmllite: malloc R1 #1 chunk");
        if (p1) {
            memcpy(p1, "<r>", 3);
            memset(p1 + 3, 'a', p1_len - 4);
            p1[p1_len - 1] = ']';
            p1[p1_len] = 0;
            const char *parts_e[2] = { p1, "x</r>" };
            PendingXmlStream pxs_e = { &g_pxs_vtbl, 1, 0, parts_e, 2 };
            IXmlReader_t *rd_e = NULL;
            CHECK(pCR(&IID_IXmlReader_t, (void **)&rd_e, NULL) == S_OK && rd_e, "xmllite: CreateXmlReader (R1 #1)");
            if (rd_e) {
                CHECK(rd_e->lpVtbl->SetInput(rd_e, (IUnknown *)&pxs_e) == S_OK, "xmllite: SetInput (R1 #1)");
                UINT nt = 0;
                CHECK(rd_e->lpVtbl->Read(rd_e, &nt) == S_OK && nt == 1, "xmllite: R1 #1 <r>");
                CHECK(rd_e->lpVtbl->Read(rd_e, &nt) == S_OK && nt == 3, "xmllite: R1 #1 text across 64 KiB ']' boundary");
                const WCHAR *v = NULL; UINT vlen = 0;
                CHECK(rd_e->lpVtbl->GetValue(rd_e, &v, &vlen) == S_OK && vlen == p1_len - 2u &&
                      v[vlen - 2u] == L']' && v[vlen - 1u] == L'x',
                      "xmllite: R1 #1 text ending ']x' intact");
                CHECK(rd_e->lpVtbl->Read(rd_e, &nt) == S_OK && nt == 15, "xmllite: R1 #1 </r>");
                CHECK(rd_e->lpVtbl->Read(rd_e, &nt) == S_FALSE, "xmllite: R1 #1 EOF");
                rd_e->lpVtbl->Release(rd_e);
            }
            free(p1);
        }
        /* "]]>" outside root element in Document conformance -> WC_E_SYNTAX (0xC00CEE2D), not WC_E_CDSECTEND */
        static const char *const kPartsSyn[] = { "]]><r/>" };
        PendingXmlStream pxs_syn = { &g_pxs_vtbl, 1, 0, kPartsSyn, 1 };
        IXmlReader_t *rd_syn = NULL;
        if (pCR(&IID_IXmlReader_t, (void **)&rd_syn, NULL) == S_OK && rd_syn) {
            rd_syn->lpVtbl->SetInput(rd_syn, (IUnknown *)&pxs_syn);
            UINT nt = 0;
            HRESULT hr = rd_syn->lpVtbl->Read(rd_syn, &nt);
            CHECK(hr == (HRESULT)0xC00CEE2D, "xmllite: R1 #1 ']]>' outside root returns WC_E_SYNTAX");
            rd_syn->lpVtbl->Release(rd_syn);
        }
    }

    /* (f) R1 #2 pin: complete short tag "<root>" / "<a/>" immediately before E_PENDING must NOT fail with E_PENDING */
    {
        static const char *const kPartsF[] = { "<root>", NULL, "<a/>", NULL, "</root>" };
        PendingXmlStream pxs_f = { &g_pxs_vtbl, 1, 0, kPartsF, 5 };
        IXmlReader_t *rd_f = NULL;
        CHECK(pCR(&IID_IXmlReader_t, (void **)&rd_f, NULL) == S_OK && rd_f, "xmllite: CreateXmlReader (R1 #2)");
        if (rd_f) {
            CHECK(rd_f->lpVtbl->SetInput(rd_f, (IUnknown *)&pxs_f) == S_OK, "xmllite: SetInput (R1 #2)");
            UINT nt = 0;
            /* "<root>" is 6 bytes (< 9-byte "<![CDATA["): Read() MUST return S_OK immediately without reading ahead into E_PENDING */
            CHECK(rd_f->lpVtbl->Read(rd_f, &nt) == S_OK && nt == 1, "xmllite: R1 #2 '<root>' succeeds without spurious E_PENDING");
            /* Next Read() hits E_PENDING, then delivers "<a/>" (4 bytes) cleanly */
            CHECK(rd_f->lpVtbl->Read(rd_f, &nt) == (HRESULT)0x8000000A, "xmllite: R1 #2 E_PENDING between nodes");
            CHECK(rd_f->lpVtbl->Read(rd_f, &nt) == S_OK && nt == 1 && rd_f->lpVtbl->IsEmptyElement(rd_f),
                  "xmllite: R1 #2 '<a/>' succeeds without spurious E_PENDING");
            CHECK(rd_f->lpVtbl->Read(rd_f, &nt) == (HRESULT)0x8000000A, "xmllite: R1 #2 second E_PENDING");
            CHECK(rd_f->lpVtbl->Read(rd_f, &nt) == S_OK && nt == 15, "xmllite: R1 #2 '</root>' succeeds");
            CHECK(rd_f->lpVtbl->Read(rd_f, &nt) == S_FALSE, "xmllite: R1 #2 EOF");
            rd_f->lpVtbl->Release(rd_f);
        }
    }

    FreeLibrary(hXml);
}

/* ==================================================================
 * 5. odbc32.cpp: > 65,536-char SQL string attribute
 * ================================================================== */

static void test_odbc32_caps(void)
{
    HMODULE hOdbc = LoadLibraryA("odbc32.dll");
    CHECK(hOdbc != NULL, "odbc32: LoadLibrary");
    if (!hOdbc) return;
    typedef short (WINAPI *pfn_AllocHandle)(short, void *, void **);
    typedef short (WINAPI *pfn_FreeHandle)(short, void *);
    typedef short (WINAPI *pfn_SetEnvAttr)(void *, int, void *, int);
    typedef short (WINAPI *pfn_SetConnAttrW)(void *, int, void *, int);
    typedef short (WINAPI *pfn_GetConnAttrW)(void *, int, void *, int, int *);
    pfn_AllocHandle pAlloc = (pfn_AllocHandle)(void *)GetProcAddress(hOdbc, "SQLAllocHandle");
    pfn_FreeHandle pFree = (pfn_FreeHandle)(void *)GetProcAddress(hOdbc, "SQLFreeHandle");
    pfn_SetEnvAttr pSetEnv = (pfn_SetEnvAttr)(void *)GetProcAddress(hOdbc, "SQLSetEnvAttr");
    pfn_SetConnAttrW pSetAttr = (pfn_SetConnAttrW)(void *)GetProcAddress(hOdbc, "SQLSetConnectAttrW");
    pfn_GetConnAttrW pGetAttr = (pfn_GetConnAttrW)(void *)GetProcAddress(hOdbc, "SQLGetConnectAttrW");
    CHECK(pAlloc && pFree && pSetEnv && pSetAttr && pGetAttr, "odbc32: exports");
    if (pAlloc && pFree && pSetEnv && pSetAttr && pGetAttr) {
        void *henv = NULL, *hdbc = NULL;
        CHECK(pAlloc(1 /* SQL_HANDLE_ENV */, NULL, &henv) == 0 && henv, "odbc32: alloc env");
        if (henv) {
            CHECK(pSetEnv(henv, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)3, 0) == 0, "odbc32: set ver 3");
            CHECK(pAlloc(2 /* SQL_HANDLE_DBC */, henv, &hdbc) == 0 && hdbc, "odbc32: alloc dbc");
            if (hdbc) {
                size_t big_cch = 70000u; /* > 65536 */
                WCHAR *big_cat = (WCHAR *)malloc((big_cch + 1) * sizeof(WCHAR));
                WCHAR *out_cat = (WCHAR *)calloc(big_cch + 2, sizeof(WCHAR));
                if (big_cat && out_cat) {
                    for (size_t i = 0; i < big_cch; i++) big_cat[i] = (WCHAR)(L'A' + (i % 26));
                    big_cat[big_cch] = 0;
                    short rc = pSetAttr(hdbc, 105 /* SQL_ATTR_TRACEFILE */, big_cat, -3 /* SQL_NTS */);
                    CHECK(rc == 0, "odbc32: SQLSetConnectAttrW 70,000-char string (> 65536)");
                    int out_bytes = 0;
                    short rc2 = pGetAttr(hdbc, 105, out_cat, (int)((big_cch + 1) * sizeof(WCHAR)), &out_bytes);
                    CHECK(rc2 == 0 && out_bytes == (int)(big_cch * sizeof(WCHAR)) &&
                          out_cat[0] == L'A' && out_cat[big_cch - 1] == big_cat[big_cch - 1],
                          "odbc32: SQLGetConnectAttrW round-trips 70,000 chars");
                }
                free(big_cat); free(out_cat);
                pFree(2, hdbc);
            }
            pFree(1, henv);
        }
    }
    FreeLibrary(hOdbc);
}

/* ==================================================================
 * 6. winmm_wave.cpp: compressed PlaySoundW sanity (no MAX_PCM cap)
 * ================================================================== */

static void test_winmm_playsound_mulaw(void)
{
    HMODULE hWinmm = LoadLibraryA("winmm.dll");
    CHECK(hWinmm != NULL, "winmm: LoadLibrary");
    if (!hWinmm) return;
    typedef BOOL (WINAPI *pfn_PlaySoundW)(LPCWSTR, HMODULE, DWORD);
    pfn_PlaySoundW pPlay = (pfn_PlaySoundW)(void *)GetProcAddress(hWinmm, "PlaySoundW");
    CHECK(pPlay != NULL, "winmm: PlaySoundW export");
    if (pPlay) {
        /* Build a small valid mu-law WAV (wFormatTag=7) to exercise decode_compressed_wave */
        DWORD data_sz = 800;
        DWORD wav_sz = 46 + data_sz;
        BYTE *wav = (BYTE *)calloc(1, wav_sz);
        if (wav) {
            memcpy(wav, "RIFF", 4);
            put32(wav, 4, wav_sz - 8);
            memcpy(wav + 8, "WAVEfmt ", 8);
            put32(wav, 16, 18); /* fmt chunk size */
            WORD tag = 7, ch = 1, align = 1, bps = 8, cb = 0;
            DWORD rate = 8000, avg = 8000;
            memcpy(wav + 20, &tag, 2);
            memcpy(wav + 22, &ch, 2);
            memcpy(wav + 24, &rate, 4);
            memcpy(wav + 28, &avg, 4);
            memcpy(wav + 32, &align, 2);
            memcpy(wav + 34, &bps, 2);
            memcpy(wav + 36, &cb, 2);
            memcpy(wav + 38, "data", 4);
            put32(wav, 42, data_sz);
            memset(wav + 46, 0xFF, data_sz);
            BOOL ok = pPlay((LPCWSTR)wav, NULL, 0x0004 /* SND_MEMORY */ | 0x0001 /* SND_ASYNC */ | 0x0002 /* SND_NODEFAULT */);
            CHECK(ok, "winmm: PlaySoundW mu-law decode succeeds");
            pPlay(NULL, NULL, 0x0040 /* SND_PURGE */);
            free(wav);
        }
    }
    FreeLibrary(hWinmm);
}

/* ==================================================================
 * 7. combase_internal_ext.cpp: DisconnectCookies (> 1024) & ObjRef (> 4096)
 * ================================================================== */

typedef struct { IUnknownVtbl *lpVtbl; LONG refs; } DummyUnk;
static HRESULT WINAPI du_qi(IUnknown *u, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { ((DummyUnk *)u)->refs++; *out = u; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI du_addref(IUnknown *u) { return (ULONG)++((DummyUnk *)u)->refs; }
static ULONG WINAPI du_release(IUnknown *u) { return (ULONG)--((DummyUnk *)u)->refs; }
static IUnknownVtbl g_du_vtbl = { du_qi, du_addref, du_release };
static void WINAPI dummy_disc_cb(void *ctx) { (void)ctx; }

static void test_combase_internal_caps(HMODULE hCombase)
{
    typedef HRESULT (WINAPI *pfn_RegDisc)(REFIID, DWORD, IUnknown *, void *, void *, void **);
    typedef HRESULT (WINAPI *pfn_UnregDisc)(void *);
    typedef HRESULT (WINAPI *pfn_MarshalOR)(void *, REFIID, IUnknown *, DWORD, DWORD, void *);
    typedef HRESULT (WINAPI *pfn_ReleaseOR)(void *);
    pfn_RegDisc pRegD = (pfn_RegDisc)(void *)GetProcAddress(hCombase, "InternalCoRegisterDisconnectCallback");
    pfn_UnregDisc pUnregD = (pfn_UnregDisc)(void *)GetProcAddress(hCombase, "InternalCoUnregisterDisconnectCallback");
    pfn_MarshalOR pMar = (pfn_MarshalOR)(void *)GetProcAddress(hCombase, "InternalMarshalObjRef");
    pfn_ReleaseOR pRel = (pfn_ReleaseOR)(void *)GetProcAddress(hCombase, "InternalReleaseMarshalObjRef");
    CHECK(pRegD && pUnregD && pMar && pRel, "combase_internal: exports");
    if (!pRegD || !pUnregD || !pMar || !pRel) return;

    DummyUnk du = { &g_du_vtbl, 1 };

    /* > MAX_DISCONNECT_COOKIES (1024) */
    const int N_DC = 1040;
    void **cks = (void **)calloc((size_t)N_DC, sizeof(void *));
    int ok_dc = 0;
    for (int i = 0; i < N_DC; i++) {
        if (pRegD(&IID_IUnknown, 0, (IUnknown *)&du, (void *)dummy_disc_cb, NULL, &cks[i]) == S_OK && cks[i])
            ok_dc++;
    }
    CHECK(ok_dc == N_DC, "combase_internal: 1040 InternalCoRegisterDisconnectCallback (> 1024)");
    for (int i = 0; i < N_DC; i++) if (cks[i]) pUnregD(cks[i]);
    free(cks);

    /* > MAX_OBJREF_ENTRIES (4096) */
    const int N_OR = 4110;
    BYTE (*ors)[96] = (BYTE (*)[96])calloc((size_t)N_OR, 96u);
    int ok_or = 0;
    if (ors) {
        for (int i = 0; i < N_OR; i++) {
            if (pMar(ors[i], &IID_IUnknown, (IUnknown *)&du, 0 /* MSHLFLAGS_NORMAL */, 3 /* MSHCTX_INPROC */, NULL) == S_OK)
                ok_or++;
        }
        CHECK(ok_or == N_OR, "combase_internal: 4110 InternalMarshalObjRef (> 4096)");
        for (int i = 0; i < ok_or; i++) pRel(ors[i]);
        free(ors);
    }
}

/* ==================================================================
 * 12. ws2_32_ws1.cpp: SetServiceW > 1024 services & > 65536 blob
 * ================================================================== */

typedef struct { ULONG cbSize; BYTE *pBlobData; } WS_BLOB_T;
typedef struct {
    GUID *lpServiceType;
    WCHAR *lpServiceName;
    WCHAR *lpComment;
    WCHAR *lpLocale;
    DWORD dwDisplayHint, dwVersion, dwTime;
    WCHAR *lpMachineName;
    void *lpServiceAddress;
    WS_BLOB_T ServiceSpecificInfo;
} WS_SERVICE_INFO_W_T;

static void test_ws2_rnr_caps(void)
{
    HMODULE hWs = LoadLibraryA("mswsock.dll");
    CHECK(hWs != NULL, "mswsock: LoadLibrary");
    if (!hWs) return;
    typedef int (WINAPI *pfn_SetServiceW)(DWORD, DWORD, DWORD, WS_SERVICE_INFO_W_T *, void *, DWORD *);
    pfn_SetServiceW pSetSvc = (pfn_SetServiceW)(void *)GetProcAddress(hWs, "SetServiceW");
    CHECK(pSetSvc != NULL, "mswsock: SetServiceW export");
    if (pSetSvc) {
        GUID svc_type = { 0xAABBCCDD, 0x1122, 0x3344, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        const int N_SVC = 1035; /* > MAX_RNR_SERVICES = 1024 */
        int ok_svc = 0;
        BYTE *big_blob = (BYTE *)malloc(70000u);
        if (big_blob) memset(big_blob, 0x42, 70000u);
        for (int i = 0; i < N_SVC; i++) {
            WCHAR nm[48];
            swprintf(nm, 48, L"AlimSvc%d", i);
            WS_SERVICE_INFO_W_T si;
            memset(&si, 0, sizeof si);
            si.lpServiceType = &svc_type;
            si.lpServiceName = nm;
            if (i == N_SVC - 1 && big_blob) {
                si.ServiceSpecificInfo.cbSize = 70000u; /* > 65536 */
                si.ServiceSpecificInfo.pBlobData = big_blob;
            }
            if (pSetSvc(12 /* NS_DNS */, 1 /* SERVICE_REGISTER */, 0, &si, NULL, NULL) == 0)
                ok_svc++;
        }
        CHECK(ok_svc == N_SVC, "ws2: 1035 SetServiceW registrations + 70 KiB blob (> 1024 / 65536)");
        /* Flush namespace 12 to clean up */
        WS_SERVICE_INFO_W_T fl;
        memset(&fl, 0, sizeof fl);
        fl.lpServiceType = &svc_type;
        pSetSvc(12, 3 /* SERVICE_FLUSH */, 0, &fl, NULL, NULL);
        free(big_blob);
    }
    FreeLibrary(hWs);
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    HMODULE hOle32 = LoadLibraryA("ole32.dll");
    HMODULE hCombase = LoadLibraryA("combase.dll");
    CHECK(hOle32 && hCombase, "core DLLs loaded");

    if (hOle32) {
        test_ole1_pres_65m(hOle32);
        test_ole32_propset_caps(hOle32);
    }
    if (hCombase) {
        test_combase_ext_caps(hCombase);
        test_combase_internal_caps(hCombase);
    }
    test_xmllite_caps();
    test_odbc32_caps();
    test_winmm_playsound_mulaw();
    test_ws2_rnr_caps();

    if (hCombase) FreeLibrary(hCombase);
    if (hOle32) FreeLibrary(hOle32);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_ALIM_OLEXML_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_ALIM_OLEXML_1440 OK\n");
    return 0;
}

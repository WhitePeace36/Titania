/*
 * Pass-1 Win11 26100 Differential Fuzzer Wave F7 regression & contract test
 * (wic, wic_meta, wic_formats, wic_codecs):
 *   1. PNG ChunktEXt / ChunkgAMA WICGetMetadataContentSize, WICSerializeMetadataContent,
 *      IWICMetadataWriterInfo::GetHeader, and LoadEx roundtrip (exact Win11 22B framing)
 *   2. JPEG WICMatchMetadataContent & App1/App0 container marker patterns (FF E1 / FF E0)
 *   3. IWICPersistStream::SaveEx / IsDirty lifecycle on metadata writers & readers
 *   4. [P0] TIFF corrupt-header rejection (truncated IFD, w=67108876, missing strips/tiles/tile_w)
 *      + valid 1bpp/4bpp tiled, PackBits, LZW, and count-less stripped TIFF decode
 *   5. [P0] BMP BI_PNG / BI_JPEG rejection + valid BI_RGB BMP encode/decode roundtrip
 *   6. Encoder vs Frame ICC color context & thumbnail parity across PNG/JPEG/TIFF
 *      + hostile ColorContext guardrail + FastMetadataEncoder roundtrip
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define SLOT(obj, idx) ((*(void ***)(obj))[(idx)])

static const GUID kIID_IWICComponentFactory = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf,0x5b,0xdd,0x2a,0x06,0xc8,0xe8,0xfb } };
static const GUID kIID_IWICPersistStream    = { 0x00675040, 0x6908, 0x45f8, { 0x86,0xa3,0x49,0xc7,0xdf,0xd6,0xd9,0xad } };
static const GUID kIID_IWICMetadataReaderInfo = { 0xeebf1f5b, 0x07c1, 0x4447, { 0xa3,0xab,0x22,0xac,0xaf,0x78,0xa8,0x04 } };
static const GUID kIID_IWICMetadataWriterInfo = { 0xb22e3fba, 0x3925, 0x4323, { 0xb5,0xc1,0x9e,0xbf,0xc4,0x30,0xf2,0x36 } };
static const GUID kCLSID_WICApp1MetadataReader = { 0xdde33513, 0x774e, 0x4bcd, { 0xae,0x79,0x02,0xf4,0xad,0xfe,0x62,0xfc } };
static const GUID kFMT_ChunktEXt = { 0x568d8936, 0xc0a9, 0x4923, { 0x90,0x5d,0xdf,0x2b,0x38,0x23,0x8f,0xbc } };
static const GUID kFMT_ChunkgAMA = { 0xf00935a5, 0x1d5d, 0x4cd1, { 0x81,0xb2,0x93,0x24,0xd7,0xec,0xa7,0x81 } };
static const GUID kFMT_ChunksRGB = { 0xc115fd36, 0xcc6f, 0x4e3f, { 0x83,0x63,0x52,0x4b,0x87,0xc6,0xb0,0xd9 } };
static const GUID kFMT_ChunkbKGD = { 0xe14d3571, 0x6b47, 0x4dea, { 0xb6,0x0a,0x87,0xce,0x0a,0x78,0xdf,0xb7 } };
static const GUID kFMT_ChunktIME = { 0x6b00ae2d, 0xe24b, 0x460a, { 0x98,0xb6,0x87,0x8b,0xd0,0x30,0x72,0xfd } };
static const GUID kFMT_App0      = { 0x79007028, 0x268d, 0x45d6, { 0xa3,0xc2,0x35,0x4e,0x6a,0x50,0x4b,0xc9 } };
static const GUID kFMT_App1      = { 0x8fd3dfc3, 0xf951, 0x492b, { 0x81,0x7f,0x69,0xc2,0xe6,0xd9,0xa5,0xb0 } };
static const GUID kFMT_Ifd       = { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b,0xf8,0x2f,0x0a,0x8e,0x2a,0x3a,0xdf } };

typedef struct { ULARGE_INTEGER Position; ULONG Length; BYTE *Header; ULARGE_INTEGER DataOffset; } WICMetaHdrL;
typedef struct { ULARGE_INTEGER Position; ULONG Length; BYTE *Pattern; BYTE *Mask; ULARGE_INTEGER DataOffset; } WICMetaPatL;

static uint64_t fnv1a64(const uint8_t *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static void wr16_le(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32_le(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void wr_tag(uint8_t *e, uint16_t tag, uint16_t type, uint32_t cnt, uint32_t val)
{
    wr16_le(e, tag); wr16_le(e + 2, type); wr32_le(e + 4, cnt); wr32_le(e + 8, val);
}

static IStream *make_mem_stream(const void *data, size_t len)
{
    IStream *s = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &s)) || !s) return NULL;
    if (data && len) {
        ULONG wr = 0;
        IStream_Write(s, data, (ULONG)len, &wr);
        LARGE_INTEGER z0; z0.QuadPart = 0;
        IStream_Seek(s, z0, STREAM_SEEK_SET, NULL);
    }
    return s;
}

static uint8_t *stream_to_bytes(IStream *s, size_t *out_len)
{
    *out_len = 0;
    STATSTG st;
    memset(&st, 0, sizeof(st));
    if (FAILED(IStream_Stat(s, &st, STATFLAG_NONAME))) return NULL;
    size_t len = (size_t)st.cbSize.QuadPart;
    uint8_t *buf = (uint8_t *)malloc(len ? len : 1);
    if (!buf) return NULL;
    LARGE_INTEGER z0; z0.QuadPart = 0;
    IStream_Seek(s, z0, STREAM_SEEK_SET, NULL);
    ULONG rd = 0;
    if (len) IStream_Read(s, buf, (ULONG)len, &rd);
    *out_len = rd;
    return buf;
}

/* Hostile IWICColorContext returning got > sz to ensure security guardrail stays active */
typedef struct { const void *vtbl; LONG refs; } HostileCC;
static HRESULT WINAPI hcc_qi(HostileCC *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICColorContext)) {
        *o = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hcc_ar(HostileCC *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI hcc_rel(HostileCC *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI hcc_initf(HostileCC *s, LPCWSTR f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI hcc_initm(HostileCC *s, const BYTE *b, UINT n) { (void)s; (void)b; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI hcc_inite(HostileCC *s, UINT v) { (void)s; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI hcc_type(HostileCC *s, WICColorContextType *t) { (void)s; *t = WICColorContextProfile; return S_OK; }
static HRESULT WINAPI hcc_bytes(HostileCC *s, UINT cb, BYTE *b, UINT *got)
{
    (void)s;
    if (!b || !cb) { *got = 16; return S_OK; }
    *got = cb + 32;
    return S_OK;
}
static HRESULT WINAPI hcc_exif(HostileCC *s, UINT *v) { (void)s; *v = 0; return E_NOTIMPL; }
static const void *const g_hcc_vtbl[9] = {
    (void *)hcc_qi, (void *)hcc_ar, (void *)hcc_rel,
    (void *)hcc_initf, (void *)hcc_initm, (void *)hcc_inite,
    (void *)hcc_type, (void *)hcc_bytes, (void *)hcc_exif
};

/* Minimal IWICPersistStream-only mock (no IWICMetadataWriter) */
typedef struct { const void *vtbl; LONG refs; int got_size_max; int got_save_ex; DWORD last_opts; } MockPS;
static HRESULT WINAPI mps_qi(MockPS *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IWICPersistStream)) {
        *o = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mps_ar(MockPS *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mps_rel(MockPS *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mps_clsid(MockPS *s, CLSID *c) { (void)s; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mps_dirty(MockPS *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI mps_load(MockPS *s, IStream *st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI mps_save(MockPS *s, IStream *st, BOOL clr) { (void)s; (void)st; (void)clr; return S_OK; }
static HRESULT WINAPI mps_sizemax(MockPS *s, ULARGE_INTEGER *sz) { s->got_size_max++; sz->QuadPart = 8; return S_OK; }
static HRESULT WINAPI mps_loadex(MockPS *s, IStream *st, const GUID *v, DWORD o) { (void)s; (void)st; (void)v; (void)o; return S_OK; }
static HRESULT WINAPI mps_saveex(MockPS *s, IStream *st, DWORD o, BOOL clr)
{
    (void)clr; s->got_save_ex++; s->last_opts = o;
    ULONG wr = 0;
    return IStream_Write(st, "RAWBYTES", 8, &wr);
}
static const void *const g_mps_vtbl[10] = {
    (void *)mps_qi, (void *)mps_ar, (void *)mps_rel, (void *)mps_clsid,
    (void *)mps_dirty, (void *)mps_load, (void *)mps_save, (void *)mps_sizemax,
    (void *)mps_loadex, (void *)mps_saveex
};

typedef HRESULT (WINAPI *pfn_GetMetaSize)(const GUID *, IUnknown *, ULARGE_INTEGER *);
typedef HRESULT (WINAPI *pfn_MatchMeta)(const GUID *, const GUID *, IStream *, GUID *);
typedef HRESULT (WINAPI *pfn_SerMeta)(const GUID *, IUnknown *, DWORD, IStream *);
typedef HRESULT (WINAPI *cmr_t)(void *, const GUID *, const GUID *, DWORD, IStream *, void **);
typedef HRESULT (WINAPI *cmrfc_t)(void *, const GUID *, const GUID *, DWORD, IStream *, void **);
typedef HRESULT (WINAPI *cmw_t)(void *, const GUID *, const GUID *, DWORD, void **);
typedef HRESULT (WINAPI *mr_fmt_t)(void *, GUID *);
typedef HRESULT (WINAPI *mr_info_t)(void *, void **);
typedef HRESULT (WINAPI *mr_cnt_t)(void *, UINT *);
typedef HRESULT (WINAPI *mr_gvi_t)(void *, UINT, PROPVARIANT *, PROPVARIANT *, PROPVARIANT *);
typedef HRESULT (WINAPI *mw_sv_t)(void *, const PROPVARIANT *, const PROPVARIANT *, const PROPVARIANT *);
typedef HRESULT (WINAPI *mw_svi_t)(void *, UINT, const PROPVARIANT *, const PROPVARIANT *, const PROPVARIANT *);
typedef HRESULT (WINAPI *ps_dirty_t)(void *);
typedef HRESULT (WINAPI *ps_loadex_t)(void *, IStream *, const GUID *, DWORD);
typedef HRESULT (WINAPI *ps_saveex_t)(void *, IStream *, DWORD, BOOL);
typedef HRESULT (WINAPI *mwi_gethdr_t)(void *, const GUID *, UINT, WICMetaHdrL *, UINT *);
typedef HRESULT (WINAPI *mri_getpats_t)(void *, const GUID *, UINT, WICMetaPatL *, UINT *, UINT *);
typedef HRESULT (WINAPI *mri_match_t)(void *, const GUID *, IStream *, BOOL *);

/* ===================================================================== 1. ChunktEXt / PNG Metadata Serialization */
static void test_png_meta_serialization(void *cf, pfn_GetMetaSize pGetSize, pfn_MatchMeta pMatch, pfn_SerMeta pSer)
{
    void *mw = NULL;
    HRESULT hr = ((cmw_t)SLOT(cf, 30))(cf, &kFMT_ChunktEXt, NULL, 0, &mw);
    CHECK(hr == S_OK && mw != NULL, "CreateMetadataWriter(ChunktEXt) hr=%#lx", (unsigned long)hr);
    if (!mw) return;

    PROPVARIANT id = {}, val = {};
    id.vt = VT_LPSTR; id.pszVal = "Title";
    val.vt = VT_LPSTR; val.pszVal = "TESTMETA";
    CHECK(((mw_sv_t)SLOT(mw, 9))(mw, NULL, &id, &val) == S_OK, "ChunktEXt SetValue");

    /* Verify IWICMetadataWriterInfo::GetHeader */
    void *hi = NULL, *wi = NULL;
    hr = ((mr_info_t)SLOT(mw, 4))(mw, &hi);
    CHECK(hr == S_OK && hi != NULL, "GetMetadataHandlerInfo hr=%#lx", (unsigned long)hr);
    if (hi) {
        hr = IUnknown_QueryInterface((IUnknown *)hi, &kIID_IWICMetadataWriterInfo, &wi);
        CHECK(hr == S_OK && wi != NULL, "QI IWICMetadataWriterInfo hr=%#lx", (unsigned long)hr);
        IUnknown_Release((IUnknown *)hi);
    }
    if (wi) {
        UINT actual = 0;
        hr = ((mwi_gethdr_t)SLOT(wi, 18))(wi, &GUID_ContainerFormatPng, 0, NULL, &actual);
        CHECK(hr == S_OK && actual == sizeof(WICMetaHdrL) + 8,
              "GetHeader(PNG) size query hr=%#lx actual=%u", (unsigned long)hr, actual);
        BYTE small_buf[16];
        hr = ((mwi_gethdr_t)SLOT(wi, 18))(wi, &GUID_ContainerFormatPng, sizeof(small_buf), (WICMetaHdrL *)small_buf, &actual);
        CHECK(hr == WINCODEC_ERR_INSUFFICIENTBUFFER, "GetHeader small buf hr=%#lx", (unsigned long)hr);
        BYTE hbuf[128] = { 0 };
        hr = ((mwi_gethdr_t)SLOT(wi, 18))(wi, &GUID_ContainerFormatPng, sizeof(hbuf), (WICMetaHdrL *)hbuf, &actual);
        WICMetaHdrL *h = (WICMetaHdrL *)hbuf;
        CHECK(hr == S_OK && h->Position.QuadPart == 0 && h->Length == 8 && h->DataOffset.QuadPart == 0 &&
              h->Header && memcmp(h->Header, "\0\0\0\0tEXt", 8) == 0,
              "GetHeader(PNG) payload hr=%#lx len=%lu", (unsigned long)hr, (unsigned long)h->Length);
        hr = ((mwi_gethdr_t)SLOT(wi, 18))(wi, &GUID_ContainerFormatJpeg, 0, NULL, &actual);
        CHECK(hr == WINCODEC_ERR_COMPONENTNOTFOUND, "GetHeader(JPEG) hr=%#lx", (unsigned long)hr);
        IUnknown_Release((IUnknown *)wi);
    }

    /* Exact Win11 26100 parity: 22 bytes [00 00 00 0E]['t','E','X','t']["Title\0TESTMETA"] */
    ULARGE_INTEGER msz = { .QuadPart = 0 };
    hr = pGetSize(&GUID_ContainerFormatPng, (IUnknown *)mw, &msz);
    CHECK(hr == S_OK && msz.QuadPart == 22, "WICGetMetadataContentSize(ChunktEXt) hr=%#lx sz=%llu want 22",
          (unsigned long)hr, (unsigned long long)msz.QuadPart);

    IStream *ms = make_mem_stream(NULL, 0);
    hr = pSer(&GUID_ContainerFormatPng, (IUnknown *)mw, 0, ms);
    CHECK(hr == S_OK, "WICSerializeMetadataContent(ChunktEXt) hr=%#lx", (unsigned long)hr);
    size_t slen = 0;
    uint8_t *sbytes = stream_to_bytes(ms, &slen);
    static const uint8_t kWant[22] = {
        0,0,0,14, 't','E','X','t', 'T','i','t','l','e',0, 'T','E','S','T','M','E','T','A'
    };
    CHECK(sbytes && slen == 22 && memcmp(sbytes, kWant, 22) == 0 &&
          fnv1a64(sbytes, slen) == 0x45d3e724e73f077bULL,
          "ChunktEXt serialized len=%zu hash=%016llx", slen,
          (unsigned long long)(sbytes ? fnv1a64(sbytes, slen) : 0));

    /* Match & LoadEx roundtrip of the 22-byte framed chunk */
    LARGE_INTEGER z0 = { .QuadPart = 0 };
    IStream_Seek(ms, z0, STREAM_SEEK_SET, NULL);
    GUID matched = {};
    hr = pMatch(&GUID_ContainerFormatPng, NULL, ms, &matched);
    CHECK(hr == S_OK && IsEqualGUID(&matched, &kFMT_ChunktEXt),
          "WICMatchMetadataContent(PNG, serialized tEXt) hr=%#lx", (unsigned long)hr);

    void *mr = NULL;
    hr = ((cmr_t)SLOT(cf, 28))(cf, &kFMT_ChunktEXt, NULL, 0, NULL, &mr);
    CHECK(hr == S_OK && mr != NULL, "CreateMetadataReader(ChunktEXt)");
    if (mr) {
        void *rps = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)mr, &kIID_IWICPersistStream, &rps)) && rps) {
            IStream_Seek(ms, z0, STREAM_SEEK_SET, NULL);
            hr = ((ps_loadex_t)SLOT(rps, 8))(rps, ms, NULL, 0);
            CHECK(hr == S_OK, "ChunktEXt LoadEx(22B) hr=%#lx", (unsigned long)hr);
            UINT cnt = 0;
            ((mr_cnt_t)SLOT(mr, 5))(mr, &cnt);
            CHECK(cnt == 1, "ChunktEXt LoadEx cnt=%u want 1", cnt);
            PROPVARIANT rs = {}, ri = {}, rv = {};
            if (cnt == 1 && SUCCEEDED(((mr_gvi_t)SLOT(mr, 6))(mr, 0, &rs, &ri, &rv))) {
                CHECK(ri.vt == VT_LPSTR && ri.pszVal && strcmp(ri.pszVal, "Title") == 0, "roundtrip id");
                CHECK(rv.vt == VT_LPSTR && rv.pszVal && strcmp(rv.pszVal, "TESTMETA") == 0, "roundtrip val");
                PropVariantClear(&rs); PropVariantClear(&ri); PropVariantClear(&rv);
            }
            CHECK(((ps_dirty_t)SLOT(rps, 4))(rps) == S_FALSE, "reader IsDirty after LoadEx == S_FALSE");
            IUnknown_Release((IUnknown *)rps);
        }
        IUnknown_Release((IUnknown *)mr);
    }
    free(sbytes);
    IStream_Release(ms);
    IUnknown_Release((IUnknown *)mw);

    /* Sibling PNG chunks (review #2): WICSerializeMetadataContent -> LoadEx roundtrip for gAMA, sRGB, bKGD (1B), tIME */
    void *gw = NULL;
    if (SUCCEEDED(((cmw_t)SLOT(cf, 30))(cf, &kFMT_ChunkgAMA, NULL, 0, &gw)) && gw) {
        PROPVARIANT gid = {}, gval = {};
        gid.vt = VT_LPWSTR; gid.pwszVal = L"ImageGamma";
        gval.vt = VT_UI4; gval.ulVal = 45455u;
        ((mw_sv_t)SLOT(gw, 9))(gw, NULL, &gid, &gval);
        msz.QuadPart = 0;
        hr = pGetSize(&GUID_ContainerFormatPng, (IUnknown *)gw, &msz);
        CHECK(hr == S_OK && msz.QuadPart == 12, "ChunkgAMA GetMetaSize hr=%#lx sz=%llu", (unsigned long)hr, (unsigned long long)msz.QuadPart);
        IStream *gs = make_mem_stream(NULL, 0);
        hr = pSer(&GUID_ContainerFormatPng, (IUnknown *)gw, 0, gs);
        size_t glen = 0;
        uint8_t *gbytes = stream_to_bytes(gs, &glen);
        static const uint8_t kWantGama[12] = { 0,0,0,4, 'g','A','M','A', 0x00,0x00,0xB1,0x8F };
        CHECK(hr == S_OK && gbytes && glen == 12 && memcmp(gbytes, kWantGama, 12) == 0,
              "ChunkgAMA serialized len=%zu", glen);
        void *gr = NULL;
        if (SUCCEEDED(((cmr_t)SLOT(cf, 28))(cf, &kFMT_ChunkgAMA, NULL, 0, NULL, &gr)) && gr) {
            void *gps = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)gr, &kIID_IWICPersistStream, &gps)) && gps) {
                IStream_Seek(gs, z0, STREAM_SEEK_SET, NULL);
                CHECK(((ps_loadex_t)SLOT(gps, 8))(gps, gs, NULL, 0) == S_OK, "ChunkgAMA LoadEx(12B)");
                PROPVARIANT rs = {}, ri = {}, rv = {};
                if (SUCCEEDED(((mr_gvi_t)SLOT(gr, 6))(gr, 0, &rs, &ri, &rv))) {
                    CHECK(rv.vt == VT_UI4 && rv.ulVal == 45455u, "ChunkgAMA roundtrip gamma=%lu want 45455", (unsigned long)rv.ulVal);
                    PropVariantClear(&rs); PropVariantClear(&ri); PropVariantClear(&rv);
                }
                IUnknown_Release((IUnknown *)gps);
            }
            IUnknown_Release((IUnknown *)gr);
        }
        free(gbytes);
        IStream_Release(gs);
        IUnknown_Release((IUnknown *)gw);
    }

    /* ChunksRGB 9B roundtrip */
    void *sw = NULL;
    if (SUCCEEDED(((cmw_t)SLOT(cf, 30))(cf, &kFMT_ChunksRGB, NULL, 0, &sw)) && sw) {
        PROPVARIANT sid = {}, sval = {};
        sid.vt = VT_LPWSTR; sid.pwszVal = L"RenderingIntent";
        sval.vt = VT_UI1; sval.bVal = 2;
        ((mw_sv_t)SLOT(sw, 9))(sw, NULL, &sid, &sval);
        IStream *ss = make_mem_stream(NULL, 0);
        CHECK(pSer(&GUID_ContainerFormatPng, (IUnknown *)sw, 0, ss) == S_OK, "ChunksRGB Serialize");
        void *sr = NULL;
        if (SUCCEEDED(((cmr_t)SLOT(cf, 28))(cf, &kFMT_ChunksRGB, NULL, 0, NULL, &sr)) && sr) {
            void *sps = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)sr, &kIID_IWICPersistStream, &sps)) && sps) {
                IStream_Seek(ss, z0, STREAM_SEEK_SET, NULL);
                CHECK(((ps_loadex_t)SLOT(sps, 8))(sps, ss, NULL, 0) == S_OK, "ChunksRGB LoadEx(9B)");
                PROPVARIANT rs = {}, ri = {}, rv = {};
                if (SUCCEEDED(((mr_gvi_t)SLOT(sr, 6))(sr, 0, &rs, &ri, &rv))) {
                    CHECK(rv.vt == VT_UI1 && rv.bVal == 2, "ChunksRGB roundtrip intent=%u want 2", (unsigned)rv.bVal);
                    PropVariantClear(&rs); PropVariantClear(&ri); PropVariantClear(&rv);
                }
                IUnknown_Release((IUnknown *)sps);
            }
            IUnknown_Release((IUnknown *)sr);
        }
        IStream_Release(ss);
        IUnknown_Release((IUnknown *)sw);
    }

    /* ChunkbKGD 1B (9B total) roundtrip */
    void *bw = NULL;
    if (SUCCEEDED(((cmw_t)SLOT(cf, 30))(cf, &kFMT_ChunkbKGD, NULL, 0, &bw)) && bw) {
        PROPVARIANT bid = {}, bval = {};
        bid.vt = VT_LPWSTR; bid.pwszVal = L"BackgroundColor";
        bval.vt = VT_UI1; bval.bVal = 0x2A;
        ((mw_sv_t)SLOT(bw, 9))(bw, NULL, &bid, &bval);
        IStream *bks = make_mem_stream(NULL, 0);
        CHECK(pSer(&GUID_ContainerFormatPng, (IUnknown *)bw, 0, bks) == S_OK, "ChunkbKGD Serialize");
        void *br = NULL;
        if (SUCCEEDED(((cmr_t)SLOT(cf, 28))(cf, &kFMT_ChunkbKGD, NULL, 0, NULL, &br)) && br) {
            void *bps = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)br, &kIID_IWICPersistStream, &bps)) && bps) {
                IStream_Seek(bks, z0, STREAM_SEEK_SET, NULL);
                CHECK(((ps_loadex_t)SLOT(bps, 8))(bps, bks, NULL, 0) == S_OK, "ChunkbKGD LoadEx(9B)");
                PROPVARIANT rs = {}, ri = {}, rv = {};
                if (SUCCEEDED(((mr_gvi_t)SLOT(br, 6))(br, 0, &rs, &ri, &rv))) {
                    CHECK(rv.vt == VT_UI1 && rv.bVal == 0x2A, "ChunkbKGD roundtrip val=%#x want 0x2a", (unsigned)rv.bVal);
                    PropVariantClear(&rs); PropVariantClear(&ri); PropVariantClear(&rv);
                }
                IUnknown_Release((IUnknown *)bps);
            }
            IUnknown_Release((IUnknown *)br);
        }
        IStream_Release(bks);
        IUnknown_Release((IUnknown *)bw);
    }

    /* ChunktIME 15B roundtrip */
    void *tmw = NULL;
    if (SUCCEEDED(((cmw_t)SLOT(cf, 30))(cf, &kFMT_ChunktIME, NULL, 0, &tmw)) && tmw) {
        PROPVARIANT tid = {}, tval = {};
        tid.vt = VT_LPWSTR; tid.pwszVal = L"Year"; tval.vt = VT_UI2; tval.uiVal = 2026;
        ((mw_sv_t)SLOT(tmw, 9))(tmw, NULL, &tid, &tval);
        tid.pwszVal = L"Month"; tval.vt = VT_UI1; tval.bVal = 12;
        ((mw_sv_t)SLOT(tmw, 9))(tmw, NULL, &tid, &tval);
        tid.pwszVal = L"Day"; tval.bVal = 28;
        ((mw_sv_t)SLOT(tmw, 9))(tmw, NULL, &tid, &tval);
        IStream *ts = make_mem_stream(NULL, 0);
        CHECK(pSer(&GUID_ContainerFormatPng, (IUnknown *)tmw, 0, ts) == S_OK, "ChunktIME Serialize");
        void *tmr = NULL;
        if (SUCCEEDED(((cmr_t)SLOT(cf, 28))(cf, &kFMT_ChunktIME, NULL, 0, NULL, &tmr)) && tmr) {
            void *tps = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)tmr, &kIID_IWICPersistStream, &tps)) && tps) {
                IStream_Seek(ts, z0, STREAM_SEEK_SET, NULL);
                CHECK(((ps_loadex_t)SLOT(tps, 8))(tps, ts, NULL, 0) == S_OK, "ChunktIME LoadEx(15B)");
                PROPVARIANT rs = {}, ri = {}, rv = {};
                if (SUCCEEDED(((mr_gvi_t)SLOT(tmr, 6))(tmr, 0, &rs, &ri, &rv))) {
                    CHECK(rv.vt == VT_UI2 && rv.uiVal == 2026, "ChunktIME roundtrip year=%u want 2026", (unsigned)rv.uiVal);
                    PropVariantClear(&rs); PropVariantClear(&ri); PropVariantClear(&rv);
                }
                IUnknown_Release((IUnknown *)tps);
            }
            IUnknown_Release((IUnknown *)tmr);
        }
        IStream_Release(ts);
        IUnknown_Release((IUnknown *)tmw);
    }

    /* Non-IWICMetadataWriter IWICPersistStream-only mock stays unframed + review #3 NULL SaveEx writes 0 bytes */
    MockPS mp = { g_mps_vtbl, 1, 0, 0, 0 };
    msz.QuadPart = 0;
    hr = pGetSize(&GUID_ContainerFormatPng, (IUnknown *)&mp, &msz);
    CHECK(hr == S_OK && msz.QuadPart == 8 && mp.got_size_max == 1, "MockPS GetSizeMax");
    IStream *rs = make_mem_stream(NULL, 0);
    hr = pSer(&GUID_ContainerFormatPng, (IUnknown *)&mp, 0x55, rs);
    size_t rlen = 0;
    uint8_t *rbytes = stream_to_bytes(rs, &rlen);
    CHECK(hr == S_OK && rbytes && rlen == 8 && memcmp(rbytes, "RAWBYTES", 8) == 0 && mp.last_opts == 0x55,
          "MockPS Serialize len=%zu", rlen);
    free(rbytes);
    IStream_Release(rs);

    static const void *const bad_mps_vtbl[10] = {
        (void *)mps_qi, (void *)mps_ar, (void *)mps_rel, (void *)mps_clsid,
        (void *)mps_dirty, (void *)mps_load, (void *)mps_save, (void *)mps_sizemax,
        (void *)mps_loadex, NULL
    };
    MockPS bad_mp = { bad_mps_vtbl, 1, 0, 0, 0 };
    IStream *bs = make_mem_stream(NULL, 0);
    hr = pSer(&GUID_ContainerFormatPng, (IUnknown *)&bad_mp, 0, bs);
    size_t blen = 0;
    uint8_t *bbytes = stream_to_bytes(bs, &blen);
    CHECK(hr == E_INVALIDARG && blen == 0, "NULL SaveEx slot returns E_INVALIDARG with 0 bytes written hr=%#lx len=%zu",
          (unsigned long)hr, blen);
    free(bbytes);
    IStream_Release(bs);
}

/* ===================================================================== 2. JPEG WICMatchMetadataContent */
static void test_jpeg_meta_match(IWICImagingFactory *fac, void *cf, pfn_MatchMeta pMatch)
{
    /* Unframed Exif\0\0 and JFIF\0 must NOT match in GUID_ContainerFormatJpeg */
    static const BYTE raw_exif[] = { 'E','x','i','f',0,0,'I','I',42,0,8,0,0,0 };
    static const BYTE raw_jfif[] = { 'J','F','I','F',0, 1,1,0, 0,1,0,1, 0,0 };
    static const BYTE framed_app1[] = { 0xFF,0xE1,0x00,0x10, 'E','x','i','f',0,0,'I','I',42,0,8,0,0,0 };
    static const BYTE framed_app0[] = { 0xFF,0xE0,0x00,0x10, 'J','F','I','F',0, 1,1,0, 0,1,0,1, 0,0 };
    static const BYTE junk[] = { 0xDE,0xAD,0xBE,0xEF,0x11,0x22,0x33,0x44,0x55,0x66 };
    static const GUID zero_g = { 0 };
    GUID matched;

    IStream *s = make_mem_stream(raw_exif, sizeof(raw_exif));
    memset(&matched, 0xAA, sizeof(matched));
    HRESULT hr = pMatch(&GUID_ContainerFormatJpeg, NULL, s, &matched);
    CHECK(hr == WINCODEC_ERR_COMPONENTNOTFOUND && IsEqualGUID(&matched, &zero_g),
          "unframed Exif MatchMeta hr=%#lx", (unsigned long)hr);
    IStream_Release(s);

    s = make_mem_stream(raw_jfif, sizeof(raw_jfif));
    hr = pMatch(&GUID_ContainerFormatJpeg, NULL, s, &matched);
    CHECK(hr == WINCODEC_ERR_COMPONENTNOTFOUND, "unframed JFIF MatchMeta hr=%#lx", (unsigned long)hr);
    IStream_Release(s);

    s = make_mem_stream(framed_app1, sizeof(framed_app1));
    memset(&matched, 0, sizeof(matched));
    hr = pMatch(&GUID_ContainerFormatJpeg, NULL, s, &matched);
    CHECK(hr == S_OK && IsEqualGUID(&matched, &kFMT_App1),
          "framed APP1 MatchMeta hr=%#lx", (unsigned long)hr);
    IStream_Release(s);

    s = make_mem_stream(framed_app0, sizeof(framed_app0));
    memset(&matched, 0, sizeof(matched));
    hr = pMatch(&GUID_ContainerFormatJpeg, NULL, s, &matched);
    CHECK(hr == S_OK && IsEqualGUID(&matched, &kFMT_App0),
          "framed APP0 MatchMeta hr=%#lx", (unsigned long)hr);
    IStream_Release(s);

    s = make_mem_stream(junk, sizeof(junk));
    hr = pMatch(&GUID_ContainerFormatJpeg, NULL, s, &matched);
    CHECK(hr == WINCODEC_ERR_COMPONENTNOTFOUND, "junk MatchMeta hr=%#lx", (unsigned long)hr);
    IStream_Release(s);

    /* Verify IWICMetadataReaderInfo::GetPatterns & MatchesPattern for App1 */
    IWICComponentInfo *ci = NULL;
    hr = IWICImagingFactory_CreateComponentInfo(fac, &kCLSID_WICApp1MetadataReader, &ci);
    CHECK(hr == S_OK && ci != NULL, "CreateComponentInfo(App1Reader) hr=%#lx", (unsigned long)hr);
    if (ci) {
        void *mri = NULL;
        hr = IWICComponentInfo_QueryInterface(ci, &kIID_IWICMetadataReaderInfo, &mri);
        CHECK(hr == S_OK && mri != NULL, "QI IWICMetadataReaderInfo");
        if (mri) {
            BYTE pbuf[256] = { 0 };
            UINT cnt = 0, actual = 0;
            hr = ((mri_getpats_t)SLOT(mri, 18))(mri, &GUID_ContainerFormatJpeg, sizeof(pbuf), (WICMetaPatL *)pbuf, &cnt, &actual);
            WICMetaPatL *pat = (WICMetaPatL *)pbuf;
            CHECK(hr == S_OK && cnt == 1 && pat->Length == 10 && pat->DataOffset.QuadPart == 4 &&
                  pat->Pattern && pat->Pattern[0] == 0xFF && pat->Pattern[1] == 0xE1,
                  "App1 GetPatterns hr=%#lx cnt=%u len=%lu doff=%llu",
                  (unsigned long)hr, cnt, (unsigned long)pat->Length, (unsigned long long)pat->DataOffset.QuadPart);
            BOOL ok = TRUE;
            IStream *s1 = make_mem_stream(raw_exif, sizeof(raw_exif));
            hr = ((mri_match_t)SLOT(mri, 19))(mri, &GUID_ContainerFormatJpeg, s1, &ok);
            CHECK(hr == S_OK && ok == FALSE, "App1 MatchesPattern(raw) hr=%#lx ok=%d", (unsigned long)hr, ok);
            IStream_Release(s1);
            IStream *s2 = make_mem_stream(framed_app1, sizeof(framed_app1));
            hr = ((mri_match_t)SLOT(mri, 19))(mri, &GUID_ContainerFormatJpeg, s2, &ok);
            CHECK(hr == S_OK && ok == TRUE, "App1 MatchesPattern(framed) hr=%#lx ok=%d", (unsigned long)hr, ok);
            IStream_Release(s2);
            IUnknown_Release((IUnknown *)mri);
        }
        IWICComponentInfo_Release(ci);
    }

    /* Review #1: CreateMetadataReaderFromContainer must advance by DataOffset=4 for framed JPEG App0 & App1 */
    {
        static const BYTE app0_seg[] = {
            0xFF,0xE0, 0x00,0x10, 'J','F','I','F',0, 0x01,0x02, 0x01, 0x00,0x60, 0x00,0x60, 0x00,0x00
        };
        IStream *s0 = make_mem_stream(app0_seg, sizeof(app0_seg));
        void *r0 = NULL;
        hr = ((cmrfc_t)SLOT(cf, 29))(cf, &GUID_ContainerFormatJpeg, NULL, 0x10000 /* FailUnknown */, s0, &r0);
        CHECK(hr == S_OK && r0 != NULL, "CreateMetadataReaderFromContainer(JPEG, APP0) hr=%#lx", (unsigned long)hr);
        if (r0) {
            GUID rf = {};
            UINT cnt = 0;
            ((mr_fmt_t)SLOT(r0, 3))(r0, &rf);
            ((mr_cnt_t)SLOT(r0, 5))(r0, &cnt);
            CHECK(IsEqualGUID(&rf, &kFMT_App0) && cnt >= 6, "APP0 reader fmt/cnt=%u", cnt);
            PROPVARIANT rs = {}, ri = {}, rv = {};
            if (cnt >= 1 && SUCCEEDED(((mr_gvi_t)SLOT(r0, 6))(r0, 0, &rs, &ri, &rv))) {
                CHECK(rv.vt == VT_UI2 && rv.uiVal == 0x0102, "APP0 version=%#x want 0x0102", (unsigned)rv.uiVal);
                PropVariantClear(&rs); PropVariantClear(&ri); PropVariantClear(&rv);
            }
            IUnknown_Release((IUnknown *)r0);
        }
        IStream_Release(s0);

        static const BYTE app1_seg[] = {
            0xFF,0xE1, 0x00,0x22, 'E','x','i','f',0,0,
            'I','I', 42,0, 8,0,0,0,
            1,0,  0x0E,0x01, 2,0, 4,0,0,0, 'a','b','c',0,
            0,0,0,0
        };
        IStream *s1 = make_mem_stream(app1_seg, sizeof(app1_seg));
        void *r1 = NULL;
        hr = ((cmrfc_t)SLOT(cf, 29))(cf, &GUID_ContainerFormatJpeg, NULL, 0x10000 /* FailUnknown */, s1, &r1);
        CHECK(hr == S_OK && r1 != NULL, "CreateMetadataReaderFromContainer(JPEG, APP1) hr=%#lx", (unsigned long)hr);
        if (r1) {
            GUID rf = {};
            UINT cnt = 0;
            ((mr_fmt_t)SLOT(r1, 3))(r1, &rf);
            ((mr_cnt_t)SLOT(r1, 5))(r1, &cnt);
            CHECK(IsEqualGUID(&rf, &kFMT_App1) && cnt == 1, "APP1 reader fmt/cnt=%u want 1", cnt);
            IUnknown_Release((IUnknown *)r1);
        }
        IStream_Release(s1);

        IStream *su = make_mem_stream(raw_exif, sizeof(raw_exif));
        void *ru = NULL;
        hr = ((cmrfc_t)SLOT(cf, 29))(cf, &GUID_ContainerFormatJpeg, NULL, 0x10000 /* FailUnknown */, su, &ru);
        CHECK(hr == WINCODEC_ERR_COMPONENTNOTFOUND && ru == NULL,
              "CreateMetadataReaderFromContainer(JPEG, unframed Exif, FailUnknown) hr=%#lx", (unsigned long)hr);
        if (ru) IUnknown_Release((IUnknown *)ru);
        IStream_Release(su);
    }
}

/* ===================================================================== 3. IWICPersistStream::SaveEx / IsDirty */
static void test_persist_isdirty(void *cf)
{
    void *tw = NULL;
    HRESULT hr = ((cmw_t)SLOT(cf, 30))(cf, &kFMT_ChunktEXt, NULL, 0, &tw);
    CHECK(hr == S_OK && tw != NULL, "CreateMetadataWriter(tEXt)");
    if (!tw) return;

    void *ps = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)tw, &kIID_IWICPersistStream, &ps);
    CHECK(hr == S_OK && ps != NULL, "QI IWICPersistStream");
    if (ps) {
        CHECK(((ps_dirty_t)SLOT(ps, 4))(ps) == S_FALSE, "fresh tEXt writer IsDirty == S_FALSE");
        PROPVARIANT id1 = {}, v1 = {}, id2 = {}, v2 = {};
        id1.vt = VT_LPSTR; id1.pszVal = "Title";
        v1.vt  = VT_LPSTR; v1.pszVal  = "V1";
        CHECK(((mw_sv_t)SLOT(tw, 9))(tw, NULL, &id1, &v1) == S_OK, "SetValue");
        CHECK(((ps_dirty_t)SLOT(ps, 4))(ps) == S_OK, "IsDirty after SetValue == S_OK");

        id2.vt = VT_LPSTR; id2.pszVal = "Author";
        v2.vt  = VT_LPSTR; v2.pszVal  = "P8S3";
        CHECK(((mw_svi_t)SLOT(tw, 10))(tw, 0, NULL, &id2, &v2) == S_OK, "SetValueByIndex(0)");

        /* Win11 26100: IsDirty() stays S_OK after SaveEx(..., TRUE) AND SaveEx(..., FALSE) */
        IStream *st = make_mem_stream(NULL, 0);
        CHECK(((ps_saveex_t)SLOT(ps, 9))(ps, st, 0, TRUE) == S_OK, "SaveEx(clear=TRUE)");
        CHECK(((ps_dirty_t)SLOT(ps, 4))(ps) == S_OK, "IsDirty after SaveEx(clear=TRUE) == S_OK");
        IStream_Release(st);

        st = make_mem_stream(NULL, 0);
        CHECK(((ps_saveex_t)SLOT(ps, 9))(ps, st, 0, FALSE) == S_OK, "SaveEx(clear=FALSE)");
        CHECK(((ps_dirty_t)SLOT(ps, 4))(ps) == S_OK, "IsDirty after SaveEx(clear=FALSE) == S_OK");

        /* LoadEx into a reader resets dirty to S_FALSE and preserves values */
        LARGE_INTEGER z0 = { .QuadPart = 0 };
        IStream_Seek(st, z0, STREAM_SEEK_SET, NULL);
        void *tr = NULL;
        if (SUCCEEDED(((cmr_t)SLOT(cf, 28))(cf, &kFMT_ChunktEXt, NULL, 0, NULL, &tr)) && tr) {
            void *rps = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)tr, &kIID_IWICPersistStream, &rps)) && rps) {
                CHECK(((ps_loadex_t)SLOT(rps, 8))(rps, st, NULL, 0) == S_OK, "LoadEx roundtrip");
                CHECK(((ps_dirty_t)SLOT(rps, 4))(rps) == S_FALSE, "reader IsDirty == S_FALSE");
                PROPVARIANT rs = {}, ri = {}, rv = {};
                if (SUCCEEDED(((mr_gvi_t)SLOT(tr, 6))(tr, 0, &rs, &ri, &rv))) {
                    CHECK(ri.vt == VT_LPSTR && ri.pszVal && strcmp(ri.pszVal, "Author") == 0, "Author id");
                    CHECK(rv.vt == VT_LPSTR && rv.pszVal && strcmp(rv.pszVal, "P8S3") == 0, "P8S3 val");
                    PropVariantClear(&rs); PropVariantClear(&ri); PropVariantClear(&rv);
                }
                IUnknown_Release((IUnknown *)rps);
            }
            IUnknown_Release((IUnknown *)tr);
        }
        IStream_Release(st);
        IUnknown_Release((IUnknown *)ps);
    }
    IUnknown_Release((IUnknown *)tw);

    /* IFD writer rejects SetValueByIndex with WINCODEC_ERR_UNSUPPORTEDOPERATION */
    void *iw = NULL;
    if (SUCCEEDED(((cmw_t)SLOT(cf, 30))(cf, &kFMT_Ifd, NULL, 0, &iw)) && iw) {
        PROPVARIANT id = {}, val = {};
        id.vt = VT_UI2; id.uiVal = 270;
        val.vt = VT_LPSTR; val.pszVal = "abc";
        CHECK(((mw_sv_t)SLOT(iw, 9))(iw, NULL, &id, &val) == S_OK, "IFD SetValue");
        CHECK(((mw_svi_t)SLOT(iw, 10))(iw, 0, NULL, &id, &val) == WINCODEC_ERR_UNSUPPORTEDOPERATION,
              "IFD SetValueByIndex returns UNSUPPORTEDOPERATION");
        IUnknown_Release((IUnknown *)iw);
    }
}

/* ===================================================================== 4. TIFF Validation & Decode */
static size_t build_valid_4bpp_tiled_tiff(uint8_t *buf, size_t cap)
{
    if (cap < 288) return 0;
    memset(buf, 0, 288);
    buf[0] = 'I'; buf[1] = 'I'; wr16_le(buf + 2, 42); wr32_le(buf + 4, 8);
    wr16_le(buf + 8, 9);
    uint8_t *e = buf + 10;
    wr_tag(e + 0*12, 256, 4, 1, 12);
    wr_tag(e + 1*12, 257, 4, 1, 10);
    wr_tag(e + 2*12, 258, 3, 1, 4);
    wr_tag(e + 3*12, 259, 3, 1, 1);
    wr_tag(e + 4*12, 262, 3, 1, 3);
    wr_tag(e + 5*12, 322, 4, 1, 8);
    wr_tag(e + 6*12, 323, 4, 1, 8);
    wr_tag(e + 7*12, 324, 4, 4, 128);
    wr_tag(e + 8*12, 325, 4, 4, 144);
    static const uint8_t fills[4] = { 0x12, 0x34, 0x56, 0x78 };
    for (int t = 0; t < 4; t++) {
        wr32_le(buf + 128 + 4 * t, 160u + (uint32_t)t * 32u);
        wr32_le(buf + 144 + 4 * t, 32u);
        memset(buf + 160 + t * 32, fills[t], 32);
    }
    return 288;
}

static size_t build_valid_packbits_tiff(uint8_t *buf, size_t cap)
{
    if (cap < 140) return 0;
    memset(buf, 0, 140);
    buf[0] = 'I'; buf[1] = 'I'; wr16_le(buf + 2, 42); wr32_le(buf + 4, 8);
    wr16_le(buf + 8, 7);
    uint8_t *e = buf + 10;
    wr_tag(e + 0*12, 256, 4, 1, 4);
    wr_tag(e + 1*12, 257, 4, 1, 4);
    wr_tag(e + 2*12, 258, 3, 1, 8);
    wr_tag(e + 3*12, 259, 3, 1, 32773);
    wr_tag(e + 4*12, 262, 3, 1, 1);
    wr_tag(e + 5*12, 273, 4, 1, 128);
    wr_tag(e + 6*12, 279, 4, 1, 8);
    for (int y = 0; y < 4; y++) { buf[128 + y * 2] = 0xFDu; buf[128 + y * 2 + 1] = (uint8_t)(0x40 + y * 16); }
    return 140;
}

static HRESULT try_decode_buf(IWICImagingFactory *fac, const uint8_t *buf, size_t len, UINT *ow, UINT *oh, BYTE *px, UINT stride, UINT px_sz)
{
    IStream *s = make_mem_stream(buf, len);
    if (!s) return E_OUTOFMEMORY;
    IWICBitmapDecoder *dec = NULL;
    HRESULT hr = IWICImagingFactory_CreateDecoderFromStream(fac, s, NULL, 0, &dec);
    if (SUCCEEDED(hr) && dec) {
        IWICBitmapFrameDecode *fr = NULL;
        hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
        if (SUCCEEDED(hr) && fr) {
            UINT w = 0, h = 0;
            IWICBitmapFrameDecode_GetSize(fr, &w, &h);
            if (ow) *ow = w;
            if (oh) *oh = h;
            if (px) hr = IWICBitmapFrameDecode_CopyPixels(fr, NULL, stride, px_sz, px);
            IWICBitmapFrameDecode_Release(fr);
        }
        IWICBitmapDecoder_Release(dec);
    }
    IStream_Release(s);
    return hr;
}

static void test_tiff_validation_and_decode(IWICImagingFactory *fac)
{
    uint8_t base[300], mut[300];
    size_t blen = build_valid_4bpp_tiled_tiff(base, sizeof(base));
    UINT w = 0, h = 0;
    BYTE px[64 * 16] = { 0 };

    /* Valid 4bpp tiled TIFF decodes cleanly */
    HRESULT hr = try_decode_buf(fac, base, blen, &w, &h, px, 6, 60);
    CHECK(hr == S_OK && w == 12 && h == 10 && px[0] == 0x12 && px[4] == 0x34 && px[8 * 6] == 0x56,
          "valid 4bpp tiled TIFF hr=%#lx w=%u h=%u px=%02x,%02x,%02x",
          (unsigned long)hr, w, h, px[0], px[4], px[8 * 6]);

    /* [P0] seed=6: truncated IFD + impossible w=67,108,876 -> REJECTED */
    memcpy(mut, base, blen);
    mut[21] ^= 0x04; /* ImageWidth: 12 -> 67108876 */
    hr = try_decode_buf(fac, mut, 66, NULL, NULL, NULL, 0, 0);
    CHECK(hr == WINCODEC_ERR_BADHEADER, "truncated IFD w=67108876 hr=%#lx want BADHEADER", (unsigned long)hr);

    /* [P0] seed=2: tiled TIFF with OOB TileOffsets (0x80000080) -> REJECTED */
    memcpy(mut, base, blen);
    wr32_le(mut + 10 + 7 * 12 + 8, 0x80000080u);
    hr = try_decode_buf(fac, mut, blen, NULL, NULL, NULL, 0, 0);
    CHECK(hr == WINCODEC_ERR_BADHEADER, "OOB TileOffsets TIFF hr=%#lx want BADHEADER", (unsigned long)hr);

    /* [P0] seed=10: tiled TIFF with OOB TileWidth count (tile_w=0) -> REJECTED */
    memcpy(mut, base, blen);
    wr32_le(mut + 10 + 5 * 12 + 4, 16776705u);
    hr = try_decode_buf(fac, mut, 176, NULL, NULL, NULL, 0, 0);
    CHECK(hr == WINCODEC_ERR_BADHEADER, "missing TileWidth TIFF hr=%#lx want BADHEADER", (unsigned long)hr);

    /* [P0] seed=14: tiled TIFF with OOB TileByteCounts (0x4090) -> REJECTED */
    memcpy(mut, base, blen);
    wr32_le(mut + 10 + 8 * 12 + 8, 0x4090u);
    hr = try_decode_buf(fac, mut, blen, NULL, NULL, NULL, 0, 0);
    CHECK(hr == WINCODEC_ERR_BADHEADER, "OOB TileByteCounts TIFF hr=%#lx want BADHEADER", (unsigned long)hr);

    /* [P0] zero-entry IFD -> REJECTED */
    memcpy(mut, base, blen);
    wr16_le(mut + 8, 0);
    hr = try_decode_buf(fac, mut, blen, NULL, NULL, NULL, 0, 0);
    CHECK(hr == WINCODEC_ERR_BADHEADER, "zero-entry IFD TIFF hr=%#lx want BADHEADER", (unsigned long)hr);

    /* Valid PackBits stripped TIFF + [P0] seed=15 OOB StripOffsets */
    size_t plen = build_valid_packbits_tiff(base, sizeof(base));
    memset(px, 0, sizeof(px));
    hr = try_decode_buf(fac, base, plen, &w, &h, px, 4, 16);
    CHECK(hr == S_OK && w == 4 && h == 4 && px[0] == 0x40 && px[4] == 0x50 && px[8] == 0x60 && px[12] == 0x70,
          "valid PackBits TIFF hr=%#lx px=%02x,%02x,%02x,%02x",
          (unsigned long)hr, px[0], px[4], px[8], px[12]);

    memcpy(mut, base, plen);
    wr32_le(mut + 10 + 5 * 12 + 4, 2049u); /* StripOffsets cnt=2049 -> OOB */
    hr = try_decode_buf(fac, mut, plen, NULL, NULL, NULL, 0, 0);
    CHECK(hr == WINCODEC_ERR_BADHEADER, "OOB StripOffsets TIFF hr=%#lx want BADHEADER", (unsigned long)hr);

    /* Single-strip TIFF without StripByteCounts (tag 279) remains accepted */
    memcpy(mut, base, plen);
    wr16_le(mut + 8, 6); /* omit tag 279 */
    memset(px, 0, sizeof(px));
    hr = try_decode_buf(fac, mut, plen, &w, &h, px, 4, 16);
    CHECK(hr == S_OK && w == 4 && h == 4 && px[0] == 0x40 && px[12] == 0x70,
          "stripped TIFF without tag 279 hr=%#lx", (unsigned long)hr);
}

/* ===================================================================== 5. BMP BI_PNG/BI_JPEG Rejection & Valid BMP */
static void test_bmp_bi_png_jpeg_and_valid_bmp(IWICImagingFactory *fac)
{
    static const uint8_t kPng2x2[73] = {
        0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,
        0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x02,0x08,0x02,0x00,0x00,0x00,0xfd,0xd4,0x9a,
        0x73,0x00,0x00,0x00,0x10,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0x78,0xd0,0x20,0x00,
        0x44,0x0c,0x10,0x0a,0x00,0x2b,0x8e,0x05,0xc1,0x3c,0x27,0x9f,0x3e,0x00,0x00,0x00,
        0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82
    };
    uint8_t bmp[54 + sizeof(kPng2x2) + 16];
    memset(bmp, 0, sizeof(bmp));
    bmp[0] = 'B'; bmp[1] = 'M';
    wr32_le(bmp + 2, 54 + (uint32_t)sizeof(kPng2x2));
    wr32_le(bmp + 10, 54);
    wr32_le(bmp + 14, 40);
    wr32_le(bmp + 18, 2);
    wr32_le(bmp + 22, 2);
    wr16_le(bmp + 26, 1);
    wr32_le(bmp + 30, 5); /* BI_PNG */
    wr32_le(bmp + 34, (uint32_t)sizeof(kPng2x2));
    memcpy(bmp + 54, kPng2x2, sizeof(kPng2x2));

    HRESULT hr = try_decode_buf(fac, bmp, 54 + sizeof(kPng2x2), NULL, NULL, NULL, 0, 0);
    CHECK(FAILED(hr), "BMP BI_PNG rejected hr=%#lx", (unsigned long)hr);

    /* Trailing bytes (mut_bmp_png seed=6) also rejected */
    hr = try_decode_buf(fac, bmp, 54 + sizeof(kPng2x2) + 14, NULL, NULL, NULL, 0, 0);
    CHECK(FAILED(hr), "BMP BI_PNG+trailing rejected hr=%#lx", (unsigned long)hr);

    /* BI_JPEG (4) also rejected */
    wr32_le(bmp + 30, 4);
    hr = try_decode_buf(fac, bmp, 54 + sizeof(kPng2x2), NULL, NULL, NULL, 0, 0);
    CHECK(FAILED(hr), "BMP BI_JPEG rejected hr=%#lx", (unsigned long)hr);

    /* Valid 2x2 24bpp BI_RGB BMP encode & decode roundtrip */
    IStream *os = make_mem_stream(NULL, 0);
    IWICBitmapEncoder *enc = NULL;
    IWICBitmapFrameEncode *fe = NULL;
    BYTE src_px[2 * 2 * 3] = { 0x11,0x22,0x33, 0x44,0x55,0x66, 0x77,0x88,0x99, 0xAA,0xBB,0xCC };
    CHECK(SUCCEEDED(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatBmp, NULL, &enc)), "CreateEncoder BMP");
    if (enc) {
        CHECK(SUCCEEDED(IWICBitmapEncoder_Initialize(enc, os, WICBitmapEncoderNoCache)), "BMP Enc Init");
        if (SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL)) && fe) {
            WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
            CHECK(SUCCEEDED(IWICBitmapFrameEncode_Initialize(fe, NULL)), "BMP FE Init");
            CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetSize(fe, 2, 2)), "BMP FE SetSize");
            CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf)), "BMP FE SetPF");
            CHECK(SUCCEEDED(IWICBitmapFrameEncode_WritePixels(fe, 2, 6, sizeof(src_px), src_px)), "BMP FE Write");
            CHECK(SUCCEEDED(IWICBitmapFrameEncode_Commit(fe)), "BMP FE Commit");
            CHECK(SUCCEEDED(IWICBitmapEncoder_Commit(enc)), "BMP Enc Commit");
            IWICBitmapFrameEncode_Release(fe);
        }
        IWICBitmapEncoder_Release(enc);
    }
    size_t blen = 0;
    uint8_t *bbytes = stream_to_bytes(os, &blen);
    IStream_Release(os);
    UINT w = 0, h = 0;
    BYTE got_px[2 * 2 * 3] = { 0 };
    hr = bbytes ? try_decode_buf(fac, bbytes, blen, &w, &h, got_px, 6, sizeof(got_px)) : E_FAIL;
    CHECK(hr == S_OK && w == 2 && h == 2 && memcmp(got_px, src_px, sizeof(src_px)) == 0,
          "valid BI_RGB BMP roundtrip hr=%#lx w=%u h=%u", (unsigned long)hr, w, h);
    free(bbytes);
}

/* ===================================================================== 6. ICC & Thumbnail Parity */
static void test_icc_and_thumbnail_parity(IWICImagingFactory *fac)
{
    BYTE icc[144];
    memset(icc, 0, sizeof(icc));
    icc[3] = 144;
    memcpy(icc + 36, "acsp", 4);
    for (int i = 64; i < 144; i++) icc[i] = (BYTE)(i ^ 0x5A);

    IWICColorContext *cc = NULL;
    CHECK(SUCCEEDED(IWICImagingFactory_CreateColorContext(fac, &cc)), "CreateColorContext");
    CHECK(SUCCEEDED(IWICColorContext_InitializeFromMemory(cc, icc, sizeof(icc))), "InitFromMemory");

    BYTE px[4 * 4 * 3], tpx[2 * 2 * 3];
    for (int i = 0; i < 16; i++) { px[i*3+0] = 0x18; px[i*3+1] = 0x80; px[i*3+2] = 0xE8; }
    for (int i = 0; i < 4; i++)  { tpx[i*3+0] = 0x20; tpx[i*3+1] = 0x90; tpx[i*3+2] = 0xF0; }
    IWICBitmap *th_bmp = NULL;
    CHECK(SUCCEEDED(IWICImagingFactory_CreateBitmapFromMemory(fac, 2, 2, &GUID_WICPixelFormat24bppBGR, 6, sizeof(tpx), tpx, &th_bmp)), "thumb bmp");

    const GUID *fmts[3] = { &GUID_ContainerFormatPng, &GUID_ContainerFormatJpeg, &GUID_ContainerFormatTiff };
    const char *names[3] = { "PNG", "JPEG", "TIFF" };

    /* 6a. Encoder-level SetColorContexts & SetThumbnail must return WINCODEC_ERR_UNSUPPORTEDOPERATION,
     * and must NOT leak ICC/thumbnail onto decoded frames (exact Win11 26100 wic_dec_fme parity). */
    for (int fi = 0; fi < 3; fi++) {
        IStream *os = make_mem_stream(NULL, 0);
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *fe = NULL;
        CHECK(SUCCEEDED(IWICImagingFactory_CreateEncoder(fac, fmts[fi], NULL, &enc)), "CreateEncoder %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapEncoder_Initialize(enc, os, WICBitmapEncoderNoCache)), "Enc Init %s", names[fi]);
        HRESULT hr_ecc = IWICBitmapEncoder_SetColorContexts(enc, 1, &cc);
        HRESULT hr_eth = IWICBitmapEncoder_SetThumbnail(enc, (IWICBitmapSource *)th_bmp);
        CHECK(hr_ecc == WINCODEC_ERR_UNSUPPORTEDOPERATION, "Encoder::SetColorContexts %s hr=%#lx", names[fi], (unsigned long)hr_ecc);
        CHECK(hr_eth == WINCODEC_ERR_UNSUPPORTEDOPERATION, "Encoder::SetThumbnail %s hr=%#lx", names[fi], (unsigned long)hr_eth);
        CHECK(SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL)), "CreateNewFrame %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_Initialize(fe, NULL)), "FE Init %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetSize(fe, 4, 4)), "FE SetSize %s", names[fi]);
        WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf)), "FE SetPF %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_WritePixels(fe, 4, 12, sizeof(px), px)), "FE Write %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_Commit(fe)), "FE Commit %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapEncoder_Commit(enc)), "Enc Commit %s", names[fi]);
        IWICBitmapFrameEncode_Release(fe);
        IWICBitmapEncoder_Release(enc);

        size_t elen = 0;
        uint8_t *ebytes = stream_to_bytes(os, &elen);
        IStream_Release(os);
        IStream *is = make_mem_stream(ebytes, elen);
        IWICBitmapDecoder *dec = NULL;
        CHECK(SUCCEEDED(IWICImagingFactory_CreateDecoderFromStream(fac, is, NULL, 0, &dec)) && dec, "Decode %s", names[fi]);
        if (dec) {
            IWICBitmapFrameDecode *fr = NULL;
            if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &fr)) && fr) {
                UINT cnt = 99;
                CHECK(IWICBitmapFrameDecode_GetColorContexts(fr, 0, NULL, &cnt) == S_OK && cnt == 0,
                      "%s no-frame-ICC cnt=%u want 0", names[fi], cnt);
                IWICBitmapSource *got_th = NULL;
                HRESULT hth = IWICBitmapFrameDecode_GetThumbnail(fr, &got_th);
                CHECK(hth == WINCODEC_ERR_CODECNOTHUMBNAIL && !got_th,
                      "%s no-frame-thumb hr=%#lx", names[fi], (unsigned long)hth);
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
        IStream_Release(is);
        free(ebytes);
    }

    /* 6b. Frame-level SetColorContexts (PNG/JPEG/TIFF) + SetThumbnail (JPEG/TIFF) roundtrip end-to-end,
     * plus hostile ColorContext guardrail + FastMetadataEncoder Commit */
    for (int fi = 0; fi < 3; fi++) {
        IStream *os = make_mem_stream(NULL, 0);
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *fe = NULL;
        CHECK(SUCCEEDED(IWICImagingFactory_CreateEncoder(fac, fmts[fi], NULL, &enc)), "CreateEncoder2 %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapEncoder_Initialize(enc, os, WICBitmapEncoderNoCache)), "Enc2 Init %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL)), "CreateNewFrame2 %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_Initialize(fe, NULL)), "FE2 Init %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetSize(fe, 4, 4)), "FE2 SetSize %s", names[fi]);
        WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf)), "FE2 SetPF %s", names[fi]);

        /* Hostile ColorContext guardrail */
        HostileCC hcc = { g_hcc_vtbl, 1 };
        IWICColorContext *hp = (IWICColorContext *)&hcc;
        CHECK(IWICBitmapFrameEncode_SetColorContexts(fe, 1, &hp) == WINCODEC_ERR_BADHEADER,
              "HostileCC guardrail %s", names[fi]);

        CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetColorContexts(fe, 1, &cc)), "FE SetColorContexts %s", names[fi]);
        if (fi != 0)
            CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetThumbnail(fe, (IWICBitmapSource *)th_bmp)), "FE SetThumbnail %s", names[fi]);
        else
            CHECK(IWICBitmapFrameEncode_SetThumbnail(fe, (IWICBitmapSource *)th_bmp) == WINCODEC_ERR_UNSUPPORTEDOPERATION,
                  "PNG FE SetThumbnail unsupported");

        CHECK(SUCCEEDED(IWICBitmapFrameEncode_WritePixels(fe, 4, 12, sizeof(px), px)), "FE2 Write %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_Commit(fe)), "FE2 Commit %s", names[fi]);
        CHECK(SUCCEEDED(IWICBitmapEncoder_Commit(enc)), "Enc2 Commit %s", names[fi]);
        IWICBitmapFrameEncode_Release(fe);
        IWICBitmapEncoder_Release(enc);

        size_t elen = 0;
        uint8_t *ebytes = stream_to_bytes(os, &elen);
        IStream_Release(os);
        IStream *is = make_mem_stream(ebytes, elen);
        IWICBitmapDecoder *dec = NULL;
        CHECK(SUCCEEDED(IWICImagingFactory_CreateDecoderFromStream(fac, is, NULL, 0, &dec)) && dec, "Decode2 %s", names[fi]);
        if (dec) {
            IWICBitmapFrameDecode *fr = NULL;
            if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &fr)) && fr) {
                IWICColorContext *co = NULL;
                UINT cnt = 0;
                IWICImagingFactory_CreateColorContext(fac, &co);
                HRESULT hicc = IWICBitmapFrameDecode_GetColorContexts(fr, 1, &co, &cnt);
                BYTE got[256] = { 0 }; UINT gsz = 0;
                CHECK(hicc == S_OK && cnt == 1 &&
                      SUCCEEDED(IWICColorContext_GetProfileBytes(co, sizeof(got), got, &gsz)) &&
                      gsz == sizeof(icc) && memcmp(got, icc, sizeof(icc)) == 0,
                      "%s Frame ICC roundtrip hr=%#lx cnt=%u sz=%u", names[fi], (unsigned long)hicc, cnt, gsz);
                IWICColorContext_Release(co);

                IWICBitmapSource *got_th = NULL;
                HRESULT hth = IWICBitmapFrameDecode_GetThumbnail(fr, &got_th);
                if (fi != 0) {
                    UINT tw = 0, thh = 0;
                    if (got_th) IWICBitmapSource_GetSize(got_th, &tw, &thh);
                    CHECK(hth == S_OK && got_th && tw == 2 && thh == 2,
                          "%s Frame Thumbnail roundtrip hr=%#lx %ux%u", names[fi], (unsigned long)hth, tw, thh);
                    if (got_th) IWICBitmapSource_Release(got_th);
                } else {
                    CHECK(hth == WINCODEC_ERR_CODECNOTHUMBNAIL && !got_th, "PNG no thumb");
                }

                IWICFastMetadataEncoder *fme = NULL;
                HRESULT hfme = IWICImagingFactory_CreateFastMetadataEncoderFromFrameDecode(fac, fr, &fme);
                CHECK(hfme == S_OK && fme != NULL, "%s FastMeta create hr=%#lx", names[fi], (unsigned long)hfme);
                if (fme) {
                    CHECK(IWICFastMetadataEncoder_Commit(fme) == S_OK, "%s FastMeta commit", names[fi]);
                    IWICFastMetadataEncoder_Release(fme);
                }
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
        IStream_Release(is);
        free(ebytes);
    }

    IWICBitmap_Release(th_bmp);
    IWICColorContext_Release(cc);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    HMODULE hwic = LoadLibraryA("windowscodecs.dll");
    pfn_GetMetaSize pGetSize = (pfn_GetMetaSize)(void *)GetProcAddress(hwic, "WICGetMetadataContentSize");
    pfn_MatchMeta   pMatch   = (pfn_MatchMeta)(void *)GetProcAddress(hwic, "WICMatchMetadataContent");
    pfn_SerMeta     pSer     = (pfn_SerMeta)(void *)GetProcAddress(hwic, "WICSerializeMetadataContent");
    CHECK(hwic && pGetSize && pMatch && pSer, "windowscodecs exports loaded");

    IWICImagingFactory *fac = NULL;
    void *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance IWICImagingFactory hr=%#lx", (unsigned long)hr);
    if (fac) {
        hr = IWICImagingFactory_QueryInterface(fac, &kIID_IWICComponentFactory, &cf);
        CHECK(hr == S_OK && cf != NULL, "QI IWICComponentFactory hr=%#lx", (unsigned long)hr);
    }

    if (fac && cf && pGetSize && pMatch && pSer) {
        test_png_meta_serialization(cf, pGetSize, pMatch, pSer);
        test_jpeg_meta_match(fac, cf, pMatch);
        test_persist_isdirty(cf);
        test_tiff_validation_and_decode(fac);
        test_bmp_bi_png_jpeg_and_valid_bmp(fac);
        test_icc_and_thumbnail_parity(fac);
    }

    if (cf) IUnknown_Release((IUnknown *)cf);
    if (fac) IWICImagingFactory_Release(fac);
    if (hwic) FreeLibrary(hwic);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_F7_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_F7_1440 OK\n");
    return 0;
}

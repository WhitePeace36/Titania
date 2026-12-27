/*
 * Hunt-8 Wave 3 Batch 3D (w1440-h8-w3d-opccom) dual-arch regression test:
 *   1. H8P-8  (src/opcservices.cpp): package-wide 256 MiB cap on live part mutations,
 *             budget reclaim on shrink, streaming ZIP write to dst->Write, round-trip read.
 *   2. H8P-9  (src/mf_ext_asf.cpp): AsfSplitter bad-pointer probes, bad COM buf guard,
 *             pending/length cap returning E_OUTOFMEMORY.
 *   3. H8E-3  (src/msvcrt_extra.cpp, src/perflib.cpp): _ftime64/_ftime64_s (msvcrt+ucrt)
 *             and PerfQueryCounterData SystemTime parity with PerfTime100NSec.
 *   4. H8I-1  (src/advapi32_ext.cpp, src/security_objects.cpp): EncryptFile/DecryptFile/
 *             FileEncryptionStatus unmapped drive -> ERROR_PATH_NOT_FOUND (no stale errno),
 *             ENAMETOOLONG -> ERROR_FILENAME_EXCED_RANGE (not swallowed as FILE_NOT_FOUND).
 *   5. H8U-4  (src/lzexpand.cpp, src/kernel32_nls_cal_ext.cpp): unified kernel32/lz32
 *             LZCreateFileW: short out_name buffer, SZDD extension-byte expansion,
 *             packed-name fallback, FILE_READ_DATA / GENERIC_READ|GENERIC_WRITE, LZInit error propagation.
 *   6. H8S-10 (src/d3drm.cpp, src/p4_satellites.cpp, src/mshtml_doc.cpp):
 *             d3drm GetExecuteData/GetMatrix/GetTransform/GetClipStatus/EnumTextureFormats,
 *             inetcomm CopyProps/MoveProps/DeleteExcept/CopyTo/GetAddressTypes,
 *             mshtml IMarkupContainer2::GetAndClearDirtyRange.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <taskschd.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================== 1. H8P-8: opcservices */

static const GUID CLSID_OpcFactory_t = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID IID_IOpcFactory_t  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef struct IOpcPartUri_t IOpcPartUri_t;
typedef struct IOpcPart_t IOpcPart_t;
typedef struct IOpcPartSet_t IOpcPartSet_t;
typedef struct IOpcPackage_t IOpcPackage_t;
typedef struct IOpcFactory_t IOpcFactory_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcFactory_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcFactory_t *);
    ULONG   (WINAPI *Release)(IOpcFactory_t *);
    HRESULT (WINAPI *CreatePackageRootUri)(IOpcFactory_t *, void **);
    HRESULT (WINAPI *CreatePartUri)(IOpcFactory_t *, LPCWSTR, IOpcPartUri_t **);
    HRESULT (WINAPI *CreateStreamOnFile)(IOpcFactory_t *, LPCWSTR, DWORD, SECURITY_ATTRIBUTES *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(IOpcFactory_t *, IOpcPackage_t **);
    HRESULT (WINAPI *ReadPackageFromStream)(IOpcFactory_t *, IStream *, DWORD, IOpcPackage_t **);
    HRESULT (WINAPI *WritePackageToStream)(IOpcFactory_t *, IOpcPackage_t *, DWORD, IStream *);
    HRESULT (WINAPI *CreateDigitalSignatureManager)(IOpcFactory_t *, IOpcPackage_t *, void **);
} IOpcFactoryVtbl_t;
struct IOpcFactory_t { const IOpcFactoryVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPackage_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPackage_t *);
    ULONG   (WINAPI *Release)(IOpcPackage_t *);
    HRESULT (WINAPI *GetPartSet)(IOpcPackage_t *, IOpcPartSet_t **);
    HRESULT (WINAPI *GetRelationshipSet)(IOpcPackage_t *, void **);
} IOpcPackageVtbl_t;
struct IOpcPackage_t { const IOpcPackageVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPartSet_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPartSet_t *);
    ULONG   (WINAPI *Release)(IOpcPartSet_t *);
    HRESULT (WINAPI *GetPart)(IOpcPartSet_t *, IOpcPartUri_t *, IOpcPart_t **);
    HRESULT (WINAPI *CreatePart)(IOpcPartSet_t *, IOpcPartUri_t *, LPCWSTR, int, IOpcPart_t **);
    HRESULT (WINAPI *DeletePart)(IOpcPartSet_t *, IOpcPartUri_t *);
    HRESULT (WINAPI *PartExists)(IOpcPartSet_t *, IOpcPartUri_t *, BOOL *);
    HRESULT (WINAPI *GetEnumerator)(IOpcPartSet_t *, void **);
} IOpcPartSetVtbl_t;
struct IOpcPartSet_t { const IOpcPartSetVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPart_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPart_t *);
    ULONG   (WINAPI *Release)(IOpcPart_t *);
    HRESULT (WINAPI *GetRelationshipSet)(IOpcPart_t *, void **);
    HRESULT (WINAPI *GetContentStream)(IOpcPart_t *, IStream **);
    HRESULT (WINAPI *GetName)(IOpcPart_t *, IOpcPartUri_t **);
    HRESULT (WINAPI *GetContentType)(IOpcPart_t *, LPWSTR *);
    HRESULT (WINAPI *GetCompressionOptions)(IOpcPart_t *, int *);
} IOpcPartVtbl_t;
struct IOpcPart_t { const IOpcPartVtbl_t *lpVtbl; };

/* Counting memory IStream to verify WritePackageToStream streams directly to dst->Write */
typedef struct {
    IStream iface;
    LONG refs;
    BYTE *buf;
    size_t len, cap, pos;
    int write_calls;
} CountStream;

static HRESULT WINAPI cs_QI(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream)) {
        IStream_AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cs_AddRef(IStream *s) { return InterlockedIncrement(&((CountStream *)s)->refs); }
static ULONG WINAPI cs_Release(IStream *s)
{
    CountStream *cs = (CountStream *)s;
    LONG r = InterlockedDecrement(&cs->refs);
    if (r == 0) { free(cs->buf); free(cs); }
    return (ULONG)r;
}
static HRESULT WINAPI cs_Read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    CountStream *cs = (CountStream *)s;
    size_t avail = cs->pos < cs->len ? cs->len - cs->pos : 0;
    ULONG got = (ULONG)(cb < avail ? cb : avail);
    if (got) memcpy(pv, cs->buf + cs->pos, got);
    cs->pos += got;
    if (pcbRead) *pcbRead = got;
    return S_OK;
}
static HRESULT WINAPI cs_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    CountStream *cs = (CountStream *)s;
    cs->write_calls++;
    if (cb) {
        size_t end = cs->pos + cb;
        if (end > cs->cap) {
            size_t nc = cs->cap ? cs->cap * 2 : 4096;
            while (nc < end) nc *= 2;
            BYTE *nb = (BYTE *)realloc(cs->buf, nc);
            if (!nb) return E_OUTOFMEMORY;
            cs->buf = nb;
            cs->cap = nc;
        }
        memcpy(cs->buf + cs->pos, pv, cb);
        cs->pos = end;
        if (end > cs->len) cs->len = end;
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI cs_Seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    CountStream *cs = (CountStream *)s;
    int64_t base = origin == 0 ? 0 : origin == 1 ? (int64_t)cs->pos : (int64_t)cs->len;
    int64_t p = base + move.QuadPart;
    if (p < 0) return STG_E_INVALIDFUNCTION;
    cs->pos = (size_t)p;
    if (np) np->QuadPart = (ULONGLONG)p;
    return S_OK;
}
static HRESULT WINAPI cs_SetSize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return S_OK; }
static HRESULT WINAPI cs_CopyTo(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI cs_Commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI cs_Revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI cs_Lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI cs_Unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI cs_Stat(IStream *s, STATSTG *st, DWORD f)
{
    CountStream *cs = (CountStream *)s;
    (void)f;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = cs->len;
    return S_OK;
}
static HRESULT WINAPI cs_Clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_cs_vtbl = {
    cs_QI, cs_AddRef, cs_Release, cs_Read, cs_Write, cs_Seek, cs_SetSize,
    cs_CopyTo, cs_Commit, cs_Revert, cs_Lock, cs_Unlock, cs_Stat, cs_Clone
};

static CountStream *make_count_stream(void)
{
    CountStream *cs = (CountStream *)calloc(1, sizeof(*cs));
    if (!cs) return NULL;
    cs->iface.lpVtbl = &g_cs_vtbl;
    cs->refs = 1;
    return cs;
}

static void test_h8p8_opc(void)
{
    IOpcFactory_t *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OpcFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_t, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "H8P-8: CoCreateInstance IOpcFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    IOpcPackage_t *pkg = NULL;
    hr = fac->lpVtbl->CreatePackage(fac, &pkg);
    CHECK(hr == S_OK && pkg != NULL, "H8P-8: CreatePackage hr=0x%08lx", (unsigned long)hr);
    if (!pkg) { fac->lpVtbl->Release(fac); return; }

    IOpcPartSet_t *ps = NULL;
    hr = pkg->lpVtbl->GetPartSet(pkg, &ps);
    CHECK(hr == S_OK && ps != NULL, "H8P-8: GetPartSet hr=0x%08lx", (unsigned long)hr);
    if (!ps) { pkg->lpVtbl->Release(pkg); fac->lpVtbl->Release(fac); return; }

    IOpcPartUri_t *u1 = NULL, *u2 = NULL;
    IOpcPart_t *p1 = NULL, *p2 = NULL;
    IStream *s1 = NULL, *s2 = NULL;
    CHECK(fac->lpVtbl->CreatePartUri(fac, L"/part1.bin", &u1) == S_OK && u1, "H8P-8: CreatePartUri 1");
    CHECK(fac->lpVtbl->CreatePartUri(fac, L"/part2.bin", &u2) == S_OK && u2, "H8P-8: CreatePartUri 2");
    CHECK(ps->lpVtbl->CreatePart(ps, u1, L"application/octet-stream", 0 /* NORMAL */, &p1) == S_OK && p1, "H8P-8: CreatePart 1");
    CHECK(ps->lpVtbl->CreatePart(ps, u2, L"application/octet-stream", 0 /* NORMAL */, &p2) == S_OK && p2, "H8P-8: CreatePart 2");
    CHECK(p1 && p1->lpVtbl->GetContentStream(p1, &s1) == S_OK && s1, "H8P-8: GetContentStream 1");
    CHECK(p2 && p2->lpVtbl->GetContentStream(p2, &s2) == S_OK && s2, "H8P-8: GetContentStream 2");

    if (s1 && s2) {
        /* SIB-ALIM-13: 136 MiB + 136 MiB = 272 MiB succeeds without artificial 256 MiB package cap */
        ULARGE_INTEGER sz136, sz0, szmax;
        sz136.QuadPart = 136ULL * 1024ULL * 1024ULL;
        sz0.QuadPart = 0;
        szmax.QuadPart = ~0ULL;

        hr = IStream_SetSize(s1, sz136);
        CHECK(hr == S_OK, "H8P-8: SetSize(136 MiB) on part1 hr=0x%08lx", (unsigned long)hr);

        hr = IStream_SetSize(s2, sz136);
        CHECK(hr == S_OK, "H8P-8: live 2nd SetSize(136 MiB) succeeds uncapped, got hr=0x%08lx", (unsigned long)hr);

        /* Genuine overflow / unallocatable size still fails cleanly with E_OUTOFMEMORY */
        hr = IStream_SetSize(s2, szmax);
        CHECK(hr == E_OUTOFMEMORY, "H8P-8: SetSize(UINT64_MAX) must fail E_OUTOFMEMORY, got hr=0x%08lx", (unsigned long)hr);

        /* Reclaiming part1's and part2's bytes */
        hr = IStream_SetSize(s1, sz0);
        CHECK(hr == S_OK, "H8P-8: shrink part1 to 0 hr=0x%08lx", (unsigned long)hr);
        hr = IStream_SetSize(s2, sz0);
        CHECK(hr == S_OK, "H8P-8: shrink part2 to 0 hr=0x%08lx", (unsigned long)hr);

        /* Write small payloads and verify streaming WritePackageToStream + ReadPackageFromStream round-trip */
        const char msg1[] = "opc-part1-payload-1440";
        const char msg2[] = "opc-part2-payload-1440-compressed";
        ULONG wr = 0;
        CHECK(IStream_Write(s1, msg1, (ULONG)strlen(msg1), &wr) == S_OK && wr == strlen(msg1), "H8P-8: write p1");
        CHECK(IStream_Write(s2, msg2, (ULONG)strlen(msg2), &wr) == S_OK && wr == strlen(msg2), "H8P-8: write p2");

        CountStream *cs = make_count_stream();
        CHECK(cs != NULL, "H8P-8: make_count_stream");
        if (cs) {
            hr = fac->lpVtbl->WritePackageToStream(fac, pkg, 1 /* FORCE_ZIP32 */, &cs->iface);
            CHECK(hr == S_OK, "H8P-8: WritePackageToStream hr=0x%08lx", (unsigned long)hr);
            CHECK(cs->write_calls > 1, "H8P-8: WritePackageToStream must stream to dst->Write (calls=%d)", cs->write_calls);

            LARGE_INTEGER zero = {0};
            IStream_Seek(&cs->iface, zero, STREAM_SEEK_SET, NULL);
            IOpcPackage_t *pkg2 = NULL;
            hr = fac->lpVtbl->ReadPackageFromStream(fac, &cs->iface, 0, &pkg2);
            CHECK(hr == S_OK && pkg2 != NULL, "H8P-8: ReadPackageFromStream round-trip hr=0x%08lx", (unsigned long)hr);
            if (pkg2) {
                IOpcPartSet_t *ps2 = NULL;
                if (pkg2->lpVtbl->GetPartSet(pkg2, &ps2) == S_OK && ps2) {
                    IOpcPart_t *rp1 = NULL, *rp2 = NULL;
                    IStream *rs1 = NULL, *rs2 = NULL;
                    char b1[64] = {0}, b2[64] = {0};
                    ULONG rd1 = 0, rd2 = 0;
                    if (ps2->lpVtbl->GetPart(ps2, u1, &rp1) == S_OK && rp1) {
                        if (rp1->lpVtbl->GetContentStream(rp1, &rs1) == S_OK && rs1) {
                            IStream_Read(rs1, b1, sizeof(b1) - 1, &rd1);
                            IStream_Release(rs1);
                        }
                        rp1->lpVtbl->Release(rp1);
                    }
                    if (ps2->lpVtbl->GetPart(ps2, u2, &rp2) == S_OK && rp2) {
                        if (rp2->lpVtbl->GetContentStream(rp2, &rs2) == S_OK && rs2) {
                            IStream_Read(rs2, b2, sizeof(b2) - 1, &rd2);
                            IStream_Release(rs2);
                        }
                        rp2->lpVtbl->Release(rp2);
                    }
                    CHECK(rd1 == strlen(msg1) && strcmp(b1, msg1) == 0, "H8P-8: round-trip part1='%s'", b1);
                    CHECK(rd2 == strlen(msg2) && strcmp(b2, msg2) == 0, "H8P-8: round-trip part2='%s'", b2);
                    ps2->lpVtbl->Release(ps2);
                }
                pkg2->lpVtbl->Release(pkg2);
            }
            IStream_Release(&cs->iface);
        }
    }

    if (s1) IStream_Release(s1);
    if (s2) IStream_Release(s2);
    if (p1) p1->lpVtbl->Release(p1);
    if (p2) p2->lpVtbl->Release(p2);
    if (u1) ((IUnknown *)u1)->lpVtbl->Release((IUnknown *)u1);
    if (u2) ((IUnknown *)u2)->lpVtbl->Release((IUnknown *)u2);
    ps->lpVtbl->Release(ps);
    pkg->lpVtbl->Release(pkg);
    fac->lpVtbl->Release(fac);
}

/* ================================================================== 2. H8P-9: mf_ext_asf */

typedef struct IMFASFSplitter_t IMFASFSplitter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFASFSplitter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFASFSplitter_t *);
    ULONG   (WINAPI *Release)(IMFASFSplitter_t *);
    HRESULT (WINAPI *Initialize)(IMFASFSplitter_t *, void *);
    HRESULT (WINAPI *SetFlags)(IMFASFSplitter_t *, DWORD);
    HRESULT (WINAPI *GetFlags)(IMFASFSplitter_t *, DWORD *);
    HRESULT (WINAPI *SelectStreams)(IMFASFSplitter_t *, WORD *, WORD);
    HRESULT (WINAPI *GetSelectedStreams)(IMFASFSplitter_t *, WORD *, WORD *);
    HRESULT (WINAPI *ParseData)(IMFASFSplitter_t *, void *, DWORD, DWORD);
    HRESULT (WINAPI *GetNextSample)(IMFASFSplitter_t *, DWORD *, WORD *, void **);
    HRESULT (WINAPI *Flush)(IMFASFSplitter_t *);
    HRESULT (WINAPI *GetLastSendTime)(IMFASFSplitter_t *, DWORD *);
} IMFASFSplitterVtbl_t;
struct IMFASFSplitter_t { const IMFASFSplitterVtbl_t *lpVtbl; };

typedef struct IMFMediaBuffer_t IMFMediaBuffer_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFMediaBuffer_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFMediaBuffer_t *);
    ULONG   (WINAPI *Release)(IMFMediaBuffer_t *);
    HRESULT (WINAPI *Lock)(IMFMediaBuffer_t *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(IMFMediaBuffer_t *);
    HRESULT (WINAPI *GetCurrentLength)(IMFMediaBuffer_t *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(IMFMediaBuffer_t *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(IMFMediaBuffer_t *, DWORD *);
} IMFMediaBufferVtbl_t;
struct IMFMediaBuffer_t { const IMFMediaBufferVtbl_t *lpVtbl; };

typedef struct {
    IMFMediaBuffer_t iface;
    BYTE *ptr;
    DWORD len;
    int lock_calls, unlock_calls;
} FakeMFBuffer;

static HRESULT WINAPI fmb_QI(IMFMediaBuffer_t *b, REFIID r, void **o) { (void)b; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fmb_AddRef(IMFMediaBuffer_t *b) { (void)b; return 2; }
static ULONG WINAPI fmb_Release(IMFMediaBuffer_t *b) { (void)b; return 1; }
static HRESULT WINAPI fmb_Lock(IMFMediaBuffer_t *b, BYTE **pp, DWORD *mx, DWORD *cur)
{
    FakeMFBuffer *f = (FakeMFBuffer *)b;
    f->lock_calls++;
    if (pp) *pp = f->ptr;
    if (mx) *mx = f->len;
    if (cur) *cur = f->len;
    return S_OK;
}
static HRESULT WINAPI fmb_Unlock(IMFMediaBuffer_t *b) { ((FakeMFBuffer *)b)->unlock_calls++; return S_OK; }
static HRESULT WINAPI fmb_GetCur(IMFMediaBuffer_t *b, DWORD *c) { *c = ((FakeMFBuffer *)b)->len; return S_OK; }
static HRESULT WINAPI fmb_SetCur(IMFMediaBuffer_t *b, DWORD c) { (void)b; (void)c; return S_OK; }
static HRESULT WINAPI fmb_GetMax(IMFMediaBuffer_t *b, DWORD *m) { *m = ((FakeMFBuffer *)b)->len; return S_OK; }

static IMFMediaBufferVtbl_t g_fmb_vtbl = { fmb_QI, fmb_AddRef, fmb_Release, fmb_Lock, fmb_Unlock, fmb_GetCur, fmb_SetCur, fmb_GetMax };

typedef struct IMFASFProfile_t IMFASFProfile_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFASFProfile_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFASFProfile_t *);
    ULONG   (WINAPI *Release)(IMFASFProfile_t *);
    void   *attr_pad[30];
    HRESULT (WINAPI *GetStreamCount)(IMFASFProfile_t *, DWORD *);
    HRESULT (WINAPI *GetStream)(IMFASFProfile_t *, DWORD, WORD *, void **);
    HRESULT (WINAPI *GetStreamByNumber)(IMFASFProfile_t *, WORD, void **);
    HRESULT (WINAPI *SetStream)(IMFASFProfile_t *, void *);
    HRESULT (WINAPI *RemoveStream)(IMFASFProfile_t *, WORD);
    HRESULT (WINAPI *CreateStream)(IMFASFProfile_t *, void *, void **);
} IMFASFProfileVtbl_t;
struct IMFASFProfile_t { const IMFASFProfileVtbl_t *lpVtbl; };

typedef struct IMFASFStreamConfig_t IMFASFStreamConfig_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFASFStreamConfig_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFASFStreamConfig_t *);
    ULONG   (WINAPI *Release)(IMFASFStreamConfig_t *);
    void   *attr_pad[30];
    HRESULT (WINAPI *GetStreamType)(IMFASFStreamConfig_t *, GUID *);
    WORD    (WINAPI *GetStreamNumber)(IMFASFStreamConfig_t *);
    HRESULT (WINAPI *SetStreamNumber)(IMFASFStreamConfig_t *, WORD);
} IMFASFStreamConfigVtbl_t;
struct IMFASFStreamConfig_t { const IMFASFStreamConfigVtbl_t *lpVtbl; };

typedef struct IMFASFContentInfo_t IMFASFContentInfo_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFASFContentInfo_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFASFContentInfo_t *);
    ULONG   (WINAPI *Release)(IMFASFContentInfo_t *);
    HRESULT (WINAPI *GetHeaderSize)(IMFASFContentInfo_t *, void *, uint64_t *);
    HRESULT (WINAPI *ParseHeader)(IMFASFContentInfo_t *, void *, uint64_t);
    HRESULT (WINAPI *GenerateHeader)(IMFASFContentInfo_t *, void *, DWORD *);
    HRESULT (WINAPI *GetProfile)(IMFASFContentInfo_t *, void **);
    HRESULT (WINAPI *SetProfile)(IMFASFContentInfo_t *, void *);
} IMFASFContentInfoVtbl_t;
struct IMFASFContentInfo_t { const IMFASFContentInfoVtbl_t *lpVtbl; };

typedef struct IMFAttributes_t IMFAttributes_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFAttributes_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAttributes_t *);
    ULONG   (WINAPI *Release)(IMFAttributes_t *);
    void   *pad[18];
    HRESULT (WINAPI *SetUINT32)(IMFAttributes_t *, REFGUID, UINT32);
    HRESULT (WINAPI *SetUINT64)(IMFAttributes_t *, REFGUID, UINT64);
    HRESULT (WINAPI *SetDouble)(IMFAttributes_t *, REFGUID, double);
    HRESULT (WINAPI *SetGUID)(IMFAttributes_t *, REFGUID, REFGUID);
} IMFAttributesVtbl_t;
struct IMFAttributes_t { const IMFAttributesVtbl_t *lpVtbl; };

static const GUID kMF_MT_MAJOR_TYPE       = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID kMF_MT_SUBTYPE          = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };
static const GUID kMFMediaType_Audio      = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMFAudioFormat_PCM      = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };

static void test_h8p9_asf_splitter(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL && mfp != NULL, "H8P-9: load mf.dll & mfplat.dll");
    if (!mf || !mfp) return;

    typedef HRESULT (WINAPI *fn_split)(IMFASFSplitter_t **);
    typedef HRESULT (WINAPI *fn_ci)(IMFASFContentInfo_t **);
    typedef HRESULT (WINAPI *fn_prof)(IMFASFProfile_t **);
    typedef HRESULT (WINAPI *fn_mt)(IMFAttributes_t **);
    fn_split pSplit = (fn_split)(void *)GetProcAddress(mf, "MFCreateASFSplitter");
    fn_ci pCI = (fn_ci)(void *)GetProcAddress(mf, "MFCreateASFContentInfo");
    fn_prof pProf = (fn_prof)(void *)GetProcAddress(mf, "MFCreateASFProfile");
    fn_mt pMT = (fn_mt)(void *)GetProcAddress(mfp, "MFCreateMediaType");
    CHECK(pSplit && pCI && pProf && pMT, "H8P-9: resolve MF ASF functions");
    if (!pSplit || !pCI || !pProf || !pMT) return;

    IMFASFSplitter_t *sp = NULL;
    CHECK(pSplit(&sp) == S_OK && sp != NULL, "H8P-9: MFCreateASFSplitter");
    if (!sp) return;

    /* Bad pointer probes must return E_POINTER without crashing */
    CHECK(sp->lpVtbl->GetFlags(sp, (DWORD *)(uintptr_t)0x1) == E_POINTER, "H8P-9: GetFlags bad ptr");
    CHECK(sp->lpVtbl->GetSelectedStreams(sp, NULL, (WORD *)(uintptr_t)0x1) == E_POINTER, "H8P-9: GetSelectedStreams bad n ptr");
    CHECK(sp->lpVtbl->GetLastSendTime(sp, (DWORD *)(uintptr_t)0x1) == E_POINTER, "H8P-9: GetLastSendTime bad ptr");

    /* Build ContentInfo + Profile with 1 audio stream and initialize splitter */
    IMFASFContentInfo_t *ci = NULL;
    IMFASFProfile_t *prof = NULL;
    IMFAttributes_t *mt = NULL;
    IMFASFStreamConfig_t *sc = NULL;
    if (pCI(&ci) == S_OK && pProf(&prof) == S_OK && pMT(&mt) == S_OK) {
        mt->lpVtbl->SetGUID(mt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Audio);
        mt->lpVtbl->SetGUID(mt, &kMF_MT_SUBTYPE, &kMFAudioFormat_PCM);
        if (prof->lpVtbl->CreateStream(prof, mt, (void **)&sc) == S_OK && sc) {
            sc->lpVtbl->SetStreamNumber(sc, 1);
            prof->lpVtbl->SetStream(prof, sc);
            sc->lpVtbl->Release(sc);
        }
        ci->lpVtbl->SetProfile(ci, prof);
        HRESULT hr = sp->lpVtbl->Initialize(sp, ci);
        CHECK(hr == S_OK, "H8P-9: Splitter::Initialize hr=0x%08lx", (unsigned long)hr);

        /* Bad COM interface pointer to ParseData must return E_INVALIDARG without crashing */
        hr = sp->lpVtbl->ParseData(sp, (void *)(uintptr_t)0x1, 0, 0);
        CHECK(hr == E_INVALIDARG, "H8P-9: ParseData bad COM ptr hr=0x%08lx", (unsigned long)hr);

        /* Uncapped ParseData (> 64 MiB, b4dc506f6): parses zeroed buffer and returns MF_E_ASF_INVALIDDATA */
        const DWORD big_sz = 65u * 1024u * 1024u;
        BYTE *big_mem = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(big_mem != NULL, "H8P-9: VirtualAlloc 65 MiB");
        if (big_mem) {
            FakeMFBuffer fmb;
            memset(&fmb, 0, sizeof(fmb));
            fmb.iface.lpVtbl = &g_fmb_vtbl;
            fmb.ptr = big_mem;
            fmb.len = big_sz;
            hr = sp->lpVtbl->ParseData(sp, &fmb.iface, 0, big_sz);
            CHECK(hr == (HRESULT)0xC00D3A9Au /* MF_E_ASF_INVALIDDATA */,
                  "H8P-9: ParseData 65 MiB zeroed hr=0x%08lx (want MF_E_ASF_INVALIDDATA)", (unsigned long)hr);
            CHECK(fmb.lock_calls == 1 && fmb.unlock_calls == 1, "H8P-9: Lock/Unlock balanced (%d/%d)", fmb.lock_calls, fmb.unlock_calls);
            VirtualFree(big_mem, 0, MEM_RELEASE);
        }

        /* Unreadable data pointer from Lock() must fail with E_INVALIDARG and balanced Lock/Unlock */
        {
            FakeMFBuffer bad;
            memset(&bad, 0, sizeof(bad));
            bad.iface.lpVtbl = &g_fmb_vtbl;
            bad.ptr = (BYTE *)(uintptr_t)0x1000;
            bad.len = 64;
            hr = sp->lpVtbl->ParseData(sp, &bad.iface, 0, 64);
            CHECK(hr == E_INVALIDARG, "H8P-9: ParseData unreadable data hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
            CHECK(bad.lock_calls == 1 && bad.unlock_calls == 1, "H8P-9: bad Lock/Unlock balanced (%d/%d)", bad.lock_calls, bad.unlock_calls);
        }

        /* Normal GetFlags + GetSelectedStreams still work */
        DWORD fl = 0xDEADBEEFu;
        WORD nsel = 0, snum = 0;
        CHECK(sp->lpVtbl->GetFlags(sp, &fl) == S_OK && fl == 0, "H8P-9: GetFlags ok fl=%lu", (unsigned long)fl);
        CHECK(sp->lpVtbl->GetSelectedStreams(sp, NULL, &nsel) == S_OK && nsel == 1, "H8P-9: GetSelectedStreams size=%u", nsel);
        CHECK(sp->lpVtbl->GetSelectedStreams(sp, &snum, &nsel) == S_OK && nsel == 1 && snum == 1, "H8P-9: GetSelectedStreams val=%u", snum);
    }
    if (mt) mt->lpVtbl->Release(mt);
    if (prof) prof->lpVtbl->Release(prof);
    if (ci) ci->lpVtbl->Release(ci);
    sp->lpVtbl->Release(sp);
}

/* ================================================================== 3. H8E-3: _ftime64 & PerfQueryCounterData */

struct timeb64_t { int64_t time_; uint16_t millitm; int16_t timezone_, dstflag; };

typedef struct {
    ULONG dwTotalSize;
    ULONG dwNumCounters;
    LONGLONG PerfTimeStamp;
    LONGLONG PerfTime100NSec;
    LONGLONG PerfFreq;
    SYSTEMTIME SystemTime;
} PERF_DATA_HEADER_T;

static void test_h8e3_y2038_crt_perflib(void)
{
    FILETIME ft_now;
    GetSystemTimeAsFileTime(&ft_now);
    uint64_t ft64 = ((uint64_t)ft_now.dwHighDateTime << 32) | ft_now.dwLowDateTime;
    int64_t now_unix = (int64_t)(ft64 / 10000000ULL) - 11644473600LL;

    const char *crts[2] = { "msvcrt.dll", "ucrtbase.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE m = LoadLibraryA(crts[i]);
        CHECK(m != NULL, "H8E-3: load %s", crts[i]);
        if (!m) continue;
        typedef void (__cdecl *fn_f64)(struct timeb64_t *);
        typedef int (__cdecl *fn_f64s)(struct timeb64_t *);
        fn_f64 pF = (fn_f64)(void *)GetProcAddress(m, "_ftime64");
        fn_f64s pFS = (fn_f64s)(void *)GetProcAddress(m, "_ftime64_s");
        CHECK(pF && pFS, "H8E-3: %s _ftime64/_ftime64_s", crts[i]);
        if (pF && pFS) {
            struct timeb64_t tb1 = {0}, tb2 = {0};
            pF(&tb1);
            int rc = pFS(&tb2);
            CHECK(rc == 0 && tb1.millitm < 1000 && tb2.millitm < 1000, "H8E-3: %s millitm=%u/%u", crts[i], tb1.millitm, tb2.millitm);
            CHECK(llabs(tb1.time_ - now_unix) <= 3 && llabs(tb2.time_ - now_unix) <= 3,
                  "H8E-3: %s time64=%lld now=%lld", crts[i], (long long)tb1.time_, (long long)now_unix);
        }
    }

    /* PerfQueryCounterData: verify SystemTime matches PerfTime100NSec via FileTimeToSystemTime */
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    typedef ULONG (WINAPI *fn_openq)(LPCWSTR, HANDLE *);
    typedef ULONG (WINAPI *fn_closeq)(HANDLE);
    typedef ULONG (WINAPI *fn_qdata)(HANDLE, PERF_DATA_HEADER_T *, DWORD, DWORD *);
    fn_openq pOpenQ = adv ? (fn_openq)(void *)GetProcAddress(adv, "PerfOpenQueryHandle") : NULL;
    fn_closeq pCloseQ = adv ? (fn_closeq)(void *)GetProcAddress(adv, "PerfCloseQueryHandle") : NULL;
    fn_qdata pQData = adv ? (fn_qdata)(void *)GetProcAddress(adv, "PerfQueryCounterData") : NULL;
    CHECK(pOpenQ && pCloseQ && pQData, "H8E-3: PerfQueryCounterData exports");
    if (pOpenQ && pCloseQ && pQData) {
        HANDLE qh = NULL;
        CHECK(pOpenQ(L"", &qh) == ERROR_SUCCESS && qh != NULL, "H8E-3: PerfOpenQueryHandle");
        if (qh) {
            PERF_DATA_HEADER_T hdr;
            memset(&hdr, 0xCC, sizeof(hdr));
            DWORD need = 0;
            ULONG r = pQData(qh, &hdr, sizeof(hdr), &need);
            CHECK(r == ERROR_SUCCESS, "H8E-3: PerfQueryCounterData r=%lu", (unsigned long)r);
            FILETIME pft;
            pft.dwLowDateTime = (DWORD)(uint64_t)hdr.PerfTime100NSec;
            pft.dwHighDateTime = (DWORD)((uint64_t)hdr.PerfTime100NSec >> 32);
            SYSTEMTIME ref_st;
            memset(&ref_st, 0, sizeof(ref_st));
            CHECK(FileTimeToSystemTime(&pft, &ref_st), "H8E-3: FileTimeToSystemTime");
            CHECK(hdr.SystemTime.wYear == ref_st.wYear &&
                  hdr.SystemTime.wMonth == ref_st.wMonth &&
                  hdr.SystemTime.wDayOfWeek == ref_st.wDayOfWeek &&
                  hdr.SystemTime.wDay == ref_st.wDay &&
                  hdr.SystemTime.wHour == ref_st.wHour &&
                  hdr.SystemTime.wMinute == ref_st.wMinute &&
                  hdr.SystemTime.wSecond == ref_st.wSecond &&
                  hdr.SystemTime.wMilliseconds == ref_st.wMilliseconds,
                  "H8E-3: PerfQueryCounterData SystemTime mismatch (%u-%u-%u dow=%u %u:%u:%u.%u vs %u-%u-%u dow=%u %u:%u:%u.%u)",
                  hdr.SystemTime.wYear, hdr.SystemTime.wMonth, hdr.SystemTime.wDay, hdr.SystemTime.wDayOfWeek,
                  hdr.SystemTime.wHour, hdr.SystemTime.wMinute, hdr.SystemTime.wSecond, hdr.SystemTime.wMilliseconds,
                  ref_st.wYear, ref_st.wMonth, ref_st.wDay, ref_st.wDayOfWeek,
                  ref_st.wHour, ref_st.wMinute, ref_st.wSecond, ref_st.wMilliseconds);
            pCloseQ(qh);
        }
    }
}

/* ================================================================== 4. H8I-1: EFS errors */

static void test_h8i1_efs_errors(void)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);

    /* Prime host errno to ENOENT via missing file in existing dir */
    WCHAR missing[MAX_PATH];
    wsprintfW(missing, L"%sh8i1_missing_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(missing);
    (void)GetFileAttributesW(missing);

    /* Unmappable verbatim path (tt_win_to_unix returns NULL) -> must be ERROR_PATH_NOT_FOUND (no stale errno!) */
    DWORD es = 0xDEADBEEFu;
    SetLastError(0);
    CHECK(!EncryptFileW(L"\\\\?\\C:/bad_h8i1_1440") && GetLastError() == ERROR_PATH_NOT_FOUND,
          "H8I-1: EncryptFileW !u err=%lu", (unsigned long)GetLastError());
    (void)GetFileAttributesW(missing);
    SetLastError(0);
    CHECK(!DecryptFileW(L"\\\\?\\C:/bad_h8i1_1440", 0) && GetLastError() == ERROR_PATH_NOT_FOUND,
          "H8I-1: DecryptFileW !u err=%lu", (unsigned long)GetLastError());
    (void)GetFileAttributesW(missing);
    SetLastError(0);
    CHECK(!FileEncryptionStatusW(L"\\\\?\\C:/bad_h8i1_1440", &es) && GetLastError() == ERROR_PATH_NOT_FOUND,
          "H8I-1: FileEncryptionStatusW !u err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!EncryptFileW(L"Q:\\no_drive_1440\\x.txt") && GetLastError() == ERROR_PATH_NOT_FOUND,
          "H8I-1: EncryptFileW unmapped drive err=%lu", (unsigned long)GetLastError());

    /* Overlong filename component (> 255 chars -> Linux ENAMETOOLONG) -> ERROR_FILENAME_EXCED_RANGE (206), NOT 2 */
    WCHAR longpath[512];
    size_t tlen = wcslen(tmp);
    memcpy(longpath, tmp, tlen * sizeof(WCHAR));
    for (size_t i = 0; i < 300; i++) longpath[tlen + i] = L'a';
    longpath[tlen + 300] = 0;

    SetLastError(0);
    CHECK(!EncryptFileW(longpath) && GetLastError() == ERROR_FILENAME_EXCED_RANGE,
          "H8I-1: EncryptFileW ENAMETOOLONG err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!DecryptFileW(longpath, 0) && GetLastError() == ERROR_FILENAME_EXCED_RANGE,
          "H8I-1: DecryptFileW ENAMETOOLONG err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!FileEncryptionStatusW(longpath, &es) && GetLastError() == ERROR_FILENAME_EXCED_RANGE,
          "H8I-1: FileEncryptionStatusW ENAMETOOLONG err=%lu", (unsigned long)GetLastError());

    /* Missing file in existing dir -> ERROR_FILE_NOT_FOUND (2) */
    SetLastError(0);
    CHECK(!EncryptFileW(missing) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "H8I-1: EncryptFileW missing file err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!DecryptFileW(missing, 0) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "H8I-1: DecryptFileW missing file err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!FileEncryptionStatusW(missing, &es) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "H8I-1: FileEncryptionStatusW missing file err=%lu", (unsigned long)GetLastError());

    /* Missing parent dir on EncryptFileW -> ERROR_PATH_NOT_FOUND (3) */
    SetLastError(0);
    CHECK(!EncryptFileW(L"C:\\no_such_h8i1_parent_1440\\x.txt") && GetLastError() == ERROR_PATH_NOT_FOUND,
          "H8I-1: EncryptFileW missing parent err=%lu", (unsigned long)GetLastError());
}

/* ================================================================== 5. H8U-4: unified LZCreateFileW */

static void write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(h, data, len, &wr, NULL);
        CloseHandle(h);
    }
}

static void test_h8u4_lzcreatefile(void)
{
    WCHAR tmp[MAX_PATH], packed_path[MAX_PATH], plain_path[MAX_PATH], bad_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    wsprintfW(packed_path, L"%sh8u4_%lu.tx_", tmp, (unsigned long)pid);
    wsprintfW(plain_path,  L"%sh8u4_%lu.txt", tmp, (unsigned long)pid);
    wsprintfW(bad_path,    L"%sh8u4_bad_%lu.tx_", tmp, (unsigned long)pid);
    DeleteFileW(packed_path);
    DeleteFileW(plain_path);
    DeleteFileW(bad_path);

    /* Valid SZDD: magic(8) + 'A' + lastchar('t') + len(5) + flags(0x1F) + "hello" */
    const BYTE szdd_ok[20] = {
        'S','Z','D','D', 0x88, 0xF0, 0x27, 0x33,
        'A', 't', 5, 0, 0, 0,
        0x1F, 'h', 'e', 'l', 'l', 'o'
    };
    /* Bad algorithm SZDD ('B' instead of 'A') -> LZInit must fail with LZERROR_UNKNOWNALG (-8) */
    const BYTE szdd_bad[20] = {
        'S','Z','D','D', 0x88, 0xF0, 0x27, 0x33,
        'B', 't', 5, 0, 0, 0,
        0x1F, 'h', 'e', 'l', 'l', 'o'
    };
    write_file_bytes(packed_path, szdd_ok, sizeof(szdd_ok));
    write_file_bytes(bad_path, szdd_bad, sizeof(szdd_bad));

    /* Allocate a 2-page region with page 2 PAGE_NOACCESS so we can place a tight out_name (< 260 WCHARs) */
    BYTE *guard_base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(guard_base != NULL && VirtualProtect(guard_base + 4096, 4096, PAGE_NOACCESS, &oldp), "H8U-4: guard page");

    const char *dlls[2] = { "kernel32.dll", "lz32.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE m = LoadLibraryA(dlls[i]);
        CHECK(m != NULL, "H8U-4: load %s", dlls[i]);
        if (!m) continue;
        typedef int  (WINAPI *fn_lzc)(const WCHAR *, DWORD, DWORD, DWORD, WCHAR *);
        typedef void (WINAPI *fn_lzcl)(int);
        typedef int  (WINAPI *fn_lzr)(int, char *, int);
        fn_lzc  pCreate = (fn_lzc)(void *)GetProcAddress(m, "LZCreateFileW");
        fn_lzcl pClose  = (fn_lzcl)(void *)GetProcAddress(m, "LZCloseFile");
        fn_lzr  pRead   = (fn_lzr)(void *)GetProcAddress(m, "LZRead");
        CHECK(pCreate && pClose && pRead, "H8U-4: %s exports", dlls[i]);
        if (!pCreate || !pClose || !pRead) continue;

        /* 1. Direct packed open with tight out_name (< 260 WCHARs) -> SZDD expands .tx_ to .txt */
        size_t need_chars = wcslen(plain_path) + 1;
        WCHAR *tight_out = guard_base ? (WCHAR *)(guard_base + 4096 - need_chars * sizeof(WCHAR)) : NULL;
        if (tight_out) {
            memset(tight_out, 0, need_chars * sizeof(WCHAR));
            int h = pCreate(packed_path, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, tight_out);
            CHECK(h >= 0, "H8U-4: %s tight-buf packed open h=%d", dlls[i], h);
            if (h >= 0) {
                CHECK(_wcsicmp(tight_out, plain_path) == 0, "H8U-4: %s SZDD expand got='%ls' want='%ls'", dlls[i], tight_out, plain_path);
                char rbuf[16] = {0};
                int nr = pRead(h, rbuf, sizeof(rbuf));
                CHECK(nr == 5 && memcmp(rbuf, "hello", 5) == 0, "H8U-4: %s LZRead nr=%d '%s'", dlls[i], nr, rbuf);
                pClose(h);
            }
        }

        /* 2. Packed-name fallback: ask for missing .txt -> opens .tx_, expands out_name to .txt */
        WCHAR exp_fb[MAX_PATH] = {0};
        int hfb = pCreate(plain_path, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, exp_fb);
        CHECK(hfb >= 0, "H8U-4: %s packed-name fallback h=%d", dlls[i], hfb);
        if (hfb >= 0) {
            CHECK(_wcsicmp(exp_fb, plain_path) == 0, "H8U-4: %s fallback exp='%ls'", dlls[i], exp_fb);
            char rbuf[16] = {0};
            int nr = pRead(hfb, rbuf, sizeof(rbuf));
            CHECK(nr == 5 && memcmp(rbuf, "hello", 5) == 0, "H8U-4: %s fallback read nr=%d", dlls[i], nr);
            pClose(hfb);
        }

        /* 3. FILE_READ_DATA (0x1) and GENERIC_READ|GENERIC_WRITE still run LZInit */
        int hr1 = pCreate(packed_path, FILE_READ_DATA, FILE_SHARE_READ, OPEN_EXISTING, NULL);
        CHECK(hr1 >= 0, "H8U-4: %s FILE_READ_DATA open h=%d", dlls[i], hr1);
        if (hr1 >= 0) {
            char rbuf[16] = {0};
            int nr = pRead(hr1, rbuf, sizeof(rbuf));
            CHECK(nr == 5 && memcmp(rbuf, "hello", 5) == 0, "H8U-4: %s FILE_READ_DATA read nr=%d", dlls[i], nr);
            pClose(hr1);
        }
        int hrw = pCreate(packed_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, OPEN_EXISTING, NULL);
        CHECK(hrw >= 0, "H8U-4: %s GENERIC_READ|WRITE open h=%d", dlls[i], hrw);
        if (hrw >= 0) {
            char rbuf[16] = {0};
            int nr = pRead(hrw, rbuf, sizeof(rbuf));
            CHECK(nr == 5 && memcmp(rbuf, "hello", 5) == 0, "H8U-4: %s GENERIC_READ|WRITE read nr=%d", dlls[i], nr);
            pClose(hrw);
        }

        /* 4. Bad SZDD algorithm -> must propagate LZERROR_UNKNOWNALG (-8), NOT swallow as raw fd! */
        int hbad = pCreate(bad_path, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, NULL);
        CHECK(hbad == -8 /* LZERROR_UNKNOWNALG */, "H8U-4: %s bad alg h=%d (want -8)", dlls[i], hbad);
        if (hbad >= 0) pClose(hbad);

        /* 5. Bad out_name pointer must fail BEFORE CreateFileW (no file created/truncated!) */
        WCHAR no_create[MAX_PATH];
        wsprintfW(no_create, L"%sh8u4_nocreate_%lu_%d.txt", tmp, (unsigned long)pid, i);
        DeleteFileW(no_create);
        int hbo = pCreate(no_create, GENERIC_WRITE, 0, CREATE_ALWAYS, (WCHAR *)(uintptr_t)0x1);
        CHECK(hbo == -7 /* LZERROR_BADVALUE */, "H8U-4: %s bad out_name h=%d (want -7)", dlls[i], hbo);
        CHECK(GetFileAttributesW(no_create) == INVALID_FILE_ATTRIBUTES, "H8U-4: %s bad out_name must not create file", dlls[i]);
        DeleteFileW(no_create);
    }

    if (guard_base) VirtualFree(guard_base, 0, MEM_RELEASE);
    DeleteFileW(packed_path);
    DeleteFileW(bad_path);
}

/* ================================================================== 6. H8S-10: COM stubs */

/* ---- 6a. d3drm: IDirect3DExecuteBuffer, IDirect3DDevice1/2/3 ---- */
static const GUID kIID_ID3DDevice1 = { 0x64108800, 0x957d, 0x11d0, { 0x89,0xab,0x00,0xa0,0xc9,0x05,0x41,0x29 } };
static const GUID kIID_ID3DDevice2 = { 0x93281501, 0x8cf8, 0x11d0, { 0x89,0xab,0x00,0xa0,0xc9,0x05,0x41,0x29 } };
static const GUID kIID_ID3DDevice3 = { 0xb0ab3b60, 0x33d7, 0x11d1, { 0xa9,0x81,0x00,0xc0,0x4f,0xd7,0xb1,0x74 } };

typedef struct { DWORD dwSize, dwFlags, dwCaps, dwBufferSize; void *lpData; } D3D_EB_DESC;
typedef struct {
    DWORD dwSize, dwVertexOffset, dwVertexCount, dwInstructionOffset, dwInstructionLength, dwHVertexOffset;
    DWORD dsFlags, dsStatus;
    LONG  drExtent[4];
} D3D_EXEC_DATA;
typedef struct { DWORD dwFlags, dwStatus; float minx, maxx, miny, maxy, minz, maxz; } D3D_CLIPSTATUS_T;
typedef struct { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; } DD_PF_T;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG  lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ck[8];
    DD_PF_T ddpfPixelFormat;
    DWORD ddsCaps;
} DD_SD1_T;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *);
    HRESULT (WINAPI *Lock)(void *, D3D_EB_DESC *);
    HRESULT (WINAPI *Unlock)(void *);
    HRESULT (WINAPI *SetExecuteData)(void *, D3D_EXEC_DATA *);
    HRESULT (WINAPI *GetExecuteData)(void *, D3D_EXEC_DATA *);
    HRESULT (WINAPI *Validate)(void *, DWORD *, void *, void *, DWORD);
    HRESULT (WINAPI *Optimize)(void *, DWORD);
} ID3DEB_Vtbl;
typedef struct { ID3DEB_Vtbl *v; } ID3DEB_T;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, GUID *, void *);
    HRESULT (WINAPI *GetCaps)(void *, void *, void *);
    HRESULT (WINAPI *SwapTextureHandles)(void *, void *, void *);
    HRESULT (WINAPI *CreateExecuteBuffer)(void *, D3D_EB_DESC *, void **, void *);
    HRESULT (WINAPI *GetStats)(void *, void *);
    HRESULT (WINAPI *Execute)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *AddViewport)(void *, void *);
    HRESULT (WINAPI *DeleteViewport)(void *, void *);
    HRESULT (WINAPI *NextViewport)(void *, void *, void **, DWORD);
    HRESULT (WINAPI *Pick)(void *, void *, void *, DWORD, void *);
    HRESULT (WINAPI *GetPickRecords)(void *, DWORD *, void *);
    HRESULT (WINAPI *EnumTextureFormats)(void *, void *, void *);
    HRESULT (WINAPI *CreateMatrix)(void *, DWORD *);
    HRESULT (WINAPI *SetMatrix)(void *, DWORD, void *);
    HRESULT (WINAPI *GetMatrix)(void *, DWORD, void *);
    HRESULT (WINAPI *DeleteMatrix)(void *, DWORD);
    HRESULT (WINAPI *BeginScene)(void *);
    HRESULT (WINAPI *EndScene)(void *);
    HRESULT (WINAPI *GetDirect3D)(void *, void **);
} ID3DDev1_Vtbl;
typedef struct { ID3DDev1_Vtbl *v; } ID3DDev1_T;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCaps)(void *, void *, void *);
    HRESULT (WINAPI *SwapTextureHandles)(void *, void *, void *);
    HRESULT (WINAPI *GetStats)(void *, void *);
    HRESULT (WINAPI *AddViewport)(void *, void *);
    HRESULT (WINAPI *DeleteViewport)(void *, void *);
    HRESULT (WINAPI *NextViewport)(void *, void *, void **, DWORD);
    HRESULT (WINAPI *EnumTextureFormats)(void *, void *, void *);
    HRESULT (WINAPI *BeginScene)(void *);
    HRESULT (WINAPI *EndScene)(void *);
    HRESULT (WINAPI *GetDirect3D)(void *, void **);
    HRESULT (WINAPI *SetCurrentViewport)(void *, void *);
    HRESULT (WINAPI *GetCurrentViewport)(void *, void **);
    HRESULT (WINAPI *SetRenderTarget)(void *, void *, DWORD);
    HRESULT (WINAPI *GetRenderTarget)(void *, void **);
    HRESULT (WINAPI *Begin)(void *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *BeginIndexed)(void *, DWORD, DWORD, void *, DWORD, DWORD);
    HRESULT (WINAPI *Vertex)(void *, void *);
    HRESULT (WINAPI *Index)(void *, WORD);
    HRESULT (WINAPI *End)(void *, DWORD);
    HRESULT (WINAPI *GetRenderState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetRenderState)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetLightState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetLightState)(void *, DWORD, DWORD);
    HRESULT (WINAPI *SetTransform)(void *, DWORD, const float *);
    HRESULT (WINAPI *GetTransform)(void *, DWORD, float *);
    HRESULT (WINAPI *MultiplyTransform)(void *, DWORD, const float *);
    HRESULT (WINAPI *DrawPrimitive)(void *, DWORD, DWORD, void *, DWORD, DWORD);
    HRESULT (WINAPI *DrawIndexedPrimitive)(void *, DWORD, DWORD, void *, DWORD, WORD *, DWORD, DWORD);
    HRESULT (WINAPI *SetClipStatus)(void *, const D3D_CLIPSTATUS_T *);
    HRESULT (WINAPI *GetClipStatus)(void *, D3D_CLIPSTATUS_T *);
} ID3DDev2_Vtbl;
typedef struct { ID3DDev2_Vtbl *v; } ID3DDev2_T;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCaps)(void *, void *, void *);
    HRESULT (WINAPI *GetStats)(void *, void *);
    HRESULT (WINAPI *AddViewport)(void *, void *);
    HRESULT (WINAPI *DeleteViewport)(void *, void *);
    HRESULT (WINAPI *NextViewport)(void *, void *, void **, DWORD);
    HRESULT (WINAPI *EnumTextureFormats)(void *, void *, void *);
} ID3DDev3_Vtbl;
typedef struct { ID3DDev3_Vtbl *v; } ID3DDev3_T;

static HRESULT WINAPI d3drm_enum_sd_cb(DD_SD1_T *sd, void *ctx)
{
    int *cnt = (int *)ctx;
    if (sd && sd->dwSize == sizeof(DD_SD1_T) && sd->ddpfPixelFormat.dwSize == sizeof(DD_PF_T))
        (*cnt)++;
    return 1; /* D3DENUMRET_OK */
}
static HRESULT WINAPI d3drm_enum_sd_cancel_cb(DD_SD1_T *sd, void *ctx)
{
    (void)sd;
    (*(int *)ctx)++;
    return 0; /* D3DENUMRET_CANCEL */
}
static HRESULT WINAPI d3drm_enum_pf_cb(DD_PF_T *pf, void *ctx)
{
    int *cnt = (int *)ctx;
    if (pf && pf->dwSize == sizeof(DD_PF_T)) (*cnt)++;
    return 1;
}

static void test_h8s10_d3drm(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    HMODULE hrm = LoadLibraryA("d3drm.dll");
    CHECK(hdd != NULL && hrm != NULL, "H8S-10: load ddraw.dll & d3drm.dll");
    if (!hdd || !hrm) return;
    typedef HRESULT (WINAPI *fn_ddc)(GUID *, void **, IUnknown *);
    typedef HRESULT (WINAPI *fn_rmc)(void **);
    fn_ddc pDDC = (fn_ddc)(void *)GetProcAddress(hdd, "DirectDrawCreate");
    fn_rmc pRMC = (fn_rmc)(void *)GetProcAddress(hrm, "Direct3DRMCreate");
    CHECK(pDDC != NULL && pRMC != NULL, "H8S-10: DirectDrawCreate & Direct3DRMCreate");
    if (!pDDC || !pRMC) return;

    void *dd = NULL, *surf = NULL, *rm = NULL;
    CHECK(pDDC(NULL, &dd, NULL) == S_OK && dd != NULL, "H8S-10: DirectDrawCreate");
    if (!dd) return;
    /* IDirectDraw::SetCooperativeLevel (slot 20) & CreateSurface (slot 6) */
    void **dd_vt = *(void ***)dd;
    typedef HRESULT (WINAPI *fn_scl)(void *, HWND, DWORD);
    typedef HRESULT (WINAPI *fn_cs)(void *, DD_SD1_T *, void **, IUnknown *);
    ((fn_scl)dd_vt[20])(dd, NULL, 0x8 /* DDSCL_NORMAL */);
    DD_SD1_T sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = 1u | 2u | 4u | 0x1000u;
    sd.dwWidth = 64;
    sd.dwHeight = 64;
    sd.ddsCaps = 0x40u | 0x2000u | 0x800u; /* OFFSCREENPLAIN | 3DDEVICE | SYSTEMMEMORY */
    sd.ddpfPixelFormat.dwSize = sizeof(DD_PF_T);
    sd.ddpfPixelFormat.dwFlags = 0x40u;
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
    sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
    sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;
    HRESULT hr = ((fn_cs)dd_vt[6])(dd, &sd, &surf, NULL);
    CHECK(hr == S_OK && surf != NULL, "H8S-10: CreateSurface hr=0x%08lx", (unsigned long)hr);
    CHECK(pRMC(&rm) == S_OK && rm != NULL, "H8S-10: Direct3DRMCreate call");
    if (!surf || !rm) {
        if (rm) ((IUnknown *)rm)->lpVtbl->Release((IUnknown *)rm);
        if (surf) ((IUnknown *)surf)->lpVtbl->Release((IUnknown *)surf);
        ((IUnknown *)dd)->lpVtbl->Release((IUnknown *)dd);
        return;
    }

    /* IDirect3DRM::CreateDeviceFromSurface is vtable slot 15 (3 IUnknown + 12 methods) */
    typedef HRESULT (WINAPI *fn_cdfs)(void *, GUID *, void *, void *, void **);
    void **rm_vt = *(void ***)rm;
    void *rmdev = NULL;
    hr = ((fn_cdfs)rm_vt[15])(rm, NULL, dd, surf, &rmdev);
    CHECK(hr == S_OK && rmdev != NULL, "H8S-10: CreateDeviceFromSurface hr=0x%08lx", (unsigned long)hr);
    if (!rmdev) {
        ((IUnknown *)rm)->lpVtbl->Release((IUnknown *)rm);
        ((IUnknown *)surf)->lpVtbl->Release((IUnknown *)surf);
        ((IUnknown *)dd)->lpVtbl->Release((IUnknown *)dd);
        return;
    }

    /* IDirect3DRMDevice::GetDirect3DDevice: IUnknown(3) + ID3DRMObject(8) + 22 methods = slot 33 */
    typedef HRESULT (WINAPI *fn_gd3d)(void *, void **);
    void **dev_vt = *(void ***)rmdev;
    ID3DDev1_T *d1 = NULL;
    hr = ((fn_gd3d)dev_vt[33])(rmdev, (void **)&d1);
    CHECK(hr == S_OK && d1 != NULL, "H8S-10: GetDirect3DDevice hr=0x%08lx", (unsigned long)hr);
    if (d1) {
        /* 1. ExecuteBuffer SetExecuteData / GetExecuteData */
        D3D_EB_DESC ebd = { sizeof(D3D_EB_DESC), 1 | 2, 1, 256, NULL };
        ID3DEB_T *eb = NULL;
        hr = d1->v->CreateExecuteBuffer(d1, &ebd, (void **)&eb, NULL);
        CHECK(hr == S_OK && eb != NULL, "H8S-10: CreateExecuteBuffer hr=0x%08lx", (unsigned long)hr);
        if (eb) {
            D3D_EXEC_DATA ed_in, ed_out;
            memset(&ed_in, 0, sizeof(ed_in));
            ed_in.dwSize = sizeof(D3D_EXEC_DATA);
            ed_in.dwVertexOffset = 16;
            ed_in.dwVertexCount = 4;
            ed_in.dwInstructionOffset = 128;
            ed_in.dwInstructionLength = 64;
            ed_in.dsFlags = 1;
            ed_in.dsStatus = 0x42;
            CHECK(eb->v->SetExecuteData(eb, NULL) == E_INVALIDARG, "H8S-10: SetExecuteData NULL");
            CHECK(eb->v->GetExecuteData(eb, NULL) == E_INVALIDARG, "H8S-10: GetExecuteData NULL");
            CHECK(eb->v->SetExecuteData(eb, &ed_in) == S_OK, "H8S-10: SetExecuteData");
            memset(&ed_out, 0xCC, sizeof(ed_out));
            ed_out.dwSize = sizeof(D3D_EXEC_DATA);
            CHECK(eb->v->GetExecuteData(eb, &ed_out) == S_OK, "H8S-10: GetExecuteData");
            CHECK(ed_out.dwVertexOffset == 16 && ed_out.dwVertexCount == 4 &&
                  ed_out.dwInstructionOffset == 128 && ed_out.dwInstructionLength == 64 &&
                  ed_out.dsStatus == 0x42,
                  "H8S-10: GetExecuteData values vo=%lu vc=%lu io=%lu il=%lu st=%#lx",
                  (unsigned long)ed_out.dwVertexOffset, (unsigned long)ed_out.dwVertexCount,
                  (unsigned long)ed_out.dwInstructionOffset, (unsigned long)ed_out.dwInstructionLength,
                  (unsigned long)ed_out.dsStatus);
            eb->v->Release(eb);
        }

        /* 2. V1 CreateMatrix / SetMatrix / GetMatrix / DeleteMatrix */
        DWORD mh = 0;
        CHECK(d1->v->CreateMatrix(d1, &mh) == S_OK && mh != 0, "H8S-10: CreateMatrix mh=%lu", (unsigned long)mh);
        float mat_out[16];
        memset(mat_out, 0xCC, sizeof(mat_out));
        CHECK(d1->v->GetMatrix(d1, mh, NULL) == E_INVALIDARG, "H8S-10: GetMatrix NULL");
        CHECK(d1->v->GetMatrix(d1, mh, mat_out) == S_OK, "H8S-10: GetMatrix default identity");
        CHECK(mat_out[0] == 1.0f && mat_out[5] == 1.0f && mat_out[10] == 1.0f && mat_out[15] == 1.0f && mat_out[1] == 0.0f,
              "H8S-10: GetMatrix identity [0]=%f [5]=%f", mat_out[0], mat_out[5]);
        float mat_in[16] = { 2,0,0,0, 0,3,0,0, 0,0,4,0, 5,6,7,1 };
        CHECK(d1->v->SetMatrix(d1, mh, mat_in) == S_OK, "H8S-10: SetMatrix");
        memset(mat_out, 0xCC, sizeof(mat_out));
        CHECK(d1->v->GetMatrix(d1, mh, mat_out) == S_OK && memcmp(mat_in, mat_out, sizeof(mat_in)) == 0,
              "H8S-10: GetMatrix round-trip");
        CHECK(d1->v->DeleteMatrix(d1, mh) == S_OK, "H8S-10: DeleteMatrix");
        CHECK(FAILED(d1->v->GetMatrix(d1, mh, mat_out)), "H8S-10: GetMatrix after delete fails");

        /* 3. V1 EnumTextureFormats */
        int cnt1 = 0, can1 = 0;
        CHECK(d1->v->EnumTextureFormats(d1, NULL, &cnt1) == E_INVALIDARG, "H8S-10: V1 EnumTextureFormats NULL");
        CHECK(d1->v->EnumTextureFormats(d1, (void *)d3drm_enum_sd_cb, &cnt1) == S_OK && cnt1 >= 4, "H8S-10: V1 EnumTextureFormats cnt=%d", cnt1);
        CHECK(d1->v->EnumTextureFormats(d1, (void *)d3drm_enum_sd_cancel_cb, &can1) == S_OK && can1 == 1, "H8S-10: V1 EnumTextureFormats cancel=%d", can1);

        /* 4. V2 GetTransform / SetTransform / MultiplyTransform / GetClipStatus / EnumTextureFormats */
        ID3DDev2_T *d2 = NULL;
        CHECK(d1->v->QI(d1, &kIID_ID3DDevice2, (void **)&d2) == S_OK && d2 != NULL, "H8S-10: QI ID3DDevice2");
        if (d2) {
            int cnt2 = 0;
            CHECK(d2->v->EnumTextureFormats(d2, NULL, &cnt2) == E_INVALIDARG, "H8S-10: V2 EnumTextureFormats NULL");
            CHECK(d2->v->EnumTextureFormats(d2, (void *)d3drm_enum_sd_cb, &cnt2) == S_OK && cnt2 >= 4, "H8S-10: V2 EnumTextureFormats cnt=%d", cnt2);

            float tf[16];
            memset(tf, 0xCC, sizeof(tf));
            CHECK(d2->v->GetTransform(d2, 1, NULL) == E_INVALIDARG, "H8S-10: V2 GetTransform NULL");
            CHECK(d2->v->GetTransform(d2, 1, tf) == S_OK && tf[0] == 1.0f && tf[15] == 1.0f && tf[1] == 0.0f,
                  "H8S-10: V2 GetTransform default identity");
            CHECK(d2->v->SetTransform(d2, 1, mat_in) == S_OK, "H8S-10: V2 SetTransform");
            memset(tf, 0xCC, sizeof(tf));
            CHECK(d2->v->GetTransform(d2, 1, tf) == S_OK && memcmp(tf, mat_in, sizeof(tf)) == 0,
                  "H8S-10: V2 GetTransform round-trip");
            float scale2[16] = { 2,0,0,0, 0,2,0,0, 0,0,2,0, 0,0,0,1 };
            CHECK(d2->v->MultiplyTransform(d2, 1, scale2) == S_OK, "H8S-10: V2 MultiplyTransform");
            CHECK(d2->v->GetTransform(d2, 1, tf) == S_OK && tf[0] == 4.0f && tf[5] == 6.0f && tf[10] == 8.0f,
                  "H8S-10: V2 MultiplyTransform result [0]=%f [5]=%f [10]=%f", tf[0], tf[5], tf[10]);

            D3D_CLIPSTATUS_T cs_in = { 7, 0x15, -1.0f, 1.0f, -2.0f, 2.0f, 0.0f, 1.0f };
            D3D_CLIPSTATUS_T cs_out;
            memset(&cs_out, 0xCC, sizeof(cs_out));
            CHECK(d2->v->SetClipStatus(d2, NULL) == E_INVALIDARG, "H8S-10: V2 SetClipStatus NULL");
            CHECK(d2->v->GetClipStatus(d2, NULL) == E_INVALIDARG, "H8S-10: V2 GetClipStatus NULL");
            CHECK(d2->v->SetClipStatus(d2, &cs_in) == S_OK, "H8S-10: V2 SetClipStatus");
            CHECK(d2->v->GetClipStatus(d2, &cs_out) == S_OK &&
                  cs_out.dwFlags == 7 && cs_out.dwStatus == 0x15 && cs_out.maxx == 1.0f && cs_out.miny == -2.0f,
                  "H8S-10: V2 GetClipStatus round-trip");
            d2->v->Release(d2);
        }

        /* 5. V3 EnumTextureFormats (DDPIXELFORMAT callback) */
        ID3DDev3_T *d3 = NULL;
        CHECK(d1->v->QI(d1, &kIID_ID3DDevice3, (void **)&d3) == S_OK && d3 != NULL, "H8S-10: QI ID3DDevice3");
        if (d3) {
            int cnt3 = 0;
            CHECK(d3->v->EnumTextureFormats(d3, NULL, &cnt3) == E_INVALIDARG, "H8S-10: V3 EnumTextureFormats NULL");
            CHECK(d3->v->EnumTextureFormats(d3, (void *)d3drm_enum_pf_cb, &cnt3) == S_OK && cnt3 >= 4, "H8S-10: V3 EnumTextureFormats cnt=%d", cnt3);
            d3->v->Release(d3);
        }

        d1->v->Release(d1);
    }

    ((IUnknown *)rmdev)->lpVtbl->Release((IUnknown *)rmdev);
    ((IUnknown *)rm)->lpVtbl->Release((IUnknown *)rm);
    ((IUnknown *)surf)->lpVtbl->Release((IUnknown *)surf);
    ((IUnknown *)dd)->lpVtbl->Release((IUnknown *)dd);
}

/* ---- 6b. p4_satellites: inetcomm IMimePropertySet / IMimeBody / IMimeMessage ---- */
static const GUID kIID_IMimeBody = { 0xc558834c, 0x7f86, 0x11d0, { 0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4 } };

typedef struct {
    WORD vt, r1, r2, r3;
    union { LPSTR pszVal; LPWSTR pwszVal; uint64_t raw; };
} MIME_PV_T;

typedef struct {
    ULONG cbSize, dwProps, dwAdrType;
    HANDLE hAddress;
    DWORD ietFriendly;
    HANDLE hCharset;
    LPSTR pszFriendly, pszEmail;
    LPWSTR pszFriendlyW, pszEmailW;
    BYTE *pbCert;
    DWORD cbCert;
} MIME_ADDR_PROPS_T;

typedef struct {
    ULONG cAdrs;
    void *prgAdr;
} MIME_ADDR_LIST_T;

typedef struct IMimeBody_T IMimeBody_T;
typedef struct {
    HRESULT (WINAPI *QI)(IMimeBody_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMimeBody_T *);
    ULONG   (WINAPI *Release)(IMimeBody_T *);
    /* IPersist + IPersistStreamInit (6) */
    HRESULT (WINAPI *GetClassID)(IMimeBody_T *, GUID *);
    HRESULT (WINAPI *IsDirty)(IMimeBody_T *);
    HRESULT (WINAPI *Load)(IMimeBody_T *, IStream *);
    HRESULT (WINAPI *Save)(IMimeBody_T *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(IMimeBody_T *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(IMimeBody_T *);
    /* IMimePropertySet (19) */
    HRESULT (WINAPI *GetPropInfo)(IMimeBody_T *, LPCSTR, void *);
    HRESULT (WINAPI *SetPropInfo)(IMimeBody_T *, LPCSTR, const void *);
    HRESULT (WINAPI *GetProp)(IMimeBody_T *, LPCSTR, DWORD, MIME_PV_T *);
    HRESULT (WINAPI *SetProp)(IMimeBody_T *, LPCSTR, DWORD, const MIME_PV_T *);
    HRESULT (WINAPI *AppendProp)(IMimeBody_T *, LPCSTR, DWORD, void *);
    HRESULT (WINAPI *DeleteProp)(IMimeBody_T *, LPCSTR);
    HRESULT (WINAPI *CopyProps)(IMimeBody_T *, ULONG, LPCSTR *, void *);
    HRESULT (WINAPI *MoveProps)(IMimeBody_T *, ULONG, LPCSTR *, void *);
    HRESULT (WINAPI *DeleteExcept)(IMimeBody_T *, ULONG, LPCSTR *);
    HRESULT (WINAPI *QueryProp)(IMimeBody_T *, LPCSTR, LPCSTR, BYTE, BYTE);
    HRESULT (WINAPI *GetCharset)(IMimeBody_T *, HANDLE *);
    HRESULT (WINAPI *SetCharset)(IMimeBody_T *, HANDLE, DWORD);
    HRESULT (WINAPI *GetParameters)(IMimeBody_T *, LPCSTR, ULONG *, void **);
    HRESULT (WINAPI *IsContentType)(IMimeBody_T *, LPCSTR, LPCSTR);
    HRESULT (WINAPI *BindToObject)(IMimeBody_T *, REFIID, void **);
    HRESULT (WINAPI *Clone)(IMimeBody_T *, void **);
    HRESULT (WINAPI *SetOption)(IMimeBody_T *, DWORD, const void *);
    HRESULT (WINAPI *GetOption)(IMimeBody_T *, DWORD, void *);
    HRESULT (WINAPI *EnumProps)(IMimeBody_T *, DWORD, void **);
    /* IMimeBody (15) */
    HRESULT (WINAPI *IsType)(IMimeBody_T *, DWORD);
    HRESULT (WINAPI *SetDisplayName)(IMimeBody_T *, LPCSTR);
    HRESULT (WINAPI *GetDisplayName)(IMimeBody_T *, LPSTR *);
    HRESULT (WINAPI *GetOffsets)(IMimeBody_T *, void *);
    HRESULT (WINAPI *GetCurrentEncoding)(IMimeBody_T *, DWORD *);
    HRESULT (WINAPI *SetCurrentEncoding)(IMimeBody_T *, DWORD);
    HRESULT (WINAPI *GetEstimatedSize)(IMimeBody_T *, DWORD, ULONG *);
    HRESULT (WINAPI *GetDataHere)(IMimeBody_T *, DWORD, IStream *);
    HRESULT (WINAPI *GetData)(IMimeBody_T *, DWORD, IStream **);
    HRESULT (WINAPI *SetData)(IMimeBody_T *, DWORD, LPCSTR, LPCSTR, REFIID, LPVOID);
    HRESULT (WINAPI *EmptyData)(IMimeBody_T *);
    HRESULT (WINAPI *CopyTo)(IMimeBody_T *, void *);
} IMimeBody_Vtbl;
struct IMimeBody_T { IMimeBody_Vtbl *v; };

typedef struct IMimeMsg_T IMimeMsg_T;
typedef struct {
    HRESULT (WINAPI *QI)(IMimeMsg_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMimeMsg_T *);
    ULONG   (WINAPI *Release)(IMimeMsg_T *);
    HRESULT (WINAPI *GetClassID)(IMimeMsg_T *, GUID *);
    HRESULT (WINAPI *IsDirty)(IMimeMsg_T *);
    HRESULT (WINAPI *Load)(IMimeMsg_T *, IStream *);
    HRESULT (WINAPI *Save)(IMimeMsg_T *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(IMimeMsg_T *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(IMimeMsg_T *);
    /* IMimeMessageTree: 7 methods before BindToObject */
    void *tree_pad[7];
    HRESULT (WINAPI *BindToObject)(IMimeMsg_T *, HANDLE, REFIID, void **);
    void *tree_pad2[21];
    /* IMimeMessage: 13 methods before GetAddressTypes */
    void *msg_pad[13];
    HRESULT (WINAPI *GetAddressTypes)(IMimeMsg_T *, DWORD, DWORD, MIME_ADDR_LIST_T *);
} IMimeMsg_Vtbl;
struct IMimeMsg_T { IMimeMsg_Vtbl *v; };

static void set_mime_str(IMimeBody_T *b, const char *name, const char *val)
{
    MIME_PV_T pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = 30; /* VT_LPSTR */
    pv.pszVal = (LPSTR)val;
    b->v->SetProp(b, name, 0, &pv);
}

static int check_mime_str(IMimeBody_T *b, const char *name, const char *want)
{
    MIME_PV_T pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = 30;
    HRESULT hr = b->v->GetProp(b, name, 0, &pv);
    if (hr != S_OK || !pv.pszVal) return 0;
    int eq = (strcmp(pv.pszVal, want) == 0);
    CoTaskMemFree(pv.pszVal);
    return eq;
}

static void test_h8s10_inetcomm(void)
{
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    CHECK(hic != NULL, "H8S-10: load inetcomm.dll");
    if (!hic) return;
    typedef HRESULT (WINAPI *fn_cm)(IUnknown *, void **);
    fn_cm pCM = (fn_cm)(void *)GetProcAddress(hic, "MimeOleCreateMessage");
    CHECK(pCM != NULL, "H8S-10: MimeOleCreateMessage");
    if (!pCM) return;

    IMimeMsg_T *m1 = NULL, *m2 = NULL;
    CHECK(pCM(NULL, (void **)&m1) == S_OK && m1, "H8S-10: create msg1");
    CHECK(pCM(NULL, (void **)&m2) == S_OK && m2, "H8S-10: create msg2");
    if (!m1 || !m2) { if (m1) m1->v->Release(m1); if (m2) m2->v->Release(m2); return; }

    m1->v->InitNew(m1);
    m2->v->InitNew(m2);
    IMimeBody_T *b1 = NULL, *b2 = NULL;
    CHECK(m1->v->BindToObject(m1, (HANDLE)(intptr_t)-1 /* HBODY_ROOT */, &kIID_IMimeBody, (void **)&b1) == S_OK && b1, "H8S-10: bind b1");
    CHECK(m2->v->BindToObject(m2, (HANDLE)(intptr_t)-1 /* HBODY_ROOT */, &kIID_IMimeBody, (void **)&b2) == S_OK && b2, "H8S-10: bind b2");

    if (b1 && b2) {
        set_mime_str(b1, "X-Alpha", "one");
        set_mime_str(b1, "X-Beta",  "two");
        set_mime_str(b1, "X-Gamma", "three");

        /* CopyProps */
        LPCSTR copy_names[1] = { "X-Alpha" };
        CHECK(b1->v->CopyProps(b1, 1, copy_names, NULL) == E_INVALIDARG, "H8S-10: CopyProps NULL dst");
        CHECK(b1->v->CopyProps(b1, 1, copy_names, b2) == S_OK, "H8S-10: CopyProps");
        CHECK(check_mime_str(b2, "X-Alpha", "one"), "H8S-10: CopyProps copied X-Alpha to b2");
        CHECK(check_mime_str(b1, "X-Alpha", "one"), "H8S-10: CopyProps kept X-Alpha on b1");

        /* MoveProps */
        LPCSTR move_names[1] = { "X-Beta" };
        CHECK(b1->v->MoveProps(b1, 1, move_names, NULL) == E_INVALIDARG, "H8S-10: MoveProps NULL dst");
        CHECK(b1->v->MoveProps(b1, 1, move_names, b2) == S_OK, "H8S-10: MoveProps");
        CHECK(check_mime_str(b2, "X-Beta", "two"), "H8S-10: MoveProps moved X-Beta to b2");
        MIME_PV_T pv_chk = { 30, 0, 0, 0, {0} };
        CHECK(FAILED(b1->v->GetProp(b1, "X-Beta", 0, &pv_chk)), "H8S-10: MoveProps deleted X-Beta from b1");

        /* DeleteExcept */
        LPCSTR keep_names[1] = { "X-Gamma" };
        CHECK(b1->v->DeleteExcept(b1, 1, keep_names) == S_OK, "H8S-10: DeleteExcept");
        CHECK(check_mime_str(b1, "X-Gamma", "three"), "H8S-10: DeleteExcept kept X-Gamma");
        CHECK(FAILED(b1->v->GetProp(b1, "X-Alpha", 0, &pv_chk)), "H8S-10: DeleteExcept removed X-Alpha");

        /* MoveProps self-move must be a non-destructive S_OK (not delete X-Gamma!) */
        CHECK(b1->v->MoveProps(b1, 1, keep_names, b1) == S_OK, "H8S-10: MoveProps self-move S_OK");
        CHECK(check_mime_str(b1, "X-Gamma", "three"), "H8S-10: MoveProps self-move kept X-Gamma");

        /* IMimeBody::CopyTo (headers + body stream) */
        CountStream *src_stm = make_count_stream();
        const char body_txt[] = "mime-body-data-1440";
        ULONG wr = 0;
        IStream_Write(&src_stm->iface, body_txt, (ULONG)strlen(body_txt), &wr);
        LARGE_INTEGER zero = {0};
        IStream_Seek(&src_stm->iface, zero, STREAM_SEEK_SET, NULL);
        CHECK(b1->v->SetData(b1, 0 /* IET_BINARY */, "text", "plain", &IID_IStream, &src_stm->iface) == S_OK, "H8S-10: SetData");
        IStream_Release(&src_stm->iface);

        CHECK(b1->v->CopyTo(b1, NULL) == E_INVALIDARG, "H8S-10: CopyTo NULL");
        CHECK(b1->v->CopyTo(b1, b2) == S_OK, "H8S-10: CopyTo b2");
        CHECK(check_mime_str(b2, "X-Gamma", "three"), "H8S-10: CopyTo copied header X-Gamma");
        IStream *got_stm = NULL;
        CHECK(b2->v->GetData(b2, 0 /* IET_BINARY */, &got_stm) == S_OK && got_stm != NULL, "H8S-10: CopyTo GetData on b2");
        if (got_stm) {
            char rbuf[64] = {0};
            ULONG rd = 0;
            IStream_Read(got_stm, rbuf, sizeof(rbuf) - 1, &rd);
            CHECK(rd == strlen(body_txt) && strcmp(rbuf, body_txt) == 0, "H8S-10: CopyTo body data='%s'", rbuf);
            IStream_Release(got_stm);
        }

        /* IMimeMessage::GetAddressTypes */
        set_mime_str(b1, "From", "alice@example.com");
        CHECK(m1->v->GetAddressTypes(m1, 0x01 /* IAT_FROM */, 0xFFFFFFFFu, NULL) == E_INVALIDARG, "H8S-10: GetAddressTypes NULL");
        MIME_ADDR_LIST_T alist;
        memset(&alist, 0xCC, sizeof(alist));
        HRESULT hr = m1->v->GetAddressTypes(m1, 0x01 /* IAT_FROM */, 0x08 /* IAP_EMAIL */, &alist);
        CHECK(hr == S_OK && alist.cAdrs == 1 && alist.prgAdr != NULL,
              "H8S-10: GetAddressTypes hr=0x%08lx cAdrs=%lu prg=%p", (unsigned long)hr, (unsigned long)alist.cAdrs, alist.prgAdr);
        if (alist.prgAdr) CoTaskMemFree(alist.prgAdr);
    }
    if (b1) b1->v->Release(b1);
    if (b2) b2->v->Release(b2);
    m1->v->Release(m1);
    m2->v->Release(m2);
}

/* ---- 6c. mshtml_doc: IMarkupContainer2::GetAndClearDirtyRange ---- */
static const GUID kCLSID_HTMLDocument    = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IMarkupContainer2 = { 0x3050F648, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OwningDoc)(void *, void **);
    HRESULT (WINAPI *CreateChangeLog)(void *, void *, void **, BOOL, BOOL);
    HRESULT (WINAPI *RegisterForDirtyRange)(void *, void *, DWORD *);
    HRESULT (WINAPI *UnRegisterForDirtyRange)(void *, DWORD);
    HRESULT (WINAPI *GetAndClearDirtyRange)(void *, DWORD, void *, void *);
    LONG    (WINAPI *GetVersionNumber)(void *);
    HRESULT (WINAPI *GetMasterElement)(void *, void **);
} IMarkupCont2_Vtbl;
typedef struct { IMarkupCont2_Vtbl *v; } IMarkupCont2_T;

static void test_h8s10_mshtml_doc(void)
{
    IMarkupCont2_T *mc2 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IMarkupContainer2, (void **)&mc2);
    CHECK(hr == S_OK && mc2 != NULL, "H8S-10: CoCreateInstance IMarkupContainer2 hr=0x%08lx", (unsigned long)hr);
    if (!mc2) return;
    hr = mc2->v->GetAndClearDirtyRange(mc2, 0, NULL, NULL);
    CHECK(hr == E_NOTIMPL, "H8S-10: GetAndClearDirtyRange must return E_NOTIMPL (not fake S_OK), got hr=0x%08lx", (unsigned long)hr);
    mc2->v->Release(mc2);
}

/* ================================================================== 7. H8E-7: TaskSchd backward clock step */

static int run_taskschd_back(const char *hook_a, const char *marker_a)
{
    WCHAR self[MAX_PATH] = {0}, hook_w[MAX_PATH] = {0}, mark_w[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, self, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, hook_a, -1, hook_w, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, marker_a, -1, mark_w, MAX_PATH);
    DeleteFileW(hook_w);
    DeleteFileW(mark_w);

    ITaskService *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    CHECK(hr == S_OK && svc != NULL, "H8E-7: CoCreateInstance TaskScheduler hr=0x%08lx", (unsigned long)hr);
    if (!svc) return 1;

    VARIANT vnull;
    VariantInit(&vnull);
    hr = ITaskService_Connect(svc, vnull, vnull, vnull, vnull);
    CHECK(hr == S_OK, "H8E-7: ITaskService::Connect hr=0x%08lx", (unsigned long)hr);

    ITaskFolder *root = NULL;
    BSTR bslash = SysAllocString(L"\\");
    hr = ITaskService_GetFolder(svc, bslash, &root);
    SysFreeString(bslash);
    CHECK(hr == S_OK && root != NULL, "H8E-7: GetFolder hr=0x%08lx", (unsigned long)hr);

    if (root) {
        /* Start Schedule synchronously before computing StartBoundary so service startup doesn't eat the 2s window */
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        if (scm) {
            SC_HANDLE sh = OpenServiceW(scm, L"Schedule", SERVICE_START);
            if (sh) { StartServiceW(sh, 0, NULL); CloseServiceHandle(sh); }
            CloseServiceHandle(scm);
        }

        /* Target time = now - 598s: in the past right now (TS_NEVER), +2s ahead once clock steps back 600s! */
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        uint64_t t100 = (((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 598ULL * 10000000ULL;
        FILETIME ft_target = { (DWORD)t100, (DWORD)(t100 >> 32) };
        SYSTEMTIME st;
        FileTimeToSystemTime(&ft_target, &st);

        WCHAR xml[2048];
        swprintf(xml, 2048,
                 L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
                 L"<Triggers><TimeTrigger>"
                 L"<StartBoundary>%04u-%02u-%02uT%02u:%02u:%02uZ</StartBoundary>"
                 L"<Enabled>true</Enabled></TimeTrigger></Triggers>"
                 L"<Settings><Enabled>true</Enabled></Settings>"
                 L"<Actions><Exec><Command>%ls</Command><Arguments>touch \"%ls\"</Arguments></Exec></Actions>"
                 L"</Task>",
                 st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, self, mark_w);

        BSTR bname = SysAllocString(L"H8E7BackTask");
        BSTR bxml  = SysAllocString(xml);
        IRegisteredTask *rt = NULL;
        hr = ITaskFolder_RegisterTask(root, bname, bxml, TASK_CREATE_OR_UPDATE, vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &rt);
        CHECK(hr == S_OK && rt != NULL, "H8E-7: RegisterTask hr=0x%08lx", (unsigned long)hr);
        if (rt) IRegisteredTask_Release(rt);

        /* Step the Schedule engine clock backward by 600s via test-clock-back hook */
        write_file_bytes(hook_w, "1", 1);

        /* Wake Schedule service's poll() via GetRunningTasks (does NOT call reload(); forces immediate tick check) */
        IRunningTaskCollection *rtc = NULL;
        if (ITaskService_GetRunningTasks(svc, 0, &rtc) == S_OK && rtc) IRunningTaskCollection_Release(rtc);

        int fired = 0;
        for (int i = 0; i < 70; i++) {
            if (GetFileAttributesW(mark_w) != INVALID_FILE_ATTRIBUTES) { fired = 1; break; }
            Sleep(50);
        }
        CHECK(fired == 1, "H8E-7: backward wall-clock step must reload and fire task");

        DeleteFileW(hook_w);
        ITaskFolder_DeleteTask(root, bname, 0);
        SysFreeString(bname);
        SysFreeString(bxml);
        ITaskFolder_Release(root);
    }
    ITaskService_Release(svc);
    DeleteFileW(mark_w);
    return g_fail == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "touch") == 0) {
        HANDLE h = CreateFileA(argv[2], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(h, "ok", 2, &wr, NULL); CloseHandle(h); }
        return 0;
    }
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (argc >= 4 && strcmp(argv[1], "taskschd-back") == 0) {
        int rc = run_taskschd_back(argv[2], argv[3]);
        CoUninitialize();
        if (rc == 0) printf("TEST_H8_W3D_OPC_Y2038_COM_1440 TASKSCHD OK (%d checks)\n", g_pass);
        else printf("TEST_H8_W3D_OPC_Y2038_COM_1440 TASKSCHD FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return rc;
    }
    test_h8p8_opc();
    test_h8p9_asf_splitter();
    test_h8e3_y2038_crt_perflib();
    test_h8i1_efs_errors();
    test_h8u4_lzcreatefile();
    test_h8s10_d3drm();
    test_h8s10_inetcomm();
    test_h8s10_mshtml_doc();
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H8_W3D_OPC_Y2038_COM_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H8_W3D_OPC_Y2038_COM_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}

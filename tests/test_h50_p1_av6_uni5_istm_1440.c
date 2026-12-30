/*
 * Regression test for:
 *  - src/util/istream_read.h:62,172 (liar_read over-reported *pcbRead clamping)
 *  - H50-UNI-05: crypto_cng_sym.inc (>64 simultaneous AEAD chains), credman.cpp (>64 KiB binary blob)
 *  - H50-ABI-04: usrmarshal.cpp IRecordInfo::GetFieldNames / GetField <2 GiB staging on i386
 *  - H50-AV-06 / H50-AV-07: dwrite_fallback (unwritable out ptr + AddMapping/AddMappings/CreateFontFallback),
 *    treeview (TVM_INSERTITEMW), nls (LCMapStringEx fullwidth/halfwidth)
 */
#define COBJMACROS
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); g_fails++; } \
} while (0)

/* ---- 1. IStream liar_read over-reported *pcbRead clamping ---- */
typedef struct LiarStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
    const BYTE *data;
    ULONG size;
    ULONG pos;
    int read_calls;
} LiarStream;

static HRESULT STDMETHODCALLTYPE ls_qi(IStream *s, REFIID riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = s;
    ((LiarStream *)s)->refs++;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE ls_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((LiarStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE ls_release(IStream *s) { return (ULONG)InterlockedDecrement(&((LiarStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ls_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    LiarStream *ls = (LiarStream *)s;
    ls->read_calls++;
    ULONG rem = ls->pos < ls->size ? ls->size - ls->pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take) memcpy(pv, ls->data + ls->pos, take);
    ls->pos += take;
    /* Deliberately over-report *pcbRead far past cb (liar_read) */
    if (pcbRead) *pcbRead = take ? take + 0x100000u : 0u;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE ls_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; (void)pcb; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ls_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    LiarStream *ls = (LiarStream *)s;
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (LONGLONG)ls->pos : (LONGLONG)ls->size;
    LONGLONG np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    ls->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = ls->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ls_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ls_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ls_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ls_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ls_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ls_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ls_stat(IStream *s, STATSTG *st, DWORD f)
{
    LiarStream *ls = (LiarStream *)s;
    (void)f;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = ls->size;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ls_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl g_liar_vtbl = {
    ls_qi, ls_addref, ls_release, ls_read, ls_write, ls_seek, ls_setsize,
    ls_copyto, ls_commit, ls_revert, ls_lock, ls_unlock, ls_stat, ls_clone
};

static void test_istream_liar_read(void)
{
    /* Minimal valid 1x1 32bpp BMP (58 bytes: 14 BFH + 40 BIH + 4 BGRA) */
    BYTE bmp[58];
    memset(bmp, 0, sizeof(bmp));
    bmp[0] = 'B'; bmp[1] = 'M';
    *(DWORD *)(bmp + 2) = sizeof(bmp);
    *(DWORD *)(bmp + 10) = 54;
    *(DWORD *)(bmp + 14) = 40;
    *(LONG *)(bmp + 18) = 1;
    *(LONG *)(bmp + 22) = 1;
    *(WORD *)(bmp + 26) = 1;
    *(WORD *)(bmp + 28) = 32;
    *(DWORD *)(bmp + 34) = 4;
    bmp[54] = 0x11; bmp[55] = 0x22; bmp[56] = 0x33; bmp[57] = 0xFF;

    /* 1a. tt_istream_read_exact path via shlwapi!IStream_Read */
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    CHECK(shlw != NULL, "LoadLibrary(shlwapi)");
    if (shlw) {
        typedef HRESULT (WINAPI *IStream_Read_fn)(IStream *, void *, ULONG);
        IStream_Read_fn fn_read = (IStream_Read_fn)GetProcAddress(shlw, "IStream_Read");
        CHECK(fn_read != NULL, "GetProcAddress(IStream_Read)");
        if (fn_read) {
            LiarStream ls = { &g_liar_vtbl, 1, bmp, sizeof(bmp), 0, 0 };
            BYTE out[16];
            memset(out, 0xCC, sizeof(out));
            HRESULT hr = fn_read((IStream *)&ls, out, sizeof(out));
            CHECK(hr == S_OK, "IStream_Read with liar_read succeeds");
            CHECK(memcmp(out, bmp, sizeof(out)) == 0, "IStream_Read clamped payload matches");
        }
    }

    /* 1b. tt_istream_read_all path via gdiplus!GdipCreateBitmapFromStream */
    HMODULE gdip = LoadLibraryA("gdiplus.dll");
    CHECK(gdip != NULL, "LoadLibrary(gdiplus)");
    if (gdip) {
        struct GdiplusStartupInput { UINT32 ver; void *cb; BOOL noBg; BOOL noExt; };
        typedef int (WINAPI *Startup_fn)(ULONG_PTR *, const struct GdiplusStartupInput *, void *);
        typedef void (WINAPI *Shutdown_fn)(ULONG_PTR);
        typedef int (WINAPI *CreateBmpStm_fn)(IStream *, void **);
        typedef int (WINAPI *GetW_fn)(void *, UINT *);
        typedef int (WINAPI *Dispose_fn)(void *);
        Startup_fn startup = (Startup_fn)GetProcAddress(gdip, "GdiplusStartup");
        Shutdown_fn shutdown = (Shutdown_fn)GetProcAddress(gdip, "GdiplusShutdown");
        CreateBmpStm_fn create_bmp = (CreateBmpStm_fn)GetProcAddress(gdip, "GdipCreateBitmapFromStream");
        GetW_fn get_w = (GetW_fn)GetProcAddress(gdip, "GdipGetImageWidth");
        Dispose_fn dispose = (Dispose_fn)GetProcAddress(gdip, "GdipDisposeImage");
        CHECK(startup && shutdown && create_bmp && get_w && dispose, "gdiplus exports");
        if (startup && shutdown && create_bmp && get_w && dispose) {
            ULONG_PTR tok = 0;
            struct GdiplusStartupInput si = { 1, NULL, FALSE, FALSE };
            CHECK(startup(&tok, &si, NULL) == 0, "GdiplusStartup");
            LiarStream ls = { &g_liar_vtbl, 1, bmp, sizeof(bmp), 0, 0 };
            void *img = NULL;
            int st = create_bmp((IStream *)&ls, &img);
            CHECK(st == 0 && img != NULL, "GdipCreateBitmapFromStream with liar_read succeeds");
            if (img) {
                UINT w = 0;
                CHECK(get_w(img, &w) == 0 && w == 1, "GdipGetImageWidth == 1");
                dispose(img);
            }
            shutdown(tok);
        }
    }
}

/* ---- 2. bcrypt >64 simultaneous AEAD streams without eviction (H50-UNI-05) ---- */
typedef struct BCRYPT_AUTH_INFO_T {
    ULONG cbSize;
    ULONG dwInfoVersion;
    PUCHAR pbNonce;
    ULONG cbNonce;
    PUCHAR pbAuthData;
    ULONG cbAuthData;
    PUCHAR pbTag;
    ULONG cbTag;
    PUCHAR pbMacContext;
    ULONG cbMacContext;
    ULONG cbAAD;
    ULONGLONG cbData;
    ULONG dwFlags;
} BCRYPT_AUTH_INFO_T;

static void test_bcrypt_many_aead_chains(void)
{
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "LoadLibrary(bcrypt)");
    if (!bc) return;

    typedef LONG (WINAPI *OpenAlg_fn)(void **, const WCHAR *, const WCHAR *, ULONG);
    typedef LONG (WINAPI *SetProp_fn)(void *, const WCHAR *, PUCHAR, ULONG, ULONG);
    typedef LONG (WINAPI *GenKey_fn)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    typedef LONG (WINAPI *Crypt_fn)(void *, PUCHAR, ULONG, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
    typedef LONG (WINAPI *Close_fn)(void *, ULONG);
    typedef LONG (WINAPI *DestroyKey_fn)(void *);

    OpenAlg_fn open_alg = (OpenAlg_fn)GetProcAddress(bc, "BCryptOpenAlgorithmProvider");
    SetProp_fn set_prop = (SetProp_fn)GetProcAddress(bc, "BCryptSetProperty");
    GenKey_fn gen_key = (GenKey_fn)GetProcAddress(bc, "BCryptGenerateSymmetricKey");
    Crypt_fn enc_fn = (Crypt_fn)GetProcAddress(bc, "BCryptEncrypt");
    Crypt_fn dec_fn = (Crypt_fn)GetProcAddress(bc, "BCryptDecrypt");
    Close_fn close_alg = (Close_fn)GetProcAddress(bc, "BCryptCloseAlgorithmProvider");
    DestroyKey_fn destroy_key = (DestroyKey_fn)GetProcAddress(bc, "BCryptDestroyKey");
    CHECK(open_alg && set_prop && gen_key && enc_fn && dec_fn && close_alg && destroy_key, "bcrypt exports");
    if (!open_alg || !set_prop || !gen_key || !enc_fn || !dec_fn || !close_alg || !destroy_key) return;

    void *alg = NULL, *key = NULL;
    CHECK(open_alg(&alg, L"AES", NULL, 0) == 0, "BCryptOpenAlgorithmProvider(AES)");
    static const WCHAR mode[] = L"ChainingModeGCM";
    CHECK(set_prop(alg, L"ChainingMode", (PUCHAR)mode, sizeof(mode), 0) == 0, "BCryptSetProperty(GCM)");
    BYTE raw_key[16];
    for (int i = 0; i < 16; i++) raw_key[i] = (BYTE)(0xA0 + i);
    CHECK(gen_key(alg, &key, NULL, 0, raw_key, sizeof(raw_key), 0) == 0, "BCryptGenerateSymmetricKey");

    enum { N_STREAMS = 70 };
    static BYTE nonces[N_STREAMS][12];
    static BYTE mac_ctx[N_STREAMS][16];
    static BYTE tags[N_STREAMS][16];
    static BYTE pt[N_STREAMS][32];
    static BYTE ct[N_STREAMS][32];
    static BCRYPT_AUTH_INFO_T ai[N_STREAMS];

    /* Open 70 simultaneous chained GCM streams (exceeds old MAX_CHAINS=64) */
    int open_ok = 0;
    BYTE civ[16] = { 0 };
    for (int i = 0; i < N_STREAMS; i++) {
        memset(nonces[i], 0, 12);
        nonces[i][0] = (BYTE)i;
        nonces[i][11] = (BYTE)(i ^ 0x5A);
        memset(mac_ctx[i], 0, 16);
        memset(tags[i], 0, 16);
        for (int j = 0; j < 32; j++) pt[i][j] = (BYTE)((i * 7 + j) & 0xFF);
        memset(&ai[i], 0, sizeof(ai[i]));
        ai[i].cbSize = sizeof(ai[i]);
        ai[i].dwInfoVersion = 1;
        ai[i].pbNonce = nonces[i];
        ai[i].cbNonce = 12;
        ai[i].pbTag = tags[i];
        ai[i].cbTag = 16;
        ai[i].pbMacContext = mac_ctx[i];
        ai[i].cbMacContext = 16;
        ai[i].dwFlags = 1; /* BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG */
        ULONG outlen = 0;
        LONG st = enc_fn(key, pt[i], 16, &ai[i], civ, sizeof(civ), ct[i], 16, &outlen, 0);
        if (st == 0 && outlen == 16 && (ai[i].dwFlags & 2)) open_ok++;
    }
    CHECK(open_ok == N_STREAMS, "all 70 chained GCM streams started");

    /* Finalize all 70 streams (stream 0..5 would have been evicted under MAX_CHAINS=64!) */
    int fin_ok = 0;
    for (int i = 0; i < N_STREAMS; i++) {
        ai[i].dwFlags &= ~1u; /* clear CHAIN_CALLS_FLAG, keep IN_PROGRESS_FLAG */
        ULONG outlen = 0;
        LONG st = enc_fn(key, pt[i] + 16, 16, &ai[i], civ, sizeof(civ), ct[i] + 16, 16, &outlen, 0);
        if (st == 0 && outlen == 16) fin_ok++;
    }
    CHECK(fin_ok == N_STREAMS, "all 70 chained GCM streams finalized without eviction");

    /* Verify single-shot decryption of earliest, middle, and latest streams */
    const int check_ids[] = { 0, 1, 5, 32, 64, 69 };
    for (size_t k = 0; k < sizeof(check_ids) / sizeof(check_ids[0]); k++) {
        int i = check_ids[k];
        BCRYPT_AUTH_INFO_T dai;
        memset(&dai, 0, sizeof(dai));
        dai.cbSize = sizeof(dai);
        dai.dwInfoVersion = 1;
        dai.pbNonce = nonces[i];
        dai.cbNonce = 12;
        dai.pbTag = tags[i];
        dai.cbTag = 16;
        BYTE dec[32];
        ULONG outlen = 0;
        LONG st = dec_fn(key, ct[i], 32, &dai, NULL, 0, dec, 32, &outlen, 0);
        CHECK(st == 0 && outlen == 32 && memcmp(dec, pt[i], 32) == 0, "chained GCM decrypt matches");
    }

    destroy_key(key);
    close_alg(alg, 0);
}

/* ---- 3. credman >64 KiB binary credential blob marshal/unmarshal (H50-UNI-05) ---- */
static void test_credman_large_marshal(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32)");
    if (!adv) return;

    typedef BOOL (WINAPI *MarshalW_fn)(DWORD, void *, WCHAR **);
    typedef BOOL (WINAPI *UnmarshalW_fn)(const WCHAR *, DWORD *, void **);
    typedef BOOL (WINAPI *IsMarshaledW_fn)(const WCHAR *);
    typedef BOOL (WINAPI *MarshalA_fn)(DWORD, void *, char **);
    typedef BOOL (WINAPI *UnmarshalA_fn)(const char *, DWORD *, void **);
    typedef BOOL (WINAPI *IsMarshaledA_fn)(const char *);
    typedef void (WINAPI *CredFree_fn)(void *);

    MarshalW_fn mW = (MarshalW_fn)GetProcAddress(adv, "CredMarshalCredentialW");
    UnmarshalW_fn uW = (UnmarshalW_fn)GetProcAddress(adv, "CredUnmarshalCredentialW");
    IsMarshaledW_fn isW = (IsMarshaledW_fn)GetProcAddress(adv, "CredIsMarshaledCredentialW");
    MarshalA_fn mA = (MarshalA_fn)GetProcAddress(adv, "CredMarshalCredentialA");
    UnmarshalA_fn uA = (UnmarshalA_fn)GetProcAddress(adv, "CredUnmarshalCredentialA");
    IsMarshaledA_fn isA = (IsMarshaledA_fn)GetProcAddress(adv, "CredIsMarshaledCredentialA");
    CredFree_fn cfree = (CredFree_fn)GetProcAddress(adv, "CredFree");
    CHECK(mW && uW && isW && mA && uA && isA && cfree, "credman exports");
    if (!mW || !uW || !isW || !mA || !uA || !isA || !cfree) return;

    /* 100 KiB blob: exceeds old MAX_MARSHAL_BLOB_=65536 AND old 131072-char unmarshal cap */
    const DWORD blob_sz = 100u * 1024u;
    BYTE *blob = (BYTE *)malloc(blob_sz);
    CHECK(blob != NULL, "malloc 100 KiB cred blob");
    if (!blob) return;
    for (DWORD i = 0; i < blob_sz; i++) blob[i] = (BYTE)((i * 31u + 17u) & 0xFFu);

    struct { DWORD cbBlob; BYTE *pbBlob; } info = { blob_sz, blob };

    WCHAR *mw = NULL;
    CHECK(mW(3 /* BinaryBlobCredential */, &info, &mw) && mw != NULL, "CredMarshalCredentialW 100 KiB");
    if (mw) {
        CHECK(isW(mw), "CredIsMarshaledCredentialW 100 KiB");
        DWORD t = 0;
        struct { DWORD cbBlob; BYTE *pbBlob; } *out = NULL;
        CHECK(uW(mw, &t, (void **)&out) && t == 3 && out != NULL, "CredUnmarshalCredentialW 100 KiB");
        if (out) {
            CHECK(out->cbBlob == blob_sz && memcmp(out->pbBlob, blob, blob_sz) == 0, "UnmarshalW 100 KiB payload");
            cfree(out);
        }
        cfree(mw);
    }

    char *ma = NULL;
    CHECK(mA(3, &info, &ma) && ma != NULL, "CredMarshalCredentialA 100 KiB");
    if (ma) {
        CHECK(isA(ma), "CredIsMarshaledCredentialA 100 KiB");
        DWORD t = 0;
        struct { DWORD cbBlob; BYTE *pbBlob; } *out = NULL;
        CHECK(uA(ma, &t, (void **)&out) && t == 3 && out != NULL, "CredUnmarshalCredentialA 100 KiB");
        if (out) {
            CHECK(out->cbBlob == blob_sz && memcmp(out->pbBlob, blob, blob_sz) == 0, "UnmarshalA 100 KiB payload");
            cfree(out);
        }
        cfree(ma);
    }
    free(blob);
}

/* ---- 4. usrmarshal IRecordInfo::GetFieldNames <2 GiB i386 check (H50-ABI-04) ---- */
typedef struct FakeRecInfoVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *RecordInit)(void *, void *);
    HRESULT (STDMETHODCALLTYPE *RecordClear)(void *, void *);
    HRESULT (STDMETHODCALLTYPE *RecordCopy)(void *, void *, void *);
    HRESULT (STDMETHODCALLTYPE *GetGuid)(void *, GUID *);
    HRESULT (STDMETHODCALLTYPE *GetName)(void *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *GetSize)(void *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(void *, void **);
    HRESULT (STDMETHODCALLTYPE *GetField)(void *, void *, LPCOLESTR, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetFieldNoCopy)(void *, void *, LPCOLESTR, VARIANT *, void **);
    HRESULT (STDMETHODCALLTYPE *PutField)(void *, ULONG, void *, LPCOLESTR, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *PutFieldNoCopy)(void *, ULONG, void *, LPCOLESTR, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetFieldNames)(void *, ULONG *, BSTR *);
    BOOL    (STDMETHODCALLTYPE *IsMatchingType)(void *, void *);
    void *  (STDMETHODCALLTYPE *RecordCreate)(void *);
    HRESULT (STDMETHODCALLTYPE *RecordCreateCopy)(void *, void *, void **);
    HRESULT (STDMETHODCALLTYPE *RecordDestroy)(void *, void *);
} FakeRecInfoVtbl;

typedef struct FakeRecInfo {
    FakeRecInfoVtbl *lpVtbl;
    LONG refs;
    int get_names_count_calls;
    int get_names_fill_calls;
    int get_field_calls;
    int ptr_above_2g;
} FakeRecInfo;

typedef BSTR (WINAPI *SysAllocString_fn)(const OLECHAR *);
static SysAllocString_fn g_sys_alloc_str = NULL;

static void check_low_ptr(FakeRecInfo *f, const void *p)
{
#if defined(_M_IX86) || defined(__i386__)
    if ((uintptr_t)p >= 0x80000000u) f->ptr_above_2g++;
#else
    (void)f; (void)p;
#endif
}

static HRESULT STDMETHODCALLTYPE ri_qi(void *self, REFIID iid, void **ppv)
{
    static const GUID iid_unk = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID iid_ri  = { 0x0000002F, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    if (!ppv) return E_POINTER;
    if (iid && (memcmp(iid, &iid_unk, sizeof(GUID)) == 0 || memcmp(iid, &iid_ri, sizeof(GUID)) == 0)) {
        *ppv = self;
        InterlockedIncrement(&((FakeRecInfo *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ri_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeRecInfo *)self)->refs); }
static ULONG STDMETHODCALLTYPE ri_release(void *self) { return (ULONG)InterlockedDecrement(&((FakeRecInfo *)self)->refs); }
static HRESULT STDMETHODCALLTYPE ri_ok1(void *self, void *a) { (void)self; (void)a; return S_OK; }
static HRESULT STDMETHODCALLTYPE ri_ok2(void *self, void *a, void *b) { (void)self; (void)a; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE ri_getguid(void *self, GUID *g)
{
    (void)self;
    if (!g) return E_POINTER;
    memset(g, 0, sizeof(*g));
    g->Data1 = 0x12345678u;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ri_getname(void *self, BSTR *n) { (void)self; if (n) *n = g_sys_alloc_str(L"TestRec"); return S_OK; }
static HRESULT STDMETHODCALLTYPE ri_getsize(void *self, ULONG *sz) { (void)self; if (sz) *sz = 8; return S_OK; }
static HRESULT STDMETHODCALLTYPE ri_gettypeinfo(void *self, void **ti) { (void)self; if (ti) *ti = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ri_getfield(void *self, void *rec, LPCOLESTR name, VARIANT *pvar)
{
    FakeRecInfo *f = (FakeRecInfo *)self;
    (void)rec; (void)name;
    check_low_ptr(f, pvar);
    f->get_field_calls++;
    memset(pvar, 0, sizeof(*pvar));
    V_VT(pvar) = VT_I4;
    V_I4(pvar) = 0x4242;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ri_getfield_nc(void *self, void *rec, LPCOLESTR n, VARIANT *v, void **d) { (void)self; (void)rec; (void)n; (void)v; (void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ri_putfield(void *self, ULONG fl, void *rec, LPCOLESTR n, VARIANT *v) { (void)self; (void)fl; (void)rec; (void)n; (void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE ri_getfieldnames(void *self, ULONG *pcNames, BSTR *rgNames)
{
    FakeRecInfo *f = (FakeRecInfo *)self;
    if (!pcNames) return E_POINTER;
    check_low_ptr(f, pcNames);
    if (!rgNames) {
        f->get_names_count_calls++;
        *pcNames = 2;
        return S_OK;
    }
    check_low_ptr(f, rgNames);
    f->get_names_fill_calls++;
    if (*pcNames < 2) return E_INVALIDARG;
    rgNames[0] = g_sys_alloc_str(L"Alpha");
    rgNames[1] = g_sys_alloc_str(L"Beta");
    *pcNames = 2;
    return S_OK;
}
static BOOL STDMETHODCALLTYPE ri_match(void *self, void *o) { return self == o; }
static void *STDMETHODCALLTYPE ri_create(void *self) { (void)self; return NULL; }
static HRESULT STDMETHODCALLTYPE ri_createcopy(void *self, void *s, void **d) { (void)self; (void)s; (void)d; return E_NOTIMPL; }

static FakeRecInfoVtbl g_ri_vtbl = {
    ri_qi, ri_addref, ri_release, ri_ok1, ri_ok1, ri_ok2, ri_getguid, ri_getname,
    ri_getsize, ri_gettypeinfo, ri_getfield, ri_getfield_nc, ri_putfield, ri_putfield,
    ri_getfieldnames, ri_match, ri_create, ri_createcopy, ri_ok1
};

static void test_usrmarshal_record_info(void)
{
    HMODULE o32 = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *CoInitEx_fn)(void *, DWORD);
    typedef void (WINAPI *CoUninit_fn)(void);
    CoInitEx_fn co_init = o32 ? (CoInitEx_fn)GetProcAddress(o32, "CoInitializeEx") : NULL;
    CoUninit_fn co_uninit = o32 ? (CoUninit_fn)GetProcAddress(o32, "CoUninitialize") : NULL;
    BOOL inited = (co_init && SUCCEEDED(co_init(NULL, 0 /* COINIT_MULTITHREADED */)));
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL, "LoadLibrary(oleaut32)");
    if (!oa) { if (inited && co_uninit) co_uninit(); return; }
    g_sys_alloc_str = (SysAllocString_fn)GetProcAddress(oa, "SysAllocString");
    typedef ULONG (WINAPI *VarSize_fn)(ULONG *, ULONG, VARIANT *);
    typedef unsigned char *(WINAPI *VarMarshal_fn)(ULONG *, unsigned char *, VARIANT *);
    VarSize_fn var_size = (VarSize_fn)GetProcAddress(oa, "VARIANT_UserSize");
    VarMarshal_fn var_marshal = (VarMarshal_fn)GetProcAddress(oa, "VARIANT_UserMarshal");
    CHECK(g_sys_alloc_str && var_size && var_marshal, "oleaut32 exports");
    if (!g_sys_alloc_str || !var_size || !var_marshal) return;

    FakeRecInfo ri;
    memset(&ri, 0, sizeof(ri));
    ri.lpVtbl = &g_ri_vtbl;
    ri.refs = 1;

    DWORD rec_data[2] = { 1, 2 };
    VARIANT v;
    memset(&v, 0, sizeof(v));
    V_VT(&v) = VT_RECORD;
    v.pvRecord = rec_data;
    v.pRecInfo = (IRecordInfo *)&ri;

    ULONG flags = 3; /* MSHCTX_INPROC */
    ULONG sz = var_size(&flags, 0, &v);
    CHECK(sz > 0, "VARIANT_UserSize(VT_RECORD) > 0");
    CHECK(ri.get_names_count_calls >= 1 && ri.get_names_fill_calls >= 1, "GetFieldNames invoked during UserSize");
    CHECK(ri.get_field_calls >= 2, "GetField invoked during UserSize");
    CHECK(ri.ptr_above_2g == 0, "GetFieldNames/GetField pointers < 2 GiB on i386 (UserSize)");

    if (sz > 0) {
        unsigned char *buf = (unsigned char *)calloc(1, sz + 64);
        CHECK(buf != NULL, "calloc marshal buf");
        if (buf) {
            unsigned char *end = var_marshal(&flags, buf, &v);
            CHECK(end > buf && (ULONG)(end - buf) <= sz + 64, "VARIANT_UserMarshal(VT_RECORD) wrote bytes");
            CHECK(ri.ptr_above_2g == 0, "GetFieldNames/GetField pointers < 2 GiB on i386 (UserMarshal)");
            free(buf);
        }
    }
    if (inited && co_uninit) co_uninit();
}

/* ---- 5. dwrite_fallback, treeview, and nls smoke (H50-AV-06 / H50-AV-07) ---- */
static void test_dwrite_treeview_nls_smoke(void)
{
    /* 5a. dwrite_fallback: unwritable out ptrs (H50-AV-07) + AddMapping/AddMappings/CreateFontFallback (H50-AV-06) */
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary(dwrite)");
    if (dw) {
        typedef HRESULT (WINAPI *DWriteCreateFactory_fn)(int, REFIID, void **);
        DWriteCreateFactory_fn create_fac = (DWriteCreateFactory_fn)GetProcAddress(dw, "DWriteCreateFactory");
        CHECK(create_fac != NULL, "GetProcAddress(DWriteCreateFactory)");
        if (create_fac) {
            static const GUID IID_IDWriteFactory2_ = { 0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec } };
            void *fac2 = NULL;
            HRESULT hr = create_fac(0 /* DWRITE_FACTORY_TYPE_SHARED */, &IID_IDWriteFactory2_, &fac2);
            CHECK(hr == S_OK && fac2 != NULL, "DWriteCreateFactory(IDWriteFactory2)");
            if (fac2) {
                void **vt = *(void ***)fac2;
                typedef HRESULT (STDMETHODCALLTYPE *GetSysFb_fn)(void *, void **);
                typedef HRESULT (STDMETHODCALLTYPE *CreateFbBld_fn)(void *, void **);
                typedef ULONG (STDMETHODCALLTYPE *Rel_fn)(void *);
                /* IDWriteFactory2 slots: 26=GetSystemFontFallback, 27=CreateFontFallbackBuilder */
                GetSysFb_fn get_sys_fb = (GetSysFb_fn)vt[26];
                CreateFbBld_fn create_bld = (CreateFbBld_fn)vt[27];
                Rel_fn rel = (Rel_fn)vt[2];

                /* Unwritable bad out pointers must fail cleanly without SIGSEGV (H50-AV-07) */
                CHECK(create_bld(fac2, NULL) == E_INVALIDARG, "CreateFontFallbackBuilder(NULL) == E_INVALIDARG");
                CHECK(create_bld(fac2, (void **)(uintptr_t)0x1) == E_INVALIDARG, "CreateFontFallbackBuilder(0x1) == E_INVALIDARG");
                CHECK(get_sys_fb(fac2, (void **)(uintptr_t)0x1) == E_INVALIDARG, "GetSystemFontFallback(0x1) == E_INVALIDARG");

                void *bld = NULL;
                CHECK(create_bld(fac2, &bld) == S_OK && bld != NULL, "CreateFontFallbackBuilder valid");
                if (bld) {
                    void **bvt = *(void ***)bld;
                    struct DwRange { UINT32 first, last; };
                    typedef HRESULT (STDMETHODCALLTYPE *AddMap_fn)(void *, const struct DwRange *, UINT32, const WCHAR **, UINT32, void *, const WCHAR *, const WCHAR *, float);
                    typedef HRESULT (STDMETHODCALLTYPE *AddMaps_fn)(void *, void *);
                    typedef HRESULT (STDMETHODCALLTYPE *CreateFb_fn)(void *, void **);
                    AddMap_fn add_map = (AddMap_fn)bvt[3];
                    AddMaps_fn add_maps = (AddMaps_fn)bvt[4];
                    CreateFb_fn create_fb = (CreateFb_fn)bvt[5];
                    Rel_fn brel = (Rel_fn)bvt[2];

                    struct DwRange rng = { 0x0041, 0x005A };
                    const WCHAR *fam = L"Arial";
                    CHECK(add_map(bld, &rng, 1, &fam, 1, NULL, L"en-US", NULL, 1.0f) == S_OK, "FallbackBuilder::AddMapping");
                    void *fb = NULL;
                    CHECK(create_fb(bld, &fb) == S_OK && fb != NULL, "FallbackBuilder::CreateFontFallback");
                    if (fb) {
                        CHECK(add_maps(bld, fb) == S_OK, "FallbackBuilder::AddMappings");
                        ((Rel_fn)(*(void ***)fb)[2])(fb);
                    }
                    brel(bld);
                }
                rel(fac2);
            }
        }
    }

    /* 5b. treeview insert smoke (H50-AV-06 g_tv_live_nodes / t->live) */
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32)");
    if (cc) {
        typedef BOOL (WINAPI *InitCC_fn)(const void *);
        InitCC_fn init_cc = (InitCC_fn)GetProcAddress(cc, "InitCommonControlsEx");
        if (init_cc) {
            DWORD icc[2] = { 8, 0x00000002 /* ICC_TREEVIEW_CLASSES */ };
            init_cc(icc);
        }
        HWND tv = CreateWindowExW(0, L"SysTreeView32", L"", WS_POPUP, 0, 0, 120, 120, NULL, NULL, NULL, NULL);
        CHECK(tv != NULL, "CreateWindowExW(SysTreeView32)");
        if (tv) {
            struct {
                void *hParent;
                void *hInsertAfter;
                UINT mask; void *hItem; UINT state; UINT stateMask;
                WCHAR *pszText; int cchTextMax; int iImage; int iSelectedImage; int cChildren; LPARAM lParam;
                int iIntegral; UINT uStateEx; HWND hwnd; int iExpandedImage; int iReserved;
            } ins;
            for (int i = 0; i < 4; i++) {
                memset(&ins, 0, sizeof(ins));
                ins.hParent = (void *)(ULONG_PTR)-0x10000; /* TVI_ROOT */
                ins.hInsertAfter = (void *)(ULONG_PTR)-0xFFFE; /* TVI_LAST */
                ins.mask = 1; /* TVIF_TEXT */
                ins.pszText = (WCHAR *)L"Node";
                LRESULT hitem = SendMessageW(tv, 0x1100 + 50 /* TVM_INSERTITEMW */, 0, (LPARAM)&ins);
                CHECK(hitem != 0, "TVM_INSERTITEMW succeeded");
            }
            LRESULT cnt = SendMessageW(tv, 0x1100 + 5 /* TVM_GETCOUNT */, 0, 0);
            CHECK(cnt == 4, "TVM_GETCOUNT == 4");
            DestroyWindow(tv);
        }
    }

    /* 5c. nls transliterator + locale smoke (H50-AV-06) */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef int (WINAPI *LCMapEx_fn)(const WCHAR *, DWORD, const WCHAR *, int, WCHAR *, int, void *, void *, LPARAM);
    LCMapEx_fn lcmap = k32 ? (LCMapEx_fn)GetProcAddress(k32, "LCMapStringEx") : NULL;
    CHECK(lcmap != NULL, "GetProcAddress(LCMapStringEx)");
    if (lcmap) {
        WCHAR src[3] = { 0xFF21, 0xFF22, 0 }; /* fullwidth "AB" */
        WCHAR dst[8] = { 0 };
        int n = lcmap(L"en-US", 0x00400000 /* LCMAP_HALFWIDTH */, src, 2, dst, 8, NULL, NULL, 0);
        CHECK(n == 2 && dst[0] == L'A' && dst[1] == L'B', "LCMapStringEx HALFWIDTH AB");
    }
}

int main(void)
{
    test_istream_liar_read();
    test_bcrypt_many_aead_chains();
    test_credman_large_marshal();
    test_usrmarshal_record_info();
    test_dwrite_treeview_nls_smoke();

    if (g_fails == 0) {
        printf("TEST_H50_P1_AV6_UNI5_ISTM_1440 OK\n");
        return 0;
    }
    printf("TEST_H50_P1_AV6_UNI5_ISTM_1440 FAILED (%d)\n", g_fails);
    return 1;
}

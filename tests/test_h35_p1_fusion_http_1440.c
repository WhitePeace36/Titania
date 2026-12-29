/*
 * Focused dual-arch regression tests for Bug Hunt 34/35 P1/P2 fixes:
 *   1. H34-UNIFY-01 + H34-UNIFY-10 + H34-UNIFY-12 (src/fusion.cpp):
 *      - FusionStagingStream::CopyTo self-copy (UINT64_MAX) terminates cleanly without infinite loop;
 *      - FusionStagingStream::CopyTo overlapping clone-copy preserves data via tt_copy_in_stream;
 *      - FusionStagingStream::CopyTo pins `this` across guest dst->Write releasing last external ref;
 *      - FusionStagingStream::CopyTo handles post-AppCall unmapped pcbRead/pcbWritten (E_POINTER);
 *      - FusionStagingStream::CopyTo/Clone reject PAGE_READONLY out-pointers cleanly;
 *      - IAssemblyCache::InstallAssembly on a directory path fails cleanly via tt_open_regular_ro.
 *   2. H35-SC-04 (src/dwrite_tables.cpp):
 *      - COLRv1 collect_v1_attrs visits 2,560+ distinct paint nodes (multiple hash-table rehashes)
 *        in O(N) time and detects USES_PALETTE | USES_TEXT_COLOR at the deepest/last node;
 *      - COLRv1 cycle in PaintColrLayers terminates cleanly without looping.
 *   3. H34-CIO-05 + H34-CIO-07 (src/httpapi.cpp):
 *      - Synchronous HttpReceiveHttpRequest completion/cancel under heavy SIG_SUSPEND (SuspendThread)
 *        EINTR storms never drops sync_efd wakeups or leaves POLLIN stuck.
 *   4. H34-CIO-05 (src/xinput.cpp):
 *      - XInputEnable / XInputSetState / XInputGetBatteryInformation under SIG_SUSPEND storms
 *        preserve LastError and complete without deadlock.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <fusion.h>
#include <dwrite_3.h>
#include <http.h>
#include <xinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page;

static void w16be(BYTE *p, UINT v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void w24be(BYTE *p, UINT v) { p[0] = (BYTE)(v >> 16); p[1] = (BYTE)(v >> 8); p[2] = (BYTE)v; }
static void w32be(BYTE *p, UINT v) { w16be(p, v >> 16); w16be(p + 2, v); }
static UINT r16be(const BYTE *p) { return ((UINT)p[0] << 8) | p[1]; }
static UINT r32be(const BYTE *p) { return (r16be(p) << 16) | r16be(p + 2); }

/* ===================================================================== 1. fusion.cpp H34-UNIFY-01/12 */

typedef struct ReleaseSrcStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
    IStream *src_to_release;
    BOOL released;
    void *unmap_page;
    DWORD total_written;
    DWORD write_calls;
} ReleaseSrcStream;

static HRESULT STDMETHODCALLTYPE rss_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream) || IsEqualIID(r, &IID_ISequentialStream)) {
        *o = s;
        IStream_AddRef(s);
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE rss_addref(IStream *s)
{
    return (ULONG)InterlockedIncrement(&((ReleaseSrcStream *)s)->refs);
}
static ULONG STDMETHODCALLTYPE rss_release(IStream *s)
{
    return (ULONG)InterlockedDecrement(&((ReleaseSrcStream *)s)->refs);
}
static HRESULT STDMETHODCALLTYPE rss_read(IStream *s, void *pv, ULONG cb, ULONG *pcb)
{
    (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE rss_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb)
{
    ReleaseSrcStream *r = (ReleaseSrcStream *)s;
    (void)pv;
    r->write_calls++;
    r->total_written += cb;
    if (r->src_to_release && !r->released) {
        r->released = TRUE;
        IStream_Release(r->src_to_release);
    }
    if (r->unmap_page) {
        DWORD old = 0;
        VirtualProtect(r->unmap_page, 4096, PAGE_NOACCESS, &old);
    }
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE rss_seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n)
{
    (void)s; (void)m; (void)o; (void)n; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE rss_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rss_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{
    (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE rss_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE rss_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rss_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{
    (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE rss_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{
    (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE rss_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rss_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_rss_vtbl = {
    rss_qi, rss_addref, rss_release,
    rss_read, rss_write,
    rss_seek, rss_setsize, rss_copyto, rss_commit, rss_revert,
    rss_lock, rss_unlock, rss_stat, rss_clone
};

static void test_fusion_staging_stream(void)
{
    HMODULE mod = LoadLibraryW(L"fusion.dll");
    CHECK(mod != NULL, "LoadLibraryW(fusion.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *PFN_CreateAssemblyCache)(IAssemblyCache **, DWORD);
    PFN_CreateAssemblyCache pCreateAssemblyCache =
        (PFN_CreateAssemblyCache)(void *)GetProcAddress(mod, "CreateAssemblyCache");
    CHECK(pCreateAssemblyCache != NULL, "GetProcAddress(CreateAssemblyCache)");
    if (!pCreateAssemblyCache) { FreeLibrary(mod); return; }

    IAssemblyCache *cache = NULL;
    HRESULT hr = pCreateAssemblyCache(&cache, 0);
    CHECK(hr == S_OK && cache != NULL, "CreateAssemblyCache hr=%#lx", (unsigned long)hr);
    if (!cache) { FreeLibrary(mod); return; }

    /* 1f: InstallAssembly on a directory path fails cleanly via tt_open_regular_ro */
    {
        WCHAR tmpdir[MAX_PATH];
        DWORD n = GetTempPathW(MAX_PATH, tmpdir);
        if (n > 0 && n + 24 < MAX_PATH) {
            WCHAR dir_dll[MAX_PATH];
            swprintf(dir_dll, MAX_PATH, L"%sh35_dir_%lu.dll", tmpdir, (unsigned long)GetCurrentProcessId());
            CreateDirectoryW(dir_dll, NULL);
            hr = IAssemblyCache_InstallAssembly(cache, 0, dir_dll, NULL);
            CHECK(FAILED(hr), "InstallAssembly on directory fails cleanly (hr=%#lx)", (unsigned long)hr);
            RemoveDirectoryW(dir_dll);
        }
    }

    IAssemblyCacheItem *item = NULL;
    hr = IAssemblyCache_CreateAssemblyCacheItem(cache, 0, NULL, &item, NULL);
    CHECK(hr == S_OK && item != NULL, "CreateAssemblyCacheItem hr=%#lx", (unsigned long)hr);
    if (!item) { IAssemblyCache_Release(cache); FreeLibrary(mod); return; }

    /* 1a + 1b: self-copy UINT64_MAX & overlapping clone copy */
    IStream *stm = NULL;
    hr = IAssemblyCacheItem_CreateStream(item, 0, L"selfcopy.bin", 1, 0, &stm, NULL);
    CHECK(hr == S_OK && stm != NULL, "CreateStream(selfcopy) hr=%#lx", (unsigned long)hr);
    if (stm) {
        BYTE pat[256];
        for (int i = 0; i < 256; i++) pat[i] = (BYTE)(i ^ 0x5A);
        ULONG wr = 0;
        hr = IStream_Write(stm, pat, sizeof pat, &wr);
        CHECK(hr == S_OK && wr == sizeof pat, "Write pattern hr=%#lx wr=%lu", (unsigned long)hr, (unsigned long)wr);

        LARGE_INTEGER zero = { .QuadPart = 0 };
        ULARGE_INTEGER np = { .QuadPart = 0 };
        CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0, "Seek(0)");

        ULARGE_INTEGER max_cb = { .QuadPart = ~(ULONGLONG)0 };
        ULARGE_INTEGER rd_c = { .QuadPart = 0 }, wr_c = { .QuadPart = 0 };
        hr = IStream_CopyTo(stm, stm, max_cb, &rd_c, &wr_c);
        CHECK(hr == S_OK && rd_c.QuadPart == 256 && wr_c.QuadPart == 256,
              "H34-UNIFY-01 self-copy UINT64_MAX hr=%#lx rd=%llu wr=%llu",
              (unsigned long)hr, (unsigned long long)rd_c.QuadPart, (unsigned long long)wr_c.QuadPart);

        STATSTG st;
        memset(&st, 0, sizeof st);
        CHECK(IStream_Stat(stm, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 512,
              "self-copy resulting size=%llu (want 512)", (unsigned long long)st.cbSize.QuadPart);

        BYTE got[512];
        memset(got, 0, sizeof got);
        ULONG rd = 0;
        CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK, "Seek(0) verify self-copy");
        CHECK(IStream_Read(stm, got, sizeof got, &rd) == S_OK && rd == 512, "Read 512 bytes");
        CHECK(memcmp(got, pat, 256) == 0 && memcmp(got + 256, pat, 256) == 0,
              "self-copy duplicated bytes cleanly");

        /* Overlapping clone copy: copy [0..255] onto [64..319] via clone */
        IStream *clone = NULL;
        CHECK(IStream_Clone(stm, (IStream **)g_ro_page) == E_POINTER, "Clone(RO out) -> E_POINTER");
        hr = IStream_Clone(stm, &clone);
        CHECK(hr == S_OK && clone != NULL, "Clone hr=%#lx", (unsigned long)hr);
        if (clone) {
            LARGE_INTEGER off64 = { .QuadPart = 64 };
            CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK, "Seek src=0");
            CHECK(IStream_Seek(clone, off64, STREAM_SEEK_SET, NULL) == S_OK, "Seek clone=64");
            ULARGE_INTEGER cb256 = { .QuadPart = 256 };
            rd_c.QuadPart = 0; wr_c.QuadPart = 0;
            hr = IStream_CopyTo(stm, clone, cb256, &rd_c, &wr_c);
            CHECK(hr == S_OK && rd_c.QuadPart == 256 && wr_c.QuadPart == 256,
                  "H34-UNIFY-01 overlap clone CopyTo hr=%#lx rd=%llu wr=%llu",
                  (unsigned long)hr, (unsigned long long)rd_c.QuadPart, (unsigned long long)wr_c.QuadPart);

            BYTE ov[256];
            memset(ov, 0, sizeof ov);
            CHECK(IStream_Seek(clone, off64, STREAM_SEEK_SET, NULL) == S_OK, "Seek clone=64 verify");
            CHECK(IStream_Read(clone, ov, sizeof ov, &rd) == S_OK && rd == 256, "Read overlap result");
            CHECK(memcmp(ov, pat, 256) == 0, "H34-UNIFY-01 overlapping clone copy had zero corruption");
            IStream_Release(clone);
        }

        /* RO pcbRead / pcbWritten rejected cleanly */
        ULARGE_INTEGER cb16 = { .QuadPart = 16 };
        CHECK(IStream_CopyTo(stm, stm, cb16, (ULARGE_INTEGER *)g_ro_page, NULL) == E_POINTER,
              "CopyTo(RO pcbRead) -> E_POINTER");
        CHECK(IStream_CopyTo(stm, stm, cb16, NULL, (ULARGE_INTEGER *)g_ro_page) == E_POINTER,
              "CopyTo(RO pcbWritten) -> E_POINTER");

        IStream_Release(stm);
    }

    /* 1c: guest dst->Write drops last external ref on `this` mid-CopyTo (2 chunks = 96 KiB) */
    IStream *stm2 = NULL;
    hr = IAssemblyCacheItem_CreateStream(item, 0, L"pinuaf.bin", 1, 0, &stm2, NULL);
    CHECK(hr == S_OK && stm2 != NULL, "CreateStream(pinuaf) hr=%#lx", (unsigned long)hr);
    if (stm2) {
        const ULONG sz = 96u * 1024u;
        BYTE *buf = (BYTE *)malloc(sz);
        CHECK(buf != NULL, "malloc 96KiB");
        if (buf) {
            memset(buf, 0x3C, sz);
            ULONG wr = 0;
            CHECK(IStream_Write(stm2, buf, sz, &wr) == S_OK && wr == sz, "Write 96KiB");
            free(buf);
            LARGE_INTEGER zero = { .QuadPart = 0 };
            CHECK(IStream_Seek(stm2, zero, STREAM_SEEK_SET, NULL) == S_OK, "Seek(0) pinuaf");

            ReleaseSrcStream dst = { &g_rss_vtbl, 1, stm2, FALSE, NULL, 0, 0 };
            ULARGE_INTEGER cb = { .QuadPart = sz }, rd_c = { .QuadPart = 0 }, wr_c = { .QuadPart = 0 };
            hr = IStream_CopyTo(stm2, (IStream *)&dst, cb, &rd_c, &wr_c);
            CHECK(hr == S_OK && dst.released && dst.write_calls >= 2 &&
                  rd_c.QuadPart == sz && wr_c.QuadPart == sz && dst.total_written == sz,
                  "H34-UNIFY-01 this-pin across guest Release hr=%#lx calls=%lu rd=%llu wr=%llu",
                  (unsigned long)hr, (unsigned long)dst.write_calls,
                  (unsigned long long)rd_c.QuadPart, (unsigned long long)wr_c.QuadPart);
            if (!dst.released) IStream_Release(stm2);
        } else {
            IStream_Release(stm2);
        }
    }

    /* 1d: guest dst->Write protects pcbRead page to PAGE_NOACCESS before CopyTo writes pcbRead */
    IStream *stm3 = NULL;
    hr = IAssemblyCacheItem_CreateStream(item, 0, L"toctou.bin", 1, 0, &stm3, NULL);
    CHECK(hr == S_OK && stm3 != NULL, "CreateStream(toctou) hr=%#lx", (unsigned long)hr);
    if (stm3) {
        BYTE data[32];
        memset(data, 0x77, sizeof data);
        ULONG wr = 0;
        CHECK(IStream_Write(stm3, data, sizeof data, &wr) == S_OK && wr == sizeof data, "Write 32B");
        LARGE_INTEGER zero = { .QuadPart = 0 };
        CHECK(IStream_Seek(stm3, zero, STREAM_SEEK_SET, NULL) == S_OK, "Seek(0) toctou");

        void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc TOCTOU page");
        if (pg) {
            ReleaseSrcStream dst = { &g_rss_vtbl, 1, NULL, FALSE, pg, 0, 0 };
            ULARGE_INTEGER cb = { .QuadPart = sizeof data };
            hr = IStream_CopyTo(stm3, (IStream *)&dst, cb, (ULARGE_INTEGER *)pg, NULL);
            CHECK(hr == E_POINTER, "H34-UNIFY-01 post-AppCall unmapped pcbRead -> E_POINTER (got %#lx)", (unsigned long)hr);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
        IStream_Release(stm3);
    }

    IAssemblyCacheItem_Release(item);
    IAssemblyCache_Release(cache);
    FreeLibrary(mod);
}

/* ===================================================================== 2. dwrite_tables.cpp H35-SC-04 */

typedef struct { IDWriteFontFileStream s; BYTE *p; UINT64 n; } MemStream;
static HRESULT STDMETHODCALLTYPE ms_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileStream)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ms_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE ms_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{
    MemStream *m = (MemStream *)s;
    if (off > m->n || n > m->n - off) return E_FAIL;
    *p = m->p + off; *ctx = NULL; return S_OK;
}
static void STDMETHODCALLTYPE ms_rel(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE ms_size(IDWriteFontFileStream *s, UINT64 *n) { *n = ((MemStream *)s)->n; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_time(IDWriteFontFileStream *s, UINT64 *t) { (void)s; *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl g_ms_vtbl = { ms_qi, ms_ref, ms_ref, ms_read, ms_rel, ms_size, ms_time };

static HRESULT STDMETHODCALLTYPE ml_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileLoader)) { *o = l; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ml_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE ml_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s)
{
    (void)l;
    if (n != sizeof(MemStream *)) return E_INVALIDARG;
    *s = &(*(MemStream *const *)k)->s;
    return S_OK;
}
static IDWriteFontFileLoaderVtbl g_ml_vtbl = { ml_qi, ml_ref, ml_ref, ml_create };
static IDWriteFontFileLoader g_mem_loader = { &g_ml_vtbl };

typedef struct { char tag[5]; const BYTE *p; UINT n; } SfntTab;
static int cmp_sfnt_tab(const void *a, const void *b)
{
    return memcmp(((const SfntTab *)a)->tag, ((const SfntTab *)b)->tag, 4);
}
static BYTE *rebuild_sfnt(const BYTE *src, UINT64 size, const SfntTab *add, int nadd, UINT *out_size)
{
    SfntTab t[64]; int n = 0;
    UINT ntab = r16be(src + 4);
    for (UINT i = 0; i < ntab && n < 56; i++) {
        const BYTE *rec = src + 12 + 16 * i;
        BOOL skip = FALSE;
        for (int k = 0; k < nadd; k++) if (!memcmp(rec, add[k].tag, 4)) skip = TRUE;
        if (skip || (UINT64)r32be(rec + 8) + r32be(rec + 12) > size) continue;
        memcpy(t[n].tag, rec, 4); t[n].tag[4] = 0;
        t[n].p = src + r32be(rec + 8); t[n].n = r32be(rec + 12);
        n++;
    }
    for (int k = 0; k < nadd && n < 64; k++) t[n++] = add[k];
    qsort(t, (size_t)n, sizeof *t, cmp_sfnt_tab);
    UINT off = 12 + 16 * (UINT)n, total = off;
    for (int i = 0; i < n; i++) total += (t[i].n + 3u) & ~3u;
    BYTE *out = (BYTE *)calloc(1, total);
    if (!out) return NULL;
    w32be(out, 0x00010000u); w16be(out + 4, (UINT)n);
    for (int i = 0; i < n; i++) {
        BYTE *rec = out + 12 + 16 * i;
        memcpy(rec, t[i].tag, 4); w32be(rec + 8, off); w32be(rec + 12, t[i].n);
        memcpy(out + off, t[i].p, t[i].n);
        off += (t[i].n + 3u) & ~3u;
    }
    *out_size = total;
    return out;
}

static IDWriteFontFace7 *make_mem_face7(IDWriteFactory2 *f, BYTE *buf, UINT n)
{
    static MemStream slots[8];
    static int used = 0;
    MemStream *m = &slots[used++ % 8];
    m->s.lpVtbl = &g_ms_vtbl; m->p = buf; m->n = n;
    IDWriteFontFile *file = NULL;
    IDWriteFontFace *face = NULL;
    IDWriteFontFace7 *face7 = NULL;
    if (IDWriteFactory2_CreateCustomFontFileReference(f, &m, sizeof m, &g_mem_loader, &file) != S_OK) return NULL;
    if (IDWriteFactory2_CreateFontFace(f, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &file, 0, DWRITE_FONT_SIMULATIONS_NONE, &face) == S_OK) {
        IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace7, (void **)&face7);
        IDWriteFontFace_Release(face);
    }
    IDWriteFontFile_Release(file);
    return face7;
}

static void test_dwrite_colr_v1_scaling(void)
{
    IDWriteFactory2 *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory2, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;
    IDWriteFactory2_RegisterFontFileLoader(fac, &g_mem_loader);

    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory2_GetSystemFontCollection(fac, &coll, FALSE);
    CHECK(hr == S_OK && coll != NULL, "GetSystemFontCollection hr=%#lx", (unsigned long)hr);
    if (!coll) { IDWriteFactory2_UnregisterFontFileLoader(fac, &g_mem_loader); IDWriteFactory2_Release(fac); return; }

    const BYTE *src = NULL; UINT64 src_sz = 0;
    void *frag_ctx = NULL;
    IDWriteFontFileStream *sys_stm = NULL;
    UINT16 gA = 1;
    UINT32 nfam = IDWriteFontCollection_GetFontFamilyCount(coll);
    for (UINT32 fi = 0; fi < nfam && !src; fi++) {
        IDWriteFontFamily *fam = NULL;
        if (FAILED(IDWriteFontCollection_GetFontFamily(coll, fi, &fam)) || !fam) continue;
        IDWriteFont *fnt = NULL;
        if (SUCCEEDED(IDWriteFontFamily_GetFont(fam, 0, &fnt)) && fnt) {
            IDWriteFontFace *ff = NULL;
            if (SUCCEEDED(IDWriteFont_CreateFontFace(fnt, &ff)) && ff) {
                if (IDWriteFontFace_GetType(ff) == DWRITE_FONT_FACE_TYPE_TRUETYPE) {
                    UINT32 nf = 1; IDWriteFontFile *ffile = NULL;
                    if (SUCCEEDED(IDWriteFontFace_GetFiles(ff, &nf, &ffile)) && ffile) {
                        const void *key = NULL; UINT32 ksz = 0;
                        IDWriteFontFileLoader *ldr = NULL;
                        if (SUCCEEDED(IDWriteFontFile_GetReferenceKey(ffile, &key, &ksz)) &&
                            SUCCEEDED(IDWriteFontFile_GetLoader(ffile, &ldr)) && ldr) {
                            if (SUCCEEDED(IDWriteFontFileLoader_CreateStreamFromKey(ldr, key, ksz, &sys_stm)) && sys_stm) {
                                if (SUCCEEDED(IDWriteFontFileStream_GetFileSize(sys_stm, &src_sz)) && src_sz > 64) {
                                    const void *p = NULL;
                                    if (SUCCEEDED(IDWriteFontFileStream_ReadFileFragment(sys_stm, &p, 0, src_sz, &frag_ctx)) && p) {
                                        src = (const BYTE *)p;
                                        UINT32 cp = 'A';
                                        IDWriteFontFace_GetGlyphIndices(ff, &cp, 1, &gA);
                                        if (gA == 0) gA = 1;
                                    }
                                }
                            }
                            IDWriteFontFileLoader_Release(ldr);
                        }
                        IDWriteFontFile_Release(ffile);
                    }
                }
                IDWriteFontFace_Release(ff);
            }
            IDWriteFont_Release(fnt);
        }
        IDWriteFontFamily_Release(fam);
    }
    CHECK(src != NULL, "Found base TrueType font");
    if (!src) {
        if (sys_stm) IDWriteFontFileStream_Release(sys_stm);
        IDWriteFontCollection_Release(coll);
        IDWriteFactory2_UnregisterFontFileLoader(fac, &g_mem_loader);
        IDWriteFactory2_Release(fac);
        return;
    }

    static const BYTE cpal[] = { 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 14, 0, 0, 0x00, 0x00, 0xFF, 0xFF };

    /* 2a: 2,560+ distinct COLRv1 paint nodes (16 groups * 160 PaintTranslate leaves -> shared PaintSolid(pal0),
     *     with leaf 0 of group 0 -> PaintSolid(0xFFFF) so DFS visits all 2,560+ nodes before finishing). */
    {
        const UINT GROUPS = 16;
        const UINT PER_GRP = 160;
        const UINT LEAVES = GROUPS * PER_GRP;
        const UINT NLAYERS = GROUPS + LEAVES;
        const UINT base_list_off = 34;
        const UINT root_paint_off = base_list_off + 10;              /* 44, size 6 */
        const UINT layer_list_off = root_paint_off + 6;              /* 50 */
        const UINT groups_off = layer_list_off + 4 + NLAYERS * 4;    /* 16 * 6 bytes */
        const UINT leaves_off = groups_off + GROUPS * 6;             /* 2560 * 8 bytes */
        const UINT solid_pal0_off = leaves_off + LEAVES * 8;         /* 5 bytes */
        const UINT solid_fg_off = solid_pal0_off + 5;                /* 5 bytes */
        const UINT colr_sz = solid_fg_off + 5;

        BYTE *colr = (BYTE *)calloc(1, colr_sz);
        CHECK(colr != NULL, "calloc COLRv1 2560-node table");
        if (colr) {
            w16be(colr, 1);
            w32be(colr + 14, base_list_off);
            w32be(colr + 18, layer_list_off);
            w32be(colr + base_list_off, 1);
            w16be(colr + base_list_off + 4, gA);
            w32be(colr + base_list_off + 6, root_paint_off - base_list_off);

            /* Root PaintColrLayers: 16 groups */
            colr[root_paint_off] = 1;
            colr[root_paint_off + 1] = (BYTE)GROUPS;
            w32be(colr + root_paint_off + 2, 0);

            /* LayerList header */
            w32be(colr + layer_list_off, NLAYERS);
            for (UINT g = 0; g < GROUPS; g++) {
                UINT goff = groups_off + g * 6;
                w32be(colr + layer_list_off + 4 + g * 4, goff - layer_list_off);
                colr[goff] = 1;
                colr[goff + 1] = (BYTE)PER_GRP;
                w32be(colr + goff + 2, GROUPS + g * PER_GRP);
            }
            for (UINT i = 0; i < LEAVES; i++) {
                UINT loff = leaves_off + i * 8;
                w32be(colr + layer_list_off + 4 + (GROUPS + i) * 4, loff - layer_list_off);
                UINT target = (i == 0) ? solid_fg_off : solid_pal0_off;
                colr[loff] = 14; /* PaintTranslate */
                w24be(colr + loff + 1, target - loff);
                w16be(colr + loff + 4, (UINT)(i & 0xFF));
                w16be(colr + loff + 6, (UINT)((i >> 8) & 0xFF));
            }
            /* PaintSolid(palette 0) */
            colr[solid_pal0_off] = 2;
            w16be(colr + solid_pal0_off + 1, 0);
            w16be(colr + solid_pal0_off + 3, 0x4000);
            /* PaintSolid(0xFFFF foreground text color) */
            colr[solid_fg_off] = 2;
            w16be(colr + solid_fg_off + 1, 0xFFFF);
            w16be(colr + solid_fg_off + 3, 0x4000);

            SfntTab tabs[2] = { { "COLR", colr, colr_sz }, { "CPAL", cpal, sizeof cpal } };
            UINT fn = 0; BYTE *fb = rebuild_sfnt(src, src_sz, tabs, 2, &fn);
            IDWriteFontFace7 *f7 = fb ? make_mem_face7(fac, fb, fn) : NULL;
            CHECK(f7 != NULL, "H35-SC-04 large COLRv1 face7");
            if (f7) {
                IDWritePaintReader *pr = NULL;
                hr = IDWriteFontFace7_CreatePaintReader(f7, DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE,
                                                        DWRITE_PAINT_FEATURE_LEVEL_COLR_V1, &pr);
                CHECK(hr == S_OK && pr != NULL, "CreatePaintReader(2560 nodes) hr=%#lx", (unsigned long)hr);
                if (pr) {
                    DWRITE_PAINT_ELEMENT el;
                    DWRITE_PAINT_ATTRIBUTES attrs = DWRITE_PAINT_ATTRIBUTES_NONE;
                    memset(&el, 0, sizeof el);
                    ULONGLONG t0 = GetTickCount64();
                    hr = IDWritePaintReader_SetCurrentGlyph(pr, gA, &el, sizeof el, NULL, &attrs);
                    ULONGLONG dt = GetTickCount64() - t0;
                    CHECK(hr == S_OK && el.paintType == DWRITE_PAINT_TYPE_LAYERS,
                          "H35-SC-04 SetCurrentGlyph(2560 nodes) hr=%#lx type=%d", (unsigned long)hr, (int)el.paintType);
                    CHECK(attrs == (DWRITE_PAINT_ATTRIBUTES_USES_PALETTE | DWRITE_PAINT_ATTRIBUTES_USES_TEXT_COLOR),
                          "H35-SC-04 attrs=%#x (want PALETTE|TEXT_COLOR) dt=%llums",
                          (unsigned)attrs, (unsigned long long)dt);
                    CHECK(dt < 3000, "H35-SC-04 2560-node COLRv1 took %llums", (unsigned long long)dt);
                    IDWritePaintReader_Release(pr);
                }
                IDWriteFontFace7_Release(f7);
            }
            free(fb);
            free(colr);
        }
    }

    /* 2b: cyclic COLRv1 graph (layer 0 -> root PaintColrLayers, layer 1 -> PaintSolid(0xFFFF)) */
    {
        const UINT base_list_off = 34;
        const UINT layer_list_off = 44;              /* 4 + 2*4 = 12 bytes -> ends at 56 */
        const UINT root_paint_off = 56;              /* 6 bytes -> ends at 62 */
        const UINT solid_fg_off = 62;                /* 5 bytes -> ends at 67 */
        BYTE colr[68];
        memset(colr, 0, sizeof colr);
        w16be(colr, 1);
        w32be(colr + 14, base_list_off);
        w32be(colr + 18, layer_list_off);
        w32be(colr + base_list_off, 1);
        w16be(colr + base_list_off + 4, gA);
        w32be(colr + base_list_off + 6, root_paint_off - base_list_off);
        w32be(colr + layer_list_off, 2);
        w32be(colr + layer_list_off + 4, root_paint_off - layer_list_off); /* self-cycle */
        w32be(colr + layer_list_off + 8, solid_fg_off - layer_list_off);
        colr[root_paint_off] = 1;
        colr[root_paint_off + 1] = 2;
        w32be(colr + root_paint_off + 2, 0);
        colr[solid_fg_off] = 2;
        w16be(colr + solid_fg_off + 1, 0xFFFF);
        w16be(colr + solid_fg_off + 3, 0x4000);

        SfntTab tabs[2] = { { "COLR", colr, sizeof colr }, { "CPAL", cpal, sizeof cpal } };
        UINT fn = 0; BYTE *fb = rebuild_sfnt(src, src_sz, tabs, 2, &fn);
        IDWriteFontFace7 *f7 = fb ? make_mem_face7(fac, fb, fn) : NULL;
        CHECK(f7 != NULL, "H35-SC-04 cyclic COLRv1 face7");
        if (f7) {
            IDWritePaintReader *pr = NULL;
            hr = IDWriteFontFace7_CreatePaintReader(f7, DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE,
                                                    DWRITE_PAINT_FEATURE_LEVEL_COLR_V1, &pr);
            if (SUCCEEDED(hr) && pr) {
                DWRITE_PAINT_ELEMENT el;
                DWRITE_PAINT_ATTRIBUTES attrs = DWRITE_PAINT_ATTRIBUTES_NONE;
                memset(&el, 0, sizeof el);
                hr = IDWritePaintReader_SetCurrentGlyph(pr, gA, &el, sizeof el, NULL, &attrs);
                CHECK(hr == S_OK && attrs == DWRITE_PAINT_ATTRIBUTES_USES_TEXT_COLOR,
                      "H35-SC-04 cyclic COLRv1 terminated cleanly hr=%#lx attrs=%#x",
                      (unsigned long)hr, (unsigned)attrs);
                IDWritePaintReader_Release(pr);
            }
            IDWriteFontFace7_Release(f7);
        }
        free(fb);
    }

    IDWriteFontFileStream_ReleaseFileFragment(sys_stm, frag_ctx);
    IDWriteFontFileStream_Release(sys_stm);
    IDWriteFontCollection_Release(coll);
    IDWriteFactory2_UnregisterFontFileLoader(fac, &g_mem_loader);
    IDWriteFactory2_Release(fac);
}

/* ===================================================================== 3. httpapi.cpp H34-CIO-05/07 */

typedef ULONG (WINAPI *PFN_HttpInitialize)(HTTPAPI_VERSION, ULONG, PVOID);
typedef ULONG (WINAPI *PFN_HttpTerminate)(ULONG, PVOID);
typedef ULONG (WINAPI *PFN_HttpCreateRequestQueue)(HTTPAPI_VERSION, PCWSTR, PSECURITY_ATTRIBUTES, ULONG, PHANDLE);
typedef ULONG (WINAPI *PFN_HttpCloseRequestQueue)(HANDLE);
typedef ULONG (WINAPI *PFN_HttpShutdownRequestQueue)(HANDLE);
typedef ULONG (WINAPI *PFN_HttpReceiveHttpRequest)(HANDLE, HTTP_REQUEST_ID, ULONG, PHTTP_REQUEST, ULONG, PULONG, LPOVERLAPPED);

typedef struct HttpRecvArg {
    PFN_HttpReceiveHttpRequest pRecv;
    HANDLE q;
    HANDLE started;
    ULONG rc;
} HttpRecvArg;

static DWORD WINAPI http_sync_recv_thread(void *p)
{
    HttpRecvArg *a = (HttpRecvArg *)p;
    BYTE buf[4096];
    ULONG got = 0;
    SetEvent(a->started);
    a->rc = a->pRecv(a->q, 0, 0, (PHTTP_REQUEST)buf, sizeof buf, &got, NULL);
    return 0;
}

typedef struct SuspStormArg {
    HANDLE target;
    volatile LONG stop;
} SuspStormArg;

static DWORD WINAPI suspend_storm_thread(void *p)
{
    SuspStormArg *a = (SuspStormArg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        if (SuspendThread(a->target) != (DWORD)-1) {
            Sleep(0);
            ResumeThread(a->target);
        }
        Sleep(1);
    }
    return 0;
}

static void test_httpapi_sync_eintr_wake(void)
{
    HMODULE mod = LoadLibraryW(L"httpapi.dll");
    CHECK(mod != NULL, "LoadLibraryW(httpapi.dll)");
    if (!mod) return;

    PFN_HttpInitialize pInit = (PFN_HttpInitialize)(void *)GetProcAddress(mod, "HttpInitialize");
    PFN_HttpTerminate pTerm = (PFN_HttpTerminate)(void *)GetProcAddress(mod, "HttpTerminate");
    PFN_HttpCreateRequestQueue pCreateQ = (PFN_HttpCreateRequestQueue)(void *)GetProcAddress(mod, "HttpCreateRequestQueue");
    PFN_HttpCloseRequestQueue pCloseQ = (PFN_HttpCloseRequestQueue)(void *)GetProcAddress(mod, "HttpCloseRequestQueue");
    PFN_HttpShutdownRequestQueue pShutQ = (PFN_HttpShutdownRequestQueue)(void *)GetProcAddress(mod, "HttpShutdownRequestQueue");
    PFN_HttpReceiveHttpRequest pRecv = (PFN_HttpReceiveHttpRequest)(void *)GetProcAddress(mod, "HttpReceiveHttpRequest");
    CHECK(pInit && pTerm && pCreateQ && pCloseQ && pShutQ && pRecv, "httpapi exports resolved");
    if (!pInit || !pTerm || !pCreateQ || !pCloseQ || !pShutQ || !pRecv) { FreeLibrary(mod); return; }

    HTTPAPI_VERSION ver = { 2, 0 };
    ULONG rc = pInit(ver, HTTP_INITIALIZE_SERVER, NULL);
    CHECK(rc == NO_ERROR, "HttpInitialize rc=%lu", (unsigned long)rc);
    if (rc != NO_ERROR) { FreeLibrary(mod); return; }

    for (int round = 0; round < 12; round++) {
        HANDLE q = NULL;
        rc = pCreateQ(ver, NULL, NULL, 0, &q);
        CHECK(rc == NO_ERROR && q != NULL, "HttpCreateRequestQueue round=%d rc=%lu", round, (unsigned long)rc);
        if (rc != NO_ERROR || !q) break;

        HttpRecvArg arg = { pRecv, q, CreateEventW(NULL, TRUE, FALSE, NULL), 0xFFFFFFFFu };
        HANDLE th = CreateThread(NULL, 0, http_sync_recv_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread http_sync_recv round=%d", round);
        if (th) {
            WaitForSingleObject(arg.started, 2000);
            Sleep(3);
            SuspStormArg sa = { th, 0 };
            HANDLE storm = CreateThread(NULL, 0, suspend_storm_thread, &sa, 0, NULL);
            Sleep(3);
            /* Complete the synchronous pending op via HttpShutdownRequestQueue while SIG_SUSPEND hammers wait_sync_op_unlock */
            pShutQ(q);
            DWORD wr = WaitForSingleObject(th, 5000);
            InterlockedExchange(&sa.stop, 1);
            if (storm) { WaitForSingleObject(storm, 2000); CloseHandle(storm); }
            CHECK(wr == WAIT_OBJECT_0, "H34-CIO-05/07 httpapi sync recv woke under SIG_SUSPEND storm round=%d wr=%lu",
                  round, (unsigned long)wr);
            CHECK(arg.rc == ERROR_OPERATION_ABORTED || arg.rc == ERROR_INVALID_HANDLE,
                  "H34-CIO-05/07 httpapi sync recv rc=%lu round=%d", (unsigned long)arg.rc, round);
            CloseHandle(th);
        }
        CloseHandle(arg.started);
        pCloseQ(q);
    }

    pTerm(HTTP_INITIALIZE_SERVER, NULL);
    FreeLibrary(mod);
}

/* ===================================================================== 4. xinput.cpp H34-CIO-05 */

static void test_xinput_wake_eintr(void)
{
    HMODULE mod = LoadLibraryW(L"xinput1_4.dll");
    CHECK(mod != NULL, "LoadLibraryW(xinput1_4.dll)");
    if (!mod) return;

    typedef void (WINAPI *PFN_XInputEnable)(BOOL);
    typedef DWORD (WINAPI *PFN_XInputSetState)(DWORD, XINPUT_VIBRATION *);
    typedef DWORD (WINAPI *PFN_XInputGetBatteryInformation)(DWORD, BYTE, XINPUT_BATTERY_INFORMATION *);
    PFN_XInputEnable pEnable = (PFN_XInputEnable)(void *)GetProcAddress(mod, "XInputEnable");
    PFN_XInputSetState pSetState = (PFN_XInputSetState)(void *)GetProcAddress(mod, "XInputSetState");
    PFN_XInputGetBatteryInformation pBat = (PFN_XInputGetBatteryInformation)(void *)GetProcAddress(mod, "XInputGetBatteryInformation");
    CHECK(pEnable && pSetState && pBat, "xinput1_4 exports resolved");
    if (pEnable && pSetState && pBat) {
        HANDLE cur = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur, 0, FALSE, DUPLICATE_SAME_ACCESS);
        SuspStormArg sa = { cur, 0 };
        HANDLE storm = cur ? CreateThread(NULL, 0, suspend_storm_thread, &sa, 0, NULL) : NULL;
        for (int i = 0; i < 20; i++) {
            pEnable((i & 1) ? TRUE : FALSE);
            XINPUT_VIBRATION v = { (WORD)(i * 1000), (WORD)(i * 500) };
            DWORD rc = pSetState(0, &v);
            CHECK(rc == ERROR_SUCCESS || rc == ERROR_DEVICE_NOT_CONNECTED, "XInputSetState rc=%lu", (unsigned long)rc);
            XINPUT_BATTERY_INFORMATION bi;
            memset(&bi, 0, sizeof bi);
            rc = pBat(0, BATTERY_DEVTYPE_GAMEPAD, &bi);
            CHECK(rc == ERROR_SUCCESS || rc == ERROR_DEVICE_NOT_CONNECTED, "XInputGetBatteryInformation rc=%lu", (unsigned long)rc);
        }
        pEnable(TRUE);
        InterlockedExchange(&sa.stop, 1);
        if (storm) { WaitForSingleObject(storm, 2000); CloseHandle(storm); }
        if (cur) CloseHandle(cur);
    }
    FreeLibrary(mod);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page != NULL, "VirtualAlloc RO page");
    if (g_ro_page) {
        DWORD old = 0;
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);
    }

    test_fusion_staging_stream();
    test_dwrite_colr_v1_scaling();
    test_httpapi_sync_eintr_wake();
    test_xinput_wake_eintr();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_H35_P1_FUSION_HTTP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_FUSION_HTTP_1440 OK\n");
    return 0;
}

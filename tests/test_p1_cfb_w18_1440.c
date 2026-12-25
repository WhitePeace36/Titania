/* W18-1 (P1): Direct-mode Compound File full-disk / capped-ILockBytes corruption regression test.
 * Verifies that STG_E_MEDIUMFULL during direct-mode FAT growth, mini-stream growth, mini->FAT
 * migration, SetSize, and metadata flush leaves in-memory state rolled back and on-disk CFB
 * intact (reopening via StgOpenStorageOnILockBytes returns S_OK, never STG_E_DOCFILECORRUPT,
 * with all previously committed streams bit-for-bit intact). */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define HR(e, want) do { HRESULT h_ = (e); CHECK(h_ == (HRESULT)(want), "%s = 0x%08lx, want 0x%08lx", #e, (unsigned long)h_, (unsigned long)(want)); } while (0)

#define DIR_RW (STGM_DIRECT | STGM_READWRITE | STGM_SHARE_EXCLUSIVE)
#define DIR_RD (STGM_DIRECT | STGM_READ | STGM_SHARE_EXCLUSIVE)

typedef struct cap_disk cap_disk;
struct cap_disk {
    ILockBytes iface;
    LONG refs;
    BYTE *buf;
    ULONG size;
    ULONG alloc;
    ULONG cap;
    int sparse_setsize; /* 1: SetSize succeeds like Linux sparse ftruncate, WriteAt enforces cap */
    HRESULT (*on_write)(cap_disk *d, ULONGLONG at, ULONG n);
};

static cap_disk *cd(ILockBytes *i) { return (cap_disk *)i; }

static HRESULT WINAPI cd_qi(ILockBytes *i, REFIID r, void **o)
{
    if (!IsEqualIID(r, &IID_IUnknown) && !IsEqualIID(r, &IID_ILockBytes)) { *o = NULL; return E_NOINTERFACE; }
    cd(i)->refs++; *o = i; return S_OK;
}
static ULONG WINAPI cd_addref(ILockBytes *i) { return ++cd(i)->refs; }
static ULONG WINAPI cd_release(ILockBytes *i) { return --cd(i)->refs; }

static HRESULT cd_grow(cap_disk *d, ULONG need)
{
    if (need > d->alloc) {
        ULONG na = d->alloc ? d->alloc : 4096;
        while (na < need) na *= 2;
        BYTE *nb = (BYTE *)realloc(d->buf, na);
        if (!nb) return STG_E_INSUFFICIENTMEMORY;
        d->buf = nb;
        d->alloc = na;
    }
    if (need > d->size) memset(d->buf + d->size, 0, need - d->size);
    d->size = need;
    return S_OK;
}

static HRESULT WINAPI cd_read(ILockBytes *i, ULARGE_INTEGER at, void *b, ULONG n, ULONG *got)
{
    cap_disk *d = cd(i);
    ULONG k = at.QuadPart >= d->size ? 0 : (d->size - at.LowPart < n ? d->size - at.LowPart : n);
    if (k) memcpy(b, d->buf + at.LowPart, k);
    if (got) *got = k;
    return S_OK;
}

static HRESULT WINAPI cd_setsize(ILockBytes *i, ULARGE_INTEGER n)
{
    cap_disk *d = cd(i);
    if (!d->sparse_setsize && n.QuadPart > d->cap) return STG_E_MEDIUMFULL;
    if (n.QuadPart > 0x10000000ULL) return STG_E_MEDIUMFULL;
    if (n.LowPart > d->size) return cd_grow(d, n.LowPart);
    d->size = n.LowPart;
    return S_OK;
}

static HRESULT WINAPI cd_write(ILockBytes *i, ULARGE_INTEGER at, const void *b, ULONG n, ULONG *put)
{
    cap_disk *d = cd(i);
    if (put) *put = 0;
    if (d->on_write) {
        HRESULT hr = d->on_write(d, at.QuadPart, n);
        if (FAILED(hr)) return hr;
    }
    if (at.QuadPart + n < at.QuadPart || at.QuadPart + n > d->cap) return STG_E_MEDIUMFULL;
    if (at.LowPart + n > d->size) {
        HRESULT hr = cd_grow(d, at.LowPart + n);
        if (FAILED(hr)) return hr;
    }
    if (n) memcpy(d->buf + at.LowPart, b, n);
    if (put) *put = n;
    return S_OK;
}

static HRESULT WINAPI cd_flush(ILockBytes *i) { (void)i; return S_OK; }
static HRESULT WINAPI cd_lock(ILockBytes *i, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t) { (void)i; (void)a; (void)b; (void)t; return STG_E_INVALIDFUNCTION; }
static HRESULT WINAPI cd_stat(ILockBytes *i, STATSTG *s, DWORD f)
{
    (void)f;
    memset(s, 0, sizeof *s);
    s->type = STGTY_LOCKBYTES;
    s->cbSize.QuadPart = cd(i)->size;
    return S_OK;
}

static ILockBytesVtbl cd_vtbl = {
    cd_qi, cd_addref, cd_release, cd_read, cd_write, cd_flush, cd_setsize, cd_lock, cd_lock, cd_stat
};

static BYTE g_small[500];
static BYTE g_big[5000];
static BYTE g_s3[300];
static BYTE g_tiny[200];
static BYTE g_junk[16384];

static void init_patterns(void)
{
    unsigned i;
    for (i = 0; i < sizeof g_small; i++) g_small[i] = (BYTE)((i * 13 + 7) & 0xFF);
    for (i = 0; i < sizeof g_big; i++) g_big[i] = (BYTE)((i * 29 + 3) & 0xFF);
    for (i = 0; i < sizeof g_s3; i++) g_s3[i] = (BYTE)((i * 17 + 11) & 0xFF);
    for (i = 0; i < sizeof g_tiny; i++) g_tiny[i] = (BYTE)((i * 41 + 5) & 0xFF);
    memset(g_junk, 0xEE, sizeof g_junk);
}

static void disk_init(cap_disk *d, int sparse_setsize)
{
    memset(d, 0, sizeof *d);
    d->iface.lpVtbl = &cd_vtbl;
    d->refs = 1;
    d->cap = 0xFFFFFFFFu;
    d->sparse_setsize = sparse_setsize;
}

static void put_stream(IStorage *stg, const WCHAR *name, const BYTE *data, ULONG len)
{
    IStream *s = NULL;
    ULONG w = 0;
    HR(IStorage_CreateStream(stg, name, STGM_CREATE | DIR_RW, 0, 0, &s), S_OK);
    if (s) {
        HR(IStream_Write(s, data, len, &w), S_OK);
        CHECK(w == len, "short write %lu != %lu", (unsigned long)w, (unsigned long)len);
        IStream_Release(s);
    }
}

static int check_stream_eq(IStorage *stg, const WCHAR *name, const BYTE *want, ULONG len, const char *ctx)
{
    IStream *s = NULL;
    HRESULT hr = IStorage_OpenStream(stg, name, NULL, DIR_RD, 0, &s);
    if (hr != S_OK) {
        CHECK(0, "%s: OpenStream(%ls) = 0x%08lx", ctx, name, (unsigned long)hr);
        return 0;
    }
    STATSTG st = { 0 };
    HR(IStream_Stat(s, &st, STATFLAG_NONAME), S_OK);
    BYTE *buf = (BYTE *)malloc(len + 16);
    ULONG got = 0;
    hr = IStream_Read(s, buf, len + 16, &got);
    IStream_Release(s);
    int ok = (hr == S_OK || hr == S_FALSE) && st.cbSize.QuadPart == len && got == len && (!len || memcmp(buf, want, len) == 0);
    CHECK(ok, "%s: stream %ls mismatch (hr=0x%08lx stat=%llu got=%lu want=%lu)",
          ctx, name, (unsigned long)hr, (unsigned long long)st.cbSize.QuadPart, (unsigned long)got, (unsigned long)len);
    free(buf);
    return ok;
}

static void check_open_stream_eq(IStream *s, const BYTE *want, ULONG len, const char *ctx)
{
    LARGE_INTEGER z = { { 0, 0 } };
    STATSTG st = { 0 };
    ULONG got = 0;
    BYTE *buf = (BYTE *)malloc(len + 16);
    HR(IStream_Stat(s, &st, STATFLAG_NONAME), S_OK);
    HR(IStream_Seek(s, z, STREAM_SEEK_SET, NULL), S_OK);
    HRESULT hr = IStream_Read(s, buf, len + 16, &got);
    CHECK((hr == S_OK || hr == S_FALSE) && st.cbSize.QuadPart == len && got == len && (!len || memcmp(buf, want, len) == 0),
          "%s: in-session stream mismatch (hr=0x%08lx stat=%llu got=%lu want=%lu)",
          ctx, (unsigned long)hr, (unsigned long long)st.cbSize.QuadPart, (unsigned long)got, (unsigned long)len);
    free(buf);
}

static IStorage *seed_doc(cap_disk *d, int sparse_setsize, int add_s3)
{
    IStorage *root = NULL;
    disk_init(d, sparse_setsize);
    HR(StgCreateDocfileOnILockBytes(&d->iface, STGM_CREATE | DIR_RW, 0, &root), S_OK);
    put_stream(root, L"small", g_small, sizeof g_small);
    put_stream(root, L"big", g_big, sizeof g_big);
    if (add_s3) put_stream(root, L"s3", g_s3, sizeof g_s3);
    HR(IStorage_Commit(root, STGC_DEFAULT), S_OK);
    return root;
}

static void verify_reopen(cap_disk *d, int has_s3, int has_tiny, int has_empty_huge, const char *ctx)
{
    IStorage *r = NULL;
    HRESULT hr = StgOpenStorageOnILockBytes(&d->iface, NULL, DIR_RD, NULL, 0, &r);
    CHECK(hr == S_OK && r != NULL, "%s: StgOpenStorageOnILockBytes(RD) = 0x%08lx (want S_OK, never STG_E_DOCFILECORRUPT)", ctx, (unsigned long)hr);
    if (r) {
        check_stream_eq(r, L"small", g_small, sizeof g_small, ctx);
        check_stream_eq(r, L"big", g_big, sizeof g_big, ctx);
        if (has_s3) check_stream_eq(r, L"s3", g_s3, sizeof g_s3, ctx);
        if (has_tiny) check_stream_eq(r, L"tiny", g_tiny, sizeof g_tiny, ctx);
        if (has_empty_huge) check_stream_eq(r, L"huge", g_tiny, 0, ctx);
        IStorage_Release(r);
    }
    /* Also verify check_writable() passes on reopen */
    r = NULL;
    hr = StgOpenStorageOnILockBytes(&d->iface, NULL, DIR_RW, NULL, 0, &r);
    CHECK(hr == S_OK && r != NULL, "%s: StgOpenStorageOnILockBytes(RW) = 0x%08lx", ctx, (unsigned long)hr);
    if (r) IStorage_Release(r);
}

static void test_fat_append_full(void)
{
    cap_disk d;
    IStorage *root = seed_doc(&d, 0, 0);
    IStream *s = NULL;
    LARGE_INTEGER end = { { 0, 0 } };
    ULONG w = 0;
    d.cap = d.size + 1024; /* 2 free sectors: mid-growth failure */
    HR(IStorage_OpenStream(root, L"big", NULL, DIR_RW, 0, &s), S_OK);
    HR(IStream_Seek(s, end, STREAM_SEEK_END, NULL), S_OK);
    HR(IStream_Write(s, g_junk, 8192, &w), STG_E_MEDIUMFULL);
    check_open_stream_eq(s, g_big, sizeof g_big, "fat_append_full");
    IStream_Release(s);
    IStorage_Release(root);
    verify_reopen(&d, 0, 0, 0, "fat_append_full");
    CHECK(d.refs == 1, "fat_append_full: refs=%ld", d.refs);
    free(d.buf);
}

static void test_fat_overwrite_grow_full(void)
{
    cap_disk d;
    IStorage *root = seed_doc(&d, 0, 0);
    IStream *s = NULL;
    ULONG w = 0;
    d.cap = d.size + 1024;
    HR(IStorage_OpenStream(root, L"big", NULL, DIR_RW, 0, &s), S_OK);
    /* Write from offset 0 extending past old size (5000 -> 12000): must not clobber [0..5000) */
    HR(IStream_Write(s, g_junk, 12000, &w), STG_E_MEDIUMFULL);
    check_open_stream_eq(s, g_big, sizeof g_big, "fat_overwrite_grow_full");
    IStream_Release(s);
    IStorage_Release(root);
    verify_reopen(&d, 0, 0, 0, "fat_overwrite_grow_full");
    free(d.buf);
}

static void test_fat_setsize_full(void)
{
    cap_disk d;
    IStorage *root = seed_doc(&d, 0, 0);
    IStream *s = NULL;
    ULARGE_INTEGER sz = { { 16384, 0 } };
    d.cap = d.size + 1024;
    HR(IStorage_OpenStream(root, L"big", NULL, DIR_RW, 0, &s), S_OK);
    HR(IStream_SetSize(s, sz), STG_E_MEDIUMFULL);
    check_open_stream_eq(s, g_big, sizeof g_big, "fat_setsize_full");
    IStream_Release(s);
    IStorage_Release(root);
    verify_reopen(&d, 0, 0, 0, "fat_setsize_full");
    free(d.buf);
}

static void test_mini_grow_full(void)
{
    cap_disk d;
    IStorage *root = seed_doc(&d, 0, 0);
    IStream *s = NULL;
    LARGE_INTEGER end = { { 0, 0 } };
    ULARGE_INTEGER sz = { { 3000, 0 } };
    ULONG w = 0;
    d.cap = d.size + 512; /* 1 free sector: root mini-stream grows mid-way then hits cap */
    HR(IStorage_OpenStream(root, L"small", NULL, DIR_RW, 0, &s), S_OK);
    HR(IStream_Seek(s, end, STREAM_SEEK_END, NULL), S_OK);
    HR(IStream_Write(s, g_junk, 2500, &w), STG_E_MEDIUMFULL);
    check_open_stream_eq(s, g_small, sizeof g_small, "mini_grow_write_full");
    HR(IStream_SetSize(s, sz), STG_E_MEDIUMFULL);
    check_open_stream_eq(s, g_small, sizeof g_small, "mini_grow_setsize_full");
    IStream_Release(s);
    IStorage_Release(root);
    verify_reopen(&d, 0, 0, 0, "mini_grow_full");
    free(d.buf);
}

static void test_mini_to_fat_mid_full(void)
{
    cap_disk d;
    IStorage *root = seed_doc(&d, 0, 0);
    IStream *s = NULL;
    LARGE_INTEGER z = { { 0, 0 } };
    ULONG w = 0;
    /* 3 free sectors (1536 B): enough for initial 500 B copy to FAT sector 0, fails mid-Write */
    d.cap = d.size + 1536;
    HR(IStorage_OpenStream(root, L"small", NULL, DIR_RW, 0, &s), S_OK);
    HR(IStream_Seek(s, z, STREAM_SEEK_END, NULL), S_OK);
    HR(IStream_Write(s, g_junk, 5500, &w), STG_E_MEDIUMFULL);
    check_open_stream_eq(s, g_small, sizeof g_small, "mini_to_fat_append_full");
    HR(IStream_Seek(s, z, STREAM_SEEK_SET, NULL), S_OK);
    HR(IStream_Write(s, g_junk, 6000, &w), STG_E_MEDIUMFULL);
    check_open_stream_eq(s, g_small, sizeof g_small, "mini_to_fat_overwrite_full");
    IStream_Release(s);
    IStorage_Release(root);
    verify_reopen(&d, 0, 0, 0, "mini_to_fat_mid_full");
    free(d.buf);
}

static void test_flush_new_dir_sector_full(int sparse_setsize)
{
    cap_disk d;
    const char *ctx = sparse_setsize ? "flush_dir_sparse_full" : "flush_dir_capped_full";
    /* Root + small + big + s3 fills all 4 entries of dir_secs[0] */
    IStorage *root = seed_doc(&d, sparse_setsize, 1);
    IStream *s = NULL;
    d.cap = d.size; /* 0 bytes free: s4 allocates dir_secs[1] beyond cap */
    HRESULT hr = IStorage_CreateStream(root, L"s4", STGM_CREATE | DIR_RW, 0, 0, &s);
    if (SUCCEEDED(hr) && s) {
        IStream_Release(s);
        HR(IStorage_Commit(root, STGC_DEFAULT), STG_E_MEDIUMFULL);
    } else {
        CHECK(hr == STG_E_MEDIUMFULL, "%s: CreateStream = 0x%08lx", ctx, (unsigned long)hr);
    }
    IStorage_Release(root);
    verify_reopen(&d, 1, 0, 0, ctx);
    free(d.buf);
}

static void test_recover_and_commit_small_after_full(void)
{
    cap_disk d;
    IStorage *root = seed_doc(&d, 0, 0);
    IStream *huge = NULL;
    ULONG w = 0;
    d.cap = d.size + 2048; /* 4 sectors free */
    HR(IStorage_CreateStream(root, L"huge", STGM_CREATE | DIR_RW, 0, 0, &huge), S_OK);
    HR(IStream_Write(huge, g_junk, 16384, &w), STG_E_MEDIUMFULL);
    check_open_stream_eq(huge, g_tiny, 0, "recover_huge_zero");
    IStream_Release(huge);
    /* Now write a small stream that fits and commit: must succeed cleanly */
    put_stream(root, L"tiny", g_tiny, sizeof g_tiny);
    HR(IStorage_Commit(root, STGC_DEFAULT), S_OK);
    IStorage_Release(root);
    verify_reopen(&d, 0, 1, 1, "recover_and_commit_small");
    free(d.buf);
}

/* Review Finding 1: direct-mode v3 FAT -> mini shrink (4096 -> 4095) with no mini-streams yet and 0 free bytes
 * must NOT overwrite old FAT sectors before mini copy completes. */
static void test_fat_to_mini_shrink_full(void)
{
    cap_disk d;
    IStorage *root = NULL, *r = NULL;
    IStream *s = NULL;
    BYTE blk[4096];
    ULARGE_INTEGER sz = { { 4095, 0 } };
    unsigned i;
    for (i = 0; i < 4096; i++) blk[i] = (BYTE)(((i / 512) + 1) * 31 + (i & 31));
    disk_init(&d, 0);
    HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | DIR_RW, 0, &root), S_OK);
    put_stream(root, L"only4k", blk, sizeof blk);
    HR(IStorage_Commit(root, STGC_DEFAULT), S_OK);
    d.cap = d.size; /* 0 free bytes, no minifat_secs or dir[0] mini stream yet */
    HR(IStorage_OpenStream(root, L"only4k", NULL, DIR_RW, 0, &s), S_OK);
    HR(IStream_SetSize(s, sz), STG_E_MEDIUMFULL);
    check_open_stream_eq(s, blk, sizeof blk, "fat_to_mini_shrink_in_session");
    IStream_Release(s);
    IStorage_Release(root);
    HR(StgOpenStorageOnILockBytes(&d.iface, NULL, DIR_RD, NULL, 0, &r), S_OK);
    if (r) {
        check_stream_eq(r, L"only4k", blk, sizeof blk, "fat_to_mini_shrink_reopen");
        IStorage_Release(r);
    }
    r = NULL;
    HR(StgOpenStorageOnILockBytes(&d.iface, NULL, DIR_RW, NULL, 0, &r), S_OK);
    if (r) IStorage_Release(r);
    free(d.buf);
}

/* Review Finding 2: reentrant WriteAt destroying + recreating stream in the same directory slot (ABA)
 * must NOT cause rollback to attach the destroyed stream's old_chain onto the brand-new stream. */
static IStorage *g_aba_root;
static int g_aba_fired;
static HRESULT aba_on_write(cap_disk *d, ULONGLONG at, ULONG n)
{
    (void)d; (void)at; (void)n;
    if (!g_aba_fired) {
        IStream *fresh = NULL;
        g_aba_fired = 1;
        HR(IStorage_DestroyElement(g_aba_root, L"victim"), S_OK);
        HR(IStorage_CreateStream(g_aba_root, L"fresh", STGM_CREATE | DIR_RW, 0, 0, &fresh), S_OK);
        if (fresh) IStream_Release(fresh);
        return STG_E_MEDIUMFULL;
    }
    return S_OK;
}

static void test_reentrant_destroy_recreate_aba(void)
{
    cap_disk d;
    IStorage *root = seed_doc(&d, 0, 0);
    IStream *s = NULL;
    ULONG w = 0;
    put_stream(root, L"victim", g_small, sizeof g_small);
    HR(IStorage_Commit(root, STGC_DEFAULT), S_OK);
    HR(IStorage_OpenStream(root, L"victim", NULL, DIR_RW, 0, &s), S_OK);
    g_aba_root = root;
    g_aba_fired = 0;
    d.on_write = aba_on_write;
    /* mini -> FAT growth triggers WriteAt -> reentrantly destroys victim & creates empty fresh in same slot -> fails */
    HR(IStream_Write(s, g_junk, 5000, &w), STG_E_MEDIUMFULL);
    d.on_write = NULL;
    CHECK(g_aba_fired == 1, "aba_on_write did not fire");
    IStream_Release(s);
    HR(IStorage_Commit(root, STGC_DEFAULT), S_OK);
    IStorage_Release(root);
    {
        IStorage *r = NULL;
        HR(StgOpenStorageOnILockBytes(&d.iface, NULL, DIR_RD, NULL, 0, &r), S_OK);
        if (r) {
            check_stream_eq(r, L"small", g_small, sizeof g_small, "aba_reopen");
            check_stream_eq(r, L"big", g_big, sizeof g_big, "aba_reopen");
            check_stream_eq(r, L"fresh", g_tiny, 0, "aba_fresh_must_stay_empty");
            IStorage_Release(r);
        }
        r = NULL;
        HR(StgOpenStorageOnILockBytes(&d.iface, NULL, DIR_RW, NULL, 0, &r), S_OK);
        if (r) IStorage_Release(r);
    }
    free(d.buf);
}

/* Review Finding 3: reentrant Commit() during growth that added a DIFAT sector, followed by STG_E_MEDIUMFULL
 * rollback, must keep hdr_dirty = true so the next flush rewrites DIFAT[0]'s next pointer without leaving
 * a dangling DIFAT sector on disk. */
static IStorage *g_difat_root;
static int g_difat_phase;
static HRESULT difat_on_write(cap_disk *d, ULONGLONG at, ULONG n)
{
    (void)d; (void)at; (void)n;
    if (g_difat_phase == 1) {
        g_difat_phase = 2;
        HR(IStorage_Commit(g_difat_root, STGC_DEFAULT), S_OK);
        g_difat_phase = 3;
        return S_OK;
    }
    if (g_difat_phase == 3) {
        g_difat_phase = 4;
        return STG_E_MEDIUMFULL;
    }
    return S_OK;
}

static void test_reentrant_commit_difat_rollback(void)
{
    cap_disk d;
    IStorage *root = NULL, *r = NULL;
    IStream *s = NULL;
    /* 236 FAT sectors (109 header + 127 in difat_secs[0]) * 128 sectors/FAT * 512 B ~= 15.46 MB;
     * fill 235 FAT sectors (~15.3 MB) first so growing by 256 KB crosses into difat_secs[1]. */
    const ULONG base_len = 235u * 127u * 512u;
    const ULONG grow_len = 256u * 1024u;
    BYTE *buf = (BYTE *)calloc(1, base_len);
    ULONG w = 0;
    CHECK(buf != NULL, "oom");
    if (!buf) return;
    buf[0] = 0x5A;
    buf[base_len - 1] = 0xA5;
    disk_init(&d, 0);
    HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | DIR_RW, 0, &root), S_OK);
    HR(IStorage_CreateStream(root, L"huge_base", STGM_CREATE | DIR_RW, 0, 0, &s), S_OK);
    HR(IStream_Write(s, buf, base_len, &w), S_OK);
    CHECK(w == base_len, "base write short");
    HR(IStorage_Commit(root, STGC_DEFAULT), S_OK);
    /* Grow by 256 KB to push fat_secs past 236 (allocating difat_secs[1]); first WriteAt commits, next fails */
    g_difat_root = root;
    g_difat_phase = 1;
    d.on_write = difat_on_write;
    HR(IStream_Write(s, buf, grow_len, &w), STG_E_MEDIUMFULL);
    d.on_write = NULL;
    CHECK(g_difat_phase == 4, "difat_on_write phase=%d", g_difat_phase);
    IStream_Release(s);
    HR(IStorage_Commit(root, STGC_DEFAULT), S_OK);
    IStorage_Release(root);
    /* Verify DIFAT[0]'s next pointer on disk was rewritten to ENDOFCHAIN (0xFFFFFFFE), not left dangling */
    {
        DWORD difat0 = 0, difat0_next = 0;
        memcpy(&difat0, d.buf + 0x44, 4);
        CHECK(difat0 < 0xFFFFFFF0u && ((ULONGLONG)(difat0 + 2) * 512u) <= d.size, "difat0=%lu out of bounds (size=%lu)", (unsigned long)difat0, (unsigned long)d.size);
        if (difat0 < 0xFFFFFFF0u && ((ULONGLONG)(difat0 + 2) * 512u) <= d.size) {
            memcpy(&difat0_next, d.buf + (difat0 + 1) * 512u + 508u, 4);
            CHECK(difat0_next == 0xFFFFFFFEu, "difat0 next=0x%08lx, want ENDOFCHAIN (0xFFFFFFFE)", (unsigned long)difat0_next);
        }
    }
    HR(StgOpenStorageOnILockBytes(&d.iface, NULL, DIR_RD, NULL, 0, &r), S_OK);
    if (r) {
        IStream *rs = NULL;
        STATSTG st = { 0 };
        BYTE first = 0, last = 0;
        LARGE_INTEGER pos;
        HR(IStorage_OpenStream(r, L"huge_base", NULL, DIR_RD, 0, &rs), S_OK);
        if (rs) {
            HR(IStream_Stat(rs, &st, STATFLAG_NONAME), S_OK);
            CHECK(st.cbSize.QuadPart == base_len, "difat_rollback size=%llu want=%lu", (unsigned long long)st.cbSize.QuadPart, (unsigned long)base_len);
            HR(IStream_Read(rs, &first, 1, &w), S_OK);
            pos.QuadPart = base_len - 1;
            HR(IStream_Seek(rs, pos, STREAM_SEEK_SET, NULL), S_OK);
            HR(IStream_Read(rs, &last, 1, &w), S_OK);
            CHECK(first == 0x5A && last == 0xA5, "difat_rollback sentinel %02x/%02x", first, last);
            IStream_Release(rs);
        }
        IStorage_Release(r);
    }
    r = NULL;
    HR(StgOpenStorageOnILockBytes(&d.iface, NULL, DIR_RW, NULL, 0, &r), S_OK);
    if (r) IStorage_Release(r);
    free(buf);
    free(d.buf);
}

int main(void)
{
    init_patterns();
    HR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_OK);

    test_fat_append_full();
    test_fat_overwrite_grow_full();
    test_fat_setsize_full();
    test_mini_grow_full();
    test_mini_to_fat_mid_full();
    test_flush_new_dir_sector_full(0);
    test_flush_new_dir_sector_full(1);
    test_recover_and_commit_small_after_full();
    test_fat_to_mini_shrink_full();
    test_reentrant_destroy_recreate_aba();
    test_reentrant_commit_difat_rollback();

    CoUninitialize();
    if (g_fails) {
        printf("TEST_P1_CFB_W18_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P1_CFB_W18_1440 OK\n");
    return 0;
}

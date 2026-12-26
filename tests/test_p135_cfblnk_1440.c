/*
 * Regression test for Push 135:
 * 1. GOLDEN-RED-CFB-H9H4 (src/cfb.cpp): CFB v3 huge nfat (> 2 GiB v3 format limit)
 *    rejected upfront with STG_E_INSUFFICIENTMEMORY at read_calls == 1 (header only),
 *    while valid CFB v3 storages still open/read normally.
 * 2. src/lnk.cpp: remove artificial count < 64 extra-data-block cap (parse >64 blocks
 *    including trailing EnvironmentVariableDataBlock and custom blocks + dedup update)
 *    and remove artificial path.size() > 0x2000 IDList cap (bound only by 16-bit wire
 *    format 0xFFFF limit).
 * 3. src/process.cpp: tt_w2u / tt_u2w int-overflow guards (wl > INT_MAX/3, sl >= INT_MAX),
 *    OOM NULL checks, empty-string handling, unpaired surrogate roundtrip, and concurrent
 *    TOCTOU mutation safety.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }

/* =========================================================================
 * 1. CFB v3 / v4 upfront format-limit rejection at read_calls == 1
 * ========================================================================= */
typedef struct mock_cfb_lb {
    const ILockBytesVtbl *lpVtbl;
    uint16_t major;
    uint16_t shift;
    uint32_t nfat;
    uint64_t fsize;
    int read_calls;
} mock_cfb_lb;

static HRESULT WINAPI mlb_qi(ILockBytes *s, REFIID r, void **pp)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ILockBytes)) { *pp = s; return S_OK; }
    *pp = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mlb_addref(ILockBytes *s) { (void)s; return 2; }
static ULONG WINAPI mlb_release(ILockBytes *s) { (void)s; return 1; }
static HRESULT WINAPI mlb_readat(ILockBytes *self, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    mock_cfb_lb *m = (mock_cfb_lb *)self;
    m->read_calls++;
    memset(pv, 0, cb);
    uint8_t *b = (uint8_t *)pv;
    if (off.QuadPart == 0 && cb >= 512) {
        static const uint8_t sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        memcpy(b, sig, 8);
        wr16(b + 0x18, 0x003E);
        wr16(b + 0x1A, m->major);
        wr16(b + 0x1C, 0xFFFE);
        wr16(b + 0x1E, m->shift);
        wr16(b + 0x20, 6);
        wr32(b + 0x2C, m->nfat);
        wr32(b + 0x30, 1u);
        wr32(b + 0x38, 4096u);
        wr32(b + 0x3C, 0xFFFFFFFEu);
        wr32(b + 0x44, 0u);
        for (uint32_t i = 0; i < 109; i++) wr32(b + 0x4C + i * 4, 100000u + i);
    } else if (off.QuadPart >= (1ULL << m->shift)) {
        uint32_t ss = 1u << m->shift;
        uint32_t per = ss / 4u;
        uint32_t sec = (uint32_t)((off.QuadPart >> m->shift) - 1u);
        for (uint32_t i = 0; i + 1 < per && (i + 1) * 4 <= cb; i++)
            wr32(b + i * 4, 200000u + sec * (per - 1u) + i);
        if (per * 4 <= cb) wr32(b + (per - 1u) * 4, sec + 1u);
    }
    if (pcbRead) *pcbRead = cb;
    return S_OK;
}
static HRESULT WINAPI mlb_writeat(ILockBytes *s, ULARGE_INTEGER o, const void *p, ULONG c, ULONG *w) { (void)s;(void)o;(void)p;(void)c;(void)w; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI mlb_flush(ILockBytes *s) { (void)s; return S_OK; }
static HRESULT WINAPI mlb_setsize(ILockBytes *s, ULARGE_INTEGER n) { (void)s;(void)n; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI mlb_lock(ILockBytes *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s;(void)o;(void)c;(void)t; return S_OK; }
static HRESULT WINAPI mlb_unlock(ILockBytes *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s;(void)o;(void)c;(void)t; return S_OK; }
static HRESULT WINAPI mlb_stat(ILockBytes *self, STATSTG *ps, DWORD f)
{
    mock_cfb_lb *m = (mock_cfb_lb *)self;
    (void)f;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_LOCKBYTES;
    ps->cbSize.QuadPart = m->fsize;
    return S_OK;
}

static const ILockBytesVtbl g_mlb_vtbl = {
    mlb_qi, mlb_addref, mlb_release,
    mlb_readat, mlb_writeat, mlb_flush, mlb_setsize, mlb_lock, mlb_unlock, mlb_stat
};

static void test_cfb_v3_limits(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "LoadLibraryA(ole32.dll)");
    if (!hole) return;

    typedef HRESULT (WINAPI *stg_open_lb_fn)(ILockBytes *, IStorage *, DWORD, void *, DWORD, IStorage **);
    typedef HRESULT (WINAPI *stg_create_lb_fn)(ILockBytes *, DWORD, DWORD, IStorage **);
    typedef HRESULT (WINAPI *create_ilb_fn)(HGLOBAL, BOOL, ILockBytes **);
    stg_open_lb_fn p_open_lb = (stg_open_lb_fn)(void *)GetProcAddress(hole, "StgOpenStorageOnILockBytes");
    stg_create_lb_fn p_create_lb = (stg_create_lb_fn)(void *)GetProcAddress(hole, "StgCreateDocfileOnILockBytes");
    create_ilb_fn p_create_ilb = (create_ilb_fn)(void *)GetProcAddress(hole, "CreateILockBytesOnHGlobal");
    CHECK(p_open_lb && p_create_lb && p_create_ilb, "ole32 CFB exports");
    if (!p_open_lb || !p_create_lb || !p_create_ilb) return;

    /* 1a: H9H-4 huge v3 nfat (4,000,000 FAT sectors) rejected upfront at read_calls == 1 */
    {
        mock_cfb_lb lb = { &g_mlb_vtbl, 3, 9, 4000000u, 32ULL << 30, 0 };
        IStorage *stg = NULL;
        HRESULT hr = p_open_lb((ILockBytes *)&lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
        CHECK(hr == STG_E_INSUFFICIENTMEMORY, "v3 huge nfat hr=0x%08lx", (unsigned long)hr);
        CHECK(lb.read_calls == 1, "v3 huge nfat read_calls=%d (expected 1)", lb.read_calls);
        if (stg) IStorage_Release(stg);
    }

    /* 1b: Boundary v3 nfat = 32769 (1 FAT sector over 2 GiB v3 spec limit: 32769*128 > 0x400000) */
    {
        mock_cfb_lb lb = { &g_mlb_vtbl, 3, 9, 32769u, 4ULL << 30, 0 };
        IStorage *stg = NULL;
        HRESULT hr = p_open_lb((ILockBytes *)&lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
        CHECK(hr == STG_E_INSUFFICIENTMEMORY, "v3 boundary nfat=32769 hr=0x%08lx", (unsigned long)hr);
        CHECK(lb.read_calls == 1, "v3 boundary nfat=32769 read_calls=%d (expected 1)", lb.read_calls);
        if (stg) IStorage_Release(stg);
    }

    /* 1c: Boundary v4 nfat = (1<<22)+1 (> 2^32 sector entries) rejected upfront at read_calls == 1 */
    {
        mock_cfb_lb lb = { &g_mlb_vtbl, 4, 12, (1u << 22) + 1u, 64ULL << 30, 0 };
        IStorage *stg = NULL;
        HRESULT hr = p_open_lb((ILockBytes *)&lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
        CHECK(hr == STG_E_INSUFFICIENTMEMORY, "v4 boundary nfat hr=0x%08lx", (unsigned long)hr);
        CHECK(lb.read_calls == 1, "v4 boundary nfat read_calls=%d (expected 1)", lb.read_calls);
        if (stg) IStorage_Release(stg);
    }

    /* 1d: Normal valid CFB v3 docfile roundtrip succeeds */
    {
        ILockBytes *ilb = NULL;
        IStorage *stg = NULL;
        HRESULT hr = p_create_ilb(NULL, TRUE, &ilb);
        CHECK(SUCCEEDED(hr) && ilb, "CreateILockBytesOnHGlobal hr=0x%08lx", (unsigned long)hr);
        if (ilb) {
            hr = p_create_lb(ilb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
            CHECK(SUCCEEDED(hr) && stg, "StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);
            if (stg) {
                IStream *stm = NULL;
                hr = IStorage_CreateStream(stg, L"S", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
                CHECK(SUCCEEDED(hr) && stm, "CreateStream hr=0x%08lx", (unsigned long)hr);
                if (stm) {
                    ULONG wr = 0;
                    IStream_Write(stm, "p135", 4, &wr);
                    IStream_Release(stm);
                }
                IStorage_Release(stg);
                stg = NULL;
                hr = p_open_lb(ilb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
                CHECK(SUCCEEDED(hr) && stg, "reopen v3 docfile hr=0x%08lx", (unsigned long)hr);
                if (stg) {
                    IStream *r = NULL;
                    hr = IStorage_OpenStream(stg, L"S", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &r);
                    CHECK(SUCCEEDED(hr) && r, "OpenStream hr=0x%08lx", (unsigned long)hr);
                    if (r) {
                        char buf[8] = {0};
                        ULONG got = 0;
                        IStream_Read(r, buf, 4, &got);
                        CHECK(got == 4 && memcmp(buf, "p135", 4) == 0, "stream read got=%lu", (unsigned long)got);
                        IStream_Release(r);
                    }
                    IStorage_Release(stg);
                }
            }
            ILockBytes_Release(ilb);
        }
    }
}

/* =========================================================================
 * 2. src/lnk.cpp: >64 extra data blocks + >8192-char drive path IDList
 * ========================================================================= */
static void test_lnk_blocks_and_idlist(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "LoadLibrary ole32");
    if (!hole) return;

    typedef HRESULT (WINAPI *co_init_fn)(void *);
    typedef void (WINAPI *co_uninit_fn)(void);
    typedef HRESULT (WINAPI *co_create_fn)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *create_stm_fn)(HGLOBAL, BOOL, IStream **);

    co_init_fn p_coinit = (co_init_fn)(void *)GetProcAddress(hole, "CoInitialize");
    co_uninit_fn p_couninit = (co_uninit_fn)(void *)GetProcAddress(hole, "CoUninitialize");
    co_create_fn p_cocreate = (co_create_fn)(void *)GetProcAddress(hole, "CoCreateInstance");
    create_stm_fn p_createstm = (create_stm_fn)(void *)GetProcAddress(hole, "CreateStreamOnHGlobal");
    CHECK(p_coinit && p_couninit && p_cocreate && p_createstm, "COM exports");
    if (!p_coinit || !p_couninit || !p_cocreate || !p_createstm) return;

    p_coinit(NULL);

    /* 2a: .lnk with 75 extra data blocks (73 custom + ENV block #73 + custom #74 + dup override of #0) */
    {
        static const uint8_t clsid_lnk[16] = {
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
        };
        const size_t n_custom = 73;
        const size_t env_sz = 0x314;
        const size_t total = 0x4C + n_custom * 12 + env_sz + 12 + 12 + 4;
        uint8_t *buf = (uint8_t *)calloc(1, total);
        CHECK(buf != NULL, "alloc lnk buf");
        if (buf) {
            wr32(buf + 0, 0x4C);
            memcpy(buf + 4, clsid_lnk, 16);
            wr32(buf + 20, 0x00000280u); /* LNK_UNICODE | LNK_HAS_EXP_STRING */
            wr32(buf + 60, 1u);          /* SW_SHOWNORMAL */
            size_t o = 0x4C;
            for (size_t i = 0; i < n_custom; i++) {
                wr32(buf + o + 0, 12u);
                wr32(buf + o + 4, 0xA1000000u + (uint32_t)i);
                wr32(buf + o + 8, 0x1000u + (uint32_t)i);
                o += 12;
            }
            /* Block 73 (> 64): EnvironmentVariableDataBlock (0xA0000001) */
            wr32(buf + o + 0, (uint32_t)env_sz);
            wr32(buf + o + 4, 0xA0000001u);
            const char *env_a = "%SystemRoot%\\p135_test.exe";
            const WCHAR env_w[] = L"%SystemRoot%\\p135_test.exe";
            memcpy(buf + o + 8, env_a, strlen(env_a) + 1);
            memcpy(buf + o + 268, env_w, sizeof(env_w));
            o += env_sz;
            /* Block 74 (> 64): custom block 0xA100FFFF */
            wr32(buf + o + 0, 12u);
            wr32(buf + o + 4, 0xA100FFFFu);
            wr32(buf + o + 8, 0xDEADBEEFu);
            o += 12;
            /* Block 75 (> 64): duplicate override of signature 0xA1000000 */
            wr32(buf + o + 0, 12u);
            wr32(buf + o + 4, 0xA1000000u);
            wr32(buf + o + 8, 0xCAFEBABEu);
            o += 12;
            /* Terminal block */
            wr32(buf + o, 0u);
            o += 4;
            CHECK(o == total, "lnk size check");

            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, total);
            if (hg) {
                void *p = GlobalLock(hg);
                if (p) { memcpy(p, buf, total); GlobalUnlock(hg); }
                IStream *stm = NULL;
                HRESULT hr = p_createstm(hg, TRUE, &stm);
                CHECK(SUCCEEDED(hr) && stm, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
                if (stm) {
                    IShellLinkW *sl = NULL;
                    hr = p_cocreate(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
                    CHECK(SUCCEEDED(hr) && sl, "CoCreateInstance(CLSID_ShellLink) hr=0x%08lx", (unsigned long)hr);
                    if (sl) {
                        IPersistStream *ps = NULL;
                        IShellLinkDataList *dl = NULL;
                        hr = IShellLinkW_QueryInterface(sl, &IID_IPersistStream, (void **)&ps);
                        CHECK(SUCCEEDED(hr) && ps, "QI IPersistStream hr=0x%08lx", (unsigned long)hr);
                        hr = IShellLinkW_QueryInterface(sl, &IID_IShellLinkDataList, (void **)&dl);
                        CHECK(SUCCEEDED(hr) && dl, "QI IShellLinkDataList hr=0x%08lx", (unsigned long)hr);
                        if (ps && dl) {
                            hr = IPersistStream_Load(ps, stm);
                            CHECK(SUCCEEDED(hr), "IPersistStream::Load(>64 blocks) hr=0x%08lx", (unsigned long)hr);

                            /* Block #64 (first block previously dropped by count < 64) */
                            void *blk = NULL;
                            hr = IShellLinkDataList_CopyDataBlock(dl, 0xA1000040u, &blk);
                            CHECK(SUCCEEDED(hr) && blk && rd32((const uint8_t *)blk + 8) == 0x1040u,
                                  "CopyDataBlock(#64) hr=0x%08lx", (unsigned long)hr);
                            if (blk) LocalFree(blk);

                            /* Block #72 */
                            blk = NULL;
                            hr = IShellLinkDataList_CopyDataBlock(dl, 0xA1000048u, &blk);
                            CHECK(SUCCEEDED(hr) && blk && rd32((const uint8_t *)blk + 8) == 0x1048u,
                                  "CopyDataBlock(#72) hr=0x%08lx", (unsigned long)hr);
                            if (blk) LocalFree(blk);

                            /* Block #73: EnvironmentVariableDataBlock (0xA0000001) */
                            blk = NULL;
                            hr = IShellLinkDataList_CopyDataBlock(dl, 0xA0000001u, &blk);
                            CHECK(SUCCEEDED(hr) && blk &&
                                  wcscmp((const WCHAR *)((const uint8_t *)blk + 268), env_w) == 0,
                                  "CopyDataBlock(ENV #73) hr=0x%08lx", (unsigned long)hr);
                            if (blk) LocalFree(blk);

                            /* Block #74: custom 0xA100FFFF */
                            blk = NULL;
                            hr = IShellLinkDataList_CopyDataBlock(dl, 0xA100FFFFu, &blk);
                            CHECK(SUCCEEDED(hr) && blk && rd32((const uint8_t *)blk + 8) == 0xDEADBEEFu,
                                  "CopyDataBlock(0xA100FFFF #74) hr=0x%08lx", (unsigned long)hr);
                            if (blk) LocalFree(blk);

                            /* Block #75: duplicate override of block #0 -> 0xCAFEBABE */
                            blk = NULL;
                            hr = IShellLinkDataList_CopyDataBlock(dl, 0xA1000000u, &blk);
                            CHECK(SUCCEEDED(hr) && blk && rd32((const uint8_t *)blk + 8) == 0xCAFEBABEu,
                                  "CopyDataBlock(override #0) hr=0x%08lx val=0x%08lx",
                                  (unsigned long)hr, blk ? (unsigned long)rd32((const uint8_t *)blk + 8) : 0UL);
                            if (blk) LocalFree(blk);
                        }
                        if (dl) IShellLinkDataList_Release(dl);
                        if (ps) IPersistStream_Release(ps);
                        IShellLinkW_Release(sl);
                    }
                    IStream_Release(stm);
                } else {
                    GlobalFree(hg);
                }
            }
            free(buf);
        }
    }

    /* 2b: >8192-char drive path IDList via LinkInfo -> Save -> tt_lnk_path_idlist (>0x2000 old cap, <=0xFFFF wire limit) */
    {
        /* 45 segments of 200 chars = 9047 chars; serialized IDList ~22 KiB <= 0xFFFF */
        static const uint8_t clsid_lnk[16] = {
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
        };
        const size_t segs = 45, seglen = 200;
        const size_t cap = 3 + segs * (seglen + 1) + 16;
        WCHAR *longp = (WCHAR *)calloc(cap, sizeof(WCHAR));
        WCHAR *outp = (WCHAR *)calloc(cap, sizeof(WCHAR));
        CHECK(longp && outp, "alloc long path");
        if (longp && outp) {
            size_t pos = 0;
            longp[pos++] = L'C'; longp[pos++] = L':'; longp[pos++] = L'\\';
            for (size_t s = 0; s < segs; s++) {
                if (s > 0) longp[pos++] = L'\\';
                for (size_t k = 0; k < seglen; k++) longp[pos++] = (WCHAR)(L'a' + ((s + k) % 26));
            }
            longp[pos] = 0;
            CHECK(pos > 0x2000, "path len=%u > 0x2000", (unsigned)pos);

            /* Build minimal .lnk with LinkInfo holding longp in LocalBasePathUnicode */
            const size_t li_hdr = 0x24;
            const size_t vol_off = li_hdr;
            const size_t vol_sz = 0x11;
            const size_t lbp_off = vol_off + vol_sz;
            const size_t cps_off = lbp_off + 1;
            const size_t lbpu_off = (cps_off + 1 + 1) & ~(size_t)1;
            const size_t lbpu_bytes = (pos + 1) * 2;
            const size_t cpsu_off = lbpu_off + lbpu_bytes;
            const size_t li_sz = cpsu_off + 2;
            const size_t total = 0x4C + li_sz + 4;
            uint8_t *buf = (uint8_t *)calloc(1, total);
            CHECK(buf != NULL, "alloc long LinkInfo lnk");
            if (buf) {
                wr32(buf + 0, 0x4C);
                memcpy(buf + 4, clsid_lnk, 16);
                wr32(buf + 20, 0x00000082u); /* LNK_UNICODE | LNK_HAS_LINKINFO */
                wr32(buf + 60, 1u);
                uint8_t *li = buf + 0x4C;
                wr32(li + 0, (uint32_t)li_sz);
                wr32(li + 4, 0x24u);
                wr32(li + 8, 1u); /* VolumeIDAndLocalBasePath */
                wr32(li + 12, (uint32_t)vol_off);
                wr32(li + 16, (uint32_t)lbp_off);
                wr32(li + 20, 0u);
                wr32(li + 24, (uint32_t)cps_off);
                wr32(li + 28, (uint32_t)lbpu_off);
                wr32(li + 32, (uint32_t)cpsu_off);
                wr32(li + vol_off, (uint32_t)vol_sz);
                wr32(li + vol_off + 4, 3u);
                wr32(li + vol_off + 12, 0x10u);
                memcpy(li + lbpu_off, longp, lbpu_bytes);

                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, total);
                if (hg) {
                    void *p = GlobalLock(hg);
                    if (p) { memcpy(p, buf, total); GlobalUnlock(hg); }
                    IStream *stm = NULL, *out_stm = NULL;
                    IShellLinkW *sl = NULL;
                    if (SUCCEEDED(p_createstm(hg, TRUE, &stm)) && stm) {
                        if (SUCCEEDED(p_cocreate(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl)) && sl) {
                            IPersistStream *ps = NULL;
                            if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IPersistStream, (void **)&ps)) && ps) {
                                HRESULT hr = IPersistStream_Load(ps, stm);
                                CHECK(SUCCEEDED(hr), "Load(long LinkInfo) hr=0x%08lx", (unsigned long)hr);
                                if (SUCCEEDED(p_createstm(NULL, TRUE, &out_stm)) && out_stm) {
                                    hr = IPersistStream_Save(ps, out_stm, TRUE);
                                    CHECK(SUCCEEDED(hr), "Save(long path) hr=0x%08lx", (unsigned long)hr);
                                    STATSTG st = {0};
                                    IStream_Stat(out_stm, &st, STATFLAG_NONAME);
                                    size_t saved_n = (size_t)st.cbSize.QuadPart;
                                    uint8_t *saved = (uint8_t *)malloc(saved_n ? saved_n : 1);
                                    if (saved && saved_n >= 0x4E) {
                                        LARGE_INTEGER zero = {0};
                                        ULONG got = 0;
                                        IStream_Seek(out_stm, zero, STREAM_SEEK_SET, NULL);
                                        IStream_Read(out_stm, saved, (ULONG)saved_n, &got);
                                        uint32_t sflags = rd32(saved + 20);
                                        CHECK((sflags & 0x1u) != 0, "Save(len=%u) omitted LNK_HAS_IDLIST (flags=0x%08lx)", (unsigned)pos, (unsigned long)sflags);
                                        if (sflags & 0x1u) {
                                            /* Strip LinkInfo, keep ONLY IDList -> reload and verify GetPath roundtrips! */
                                            uint16_t idsz = (uint16_t)(saved[0x4C] | ((uint16_t)saved[0x4D] << 8));
                                            size_t only_n = 0x4C + 2 + idsz + 4;
                                            HGLOBAL hg2 = GlobalAlloc(GMEM_MOVEABLE, only_n);
                                            if (hg2 && 0x4C + 2 + idsz <= got) {
                                                uint8_t *p2 = (uint8_t *)GlobalLock(hg2);
                                                if (p2) {
                                                    memcpy(p2, saved, 0x4C + 2 + idsz);
                                                    wr32(p2 + 20, 0x00000081u); /* LNK_UNICODE | LNK_HAS_IDLIST only */
                                                    wr32(p2 + 0x4C + 2 + idsz, 0u);
                                                    GlobalUnlock(hg2);
                                                }
                                                IStream *s2 = NULL;
                                                IShellLinkW *sl2 = NULL;
                                                if (SUCCEEDED(p_createstm(hg2, TRUE, &s2)) && s2) {
                                                    if (SUCCEEDED(p_cocreate(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl2)) && sl2) {
                                                        IPersistStream *ps2 = NULL;
                                                        if (SUCCEEDED(IShellLinkW_QueryInterface(sl2, &IID_IPersistStream, (void **)&ps2)) && ps2) {
                                                            hr = IPersistStream_Load(ps2, s2);
                                                            CHECK(SUCCEEDED(hr), "Load(IDList-only len=%u) hr=0x%08lx", (unsigned)pos, (unsigned long)hr);
                                                            hr = IShellLinkW_GetPath(sl2, outp, (int)cap, NULL, 0);
                                                            CHECK(hr == S_OK && wcscmp(longp, outp) == 0,
                                                                  "IDList-only GetPath roundtrip hr=0x%08lx len=%u", (unsigned long)hr, (unsigned)wcslen(outp));
                                                            IPersistStream_Release(ps2);
                                                        }
                                                        IShellLinkW_Release(sl2);
                                                    }
                                                    IStream_Release(s2);
                                                } else GlobalFree(hg2);
                                            }
                                        }
                                    }
                                    free(saved);
                                    IStream_Release(out_stm);
                                }
                                IPersistStream_Release(ps);
                            }
                            IShellLinkW_Release(sl);
                        }
                        IStream_Release(stm);
                    } else GlobalFree(hg);
                }
                free(buf);
            }
        }
        free(longp);
        free(outp);
    }

    /* 2c: Oversized single component (>32768 chars, exceeds 16-bit ItemIDSize wire limit 0xFFFF) omits IDList cleanly */
    {
        static const uint8_t clsid_lnk[16] = {
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
        };
        const size_t biglen = 33000;
        const size_t pos = 3 + biglen;
        WCHAR *hugep = (WCHAR *)calloc(pos + 4, sizeof(WCHAR));
        CHECK(hugep != NULL, "alloc huge path");
        if (hugep) {
            hugep[0] = L'C'; hugep[1] = L':'; hugep[2] = L'\\';
            for (size_t k = 0; k < biglen; k++) hugep[3 + k] = L'x';
            hugep[pos] = 0;

            const size_t li_hdr = 0x24, vol_off = li_hdr, vol_sz = 0x11;
            const size_t lbp_off = vol_off + vol_sz, cps_off = lbp_off + 1;
            const size_t lbpu_off = (cps_off + 2) & ~(size_t)1;
            const size_t lbpu_bytes = (pos + 1) * 2;
            const size_t cpsu_off = lbpu_off + lbpu_bytes;
            const size_t li_sz = cpsu_off + 2;
            const size_t total = 0x4C + li_sz + 4;
            uint8_t *buf = (uint8_t *)calloc(1, total);
            if (buf) {
                wr32(buf + 0, 0x4C);
                memcpy(buf + 4, clsid_lnk, 16);
                wr32(buf + 20, 0x00000082u);
                wr32(buf + 60, 1u);
                uint8_t *li = buf + 0x4C;
                wr32(li + 0, (uint32_t)li_sz);
                wr32(li + 4, 0x24u);
                wr32(li + 8, 1u);
                wr32(li + 12, (uint32_t)vol_off);
                wr32(li + 16, (uint32_t)lbp_off);
                wr32(li + 24, (uint32_t)cps_off);
                wr32(li + 28, (uint32_t)lbpu_off);
                wr32(li + 32, (uint32_t)cpsu_off);
                wr32(li + vol_off, (uint32_t)vol_sz);
                wr32(li + vol_off + 4, 3u);
                wr32(li + vol_off + 12, 0x10u);
                memcpy(li + lbpu_off, hugep, lbpu_bytes);

                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, total);
                if (hg) {
                    void *p = GlobalLock(hg);
                    if (p) { memcpy(p, buf, total); GlobalUnlock(hg); }
                    IStream *stm = NULL, *out_stm = NULL;
                    IShellLinkW *sl = NULL;
                    if (SUCCEEDED(p_createstm(hg, TRUE, &stm)) && stm) {
                        if (SUCCEEDED(p_cocreate(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl)) && sl) {
                            IPersistStream *ps = NULL;
                            if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &IID_IPersistStream, (void **)&ps)) && ps) {
                                CHECK(SUCCEEDED(IPersistStream_Load(ps, stm)), "Load(33000-char LinkInfo)");
                                if (SUCCEEDED(p_createstm(NULL, TRUE, &out_stm)) && out_stm) {
                                    CHECK(SUCCEEDED(IPersistStream_Save(ps, out_stm, TRUE)), "Save(33000-char)");
                                    uint8_t hdr[0x4C] = {0};
                                    LARGE_INTEGER zero = {0};
                                    ULONG got = 0;
                                    IStream_Seek(out_stm, zero, STREAM_SEEK_SET, NULL);
                                    IStream_Read(out_stm, hdr, sizeof(hdr), &got);
                                    uint32_t sflags = rd32(hdr + 20);
                                    CHECK(got == sizeof(hdr) && (sflags & 0x1u) == 0 && (sflags & 0x2u) != 0,
                                          "Save(33000-char) must omit IDList and keep LinkInfo (flags=0x%08lx)", (unsigned long)sflags);
                                    IStream_Release(out_stm);
                                }
                                IPersistStream_Release(ps);
                            }
                            IShellLinkW_Release(sl);
                        }
                        IStream_Release(stm);
                    } else GlobalFree(hg);
                }
                free(buf);
            }
            free(hugep);
        }
    }

    p_couninit();
}

/* =========================================================================
 * 3. src/process.cpp: tt_w2u / tt_u2w int overflow + OOM NULL + TOCTOU
 * ========================================================================= */
static volatile LONG g_stop_toctou = 0;
static volatile WCHAR g_toctou_buf[64];

static DWORD WINAPI toctou_mutator(LPVOID arg)
{
    (void)arg;
    unsigned step = 0;
    while (!InterlockedCompareExchange(&g_stop_toctou, 0, 0)) {
        WCHAR ch = (step++ & 1) ? 0x4E2Du : L'A'; /* 3-byte UTF-8 vs 1-byte ASCII */
        for (int i = 3; i < 40; i++) g_toctou_buf[i] = ch;
    }
    return 0;
}

static void test_process_unicode_guards(void)
{
    /* 3a: Direct overflow / NULL / empty / surrogate roundtrip via TITANIA_TEST_HOOKS=1 */
    typedef LONG (WINAPI *hook_fn)(DWORD);
    hook_fn p_hook = (hook_fn)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaStackCallTest");
    CHECK(p_hook != NULL, "TitaniaStackCallTest export");
    if (p_hook) {
        LONG rc = p_hook(6);
        CHECK(rc == 0, "TitaniaStackCallTest(6) tt_w2u/tt_u2w overflow & edge guards rc=%ld (expected 0)", (long)rc);
    }

    /* 3b: Concurrent TOCTOU string mutation through GetFileAttributesW -> tt_w2u retry path */
    g_toctou_buf[0] = L'C'; g_toctou_buf[1] = L':'; g_toctou_buf[2] = L'\\';
    for (int i = 3; i < 40; i++) g_toctou_buf[i] = L'A';
    g_toctou_buf[40] = 0;
    g_stop_toctou = 0;
    HANDLE th = CreateThread(NULL, 0, toctou_mutator, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread toctou_mutator");
    if (th) {
        for (int i = 0; i < 1500; i++) {
            (void)GetFileAttributesW((const WCHAR *)g_toctou_buf);
        }
        InterlockedExchange(&g_stop_toctou, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
}

int main(void)
{
    test_cfb_v3_limits();
    test_lnk_blocks_and_idlist();
    test_process_unicode_guards();
    if (g_fail) {
        printf("FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P135_CFBLNK_1440 OK\n");
    return 0;
}

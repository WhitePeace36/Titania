/*
 * Hunt-16 Stack-Guard / Large Frame Regression Test (SIB-H16F-5, -6, -7, -44, -66, -72)
 *
 * Verifies on tight-stack fibers (4 KiB initial commit) and a 64 KiB-reserved thread
 * (STACK_SIZE_PARAM_IS_A_RESERVATION) with a VEH guard against STATUS_STACK_OVERFLOW:
 *   1. mscms.dll OpenColorProfileW (PROFILE_MEMBUFFER & 24 KiB PROFILE_FILENAME) stays
 *      well under old 65,792 B stack blowup (<= 16 KiB mem / <= 32 KiB file) with exact readback.
 *   2. dstoragecore.dll IDStorageCompressionCodec GDeflate CompressBuffer & DecompressBuffer
 *      (135 KiB multi-tile dynamic Huffman + 70 KiB incompressible stored tiles) stay well
 *      under old 22,496 B / 9,728 B frames (<= 12 KiB compress / <= 8 KiB decompress) with
 *      exact byte-for-byte roundtrip.
 *   3. gdi32.dll GetEnhMetaFileW (exercising src/util/fd_io.h tt_read_regular_file_buf) on
 *      a > 28 KiB EMF file reads cleanly across 2048 B chunks with exact byte-for-byte readback.
 */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
static volatile LONG g_overflows = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static LONG CALLBACK overflow_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == STATUS_STACK_OVERFLOW) {
        InterlockedIncrement(&g_overflows);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static SIZE_T cur_stack_committed(void)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    return (SIZE_T)((const BYTE *)tib->StackBase - (const BYTE *)tib->StackLimit);
}

static void *g_main_fiber = NULL;

static void run_on_fiber(SIZE_T commit, SIZE_T reserve, LPFIBER_START_ROUTINE fn, void *ctx)
{
    void *f = CreateFiberEx(commit, reserve, 0, fn, ctx);
    CHECK(f != NULL, "CreateFiberEx(%zu, %zu) gle=%lu", (size_t)commit, (size_t)reserve, GetLastError());
    if (!f) return;
    SwitchToFiber(f);
    DeleteFiber(f);
}

/* ---- 1. mscms.dll OpenColorProfileW (65,792 B -> < 4 KiB) ---- */

typedef struct {
    DWORD dwType;
    PVOID pProfileData;
    DWORD cbDataSize;
} PROFILE_T;

#define PROFILE_FILENAME_T  1
#define PROFILE_MEMBUFFER_T 2
#define PROFILE_READ_T      1

typedef HANDLE (WINAPI *pfn_OpenColorProfileW)(const PROFILE_T *, DWORD, DWORD, DWORD);
typedef BOOL   (WINAPI *pfn_CloseColorProfile)(HANDLE);
typedef BOOL   (WINAPI *pfn_GetColorProfileFromHandle)(HANDLE, BYTE *, DWORD *);

static pfn_OpenColorProfileW         g_OpenColorProfileW;
static pfn_CloseColorProfile         g_CloseColorProfile;
static pfn_GetColorProfileFromHandle g_GetColorProfileFromHandle;

static void fill_minimal_icc(BYTE *buf, DWORD len)
{
    memset(buf, 0, len);
    buf[0] = (BYTE)((len >> 24) & 0xFF);
    buf[1] = (BYTE)((len >> 16) & 0xFF);
    buf[2] = (BYTE)((len >> 8) & 0xFF);
    buf[3] = (BYTE)(len & 0xFF);
    memcpy(buf + 36, "acsp", 4);
    for (DWORD i = 132; i < len; i++) buf[i] = (BYTE)((i * 37u + 11u) & 0xFFu);
}

typedef struct {
    const BYTE *expected;
    DWORD len;
    const WCHAR *path;
    SIZE_T after_commit;
    int ok;
} MscmsCtx;

static void WINAPI fiber_mscms_mem(void *arg)
{
    MscmsCtx *c = (MscmsCtx *)arg;
    PROFILE_T p = { PROFILE_MEMBUFFER_T, (PVOID)c->expected, c->len };
    HANDLE h = g_OpenColorProfileW(&p, PROFILE_READ_T, FILE_SHARE_READ, OPEN_EXISTING);
    c->after_commit = cur_stack_committed();
    if (h) {
        DWORD sz = 0;
        g_GetColorProfileFromHandle(h, NULL, &sz);
        if (sz == c->len) {
            BYTE *got = (BYTE *)malloc(sz);
            if (got && g_GetColorProfileFromHandle(h, got, &sz) && sz == c->len &&
                memcmp(got, c->expected, c->len) == 0)
                c->ok = 1;
            free(got);
        }
        g_CloseColorProfile(h);
    }
    SwitchToFiber(g_main_fiber);
}

static void WINAPI fiber_mscms_file(void *arg)
{
    MscmsCtx *c = (MscmsCtx *)arg;
    PROFILE_T p = { PROFILE_FILENAME_T, (PVOID)c->path, (DWORD)((wcslen(c->path) + 1) * sizeof(WCHAR)) };
    HANDLE h = g_OpenColorProfileW(&p, PROFILE_READ_T, FILE_SHARE_READ, OPEN_EXISTING);
    c->after_commit = cur_stack_committed();
    if (h) {
        DWORD sz = 0;
        g_GetColorProfileFromHandle(h, NULL, &sz);
        if (sz == c->len) {
            BYTE *got = (BYTE *)malloc(sz);
            if (got && g_GetColorProfileFromHandle(h, got, &sz) && sz == c->len &&
                memcmp(got, c->expected, c->len) == 0)
                c->ok = 1;
            free(got);
        }
        g_CloseColorProfile(h);
    }
    SwitchToFiber(g_main_fiber);
}

static void test_mscms(int run_mem, int run_file)
{
    HMODULE hm = LoadLibraryA("mscms.dll");
    CHECK(hm != NULL, "LoadLibrary(mscms.dll) gle=%lu", GetLastError());
    if (!hm) return;
    g_OpenColorProfileW = (pfn_OpenColorProfileW)GetProcAddress(hm, "OpenColorProfileW");
    g_CloseColorProfile = (pfn_CloseColorProfile)GetProcAddress(hm, "CloseColorProfile");
    g_GetColorProfileFromHandle = (pfn_GetColorProfileFromHandle)GetProcAddress(hm, "GetColorProfileFromHandle");
    CHECK(g_OpenColorProfileW && g_CloseColorProfile && g_GetColorProfileFromHandle, "mscms exports missing");
    if (!g_OpenColorProfileW || !g_CloseColorProfile || !g_GetColorProfileFromHandle) return;

    const DWORD icc_len = 24576; /* 12 x 2048 B chunks */
    BYTE *icc = (BYTE *)malloc(icc_len);
    CHECK(icc != NULL, "malloc icc");
    if (!icc) return;
    fill_minimal_icc(icc, icc_len);

    if (run_mem) {
        MscmsCtx ctx = { icc, icc_len, NULL, 0, 0 };
        run_on_fiber(0x1000, 0x40000, fiber_mscms_mem, &ctx);
        CHECK(ctx.ok == 1, "OpenColorProfileW(PROFILE_MEMBUFFER) failed");
        CHECK(ctx.after_commit <= 16384u,
              "OpenColorProfileW(PROFILE_MEMBUFFER) stack committed=%zu > 16384", (size_t)ctx.after_commit);
    }

    if (run_file) {
        WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
        CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW");
        swprintf(tpath, MAX_PATH, L"%ls\\h16_frames_%lu.icc", tdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(tpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW icc gle=%lu", GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            CHECK(WriteFile(hf, icc, icc_len, &wr, NULL) && wr == icc_len, "WriteFile icc");
            CloseHandle(hf);

            MscmsCtx ctx = { icc, icc_len, tpath, 0, 0 };
            run_on_fiber(0x1000, 0x40000, fiber_mscms_file, &ctx);
            CHECK(ctx.ok == 1, "OpenColorProfileW(PROFILE_FILENAME) failed");
            CHECK(ctx.after_commit <= 32768u,
                  "OpenColorProfileW(PROFILE_FILENAME) stack committed=%zu > 32768", (size_t)ctx.after_commit);
            DeleteFileW(tpath);
        }
    }
    free(icc);
}

/* ---- 2. dstoragecore.dll GDeflate (22,496 B / 9,728 B -> < 4 KiB) ---- */

typedef struct IDStorageCompressionCodec_T {
    const struct {
        HRESULT (WINAPI *QueryInterface)(struct IDStorageCompressionCodec_T *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(struct IDStorageCompressionCodec_T *);
        ULONG   (WINAPI *Release)(struct IDStorageCompressionCodec_T *);
        HRESULT (WINAPI *CompressBuffer)(struct IDStorageCompressionCodec_T *, const void *, size_t, INT32, void *, size_t, size_t *);
        HRESULT (WINAPI *DecompressBuffer)(struct IDStorageCompressionCodec_T *, const void *, size_t, void *, size_t, size_t *);
        size_t  (WINAPI *CompressBufferBound)(struct IDStorageCompressionCodec_T *, size_t);
    } *lpVtbl;
} IDStorageCompressionCodec_T;

static const GUID kIID_IDStorageCompressionCodec = {
    0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d }
};

typedef HRESULT (WINAPI *pfn_DStorageCreateCompressionCodec)(UINT8, UINT32, REFIID, void **);

typedef struct {
    IDStorageCompressionCodec_T *codec;
    const BYTE *src;
    size_t src_len;
    BYTE *dst;
    size_t dst_cap;
    size_t out_len;
    SIZE_T after_commit;
    HRESULT hr;
} GDeflateCtx;

static void WINAPI fiber_gdeflate_compress(void *arg)
{
    GDeflateCtx *c = (GDeflateCtx *)arg;
    c->hr = c->codec->lpVtbl->CompressBuffer(c->codec, c->src, c->src_len, 0, c->dst, c->dst_cap, &c->out_len);
    c->after_commit = cur_stack_committed();
    SwitchToFiber(g_main_fiber);
}

static void WINAPI fiber_gdeflate_decompress(void *arg)
{
    GDeflateCtx *c = (GDeflateCtx *)arg;
    c->hr = c->codec->lpVtbl->DecompressBuffer(c->codec, c->src, c->src_len, c->dst, c->dst_cap, &c->out_len);
    c->after_commit = cur_stack_committed();
    SwitchToFiber(g_main_fiber);
}

static void test_gdeflate(int run_comp, int run_decomp, int run_stored)
{
    HMODULE hm = LoadLibraryA("dstoragecore.dll");
    if (!hm) hm = LoadLibraryA("dstorage.dll");
    CHECK(hm != NULL, "LoadLibrary(dstoragecore.dll) gle=%lu", GetLastError());
    if (!hm) return;
    pfn_DStorageCreateCompressionCodec fnCreate =
        (pfn_DStorageCreateCompressionCodec)GetProcAddress(hm, "DStorageCreateCompressionCodec");
    CHECK(fnCreate != NULL, "DStorageCreateCompressionCodec missing");
    if (!fnCreate) return;

    IDStorageCompressionCodec_T *codec = NULL;
    HRESULT hr = fnCreate(1 /* GDEFLATE */, 1, &kIID_IDStorageCompressionCodec, (void **)&codec);
    CHECK(hr == S_OK && codec != NULL, "DStorageCreateCompressionCodec hr=%#lx", (unsigned long)hr);
    if (!codec) return;

    /* Multi-tile compressible payload (135 KiB > 2 x 64 KiB tiles) -> dynamic Huffman */
    const size_t N = 135168;
    BYTE *plain = (BYTE *)malloc(N);
    BYTE *decomp = (BYTE *)malloc(N);
    size_t bound = codec->lpVtbl->CompressBufferBound(codec, N);
    BYTE *comp = (BYTE *)malloc(bound);
    CHECK(plain && decomp && comp && bound >= N, "alloc gdeflate buffers");
    if (plain && decomp && comp) {
        static const char phrase[] = "Titania-H16-GDeflate-Stack-Guard-Regression-Pattern-0123456789! ";
        for (size_t i = 0; i < N; i++)
            plain[i] = (BYTE)(phrase[i % (sizeof(phrase) - 1)] ^ ((i / 4096) & 0x0F));

        size_t csize = 0;
        if (run_comp) {
            GDeflateCtx c = { codec, plain, N, comp, bound, 0, 0, E_FAIL };
            run_on_fiber(0x1000, 0x40000, fiber_gdeflate_compress, &c);
            CHECK(c.hr == S_OK && c.out_len > 0 && c.out_len < N,
                  "CompressBuffer hr=%#lx out=%zu", (unsigned long)c.hr, c.out_len);
            CHECK(c.after_commit <= 12288u,
                  "CompressBuffer(dynamic) stack committed=%zu > 12288", (size_t)c.after_commit);
            csize = c.out_len;
        } else {
            hr = codec->lpVtbl->CompressBuffer(codec, plain, N, 0, comp, bound, &csize);
            CHECK(hr == S_OK && csize > 0, "CompressBuffer prep hr=%#lx", (unsigned long)hr);
        }

        if (run_decomp && csize > 0) {
            memset(decomp, 0, N);
            GDeflateCtx d = { codec, comp, csize, decomp, N, 0, 0, E_FAIL };
            run_on_fiber(0x1000, 0x40000, fiber_gdeflate_decompress, &d);
            CHECK(d.hr == S_OK && d.out_len == N && memcmp(decomp, plain, N) == 0,
                  "DecompressBuffer hr=%#lx out=%zu", (unsigned long)d.hr, d.out_len);
            CHECK(d.after_commit <= 8192u,
                  "DecompressBuffer(dynamic) stack committed=%zu > 8192", (size_t)d.after_commit);
        }
    }
    free(plain);
    free(decomp);
    free(comp);

    /* Incompressible PRNG payload (70 KiB) -> stored tile fallback */
    if (run_stored) {
        const size_t M = 71680;
        BYTE *rnd = (BYTE *)malloc(M);
        BYTE *out = (BYTE *)malloc(M);
        size_t rbound = codec->lpVtbl->CompressBufferBound(codec, M);
        BYTE *rcomp = (BYTE *)malloc(rbound);
        CHECK(rnd && out && rcomp, "alloc stored buffers");
        if (rnd && out && rcomp) {
            uint32_t st = 0x12345678u;
            for (size_t i = 0; i < M; i++) {
                st ^= st << 13; st ^= st >> 17; st ^= st << 5;
                rnd[i] = (BYTE)(st & 0xFFu);
            }
            GDeflateCtx c = { codec, rnd, M, rcomp, rbound, 0, 0, E_FAIL };
            run_on_fiber(0x1000, 0x40000, fiber_gdeflate_compress, &c);
            CHECK(c.hr == S_OK && c.out_len > 0, "CompressBuffer(stored) hr=%#lx", (unsigned long)c.hr);
            CHECK(c.after_commit <= 12288u,
                  "CompressBuffer(stored) stack committed=%zu > 12288", (size_t)c.after_commit);
            if (c.hr == S_OK && c.out_len > 0) {
                memset(out, 0, M);
                GDeflateCtx d = { codec, rcomp, c.out_len, out, M, 0, 0, E_FAIL };
                run_on_fiber(0x1000, 0x40000, fiber_gdeflate_decompress, &d);
                CHECK(d.hr == S_OK && d.out_len == M && memcmp(out, rnd, M) == 0,
                      "DecompressBuffer(stored) hr=%#lx out=%zu", (unsigned long)d.hr, d.out_len);
                CHECK(d.after_commit <= 8192u,
                      "DecompressBuffer(stored) stack committed=%zu > 8192", (size_t)d.after_commit);
            }
        }
        free(rnd);
        free(out);
        free(rcomp);
    }

    codec->lpVtbl->Release(codec);
}

/* ---- 3. fd_io.h tt_read_regular_file_buf via GetEnhMetaFileW (8,432 B -> < 4 KiB) ---- */

typedef HDC          (WINAPI *pfn_CreateEnhMetaFileW)(HDC, LPCWSTR, const RECT *, LPCWSTR);
typedef BOOL         (WINAPI *pfn_GdiComment)(HDC, UINT, const BYTE *);
typedef HENHMETAFILE (WINAPI *pfn_CloseEnhMetaFile)(HDC);
typedef HENHMETAFILE (WINAPI *pfn_GetEnhMetaFileW)(LPCWSTR);
typedef UINT         (WINAPI *pfn_GetEnhMetaFileBits)(HENHMETAFILE, UINT, LPBYTE);
typedef BOOL         (WINAPI *pfn_DeleteEnhMetaFile)(HENHMETAFILE);

static pfn_GetEnhMetaFileW    g_GetEnhMetaFileW;
static pfn_GetEnhMetaFileBits g_GetEnhMetaFileBits;
static pfn_DeleteEnhMetaFile  g_DeleteEnhMetaFile;

typedef struct {
    const WCHAR *path;
    const BYTE *ref_bits;
    UINT ref_len;
    int ok;
} FdIoCtx;

static void WINAPI fiber_fd_io_emf(void *arg)
{
    FdIoCtx *c = (FdIoCtx *)arg;
    HENHMETAFILE hemf = g_GetEnhMetaFileW(c->path);
    if (hemf) {
        UINT n = g_GetEnhMetaFileBits(hemf, 0, NULL);
        if (n == c->ref_len && n > 24000) {
            BYTE *buf = (BYTE *)malloc(n);
            if (buf && g_GetEnhMetaFileBits(hemf, n, buf) == n && memcmp(buf, c->ref_bits, n) == 0)
                c->ok = 1;
            free(buf);
        }
        g_DeleteEnhMetaFile(hemf);
    }
    SwitchToFiber(g_main_fiber);
}

/* ---- 4. 64 KiB-reserved thread running all three without STATUS_STACK_OVERFLOW ---- */

typedef struct {
    const WCHAR *emf_path;
    const BYTE *emf_ref;
    UINT emf_len;
    SIZE_T after_commit;
    int ok;
} TightThreadCtx;

static DWORD WINAPI tight_64k_thread(void *arg)
{
    TightThreadCtx *c = (TightThreadCtx *)arg;
    BYTE icc[512];
    fill_minimal_icc(icc, sizeof icc);
    PROFILE_T p = { PROFILE_MEMBUFFER_T, icc, sizeof icc };
    HANDLE hp = g_OpenColorProfileW(&p, PROFILE_READ_T, FILE_SHARE_READ, OPEN_EXISTING);
    if (!hp) return 1;
    g_CloseColorProfile(hp);

    HMODULE hd = LoadLibraryA("dstoragecore.dll");
    if (!hd) hd = LoadLibraryA("dstorage.dll");
    pfn_DStorageCreateCompressionCodec fnCreate = hd ?
        (pfn_DStorageCreateCompressionCodec)GetProcAddress(hd, "DStorageCreateCompressionCodec") : NULL;
    IDStorageCompressionCodec_T *codec = NULL;
    if (!fnCreate || fnCreate(1, 1, &kIID_IDStorageCompressionCodec, (void **)&codec) != S_OK || !codec)
        return 2;
    BYTE plain[4096], comp[8192], dec[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (BYTE)((i * 13u) & 0xFFu);
    size_t csz = 0, usz = 0;
    HRESULT h1 = codec->lpVtbl->CompressBuffer(codec, plain, sizeof plain, 0, comp, sizeof comp, &csz);
    HRESULT h2 = (h1 == S_OK) ? codec->lpVtbl->DecompressBuffer(codec, comp, csz, dec, sizeof dec, &usz) : E_FAIL;
    codec->lpVtbl->Release(codec);
    if (h1 != S_OK || h2 != S_OK || usz != sizeof plain || memcmp(dec, plain, sizeof plain) != 0)
        return 3;

    HENHMETAFILE hemf = g_GetEnhMetaFileW(c->emf_path);
    if (!hemf) return 4;
    UINT n = g_GetEnhMetaFileBits(hemf, 0, NULL);
    int emf_ok = 0;
    if (n == c->emf_len) {
        BYTE *buf = (BYTE *)malloc(n);
        if (buf && g_GetEnhMetaFileBits(hemf, n, buf) == n && memcmp(buf, c->emf_ref, n) == 0)
            emf_ok = 1;
        free(buf);
    }
    g_DeleteEnhMetaFile(hemf);
    if (!emf_ok) return 5;

    c->after_commit = cur_stack_committed();
    c->ok = 1;
    return 0;
}

static void test_fd_io_and_tight_thread(int run_thread)
{
    HMODULE hg = LoadLibraryA("gdi32.dll");
    CHECK(hg != NULL, "LoadLibrary(gdi32.dll)");
    if (!hg) return;
    pfn_CreateEnhMetaFileW fnCreate = (pfn_CreateEnhMetaFileW)GetProcAddress(hg, "CreateEnhMetaFileW");
    pfn_GdiComment fnComment = (pfn_GdiComment)GetProcAddress(hg, "GdiComment");
    pfn_CloseEnhMetaFile fnClose = (pfn_CloseEnhMetaFile)GetProcAddress(hg, "CloseEnhMetaFile");
    g_GetEnhMetaFileW = (pfn_GetEnhMetaFileW)GetProcAddress(hg, "GetEnhMetaFileW");
    g_GetEnhMetaFileBits = (pfn_GetEnhMetaFileBits)GetProcAddress(hg, "GetEnhMetaFileBits");
    g_DeleteEnhMetaFile = (pfn_DeleteEnhMetaFile)GetProcAddress(hg, "DeleteEnhMetaFile");
    CHECK(fnCreate && fnComment && fnClose && g_GetEnhMetaFileW && g_GetEnhMetaFileBits && g_DeleteEnhMetaFile,
          "gdi32 EMF exports missing");
    if (!fnCreate || !fnComment || !fnClose || !g_GetEnhMetaFileW || !g_GetEnhMetaFileBits || !g_DeleteEnhMetaFile)
        return;

    WCHAR tdir[MAX_PATH], epath[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW");
    swprintf(epath, MAX_PATH, L"%ls\\h16_frames_%lu.emf", tdir, (unsigned long)GetCurrentProcessId());

    const UINT payload_len = 28000; /* 14 x 2048 B chunks in tt_read_regular_file_buf */
    BYTE *payload = (BYTE *)malloc(payload_len);
    CHECK(payload != NULL, "malloc emf payload");
    if (!payload) return;
    for (UINT i = 0; i < payload_len; i++) payload[i] = (BYTE)((i * 73u + 5u) & 0xFFu);

    RECT rc = { 0, 0, 1000, 1000 };
    HDC hdc = fnCreate(NULL, epath, &rc, NULL);
    CHECK(hdc != NULL, "CreateEnhMetaFileW gle=%lu", GetLastError());
    if (hdc) {
        CHECK(fnComment(hdc, payload_len, payload), "GdiComment");
        HENHMETAFILE h = fnClose(hdc);
        CHECK(h != NULL, "CloseEnhMetaFile");
        if (h) {
            UINT ref_len = g_GetEnhMetaFileBits(h, 0, NULL);
            BYTE *ref_bits = (BYTE *)malloc(ref_len ? ref_len : 1);
            CHECK(ref_len > payload_len && ref_bits && g_GetEnhMetaFileBits(h, ref_len, ref_bits) == ref_len,
                  "reference GetEnhMetaFileBits len=%u", ref_len);
            g_DeleteEnhMetaFile(h);

            if (ref_bits && ref_len > payload_len) {
                FdIoCtx ctx = { epath, ref_bits, ref_len, 0 };
                run_on_fiber(0x1000, 0x40000, fiber_fd_io_emf, &ctx);
                CHECK(ctx.ok == 1, "GetEnhMetaFileW (fd_io large file read) on tight fiber failed");

                if (run_thread && g_OpenColorProfileW) {
                    TightThreadCtx tc = { epath, ref_bits, ref_len, 0, 0 };
                    HANDLE th = CreateThread(NULL, 65536, tight_64k_thread, &tc,
                                             STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
                    CHECK(th != NULL, "CreateThread(64 KiB reserve) gle=%lu", GetLastError());
                    if (th) {
                        DWORD w = WaitForSingleObject(th, 10000);
                        DWORD ec = 99;
                        if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
                        CloseHandle(th);
                        CHECK(w == WAIT_OBJECT_0 && ec == 0 && tc.ok == 1,
                              "64 KiB thread failed: w=%lu ec=0x%lx ok=%d", (unsigned long)w, (unsigned long)ec, tc.ok);
                        CHECK(tc.after_commit <= 40960u,
                              "64 KiB thread stack committed=%zu > 40960 (overflowed reserve)", (size_t)tc.after_commit);
                    }
                }
            }
            free(ref_bits);
        }
        DeleteFileW(epath);
    }
    free(payload);
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    PVOID veh = AddVectoredExceptionHandler(1, overflow_veh);
    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiber gle=%lu", GetLastError());
    if (!g_main_fiber) return 1;

    if (!only || strcmp(only, "mscms_mem") == 0)       test_mscms(1, 0);
    if (!only || strcmp(only, "mscms_file") == 0)      test_mscms(0, 1);
    if (!only || strcmp(only, "gdeflate_comp") == 0)   test_gdeflate(1, 0, 0);
    if (!only || strcmp(only, "gdeflate_decomp") == 0) test_gdeflate(0, 1, 0);
    if (!only || strcmp(only, "gdeflate_stored") == 0) test_gdeflate(0, 0, 1);
    if (!only || strcmp(only, "fd_io") == 0)           test_fd_io_and_tight_thread(only == NULL);

    CHECK(g_overflows == 0, "STATUS_STACK_OVERFLOW count=%ld", (long)g_overflows);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H16_FRAMES_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_FRAMES_1440 OK\n");
    return 0;
}

/* Hunt-9 Wave 1A (H9G-1, H9G-2, H9G-16): D3DCompiler TOCTOU heap buffer overflow,
 * DXBC total TOCTOU / uncapped chunk reserve, and D3DAssemble / ID3DInclude safety. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <d3dcompiler.h>
#include <d3d11shader.h>

#ifndef D3DERR_INVALIDCALL
#define D3DERR_INVALIDCALL ((HRESULT)0x8876086CL)
#endif
#ifndef D3DXERR_INVALIDDATA
#define D3DXERR_INVALIDDATA ((HRESULT)0x88760B59L)
#endif
#ifndef D3DCOMPILER_STRIP_PRIVATE_DATA
#define D3DCOMPILER_STRIP_PRIVATE_DATA 0x00000008
#endif

typedef struct {
    LPCVOID pBytecode;
    SIZE_T BytecodeLength;
} TEST_D3D_SHADER_DATA;

typedef HRESULT (WINAPI *compress_t)(UINT, const TEST_D3D_SHADER_DATA *, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *decompress_t)(const void *, SIZE_T, UINT, UINT, UINT *, UINT, ID3DBlob **, UINT *);
typedef HRESULT (WINAPI *strip_t)(const void *, SIZE_T, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *setpart_t)(const void *, SIZE_T, D3D_BLOB_PART, UINT, const void *, SIZE_T, ID3DBlob **);
typedef HRESULT (WINAPI *loadmod_t)(const void *, SIZE_T, ID3D11Module **);
typedef HRESULT (WINAPI *assemble_t)(const void *, SIZE_T, LPCSTR, const D3D_SHADER_MACRO *, ID3DInclude *, UINT, ID3DBlob **, ID3DBlob **);

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define PTR(b) ((b)->lpVtbl->GetBufferPointer(b))
#define SZ(b) ((b)->lpVtbl->GetBufferSize(b))
#define REL(o) do { if (o) { (o)->lpVtbl->Release(o); (o) = NULL; } } while (0)

/* Valid ps_4_0 "return c * 2" DXBC container (228 bytes, no PRIV chunk) */
static const unsigned char ps_dxbc[] = {
0x44, 0x58, 0x42, 0x43, 0x4b, 0xd0, 0xdb, 0x3a, 0xd1, 0x43, 0x89, 0xa3, 0x82, 0xe0, 0x06, 0x97,
0xb8, 0xbb, 0xd8, 0x2b, 0x01, 0x00, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
0x2c, 0x00, 0x00, 0x00, 0x5c, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x49, 0x53, 0x47, 0x4e,
0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x0f, 0x0f, 0x00, 0x00, 0x43, 0x4f, 0x4c, 0x4f, 0x52, 0x00, 0xab, 0xab, 0x4f, 0x53, 0x47, 0x4e,
0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x0f, 0x00, 0x00, 0x00, 0x53, 0x56, 0x5f, 0x54, 0x61, 0x72, 0x67, 0x65, 0x74, 0x00, 0xab, 0xab,
0x53, 0x48, 0x44, 0x52, 0x4c, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
0x65, 0x00, 0x00, 0x03, 0xf2, 0x20, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x10, 0x00, 0x03,
0xf2, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x0a, 0xf2, 0x20, 0x10, 0x00,
0x00, 0x00, 0x00, 0x00, 0x46, 0x1e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x40, 0x00, 0x00,
0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40,
0x3e, 0x00, 0x00, 0x01
};

/* ---- H9G-1 racer: flips BytecodeLength between 64 and 200 KiB ---- */
typedef struct {
    volatile LONG stop;
    volatile SIZE_T *len_ptr;
    SIZE_T small_len;
    SIZE_T big_len;
    void *volatile *ptr_slot;
    void *good_ptr;
    void *bad_ptr;
    int mode; /* 0 = length toggle, 1 = pointer toggle */
} compress_race_t;

static DWORD WINAPI compress_racer(LPVOID arg)
{
    compress_race_t *r = (compress_race_t *)arg;
    unsigned flip = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        flip ^= 1u;
        if (r->mode == 0) {
            *r->len_ptr = flip ? r->big_len : r->small_len;
        } else {
            *r->ptr_slot = flip ? r->bad_ptr : r->good_ptr;
        }
    }
    return 0;
}

/* ---- H9G-2 racer: flips DXBC header total at offset 24 ---- */
typedef struct {
    volatile LONG stop;
    volatile DWORD *total_ptr;
    DWORD good_total;
    DWORD bad_total;
} dxbc_race_t;

static DWORD WINAPI dxbc_racer(LPVOID arg)
{
    dxbc_race_t *r = (dxbc_race_t *)arg;
    unsigned flip = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        flip ^= 1u;
        *r->total_ptr = flip ? r->bad_total : r->good_total;
    }
    return 0;
}

/* ---- H9G-16 custom ID3DInclude test harness ---- */
typedef struct TestInc TestInc;
typedef struct {
    HRESULT (WINAPI *Open)(TestInc *This, D3D_INCLUDE_TYPE type, LPCSTR name, LPCVOID parent, LPCVOID *data, UINT *bytes);
    HRESULT (WINAPI *Close)(TestInc *This, LPCVOID data);
} TestIncVtbl;

struct TestInc {
    const TestIncVtbl *lpVtbl;
    int mode; /* 0=valid, 1=bad_ptr, 2=huge_bytes, 3=nested_win32, 4=deep32 */
    int open_calls;
    int close_calls;
    const void *last_closed;
    int depth;
};

static const char inc_valid_text[] = "#define GAIN c0\n";
static const char inc_deep_next[] = "/* lvl\ncomment */\r\n#include \"n.inc\"\r\n";
static const char inc_deep_leaf[] = "#define DEEP_REG \\\r\nc0\n";

static HRESULT WINAPI ti_open(TestInc *t, D3D_INCLUDE_TYPE type, LPCSTR name, LPCVOID parent, LPCVOID *data, UINT *bytes)
{
    (void)type; (void)name; (void)parent;
    t->open_calls++;
    if (t->mode == 0) {
        *data = inc_valid_text;
        *bytes = (UINT)(sizeof(inc_valid_text) - 1);
        return S_OK;
    } else if (t->mode == 1) {
        *data = (const void *)(uintptr_t)0x1234;
        *bytes = 64;
        return S_OK;
    } else if (t->mode == 2) {
        *data = inc_valid_text;
        *bytes = 0x7fffffffu;
        return S_OK;
    } else if (t->mode == 3) {
        /* Mode 3: exercise guest Win32 call inside tt::AppCall */
        HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
        if (ev) {
            WaitForSingleObject(ev, 0);
            CloseHandle(ev);
        }
        *data = inc_valid_text;
        *bytes = (UINT)(sizeof(inc_valid_text) - 1);
        return S_OK;
    } else {
        /* Mode 4: nested depth-32 include chain */
        t->depth++;
        if (t->depth < 32) {
            *data = inc_deep_next;
            *bytes = (UINT)(sizeof(inc_deep_next) - 1);
        } else {
            *data = inc_deep_leaf;
            *bytes = (UINT)(sizeof(inc_deep_leaf) - 1);
        }
        return S_OK;
    }
}

static HRESULT WINAPI ti_close(TestInc *t, LPCVOID data)
{
    t->close_calls++;
    t->last_closed = data;
    return S_OK;
}

static const TestIncVtbl g_ti_vtbl = { ti_open, ti_close };
static const TestIncVtbl g_ti_null_open = { NULL, ti_close };
static const TestIncVtbl g_ti_null_close = { ti_open, NULL };

typedef struct {
    assemble_t pAssemble;
    HRESULT hr;
    int open_calls;
    int close_calls;
    SIZE_T blob_size;
} deep_stack_arg_t;

static DWORD WINAPI deep_stack_thread(LPVOID p)
{
    deep_stack_arg_t *a = (deep_stack_arg_t *)p;
    static const char root_asm[] = "/* root\ncomment */#include \"n.inc\"\nps_2_0\nmul r0, \\\nv0, \\\r\nDEEP_REG\nmov oC0, r0\n";
    TestInc inc = { &g_ti_vtbl, 4, 0, 0, NULL, 0 };
    ID3DBlob *sh = NULL, *err = NULL;
    a->hr = a->pAssemble(root_asm, sizeof(root_asm) - 1, "deep.psh", NULL, (ID3DInclude *)&inc, 0, &sh, &err);
    a->open_calls = inc.open_calls;
    a->close_calls = inc.close_calls;
    a->blob_size = sh ? SZ(sh) : 0;
    REL(sh); REL(err);
    return 0;
}

static void test_h9g1_compress(compress_t pCompress, decompress_t pDecompress)
{
    /* Guard-paged region: 2 pages (page 0 RW, page 1 NOACCESS) */
    unsigned char *guard_region = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard_region != NULL);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(guard_region + 4096, 4096, PAGE_NOACCESS, &old_prot));

    ID3DBlob *comp = NULL;

    /* Invalid out-pointer, invalid shader_data pointer, invalid pBytecode pointer */
    TEST_D3D_SHADER_DATA good_item = { ps_dxbc, sizeof(ps_dxbc) };
    TEST_D3D_SHADER_DATA bad_code_item = { (const void *)(uintptr_t)0x1234, 64 };
    CHECK(pCompress(1, (const TEST_D3D_SHADER_DATA *)(uintptr_t)0x1234, 0, &comp) == E_INVALIDARG && !comp);
    CHECK(pCompress(1, &bad_code_item, 0, &comp) == E_INVALIDARG && !comp);
    CHECK(pCompress(1, &good_item, 0, (ID3DBlob **)(uintptr_t)0x1234) == E_INVALIDARG);

    /* Partial shader_data straddling guard page (entry 0 readable, entry 1 NOACCESS) */
    TEST_D3D_SHADER_DATA *edge_items = (TEST_D3D_SHADER_DATA *)(guard_region + 4096 - sizeof(TEST_D3D_SHADER_DATA));
    edge_items[0] = good_item;
    CHECK(pCompress(2, edge_items, 0, &comp) == E_INVALIDARG && !comp);

    /* Wire-format 32-bit payload size overflow (> UINT32_MAX) -> E_OUTOFMEMORY; unreadable 300 MiB -> E_INVALIDARG */
    TEST_D3D_SHADER_DATA overflow_items[2] = {
        { ps_dxbc, 0x90000000u },
        { ps_dxbc, 0x90000000u }
    };
    CHECK(pCompress(2, overflow_items, 0, &comp) == E_OUTOFMEMORY && !comp);
    TEST_D3D_SHADER_DATA big_items[2] = {
        { ps_dxbc, 300u * 1024u * 1024u },
        { ps_dxbc, 300u * 1024u * 1024u }
    };
    CHECK(pCompress(2, big_items, 0, &comp) == E_INVALIDARG && !comp);

    /* Concurrent TOCTOU race: flip BytecodeLength between 64 and 32 KiB */
    enum { BIG_LEN = 32 * 1024, SMALL_LEN = 64 };
    unsigned char *big_buf = (unsigned char *)VirtualAlloc(NULL, 64 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big_buf != NULL);
    for (size_t i = 0; i < BIG_LEN; i++) big_buf[i] = (unsigned char)((i * 37u + 13u) & 0xffu);

    TEST_D3D_SHADER_DATA items[4];
    for (int i = 0; i < 4; i++) {
        items[i].pBytecode = big_buf;
        items[i].BytecodeLength = SMALL_LEN;
    }

    compress_race_t rc;
    memset(&rc, 0, sizeof(rc));
    rc.len_ptr = (volatile SIZE_T *)&items[0].BytecodeLength;
    rc.small_len = SMALL_LEN;
    rc.big_len = BIG_LEN;
    rc.mode = 0;

    HANDLE th = CreateThread(NULL, 0, compress_racer, &rc, 0, NULL);
    CHECK(th != NULL);
    int saw_ok = 0;
    for (int iter = 0; iter < 150; iter++) {
        comp = NULL;
        HRESULT hr = pCompress(4, items, 0, &comp);
        CHECK(hr == S_OK && comp != NULL);
        if (hr == S_OK && comp) {
            saw_ok++;
            if (iter % 15 == 0) {
                ID3DBlob *out_b[4] = { NULL, NULL, NULL, NULL };
                UINT total = 0;
                HRESULT dhr = pDecompress(PTR(comp), SZ(comp), 4, 0, NULL, 0, out_b, &total);
                CHECK(dhr == S_OK && total == 4);
                if (dhr == S_OK) {
                    SIZE_T sz0 = SZ(out_b[0]);
                    CHECK(sz0 == SMALL_LEN || sz0 == BIG_LEN);
                    if (sz0 == SMALL_LEN || sz0 == BIG_LEN)
                        CHECK(memcmp(PTR(out_b[0]), big_buf, sz0) == 0);
                    for (int k = 1; k < 4; k++) {
                        CHECK(SZ(out_b[k]) == SMALL_LEN && memcmp(PTR(out_b[k]), big_buf, SMALL_LEN) == 0);
                    }
                    for (int k = 0; k < 4; k++) REL(out_b[k]);
                }
            }
            REL(comp);
        }
    }
    InterlockedExchange(&rc.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(saw_ok == 150);

    /* Concurrent TOCTOU race: flip pBytecode between valid buffer and PAGE_NOACCESS */
    items[0].BytecodeLength = 128;
    rc.stop = 0;
    rc.mode = 1;
    rc.ptr_slot = (void *volatile *)&items[0].pBytecode;
    rc.good_ptr = big_buf;
    rc.bad_ptr = guard_region + 4096;
    th = CreateThread(NULL, 0, compress_racer, &rc, 0, NULL);
    CHECK(th != NULL);
    for (int iter = 0; iter < 150; iter++) {
        comp = NULL;
        HRESULT hr = pCompress(2, items, 0, &comp);
        CHECK(hr == S_OK || hr == E_INVALIDARG);
        REL(comp);
    }
    InterlockedExchange(&rc.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);

    VirtualFree(big_buf, 0, MEM_RELEASE);
    VirtualFree(guard_region, 0, MEM_RELEASE);
}

static void test_h9g2_dxbc(strip_t pStrip, setpart_t pSetPart, loadmod_t pLoadMod)
{
    ID3DBlob *blob = NULL;
    ID3D11Module *mod = NULL;

    /* Invalid / unmapped pointers */
    CHECK(pStrip((const void *)(uintptr_t)0x1234, 256, D3DCOMPILER_STRIP_PRIVATE_DATA, &blob) == D3DERR_INVALIDCALL && !blob);
    CHECK(pStrip(ps_dxbc, sizeof(ps_dxbc), D3DCOMPILER_STRIP_PRIVATE_DATA, (ID3DBlob **)(uintptr_t)0x1234) == E_FAIL);
    CHECK(pLoadMod((const void *)(uintptr_t)0x1234, 256, &mod) == E_FAIL && !mod);
    CHECK(pLoadMod(ps_dxbc, sizeof(ps_dxbc), (ID3D11Module **)(uintptr_t)0x1234) == E_INVALIDARG);

    /* Crafted header claiming huge chunk count (would trigger multi-GB throwing reserve in parse_dxbc) */
    unsigned char *guard_region = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard_region != NULL);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(guard_region + 4096, 4096, PAGE_NOACCESS, &old_prot));

    unsigned char bad_hdr[64];
    memset(bad_hdr, 0, sizeof(bad_hdr));
    memcpy(bad_hdr, "DXBC", 4);
    DWORD v1 = 1, huge_total = 0x3fffffe0u, huge_count = 0x05555550u; /* ~89M chunks -> >2 GiB reserve */
    memcpy(bad_hdr + 20, &v1, 4);
    memcpy(bad_hdr + 24, &huge_total, 4);
    memcpy(bad_hdr + 28, &huge_count, 4);
    CHECK(pStrip(bad_hdr, huge_total, D3DCOMPILER_STRIP_PRIVATE_DATA, &blob) == D3DERR_INVALIDCALL && !blob);
    CHECK(pLoadMod(bad_hdr, huge_total, &mod) == E_FAIL && !mod);

    /* Mapped 1 MiB buffer with count = 80000 (> MAX_DXBC_CHUNKS = 65536) */
    unsigned char *big_dxbc = (unsigned char *)VirtualAlloc(NULL, 1024 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big_dxbc != NULL);
    memcpy(big_dxbc, "DXBC", 4);
    DWORD mb_total = 1024 * 1024, over_cap_count = 80000;
    memcpy(big_dxbc + 20, &v1, 4);
    memcpy(big_dxbc + 24, &mb_total, 4);
    memcpy(big_dxbc + 28, &over_cap_count, 4);
    CHECK(pStrip(big_dxbc, mb_total, D3DCOMPILER_STRIP_PRIVATE_DATA, &blob) == D3DERR_INVALIDCALL && !blob);
    CHECK(pLoadMod(big_dxbc, mb_total, &mod) == E_FAIL && !mod);
    VirtualFree(big_dxbc, 0, MEM_RELEASE);

    /* Verify normal strip (with and without PRIV) and normal D3DLoadModule still work */
    ID3DBlob *with_priv = NULL;
    CHECK(pSetPart(ps_dxbc, sizeof(ps_dxbc), D3D_BLOB_PRIVATE_DATA, 0, "priv", 4, &with_priv) == S_OK && with_priv);
    if (with_priv) {
        CHECK(pStrip(PTR(with_priv), SZ(with_priv), D3DCOMPILER_STRIP_PRIVATE_DATA, &blob) == S_OK && blob);
        if (blob) {
            CHECK(SZ(blob) == sizeof(ps_dxbc) && memcmp(PTR(blob), ps_dxbc, sizeof(ps_dxbc)) == 0);
            REL(blob);
        }
        REL(with_priv);
    }
    CHECK(pLoadMod(ps_dxbc, sizeof(ps_dxbc), &mod) == S_OK && mod);
    REL(mod);

    /* Concurrent TOCTOU race: place valid ps_dxbc right before PAGE_NOACCESS guard page,
     * flip offset-24 total between sizeof(ps_dxbc) and 0x70000000. */
    unsigned char *edge_dxbc = guard_region + 4096 - sizeof(ps_dxbc);
    memcpy(edge_dxbc, ps_dxbc, sizeof(ps_dxbc));

    dxbc_race_t dr;
    memset(&dr, 0, sizeof(dr));
    dr.total_ptr = (volatile DWORD *)(edge_dxbc + 24);
    dr.good_total = (DWORD)sizeof(ps_dxbc);
    dr.bad_total = 0x70000000u;

    HANDLE th = CreateThread(NULL, 0, dxbc_racer, &dr, 0, NULL);
    CHECK(th != NULL);

    for (int iter = 0; iter < 500; iter++) {
        blob = NULL;
        HRESULT hr = pStrip(edge_dxbc, sizeof(ps_dxbc), D3DCOMPILER_STRIP_PRIVATE_DATA, &blob);
        CHECK(hr == S_OK || hr == D3DERR_INVALIDCALL);
        if (hr == S_OK) {
            CHECK(blob != NULL && SZ(blob) == sizeof(ps_dxbc));
            REL(blob);
        }
    }

    for (int iter = 0; iter < 500; iter++) {
        mod = NULL;
        HRESULT hr = pLoadMod(edge_dxbc, sizeof(ps_dxbc), &mod);
        CHECK(hr == S_OK || hr == E_FAIL);
        REL(mod);
    }

    InterlockedExchange(&dr.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);

    VirtualFree(guard_region, 0, MEM_RELEASE);
}

static void test_h9g16_assemble(assemble_t pAssemble)
{
    static const char ok_asm[] = "ps_2_0\nmov oC0, v0\n";
    static const char inc_asm[] = "#include \"gain.inc\"\nps_2_0\nmul r0, v0, GAIN\nmov oC0, r0\n";
    ID3DBlob *sh = NULL, *err = NULL;

    /* Unmapped data pointer, oversized data_size, invalid out pointers, invalid filename/defines */
    CHECK(FAILED(pAssemble((const void *)(uintptr_t)0x1234, 64, "bad.psh", NULL, NULL, 0, &sh, &err)) && !sh);
    REL(err);
    CHECK(FAILED(pAssemble(ok_asm, (SIZE_T)0x7fffffffu, "huge.psh", NULL, NULL, 0, &sh, &err)) && !sh);
    REL(err);
    CHECK(FAILED(pAssemble(ok_asm, (SIZE_T)(20u * 1024u * 1024u), "big.psh", NULL, NULL, 0, &sh, &err)) && !sh);
    REL(err);
    CHECK(FAILED(pAssemble(ok_asm, sizeof(ok_asm) - 1, "badout.psh", NULL, NULL, 0, (ID3DBlob **)(uintptr_t)0x1234, NULL)));
    CHECK(FAILED(pAssemble(ok_asm, sizeof(ok_asm) - 1, "baderr.psh", NULL, NULL, 0, &sh, (ID3DBlob **)(uintptr_t)0x1234)));
    CHECK(FAILED(pAssemble(ok_asm, sizeof(ok_asm) - 1, (const char *)(uintptr_t)0x1234, NULL, NULL, 0, &sh, &err)) && !sh);
    REL(err);
    CHECK(FAILED(pAssemble(ok_asm, sizeof(ok_asm) - 1, "baddef.psh", (const D3D_SHADER_MACRO *)(uintptr_t)0x1234, NULL, 0, &sh, &err)) && !sh);
    REL(err);

    /* Invalid guest ID3DInclude pointers / vtables */
    CHECK(FAILED(pAssemble(inc_asm, sizeof(inc_asm) - 1, "t.psh", NULL, (ID3DInclude *)(uintptr_t)0x1234, 0, &sh, &err)) && !sh);
    REL(err);

    TestInc bad_vtbl = { (const TestIncVtbl *)(uintptr_t)0x1234, 0, 0, 0, NULL };
    CHECK(FAILED(pAssemble(inc_asm, sizeof(inc_asm) - 1, "t.psh", NULL, (ID3DInclude *)&bad_vtbl, 0, &sh, &err)) && !sh);
    REL(err);

    TestInc null_open = { &g_ti_null_open, 0, 0, 0, NULL };
    CHECK(FAILED(pAssemble(inc_asm, sizeof(inc_asm) - 1, "t.psh", NULL, (ID3DInclude *)&null_open, 0, &sh, &err)) && !sh);
    REL(err);

    TestInc null_close = { &g_ti_null_close, 0, 0, 0, NULL };
    CHECK(FAILED(pAssemble(inc_asm, sizeof(inc_asm) - 1, "t.psh", NULL, (ID3DInclude *)&null_close, 0, &sh, &err)) && !sh);
    REL(err);

    /* Valid ID3DInclude returning unmapped idata -> must fail cleanly AND still call Close(idata) */
    TestInc inc_bad_ptr = { &g_ti_vtbl, 1, 0, 0, NULL };
    CHECK(FAILED(pAssemble(inc_asm, sizeof(inc_asm) - 1, "t.psh", NULL, (ID3DInclude *)&inc_bad_ptr, 0, &sh, &err)) && !sh);
    CHECK(inc_bad_ptr.open_calls == 1 && inc_bad_ptr.close_calls == 1 && inc_bad_ptr.last_closed == (const void *)(uintptr_t)0x1234);
    REL(err);

    /* Valid ID3DInclude returning oversized ibytes (0x7fffffff) -> must fail without SIGABRT AND call Close(idata) */
    TestInc inc_huge = { &g_ti_vtbl, 2, 0, 0, NULL };
    CHECK(FAILED(pAssemble(inc_asm, sizeof(inc_asm) - 1, "t.psh", NULL, (ID3DInclude *)&inc_huge, 0, &sh, &err)) && !sh);
    CHECK(inc_huge.open_calls == 1 && inc_huge.close_calls == 1 && inc_huge.last_closed == inc_valid_text);
    REL(err);

    /* Valid ID3DInclude (mode 0) -> must succeed and pair Open/Close */
    TestInc inc_ok = { &g_ti_vtbl, 0, 0, 0, NULL };
    CHECK(pAssemble(inc_asm, sizeof(inc_asm) - 1, "t.psh", NULL, (ID3DInclude *)&inc_ok, 0, &sh, &err) == S_OK && sh && !err);
    CHECK(inc_ok.open_calls == 1 && inc_ok.close_calls == 1 && inc_ok.last_closed == inc_valid_text);
    REL(sh); REL(err);

    /* Valid ID3DInclude with guest Win32 calls inside AppCall (mode 3) -> must succeed cleanly */
    TestInc inc_win32 = { &g_ti_vtbl, 3, 0, 0, NULL, 0 };
    CHECK(pAssemble(inc_asm, sizeof(inc_asm) - 1, "t.psh", NULL, (ID3DInclude *)&inc_win32, 0, &sh, &err) == S_OK && sh && !err);
    CHECK(inc_win32.open_calls == 1 && inc_win32.close_calls == 1);
    REL(sh); REL(err);

    /* In-place cleaning of block comments, \\\n, \\\r\n, \r, and embedded \0 */
    static const char clean_asm[] = "/* a\nb */ps_2_0\r\n\0mov \\\noC0, \\\r\n/* mid */v0\r\n";
    CHECK(pAssemble(clean_asm, sizeof(clean_asm) - 1, "clean.psh", NULL, NULL, 0, &sh, &err) == S_OK && sh && SZ(sh) > 0 && !err);
    REL(sh); REL(err);

    /* Depth-32 nested #include on a 64 KiB stack thread (verifies no recursive stack blowup) */
    deep_stack_arg_t dsa;
    memset(&dsa, 0, sizeof(dsa));
    dsa.pAssemble = pAssemble;
    dsa.hr = E_FAIL;
    HANDLE dth = CreateThread(NULL, 65536, deep_stack_thread, &dsa, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(dth != NULL);
    if (dth) {
        CHECK(WaitForSingleObject(dth, 5000) == WAIT_OBJECT_0);
        CloseHandle(dth);
        CHECK(dsa.hr == S_OK && dsa.open_calls == 32 && dsa.close_calls == 32 && dsa.blob_size > 0);
    }
}

int main(void)
{
    HMODULE m = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(m != NULL);
    if (!m) return 1;

    compress_t pCompress = (compress_t)GetProcAddress(m, "D3DCompressShaders");
    decompress_t pDecompress = (decompress_t)GetProcAddress(m, "D3DDecompressShaders");
    strip_t pStrip = (strip_t)GetProcAddress(m, "D3DStripShader");
    setpart_t pSetPart = (setpart_t)GetProcAddress(m, "D3DSetBlobPart");
    loadmod_t pLoadMod = (loadmod_t)GetProcAddress(m, "D3DLoadModule");
    assemble_t pAssemble = (assemble_t)GetProcAddress(m, "D3DAssemble");

    CHECK(pCompress && pDecompress && pStrip && pSetPart && pLoadMod && pAssemble);
    if (pCompress && pDecompress) test_h9g1_compress(pCompress, pDecompress);
    if (pStrip && pSetPart && pLoadMod) test_h9g2_dxbc(pStrip, pSetPart, pLoadMod);
    if (pAssemble) test_h9g16_assemble(pAssemble);

    FreeLibrary(m);
    if (fails) {
        printf("TEST_H9_W1A_D3DCOMPILER_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H9_W1A_D3DCOMPILER_1440 OK\n");
    return 0;
}

/* d3dcompiler_47/_46 on DXBC containers without a compiler (src/d3dcompiler.cpp): ID3DBlob from D3DCreateBlob,
 * private data (D3DSetBlobPart, D3DGetBlobPart(D3D_BLOB_PRIVATE_DATA), D3DStripShader(D3DCOMPILER_STRIP_PRIVATE_DATA))
 * and the container checksum. Runs on both architectures; with vkd3d present its parser cross-checks the checksum. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <d3dcompiler.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef HRESULT (WINAPI *createblob_t)(SIZE_T, ID3DBlob **);
typedef HRESULT (WINAPI *getpart_t)(const void *, SIZE_T, D3D_BLOB_PART, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *setpart_t)(const void *, SIZE_T, D3D_BLOB_PART, UINT, const void *, SIZE_T, ID3DBlob **);
typedef HRESULT (WINAPI *strip_t)(const void *, SIZE_T, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *blob1_t)(const void *, SIZE_T, ID3DBlob **);

/* ps_4_0 "return c * 2" with only ISGN, OSGN and SHDR (228 bytes) */
static const unsigned char ps[] = {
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
/* its checksum with a PRIV chunk "hello" (last block < 56 bytes) and with 30 bytes (last block >= 56) */
static const unsigned char sum_hello[16] = { 0xd3, 0xa7, 0xf0, 0x95, 0xaa, 0x8b, 0xcb, 0x66, 0xa0, 0x4b, 0xf9, 0xed, 0xd9, 0x7c, 0x63, 0xbb };
static const unsigned char sum_30[16] = { 0x3f, 0x0b, 0x7b, 0xc0, 0x97, 0xc5, 0x3d, 0x75, 0xf8, 0x58, 0x51, 0x92, 0xf6, 0x94, 0x0d, 0x1e };

static const GUID IID_Blob = { 0x8ba5fb08, 0x5195, 0x40e2, { 0xac, 0x58, 0x0d, 0x98, 0x9c, 0x3a, 0x01, 0x02 } };
static const GUID IID_Factory = { 0x00000001, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

#define PTR(b) ((const unsigned char *)(b)->lpVtbl->GetBufferPointer(b))
#define SIZE(b) ((b)->lpVtbl->GetBufferSize(b))
#define RELEASE(b) do { if (b) { (b)->lpVtbl->Release(b); (b) = NULL; } } while (0)

static int count_priv(ID3DBlob *b)
{
    const unsigned char *d = PTR(b);
    DWORD n, i, off, c = 0;
    memcpy(&n, d + 28, 4);
    for (i = 0; i < n; i++) { memcpy(&off, d + 32 + 4 * i, 4); c += !memcmp(d + off, "PRIV", 4); }
    return (int)c;
}

int main(void)
{
    HMODULE m = LoadLibraryA("d3dcompiler_47.dll"), m46 = LoadLibraryA("d3dcompiler_46.dll");
    CHECK(m && m46);
    if (!m || !m46) { printf("D3DCOMPILER DXBC FAIL\n"); return 1; }
#define GET(t, n) t p##n = (t)GetProcAddress(m, #n); CHECK(p##n != NULL)
    GET(createblob_t, D3DCreateBlob); GET(getpart_t, D3DGetBlobPart); GET(setpart_t, D3DSetBlobPart); GET(strip_t, D3DStripShader);
    GET(blob1_t, D3DGetInputSignatureBlob);
    CHECK(GetProcAddress(m46, "D3DSetBlobPart") != NULL);
    if (fails) { printf("D3DCOMPILER DXBC FAIL\n"); return 1; }

    ID3DBlob *b = NULL, *b2 = NULL, *p = NULL;
    void *q = NULL;

    /* ---- D3DCreateBlob ---- */
    CHECK(pD3DCreateBlob(16, NULL) == E_INVALIDARG);
    CHECK(pD3DCreateBlob(16, &b) == S_OK && b && SIZE(b) == 16 && PTR(b));
    if (b) {
        static const unsigned char zero[16];
        CHECK(!memcmp(PTR(b), zero, 16));
        CHECK(b->lpVtbl->QueryInterface(b, &IID_Blob, &q) == S_OK && q == b);
        if (q) b->lpVtbl->Release(b);
        CHECK(b->lpVtbl->QueryInterface(b, &IID_Factory, &q) == E_NOINTERFACE && !q);
        CHECK(b->lpVtbl->Release(b) == 0);
        b = NULL;
    }
    CHECK(pD3DCreateBlob(0, &b) == S_OK && b && SIZE(b) == 0);
    RELEASE(b);

    /* ---- D3DSetBlobPart: only D3D_BLOB_PRIVATE_DATA ---- */
    CHECK(pD3DSetBlobPart(ps, sizeof ps, D3D_BLOB_PRIVATE_DATA, 0, "hello", 5, NULL) == E_INVALIDARG);
    CHECK(pD3DSetBlobPart(ps, sizeof ps, D3D_BLOB_INPUT_SIGNATURE_BLOB, 0, "hello", 5, &b) == E_NOTIMPL && !b);
    CHECK(pD3DSetBlobPart(ps, sizeof ps, D3D_BLOB_PRIVATE_DATA, 1, "hello", 5, &b) == E_INVALIDARG && !b);
    CHECK(pD3DSetBlobPart("not a shader at all, really not one", 36, D3D_BLOB_PRIVATE_DATA, 0, "hello", 5, &b) == E_INVALIDARG && !b);
    CHECK(pD3DSetBlobPart(ps, sizeof ps - 1, D3D_BLOB_PRIVATE_DATA, 0, "hello", 5, &b) == E_INVALIDARG && !b);   /* truncated */
    CHECK(pD3DSetBlobPart(ps, sizeof ps, D3D_BLOB_PRIVATE_DATA, 0, NULL, 5, &b) == E_INVALIDARG && !b);
    CHECK(pD3DSetBlobPart(ps, sizeof ps, D3D_BLOB_PRIVATE_DATA, 0, "hello", 5, &b) == S_OK && b);
    if (!b) { printf("D3DCOMPILER DXBC FAIL\n"); return 1; }
    CHECK(SIZE(b) == 245 && !memcmp(PTR(b), "DXBC", 4) && !memcmp(PTR(b) + 4, sum_hello, 16) && count_priv(b) == 1);
    CHECK(!memcmp(PTR(b) + 240, "hello", 5));
    {   /* the size field in the header follows */
        DWORD total; memcpy(&total, PTR(b) + 24, 4); CHECK(total == 245);
    }

    /* ---- D3DGetBlobPart(D3D_BLOB_PRIVATE_DATA): the raw bytes ---- */
    CHECK(pD3DGetBlobPart(ps, sizeof ps, D3D_BLOB_PRIVATE_DATA, 0, &p) == E_FAIL && !p);   /* none */
    CHECK(pD3DGetBlobPart(PTR(b), SIZE(b), D3D_BLOB_PRIVATE_DATA, 1, &p) == E_FAIL && !p);
    CHECK(pD3DGetBlobPart(PTR(b), SIZE(b), D3D_BLOB_PRIVATE_DATA, 0, &p) == S_OK && p && SIZE(p) == 5 && !memcmp(PTR(p), "hello", 5));
    RELEASE(p);

    /* replacing it keeps one PRIV chunk; a longer one exercises the other checksum tail */
    CHECK(pD3DSetBlobPart(PTR(b), SIZE(b), D3D_BLOB_PRIVATE_DATA, 0, "0123456789abcdefghijklmnopqrst", 30, &b2) == S_OK && b2);
    if (b2) {
        CHECK(SIZE(b2) == 270 && !memcmp(PTR(b2) + 4, sum_30, 16) && count_priv(b2) == 1);
        CHECK(pD3DGetBlobPart(PTR(b2), SIZE(b2), D3D_BLOB_PRIVATE_DATA, 0, &p) == S_OK && p && SIZE(p) == 30 && !memcmp(PTR(p), "0123456789", 10));
        RELEASE(p);
    }
    CHECK(pD3DSetBlobPart(ps, sizeof ps, D3D_BLOB_PRIVATE_DATA, 0, NULL, 0, &p) == S_OK && p && SIZE(p) == sizeof ps + 12 && count_priv(p) == 1);
    RELEASE(p);

    /* ---- D3DStripShader(D3DCOMPILER_STRIP_PRIVATE_DATA) gives the original container back ---- */
    CHECK(pD3DStripShader(PTR(b2), SIZE(b2), D3DCOMPILER_STRIP_PRIVATE_DATA, &p) == S_OK && p && SIZE(p) == sizeof ps && !memcmp(PTR(p), ps, sizeof ps));
    RELEASE(p);
    CHECK(pD3DStripShader(ps, sizeof ps, D3DCOMPILER_STRIP_PRIVATE_DATA, &p) == S_OK && p && SIZE(p) == sizeof ps && !memcmp(PTR(p), ps, sizeof ps));
    RELEASE(p);

    /* ---- with vkd3d: its container parser accepts our checksum and rejects a wrong one ---- */
    HRESULT hr = pD3DGetInputSignatureBlob(ps, sizeof ps, &p);
    RELEASE(p);
    if (hr == S_OK) {
        CHECK(pD3DGetInputSignatureBlob(PTR(b), SIZE(b), &p) == S_OK && p);
        RELEASE(p);
        if (b2) { CHECK(pD3DGetInputSignatureBlob(PTR(b2), SIZE(b2), &p) == S_OK && p); RELEASE(p); }
        ((unsigned char *)b->lpVtbl->GetBufferPointer(b))[4] ^= 1;   /* ID3DBlob memory is writable */
        CHECK(FAILED(pD3DGetInputSignatureBlob(PTR(b), SIZE(b), &p)) && !p);
        RELEASE(p);
    } else printf("    vkd3d absent (0x%08lx): checksum cross-check skipped\n", (unsigned long)hr);

    RELEASE(b2);
    RELEASE(b);
    if (!fails) printf("D3DCOMPILER DXBC OK\n");
    return fails;
}

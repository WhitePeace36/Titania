/* d3dcompiler_47/_46 on DXBC containers without a compiler (src/d3dcompiler.cpp): ID3DBlob from D3DCreateBlob,
 * private data (D3DSetBlobPart, D3DGetBlobPart(D3D_BLOB_PRIVATE_DATA), D3DStripShader(D3DCOMPILER_STRIP_PRIVATE_DATA))
 * and the container checksum. Runs on both architectures; with vkd3d present its parser cross-checks the checksum. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <d3dcompiler.h>
#include <d3d11shader.h>
#include "dxbc_test_util.h"

#ifndef D3D_COMPRESS_SHADER_KEEP_ALL_PARTS
#define D3D_COMPRESS_SHADER_KEEP_ALL_PARTS 0x00000001
#endif
#ifndef D3D_GET_INST_OFFSETS_INCLUDE_NON_EXECUTABLE
#define D3D_GET_INST_OFFSETS_INCLUDE_NON_EXECUTABLE 0x00000001
#endif
#ifndef D3D_RETURN_PARAMETER_INDEX
#define D3D_RETURN_PARAMETER_INDEX (-1)
#endif
#ifndef D3D_DISASM_ENABLE_INSTRUCTION_OFFSET
#define D3D_DISASM_ENABLE_INSTRUCTION_OFFSET 0x00000020
#endif

typedef struct {
    LPCVOID pBytecode;
    SIZE_T BytecodeLength;
} TEST_D3D_SHADER_DATA;

typedef struct {
    const char *Creator;
    UINT Flags;
    UINT FunctionCount;
} TEST_D3D11_LIBRARY_DESC;

typedef struct {
    UINT Version;
    const char *Creator;
    UINT Flags;
    UINT ConstantBuffers;
    UINT BoundResources;
    UINT InstructionCount;
    UINT TempRegisterCount;
    UINT TempArrayCount;
    UINT DefCount;
    UINT DclCount;
    UINT TextureNormalInstructions;
    UINT TextureLoadInstructions;
    UINT TextureCompInstructions;
    UINT TextureBiasInstructions;
    UINT TextureGradientInstructions;
    UINT FloatInstructionCount;
    UINT IntInstructionCount;
    UINT UintInstructionCount;
    UINT StaticFlowControlCount;
    UINT DynamicFlowControlCount;
    UINT MacroInstructionCount;
    UINT ArrayInstructionCount;
    UINT MovInstructionCount;
    UINT MovcInstructionCount;
    UINT ConversionInstructionCount;
    UINT BitwiseInstructionCount;
    UINT MinFeatureLevel;
    UINT64 RequiredFeatureFlags;
    const char *Name;
    INT FunctionParameterCount;
    BOOL HasReturn;
    BOOL Has10Level9VertexShader;
    BOOL Has10Level9PixelShader;
} TEST_D3D11_FUNCTION_DESC;

typedef struct TestParamRefl TestParamRefl;
typedef struct {
    HRESULT (WINAPI *GetDesc)(TestParamRefl *This, D3D11_PARAMETER_DESC *desc);
} TestParamReflVtbl;
struct TestParamRefl { const TestParamReflVtbl *lpVtbl; };

typedef struct TestFuncRefl TestFuncRefl;
typedef struct {
    HRESULT (WINAPI *GetDesc)(TestFuncRefl *This, TEST_D3D11_FUNCTION_DESC *desc);
    ID3D11ShaderReflectionConstantBuffer *(WINAPI *GetConstantBufferByIndex)(TestFuncRefl *This, UINT index);
    ID3D11ShaderReflectionConstantBuffer *(WINAPI *GetConstantBufferByName)(TestFuncRefl *This, const char *name);
    HRESULT (WINAPI *GetResourceBindingDesc)(TestFuncRefl *This, UINT index, D3D11_SHADER_INPUT_BIND_DESC *desc);
    ID3D11ShaderReflectionVariable *(WINAPI *GetVariableByName)(TestFuncRefl *This, const char *name);
    HRESULT (WINAPI *GetResourceBindingDescByName)(TestFuncRefl *This, const char *name, D3D11_SHADER_INPUT_BIND_DESC *desc);
    TestParamRefl *(WINAPI *GetFunctionParameter)(TestFuncRefl *This, INT index);
} TestFuncReflVtbl;
struct TestFuncRefl { const TestFuncReflVtbl *lpVtbl; };

typedef struct TestLibRefl TestLibRefl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestLibRefl *This, REFIID riid, void **out);
    ULONG (WINAPI *AddRef)(TestLibRefl *This);
    ULONG (WINAPI *Release)(TestLibRefl *This);
    HRESULT (WINAPI *GetDesc)(TestLibRefl *This, TEST_D3D11_LIBRARY_DESC *desc);
    TestFuncRefl *(WINAPI *GetFunctionByIndex)(TestLibRefl *This, INT index);
} TestLibReflVtbl;
struct TestLibRefl { const TestLibReflVtbl *lpVtbl; };

typedef struct {
    UINT ID;
    BOOL InstructionActive;
    BYTE NumRegistersWritten;
    BYTE NumRegistersRead;
    WORD MiscOperations;
    UINT OpcodeType;
    UINT64 CurrentGlobalCycle;
} TEST_D3D11_TRACE_STEP;

typedef struct {
    UINT RegType;
    union { WORD Index1D; WORD Index2D[2]; };
    BYTE OperandIndex;
    BYTE Flags;
} TEST_D3D11_TRACE_REGISTER;

typedef struct {
    UINT Bits[4];
    BYTE ValidMask;
} TEST_D3D11_TRACE_VALUE;

typedef struct MockTrace MockTrace;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockTrace *This, REFIID riid, void **out);
    ULONG (WINAPI *AddRef)(MockTrace *This);
    ULONG (WINAPI *Release)(MockTrace *This);
    HRESULT (WINAPI *TraceReady)(MockTrace *This, UINT64 *pTestCount);
    void (WINAPI *ResetTrace)(MockTrace *This);
    HRESULT (WINAPI *GetTraceStats)(MockTrace *This, void *pStats);
    HRESULT (WINAPI *PSSelectStamp)(MockTrace *This, UINT stamp);
    HRESULT (WINAPI *GetInitialRegisterContents)(MockTrace *This, TEST_D3D11_TRACE_REGISTER *r, TEST_D3D11_TRACE_VALUE *v);
    HRESULT (WINAPI *GetStep)(MockTrace *This, UINT step, TEST_D3D11_TRACE_STEP *out);
    HRESULT (WINAPI *GetWrittenRegister)(MockTrace *This, UINT step, UINT idx, TEST_D3D11_TRACE_REGISTER *r, TEST_D3D11_TRACE_VALUE *v);
    HRESULT (WINAPI *GetReadRegister)(MockTrace *This, UINT step, UINT idx, TEST_D3D11_TRACE_REGISTER *r, TEST_D3D11_TRACE_VALUE *v);
} MockTraceVtbl;
struct MockTrace { const MockTraceVtbl *lpVtbl; BOOL ready; };

static HRESULT WINAPI mt_qi(MockTrace *t, REFIID riid, void **out) { (void)t; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mt_addref(MockTrace *t) { (void)t; return 1; }
static ULONG WINAPI mt_release(MockTrace *t) { (void)t; return 1; }
static HRESULT WINAPI mt_ready(MockTrace *t, UINT64 *cnt) { if (cnt) *cnt = 1; return t->ready ? S_OK : S_FALSE; }
static void WINAPI mt_reset(MockTrace *t) { (void)t; }
static HRESULT WINAPI mt_stats(MockTrace *t, void *s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI mt_stamp(MockTrace *t, UINT s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI mt_initreg(MockTrace *t, TEST_D3D11_TRACE_REGISTER *r, TEST_D3D11_TRACE_VALUE *v) { (void)t; (void)r; (void)v; return S_OK; }
static HRESULT WINAPI mt_step(MockTrace *t, UINT step, TEST_D3D11_TRACE_STEP *out)
{
    (void)t;
    if (step >= 2) return E_INVALIDARG;
    memset(out, 0, sizeof *out);
    out->ID = step; /* 0-based executable instruction index: 0 = mul, 1 = ret */
    out->InstructionActive = TRUE;
    out->NumRegistersRead = step == 0 ? 1 : 2;
    out->NumRegistersWritten = step == 0 ? 1 : 0;
    out->CurrentGlobalCycle = 100 + step;
    return S_OK;
}
static HRESULT WINAPI mt_written(MockTrace *t, UINT step, UINT idx, TEST_D3D11_TRACE_REGISTER *r, TEST_D3D11_TRACE_VALUE *v)
{
    (void)t; (void)step; (void)idx;
    memset(r, 0, sizeof *r); memset(v, 0, sizeof *v);
    r->RegType = 6; r->Index1D = 0; /* D3D11_TRACE_OUTPUT_REGISTER -> o0 */
    v->Bits[0] = 0x40000000u; v->ValidMask = 0xf;
    return S_OK;
}
static HRESULT WINAPI mt_read(MockTrace *t, UINT step, UINT idx, TEST_D3D11_TRACE_REGISTER *r, TEST_D3D11_TRACE_VALUE *v)
{
    (void)t;
    memset(r, 0, sizeof *r); memset(v, 0, sizeof *v);
    if (step == 0) {
        r->RegType = 1; r->Index1D = 0; /* D3D11_TRACE_INPUT_REGISTER -> v0 */
    } else if (idx == 0) {
        r->RegType = 4; r->Index1D = 2; /* D3D11_TRACE_TEMP_REGISTER -> r2 (1D) */
    } else {
        r->RegType = 8; r->Index2D[0] = 1; r->Index2D[1] = 3; /* D3D11_TRACE_CONSTANT_BUFFER -> cb[1][3] (2D) */
    }
    v->Bits[0] = 0x3f800000u; v->ValidMask = 0xf;
    return S_OK;
}
static const MockTraceVtbl mock_trace_vtbl = {
    mt_qi, mt_addref, mt_release, mt_ready, mt_reset, mt_stats, mt_stamp, mt_initreg, mt_step, mt_written, mt_read
};

static const GUID IID_LibRefl = { 0x54384f1b, 0x5b3e, 0x4bb7, { 0xae, 0x01, 0x60, 0xba, 0x30, 0x97, 0xcb, 0xb6 } };
static const GUID IID_Mod = { 0xcac701ee, 0x80fc, 0x4122, { 0x82, 0x42, 0x10, 0xb3, 0x9c, 0x8c, 0xec, 0x34 } };
static const GUID IID_ModInst = { 0x469e07f7, 0x045a, 0x48d5, { 0xaa, 0x12, 0x68, 0xa4, 0x78, 0xcd, 0xf7, 0x5d } };
static const GUID IID_Linker_ = { 0x59a6cd0e, 0xe10d, 0x4c1f, { 0x88, 0xc0, 0x63, 0xab, 0xa1, 0xda, 0xf3, 0x0e } };
static const GUID IID_FLG_ = { 0x54133220, 0x1ce8, 0x43d3, { 0x82, 0x36, 0x98, 0x55, 0xc5, 0xce, 0xec, 0xff } };
static const GUID IID_Node_ = { 0xd80dd70c, 0x8d2f, 0x4751, { 0x94, 0xa1, 0x03, 0xc7, 0x9b, 0x35, 0x56, 0xdb } };

static void wr32_le(unsigned char *p, DWORD v) { memcpy(p, &v, 4); }
static size_t make_dxbc_raw(unsigned char *dst, DWORD count, const DWORD *tags, const unsigned char *const *datas, const DWORD *sizes)
{
    size_t off = 32 + 4 * count;
    memset(dst, 0, off);
    memcpy(dst, "DXBC", 4);
    wr32_le(dst + 20, 1);
    wr32_le(dst + 28, count);
    for (DWORD i = 0; i < count; i++) {
        off = (off + 3) & ~(size_t)3;
        wr32_le(dst + 32 + 4 * i, (DWORD)off);
        wr32_le(dst + off, tags[i]);
        wr32_le(dst + off + 4, sizes[i]);
        if (sizes[i]) memcpy(dst + off + 8, datas[i], sizes[i]);
        off += 8 + sizes[i];
    }
    wr32_le(dst + 24, (DWORD)off);
    dxbc_test_stamp_md5(dst, off);
    return off;
}

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef HRESULT (WINAPI *createblob_t)(SIZE_T, ID3DBlob **);
typedef HRESULT (WINAPI *getpart_t)(const void *, SIZE_T, D3D_BLOB_PART, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *setpart_t)(const void *, SIZE_T, D3D_BLOB_PART, UINT, const void *, SIZE_T, ID3DBlob **);
typedef HRESULT (WINAPI *strip_t)(const void *, SIZE_T, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *blob1_t)(const void *, SIZE_T, ID3DBlob **);
typedef HRESULT (WINAPI *compress_t)(UINT, const TEST_D3D_SHADER_DATA *, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *decompress_t)(const void *, SIZE_T, UINT, UINT, UINT *, UINT, ID3DBlob **, UINT *);
typedef HRESULT (WINAPI *trace_offs_t)(const void *, SIZE_T, UINT, SIZE_T, SIZE_T, SIZE_T *, SIZE_T *);
typedef HRESULT (WINAPI *disasm_reg_t)(const void *, SIZE_T, UINT, LPCSTR, SIZE_T, SIZE_T, SIZE_T *, ID3DBlob **);
typedef HRESULT (WINAPI *disasm_trace_t)(const void *, SIZE_T, void *, UINT, UINT, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *assemble_t)(const void *, SIZE_T, LPCSTR, const D3D_SHADER_MACRO *, ID3DInclude *, UINT, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *loadmod_t)(const void *, SIZE_T, ID3D11Module **);
typedef HRESULT (WINAPI *createlinker_t)(ID3D11Linker **);
typedef HRESULT (WINAPI *createflg_t)(UINT, ID3D11FunctionLinkingGraph **);
typedef HRESULT (WINAPI *reflectlib_t)(const void *, SIZE_T, REFIID, void **);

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
    CHECK(pD3DCreateBlob(16, NULL) == (HRESULT)0x8876086c /* D3DERR_INVALIDCALL */);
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
    CHECK(pD3DSetBlobPart(ps, sizeof ps, D3D_BLOB_INPUT_SIGNATURE_BLOB, 0, "hello", 5, &b) == (HRESULT)0x8876086c /* D3DERR_INVALIDCALL */ && !b);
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
    CHECK(pD3DGetBlobPart(PTR(b), SIZE(b), D3D_BLOB_PRIVATE_DATA, 1, &p) == (HRESULT)0x8876086c /* D3DERR_INVALIDCALL */ && !p);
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

    /* ---- D3DCompressShaders / D3DDecompressShaders (both _46 and _47) ---- */
    {
        GET(compress_t, D3DCompressShaders);
        GET(decompress_t, D3DDecompressShaders);
        CHECK(GetProcAddress(m46, "D3DCompressShaders") != NULL);
        CHECK(GetProcAddress(m46, "D3DDecompressShaders") != NULL);
        if (pD3DCompressShaders && pD3DDecompressShaders) {
            static const unsigned char s1[] = "SHADER_PAYLOAD_ONE_0123456789_AAAAAAAAAA";
            static const unsigned char s2[] = "SHADER_PAYLOAD_TWO_BBBBBBBBBBBBBBBBBBBBB";
            TEST_D3D_SHADER_DATA items[3] = {
                { ps, sizeof ps },
                { s1, sizeof s1 },
                { s2, sizeof s2 },
            };
            ID3DBlob *comp = NULL;
            CHECK(pD3DCompressShaders(3, items, 0, NULL) == E_INVALIDARG);
            CHECK(pD3DCompressShaders(0, items, 0, &comp) == E_INVALIDARG && !comp);
            CHECK(pD3DCompressShaders(3, NULL, 0, &comp) == E_INVALIDARG && !comp);
            CHECK(pD3DCompressShaders(3, items, 0x80, &comp) == E_INVALIDARG && !comp);
            CHECK(pD3DCompressShaders(3, items, D3D_COMPRESS_SHADER_KEEP_ALL_PARTS, &comp) == S_OK && comp && SIZE(comp) > 24);
            if (comp) {
                UINT total = 0;
                CHECK(pD3DDecompressShaders(NULL, 0, 1, 0, NULL, 0, &b, &total) == E_INVALIDARG);
                CHECK(pD3DDecompressShaders(PTR(comp), SIZE(comp), 1, 0, NULL, 1, &b, &total) == E_INVALIDARG);
                CHECK(pD3DDecompressShaders(PTR(comp), SIZE(comp), 1, 0, NULL, 0, NULL, &total) == E_INVALIDARG);
                /* query total shader count with uNumShaders == 0 */
                CHECK(pD3DDecompressShaders(PTR(comp), SIZE(comp), 0, 0, NULL, 0, NULL, &total) == S_OK && total == 3);
                /* full sequential round-trip */
                ID3DBlob *out3[3] = { NULL, NULL, NULL };
                total = 0;
                CHECK(pD3DDecompressShaders(PTR(comp), SIZE(comp), 3, 0, NULL, 0, out3, &total) == S_OK && total == 3);
                CHECK(out3[0] && SIZE(out3[0]) == sizeof ps && !memcmp(PTR(out3[0]), ps, sizeof ps));
                CHECK(out3[1] && SIZE(out3[1]) == sizeof s1 && !memcmp(PTR(out3[1]), s1, sizeof s1));
                CHECK(out3[2] && SIZE(out3[2]) == sizeof s2 && !memcmp(PTR(out3[2]), s2, sizeof s2));
                for (int i = 0; i < 3; i++) RELEASE(out3[i]);
                /* start index subset & bounded zeroing when num_shaders exceeds remaining */
                ID3DBlob *sub1 = NULL;
                CHECK(pD3DDecompressShaders(PTR(comp), SIZE(comp), 1, 2, NULL, 0, &sub1, NULL) == S_OK && sub1);
                CHECK(sub1 && SIZE(sub1) == sizeof s2 && !memcmp(PTR(sub1), s2, sizeof s2));
                RELEASE(sub1);
                {
                    ID3DBlob *canary_arr[2] = { NULL, (ID3DBlob *)(UINT_PTR)0xdeadbeef };
                    CHECK(pD3DDecompressShaders(PTR(comp), SIZE(comp), 100, 2, NULL, 0, canary_arr, NULL) == S_OK && canary_arr[0]);
                    CHECK(canary_arr[1] == (ID3DBlob *)(UINT_PTR)0xdeadbeef);
                    RELEASE(canary_arr[0]);
                }
                total = 77;
                CHECK(pD3DDecompressShaders(PTR(comp), SIZE(comp), 1, 3, NULL, 0, &sub1, &total) == E_INVALIDARG && total == 0);
                /* explicit index array (out-of-order subset + invalid index check) */
                UINT idxs[2] = { 2, 0 };
                ID3DBlob *out2[2] = { NULL, NULL };
                CHECK(pD3DDecompressShaders(PTR(comp), SIZE(comp), 2, 0, idxs, 0, out2, &total) == S_OK && total == 3);
                CHECK(out2[0] && SIZE(out2[0]) == sizeof s2 && !memcmp(PTR(out2[0]), s2, sizeof s2));
                CHECK(out2[1] && SIZE(out2[1]) == sizeof ps && !memcmp(PTR(out2[1]), ps, sizeof ps));
                RELEASE(out2[0]); RELEASE(out2[1]);
                UINT bad_idx[1] = { 99 };
                CHECK(pD3DDecompressShaders(PTR(comp), SIZE(comp), 1, 0, bad_idx, 0, &sub1, NULL) == E_INVALIDARG);
                /* corrupt data rejected */
                CHECK(FAILED(pD3DDecompressShaders(PTR(comp), SIZE(comp) - 2, 1, 0, NULL, 0, &sub1, NULL)));
                ((unsigned char *)comp->lpVtbl->GetBufferPointer(comp))[SIZE(comp) - 1] ^= 0xff;
                CHECK(FAILED(pD3DDecompressShaders(PTR(comp), SIZE(comp), 1, 0, NULL, 0, &sub1, NULL)));
                RELEASE(comp);
            }
            /* Zip-bomb / absurd header size & shader-count caps rejected without OOM */
            CHECK(pD3DCompressShaders(100000u, items, 0, &comp) == E_INVALIDARG && !comp);
            {
                unsigned char bomb[32];
                memset(bomb, 0, sizeof bomb);
                wr32_le(bomb + 0, 0x43443344u); /* D3DC */
                wr32_le(bomb + 4, 1);
                wr32_le(bomb + 8, 1);
                wr32_le(bomb + 12, 512u * 1024u * 1024u); /* claims 512 MiB from 8 bytes */
                ID3DBlob *out_b = NULL;
                CHECK(pD3DDecompressShaders(bomb, sizeof bomb, 1, 0, NULL, 0, &out_b, NULL) == E_FAIL && !out_b);
                /* Excessive shader count in header */
                wr32_le(bomb + 8, 100000u);
                wr32_le(bomb + 12, 400000u);
                CHECK(pD3DDecompressShaders(bomb, sizeof bomb, 1, 0, NULL, 0, &out_b, NULL) == E_FAIL && !out_b);
            }
        }
    }

    /* ---- D3DGetTraceInstructionOffsets & D3DDisassembleRegion ---- */
    {
        GET(trace_offs_t, D3DGetTraceInstructionOffsets);
        GET(disasm_reg_t, D3DDisassembleRegion);
        CHECK(GetProcAddress(m46, "D3DGetTraceInstructionOffsets") != NULL);
        CHECK(GetProcAddress(m46, "D3DDisassembleRegion") != NULL);
        if (pD3DGetTraceInstructionOffsets && pD3DDisassembleRegion) {
            SIZE_T total = 99, offs[8] = { 0 };
            CHECK(pD3DGetTraceInstructionOffsets(NULL, 0, 0, 0, 0, NULL, &total) == E_INVALIDARG && total == 0);
            CHECK(pD3DGetTraceInstructionOffsets(ps, sizeof ps, 0x80, 0, 0, NULL, &total) == E_INVALIDARG);
            /* ps[] has 2 declarations (offsets 0, 12) and 2 executable instructions: mul (24), ret (64) */
            CHECK(pD3DGetTraceInstructionOffsets(ps, sizeof ps, 0, 0, 4, offs, &total) == S_OK && total == 2);
            CHECK(offs[0] == 24 && offs[1] == 64);
            CHECK(pD3DGetTraceInstructionOffsets(ps, sizeof ps, D3D_GET_INST_OFFSETS_INCLUDE_NON_EXECUTABLE, 0, 4, offs, &total) == S_OK && total == 4);
            CHECK(offs[0] == 0 && offs[1] == 12 && offs[2] == 24 && offs[3] == 64);
            /* start index subset & out of range */
            SIZE_T sub[2] = { 0, 0 };
            CHECK(pD3DGetTraceInstructionOffsets(ps, sizeof ps, D3D_GET_INST_OFFSETS_INCLUDE_NON_EXECUTABLE, 2, 2, sub, &total) == S_OK && total == 4);
            CHECK(sub[0] == 24 && sub[1] == 64);
            CHECK(pD3DGetTraceInstructionOffsets(ps, sizeof ps, 0, 2, 1, sub, &total) == E_INVALIDARG);

            /* D3DDisassembleRegion: split across two regions using pFinishByteOffset */
            SIZE_T fin = 0, fin2 = 0;
            ID3DBlob *r1 = NULL, *r2 = NULL;
            CHECK(pD3DDisassembleRegion(ps, sizeof ps, 0, NULL, 0, 2, &fin, NULL) == E_INVALIDARG);
            CHECK(pD3DDisassembleRegion(NULL, 0, 0, NULL, 0, 2, &fin, &r1) == E_INVALIDARG && !r1);
            CHECK(pD3DDisassembleRegion(ps, sizeof ps, 0, NULL, 3, 1, &fin, &r1) == E_INVALIDARG && !r1); /* unaligned offset */
            CHECK(pD3DDisassembleRegion(ps, sizeof ps, D3D_DISASM_ENABLE_INSTRUCTION_OFFSET, "region1", 0, 2, &fin, &r1) == S_OK && r1);
            CHECK(fin == 24 && strstr((const char *)PTR(r1), "region1") && strstr((const char *)PTR(r1), "dcl_output"));
            CHECK(pD3DDisassembleRegion(ps, sizeof ps, 0, NULL, fin, 2, &fin2, &r2) == S_OK && r2);
            CHECK(fin2 == 68 && strstr((const char *)PTR(r2), "mul") && strstr((const char *)PTR(r2), "ret"));
            RELEASE(r1); RELEASE(r2);

            /* Overlapping DXBC chunk table rejected cleanly */
            {
                unsigned char ov[128];
                memset(ov, 0, sizeof ov);
                memcpy(ov, "DXBC", 4);
                wr32_le(ov + 20, 1);
                wr32_le(ov + 24, 60);
                wr32_le(ov + 28, 2);
                wr32_le(ov + 32, 40);
                wr32_le(ov + 36, 40); /* duplicate/overlapping chunk offset */
                memcpy(ov + 40, "SHDR", 4);
                wr32_le(ov + 44, 12);
                wr32_le(ov + 48, 0x00000040u);
                wr32_le(ov + 52, 3);
                wr32_le(ov + 56, 62u | (1u << 24)); /* ret */
                ID3DBlob *ov_b = NULL;
                CHECK(pD3DSetBlobPart(ov, 60, D3D_BLOB_PRIVATE_DATA, 0, "x", 1, &ov_b) == E_INVALIDARG && !ov_b);
                CHECK(pD3DGetTraceInstructionOffsets(ov, 60, 0, 0, 0, NULL, &total) == E_INVALIDARG);
            }

            /* SM5 opcodes: DCL_THREAD_GROUP(155), DCL_UAV_TYPED(156), DCL_RESOURCE_RAW(161), DCL_GS_INSTANCE_COUNT(206)
             * are non-executable; LD_UAV_TYPED(163), STORE_UAV_TYPED(164), LD_RAW(165), ATOMIC_IADD(173), RET(62) are executable */
            {
                DWORD shex_dw[] = {
                    0x00050050u, 11, /* cs_5_0, 11 dwords */
                    155u | (1u << 24), /* dcl_thread_group */
                    156u | (1u << 24), /* dcl_uav_typed */
                    161u | (1u << 24), /* dcl_resource_raw */
                    206u | (1u << 24), /* dcl_gs_instance_count */
                    163u | (1u << 24), /* ld_uav_typed */
                    164u | (1u << 24), /* store_uav_typed */
                    165u | (1u << 24), /* ld_raw */
                    173u | (1u << 24), /* atomic_iadd */
                    62u  | (1u << 24), /* ret */
                };
                unsigned char sm5_dxbc[256];
                DWORD stag[1] = { 0x58454853u /* SHEX */ };
                const unsigned char *sdata[1] = { (const unsigned char *)shex_dw };
                DWORD ssz[1] = { sizeof shex_dw };
                size_t sm5_len = make_dxbc_raw(sm5_dxbc, 1, stag, sdata, ssz);
                SIZE_T sm5_exec = 0, sm5_all = 0;
                CHECK(pD3DGetTraceInstructionOffsets(sm5_dxbc, sm5_len, 0, 0, 0, NULL, &sm5_exec) == S_OK && sm5_exec == 5);
                CHECK(pD3DGetTraceInstructionOffsets(sm5_dxbc, sm5_len, D3D_GET_INST_OFFSETS_INCLUDE_NON_EXECUTABLE, 0, 0, NULL, &sm5_all) == S_OK && sm5_all == 9);
                /* Non-CUSTOMDATA instruction with len == 0 must be rejected */
                DWORD bad_shex[] = { 0x00050050u, 4, 58u /* nop with len=0 */, 2u };
                const unsigned char *bdata[1] = { (const unsigned char *)bad_shex };
                DWORD bsz[1] = { sizeof bad_shex };
                size_t bad_len = make_dxbc_raw(sm5_dxbc, 1, stag, bdata, bsz);
                CHECK(pD3DGetTraceInstructionOffsets(sm5_dxbc, bad_len, 0, 0, 0, NULL, &sm5_exec) == E_INVALIDARG);

                /* H1: CUSTOMDATA is opcode 53 (len field == 0, actual length in dw[1]) and deriv_rtx/dsx is opcode 11 (executable) */
                DWORD cd_shex[] = {
                    0x00000050u, 14, /* ps_5_0, 14 dwords */
                    53u, 6u, 0x3f800000u, 0x40000000u, 0x40400000u, 0x40800000u, /* CUSTOMDATA (6 dwords, non-exec) */
                    11u | (5u << 24), 0x001000f2u, 0u, 0x00100e46u, 0u,          /* deriv_rtx r0, r0 (5 dwords, exec) */
                    62u | (1u << 24),                                             /* ret (1 dword, exec) */
                };
                const unsigned char *cd_data[1] = { (const unsigned char *)cd_shex };
                DWORD cd_sz[1] = { sizeof cd_shex };
                size_t cd_len = make_dxbc_raw(sm5_dxbc, 1, stag, cd_data, cd_sz);
                SIZE_T cd_offs[4] = { 0 };
                CHECK(pD3DGetTraceInstructionOffsets(sm5_dxbc, cd_len, 0, 0, 4, cd_offs, &sm5_exec) == S_OK && sm5_exec == 2);
                CHECK(cd_offs[0] == 24 && cd_offs[1] == 44);
                CHECK(pD3DGetTraceInstructionOffsets(sm5_dxbc, cd_len, D3D_GET_INST_OFFSETS_INCLUDE_NON_EXECUTABLE, 0, 0, NULL, &sm5_all) == S_OK && sm5_all == 3);
            }
        }
    }

    /* ---- D3DDisassemble11Trace ---- */
    {
        GET(disasm_trace_t, D3DDisassemble11Trace);
        CHECK(GetProcAddress(m46, "D3DDisassemble11Trace") != NULL);
        if (pD3DDisassemble11Trace) {
            MockTrace mt = { &mock_trace_vtbl, FALSE };
            ID3DBlob *tb = NULL;
            CHECK(pD3DDisassemble11Trace(ps, sizeof ps, &mt, 0, 1, 0, NULL) == E_POINTER);
            CHECK(pD3DDisassemble11Trace(NULL, 0, &mt, 0, 1, 0, &tb) == E_INVALIDARG && !tb);
            CHECK(pD3DDisassemble11Trace(ps, sizeof ps, NULL, 0, 1, 0, &tb) == E_INVALIDARG && !tb);
            CHECK(FAILED(pD3DDisassemble11Trace(ps, sizeof ps, &mt, 0, 2, 0, &tb)) && !tb); /* TraceReady == S_FALSE */
            mt.ready = TRUE;
            CHECK(pD3DDisassemble11Trace(ps, sizeof ps, &mt, 0, 2, D3D_DISASM_ENABLE_INSTRUCTION_CYCLE, &tb) == S_OK && tb);
            if (tb) {
                const char *s = (const char *)PTR(tb);
                CHECK(strstr(s, "step 0") && strstr(s, "step 1") && strstr(s, "cycle 100") && strstr(s, "mul") && strstr(s, "ret"));
                CHECK(strstr(s, "read v0") && strstr(s, "write o0") && strstr(s, "read r2") && strstr(s, "read cb[1][3]"));
                RELEASE(tb);
            }
        }
    }

    /* ---- D3DAssemble (SM1.x / SM2.x / SM3.0) ---- */
    {
        GET(assemble_t, D3DAssemble);
        CHECK(GetProcAddress(m46, "D3DAssemble") != NULL);
        if (pD3DAssemble) {
            ID3DBlob *asm_b = NULL, *asm_err = NULL;
            /* vs.1.1 exact DWORD match */
            static const char vs11[] = "vs.1.1\r\n// comment\r\n; semi\r\nadd r0, r0, r1\n";
            static const DWORD exp_vs11[] = { 0xfffe0101, 0x00000002, 0x800f0000, 0x80e40000, 0x80e40001, 0x0000ffff };
            CHECK(pD3DAssemble(vs11, sizeof vs11 - 1, "t.vsh", NULL, NULL, 0, &asm_b, &asm_err) == S_OK && asm_b && !asm_err);
            if (asm_b) {
                CHECK(SIZE(asm_b) == sizeof exp_vs11 && !memcmp(PTR(asm_b), exp_vs11, sizeof exp_vs11));
                RELEASE(asm_b);
            }
            /* vs_2_0 with relative addressing and swizzle exact DWORD match */
            static const char vs20[] = "vs_2_0\nmov r0, -c0[a0.w+5].x\n";
            static const DWORD exp_vs20[] = { 0xfffe0200, 0x03000001, 0x800f0000, 0xa1002005, 0xb0ff0000, 0x0000ffff };
            CHECK(pD3DAssemble(vs20, sizeof vs20 - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err) == S_OK && asm_b && !asm_err);
            if (asm_b) {
                CHECK(SIZE(asm_b) == sizeof exp_vs20 && !memcmp(PTR(asm_b), exp_vs20, sizeof exp_vs20));
                RELEASE(asm_b);
            }
            /* ps_3_0 with macro define, dcl, def, mad */
            static const char ps30[] =
                "ps_3_0\n"
                "def c0, SCALE, 1.0, 1.0, 1.0\n"
                "dcl_texcoord0 v0.xy\n"
                "mad oC0, v0, c0, c0\n";
            D3D_SHADER_MACRO defs[] = { { "SCALE", "2.0" }, { NULL, NULL } };
            CHECK(pD3DAssemble(ps30, sizeof ps30 - 1, "t.psh", defs, NULL, 0, &asm_b, &asm_err) == S_OK && asm_b && !asm_err);
            if (asm_b) {
                DWORD ver = 0; memcpy(&ver, PTR(asm_b), 4);
                CHECK(ver == 0xffff0300 && SIZE(asm_b) >= 40);
                RELEASE(asm_b);
            }
            /* invalid syntax returns error code + error messages blob */
            static const char bad_asm[] = "ps_2_0\nbogus_op r0, r1\n";
            CHECK(FAILED(pD3DAssemble(bad_asm, sizeof bad_asm - 1, "bad.psh", NULL, NULL, 0, &asm_b, &asm_err)) && !asm_b && asm_err);
            if (asm_err) {
                CHECK(strstr((const char *)PTR(asm_err), "bad.psh") != NULL);
                RELEASE(asm_err);
            }
            static const char bad_comma[] = "vs_2_0\nmov r0, \n";
            CHECK(FAILED(pD3DAssemble(bad_comma, sizeof bad_comma - 1, "comma.vsh", NULL, NULL, 0, &asm_b, &asm_err)) && !asm_b && asm_err);
            RELEASE(asm_err);
            /* defi (0x30) and defb (0x2f) opcodes */
            static const char defs_vs[] = "vs_2_0\ndefi i0, 1, 2, 3, 4\ndefb b0, true\nmov r0, v0\n";
            CHECK(pD3DAssemble(defs_vs, sizeof defs_vs - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err) == S_OK && asm_b && !asm_err);
            if (asm_b) {
                DWORD op_defi = 0, op_defb = 0;
                memcpy(&op_defi, PTR(asm_b) + 4, 4);
                memcpy(&op_defb, PTR(asm_b) + 28, 4);
                CHECK((op_defi & 0xffff) == 0x30 && (op_defb & 0xffff) == 0x2f);
                RELEASE(asm_b);
            }
            CHECK(FAILED(pD3DAssemble(NULL, 0, NULL, NULL, NULL, 0, &asm_b, &asm_err)) && !asm_b);
            RELEASE(asm_err);

            /* D3DAssemble: D3D_COMPILE_STANDARD_FILE_INCLUDE, #define propagation across #include, #if 0,
             * self-recursive macro safety, c[0]/c[a0.x]/|r0|.xyz/c0[a0.x+2048]/(p0) call l0, lexer edge cases */
            {
                HANDLE hf = CreateFileA("d3dc_asm_inc.psh", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    static const char inc_body[] = "#define INC_CONST 3.5f\n";
                    DWORD wr = 0;
                    WriteFile(hf, inc_body, sizeof inc_body - 1, &wr, NULL);
                    CloseHandle(hf);
                    static const char src_inc[] =
                        "#include \"d3dc_asm_inc.psh\"\n"
                        "#if 0\n"
                        "this_must_be_skipped_completely\n"
                        "#else\n"
                        "ps_3_0\n"
                        "def c0, INC_CONST, 0.0, 0.0, 1.0\n"
                        "mov oC0, c0\n"
                        "#endif\n";
                    CHECK(pD3DAssemble(src_inc, sizeof src_inc - 1, "main_inc.psh", NULL, D3D_COMPILE_STANDARD_FILE_INCLUDE, 0, &asm_b, &asm_err) == S_OK && asm_b && !asm_err);
                    RELEASE(asm_b); RELEASE(asm_err);
                    DeleteFileA("d3dc_asm_inc.psh");
                }
                /* Self-recursive macro does not explode/abort */
                static const char rec_mac[] = "#define BOOM BOOM BOOM BOOM BOOM BOOM BOOM BOOM\nvs_2_0\nmov r0, v0\n";
                CHECK(pD3DAssemble(rec_mac, sizeof rec_mac - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err) == S_OK && asm_b);
                RELEASE(asm_b); RELEASE(asm_err);
                /* c[0], c[a0.x], |r0|.xyz, c0[a0.x+2048] (CONST2=11), (p0) call l0 (predicate before l0) */
                static const char vs30_ext[] =
                    "vs_3_0\n"
                    "mov r0, c[0]\n"
                    "mov r1, c[a0.x]\n"
                    "mov r2, |r0|.xyz\n"
                    "mov r3, c0[a0.x + 2048]\n"
                    "(p0) call l0\n";
                CHECK(pD3DAssemble(vs30_ext, sizeof vs30_ext - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err) == S_OK && asm_b && !asm_err);
                if (asm_b) {
                    const DWORD *w = (const DWORD *)PTR(asm_b);
                    size_t nw = SIZE(asm_b) / 4;
                    /* Locate c0[a0.x + 2048] token (4th mov): verify reg_type == 11 (CONST2: low3=3 in bits 28..30, hi2=1 in bits 11..12) */
                    BOOL found_const2 = FALSE, found_pred_call = FALSE;
                    for (size_t i = 1; i + 2 < nw; i++) {
                        DWORD rt = ((w[i] >> 28) & 7u) | (((w[i] >> 11) & 3u) << 3);
                        if ((w[i] & 0x80002000u) == 0x80002000u && rt == 11u && (w[i] & 0x7ffu) == 0u)
                            found_const2 = TRUE;
                        /* call opcode == 25 with predicate flag (bit 28): next token must be p0 (reg_type 19), then l0 (reg_type 18) */
                        if ((w[i] & 0x1000ffffu) == (0x10000000u | 25u)) {
                            DWORD t1 = ((w[i + 1] >> 28) & 7u) | (((w[i + 1] >> 11) & 3u) << 3);
                            DWORD t2 = ((w[i + 2] >> 28) & 7u) | (((w[i + 2] >> 11) & 3u) << 3);
                            if (t1 == 19u && t2 == 18u) found_pred_call = TRUE;
                        }
                    }
                    CHECK(found_const2 && found_pred_call);
                    RELEASE(asm_b);
                }
                /* Unterminated block comment, bogus dcl suffix, trailing garbage in def/defi */
                static const char bad_cmt[] = "vs_2_0\n/* unterminated";
                CHECK(FAILED(pD3DAssemble(bad_cmt, sizeof bad_cmt - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err)) && !asm_b);
                RELEASE(asm_err);
                static const char bad_dcl[] = "vs_3_0\ndcl_foopp v0\n";
                CHECK(FAILED(pD3DAssemble(bad_dcl, sizeof bad_dcl - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err)) && !asm_b);
                RELEASE(asm_err);
                static const char bad_def[] = "vs_2_0\ndef c0, 1.0xyz, 0, 0, 0\n";
                CHECK(FAILED(pD3DAssemble(bad_def, sizeof bad_def - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err)) && !asm_b);
                RELEASE(asm_err);
                /* M1: INT64_MIN / -1 and INT64_MIN % -1 in #if must fail cleanly (no SIGFPE) */
                static const char bad_div[] = "#if (-9223372036854775807 - 1) / -1\nvs_2_0\n#endif\nvs_2_0\nmov r0, v0\n";
                CHECK(FAILED(pD3DAssemble(bad_div, sizeof bad_div - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err)) && !asm_b);
                RELEASE(asm_err);
                static const char bad_mod[] = "#if (-9223372036854775807 - 1) % -1\nvs_2_0\n#endif\nvs_2_0\nmov r0, v0\n";
                CHECK(FAILED(pD3DAssemble(bad_mod, sizeof bad_mod - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err)) && !asm_b);
                RELEASE(asm_err);
                /* L2: empty-body macro DAG expands cleanly without artificial step cap */
                static const char dag_mac[] =
                    "#define E0\n#define E1 E0 E0\n#define E2 E1 E1\n#define E3 E2 E2\n#define E4 E3 E3\n"
                    "#define E5 E4 E4\n#define E6 E5 E5\n#define E7 E6 E6\n#define E8 E7 E7\n#define E9 E8 E8\n"
                    "#define E10 E9 E9\n#define E11 E10 E10\n#define E12 E11 E11\n#define E13 E12 E12\n"
                    "#define E14 E13 E13\n#define E15 E14 E14\n#define E16 E15 E15\n#define E17 E16 E16\n"
                    "#define E18 E17 E17\n#define E19 E18 E18\n#define E20 E19 E19\n#define E21 E20 E20\n"
                    "vs_2_0\nE21\nmov r0, v0\n";
                CHECK(SUCCEEDED(pD3DAssemble(dag_mac, sizeof dag_mac - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err)) && asm_b);
                RELEASE(asm_b);
                RELEASE(asm_err);
                /* L3: extreme constant offset rejected cleanly without signed int overflow */
                static const char bad_off[] = "vs_2_0\nmov r0, c1[2147483647]\n";
                CHECK(FAILED(pD3DAssemble(bad_off, sizeof bad_off - 1, NULL, NULL, NULL, 0, &asm_b, &asm_err)) && !asm_b);
                RELEASE(asm_err);
            }
        }
    }

    /* ---- D3DLoadModule / ID3D11Module / ID3D11ModuleInstance / D3DCreateLinker / FunctionLinkingGraph ---- */
    {
        GET(loadmod_t, D3DLoadModule);
        GET(createlinker_t, D3DCreateLinker);
        GET(createflg_t, D3DCreateFunctionLinkingGraph);
        GET(reflectlib_t, D3DReflectLibrary);
        if (pD3DLoadModule && pD3DCreateLinker && pD3DCreateFunctionLinkingGraph && pD3DReflectLibrary) {
            ID3D11Module *mod = NULL;
            ID3D11ModuleInstance *inst = NULL;
            /* Raw standalone ps_4_0 shader fails Link with E_FAIL (Win11 26100 requires library/FLG);
             * wrap ps[] in a LIBH+LIBF library container to test Link + slot binding + trailing-byte trim. */
            size_t ps_lib_len = 0;
            unsigned char *ps_lib = dxbc_test_wrap_lib(ps, sizeof ps, "main", &ps_lib_len);
            CHECK(ps_lib != NULL && ps_lib_len > sizeof ps);
            CHECK(pD3DLoadModule(ps, sizeof ps, NULL) == E_INVALIDARG);
            CHECK(pD3DLoadModule(NULL, 0, &mod) == E_INVALIDARG && !mod);
            CHECK(FAILED(pD3DLoadModule("not_dxbc_at_all_0123456789abcdef", 32, &mod)) && !mod);
            {
                /* Corrupted MD5 checksum must be rejected by D3DLoadModule (Win11 26100 mut_dxbc parity) */
                unsigned char bad_md5[sizeof ps];
                memcpy(bad_md5, ps, sizeof ps);
                bad_md5[4] ^= 0xFF;
                CHECK(pD3DLoadModule(bad_md5, sizeof bad_md5, &mod) == E_FAIL && !mod);
            }
            ID3D11Module *raw_mod = NULL;
            {
                /* Standalone non-library ps[] loads as module, but Link rejects with E_FAIL */
                ID3D11ModuleInstance *raw_inst = NULL;
                ID3D11Linker *raw_lnk = NULL;
                ID3DBlob *raw_out = NULL, *raw_err = NULL;
                CHECK(pD3DLoadModule(ps, sizeof ps, &raw_mod) == S_OK && raw_mod);
                if (raw_mod && raw_mod->lpVtbl->CreateInstance(raw_mod, "", &raw_inst) == S_OK &&
                    pD3DCreateLinker(&raw_lnk) == S_OK) {
                    CHECK(raw_lnk->lpVtbl->Link(raw_lnk, raw_inst, "main", "ps_4_0", 0, &raw_out, &raw_err) == E_FAIL && !raw_out && raw_err);
                    RELEASE(raw_err);
                }
                if (raw_lnk) raw_lnk->lpVtbl->Release(raw_lnk);
                if (raw_inst) raw_inst->lpVtbl->Release(raw_inst);
            }
            CHECK(ps_lib && pD3DLoadModule(ps_lib, ps_lib_len, &mod) == S_OK && mod);
            if (mod) {
                void *qi = NULL;
                CHECK(mod->lpVtbl->QueryInterface(mod, &IID_Mod, &qi) == S_OK && qi == mod);
                if (qi) mod->lpVtbl->Release(mod);
                CHECK(mod->lpVtbl->CreateInstance(mod, "ns", NULL) == E_INVALIDARG);
                CHECK(mod->lpVtbl->CreateInstance(mod, "ns", &inst) == S_OK && inst);
            }
            if (inst) {
                void *qi = NULL;
                CHECK(inst->lpVtbl->QueryInterface(inst, &IID_ModInst, &qi) == S_OK && qi == inst);
                if (qi) inst->lpVtbl->Release(inst);
                /* ps[] has no RDEF so unused slot returns S_FALSE; out-of-bounds returns E_FAIL */
                CHECK(inst->lpVtbl->BindConstantBuffer(inst, 0, 1, 0) == S_FALSE);
                CHECK(inst->lpVtbl->BindConstantBuffer(inst, 14, 0, 0) == E_FAIL);
                CHECK(inst->lpVtbl->BindConstantBuffer(inst, 0, 14, 0) == E_FAIL);
                CHECK(inst->lpVtbl->BindConstantBuffer(inst, 0, 0, 4) == E_FAIL); /* unaligned offset */
                CHECK(inst->lpVtbl->BindConstantBuffer(inst, 0, 0, 65536) == E_FAIL); /* offset >= 65536 */
                CHECK(inst->lpVtbl->BindConstantBufferByName(inst, NULL, 0, 0) == E_INVALIDARG);
                CHECK(inst->lpVtbl->BindResource(inst, 0, 1, 1) == S_FALSE);
                CHECK(inst->lpVtbl->BindResource(inst, 0, 128, 1) == E_FAIL);
                CHECK(inst->lpVtbl->BindSampler(inst, 0, 1, 1) == S_FALSE);
                CHECK(inst->lpVtbl->BindSampler(inst, 0, 16, 1) == E_FAIL);
                CHECK(inst->lpVtbl->BindUnorderedAccessView(inst, 0, 1, 1) == S_FALSE);
                /* BindResourceAsUnorderedAccessView: SRV src 0..127 -> UAV dst 0..63 */
                CHECK(inst->lpVtbl->BindResourceAsUnorderedAccessView(inst, 0, 1, 1) == S_FALSE);
                CHECK(inst->lpVtbl->BindResourceAsUnorderedAccessView(inst, 100, 3, 1) == S_FALSE);
                CHECK(inst->lpVtbl->BindResourceAsUnorderedAccessView(inst, 128, 0, 1) == E_FAIL);
                CHECK(inst->lpVtbl->BindResourceAsUnorderedAccessView(inst, 0, 64, 1) == E_FAIL);

                ID3D11Linker *lnk = NULL;
                CHECK(pD3DCreateLinker(NULL) == E_INVALIDARG);
                CHECK(pD3DCreateLinker(&lnk) == S_OK && lnk);
                if (lnk) {
                    void *lqi = NULL;
                    CHECK(lnk->lpVtbl->QueryInterface(lnk, &IID_Linker_, &lqi) == S_OK && lqi == lnk);
                    if (lqi) lnk->lpVtbl->Release(lnk);
                    CHECK(lnk->lpVtbl->UseLibrary(lnk, NULL) == E_INVALIDARG);
                    CHECK(lnk->lpVtbl->UseLibrary(lnk, inst) == S_OK);
                    CHECK(lnk->lpVtbl->AddClipPlaneFromCBuffer(lnk, 14, 0) == E_INVALIDARG);
                    CHECK(lnk->lpVtbl->AddClipPlaneFromCBuffer(lnk, 0, 4096) == E_INVALIDARG);

                    ID3DBlob *linked = NULL, *lerr = NULL;
                    CHECK(lnk->lpVtbl->Link(lnk, inst, "main", "ps_4_0", 0, &linked, &lerr) == S_OK && linked && !memcmp(PTR(linked), "DXBC", 4));
                    RELEASE(linked); RELEASE(lerr);
                    /* wrong stage (vs_4_0 for a pixel shader) fails with error message */
                    CHECK(FAILED(lnk->lpVtbl->Link(lnk, inst, "main", "vs_4_0", 0, &linked, &lerr)) && !linked && lerr);
                    RELEASE(lerr);
                    /* invalid target fails */
                    CHECK(FAILED(lnk->lpVtbl->Link(lnk, inst, "main", "xx_9_9", 0, &linked, &lerr)) && !linked && lerr);
                    RELEASE(lerr);
                    /* clip plane on precompiled DXBC returns honest E_NOTIMPL with error message */
                    CHECK(lnk->lpVtbl->AddClipPlaneFromCBuffer(lnk, 0, 0) == S_OK);
                    CHECK(lnk->lpVtbl->Link(lnk, inst, "main", "ps_4_0", 0, &linked, &lerr) == E_NOTIMPL && !linked && lerr);
                    RELEASE(lerr);
                    lnk->lpVtbl->Release(lnk);
                }
                inst->lpVtbl->Release(inst);
            }
            /* D3DLoadModule trims trailing bytes beyond DXBC total size */
            if (ps_lib) {
                unsigned char *padded = (unsigned char *)malloc(ps_lib_len + 64);
                memcpy(padded, ps_lib, ps_lib_len);
                memset(padded + ps_lib_len, 0xaa, 64);
                ID3D11Module *pmod = NULL;
                ID3D11ModuleInstance *pinst = NULL;
                ID3D11Linker *plnk = NULL;
                ID3DBlob *plinked = NULL;
                CHECK(pD3DLoadModule(padded, ps_lib_len + 64, &pmod) == S_OK && pmod);
                if (pmod && pmod->lpVtbl->CreateInstance(pmod, "", &pinst) == S_OK && pD3DCreateLinker(&plnk) == S_OK) {
                    CHECK(plnk->lpVtbl->Link(plnk, pinst, "main", "ps_4_0", 0, &plinked, NULL) == S_OK && plinked && !memcmp(PTR(plinked), "DXBC", 4));
                    RELEASE(plinked);
                }
                if (plnk) plnk->lpVtbl->Release(plnk);
                if (pinst) pinst->lpVtbl->Release(pinst);
                if (pmod) pmod->lpVtbl->Release(pmod);
                free(padded);
            }
            free(ps_lib);

            /* FunctionLinkingGraph */
            ID3D11FunctionLinkingGraph *flg = NULL;
            CHECK(pD3DCreateFunctionLinkingGraph(1, &flg) == E_INVALIDARG && !flg);
            CHECK(pD3DCreateFunctionLinkingGraph(0, NULL) == E_INVALIDARG);
            CHECK(pD3DCreateFunctionLinkingGraph(0, &flg) == S_OK && flg);
            if (flg) {
                void *fqi = NULL;
                CHECK(flg->lpVtbl->QueryInterface(flg, &IID_FLG_, &fqi) == S_OK && fqi == flg);
                if (fqi) flg->lpVtbl->Release(flg);
                D3D11_PARAMETER_DESC in_p[2] = {
                    { "pos", "POSITION", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_UNDEFINED, D3D_PF_IN, 0, 0, 0, 0 },
                    { "col", "COLOR", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_LINEAR, D3D_PF_IN, 0, 0, 0, 0 },
                };
                D3D11_PARAMETER_DESC out_p[2] = {
                    { "outPos", "SV_Position", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_UNDEFINED, D3D_PF_OUT, 0, 0, 0, 0 },
                    { "outCol", "COLOR", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_LINEAR, D3D_PF_OUT, 0, 0, 0, 0 },
                };
                ID3D11LinkingNode *in_node = NULL, *out_node = NULL, *dup_node = NULL;
                CHECK(flg->lpVtbl->SetInputSignature(flg, in_p, 2, &in_node) == S_OK && in_node);
                CHECK(flg->lpVtbl->SetInputSignature(flg, in_p, 2, &dup_node) == E_FAIL && !dup_node); /* only once */
                ID3DBlob *gerr = NULL;
                CHECK(flg->lpVtbl->GetLastError(flg, &gerr) == S_OK && gerr && SIZE(gerr) > 1);
                RELEASE(gerr);
                CHECK(flg->lpVtbl->SetOutputSignature(flg, out_p, 2, &out_node) == S_OK && out_node);
                if (in_node && out_node) {
                    void *nqi = NULL;
                    CHECK(in_node->lpVtbl->QueryInterface(in_node, &IID_Node_, &nqi) == S_OK && nqi == in_node);
                    if (nqi) in_node->lpVtbl->Release(in_node);
                    CHECK(flg->lpVtbl->PassValue(flg, in_node, 0, out_node, 0) == S_OK);
                    CHECK(flg->lpVtbl->PassValueWithSwizzle(flg, in_node, 1, "bgr", out_node, 1, "rgb") == S_OK);
                    CHECK(flg->lpVtbl->PassValueWithSwizzle(flg, in_node, 1, "a", out_node, 1, "a") == S_OK);
                    /* invalid duplicate destination swizzle rejected */
                    CHECK(FAILED(flg->lpVtbl->PassValueWithSwizzle(flg, in_node, 1, "xy", out_node, 1, "xx")));
                    CHECK(flg->lpVtbl->GetLastError(flg, &gerr) == S_OK && gerr);
                    RELEASE(gerr);

                    ID3DBlob *hlsl = NULL;
                    CHECK(flg->lpVtbl->GenerateHlsl(flg, 0, &hlsl) == S_OK && hlsl);
                    if (hlsl) {
                        const char *hs = (const char *)PTR(hlsl);
                        CHECK(strstr(hs, "SV_Position") && strstr(hs, "_out.outPos = _in.pos") && strstr(hs, "_out.outCol.rgb = _in.col.bgr"));
                        RELEASE(hlsl);
                    }
                    ID3D11ModuleInstance *fmi = NULL;
                    CHECK(flg->lpVtbl->CreateModuleInstance(flg, &fmi, &gerr) == S_OK && fmi && !gerr);
                    if (fmi) fmi->lpVtbl->Release(fmi);
                    RELEASE(gerr);

                    /* CallFunction + PassValue from D3D_RETURN_PARAMETER_INDEX + bounded indices / cycle rejection */
                    if (raw_mod) {
                        ID3D11LinkingNode *call_n = NULL, *call_n2 = NULL;
                        CHECK(flg->lpVtbl->CallFunction(flg, "libns", raw_mod, "TintFunc", &call_n) == S_OK && call_n);
                        if (call_n) {
                            CHECK(flg->lpVtbl->PassValue(flg, in_node, 1, call_n, 0) == S_OK);
                            CHECK(flg->lpVtbl->PassValue(flg, call_n, D3D_RETURN_PARAMETER_INDEX, out_node, 1) == S_OK);
                            /* Out-of-bounds / INT_MAX / self-edge rejected */
                            CHECK(flg->lpVtbl->PassValue(flg, in_node, 1, call_n, 0x7fffffff) == E_INVALIDARG);
                            CHECK(flg->lpVtbl->PassValue(flg, in_node, 1, call_n, 128) == E_INVALIDARG);
                            CHECK(flg->lpVtbl->PassValue(flg, call_n, 0, call_n, 0) == E_FAIL);
                            if (flg->lpVtbl->CallFunction(flg, "libns", raw_mod, "TintFunc2", &call_n2) == S_OK && call_n2) {
                                CHECK(flg->lpVtbl->PassValue(flg, call_n2, -1, call_n, 0) == E_FAIL); /* backward edge */
                                call_n2->lpVtbl->Release(call_n2);
                            }
                            ID3DBlob *hlsl2 = NULL;
                            CHECK(flg->lpVtbl->GenerateHlsl(flg, 0, &hlsl2) == S_OK && hlsl2);
                            if (hlsl2) {
                                CHECK(strstr((const char *)PTR(hlsl2), "libns_TintFunc") != NULL);
                                RELEASE(hlsl2);
                            }
                            call_n->lpVtbl->Release(call_n);
                        }
                    }
                    in_node->lpVtbl->Release(in_node);
                    out_node->lpVtbl->Release(out_node);
                }
                flg->lpVtbl->Release(flg);
            }
            /* FLG empty input signature & D3D_SVT_MIN16* types */
            {
                ID3D11FunctionLinkingGraph *flg2 = NULL;
                if (pD3DCreateFunctionLinkingGraph(0, &flg2) == S_OK && flg2) {
                    D3D11_PARAMETER_DESC out_m[3] = {
                        { "mf", "SV_Target0", 54 /* D3D_SVT_MIN16FLOAT */, D3D_SVC_VECTOR, 1, 4, 0, D3D_PF_OUT, 0, 0, 0, 0 },
                        { "mi", "COLOR0", 56 /* D3D_SVT_MIN16INT */, D3D_SVC_SCALAR, 1, 1, 0, D3D_PF_OUT, 0, 0, 0, 0 },
                        { "mu", "COLOR1", 57 /* D3D_SVT_MIN16UINT */, D3D_SVC_SCALAR, 1, 1, 0, D3D_PF_OUT, 0, 0, 0, 0 },
                    };
                    ID3D11LinkingNode *in0 = NULL, *out0 = NULL;
                    ID3DBlob *hl = NULL;
                    CHECK(flg2->lpVtbl->SetInputSignature(flg2, NULL, 0, &in0) == S_OK && in0);
                    CHECK(flg2->lpVtbl->SetOutputSignature(flg2, out_m, 3, &out0) == S_OK && out0);
                    CHECK(flg2->lpVtbl->GenerateHlsl(flg2, 0, &hl) == S_OK && hl);
                    if (hl) {
                        const char *hs = (const char *)PTR(hl);
                        CHECK(!strstr(hs, "struct FLG_Input") && strstr(hs, "FLG_Output main()"));
                        CHECK(strstr(hs, "min16float4 mf") && strstr(hs, "min16int mi") && strstr(hs, "min16uint mu"));
                        RELEASE(hl);
                    }
                    if (in0) in0->lpVtbl->Release(in0);
                    if (out0) out0->lpVtbl->Release(out0);
                    flg2->lpVtbl->Release(flg2);
                }
            }
            if (raw_mod) raw_mod->lpVtbl->Release(raw_mod);
            if (mod) mod->lpVtbl->Release(mod);

            /* D3DReflectLibrary on a synthetic DXBC library container (LIBH + LIBF(nested DXBC with LFS0 + SFI0)) */
            {
                TestLibRefl *lr = NULL;
                CHECK(pD3DReflectLibrary(ps, sizeof ps, &IID_LibRefl, (void **)&lr) == E_FAIL && !lr); /* not a library */
                CHECK(pD3DReflectLibrary(ps, sizeof ps, &IID_Blob, (void **)&lr) == E_NOINTERFACE && !lr);
                CHECK(pD3DReflectLibrary(NULL, 0, &IID_LibRefl, (void **)&lr) == E_INVALIDARG);

                /* Build LFS0 chunk: name="ScaleColor", flags=1 (has return), 2 params (ret + arg0) */
                unsigned char lfs0[16 + 2 * 48 + 32];
                memset(lfs0, 0, sizeof lfs0);
                DWORD str_off = 16 + 2 * 48;
                strcpy((char *)lfs0 + str_off, "ScaleColor");
                DWORD p0_name = str_off + 11;
                strcpy((char *)lfs0 + p0_name, "color");
                DWORD p0_sem = p0_name + 6;
                strcpy((char *)lfs0 + p0_sem, "COLOR");
                wr32_le(lfs0 + 0, str_off);
                wr32_le(lfs0 + 4, 1); /* has_return */
                wr32_le(lfs0 + 8, 2); /* 2 entries: return + 1 param */
                wr32_le(lfs0 + 12, 16);
                /* Entry 0 (return value): float4 */
                wr32_le(lfs0 + 16 + 8, D3D_SVT_FLOAT);
                wr32_le(lfs0 + 16 + 12, D3D_SVC_VECTOR);
                wr32_le(lfs0 + 16 + 16, 1);
                wr32_le(lfs0 + 16 + 20, 4);
                /* Entry 1 (param 0): float4 color : COLOR */
                wr32_le(lfs0 + 16 + 48 + 0, p0_name);
                wr32_le(lfs0 + 16 + 48 + 4, p0_sem);
                wr32_le(lfs0 + 16 + 48 + 8, D3D_SVT_FLOAT);
                wr32_le(lfs0 + 16 + 48 + 12, D3D_SVC_VECTOR);
                wr32_le(lfs0 + 16 + 48 + 16, 1);
                wr32_le(lfs0 + 16 + 48 + 20, 4);
                wr32_le(lfs0 + 16 + 48 + 28, D3D_PF_IN);

                unsigned char sfi0[8];
                wr32_le(sfi0, 0x12345678u);
                wr32_le(sfi0 + 4, 0x00000001u);

                unsigned char inner_dxbc[512];
                DWORD itags[2] = { 0x3053464Cu /* LFS0 */, 0x30494653u /* SFI0 */ };
                const unsigned char *idatas[2] = { lfs0, sfi0 };
                DWORD isizes[2] = { sizeof lfs0, sizeof sfi0 };
                size_t inner_len = make_dxbc_raw(inner_dxbc, 2, itags, idatas, isizes);

                unsigned char libh[32];
                memset(libh, 0, sizeof libh);
                wr32_le(libh + 0, 8);
                wr32_le(libh + 4, 0x10);
                strcpy((char *)libh + 8, "TitaniaTestLib");

                unsigned char lib_dxbc[1024];
                DWORD otags[2] = { 0x4842494Cu /* LIBH */, 0x4642494Cu /* LIBF */ };
                const unsigned char *odatas[2] = { libh, inner_dxbc };
                DWORD osizes[2] = { sizeof libh, (DWORD)inner_len };
                size_t lib_len = make_dxbc_raw(lib_dxbc, 2, otags, odatas, osizes);

                CHECK(pD3DReflectLibrary(lib_dxbc, lib_len, &IID_LibRefl, (void **)&lr) == S_OK && lr);
                if (lr) {
                    TEST_D3D11_LIBRARY_DESC ld;
                    memset(&ld, 0, sizeof ld);
                    CHECK(lr->lpVtbl->GetDesc(lr, &ld) == S_OK && ld.FunctionCount == 1 && ld.Flags == 0x10 && ld.Creator && !strcmp(ld.Creator, "TitaniaTestLib"));
                    TestFuncRefl *fn = lr->lpVtbl->GetFunctionByIndex(lr, 0);
                    struct { TEST_D3D11_FUNCTION_DESC d; DWORD canary; } fd;
                    memset(&fd, 0xcc, sizeof fd);
                    CHECK(fn && fn->lpVtbl->GetDesc(fn, &fd.d) == S_OK && fd.canary == 0xcccccccc);
                    CHECK(fd.d.Name && !strcmp(fd.d.Name, "ScaleColor") && fd.d.FunctionParameterCount == 1 && fd.d.HasReturn == TRUE);
                    CHECK(fd.d.RequiredFeatureFlags == 0x0000000112345678ULL);
                    TestParamRefl *rp = fn->lpVtbl->GetFunctionParameter(fn, D3D_RETURN_PARAMETER_INDEX);
                    D3D11_PARAMETER_DESC pd;
                    CHECK(rp && rp->lpVtbl->GetDesc(rp, &pd) == S_OK && pd.Type == D3D_SVT_FLOAT && pd.Columns == 4);
                    TestParamRefl *p0 = fn->lpVtbl->GetFunctionParameter(fn, 0);
                    CHECK(p0 && p0->lpVtbl->GetDesc(p0, &pd) == S_OK && pd.Name && !strcmp(pd.Name, "color") && pd.SemanticName && !strcmp(pd.SemanticName, "COLOR"));
                    /* out-of-range returns invalid sentinel whose GetDesc fails */
                    TestParamRefl *badp = fn->lpVtbl->GetFunctionParameter(fn, 5);
                    CHECK(badp && FAILED(badp->lpVtbl->GetDesc(badp, &pd)));
                    TestFuncRefl *badf = lr->lpVtbl->GetFunctionByIndex(lr, 9);
                    CHECK(badf && FAILED(badf->lpVtbl->GetDesc(badf, &fd.d)));
                    lr->lpVtbl->Release(lr);
                }

                /* Library module in FLG::CallFunction rejects unknown function name and enforces param count */
                {
                    ID3D11Module *lmod = NULL;
                    ID3D11FunctionLinkingGraph *lflg = NULL;
                    if (pD3DLoadModule(lib_dxbc, lib_len, &lmod) == S_OK && lmod &&
                        pD3DCreateFunctionLinkingGraph(0, &lflg) == S_OK && lflg) {
                        ID3D11LinkingNode *cn = NULL, *in_n = NULL;
                        D3D11_PARAMETER_DESC ip = { "c", "COLOR", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, 0, D3D_PF_IN, 0, 0, 0, 0 };
                        CHECK(lflg->lpVtbl->SetInputSignature(lflg, &ip, 1, &in_n) == S_OK && in_n);
                        CHECK(lflg->lpVtbl->CallFunction(lflg, "", lmod, "DoesNotExist", &cn) == E_FAIL && !cn);
                        CHECK(lflg->lpVtbl->CallFunction(lflg, "", lmod, "ScaleColor", &cn) == S_OK && cn);
                        if (cn && in_n) {
                            CHECK(lflg->lpVtbl->PassValue(lflg, in_n, 0, cn, 0) == S_OK);
                            CHECK(lflg->lpVtbl->PassValue(lflg, in_n, 0, cn, 1) == E_INVALIDARG); /* ScaleColor has 1 param */
                        }
                        if (cn) cn->lpVtbl->Release(cn);
                        if (in_n) in_n->lpVtbl->Release(in_n);
                    }
                    if (lflg) lflg->lpVtbl->Release(lflg);
                    if (lmod) lmod->lpVtbl->Release(lmod);
                }

                /* Cyclic RDEF type graph rejected cleanly (no stack overflow / leak) */
                {
                    unsigned char cyc_rdef[128];
                    memset(cyc_rdef, 0, sizeof cyc_rdef);
                    /* header: 1 CB at off 28, 0 res, target=0x00000400 */
                    wr32_le(cyc_rdef + 0, 1); wr32_le(cyc_rdef + 4, 28);
                    wr32_le(cyc_rdef + 16, 0x0400); wr32_le(cyc_rdef + 24, 120);
                    /* CB at 28 (24 bytes): 1 var at off 52 */
                    wr32_le(cyc_rdef + 28 + 0, 120); wr32_le(cyc_rdef + 28 + 4, 1); wr32_le(cyc_rdef + 28 + 8, 52);
                    /* Var at 52 (24 bytes): type_off = 76 */
                    wr32_le(cyc_rdef + 52 + 0, 120); wr32_le(cyc_rdef + 52 + 8, 16); wr32_le(cyc_rdef + 52 + 16, 76);
                    /* Type at 76 (16 bytes): Members = 1, mem_off = 92 */
                    wr32_le(cyc_rdef + 76 + 8, (1u << 16)); wr32_le(cyc_rdef + 76 + 12, 92);
                    /* Member at 92 (12 bytes): self-referential type_off = 76 */
                    wr32_le(cyc_rdef + 92 + 0, 120); wr32_le(cyc_rdef + 92 + 4, 76);
                    strcpy((char *)cyc_rdef + 120, "A");

                    unsigned char cyc_in[256], cyc_lib[512];
                    DWORD ctag[1] = { 0x46454452u /* RDEF */ };
                    const unsigned char *cdata[1] = { cyc_rdef };
                    DWORD csz[1] = { sizeof cyc_rdef };
                    size_t cin_len = make_dxbc_raw(cyc_in, 1, ctag, cdata, csz);
                    DWORD ltag[1] = { 0x4642494Cu /* LIBF */ };
                    const unsigned char *ldata[1] = { cyc_in };
                    DWORD lsz[1] = { (DWORD)cin_len };
                    size_t clib_len = make_dxbc_raw(cyc_lib, 1, ltag, ldata, lsz);
                    TestLibRefl *clr = NULL;
                    ID3D11Module *cmod = NULL;
                    CHECK(pD3DReflectLibrary(cyc_lib, clib_len, &IID_LibRefl, (void **)&clr) == E_FAIL && !clr);
                    CHECK(pD3DLoadModule(cyc_lib, clib_len, &cmod) == E_FAIL && !cmod);
                }

                /* Exponential 20-level diamond DAG in RDEF reflects cleanly in O(N) via LibReflType memoization */
                {
                    unsigned char dag_rdef[2048];
                    memset(dag_rdef, 0, sizeof dag_rdef);
                    /* header: 1 CB at 28, var at 52, types start at 80: 20 levels * (16-byte type + 2*12-byte members = 40 bytes) */
                    wr32_le(dag_rdef + 0, 1); wr32_le(dag_rdef + 4, 28);
                    wr32_le(dag_rdef + 16, 0x0400); wr32_le(dag_rdef + 24, 1900);
                    wr32_le(dag_rdef + 28 + 0, 1900); wr32_le(dag_rdef + 28 + 4, 1); wr32_le(dag_rdef + 28 + 8, 52);
                    wr32_le(dag_rdef + 52 + 0, 1900); wr32_le(dag_rdef + 52 + 8, 16); wr32_le(dag_rdef + 52 + 16, 80);
                    strcpy((char *)dag_rdef + 1900, "D");
                    for (int lv = 0; lv < 20; lv++) {
                        DWORD toff = 80u + (DWORD)lv * 40u;
                        DWORD moff = toff + 16u;
                        if (lv < 19) {
                            DWORD next_t = 80u + (DWORD)(lv + 1) * 40u;
                            wr32_le(dag_rdef + toff + 8, (2u << 16)); /* 2 members */
                            wr32_le(dag_rdef + toff + 12, moff);
                            wr32_le(dag_rdef + moff + 0, 1900); wr32_le(dag_rdef + moff + 4, next_t);
                            wr32_le(dag_rdef + moff + 12, 1900); wr32_le(dag_rdef + moff + 16, next_t);
                        } else {
                            wr32_le(dag_rdef + toff + 0, (3u << 16)); /* leaf scalar float */
                            wr32_le(dag_rdef + toff + 4, 1u | (1u << 16));
                        }
                    }
                    unsigned char dag_in[2560], dag_lib[3072];
                    DWORD dtag[1] = { 0x46454452u };
                    const unsigned char *ddata[1] = { dag_rdef };
                    DWORD dsz[1] = { sizeof dag_rdef };
                    size_t din_len = make_dxbc_raw(dag_in, 1, dtag, ddata, dsz);
                    DWORD ltag[1] = { 0x4642494Cu };
                    const unsigned char *ldata[1] = { dag_in };
                    DWORD lsz[1] = { (DWORD)din_len };
                    size_t dlib_len = make_dxbc_raw(dag_lib, 1, ltag, ldata, lsz);
                    TestLibRefl *dlr = NULL;
                    CHECK(pD3DReflectLibrary(dag_lib, dlib_len, &IID_LibRefl, (void **)&dlr) == S_OK && dlr);
                    RELEASE(dlr);
                }
            }
        }
    }

    if (!fails) printf("D3DCOMPILER DXBC OK\n");
    return fails;
}

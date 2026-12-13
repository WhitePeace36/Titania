/*
 * oracle_pass20.h: Oracle Pass 20 — D3DCompiler + Headless WARP D3D11/DXGI 1.6,
 * Device Manager (cfgmgr32/setupapi), ICMP, Power, WebSocket & Async DNS,
 * MSI Deep SQL/Record/SummaryInfo, and Modern Win11 Crypto/Kernel/JIT APIs.
 *
 *   p20.d3d.*    D3DCompiler (Compile/Compile2/Reflect/Disassemble/Strip/Include/Blob)
 *                + headless WARP DXGI 1.6 & D3D11.4 + real cs_5_0 compute readback
 *   p20.dev.*    cfgmgr32, setupapi, ICMP loopback, CallNtPowerInformation,
 *                WinHTTP WebSocket errors, DnsQueryEx & GetAddrInfoExW
 *   p20.msi.*    MSI temp DB DDL/DML/errors, Record+Stream, MsiFormatRecordW, SummaryInfo
 *   p20.win11.*  BCrypt ChaCha20-Poly1305/ECDH-P256/X25519/SHA3-256, NtContinueEx,
 *                Rtl*GrowableFunctionTable, SetUnhandledExceptionFilter, Thread/ProcInfo,
 *                NtQueryDirectoryFileEx, NtMapViewOfSectionEx, CpuSets, HANDLE_LIST
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass20_all()
 */

#define P20_MISSING 0xDEADFEEDu
#define P20_N(a)    (sizeof(a) / sizeof((a)[0]))
#define P20_VTBL(p) (*(void ***)(p))
#define P20_M(p, slot, ret, args) ((ret (WINAPI *) args)(P20_VTBL(p)[slot]))

#ifdef _MSC_VER
#define P20_NOINLINE __declspec(noinline)
#else
#define P20_NOINLINE __attribute__((noinline))
#endif

static void p20_skip(const char *id, const char *reason)
{
    printf("%s\tSKIP\t-\t-\t%s\n", id, reason ? reason : "");
    fflush(stdout);
}

static void p20_rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        P20_M(p, 2, ULONG, (void *))(p);
    }
}

static HRESULT p20_qi(void *obj, const GUID *iid, void **out)
{
    if (!obj || !out) return (HRESULT)0x80070057u;
    *out = NULL;
    return P20_M(obj, 0, HRESULT, (void *, const GUID *, void **))(obj, iid, out);
}

static const char *p20_wa(const WCHAR *w)
{
    static char buf[4][64];
    static unsigned idx;
    char *d = buf[idx++ & 3];
    size_t i = 0;
    if (!w) return "(null)";
    for (; w[i] && i < 63; i++) d[i] = (w[i] >= 32 && w[i] < 127) ? (char)w[i] : '.';
    d[i] = 0;
    return d;
}

static const char *p20_ca(const char *s)
{
    static char buf[4][64];
    static unsigned idx;
    char *d = buf[idx++ & 3];
    size_t i = 0;
    if (!s) return "(null)";
    for (; s[i] && i < 63; i++) d[i] = (s[i] >= 32 && s[i] < 127) ? s[i] : '.';
    d[i] = 0;
    return d;
}

/* ================================================================== 1. p20.d3d.* */

typedef struct {
    const char *Name;
    const char *Definition;
} P20_D3D_SHADER_MACRO;

typedef struct P20_D3D_INCLUDE P20_D3D_INCLUDE;
typedef struct {
    HRESULT (WINAPI *Open)(P20_D3D_INCLUDE *self, UINT inc_type, const char *filename,
                           const void *parent_data, const void **ppData, UINT *pBytes);
    HRESULT (WINAPI *Close)(P20_D3D_INCLUDE *self, const void *pData);
} P20_D3D_INCLUDE_VTBL;

struct P20_D3D_INCLUDE {
    const P20_D3D_INCLUDE_VTBL *lpVtbl;
    int fail_mode;
    int open_count;
    int close_count;
};

static const char g_p20_inc_body[] = "static const float P20_INC_K = 0.5f;\n";

static HRESULT WINAPI p20_inc_open(P20_D3D_INCLUDE *self, UINT inc_type, const char *filename,
                                   const void *parent_data, const void **ppData, UINT *pBytes)
{
    (void)inc_type;
    (void)parent_data;
    self->open_count++;
    if (self->fail_mode || !filename || strcmp(filename, "p20_inc.hlsli") != 0)
        return (HRESULT)0x80004005u; /* E_FAIL */
    *ppData = g_p20_inc_body;
    *pBytes = (UINT)(sizeof(g_p20_inc_body) - 1);
    return 0;
}

static HRESULT WINAPI p20_inc_close(P20_D3D_INCLUDE *self, const void *pData)
{
    (void)pData;
    self->close_count++;
    return 0;
}

static const P20_D3D_INCLUDE_VTBL g_p20_inc_vtbl = { p20_inc_open, p20_inc_close };

typedef struct {
    UINT Version;
    const char *Creator;
    UINT Flags;
    UINT ConstantBuffers;
    UINT BoundResources;
    UINT InputParameters;
    UINT OutputParameters;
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
    UINT CutInstructionCount;
    UINT EmitInstructionCount;
    UINT GSOutputTopology;
    UINT GSMaxOutputVertexCount;
    UINT InputPrimitive;
    UINT PatchConstantParameters;
    UINT cGSInstanceCount;
    UINT cControlPoints;
    UINT HSOutputPrimitive;
    UINT HSPartitioning;
    UINT TessellatorDomain;
    UINT cBarrierInstructions;
    UINT cInterlockedInstructions;
    UINT cTextureStoreInstructions;
} P20_D3D11_SHADER_DESC;

typedef struct {
    const char *Name;
    UINT Type;
    UINT Variables;
    UINT Size;
    UINT uFlags;
} P20_D3D11_SHADER_BUFFER_DESC;

typedef struct {
    const char *SemanticName;
    UINT SemanticIndex;
    UINT Register;
    UINT SystemValueType;
    UINT ComponentType;
    BYTE Mask;
    BYTE ReadWriteMask;
    UINT Stream;
    UINT MinPrecision;
} P20_D3D11_SIG_PARAM_DESC;

typedef struct {
    const char *Name;
    UINT Type;
    UINT BindPoint;
    UINT BindCount;
    UINT uFlags;
    UINT ReturnType;
    UINT Dimension;
    UINT NumSamples;
} P20_D3D11_INPUT_BIND_DESC;

typedef struct {
    WCHAR Description[128];
    UINT VendorId;
    UINT DeviceId;
    UINT SubSysId;
    UINT Revision;
    SIZE_T DedicatedVideoMemory;
    SIZE_T DedicatedSystemMemory;
    SIZE_T SharedSystemMemory;
    LUID AdapterLuid;
    UINT Flags;
    UINT GraphicsPreemptionGranularity;
    UINT ComputePreemptionGranularity;
} P20_DXGI_ADAPTER_DESC3;

typedef struct {
    UINT ByteWidth;
    UINT Usage;
    UINT BindFlags;
    UINT CPUAccessFlags;
    UINT MiscFlags;
    UINT StructureByteStride;
} P20_D3D11_BUFFER_DESC;

typedef struct {
    const void *pSysMem;
    UINT SysMemPitch;
    UINT SysMemSlicePitch;
} P20_D3D11_SUBRESOURCE_DATA;

typedef struct {
    UINT Format;
    UINT ViewDimension;
    struct {
        UINT FirstElement;
        UINT NumElements;
        UINT Flags;
    } Buffer;
} P20_D3D11_UAV_DESC;

typedef struct {
    void *pData;
    UINT RowPitch;
    UINT DepthPitch;
} P20_D3D11_MAPPED_SUBRESOURCE;

static void *p20_blob_ptr(void *blob)
{
    return blob ? P20_M(blob, 3, void *, (void *))(blob) : NULL;
}

static SIZE_T p20_blob_sz(void *blob)
{
    return blob ? P20_M(blob, 4, SIZE_T, (void *))(blob) : 0;
}

static int p20_is_dxbc(void *blob)
{
    const char *p = (const char *)p20_blob_ptr(blob);
    SIZE_T sz = p20_blob_sz(blob);
    return (p && sz >= 32 && memcmp(p, "DXBC", 4) == 0) ? 1 : 0;
}

static void probe_p20_d3d(void)
{
    static const GUID iid_refl = { 0x8d536ca1, 0x0cca, 0x4956, {0xa8,0x37,0x78,0x69,0x63,0x75,0x55,0x84} };
    static const GUID iid_fac2 = { 0x50c83a1c, 0xe072, 0x4c48, {0x87,0xb0,0x36,0x30,0xfa,0x36,0xa6,0xd0} };
    static const GUID iid_fac4 = { 0x1bc6ea02, 0xef36, 0x464f, {0xbf,0x0c,0x21,0xca,0x39,0xe5,0x16,0x8a} };
    static const GUID iid_fac5 = { 0x7632e1f5, 0xee65, 0x4dca, {0x87,0xfd,0x84,0xcd,0x75,0xf8,0x83,0x8d} };
    static const GUID iid_fac6 = { 0xc1b6694f, 0xff09, 0x44a9, {0xb0,0x3c,0x77,0x90,0x0a,0x0a,0x1d,0x17} };
    static const GUID iid_ad1  = { 0x29038f61, 0x3839, 0x4626, {0x91,0xfd,0x08,0x68,0x79,0x01,0x1a,0x05} };
    static const GUID iid_ad4  = { 0x3c8d99d1, 0x4fbf, 0x4181, {0xa8,0x2c,0xaf,0x66,0xbf,0x7b,0xd2,0x4e} };
    static const GUID iid_dev1 = { 0xa04bfb29, 0x08ef, 0x43d6, {0xa4,0x9c,0xa9,0xbd,0xbd,0xcb,0xe6,0x86} };
    static const GUID iid_dev2 = { 0x9d06dffa, 0xd1e5, 0x4d07, {0x83,0xa8,0x1b,0xb1,0x23,0xf2,0xf8,0x41} };
    static const GUID iid_dev3 = { 0xa05c8c37, 0xd2c6, 0x4732, {0xb3,0xa0,0x9c,0xe0,0xb0,0xdc,0x9a,0xe6} };
    static const GUID iid_dev4 = { 0x8992ab71, 0x02e6, 0x4b8d, {0xba,0x48,0xb0,0x56,0xdc,0xda,0x42,0xc4} };
    static const GUID iid_dev5 = { 0x8ffde202, 0xa0e7, 0x45df, {0x9e,0x01,0xe8,0x37,0x80,0x1b,0x5e,0xa0} };
    static const GUID iid_ctx1 = { 0xbb2c6faa, 0xb5fb, 0x4082, {0x8e,0x6b,0x38,0x8b,0x8c,0xfa,0x90,0xe1} };
    static const GUID iid_ctx2 = { 0x420d5b32, 0xb90c, 0x4da4, {0xbe,0xf0,0x35,0x9f,0x6a,0x24,0xa8,0x3a} };
    static const GUID iid_ctx3 = { 0xb4e3c01d, 0xe79e, 0x4637, {0x91,0xb2,0x51,0x0e,0x9f,0x4c,0x9b,0x8f} };
    static const GUID iid_ctx4 = { 0x917600da, 0xf58c, 0x4c33, {0x98,0xd8,0x3e,0x15,0xb3,0x90,0xfa,0x24} };
    static const GUID iid_mt   = { 0x9b7e4e00, 0x342c, 0x4106, {0xa1,0x9f,0x4f,0x27,0x04,0xf6,0x89,0xf0} };

    typedef HRESULT (WINAPI *fn_D3DCreateBlob)(SIZE_T, void **);
    typedef HRESULT (WINAPI *fn_D3DCompile)(const void *, SIZE_T, const char *, const P20_D3D_SHADER_MACRO *,
                                            void *, const char *, const char *, UINT, UINT, void **, void **);
    typedef HRESULT (WINAPI *fn_D3DCompile2)(const void *, SIZE_T, const char *, const P20_D3D_SHADER_MACRO *,
                                             void *, const char *, const char *, UINT, UINT, UINT,
                                             const void *, SIZE_T, void **, void **);
    typedef HRESULT (WINAPI *fn_D3DReflect)(const void *, SIZE_T, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_D3DDisassemble)(const void *, SIZE_T, UINT, const char *, void **);
    typedef HRESULT (WINAPI *fn_D3DStripShader)(const void *, SIZE_T, UINT, void **);
    typedef HRESULT (WINAPI *fn_CreateDXGIFactory2)(UINT, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_D3D11CreateDevice)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT,
                                                   void **, UINT *, void **);

    fn_D3DCreateBlob pBlob = (fn_D3DCreateBlob)gpa("d3dcompiler_47.dll", "D3DCreateBlob");
    fn_D3DCompile pComp = (fn_D3DCompile)gpa("d3dcompiler_47.dll", "D3DCompile");
    fn_D3DCompile2 pComp2 = (fn_D3DCompile2)gpa("d3dcompiler_47.dll", "D3DCompile2");
    fn_D3DReflect pRefl = (fn_D3DReflect)gpa("d3dcompiler_47.dll", "D3DReflect");
    fn_D3DDisassemble pDis = (fn_D3DDisassemble)gpa("d3dcompiler_47.dll", "D3DDisassemble");
    fn_D3DStripShader pStrip = (fn_D3DStripShader)gpa("d3dcompiler_47.dll", "D3DStripShader");

    void *vs_blob = NULL;
    void *cs_blob = NULL;

    static const char k_vs_hlsl[] =
        "cbuffer CB0 : register(b0) { float4 scale; float4 bias; };\n"
        "struct VSIn { float4 pos : POSITION; float2 uv : TEXCOORD0; };\n"
        "struct VSOut { float4 pos : SV_POSITION; float2 uv : TEXCOORD0; };\n"
        "VSOut main(VSIn i) {\n"
        "    VSOut o; o.pos = i.pos * scale + bias; o.uv = i.uv; return o;\n"
        "}\n";
    static const char k_ps_hlsl[] =
        "float4 main(float4 p : SV_POSITION, float2 uv : TEXCOORD0) : SV_TARGET {\n"
        "    return float4(uv.x, uv.y, 0.0f, 1.0f);\n"
        "}\n";
    static const char k_cs_hlsl[] =
        "RWStructuredBuffer<uint> gBuf : register(u0);\n"
        "[numthreads(4, 1, 1)]\n"
        "void main(uint3 tid : SV_DispatchThreadID) {\n"
        "    gBuf[tid.x] = gBuf[tid.x] + 42u;\n"
        "}\n";
    static const char k_macro_hlsl[] =
        "float4 main() : SV_POSITION {\n"
        "#ifdef P20_ENABLE\n"
        "    return float4(P20_VAL, 0, 0, 1);\n"
        "#else\n"
        "    return @@@;\n"
        "#endif\n"
        "}\n";
    static const char k_inc_hlsl[] =
        "#include \"p20_inc.hlsli\"\n"
        "float4 main() : SV_POSITION { return float4(P20_INC_K, 0, 0, 1); }\n";

    /* --- D3DCreateBlob --- */
    if (pBlob) {
        PROBE_BEGIN("p20.d3d.blob.create_valid");
            void *b = NULL;
            HRESULT hr = pBlob(64, &b);
            int rw = 0;
            SIZE_T sz = p20_blob_sz(b);
            unsigned char *p = (unsigned char *)p20_blob_ptr(b);
            if (hr == 0 && p && sz == 64) {
                memset(p, 0xA5, 64);
                rw = (p[0] == 0xA5 && p[63] == 0xA5) ? 1 : 0;
            }
            p20_rel(&b);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "sz=%zu rw=%d", (size_t)sz, rw);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.blob.create_zero");
            void *b = NULL;
            HRESULT hr = pBlob(0, &b);
            SIZE_T sz = p20_blob_sz(b);
            p20_rel(&b);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "sz=%zu", (size_t)sz);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.blob.create_null_out");
            _ret = (uint32_t)pBlob(16, NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p20_skip("p20.d3d.blob.create_valid", "no d3dcompiler_47");
        p20_skip("p20.d3d.blob.create_zero", "no d3dcompiler_47");
        p20_skip("p20.d3d.blob.create_null_out", "no d3dcompiler_47");
    }

    /* --- D3DCompile & D3DCompile2 --- */
    if (pComp) {
        PROBE_BEGIN("p20.d3d.compile.vs_valid");
            void *err = NULL;
            HRESULT hr = pComp(k_vs_hlsl, sizeof(k_vs_hlsl) - 1, "p20_vs.hlsl", NULL, NULL,
                               "main", "vs_5_0", 0, 0, &vs_blob, &err);
            int dxbc = p20_is_dxbc(vs_blob);
            p20_rel(&err);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "dxbc=%d", dxbc);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.compile.ps_valid");
            void *code = NULL, *err = NULL;
            HRESULT hr = pComp(k_ps_hlsl, sizeof(k_ps_hlsl) - 1, "p20_ps.hlsl", NULL, NULL,
                               "main", "ps_5_0", 0, 0, &code, &err);
            int dxbc = p20_is_dxbc(code);
            p20_rel(&code); p20_rel(&err);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "dxbc=%d", dxbc);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.compile.cs_valid");
            void *err = NULL;
            HRESULT hr = pComp(k_cs_hlsl, sizeof(k_cs_hlsl) - 1, "p20_cs.hlsl", NULL, NULL,
                               "main", "cs_5_0", 0, 0, &cs_blob, &err);
            int dxbc = p20_is_dxbc(cs_blob);
            p20_rel(&err);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "dxbc=%d", dxbc);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.compile.syntax_err");
            static const char bad[] = "float4 main() : SV_POSITION { int x = ; return 0; }";
            void *code = NULL, *err = NULL;
            HRESULT hr = pComp(bad, sizeof(bad) - 1, "bad.hlsl", NULL, NULL,
                               "main", "vs_5_0", 0, 0, &code, &err);
            int has_err = (err && p20_blob_sz(err) > 0) ? 1 : 0;
            int has_code = code ? 1 : 0;
            p20_rel(&code); p20_rel(&err);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "code=%d err=%d", has_code, has_err);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.compile.macro_expand");
            static const P20_D3D_SHADER_MACRO defs[] = {
                { "P20_ENABLE", "1" },
                { "P20_VAL", "1.0f" },
                { NULL, NULL }
            };
            void *code = NULL, *err = NULL;
            HRESULT hr = pComp(k_macro_hlsl, sizeof(k_macro_hlsl) - 1, "mac.hlsl", defs, NULL,
                               "main", "vs_5_0", 0, 0, &code, &err);
            int dxbc = p20_is_dxbc(code);
            p20_rel(&code); p20_rel(&err);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "dxbc=%d", dxbc);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.compile.macro_missing");
            void *code = NULL, *err = NULL;
            HRESULT hr = pComp(k_macro_hlsl, sizeof(k_macro_hlsl) - 1, "mac.hlsl", NULL, NULL,
                               "main", "vs_5_0", 0, 0, &code, &err);
            int has_err = (err && p20_blob_sz(err) > 0) ? 1 : 0;
            p20_rel(&code); p20_rel(&err);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "err=%d", has_err);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.compile.include_cb");
            P20_D3D_INCLUDE inc = { &g_p20_inc_vtbl, 0, 0, 0 };
            void *code = NULL, *err = NULL;
            HRESULT hr = pComp(k_inc_hlsl, sizeof(k_inc_hlsl) - 1, "inc.hlsl", NULL, &inc,
                               "main", "vs_5_0", 0, 0, &code, &err);
            int dxbc = p20_is_dxbc(code);
            p20_rel(&code); p20_rel(&err);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "dxbc=%d open=%d close=%d", dxbc, inc.open_count, inc.close_count);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.compile.include_fail");
            P20_D3D_INCLUDE inc = { &g_p20_inc_vtbl, 1, 0, 0 };
            void *code = NULL, *err = NULL;
            HRESULT hr = pComp(k_inc_hlsl, sizeof(k_inc_hlsl) - 1, "inc.hlsl", NULL, &inc,
                               "main", "vs_5_0", 0, 0, &code, &err);
            int has_err = (err && p20_blob_sz(err) > 0) ? 1 : 0;
            p20_rel(&code); p20_rel(&err);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "err=%d open=%d", has_err, inc.open_count);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.compile.bad_target");
            void *code = NULL, *err = NULL;
            HRESULT hr = pComp(k_ps_hlsl, sizeof(k_ps_hlsl) - 1, "t.hlsl", NULL, NULL,
                               "main", "ps_9_9", 0, 0, &code, &err);
            p20_rel(&code); p20_rel(&err);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.compile.bad_entry");
            void *code = NULL, *err = NULL;
            HRESULT hr = pComp(k_ps_hlsl, sizeof(k_ps_hlsl) - 1, "e.hlsl", NULL, NULL,
                               "no_such_entry", "ps_5_0", 0, 0, &code, &err);
            int has_err = (err && p20_blob_sz(err) > 0) ? 1 : 0;
            p20_rel(&code); p20_rel(&err);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "err=%d", has_err);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.compile.null_code_out");
            void *err = NULL;
            HRESULT hr = pComp(k_ps_hlsl, sizeof(k_ps_hlsl) - 1, "n.hlsl", NULL, NULL,
                               "main", "ps_5_0", 0, 0, NULL, &err);
            p20_rel(&err);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (pComp2) {
            PROBE_BEGIN("p20.d3d.compile2.valid");
                void *code = NULL, *err = NULL;
                HRESULT hr = pComp2(k_vs_hlsl, sizeof(k_vs_hlsl) - 1, "c2.hlsl", NULL, NULL,
                                    "main", "vs_5_0", 0, 0, 0, NULL, 0, &code, &err);
                int dxbc = p20_is_dxbc(code);
                p20_rel(&code); p20_rel(&err);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "dxbc=%d", dxbc);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.d3d.compile2.null_src");
                void *code = NULL, *err = NULL;
                HRESULT hr = pComp2(NULL, 0, NULL, NULL, NULL, "main", "vs_5_0",
                                    0, 0, 0, NULL, 0, &code, &err);
                p20_rel(&code); p20_rel(&err);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.d3d.compile2.valid", "no D3DCompile2");
            p20_skip("p20.d3d.compile2.null_src", "no D3DCompile2");
        }
    } else {
        p20_skip("p20.d3d.compile.vs_valid", "no D3DCompile");
        p20_skip("p20.d3d.compile.ps_valid", "no D3DCompile");
        p20_skip("p20.d3d.compile.cs_valid", "no D3DCompile");
        p20_skip("p20.d3d.compile.syntax_err", "no D3DCompile");
        p20_skip("p20.d3d.compile.macro_expand", "no D3DCompile");
        p20_skip("p20.d3d.compile.macro_missing", "no D3DCompile");
        p20_skip("p20.d3d.compile.include_cb", "no D3DCompile");
        p20_skip("p20.d3d.compile.include_fail", "no D3DCompile");
        p20_skip("p20.d3d.compile.bad_target", "no D3DCompile");
        p20_skip("p20.d3d.compile.bad_entry", "no D3DCompile");
        p20_skip("p20.d3d.compile.null_code_out", "no D3DCompile");
        p20_skip("p20.d3d.compile2.valid", "no D3DCompile");
        p20_skip("p20.d3d.compile2.null_src", "no D3DCompile");
    }

    /* --- D3DReflect --- */
    if (pRefl && vs_blob) {
        void *refl = NULL;
        PROBE_BEGIN("p20.d3d.reflect.vs_open");
            HRESULT hr = pRefl(p20_blob_ptr(vs_blob), p20_blob_sz(vs_blob), &iid_refl, &refl);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%d", refl != NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (refl) {
            PROBE_BEGIN("p20.d3d.reflect.vs_desc");
                P20_D3D11_SHADER_DESC sd;
                memset(&sd, 0, sizeof(sd));
                HRESULT hr = P20_M(refl, 3, HRESULT, (void *, P20_D3D11_SHADER_DESC *))(refl, &sd);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "cb=%u br=%u in=%u out=%u",
                         sd.ConstantBuffers, sd.BoundResources, sd.InputParameters, sd.OutputParameters);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.d3d.reflect.cb_idx0");
                void *cb = P20_M(refl, 4, void *, (void *, UINT))(refl, 0);
                P20_D3D11_SHADER_BUFFER_DESC bd;
                memset(&bd, 0, sizeof(bd));
                HRESULT hr = cb ? P20_M(cb, 0, HRESULT, (void *, P20_D3D11_SHADER_BUFFER_DESC *))(cb, &bd)
                                : (HRESULT)0x80004005u;
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "name=%s vars=%u sz=%u",
                         p20_ca(bd.Name), bd.Variables, bd.Size);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.d3d.reflect.cb_oob");
                void *cb = P20_M(refl, 4, void *, (void *, UINT))(refl, 99);
                P20_D3D11_SHADER_BUFFER_DESC bd;
                memset(&bd, 0, sizeof(bd));
                HRESULT hr = cb ? P20_M(cb, 0, HRESULT, (void *, P20_D3D11_SHADER_BUFFER_DESC *))(cb, &bd)
                                : (HRESULT)0x80004005u;
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.d3d.reflect.in_param0");
                P20_D3D11_SIG_PARAM_DESC sp;
                memset(&sp, 0, sizeof(sp));
                HRESULT hr = P20_M(refl, 7, HRESULT, (void *, UINT, P20_D3D11_SIG_PARAM_DESC *))(refl, 0, &sp);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "sem=%s idx=%u reg=%u mask=%u",
                         p20_ca(sp.SemanticName), sp.SemanticIndex, sp.Register, (unsigned)sp.Mask);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.d3d.reflect.in_param1");
                P20_D3D11_SIG_PARAM_DESC sp;
                memset(&sp, 0, sizeof(sp));
                HRESULT hr = P20_M(refl, 7, HRESULT, (void *, UINT, P20_D3D11_SIG_PARAM_DESC *))(refl, 1, &sp);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "sem=%s idx=%u reg=%u mask=%u",
                         p20_ca(sp.SemanticName), sp.SemanticIndex, sp.Register, (unsigned)sp.Mask);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.d3d.reflect.in_param_oob");
                P20_D3D11_SIG_PARAM_DESC sp;
                memset(&sp, 0, sizeof(sp));
                _ret = (uint32_t)P20_M(refl, 7, HRESULT, (void *, UINT, P20_D3D11_SIG_PARAM_DESC *))(refl, 99, &sp);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.d3d.reflect.res_bind0");
                P20_D3D11_INPUT_BIND_DESC ib;
                memset(&ib, 0, sizeof(ib));
                HRESULT hr = P20_M(refl, 6, HRESULT, (void *, UINT, P20_D3D11_INPUT_BIND_DESC *))(refl, 0, &ib);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "name=%s type=%u bp=%u bc=%u",
                         p20_ca(ib.Name), ib.Type, ib.BindPoint, ib.BindCount);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            p20_rel(&refl);
        } else {
            p20_skip("p20.d3d.reflect.vs_desc", "no refl");
            p20_skip("p20.d3d.reflect.cb_idx0", "no refl");
            p20_skip("p20.d3d.reflect.cb_oob", "no refl");
            p20_skip("p20.d3d.reflect.in_param0", "no refl");
            p20_skip("p20.d3d.reflect.in_param1", "no refl");
            p20_skip("p20.d3d.reflect.in_param_oob", "no refl");
            p20_skip("p20.d3d.reflect.res_bind0", "no refl");
        }

        if (cs_blob) {
            PROBE_BEGIN("p20.d3d.reflect.cs_res_bind0");
                void *cr = NULL;
                HRESULT hr = pRefl(p20_blob_ptr(cs_blob), p20_blob_sz(cs_blob), &iid_refl, &cr);
                P20_D3D11_INPUT_BIND_DESC ib;
                memset(&ib, 0, sizeof(ib));
                UINT gx = 0, gy = 0, gz = 0;
                if (hr == 0 && cr) {
                    hr = P20_M(cr, 6, HRESULT, (void *, UINT, P20_D3D11_INPUT_BIND_DESC *))(cr, 0, &ib);
                    P20_M(cr, 20, UINT, (void *, UINT *, UINT *, UINT *))(cr, &gx, &gy, &gz);
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "name=%s type=%u bp=%u grp=%ux%ux%u",
                         p20_ca(ib.Name), ib.Type, ib.BindPoint, gx, gy, gz);
                p20_rel(&cr);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.d3d.reflect.cs_res_bind0", "no cs_blob");
        }
    } else {
        p20_skip("p20.d3d.reflect.vs_open", "no reflect/vs");
        p20_skip("p20.d3d.reflect.vs_desc", "no reflect/vs");
        p20_skip("p20.d3d.reflect.cb_idx0", "no reflect/vs");
        p20_skip("p20.d3d.reflect.cb_oob", "no reflect/vs");
        p20_skip("p20.d3d.reflect.in_param0", "no reflect/vs");
        p20_skip("p20.d3d.reflect.in_param1", "no reflect/vs");
        p20_skip("p20.d3d.reflect.in_param_oob", "no reflect/vs");
        p20_skip("p20.d3d.reflect.res_bind0", "no reflect/vs");
        p20_skip("p20.d3d.reflect.cs_res_bind0", "no reflect/vs");
    }

    /* --- D3DDisassemble & D3DStripShader --- */
    if (pDis && vs_blob) {
        PROBE_BEGIN("p20.d3d.disasm.vs_valid");
            void *db = NULL;
            HRESULT hr = pDis(p20_blob_ptr(vs_blob), p20_blob_sz(vs_blob), 0, NULL, &db);
            const char *txt = (const char *)p20_blob_ptr(db);
            SIZE_T sz = p20_blob_sz(db);
            int has_ret = (txt && sz > 0 && strstr(txt, "ret") != NULL) ? 1 : 0;
            p20_rel(&db);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "nonempty=%d has_ret=%d", sz > 0, has_ret);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p20_skip("p20.d3d.disasm.vs_valid", "no disasm/vs");
    }

    if (pDis && cs_blob) {
        PROBE_BEGIN("p20.d3d.disasm.cs_valid");
            void *db = NULL;
            HRESULT hr = pDis(p20_blob_ptr(cs_blob), p20_blob_sz(cs_blob), 0, NULL, &db);
            const char *txt = (const char *)p20_blob_ptr(db);
            SIZE_T sz = p20_blob_sz(db);
            int has_ret = (txt && sz > 0 && strstr(txt, "ret") != NULL) ? 1 : 0;
            p20_rel(&db);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "nonempty=%d has_ret=%d", sz > 0, has_ret);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p20_skip("p20.d3d.disasm.cs_valid", "no disasm/cs");
    }

    if (pStrip && vs_blob) {
        void *stripped = NULL;
        PROBE_BEGIN("p20.d3d.strip.reflection");
            SIZE_T orig_sz = p20_blob_sz(vs_blob);
            HRESULT hr = pStrip(p20_blob_ptr(vs_blob), orig_sz, 0x1u /* D3DCOMPILER_STRIP_REFLECTION_DATA */, &stripped);
            SIZE_T new_sz = p20_blob_sz(stripped);
            int dxbc = p20_is_dxbc(stripped);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "dxbc=%d shrunk=%d", dxbc, (new_sz > 0 && new_sz < orig_sz) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (pRefl && stripped) {
            PROBE_BEGIN("p20.d3d.strip.reflect_after");
                void *r = NULL;
                HRESULT hr = pRefl(p20_blob_ptr(stripped), p20_blob_sz(stripped), &iid_refl, &r);
                p20_rel(&r);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.d3d.strip.reflect_after", "no stripped");
        }
        p20_rel(&stripped);
    } else {
        p20_skip("p20.d3d.strip.reflection", "no strip/vs");
        p20_skip("p20.d3d.strip.reflect_after", "no strip/vs");
    }

    /* --- DXGI 1.6 (WARP + GPU preference + tearing) --- */
    fn_CreateDXGIFactory2 pFac2 = (fn_CreateDXGIFactory2)gpa("dxgi.dll", "CreateDXGIFactory2");
    if (pFac2) {
        void *fac2 = NULL, *fac4 = NULL, *fac5 = NULL, *fac6 = NULL;

        PROBE_BEGIN("p20.d3d.dxgi.create_factory2");
            HRESULT hr = pFac2(0, &iid_fac2, &fac2);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%d", fac2 != NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.dxgi.create_factory2_bad_flags");
            void *f = NULL;
            HRESULT hr = pFac2(0x80000000u, &iid_fac2, &f);
            p20_rel(&f);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.dxgi.qi_factory4");
            _ret = (uint32_t)p20_qi(fac2, &iid_fac4, &fac4);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.dxgi.qi_factory5");
            _ret = (uint32_t)p20_qi(fac2, &iid_fac5, &fac5);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.dxgi.qi_factory6");
            _ret = (uint32_t)p20_qi(fac2, &iid_fac6, &fac6);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (fac6) {
            PROBE_BEGIN("p20.d3d.dxgi.enum_gpu_pref0");
                void *ad = NULL;
                HRESULT hr = P20_M(fac6, 29, HRESULT, (void *, UINT, UINT, const GUID *, void **))(
                    fac6, 0, 1 /* DXGI_GPU_PREFERENCE_MINIMUM_POWER */, &iid_ad1, &ad);
                int got = ad != NULL;
                p20_rel(&ad);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "got=%d", got);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.d3d.dxgi.enum_gpu_pref_oob");
                void *ad = NULL;
                HRESULT hr = P20_M(fac6, 29, HRESULT, (void *, UINT, UINT, const GUID *, void **))(
                    fac6, 999, 1, &iid_ad1, &ad);
                p20_rel(&ad);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.d3d.dxgi.enum_gpu_pref0", "no IDXGIFactory6");
            p20_skip("p20.d3d.dxgi.enum_gpu_pref_oob", "no IDXGIFactory6");
        }

        if (fac5) {
            PROBE_BEGIN("p20.d3d.dxgi.check_tearing");
                BOOL allow = 2;
                HRESULT hr = P20_M(fac5, 28, HRESULT, (void *, UINT, void *, UINT))(
                    fac5, 0 /* DXGI_FEATURE_PRESENT_ALLOW_TEARING */, &allow, sizeof(allow));
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "valid_bool=%d", (allow == 0 || allow == 1) ? 1 : 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.d3d.dxgi.check_tearing_bad_sz");
                BYTE b = 0;
                _ret = (uint32_t)P20_M(fac5, 28, HRESULT, (void *, UINT, void *, UINT))(fac5, 0, &b, 1);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.d3d.dxgi.check_feat_bad_id");
                UINT v = 0;
                _ret = (uint32_t)P20_M(fac5, 28, HRESULT, (void *, UINT, void *, UINT))(fac5, 99, &v, sizeof(v));
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.d3d.dxgi.check_tearing", "no IDXGIFactory5");
            p20_skip("p20.d3d.dxgi.check_tearing_bad_sz", "no IDXGIFactory5");
            p20_skip("p20.d3d.dxgi.check_feat_bad_id", "no IDXGIFactory5");
        }

        if (fac4) {
            void *warp4 = NULL;
            PROBE_BEGIN("p20.d3d.dxgi.enum_warp_adapter4");
                HRESULT hr = P20_M(fac4, 27, HRESULT, (void *, const GUID *, void **))(fac4, &iid_ad4, &warp4);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "got=%d", warp4 != NULL);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (warp4) {
                PROBE_BEGIN("p20.d3d.dxgi.warp_get_desc3");
                    P20_DXGI_ADAPTER_DESC3 d3;
                    memset(&d3, 0, sizeof(d3));
                    HRESULT hr = P20_M(warp4, 18, HRESULT, (void *, P20_DXGI_ADAPTER_DESC3 *))(warp4, &d3);
                    _ret = (uint32_t)hr;
                    snprintf(_extra, sizeof(_extra), "sw=%d desc=%d",
                             (d3.Flags & 2u) != 0, d3.Description[0] != 0);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.d3d.dxgi.warp_get_desc3_null");
                    _ret = (uint32_t)P20_M(warp4, 18, HRESULT, (void *, P20_DXGI_ADAPTER_DESC3 *))(warp4, NULL);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
                p20_rel(&warp4);
            } else {
                p20_skip("p20.d3d.dxgi.warp_get_desc3", "no warp4");
                p20_skip("p20.d3d.dxgi.warp_get_desc3_null", "no warp4");
            }
        } else {
            p20_skip("p20.d3d.dxgi.enum_warp_adapter4", "no IDXGIFactory4");
            p20_skip("p20.d3d.dxgi.warp_get_desc3", "no IDXGIFactory4");
            p20_skip("p20.d3d.dxgi.warp_get_desc3_null", "no IDXGIFactory4");
        }

        p20_rel(&fac6);
        p20_rel(&fac5);
        p20_rel(&fac4);
        p20_rel(&fac2);
    } else {
        p20_skip("p20.d3d.dxgi.create_factory2", "no dxgi");
        p20_skip("p20.d3d.dxgi.create_factory2_bad_flags", "no dxgi");
        p20_skip("p20.d3d.dxgi.qi_factory4", "no dxgi");
        p20_skip("p20.d3d.dxgi.qi_factory5", "no dxgi");
        p20_skip("p20.d3d.dxgi.qi_factory6", "no dxgi");
        p20_skip("p20.d3d.dxgi.enum_gpu_pref0", "no dxgi");
        p20_skip("p20.d3d.dxgi.enum_gpu_pref_oob", "no dxgi");
        p20_skip("p20.d3d.dxgi.check_tearing", "no dxgi");
        p20_skip("p20.d3d.dxgi.check_tearing_bad_sz", "no dxgi");
        p20_skip("p20.d3d.dxgi.check_feat_bad_id", "no dxgi");
        p20_skip("p20.d3d.dxgi.enum_warp_adapter4", "no dxgi");
        p20_skip("p20.d3d.dxgi.warp_get_desc3", "no dxgi");
        p20_skip("p20.d3d.dxgi.warp_get_desc3_null", "no dxgi");
    }

    /* --- D3D11 Headless WARP Device + QI Matrix + Formats + Compute Shader --- */
    fn_D3D11CreateDevice pD11 = (fn_D3D11CreateDevice)gpa("d3d11.dll", "D3D11CreateDevice");
    if (pD11) {
        static const UINT fls[] = { 0xb100u, 0xb000u };

        PROBE_BEGIN("p20.d3d.d3d11.warp_singlethreaded");
            void *d = NULL, *c = NULL;
            UINT fl = 0;
            HRESULT hr = pD11(NULL, 5 /* WARP */, NULL, 0x1u /* SINGLETHREADED */, fls, 2, 7, &d, &fl, &c);
            p20_rel(&c); p20_rel(&d);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "fl_ge_11=%d", fl >= 0xb000u);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.d3d11.warp_bgra");
            void *d = NULL, *c = NULL;
            UINT fl = 0;
            HRESULT hr = pD11(NULL, 5, NULL, 0x20u /* BGRA_SUPPORT */, fls, 2, 7, &d, &fl, &c);
            p20_rel(&c); p20_rel(&d);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "fl_ge_11=%d", fl >= 0xb000u);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.d3d11.warp_bad_flags");
            void *d = NULL, *c = NULL;
            HRESULT hr = pD11(NULL, 5, NULL, 0x80000000u, fls, 2, 7, &d, NULL, &c);
            p20_rel(&c); p20_rel(&d);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.d3d.d3d11.warp_null_adapter_unknown");
            void *d = NULL, *c = NULL;
            HRESULT hr = pD11(NULL, 0 /* UNKNOWN */, NULL, 0, fls, 2, 7, &d, NULL, &c);
            p20_rel(&c); p20_rel(&d);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        void *dev = NULL, *ctx = NULL;
        UINT fl_got = 0;
        HRESULT dhr = pD11(NULL, 5 /* WARP */, NULL, 0, fls, 2, 7, &dev, &fl_got, &ctx);
        if (dhr == 0 && dev && ctx) {
            static const struct { const char *id; const GUID *iid; } dev_qis[] = {
                { "p20.d3d.d3d11.qi_dev1", &iid_dev1 },
                { "p20.d3d.d3d11.qi_dev2", &iid_dev2 },
                { "p20.d3d.d3d11.qi_dev3", &iid_dev3 },
                { "p20.d3d.d3d11.qi_dev4", &iid_dev4 },
                { "p20.d3d.d3d11.qi_dev5", &iid_dev5 },
            };
            for (size_t i = 0; i < P20_N(dev_qis); i++) {
                PROBE_BEGIN(dev_qis[i].id);
                    void *o = NULL;
                    _ret = (uint32_t)p20_qi(dev, dev_qis[i].iid, &o);
                    p20_rel(&o);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            }

            static const struct { const char *id; const GUID *iid; } ctx_qis[] = {
                { "p20.d3d.d3d11.qi_ctx1", &iid_ctx1 },
                { "p20.d3d.d3d11.qi_ctx2", &iid_ctx2 },
                { "p20.d3d.d3d11.qi_ctx3", &iid_ctx3 },
                { "p20.d3d.d3d11.qi_ctx4", &iid_ctx4 },
            };
            for (size_t i = 0; i < P20_N(ctx_qis); i++) {
                PROBE_BEGIN(ctx_qis[i].id);
                    void *o = NULL;
                    _ret = (uint32_t)p20_qi(ctx, ctx_qis[i].iid, &o);
                    p20_rel(&o);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            }

            void *mt = NULL;
            PROBE_BEGIN("p20.d3d.d3d11.qi_multithread");
                _ret = (uint32_t)p20_qi(ctx, &iid_mt, &mt);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (mt) {
                PROBE_BEGIN("p20.d3d.d3d11.mt_initial");
                    _ret = (uint32_t)(P20_M(mt, 6, BOOL, (void *))(mt) ? 1u : 0u);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.d3d.d3d11.mt_set_true");
                    BOOL prev = P20_M(mt, 5, BOOL, (void *, BOOL))(mt, TRUE);
                    BOOL now = P20_M(mt, 6, BOOL, (void *))(mt);
                    P20_M(mt, 3, void, (void *))(mt);
                    P20_M(mt, 4, void, (void *))(mt);
                    _ret = (uint32_t)(now ? 1u : 0u);
                    snprintf(_extra, sizeof(_extra), "prev=%d", prev ? 1 : 0);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.d3d.d3d11.mt_set_false");
                    BOOL prev = P20_M(mt, 5, BOOL, (void *, BOOL))(mt, FALSE);
                    BOOL now = P20_M(mt, 6, BOOL, (void *))(mt);
                    _ret = (uint32_t)(now ? 1u : 0u);
                    snprintf(_extra, sizeof(_extra), "prev=%d", prev ? 1 : 0);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
                p20_rel(&mt);
            } else {
                p20_skip("p20.d3d.d3d11.mt_initial", "no ID3D11Multithread");
                p20_skip("p20.d3d.d3d11.mt_set_true", "no ID3D11Multithread");
                p20_skip("p20.d3d.d3d11.mt_set_false", "no ID3D11Multithread");
            }

            /* CheckFormatSupport matrix */
            static const struct { const char *id; UINT fmt; } fmts[] = {
                { "p20.d3d.d3d11.fmt.rgba8_unorm", 28u },
                { "p20.d3d.d3d11.fmt.bc1_unorm",   71u },
                { "p20.d3d.d3d11.fmt.bc7_unorm",   98u },
                { "p20.d3d.d3d11.fmt.d24_s8",      45u },
                { "p20.d3d.d3d11.fmt.r32_float",   41u },
                { "p20.d3d.d3d11.fmt.unknown",     0u  },
            };
            for (size_t i = 0; i < P20_N(fmts); i++) {
                PROBE_BEGIN(fmts[i].id);
                    UINT sup = 0;
                    HRESULT hr = P20_M(dev, 29, HRESULT, (void *, UINT, UINT *))(dev, fmts[i].fmt, &sup);
                    _ret = (uint32_t)hr;
                    if (hr == 0) {
                        /* Normalize to core D3D11_FORMAT_SUPPORT bits: TEX2D(0x20), SAMPLE(0x200), RTV(0x4000), DSV(0x10000), UAV(0x1000000) */
                        snprintf(_extra, sizeof(_extra), "t2=%d smp=%d rtv=%d dsv=%d uav=%d",
                                 (sup & 0x20u) != 0, (sup & 0x200u) != 0,
                                 (sup & 0x4000u) != 0, (sup & 0x10000u) != 0,
                                 (sup & 0x1000000u) != 0);
                    }
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            }

            /* Real WARP cs_5_0 compute shader dispatch & staging readback */
            if (cs_blob) {
                static const uint32_t init_vals[4] = { 10u, 20u, 30u, 40u };
                void *gpu_buf = NULL, *uav = NULL, *cs = NULL, *stg_buf = NULL;

                PROBE_BEGIN("p20.d3d.d3d11.cs.create_buf");
                    P20_D3D11_BUFFER_DESC bd;
                    memset(&bd, 0, sizeof(bd));
                    bd.ByteWidth = 16;
                    bd.Usage = 0;            /* D3D11_USAGE_DEFAULT */
                    bd.BindFlags = 0x80u;    /* D3D11_BIND_UNORDERED_ACCESS */
                    bd.MiscFlags = 0x40u;    /* D3D11_RESOURCE_MISC_BUFFER_STRUCTURED */
                    bd.StructureByteStride = 4;
                    P20_D3D11_SUBRESOURCE_DATA sd = { init_vals, 0, 0 };
                    _ret = (uint32_t)P20_M(dev, 3, HRESULT, (void *, const P20_D3D11_BUFFER_DESC *,
                                                             const P20_D3D11_SUBRESOURCE_DATA *, void **))(
                        dev, &bd, &sd, &gpu_buf);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.d3d.d3d11.cs.create_uav");
                    P20_D3D11_UAV_DESC ud;
                    memset(&ud, 0, sizeof(ud));
                    ud.Format = 0;        /* DXGI_FORMAT_UNKNOWN for structured */
                    ud.ViewDimension = 1; /* D3D11_UAV_DIMENSION_BUFFER */
                    ud.Buffer.FirstElement = 0;
                    ud.Buffer.NumElements = 4;
                    _ret = (uint32_t)(gpu_buf
                        ? P20_M(dev, 8, HRESULT, (void *, void *, const P20_D3D11_UAV_DESC *, void **))(
                              dev, gpu_buf, &ud, &uav)
                        : (HRESULT)0x80004005u);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.d3d.d3d11.cs.create_shader");
                    _ret = (uint32_t)P20_M(dev, 18, HRESULT, (void *, const void *, SIZE_T, void *, void **))(
                        dev, p20_blob_ptr(cs_blob), p20_blob_sz(cs_blob), NULL, &cs);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.d3d.d3d11.cs.create_staging");
                    P20_D3D11_BUFFER_DESC bd;
                    memset(&bd, 0, sizeof(bd));
                    bd.ByteWidth = 16;
                    bd.Usage = 3;             /* D3D11_USAGE_STAGING */
                    bd.CPUAccessFlags = 0x20000u; /* D3D11_CPU_ACCESS_READ */
                    _ret = (uint32_t)P20_M(dev, 3, HRESULT, (void *, const P20_D3D11_BUFFER_DESC *,
                                                             const void *, void **))(
                        dev, &bd, NULL, &stg_buf);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.d3d.d3d11.cs.dispatch_readback");
                    if (gpu_buf && uav && cs && stg_buf) {
                        void *uavs[1] = { uav };
                        void *null_uav[1] = { NULL };
                        UINT init_cnt = (UINT)-1;
                        P20_M(ctx, 69, void, (void *, void *, void *const *, UINT))(ctx, cs, NULL, 0);
                        P20_M(ctx, 68, void, (void *, UINT, UINT, void *const *, const UINT *))(ctx, 0, 1, uavs, &init_cnt);
                        P20_M(ctx, 41, void, (void *, UINT, UINT, UINT))(ctx, 1, 1, 1);
                        P20_M(ctx, 68, void, (void *, UINT, UINT, void *const *, const UINT *))(ctx, 0, 1, null_uav, NULL);
                        P20_M(ctx, 69, void, (void *, void *, void *const *, UINT))(ctx, NULL, NULL, 0);
                        P20_M(ctx, 47, void, (void *, void *, void *))(ctx, stg_buf, gpu_buf);
                        P20_D3D11_MAPPED_SUBRESOURCE ms;
                        memset(&ms, 0, sizeof(ms));
                        HRESULT hr = P20_M(ctx, 14, HRESULT, (void *, void *, UINT, UINT, UINT, P20_D3D11_MAPPED_SUBRESOURCE *))(
                            ctx, stg_buf, 0, 1 /* D3D11_MAP_READ */, 0, &ms);
                        uint32_t v[4] = { 0, 0, 0, 0 };
                        if (hr == 0 && ms.pData) {
                            memcpy(v, ms.pData, sizeof(v));
                            P20_M(ctx, 15, void, (void *, void *, UINT))(ctx, stg_buf, 0);
                        }
                        _ret = (uint32_t)hr;
                        snprintf(_extra, sizeof(_extra), "v=%u,%u,%u,%u", v[0], v[1], v[2], v[3]);
                    } else {
                        _ret = 0x80004005u;
                    }
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                p20_rel(&stg_buf);
                p20_rel(&cs);
                p20_rel(&uav);
                p20_rel(&gpu_buf);
            } else {
                p20_skip("p20.d3d.d3d11.cs.create_buf", "no cs_blob");
                p20_skip("p20.d3d.d3d11.cs.create_uav", "no cs_blob");
                p20_skip("p20.d3d.d3d11.cs.create_shader", "no cs_blob");
                p20_skip("p20.d3d.d3d11.cs.create_staging", "no cs_blob");
                p20_skip("p20.d3d.d3d11.cs.dispatch_readback", "no cs_blob");
            }
            p20_rel(&ctx);
            p20_rel(&dev);
        } else {
            p20_skip("p20.d3d.d3d11.qi_dev1", "no warp dev");
            p20_skip("p20.d3d.d3d11.qi_dev2", "no warp dev");
            p20_skip("p20.d3d.d3d11.qi_dev3", "no warp dev");
            p20_skip("p20.d3d.d3d11.qi_dev4", "no warp dev");
            p20_skip("p20.d3d.d3d11.qi_dev5", "no warp dev");
            p20_skip("p20.d3d.d3d11.qi_ctx1", "no warp dev");
            p20_skip("p20.d3d.d3d11.qi_ctx2", "no warp dev");
            p20_skip("p20.d3d.d3d11.qi_ctx3", "no warp dev");
            p20_skip("p20.d3d.d3d11.qi_ctx4", "no warp dev");
            p20_skip("p20.d3d.d3d11.qi_multithread", "no warp dev");
            p20_skip("p20.d3d.d3d11.mt_initial", "no warp dev");
            p20_skip("p20.d3d.d3d11.mt_set_true", "no warp dev");
            p20_skip("p20.d3d.d3d11.mt_set_false", "no warp dev");
            p20_skip("p20.d3d.d3d11.fmt.rgba8_unorm", "no warp dev");
            p20_skip("p20.d3d.d3d11.fmt.bc1_unorm", "no warp dev");
            p20_skip("p20.d3d.d3d11.fmt.bc7_unorm", "no warp dev");
            p20_skip("p20.d3d.d3d11.fmt.d24_s8", "no warp dev");
            p20_skip("p20.d3d.d3d11.fmt.r32_float", "no warp dev");
            p20_skip("p20.d3d.d3d11.fmt.unknown", "no warp dev");
            p20_skip("p20.d3d.d3d11.cs.create_buf", "no warp dev");
            p20_skip("p20.d3d.d3d11.cs.create_uav", "no warp dev");
            p20_skip("p20.d3d.d3d11.cs.create_shader", "no warp dev");
            p20_skip("p20.d3d.d3d11.cs.create_staging", "no warp dev");
            p20_skip("p20.d3d.d3d11.cs.dispatch_readback", "no warp dev");
        }
    } else {
        p20_skip("p20.d3d.d3d11.warp_singlethreaded", "no d3d11");
        p20_skip("p20.d3d.d3d11.warp_bgra", "no d3d11");
        p20_skip("p20.d3d.d3d11.warp_bad_flags", "no d3d11");
        p20_skip("p20.d3d.d3d11.warp_null_adapter_unknown", "no d3d11");
    }

    p20_rel(&cs_blob);
    p20_rel(&vs_blob);
}

/* ================================================================== 2. p20.dev.* */

typedef struct {
    GUID  fmtid;
    ULONG pid;
} P20_DEVPROPKEY;

typedef struct {
    DWORD     cbSize;
    GUID      ClassGuid;
    DWORD     DevInst;
    ULONG_PTR Reserved;
} P20_SP_DEVINFO_DATA;

typedef struct {
    UCHAR  Ttl;
    UCHAR  Tos;
    UCHAR  Flags;
    UCHAR  OptionsSize;
    UCHAR *OptionsData;
} P20_IP_OPTION_INFO;

typedef struct {
    ULONG  Address;
    ULONG  Status;
    ULONG  RoundTripTime;
    USHORT DataSize;
    USHORT Reserved;
    void  *Data;
    P20_IP_OPTION_INFO Options;
} P20_ICMP_ECHO_REPLY;

typedef struct {
    ULONG   Version;
    PCWSTR  QueryName;
    WORD    QueryType;
    ULONG64 QueryOptions;
    void   *pDnsServerList;
    ULONG   InterfaceIndex;
    void   *pQueryCompletionCallback;
    void   *pQueryContext;
} P20_DNS_QUERY_REQUEST;

typedef struct {
    ULONG   Version;
    LONG    QueryStatus;
    ULONG64 QueryOptions;
    void   *pQueryRecords;
    void   *Reserved;
} P20_DNS_QUERY_RESULT;

typedef struct P20_ADDRINFOEXW {
    int    ai_flags;
    int    ai_family;
    int    ai_socktype;
    int    ai_protocol;
    size_t ai_addrlen;
    PCWSTR ai_canonname;
    void  *ai_addr;
    void  *ai_blob;
    size_t ai_bloblen;
    GUID  *ai_provider;
    struct P20_ADDRINFOEXW *ai_next;
} P20_ADDRINFOEXW;

typedef struct {
    unsigned short sin_family;
    unsigned short sin_port;
    uint32_t       sin_addr;
    char           sin_zero[8];
} P20_SOCKADDR_IN;

static void probe_p20_dev(void)
{
    /* --- cfgmgr32.dll --- */
    typedef DWORD (WINAPI *fn_CM_Locate_DevNodeW)(DWORD *, PCWSTR, ULONG);
    typedef DWORD (WINAPI *fn_CM_Get_Child)(DWORD *, DWORD, ULONG);
    typedef DWORD (WINAPI *fn_CM_Get_Sibling)(DWORD *, DWORD, ULONG);
    typedef DWORD (WINAPI *fn_CM_Get_Parent)(DWORD *, DWORD, ULONG);
    typedef DWORD (WINAPI *fn_CM_Get_Device_ID_Size)(ULONG *, DWORD, ULONG);
    typedef DWORD (WINAPI *fn_CM_Get_Device_IDW)(DWORD, PWSTR, ULONG, ULONG);
    typedef DWORD (WINAPI *fn_CM_Get_DevNode_PropertyW)(DWORD, const P20_DEVPROPKEY *, ULONG *, BYTE *, ULONG *, ULONG);
    typedef DWORD (WINAPI *fn_CM_Get_Device_Interface_List_SizeW)(ULONG *, GUID *, PCWSTR, ULONG);
    typedef DWORD (WINAPI *fn_CM_Get_Device_Interface_ListW)(GUID *, PCWSTR, PWSTR, ULONG, ULONG);

    fn_CM_Locate_DevNodeW pLocate = (fn_CM_Locate_DevNodeW)gpa("cfgmgr32.dll", "CM_Locate_DevNodeW");
    fn_CM_Get_Child pChild = (fn_CM_Get_Child)gpa("cfgmgr32.dll", "CM_Get_Child");
    fn_CM_Get_Sibling pSib = (fn_CM_Get_Sibling)gpa("cfgmgr32.dll", "CM_Get_Sibling");
    fn_CM_Get_Parent pPar = (fn_CM_Get_Parent)gpa("cfgmgr32.dll", "CM_Get_Parent");
    fn_CM_Get_Device_ID_Size pIdSz = (fn_CM_Get_Device_ID_Size)gpa("cfgmgr32.dll", "CM_Get_Device_ID_Size");
    fn_CM_Get_Device_IDW pIdW = (fn_CM_Get_Device_IDW)gpa("cfgmgr32.dll", "CM_Get_Device_IDW");
    fn_CM_Get_DevNode_PropertyW pProp = (fn_CM_Get_DevNode_PropertyW)gpa("cfgmgr32.dll", "CM_Get_DevNode_PropertyW");
    fn_CM_Get_Device_Interface_List_SizeW pIfSz = (fn_CM_Get_Device_Interface_List_SizeW)gpa("cfgmgr32.dll", "CM_Get_Device_Interface_List_SizeW");
    fn_CM_Get_Device_Interface_ListW pIfW = (fn_CM_Get_Device_Interface_ListW)gpa("cfgmgr32.dll", "CM_Get_Device_Interface_ListW");

    static const P20_DEVPROPKEY k_dp_instid = {
        { 0x78c34fc8, 0x104a, 0x4aca, {0x9e,0xa4,0x52,0x4d,0x52,0x99,0x6e,0x57} }, 256
    };
    static const P20_DEVPROPKEY k_dp_bogus = {
        { 0xdead2020, 0x1111, 0x2222, {0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa} }, 999
    };
    static const GUID k_bogus_if = { 0xdead2020, 0xaaaa, 0xbbbb, {1,2,3,4,5,6,7,8} };

    if (pLocate) {
        DWORD root = 0, child = 0;

        PROBE_BEGIN("p20.dev.cm.locate_root");
            _ret = pLocate(&root, NULL, 0);
            snprintf(_extra, sizeof(_extra), "nonzero=%d", root != 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.cm.locate_bogus");
            DWORD dn = 0;
            _ret = pLocate(&dn, L"BOGUS\\NONEXISTENT_P20\\0000", 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.cm.locate_bad_flags");
            DWORD dn = 0;
            _ret = pLocate(&dn, NULL, 0xFFFF0000u);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.cm.locate_null_out");
            _ret = pLocate(NULL, NULL, 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (pPar && root) {
            PROBE_BEGIN("p20.dev.cm.root_parent");
                DWORD p = 0;
                _ret = pPar(&p, root, 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.dev.cm.root_parent", "no root/pPar");
        }

        if (pChild && root) {
            PROBE_BEGIN("p20.dev.cm.root_child");
                _ret = pChild(&child, root, 0);
                snprintf(_extra, sizeof(_extra), "nonzero=%d", child != 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.cm.child_bad_devnode");
                DWORD c = 0;
                _ret = pChild(&c, 0, 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.dev.cm.root_child", "no root/pChild");
            p20_skip("p20.dev.cm.child_bad_devnode", "no root/pChild");
        }

        if (pPar && child) {
            PROBE_BEGIN("p20.dev.cm.child_parent_eq_root");
                DWORD p = 0;
                _ret = pPar(&p, child, 0);
                snprintf(_extra, sizeof(_extra), "eq=%d", p == root);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.dev.cm.child_parent_eq_root", "no child");
        }

        if (pSib && root) {
            PROBE_BEGIN("p20.dev.cm.root_sibling");
                DWORD s = 0;
                _ret = pSib(&s, root, 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.dev.cm.root_sibling", "no root/pSib");
        }

        if (pSib && child) {
            PROBE_BEGIN("p20.dev.cm.child_sibling");
                DWORD s = 0;
                DWORD cr = pSib(&s, child, 0);
                _ret = (cr == 0 || cr == 0xDu) ? 1u : cr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.dev.cm.child_sibling", "no child/pSib");
        }

        if (pIdSz && pIdW && root) {
            PROBE_BEGIN("p20.dev.cm.id_size_root");
                ULONG len = 0;
                _ret = pIdSz(&len, root, 0);
                snprintf(_extra, sizeof(_extra), "len=%lu", (unsigned long)len);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.cm.id_small_buf");
                WCHAR small[4] = { 0 };
                _ret = pIdW(root, small, 2, 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.cm.id_root_read");
                WCHAR idbuf[128] = { 0 };
                _ret = pIdW(root, idbuf, (ULONG)P20_N(idbuf), 0);
                snprintf(_extra, sizeof(_extra), "id=%s", p20_wa(idbuf));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.cm.id_bad_devnode");
                WCHAR idbuf[64] = { 0 };
                _ret = pIdW(0, idbuf, (ULONG)P20_N(idbuf), 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.dev.cm.id_size_root", "no id fns");
            p20_skip("p20.dev.cm.id_small_buf", "no id fns");
            p20_skip("p20.dev.cm.id_root_read", "no id fns");
            p20_skip("p20.dev.cm.id_bad_devnode", "no id fns");
        }

        if (pProp && root) {
            ULONG need_cb = 0;
            PROBE_BEGIN("p20.dev.cm.prop_instid_size");
                ULONG pt = 0;
                _ret = pProp(root, &k_dp_instid, &pt, NULL, &need_cb, 0);
                snprintf(_extra, sizeof(_extra), "pt=%lu cb=%lu", (unsigned long)pt, (unsigned long)need_cb);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.cm.prop_instid_read");
                WCHAR pbuf[128] = { 0 };
                ULONG pt = 0, cb = sizeof(pbuf);
                _ret = pProp(root, &k_dp_instid, &pt, (BYTE *)pbuf, &cb, 0);
                snprintf(_extra, sizeof(_extra), "pt=%lu val=%s", (unsigned long)pt, p20_wa(pbuf));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.cm.prop_bogus_key");
                BYTE pbuf[64] = { 0 };
                ULONG pt = 0, cb = sizeof(pbuf);
                _ret = pProp(root, &k_dp_bogus, &pt, pbuf, &cb, 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.cm.prop_bad_flags");
                BYTE pbuf[64] = { 0 };
                ULONG pt = 0, cb = sizeof(pbuf);
                _ret = pProp(root, &k_dp_instid, &pt, pbuf, &cb, 0xFFu);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.dev.cm.prop_instid_size", "no prop");
            p20_skip("p20.dev.cm.prop_instid_read", "no prop");
            p20_skip("p20.dev.cm.prop_bogus_key", "no prop");
            p20_skip("p20.dev.cm.prop_bad_flags", "no prop");
        }

        if (pIfSz && pIfW) {
            GUID g = k_bogus_if;
            PROBE_BEGIN("p20.dev.cm.iflist_size_bogus");
                ULONG ilen = 99;
                _ret = pIfSz(&ilen, &g, NULL, 0);
                snprintf(_extra, sizeof(_extra), "len=%lu", (unsigned long)ilen);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.cm.iflist_size_bad_flags");
                ULONG ilen = 0;
                _ret = pIfSz(&ilen, &g, NULL, 0xFFu);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.cm.iflist_read_bogus");
                WCHAR wbuf[16];
                wbuf[0] = L'X';
                _ret = pIfW(&g, NULL, wbuf, 16, 0);
                snprintf(_extra, sizeof(_extra), "empty=%d", wbuf[0] == 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.cm.iflist_small_buf");
                WCHAR wbuf[2] = { 0 };
                _ret = pIfW(&g, NULL, wbuf, 0, 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.dev.cm.iflist_size_bogus", "no iflist");
            p20_skip("p20.dev.cm.iflist_size_bad_flags", "no iflist");
            p20_skip("p20.dev.cm.iflist_read_bogus", "no iflist");
            p20_skip("p20.dev.cm.iflist_small_buf", "no iflist");
        }
    } else {
        p20_skip("p20.dev.cm.locate_root", "no cfgmgr32");
    }

    /* --- setupapi.dll --- */
    typedef HANDLE (WINAPI *fn_SetupDiCreateDeviceInfoList)(const GUID *, HWND);
    typedef BOOL   (WINAPI *fn_SetupDiDestroyDeviceInfoList)(HANDLE);
    typedef HANDLE (WINAPI *fn_SetupDiGetClassDevsW)(const GUID *, PCWSTR, HWND, DWORD);
    typedef BOOL   (WINAPI *fn_SetupDiEnumDeviceInfo)(HANDLE, DWORD, P20_SP_DEVINFO_DATA *);
    typedef BOOL   (WINAPI *fn_SetupDiGetDeviceInstanceIdW)(HANDLE, P20_SP_DEVINFO_DATA *, PWSTR, DWORD, DWORD *);
    typedef BOOL   (WINAPI *fn_SetupDiGetDeviceRegistryPropertyW)(HANDLE, P20_SP_DEVINFO_DATA *, DWORD, DWORD *, BYTE *, DWORD, DWORD *);

    fn_SetupDiCreateDeviceInfoList pCreateList = (fn_SetupDiCreateDeviceInfoList)gpa("setupapi.dll", "SetupDiCreateDeviceInfoList");
    fn_SetupDiDestroyDeviceInfoList pDestList = (fn_SetupDiDestroyDeviceInfoList)gpa("setupapi.dll", "SetupDiDestroyDeviceInfoList");
    fn_SetupDiGetClassDevsW pClassDevs = (fn_SetupDiGetClassDevsW)gpa("setupapi.dll", "SetupDiGetClassDevsW");
    fn_SetupDiEnumDeviceInfo pEnumDev = (fn_SetupDiEnumDeviceInfo)gpa("setupapi.dll", "SetupDiEnumDeviceInfo");
    fn_SetupDiGetDeviceInstanceIdW pGetInst = (fn_SetupDiGetDeviceInstanceIdW)gpa("setupapi.dll", "SetupDiGetDeviceInstanceIdW");
    fn_SetupDiGetDeviceRegistryPropertyW pGetRegP = (fn_SetupDiGetDeviceRegistryPropertyW)gpa("setupapi.dll", "SetupDiGetDeviceRegistryPropertyW");

    if (pCreateList && pDestList && pClassDevs && pEnumDev) {
        PROBE_BEGIN("p20.dev.setup.create_destroy_list");
            HANDLE h = pCreateList(NULL, NULL);
            int valid = (h != INVALID_HANDLE_VALUE && h != NULL);
            BOOL ok = valid ? pDestList(h) : FALSE;
            _ret = (valid && ok) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.setup.destroy_invalid");
            _ret = pDestList(INVALID_HANDLE_VALUE) ? 1u : 0u;
        PROBE_END();

        HANDLE hDevs = INVALID_HANDLE_VALUE;
        PROBE_BEGIN("p20.dev.setup.get_class_devs");
            hDevs = pClassDevs(NULL, NULL, NULL, 0x2u | 0x4u /* DIGCF_PRESENT | DIGCF_ALLCLASSES */);
            _ret = (hDevs != INVALID_HANDLE_VALUE && hDevs != NULL) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.setup.enum_invalid_handle");
            P20_SP_DEVINFO_DATA did;
            memset(&did, 0, sizeof(did));
            did.cbSize = sizeof(did);
            _ret = pEnumDev(INVALID_HANDLE_VALUE, 0, &did) ? 1u : 0u;
        PROBE_END();

        if (hDevs != INVALID_HANDLE_VALUE && hDevs != NULL) {
            P20_SP_DEVINFO_DATA did0;
            memset(&did0, 0, sizeof(did0));

            PROBE_BEGIN("p20.dev.setup.enum_bad_cbsize");
                P20_SP_DEVINFO_DATA bad;
                memset(&bad, 0, sizeof(bad));
                _ret = pEnumDev(hDevs, 0, &bad) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p20.dev.setup.enum_first");
                did0.cbSize = sizeof(did0);
                _ret = pEnumDev(hDevs, 0, &did0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.setup.enum_oob");
                P20_SP_DEVINFO_DATA oob;
                memset(&oob, 0, sizeof(oob));
                oob.cbSize = sizeof(oob);
                _ret = pEnumDev(hDevs, 999999u, &oob) ? 1u : 0u;
            PROBE_END();

            if (pGetInst && did0.cbSize == sizeof(did0)) {
                PROBE_BEGIN("p20.dev.setup.instid_small_buf");
                    WCHAR sm[2] = { 0 };
                    DWORD req = 0;
                    BOOL ok = pGetInst(hDevs, &did0, sm, 1, &req);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "req_gt1=%d", req > 1);
                PROBE_END();

                PROBE_BEGIN("p20.dev.setup.instid_read");
                    WCHAR idb[512] = { 0 };
                    DWORD req = 0;
                    BOOL ok = pGetInst(hDevs, &did0, idb, (DWORD)P20_N(idb), &req);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "nonempty=%d", idb[0] != 0);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            } else {
                p20_skip("p20.dev.setup.instid_small_buf", "no pGetInst");
                p20_skip("p20.dev.setup.instid_read", "no pGetInst");
            }

            if (pGetRegP) {
                /* Pick first enumerated device that exposes SPDRP_DEVICEDESC for machine independence */
                P20_SP_DEVINFO_DATA did_desc;
                memset(&did_desc, 0, sizeof(did_desc));
                int found_desc = 0;
                for (DWORD idx = 0; idx < 128; idx++) {
                    P20_SP_DEVINFO_DATA tmp;
                    memset(&tmp, 0, sizeof(tmp));
                    tmp.cbSize = sizeof(tmp);
                    if (!pEnumDev(hDevs, idx, &tmp)) break;
                    DWORD rt = 0, req = 0;
                    pGetRegP(hDevs, &tmp, 0 /* SPDRP_DEVICEDESC */, &rt, NULL, 0, &req);
                    if (req > 0) {
                        did_desc = tmp;
                        found_desc = 1;
                        break;
                    }
                }

                PROBE_BEGIN("p20.dev.setup.regprop_desc_size");
                    if (found_desc) {
                        DWORD rt = 0, req = 0;
                        BOOL ok = pGetRegP(hDevs, &did_desc, 0, &rt, NULL, 0, &req);
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "rt=%lu req_gt0=%d", (unsigned long)rt, req > 0);
                    } else {
                        _ret = 0;
                        SetLastError(ERROR_NOT_FOUND);
                    }
                PROBE_END();

                PROBE_BEGIN("p20.dev.setup.regprop_desc_read");
                    if (found_desc) {
                        WCHAR dbuf[512] = { 0 };
                        DWORD rt = 0, req = 0;
                        BOOL ok = pGetRegP(hDevs, &did_desc, 0, &rt, (BYTE *)dbuf, sizeof(dbuf), &req);
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "rt=%lu nonempty=%d", (unsigned long)rt, dbuf[0] != 0);
                        SetLastError(GLE_SENTINEL);
                    } else {
                        _ret = 0;
                        SetLastError(ERROR_NOT_FOUND);
                    }
                PROBE_END();

                PROBE_BEGIN("p20.dev.setup.regprop_invalid_handle");
                    DWORD req = 0;
                    _ret = pGetRegP(INVALID_HANDLE_VALUE, &did0, 0, NULL, NULL, 0, &req) ? 1u : 0u;
                PROBE_END();
            } else {
                p20_skip("p20.dev.setup.regprop_desc_size", "no pGetRegP");
                p20_skip("p20.dev.setup.regprop_desc_read", "no pGetRegP");
                p20_skip("p20.dev.setup.regprop_invalid_handle", "no pGetRegP");
            }

            pDestList(hDevs);
        }
    } else {
        p20_skip("p20.dev.setup.create_destroy_list", "no setupapi");
    }

    /* --- iphlpapi.dll ICMP loopback --- */
    typedef HANDLE (WINAPI *fn_IcmpCreateFile)(void);
    typedef BOOL   (WINAPI *fn_IcmpCloseHandle)(HANDLE);
    typedef DWORD  (WINAPI *fn_IcmpSendEcho)(HANDLE, ULONG, void *, WORD, void *, void *, DWORD, DWORD);

    fn_IcmpCreateFile pIcmpOpen = (fn_IcmpCreateFile)gpa("iphlpapi.dll", "IcmpCreateFile");
    fn_IcmpCloseHandle pIcmpClose = (fn_IcmpCloseHandle)gpa("iphlpapi.dll", "IcmpCloseHandle");
    fn_IcmpSendEcho pIcmpEcho = (fn_IcmpSendEcho)gpa("iphlpapi.dll", "IcmpSendEcho");

    if (pIcmpOpen && pIcmpClose && pIcmpEcho) {
        HANDLE hi = INVALID_HANDLE_VALUE;
        PROBE_BEGIN("p20.dev.icmp.create");
            hi = pIcmpOpen();
            _ret = (hi != INVALID_HANDLE_VALUE && hi != NULL) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hi != INVALID_HANDLE_VALUE && hi != NULL) {
            static const char payload[] = "P20ICMP_PING";
            const WORD plen = (WORD)(sizeof(payload) - 1);
            PROBE_BEGIN("p20.dev.icmp.echo_loopback");
                BYTE rbuf[256];
                memset(rbuf, 0, sizeof(rbuf));
                DWORD cnt = pIcmpEcho(hi, 0x0100007Fu /* 127.0.0.1 */, (void *)payload, plen,
                                      NULL, rbuf, sizeof(rbuf), 1000);
                const P20_ICMP_ECHO_REPLY *rep = (const P20_ICMP_ECHO_REPLY *)rbuf;
                int match = (cnt >= 1 && rep->Status == 0 && rep->DataSize == plen &&
                             rep->Data && memcmp(rep->Data, payload, plen) == 0 &&
                             rep->Address == 0x0100007Fu) ? 1 : 0;
                _ret = (cnt >= 1) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "st=%lu dsz=%u match=%d",
                         (unsigned long)rep->Status, (unsigned)rep->DataSize, match);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.icmp.echo_small_buf");
                BYTE small[4] = { 0 };
                DWORD cnt = pIcmpEcho(hi, 0x0100007Fu, (void *)payload, plen,
                                      NULL, small, sizeof(small), 1000);
                _ret = cnt;
            PROBE_END();

            PROBE_BEGIN("p20.dev.icmp.close_valid");
                _ret = pIcmpClose(hi) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.dev.icmp.echo_loopback", "no icmp handle");
            p20_skip("p20.dev.icmp.echo_small_buf", "no icmp handle");
            p20_skip("p20.dev.icmp.close_valid", "no icmp handle");
        }

        PROBE_BEGIN("p20.dev.icmp.echo_invalid_handle");
            BYTE rbuf[128] = { 0 };
            char msg[4] = "abc";
            _ret = pIcmpEcho(INVALID_HANDLE_VALUE, 0x0100007Fu, msg, 3, NULL, rbuf, sizeof(rbuf), 500);
        PROBE_END();

        PROBE_BEGIN("p20.dev.icmp.close_invalid");
            _ret = pIcmpClose(INVALID_HANDLE_VALUE) ? 1u : 0u;
        PROBE_END();
    } else {
        p20_skip("p20.dev.icmp.create", "no iphlpapi icmp");
    }

    /* --- powrprof.dll CallNtPowerInformation --- */
    typedef NTSTATUS (WINAPI *fn_CallNtPowerInformation)(INT, PVOID, ULONG, PVOID, ULONG);
    fn_CallNtPowerInformation pPwr = (fn_CallNtPowerInformation)gpa("powrprof.dll", "CallNtPowerInformation");
    if (pPwr) {
        PROBE_BEGIN("p20.dev.pwr.sys_caps");
            BYTE cap[128];
            memset(cap, 0, sizeof(cap));
            _ret = (uint32_t)pPwr(4 /* SystemPowerCapabilities */, NULL, 0, cap, 76 /* sizeof(SYSTEM_POWER_CAPABILITIES) */);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.pwr.sys_caps_small");
            BYTE cap[4] = { 0 };
            _ret = (uint32_t)pPwr(4, NULL, 0, cap, sizeof(cap));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.pwr.proc_info");
            SYSTEM_INFO si;
            memset(&si, 0, sizeof(si));
            GetSystemInfo(&si);
            ULONG ncpu = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
            ULONG sz = ncpu * 24u; /* sizeof(PROCESSOR_POWER_INFORMATION) == 24 */
            BYTE *buf = (BYTE *)calloc(1, sz);
            NTSTATUS st = buf ? pPwr(11 /* ProcessorInformation */, NULL, 0, buf, sz) : (NTSTATUS)0xC0000017u;
            ULONG num0 = 999;
            if (buf && st == 0) memcpy(&num0, buf, 4);
            free(buf);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "num0=%lu", (unsigned long)num0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.pwr.proc_info_small");
            BYTE b[4] = { 0 };
            _ret = (uint32_t)pPwr(11, NULL, 0, b, sizeof(b));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.pwr.battery_state");
            BYTE bat[32];
            memset(bat, 0, sizeof(bat));
            _ret = (uint32_t)pPwr(5 /* SystemBatteryState */, NULL, 0, bat, sizeof(bat));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.pwr.battery_small");
            BYTE b[4] = { 0 };
            _ret = (uint32_t)pPwr(5, NULL, 0, b, sizeof(b));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.pwr.bad_level");
            BYTE b[64] = { 0 };
            _ret = (uint32_t)pPwr(999, NULL, 0, b, sizeof(b));
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p20_skip("p20.dev.pwr.sys_caps", "no powrprof");
    }

    /* --- winhttp.dll WebSocket error/API validation --- */
    typedef void *(WINAPI *fn_WinHttpOpen)(PCWSTR, DWORD, PCWSTR, PCWSTR, DWORD);
    typedef void *(WINAPI *fn_WinHttpConnect)(void *, PCWSTR, WORD, DWORD);
    typedef void *(WINAPI *fn_WinHttpOpenRequest)(void *, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR *, DWORD);
    typedef BOOL  (WINAPI *fn_WinHttpCloseHandle)(void *);
    typedef void *(WINAPI *fn_WinHttpWebSocketCompleteUpgrade)(void *, DWORD_PTR);
    typedef DWORD (WINAPI *fn_WinHttpWebSocketQueryCloseStatus)(void *, USHORT *, void *, DWORD, DWORD *);
    typedef DWORD (WINAPI *fn_WinHttpWebSocketClose)(void *, USHORT, void *, DWORD);

    fn_WinHttpOpen pWhOpen = (fn_WinHttpOpen)gpa("winhttp.dll", "WinHttpOpen");
    fn_WinHttpConnect pWhConn = (fn_WinHttpConnect)gpa("winhttp.dll", "WinHttpConnect");
    fn_WinHttpOpenRequest pWhReq = (fn_WinHttpOpenRequest)gpa("winhttp.dll", "WinHttpOpenRequest");
    fn_WinHttpCloseHandle pWhClose = (fn_WinHttpCloseHandle)gpa("winhttp.dll", "WinHttpCloseHandle");
    fn_WinHttpWebSocketCompleteUpgrade pWsUpg = (fn_WinHttpWebSocketCompleteUpgrade)gpa("winhttp.dll", "WinHttpWebSocketCompleteUpgrade");
    fn_WinHttpWebSocketQueryCloseStatus pWsQcs = (fn_WinHttpWebSocketQueryCloseStatus)gpa("winhttp.dll", "WinHttpWebSocketQueryCloseStatus");
    fn_WinHttpWebSocketClose pWsCls = (fn_WinHttpWebSocketClose)gpa("winhttp.dll", "WinHttpWebSocketClose");

    if (pWhOpen && pWhConn && pWhReq && pWhClose && pWsUpg && pWsQcs && pWsCls) {
        void *hSess = pWhOpen(L"P20Agent/1.0", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0);
        void *hConn = hSess ? pWhConn(hSess, L"127.0.0.1", 80, 0) : NULL;
        void *hReq  = hConn ? pWhReq(hConn, L"GET", L"/ws", NULL, NULL, NULL, 0) : NULL;

        PROBE_BEGIN("p20.dev.ws.upgrade_null");
            void *ws = pWsUpg(NULL, 0);
            _ret = ws ? 1u : 0u;
            if (ws) pWhClose(ws);
        PROBE_END();

        PROBE_BEGIN("p20.dev.ws.upgrade_not_upgraded");
            void *ws = hReq ? pWsUpg(hReq, 0) : NULL;
            _ret = ws ? 1u : 0u;
            if (ws) pWhClose(ws);
        PROBE_END();

        PROBE_BEGIN("p20.dev.ws.query_close_null");
            USHORT st = 0;
            BYTE reason[32] = { 0 };
            DWORD got = 0;
            _ret = pWsQcs(NULL, &st, reason, sizeof(reason), &got);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.ws.query_close_wrong_type");
            USHORT st = 0;
            BYTE reason[32] = { 0 };
            DWORD got = 0;
            _ret = hReq ? pWsQcs(hReq, &st, reason, sizeof(reason), &got) : P20_MISSING;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.ws.close_null");
            _ret = pWsCls(NULL, 1000, NULL, 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hReq) pWhClose(hReq);
        if (hConn) pWhClose(hConn);
        if (hSess) pWhClose(hSess);
    } else {
        p20_skip("p20.dev.ws.upgrade_null", "no winhttp ws");
        p20_skip("p20.dev.ws.upgrade_not_upgraded", "no winhttp ws");
        p20_skip("p20.dev.ws.query_close_null", "no winhttp ws");
        p20_skip("p20.dev.ws.query_close_wrong_type", "no winhttp ws");
        p20_skip("p20.dev.ws.close_null", "no winhttp ws");
    }

    /* --- dnsapi.dll DnsQueryEx --- */
    typedef LONG (WINAPI *fn_DnsQueryEx)(P20_DNS_QUERY_REQUEST *, P20_DNS_QUERY_RESULT *, void *);
    typedef void (WINAPI *fn_DnsRecordListFree)(void *, int);
    fn_DnsQueryEx pDnsQ = (fn_DnsQueryEx)gpa("dnsapi.dll", "DnsQueryEx");
    fn_DnsRecordListFree pDnsFree = (fn_DnsRecordListFree)gpa("dnsapi.dll", "DnsRecordListFree");

    if (pDnsQ) {
        PROBE_BEGIN("p20.dev.dns.queryex_null_req");
            P20_DNS_QUERY_RESULT res;
            memset(&res, 0, sizeof(res));
            res.Version = 1;
            _ret = (uint32_t)pDnsQ(NULL, &res, NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.dns.queryex_bad_ver");
            P20_DNS_QUERY_REQUEST req;
            P20_DNS_QUERY_RESULT res;
            memset(&req, 0, sizeof(req));
            memset(&res, 0, sizeof(res));
            req.Version = 99;
            req.QueryName = L"localhost";
            req.QueryType = 1; /* DNS_TYPE_A */
            res.Version = 1;
            _ret = (uint32_t)pDnsQ(&req, &res, NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.dev.dns.queryex_localhost");
            P20_DNS_QUERY_REQUEST req;
            P20_DNS_QUERY_RESULT res;
            memset(&req, 0, sizeof(req));
            memset(&res, 0, sizeof(res));
            req.Version = 1;
            req.QueryName = L"localhost";
            req.QueryType = 1; /* DNS_TYPE_A */
            res.Version = 1;
            LONG st = pDnsQ(&req, &res, NULL);
            int has_rec = (res.pQueryRecords != NULL) ? 1 : 0;
            if (res.pQueryRecords && pDnsFree) pDnsFree(res.pQueryRecords, 1);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "qst=%ld rec=%d", (long)res.QueryStatus, has_rec);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p20_skip("p20.dev.dns.queryex_null_req", "no DnsQueryEx");
        p20_skip("p20.dev.dns.queryex_bad_ver", "no DnsQueryEx");
        p20_skip("p20.dev.dns.queryex_localhost", "no DnsQueryEx");
    }

    /* --- ws2_32.dll GetAddrInfoExW (sync & overlapped) --- */
    typedef int  (WINAPI *fn_WSAStartup)(WORD, void *);
    typedef int  (WINAPI *fn_WSACleanup)(void);
    typedef int  (WINAPI *fn_GetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, GUID *, const P20_ADDRINFOEXW *,
                                             P20_ADDRINFOEXW **, void *, OVERLAPPED *, void *, HANDLE *);
    typedef int  (WINAPI *fn_GetAddrInfoExOverlappedResult)(OVERLAPPED *);
    typedef void (WINAPI *fn_FreeAddrInfoExW)(P20_ADDRINFOEXW *);

    fn_WSAStartup pWsaStart = (fn_WSAStartup)gpa("ws2_32.dll", "WSAStartup");
    fn_WSACleanup pWsaClean = (fn_WSACleanup)gpa("ws2_32.dll", "WSACleanup");
    fn_GetAddrInfoExW pGai = (fn_GetAddrInfoExW)gpa("ws2_32.dll", "GetAddrInfoExW");
    fn_GetAddrInfoExOverlappedResult pGaiOv = (fn_GetAddrInfoExOverlappedResult)gpa("ws2_32.dll", "GetAddrInfoExOverlappedResult");
    fn_FreeAddrInfoExW pFreeAi = (fn_FreeAddrInfoExW)gpa("ws2_32.dll", "FreeAddrInfoExW");

    if (pWsaStart && pWsaClean && pGai && pFreeAi) {
        BYTE wsa_buf[512];
        memset(wsa_buf, 0, sizeof(wsa_buf));
        if (pWsaStart(0x0202, wsa_buf) == 0) {
            PROBE_BEGIN("p20.dev.dns.getaddrinfoex_sync");
                P20_ADDRINFOEXW hints, *res = NULL;
                memset(&hints, 0, sizeof(hints));
                hints.ai_family = 2;   /* AF_INET */
                hints.ai_socktype = 1; /* SOCK_STREAM */
                int rc = pGai(L"localhost", L"80", 12 /* NS_DNS */, NULL, &hints, &res, NULL, NULL, NULL, NULL);
                int match = 0;
                if (rc == 0 && res && res->ai_addr && res->ai_addrlen >= sizeof(P20_SOCKADDR_IN)) {
                    const P20_SOCKADDR_IN *sa = (const P20_SOCKADDR_IN *)res->ai_addr;
                    match = (sa->sin_family == 2 && sa->sin_addr == 0x0100007Fu && sa->sin_port == 0x5000u) ? 1 : 0;
                }
                if (res) pFreeAi(res);
                _ret = (uint32_t)rc;
                snprintf(_extra, sizeof(_extra), "match=%d", match);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.dns.getaddrinfoex_bad_ns");
                P20_ADDRINFOEXW *res = NULL;
                int rc = pGai(L"localhost", L"80", 99999u, NULL, NULL, &res, NULL, NULL, NULL, NULL);
                if (res) pFreeAi(res);
                _ret = (uint32_t)rc;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.dev.dns.getaddrinfoex_overlapped");
                P20_ADDRINFOEXW hints, *res = NULL;
                memset(&hints, 0, sizeof(hints));
                hints.ai_family = 2;
                hints.ai_socktype = 1;
                HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = ev;
                int rc = pGai(L"localhost", L"80", 12, NULL, &hints, &res, NULL, &ov, NULL, NULL);
                int final_rc = rc;
                if (rc == 997 /* WSA_IO_PENDING */) {
                    if (ev && WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0)
                        final_rc = pGaiOv ? pGaiOv(&ov) : 0;
                    else
                        final_rc = -1;
                }
                int match = 0;
                if (final_rc == 0 && res && res->ai_addr && res->ai_addrlen >= sizeof(P20_SOCKADDR_IN)) {
                    const P20_SOCKADDR_IN *sa = (const P20_SOCKADDR_IN *)res->ai_addr;
                    match = (sa->sin_family == 2 && sa->sin_addr == 0x0100007Fu && sa->sin_port == 0x5000u) ? 1 : 0;
                }
                if (res) pFreeAi(res);
                if (ev) CloseHandle(ev);
                _ret = (uint32_t)final_rc;
                snprintf(_extra, sizeof(_extra), "match=%d", match);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            pWsaClean();
        }
    } else {
        p20_skip("p20.dev.dns.getaddrinfoex_sync", "no GetAddrInfoExW");
        p20_skip("p20.dev.dns.getaddrinfoex_bad_ns", "no GetAddrInfoExW");
        p20_skip("p20.dev.dns.getaddrinfoex_overlapped", "no GetAddrInfoExW");
    }
}

/* ================================================================== 3. p20.msi.* */

static void probe_p20_msi(void)
{
    typedef UINT  (WINAPI *fn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT  (WINAPI *fn_MsiCloseHandle)(DWORD);
    typedef UINT  (WINAPI *fn_MsiDatabaseCommit)(DWORD);
    typedef UINT  (WINAPI *fn_MsiDatabaseOpenViewW)(DWORD, LPCWSTR, DWORD *);
    typedef UINT  (WINAPI *fn_MsiViewExecute)(DWORD, DWORD);
    typedef UINT  (WINAPI *fn_MsiViewFetch)(DWORD, DWORD *);
    typedef UINT  (WINAPI *fn_MsiViewClose)(DWORD);
    typedef UINT  (WINAPI *fn_MsiViewGetColumnInfo)(DWORD, UINT, DWORD *);
    typedef UINT  (WINAPI *fn_MsiDatabaseGetPrimaryKeysW)(DWORD, LPCWSTR, DWORD *);
    typedef UINT  (WINAPI *fn_MsiDatabaseIsTablePersistentW)(DWORD, LPCWSTR);
    typedef DWORD (WINAPI *fn_MsiCreateRecord)(UINT);
    typedef UINT  (WINAPI *fn_MsiRecordGetFieldCount)(DWORD);
    typedef BOOL  (WINAPI *fn_MsiRecordIsNull)(DWORD, UINT);
    typedef UINT  (WINAPI *fn_MsiRecordDataSize)(DWORD, UINT);
    typedef UINT  (WINAPI *fn_MsiRecordSetInteger)(DWORD, UINT, int);
    typedef int   (WINAPI *fn_MsiRecordGetInteger)(DWORD, UINT);
    typedef UINT  (WINAPI *fn_MsiRecordSetStringW)(DWORD, UINT, LPCWSTR);
    typedef UINT  (WINAPI *fn_MsiRecordGetStringW)(DWORD, UINT, LPWSTR, DWORD *);
    typedef UINT  (WINAPI *fn_MsiRecordSetStreamW)(DWORD, UINT, LPCWSTR);
    typedef UINT  (WINAPI *fn_MsiRecordReadStream)(DWORD, UINT, char *, DWORD *);
    typedef UINT  (WINAPI *fn_MsiRecordClearData)(DWORD);
    typedef UINT  (WINAPI *fn_MsiFormatRecordW)(DWORD, DWORD, LPWSTR, DWORD *);
    typedef UINT  (WINAPI *fn_MsiGetSummaryInformationW)(DWORD, LPCWSTR, UINT, DWORD *);
    typedef UINT  (WINAPI *fn_MsiSummaryInfoSetPropertyW)(DWORD, UINT, UINT, int, FILETIME *, LPCWSTR);
    typedef UINT  (WINAPI *fn_MsiSummaryInfoGetPropertyW)(DWORD, UINT, UINT *, int *, FILETIME *, LPWSTR, DWORD *);
    typedef UINT  (WINAPI *fn_MsiSummaryInfoGetPropertyCount)(DWORD, UINT *);
    typedef UINT  (WINAPI *fn_MsiSummaryInfoPersist)(DWORD);

    fn_MsiOpenDatabaseW pOpenDb = (fn_MsiOpenDatabaseW)gpa("msi.dll", "MsiOpenDatabaseW");
    fn_MsiCloseHandle pClose = (fn_MsiCloseHandle)gpa("msi.dll", "MsiCloseHandle");
    fn_MsiDatabaseCommit pCommit = (fn_MsiDatabaseCommit)gpa("msi.dll", "MsiDatabaseCommit");
    fn_MsiDatabaseOpenViewW pOpenView = (fn_MsiDatabaseOpenViewW)gpa("msi.dll", "MsiDatabaseOpenViewW");
    fn_MsiViewExecute pExec = (fn_MsiViewExecute)gpa("msi.dll", "MsiViewExecute");
    fn_MsiViewFetch pFetch = (fn_MsiViewFetch)gpa("msi.dll", "MsiViewFetch");
    fn_MsiViewClose pViewClose = (fn_MsiViewClose)gpa("msi.dll", "MsiViewClose");
    fn_MsiViewGetColumnInfo pColInfo = (fn_MsiViewGetColumnInfo)gpa("msi.dll", "MsiViewGetColumnInfo");
    fn_MsiDatabaseGetPrimaryKeysW pPK = (fn_MsiDatabaseGetPrimaryKeysW)gpa("msi.dll", "MsiDatabaseGetPrimaryKeysW");
    fn_MsiDatabaseIsTablePersistentW pIsPers = (fn_MsiDatabaseIsTablePersistentW)gpa("msi.dll", "MsiDatabaseIsTablePersistentW");
    fn_MsiCreateRecord pMkRec = (fn_MsiCreateRecord)gpa("msi.dll", "MsiCreateRecord");
    fn_MsiRecordGetFieldCount pRecCnt = (fn_MsiRecordGetFieldCount)gpa("msi.dll", "MsiRecordGetFieldCount");
    fn_MsiRecordIsNull pRecNull = (fn_MsiRecordIsNull)gpa("msi.dll", "MsiRecordIsNull");
    fn_MsiRecordDataSize pRecSz = (fn_MsiRecordDataSize)gpa("msi.dll", "MsiRecordDataSize");
    fn_MsiRecordSetInteger pSetInt = (fn_MsiRecordSetInteger)gpa("msi.dll", "MsiRecordSetInteger");
    fn_MsiRecordGetInteger pGetInt = (fn_MsiRecordGetInteger)gpa("msi.dll", "MsiRecordGetInteger");
    fn_MsiRecordSetStringW pSetStr = (fn_MsiRecordSetStringW)gpa("msi.dll", "MsiRecordSetStringW");
    fn_MsiRecordGetStringW pGetStr = (fn_MsiRecordGetStringW)gpa("msi.dll", "MsiRecordGetStringW");
    fn_MsiRecordSetStreamW pSetStm = (fn_MsiRecordSetStreamW)gpa("msi.dll", "MsiRecordSetStreamW");
    fn_MsiRecordReadStream pRdStm = (fn_MsiRecordReadStream)gpa("msi.dll", "MsiRecordReadStream");
    fn_MsiRecordClearData pClrRec = (fn_MsiRecordClearData)gpa("msi.dll", "MsiRecordClearData");
    fn_MsiFormatRecordW pFmtRec = (fn_MsiFormatRecordW)gpa("msi.dll", "MsiFormatRecordW");
    fn_MsiGetSummaryInformationW pGetSum = (fn_MsiGetSummaryInformationW)gpa("msi.dll", "MsiGetSummaryInformationW");
    fn_MsiSummaryInfoSetPropertyW pSumSet = (fn_MsiSummaryInfoSetPropertyW)gpa("msi.dll", "MsiSummaryInfoSetPropertyW");
    fn_MsiSummaryInfoGetPropertyW pSumGet = (fn_MsiSummaryInfoGetPropertyW)gpa("msi.dll", "MsiSummaryInfoGetPropertyW");
    fn_MsiSummaryInfoGetPropertyCount pSumCnt = (fn_MsiSummaryInfoGetPropertyCount)gpa("msi.dll", "MsiSummaryInfoGetPropertyCount");
    fn_MsiSummaryInfoPersist pSumPers = (fn_MsiSummaryInfoPersist)gpa("msi.dll", "MsiSummaryInfoPersist");

    if (!pOpenDb || !pClose || !pOpenView || !pExec || !pFetch || !pMkRec) {
        p20_skip("p20.msi.open.create", "no msi.dll");
        return;
    }

    WCHAR db_path[MAX_PATH];
    WCHAR stm_path[MAX_PATH];
    swprintf(db_path, P20_N(db_path), L"%ls\\tt_p20_%lu.msi", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(stm_path, P20_N(stm_path), L"%ls\\tt_p20_stm_%lu.bin", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(db_path);
    DeleteFileW(stm_path);

    /* --- Open/Close errors --- */
    PROBE_BEGIN("p20.msi.open.null_path");
        DWORD h = 0;
        _ret = pOpenDb(NULL, (LPCWSTR)(uintptr_t)0, &h);
        if (h) pClose(h);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p20.msi.open.nonexistent");
        DWORD h = 0;
        WCHAR missing[MAX_PATH];
        swprintf(missing, P20_N(missing), L"%ls\\tt_p20_nope_%lu.msi", g_tmp_dir, (unsigned long)GetCurrentProcessId());
        _ret = pOpenDb(missing, (LPCWSTR)(uintptr_t)0 /* MSIDBOPEN_READONLY */, &h);
        if (h) pClose(h);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p20.msi.close.zero");
        _ret = pClose(0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p20.msi.close.bogus");
        _ret = pClose(0x12345678u);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    DWORD hDb = 0;
    PROBE_BEGIN("p20.msi.open.create");
        _ret = pOpenDb(db_path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &hDb);
        snprintf(_extra, sizeof(_extra), "got=%d", hDb != 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- SQL DDL/DML/errors --- */
    if (hDb) {
        PROBE_BEGIN("p20.msi.sql.create_table");
            DWORD v = 0;
            UINT rc = pOpenView(hDb, L"CREATE TABLE `Test` (`Id` SHORT NOT NULL, `Name` CHAR(64), `Val` LONG PRIMARY KEY `Id`)", &v);
            if (rc == 0) rc = pExec(v, 0);
            if (v) { if (pViewClose) pViewClose(v); pClose(v); }
            _ret = rc;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.insert_row1");
            DWORD v = 0;
            UINT rc = pOpenView(hDb, L"INSERT INTO `Test` (`Id`, `Name`, `Val`) VALUES (1, 'alpha', 100)", &v);
            if (rc == 0) rc = pExec(v, 0);
            if (v) { if (pViewClose) pViewClose(v); pClose(v); }
            _ret = rc;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.insert_row2_3");
            DWORD v1 = 0, v2 = 0;
            UINT rc1 = pOpenView(hDb, L"INSERT INTO `Test` (`Id`, `Name`, `Val`) VALUES (2, 'beta', 20)", &v1);
            if (rc1 == 0) rc1 = pExec(v1, 0);
            if (v1) { if (pViewClose) pViewClose(v1); pClose(v1); }
            UINT rc2 = pOpenView(hDb, L"INSERT INTO `Test` (`Id`, `Name`, `Val`) VALUES (3, 'gamma', 250)", &v2);
            if (rc2 == 0) rc2 = pExec(v2, 0);
            if (v2) { if (pViewClose) pViewClose(v2); pClose(v2); }
            _ret = (rc1 == 0 && rc2 == 0) ? 0u : (rc1 ? rc1 : rc2);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.insert_dup_pk");
            DWORD v = 0;
            UINT rc = pOpenView(hDb, L"INSERT INTO `Test` (`Id`, `Name`, `Val`) VALUES (1, 'dup', 999)", &v);
            if (rc == 0) rc = pExec(v, 0);
            if (v) { if (pViewClose) pViewClose(v); pClose(v); }
            _ret = rc;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.insert_param");
            DWORD v = 0, r = pMkRec(3);
            if (r && pSetInt && pSetStr) {
                pSetInt(r, 1, 4);
                pSetStr(r, 2, L"delta");
                pSetInt(r, 3, 75);
            }
            UINT rc = pOpenView(hDb, L"INSERT INTO `Test` (`Id`, `Name`, `Val`) VALUES (?, ?, ?)", &v);
            if (rc == 0) rc = pExec(v, r);
            if (v) { if (pViewClose) pViewClose(v); pClose(v); }
            if (r) pClose(r);
            _ret = rc;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.select_where_order");
            DWORD v = 0;
            UINT rc = pOpenView(hDb, L"SELECT `Id`, `Name`, `Val` FROM `Test` WHERE `Val` > 50 ORDER BY `Id`", &v);
            if (rc == 0) rc = pExec(v, 0);
            int ids[4] = { 0, 0, 0, 0 }, vals[4] = { 0, 0, 0, 0 };
            int n = 0;
            UINT eof_rc = 0;
            while (rc == 0 && n < 4) {
                DWORD row = 0;
                UINT frc = pFetch(v, &row);
                if (frc != 0) { eof_rc = frc; break; }
                if (pGetInt) {
                    ids[n] = pGetInt(row, 1);
                    vals[n] = pGetInt(row, 3);
                }
                pClose(row);
                n++;
            }
            if (v) { if (pViewClose) pViewClose(v); pClose(v); }
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "n=%d ids=%d,%d,%d vals=%d,%d,%d eof=%u",
                     n, ids[0], ids[1], ids[2], vals[0], vals[1], vals[2], eof_rc);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.null_query");
            DWORD v = 0;
            _ret = pOpenView(hDb, NULL, &v);
            if (v) pClose(v);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.update_row2");
            DWORD v = 0;
            UINT rc = pOpenView(hDb, L"UPDATE `Test` SET `Val` = 300 WHERE `Id` = 2", &v);
            if (rc == 0) rc = pExec(v, 0);
            if (v) { if (pViewClose) pViewClose(v); pClose(v); }
            int got = -1;
            if (rc == 0) {
                DWORD vs = 0, row = 0;
                if (pOpenView(hDb, L"SELECT `Val` FROM `Test` WHERE `Id` = 2", &vs) == 0 &&
                    pExec(vs, 0) == 0 && pFetch(vs, &row) == 0) {
                    got = pGetInt ? pGetInt(row, 1) : -1;
                    pClose(row);
                }
                if (vs) { if (pViewClose) pViewClose(vs); pClose(vs); }
            }
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "val=%d", got);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.delete_row4");
            DWORD v = 0;
            UINT rc = pOpenView(hDb, L"DELETE FROM `Test` WHERE `Id` = 4", &v);
            if (rc == 0) rc = pExec(v, 0);
            if (v) { if (pViewClose) pViewClose(v); pClose(v); }
            int cnt = 0;
            if (rc == 0) {
                DWORD vs = 0, row = 0;
                if (pOpenView(hDb, L"SELECT `Id` FROM `Test`", &vs) == 0 && pExec(vs, 0) == 0) {
                    while (pFetch(vs, &row) == 0) { cnt++; pClose(row); }
                }
                if (vs) { if (pViewClose) pViewClose(vs); pClose(vs); }
            }
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "rem=%d", cnt);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.col_info");
            DWORD v = 0, hn = 0, ht = 0;
            UINT rc = pOpenView(hDb, L"SELECT `Id`, `Name`, `Val` FROM `Test`", &v);
            WCHAR n1[32] = { 0 }, t1[32] = { 0 }, t2[32] = { 0 };
            if (rc == 0 && pColInfo && pGetStr) {
                rc = pColInfo(v, 0 /* MSICOLINFO_NAMES */, &hn);
                if (rc == 0) rc = pColInfo(v, 1 /* MSICOLINFO_TYPES */, &ht);
                if (rc == 0) {
                    DWORD c1 = 32, c2 = 32, c3 = 32;
                    pGetStr(hn, 1, n1, &c1);
                    pGetStr(ht, 1, t1, &c2);
                    pGetStr(ht, 2, t2, &c3);
                }
            }
            if (hn) pClose(hn);
            if (ht) pClose(ht);
            if (v) pClose(v);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "n1=%s t1=%s t2=%s", p20_wa(n1), p20_wa(t1), p20_wa(t2));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.bad_syntax");
            DWORD v = 0;
            _ret = pOpenView(hDb, L"SELEC * FORM `Test`", &v);
            if (v) pClose(v);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.missing_table");
            DWORD v = 0;
            _ret = pOpenView(hDb, L"SELECT * FROM `NoSuchTableP20`", &v);
            if (v) pClose(v);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.primary_keys");
            DWORD hpk = 0;
            UINT rc = pPK ? pPK(hDb, L"Test", &hpk) : P20_MISSING;
            WCHAR pk1[32] = { 0 };
            DWORD cch = 32;
            if (rc == 0 && hpk && pGetStr) pGetStr(hpk, 1, pk1, &cch);
            if (hpk) pClose(hpk);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "pk1=%s", p20_wa(pk1));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.sql.table_persistent");
            UINT r1 = pIsPers ? pIsPers(hDb, L"Test") : P20_MISSING;
            UINT r2 = pIsPers ? pIsPers(hDb, L"NoSuchTableP20") : P20_MISSING;
            _ret = r1;
            snprintf(_extra, sizeof(_extra), "missing=%u", r2);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* --- MSI Record & Stream APIs --- */
    {
        DWORD r = pMkRec(4);
        PROBE_BEGIN("p20.msi.rec.create_count");
            UINT cnt = (r && pRecCnt) ? pRecCnt(r) : 0;
            _ret = (r != 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cnt=%u", cnt);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.null_initial");
            int isnull = (r && pRecNull) ? (pRecNull(r, 1) ? 1 : 0) : -1;
            int iv = (r && pGetInt) ? pGetInt(r, 1) : 0;
            _ret = (uint32_t)iv;
            snprintf(_extra, sizeof(_extra), "null=%d", isnull);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.set_get_int");
            UINT rc = (r && pSetInt) ? pSetInt(r, 1, 12345) : P20_MISSING;
            int iv = (r && pGetInt) ? pGetInt(r, 1) : 0;
            int isnull = (r && pRecNull) ? (pRecNull(r, 1) ? 1 : 0) : -1;
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "v=%d null=%d", iv, isnull);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.set_null_int");
            UINT rc = (r && pSetInt) ? pSetInt(r, 1, (int)0x80000000u) : P20_MISSING;
            int isnull = (r && pRecNull) ? (pRecNull(r, 1) ? 1 : 0) : -1;
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "null=%d", isnull);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.set_int_oob");
            _ret = (r && pSetInt) ? pSetInt(r, 99, 7) : P20_MISSING;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.set_str_size");
            UINT rc = (r && pSetStr) ? pSetStr(r, 2, L"HelloMSI") : P20_MISSING;
            UINT dsz = (r && pRecSz) ? pRecSz(r, 2) : 0;
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "sz=%u", dsz);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.get_str_small_buf");
            WCHAR sm[4] = { 0 };
            DWORD cch = 4;
            _ret = (r && pGetStr) ? pGetStr(r, 2, sm, &cch) : P20_MISSING;
            snprintf(_extra, sizeof(_extra), "need=%lu", (unsigned long)cch);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.get_str_full");
            WCHAR buf[32] = { 0 };
            DWORD cch = 32;
            _ret = (r && pGetStr) ? pGetStr(r, 2, buf, &cch) : P20_MISSING;
            snprintf(_extra, sizeof(_extra), "cch=%lu s=%s", (unsigned long)cch, p20_wa(buf));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.int_as_str");
            WCHAR buf[32] = { 0 };
            DWORD cch = 32;
            if (r && pSetInt) pSetInt(r, 4, -42);
            _ret = (r && pGetStr) ? pGetStr(r, 4, buf, &cch) : P20_MISSING;
            snprintf(_extra, sizeof(_extra), "cch=%lu s=%s", (unsigned long)cch, p20_wa(buf));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.set_str_null");
            UINT rc = (r && pSetStr) ? pSetStr(r, 4, NULL) : P20_MISSING;
            int isnull = (r && pRecNull) ? (pRecNull(r, 4) ? 1 : 0) : -1;
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "null=%d", isnull);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* Stream file */
        HANDLE hf = CreateFileW(stm_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "MSI_STREAM_20", 13, &wr, NULL);
            CloseHandle(hf);
        }

        PROBE_BEGIN("p20.msi.rec.set_stream");
            UINT rc = (r && pSetStm) ? pSetStm(r, 3, stm_path) : P20_MISSING;
            UINT dsz = (r && pRecSz) ? pRecSz(r, 3) : 0;
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "sz=%u", dsz);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.read_stream_query_len");
            DWORD cb = 0;
            _ret = (r && pRdStm) ? pRdStm(r, 3, NULL, &cb) : P20_MISSING;
            snprintf(_extra, sizeof(_extra), "rem=%lu", (unsigned long)cb);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.read_stream_chunks");
            char b1[8] = { 0 }, b2[16] = { 0 }, b3[4] = { 0 };
            DWORD c1 = 5, c2 = 16, c3 = 4;
            UINT r1 = (r && pRdStm) ? pRdStm(r, 3, b1, &c1) : P20_MISSING;
            UINT r2 = (r && pRdStm) ? pRdStm(r, 3, b2, &c2) : P20_MISSING;
            UINT r3 = (r && pRdStm) ? pRdStm(r, 3, b3, &c3) : P20_MISSING;
            _ret = (r1 == 0 && r2 == 0 && r3 == 0) ? 0u : (r1 ? r1 : (r2 ? r2 : r3));
            snprintf(_extra, sizeof(_extra), "c=%lu,%lu,%lu s=%s+%s",
                     (unsigned long)c1, (unsigned long)c2, (unsigned long)c3, p20_ca(b1), p20_ca(b2));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.msi.rec.clear_data");
            UINT rc = (r && pClrRec) ? pClrRec(r) : P20_MISSING;
            int n2 = (r && pRecNull) ? (pRecNull(r, 2) ? 1 : 0) : -1;
            int n3 = (r && pRecNull) ? (pRecNull(r, 3) ? 1 : 0) : -1;
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "n2=%d n3=%d", n2, n3);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (r) pClose(r);
    }

    /* --- MsiFormatRecordW edge cases --- */
    if (pFmtRec && pSetStr && pClrRec) {
        DWORD fr = pMkRec(3);
        if (fr) {
            PROBE_BEGIN("p20.msi.fmt.basic");
                pClrRec(fr);
                pSetStr(fr, 0, L"val=[1]");
                pSetStr(fr, 1, L"XYZ");
                WCHAR out[64] = { 0 }; DWORD cch = 64;
                _ret = pFmtRec(0, fr, out, &cch);
                snprintf(_extra, sizeof(_extra), "cch=%lu s=%s", (unsigned long)cch, p20_wa(out));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.fmt.nested");
                pClrRec(fr);
                pSetStr(fr, 0, L"[[1]]");
                pSetStr(fr, 1, L"2");
                pSetStr(fr, 2, L"DEEP");
                WCHAR out[64] = { 0 }; DWORD cch = 64;
                _ret = pFmtRec(0, fr, out, &cch);
                snprintf(_extra, sizeof(_extra), "s=%s", p20_wa(out));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.fmt.braces_collapse_null");
                pClrRec(fr);
                pSetStr(fr, 0, L"A{[1] [2]}B");
                pSetStr(fr, 1, L"X");
                /* field 2 left NULL */
                WCHAR out[64] = { 0 }; DWORD cch = 64;
                _ret = pFmtRec(0, fr, out, &cch);
                snprintf(_extra, sizeof(_extra), "s=%s", p20_wa(out));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.fmt.braces_keep_nonnull");
                pClrRec(fr);
                pSetStr(fr, 0, L"A{[1] [2]}B");
                pSetStr(fr, 1, L"X");
                pSetStr(fr, 2, L"Y");
                WCHAR out[64] = { 0 }; DWORD cch = 64;
                _ret = pFmtRec(0, fr, out, &cch);
                snprintf(_extra, sizeof(_extra), "s=%s", p20_wa(out));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.fmt.escapes");
                pClrRec(fr);
                pSetStr(fr, 0, L"[\\[]1[\\]]");
                pSetStr(fr, 1, L"NO");
                WCHAR out[64] = { 0 }; DWORD cch = 64;
                _ret = pFmtRec(0, fr, out, &cch);
                snprintf(_extra, sizeof(_extra), "s=%s", p20_wa(out));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.fmt.null_field_bare");
                pClrRec(fr);
                pSetStr(fr, 0, L"pre[3]post");
                WCHAR out[64] = { 0 }; DWORD cch = 64;
                _ret = pFmtRec(0, fr, out, &cch);
                snprintf(_extra, sizeof(_extra), "s=%s", p20_wa(out));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.fmt.small_buf");
                pClrRec(fr);
                pSetStr(fr, 0, L"hello [1]");
                pSetStr(fr, 1, L"world");
                WCHAR sm[4] = { 0 }; DWORD cch = 2;
                _ret = pFmtRec(0, fr, sm, &cch);
                snprintf(_extra, sizeof(_extra), "need=%lu", (unsigned long)cch);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.fmt.int_field");
                pClrRec(fr);
                pSetStr(fr, 0, L"n=[1] [\\{]ok[\\}]");
                if (pSetInt) pSetInt(fr, 1, 77);
                WCHAR out[64] = { 0 }; DWORD cch = 64;
                _ret = pFmtRec(0, fr, out, &cch);
                snprintf(_extra, sizeof(_extra), "s=%s", p20_wa(out));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            pClose(fr);
        }
    }

    /* --- MsiGetSummaryInformationW + Commit + Read-only DB check --- */
    if (hDb && pGetSum && pSumSet && pSumGet && pSumPers) {
        DWORD hSum = 0;
        PROBE_BEGIN("p20.msi.sum.open_rw");
            _ret = pGetSum(hDb, NULL, 10, &hSum);
            snprintf(_extra, sizeof(_extra), "got=%d", hSum != 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hSum) {
            PROBE_BEGIN("p20.msi.sum.set_title");
                _ret = pSumSet(hSum, 2 /* PID_TITLE */, 30 /* VT_LPSTR */, 0, NULL, L"Pass20Title");
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.set_author");
                _ret = pSumSet(hSum, 4 /* PID_AUTHOR */, 30 /* VT_LPSTR */, 0, NULL, L"OracleAuthor");
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.set_pagecount");
                _ret = pSumSet(hSum, 14 /* PID_PAGECOUNT */, 3 /* VT_I4 */, 200, NULL, NULL);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.get_title");
                UINT dt = 0; int iv = 0; FILETIME ft = { 0, 0 };
                WCHAR buf[64] = { 0 }; DWORD cch = 64;
                _ret = pSumGet(hSum, 2, &dt, &iv, &ft, buf, &cch);
                snprintf(_extra, sizeof(_extra), "dt=%u s=%s", dt, p20_wa(buf));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.get_title_small_buf");
                UINT dt = 0; int iv = 0; FILETIME ft = { 0, 0 };
                WCHAR sm[4] = { 0 }; DWORD cch = 3;
                _ret = pSumGet(hSum, 2, &dt, &iv, &ft, sm, &cch);
                snprintf(_extra, sizeof(_extra), "need=%lu", (unsigned long)cch);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.get_pagecount");
                UINT dt = 0; int iv = 0; FILETIME ft = { 0, 0 };
                WCHAR buf[8] = { 0 }; DWORD cch = 8;
                _ret = pSumGet(hSum, 14, &dt, &iv, &ft, buf, &cch);
                snprintf(_extra, sizeof(_extra), "dt=%u v=%d", dt, iv);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.prop_count");
                UINT cnt = 0;
                _ret = pSumCnt ? pSumCnt(hSum, &cnt) : P20_MISSING;
                snprintf(_extra, sizeof(_extra), "cnt=%u", cnt);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.set_bad_type");
                _ret = pSumSet(hSum, 2 /* PID_TITLE expects VT_LPSTR */, 3 /* VT_I4 */, 123, NULL, NULL);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.get_missing_prop");
                UINT dt = 99; int iv = 0; FILETIME ft = { 0, 0 };
                WCHAR buf[16] = { 0 }; DWORD cch = 16;
                _ret = pSumGet(hSum, 6 /* PID_COMMENTS not set */, &dt, &iv, &ft, buf, &cch);
                snprintf(_extra, sizeof(_extra), "dt=%u", dt);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.persist");
                _ret = pSumPers(hSum);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            pClose(hSum);
        }

        PROBE_BEGIN("p20.msi.db.commit");
            _ret = pCommit ? pCommit(hDb) : P20_MISSING;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        pClose(hDb);
        hDb = 0;

        /* Reopen read-only and verify persistence + read-only rejection */
        DWORD hRo = 0;
        if (pOpenDb(db_path, (LPCWSTR)(uintptr_t)0 /* MSIDBOPEN_READONLY */, &hRo) == 0 && hRo) {
            PROBE_BEGIN("p20.msi.sum.ro_readback");
                DWORD hs = 0;
                UINT rc = pGetSum(hRo, NULL, 0, &hs);
                WCHAR title[64] = { 0 }; DWORD cch = 64;
                UINT dt = 0; int iv = 0; FILETIME ft = { 0, 0 };
                if (rc == 0 && hs) rc = pSumGet(hs, 2, &dt, &iv, &ft, title, &cch);
                if (hs) pClose(hs);
                _ret = rc;
                snprintf(_extra, sizeof(_extra), "s=%s", p20_wa(title));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.ro_set_fails");
                DWORD hs = 0;
                UINT rc = pGetSum(hRo, NULL, 0, &hs);
                if (rc == 0 && hs) {
                    rc = pSumSet(hs, 2, 30, 0, NULL, L"Mutate");
                    pClose(hs);
                }
                _ret = rc;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.msi.sum.ro_open_update_fails");
                DWORD hs = 0;
                _ret = pGetSum(hRo, NULL, 5, &hs);
                if (hs) pClose(hs);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            pClose(hRo);
        } else {
            p20_skip("p20.msi.sum.ro_readback", "reopen failed");
            p20_skip("p20.msi.sum.ro_set_fails", "reopen failed");
            p20_skip("p20.msi.sum.ro_open_update_fails", "reopen failed");
        }
    } else if (hDb) {
        pClose(hDb);
    }

    DeleteFileW(db_path);
    DeleteFileW(stm_path);
}

/* ================================================================== 4. p20.win11.* */

typedef struct {
    ULONG     cbSize;
    ULONG     dwInfoVersion;
    UCHAR    *pbNonce;
    ULONG     cbNonce;
    UCHAR    *pbAuthData;
    ULONG     cbAuthData;
    UCHAR    *pbTag;
    ULONG     cbTag;
    UCHAR    *pbMacContext;
    ULONG     cbMacContext;
    ULONG     cbAAD;
    ULONGLONG cbData;
    ULONG     dwFlags;
} P20_BCRYPT_AUTH_INFO;

typedef struct {
    ULONG     ContinueType;
    ULONG     ContinueFlags;
    ULONGLONG Reserved[2];
} P20_KCONTINUE_ARG;

typedef struct {
    PVOID  LowestStartingAddress;
    PVOID  HighestEndingAddress;
    SIZE_T Alignment;
} P20_MEM_ADDR_REQ;

typedef struct {
    ULONGLONG TypeAndReserved; /* low 8 bits = Type, upper 56 bits = Reserved */
    union {
        ULONGLONG ULong64;
        PVOID     Pointer;
        SIZE_T    Size;
        HANDLE    Handle;
        DWORD     ULong;
    } u;
} P20_MEM_EXT_PARAM;

typedef struct {
    ULONG Version;
    ULONG ControlMask;
    ULONG StateMask;
} P20_POWER_THROTTLING_STATE;

typedef struct {
    ULONG64 AvailableCommit;
    ULONG64 PrivateCommitUsage;
    ULONG64 PeakPrivateCommitUsage;
    ULONG64 TotalCommitUsage;
} P20_APP_MEMORY_INFO;

typedef struct {
    STARTUPINFOW StartupInfo;
    void        *lpAttributeList;
} P20_STARTUPINFOEXW;

typedef void     (NTAPI *fn_p20_RtlCaptureContext)(PCONTEXT);
typedef NTSTATUS (NTAPI *fn_p20_NtContinueEx)(PCONTEXT, PVOID);

#ifdef _WIN64
#ifdef _MSC_VER
__declspec(align(16)) static CONTEXT g_p20_ct_ctx;
#else
static CONTEXT g_p20_ct_ctx __attribute__((aligned(16)));
#endif
static volatile LONG g_p20_ct_flag = 0;

static P20_NOINLINE int p20_ntcontinue_ex_roundtrip(fn_p20_RtlCaptureContext pCap,
                                                    fn_p20_NtContinueEx pContEx,
                                                    PVOID arg)
{
    memset(&g_p20_ct_ctx, 0, sizeof(g_p20_ct_ctx));
    g_p20_ct_flag = 0;
    pCap(&g_p20_ct_ctx);
    if (InterlockedExchange(&g_p20_ct_flag, 1) == 0) {
        pContEx(&g_p20_ct_ctx, arg);
        return 0;
    }
    return 1;
}
#endif

static LONG WINAPI p20_dummy_uef1(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI p20_dummy_uef2(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void probe_p20_win11_bcrypt(void)
{
    typedef NTSTATUS (WINAPI *fn_BCryptOpenAlgorithmProvider)(void **, LPCWSTR, LPCWSTR, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptCloseAlgorithmProvider)(void *, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptSetProperty)(void *, LPCWSTR, UCHAR *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptGenerateSymmetricKey)(void *, void **, UCHAR *, ULONG, UCHAR *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptDestroyKey)(void *);
    typedef NTSTATUS (WINAPI *fn_BCryptEncrypt)(void *, UCHAR *, ULONG, void *, UCHAR *, ULONG, UCHAR *, ULONG, ULONG *, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptDecrypt)(void *, UCHAR *, ULONG, void *, UCHAR *, ULONG, UCHAR *, ULONG, ULONG *, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptGenerateKeyPair)(void *, void **, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptFinalizeKeyPair)(void *, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptExportKey)(void *, void *, LPCWSTR, UCHAR *, ULONG, ULONG *, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptImportKeyPair)(void *, void *, LPCWSTR, void **, UCHAR *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptSecretAgreement)(void *, void *, void **, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptDeriveKey)(void *, LPCWSTR, void *, UCHAR *, ULONG, ULONG *, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptDestroySecret)(void *);
    typedef NTSTATUS (WINAPI *fn_BCryptHash)(void *, UCHAR *, ULONG, UCHAR *, ULONG, UCHAR *, ULONG);

    fn_BCryptOpenAlgorithmProvider pOpen = (fn_BCryptOpenAlgorithmProvider)gpa("bcrypt.dll", "BCryptOpenAlgorithmProvider");
    fn_BCryptCloseAlgorithmProvider pClose = (fn_BCryptCloseAlgorithmProvider)gpa("bcrypt.dll", "BCryptCloseAlgorithmProvider");
    fn_BCryptSetProperty pSetProp = (fn_BCryptSetProperty)gpa("bcrypt.dll", "BCryptSetProperty");
    fn_BCryptGenerateSymmetricKey pGenSym = (fn_BCryptGenerateSymmetricKey)gpa("bcrypt.dll", "BCryptGenerateSymmetricKey");
    fn_BCryptDestroyKey pDestKey = (fn_BCryptDestroyKey)gpa("bcrypt.dll", "BCryptDestroyKey");
    fn_BCryptEncrypt pEnc = (fn_BCryptEncrypt)gpa("bcrypt.dll", "BCryptEncrypt");
    fn_BCryptDecrypt pDec = (fn_BCryptDecrypt)gpa("bcrypt.dll", "BCryptDecrypt");
    fn_BCryptGenerateKeyPair pGenKP = (fn_BCryptGenerateKeyPair)gpa("bcrypt.dll", "BCryptGenerateKeyPair");
    fn_BCryptFinalizeKeyPair pFinKP = (fn_BCryptFinalizeKeyPair)gpa("bcrypt.dll", "BCryptFinalizeKeyPair");
    fn_BCryptExportKey pExp = (fn_BCryptExportKey)gpa("bcrypt.dll", "BCryptExportKey");
    fn_BCryptImportKeyPair pImpKP = (fn_BCryptImportKeyPair)gpa("bcrypt.dll", "BCryptImportKeyPair");
    fn_BCryptSecretAgreement pAgree = (fn_BCryptSecretAgreement)gpa("bcrypt.dll", "BCryptSecretAgreement");
    fn_BCryptDeriveKey pDerive = (fn_BCryptDeriveKey)gpa("bcrypt.dll", "BCryptDeriveKey");
    fn_BCryptDestroySecret pDestSec = (fn_BCryptDestroySecret)gpa("bcrypt.dll", "BCryptDestroySecret");
    fn_BCryptHash pHash = (fn_BCryptHash)gpa("bcrypt.dll", "BCryptHash");

    if (!pOpen || !pClose) {
        p20_skip("p20.win11.bcrypt.chacha_open", "no bcrypt");
        return;
    }

    /* --- ChaCha20-Poly1305 --- */
    {
        void *alg = NULL;
        NTSTATUS ost = 0;
        PROBE_BEGIN("p20.win11.bcrypt.chacha_open");
            ost = pOpen(&alg, L"CHACHA20_POLY1305", NULL, 0);
            _ret = (uint32_t)ost;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (ost == 0 && alg && pGenSym && pDestKey && pEnc && pDec) {
            UCHAR key[32];
            for (int i = 0; i < 32; i++) key[i] = (UCHAR)(i + 1);
            UCHAR nonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
            UCHAR aad[6] = { 'p','2','0','a','a','d' };
            UCHAR pt[] = "ChaCha20Poly1305!";
            const ULONG pt_len = (ULONG)(sizeof(pt) - 1);
            UCHAR ct[17] = { 0 }, dec[17] = { 0 }, tag[16] = { 0 };
            void *hKey = NULL;

            PROBE_BEGIN("p20.win11.bcrypt.chacha_bad_keylen");
                void *bk = NULL;
                NTSTATUS st = pGenSym(alg, &bk, NULL, 0, key, 16, 0);
                if (bk) pDestKey(bk);
                _ret = (uint32_t)st;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.bcrypt.chacha_encrypt");
                NTSTATUS st = pGenSym(alg, &hKey, NULL, 0, key, sizeof(key), 0);
                ULONG cb = 0;
                if (st == 0) {
                    P20_BCRYPT_AUTH_INFO ai;
                    memset(&ai, 0, sizeof(ai));
                    ai.cbSize = sizeof(ai);
                    ai.dwInfoVersion = 1;
                    ai.pbNonce = nonce; ai.cbNonce = sizeof(nonce);
                    ai.pbAuthData = aad; ai.cbAuthData = sizeof(aad);
                    ai.pbTag = tag; ai.cbTag = sizeof(tag);
                    st = pEnc(hKey, pt, pt_len, &ai, NULL, 0, ct, pt_len, &cb, 0);
                }
                int diff = (memcmp(ct, pt, pt_len) != 0) ? 1 : 0;
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "cb=%lu diff=%d", (unsigned long)cb, diff);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.bcrypt.chacha_decrypt");
                ULONG cb = 0;
                P20_BCRYPT_AUTH_INFO ai;
                memset(&ai, 0, sizeof(ai));
                ai.cbSize = sizeof(ai);
                ai.dwInfoVersion = 1;
                ai.pbNonce = nonce; ai.cbNonce = sizeof(nonce);
                ai.pbAuthData = aad; ai.cbAuthData = sizeof(aad);
                ai.pbTag = tag; ai.cbTag = sizeof(tag);
                NTSTATUS st = hKey ? pDec(hKey, ct, pt_len, &ai, NULL, 0, dec, pt_len, &cb, 0) : (NTSTATUS)0xC0000008u;
                int eq = (st == 0 && cb == pt_len && memcmp(dec, pt, pt_len) == 0) ? 1 : 0;
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "eq=%d", eq);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.bcrypt.chacha_tamper_tag");
                UCHAR bad_tag[16];
                memcpy(bad_tag, tag, 16);
                bad_tag[0] ^= 0x01u;
                ULONG cb = 0;
                P20_BCRYPT_AUTH_INFO ai;
                memset(&ai, 0, sizeof(ai));
                ai.cbSize = sizeof(ai);
                ai.dwInfoVersion = 1;
                ai.pbNonce = nonce; ai.cbNonce = sizeof(nonce);
                ai.pbAuthData = aad; ai.cbAuthData = sizeof(aad);
                ai.pbTag = bad_tag; ai.cbTag = sizeof(bad_tag);
                _ret = (uint32_t)(hKey ? pDec(hKey, ct, pt_len, &ai, NULL, 0, dec, pt_len, &cb, 0) : (NTSTATUS)0xC0000008u);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.bcrypt.chacha_tamper_aad");
                UCHAR bad_aad[6];
                memcpy(bad_aad, aad, 6);
                bad_aad[0] ^= 0x01u;
                ULONG cb = 0;
                P20_BCRYPT_AUTH_INFO ai;
                memset(&ai, 0, sizeof(ai));
                ai.cbSize = sizeof(ai);
                ai.dwInfoVersion = 1;
                ai.pbNonce = nonce; ai.cbNonce = sizeof(nonce);
                ai.pbAuthData = bad_aad; ai.cbAuthData = sizeof(bad_aad);
                ai.pbTag = tag; ai.cbTag = sizeof(tag);
                _ret = (uint32_t)(hKey ? pDec(hKey, ct, pt_len, &ai, NULL, 0, dec, pt_len, &cb, 0) : (NTSTATUS)0xC0000008u);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.bcrypt.chacha_bad_nonce");
                ULONG cb = 0;
                P20_BCRYPT_AUTH_INFO ai;
                memset(&ai, 0, sizeof(ai));
                ai.cbSize = sizeof(ai);
                ai.dwInfoVersion = 1;
                ai.pbNonce = nonce; ai.cbNonce = 8; /* must be 12 */
                ai.pbTag = tag; ai.cbTag = sizeof(tag);
                _ret = (uint32_t)(hKey ? pEnc(hKey, pt, pt_len, &ai, NULL, 0, ct, pt_len, &cb, 0) : (NTSTATUS)0xC0000008u);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (hKey) pDestKey(hKey);
            pClose(alg, 0);
        } else {
            p20_skip("p20.win11.bcrypt.chacha_bad_keylen", "no chacha20");
            p20_skip("p20.win11.bcrypt.chacha_encrypt", "no chacha20");
            p20_skip("p20.win11.bcrypt.chacha_decrypt", "no chacha20");
            p20_skip("p20.win11.bcrypt.chacha_tamper_tag", "no chacha20");
            p20_skip("p20.win11.bcrypt.chacha_tamper_aad", "no chacha20");
            p20_skip("p20.win11.bcrypt.chacha_bad_nonce", "no chacha20");
            if (alg) pClose(alg, 0);
        }
    }

    /* --- ECDH P-256 key agreement --- */
    if (pGenKP && pFinKP && pExp && pImpKP && pAgree && pDerive && pDestSec && pDestKey) {
        void *alg = NULL;
        if (pOpen(&alg, L"ECDH_P256", NULL, 0) == 0 && alg) {
            void *kA = NULL, *kB = NULL, *pubA_k = NULL, *pubB_k = NULL, *secA = NULL, *secB = NULL;
            UCHAR blobA[256] = { 0 }, blobB[256] = { 0 };
            ULONG szA = 0, szB = 0;

            PROBE_BEGIN("p20.win11.bcrypt.ecdh_p256_keygen");
                NTSTATUS st = pGenKP(alg, &kA, 256, 0);
                if (st == 0) st = pFinKP(kA, 0);
                if (st == 0) st = pGenKP(alg, &kB, 256, 0);
                if (st == 0) st = pFinKP(kB, 0);
                _ret = (uint32_t)st;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.bcrypt.ecdh_p256_agree");
                NTSTATUS st = (kA && kB) ? 0 : (NTSTATUS)0xC0000008u;
                if (st == 0) st = pExp(kA, NULL, L"ECCPUBLICBLOB", blobA, sizeof(blobA), &szA, 0);
                if (st == 0) st = pExp(kB, NULL, L"ECCPUBLICBLOB", blobB, sizeof(blobB), &szB, 0);
                if (st == 0) st = pImpKP(alg, NULL, L"ECCPUBLICBLOB", &pubA_k, blobA, szA, 0);
                if (st == 0) st = pImpKP(alg, NULL, L"ECCPUBLICBLOB", &pubB_k, blobB, szB, 0);
                if (st == 0) st = pAgree(kA, pubB_k, &secA, 0);
                if (st == 0) st = pAgree(kB, pubA_k, &secB, 0);
                UCHAR dA[32] = { 0 }, dB[32] = { 0 };
                ULONG nA = 0, nB = 0;
                if (st == 0) st = pDerive(secA, L"TRUNCATE", NULL, dA, sizeof(dA), &nA, 0);
                if (st == 0) st = pDerive(secB, L"TRUNCATE", NULL, dB, sizeof(dB), &nB, 0);
                int match = (st == 0 && nA == 32 && nB == 32 && memcmp(dA, dB, 32) == 0) ? 1 : 0;
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "sz=%lu match=%d", (unsigned long)szA, match);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (secA) pDestSec(secA);
            if (secB) pDestSec(secB);
            if (pubA_k) pDestKey(pubA_k);
            if (pubB_k) pDestKey(pubB_k);
            if (kA) pDestKey(kA);
            if (kB) pDestKey(kB);
            pClose(alg, 0);
        } else {
            p20_skip("p20.win11.bcrypt.ecdh_p256_keygen", "no ECDH_P256");
            p20_skip("p20.win11.bcrypt.ecdh_p256_agree", "no ECDH_P256");
        }

        /* --- X25519 via generic ECDH + ECCCurveName=curve25519 --- */
        void *alg25 = NULL;
        if (pSetProp && pOpen(&alg25, L"ECDH", NULL, 0) == 0 && alg25) {
            PROBE_BEGIN("p20.win11.bcrypt.x25519_bad_curve");
                WCHAR bad[] = L"bogusCurveP20";
                _ret = (uint32_t)pSetProp(alg25, L"ECCCurveName", (UCHAR *)bad, (ULONG)sizeof(bad), 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            NTSTATUS cst = 0;
            PROBE_BEGIN("p20.win11.bcrypt.x25519_set_curve");
                WCHAR c25[] = L"curve25519";
                cst = pSetProp(alg25, L"ECCCurveName", (UCHAR *)c25, (ULONG)sizeof(c25), 0);
                _ret = (uint32_t)cst;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (cst == 0) {
                void *kA = NULL, *kB = NULL, *pubA_k = NULL, *pubB_k = NULL, *secA = NULL, *secB = NULL;
                UCHAR blobA[256] = { 0 }, blobB[256] = { 0 };
                ULONG szA = 0, szB = 0;

                PROBE_BEGIN("p20.win11.bcrypt.x25519_agree");
                    NTSTATUS st = pGenKP(alg25, &kA, 0, 0);
                    if (st == 0) st = pFinKP(kA, 0);
                    if (st == 0) st = pGenKP(alg25, &kB, 0, 0);
                    if (st == 0) st = pFinKP(kB, 0);
                    if (st == 0) st = pExp(kA, NULL, L"ECCPUBLICBLOB", blobA, sizeof(blobA), &szA, 0);
                    if (st == 0) st = pExp(kB, NULL, L"ECCPUBLICBLOB", blobB, sizeof(blobB), &szB, 0);
                    if (st == 0) st = pImpKP(alg25, NULL, L"ECCPUBLICBLOB", &pubA_k, blobA, szA, 0);
                    if (st == 0) st = pImpKP(alg25, NULL, L"ECCPUBLICBLOB", &pubB_k, blobB, szB, 0);
                    if (st == 0) st = pAgree(kA, pubB_k, &secA, 0);
                    if (st == 0) st = pAgree(kB, pubA_k, &secB, 0);
                    UCHAR dA[32] = { 0 }, dB[32] = { 0 };
                    ULONG nA = 0, nB = 0;
                    if (st == 0) st = pDerive(secA, L"TRUNCATE", NULL, dA, sizeof(dA), &nA, 0);
                    if (st == 0) st = pDerive(secB, L"TRUNCATE", NULL, dB, sizeof(dB), &nB, 0);
                    int match = (st == 0 && nA == 32 && nB == 32 && memcmp(dA, dB, 32) == 0) ? 1 : 0;
                    _ret = (uint32_t)st;
                    snprintf(_extra, sizeof(_extra), "match=%d", match);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                if (secA) pDestSec(secA);
                if (secB) pDestSec(secB);
                if (pubA_k) pDestKey(pubA_k);
                if (pubB_k) pDestKey(pubB_k);
                if (kA) pDestKey(kA);
                if (kB) pDestKey(kB);
            } else {
                p20_skip("p20.win11.bcrypt.x25519_agree", "no curve25519");
            }
            pClose(alg25, 0);
        } else {
            p20_skip("p20.win11.bcrypt.x25519_bad_curve", "no ECDH");
            p20_skip("p20.win11.bcrypt.x25519_set_curve", "no ECDH");
            p20_skip("p20.win11.bcrypt.x25519_agree", "no ECDH");
        }
    }

    /* --- SHA3-256 (Win11 26100) --- */
    {
        static const UCHAR k_sha3_abc[32] = {
            0x3a,0x98,0x5d,0xa7,0x4f,0xe2,0x25,0xb2,0x04,0x5c,0x17,0x2d,0x6b,0xd3,0x90,0xbd,
            0x85,0x5f,0x08,0x6e,0x3e,0x9d,0x52,0x5b,0x46,0xbf,0xe2,0x45,0x11,0x43,0x15,0x32
        };
        void *s3 = NULL;
        NTSTATUS s3st = 0;
        PROBE_BEGIN("p20.win11.bcrypt.sha3_256_open");
            s3st = pOpen(&s3, L"SHA3-256", NULL, 0);
            _ret = (uint32_t)s3st;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (s3st == 0 && s3 && pHash) {
            PROBE_BEGIN("p20.win11.bcrypt.sha3_256_abc");
                UCHAR in[3] = { 'a','b','c' };
                UCHAR out[32] = { 0 };
                NTSTATUS st = pHash(s3, NULL, 0, in, 3, out, sizeof(out));
                int eq = (st == 0 && memcmp(out, k_sha3_abc, 32) == 0) ? 1 : 0;
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "eq=%d", eq);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p20_skip("p20.win11.bcrypt.sha3_256_abc", "no SHA3-256");
        }
        if (s3) pClose(s3, 0);
    }
}

static void probe_p20_win11_runtime(void)
{
    /* --- NtContinueEx --- */
    fn_p20_NtContinueEx pContEx = (fn_p20_NtContinueEx)gpa("ntdll.dll", "NtContinueEx");
    fn_p20_RtlCaptureContext pCap = (fn_p20_RtlCaptureContext)gpa("ntdll.dll", "RtlCaptureContext");
    if (pContEx && pCap) {
        PROBE_BEGIN("p20.win11.ntcontinueex.null_ctx");
            _ret = (uint32_t)pContEx(NULL, NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.win11.ntcontinueex.bad_type");
            CONTEXT ctx;
            memset(&ctx, 0, sizeof(ctx));
            P20_KCONTINUE_ARG ka = { 99u, 0u, { 0, 0 } };
            _ret = (uint32_t)pContEx(&ctx, &ka);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.win11.ntcontinueex.bad_flags");
            CONTEXT ctx;
            memset(&ctx, 0, sizeof(ctx));
            P20_KCONTINUE_ARG ka = { 0u, 0x8000u, { 0, 0 } };
            _ret = (uint32_t)pContEx(&ctx, &ka);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

#ifdef _WIN64
        PROBE_BEGIN("p20.win11.ntcontinueex.roundtrip_karg");
            P20_KCONTINUE_ARG ka = { 0u /* KCONTINUE_UNWIND */, 0u, { 0, 0 } };
            _ret = (uint32_t)p20_ntcontinue_ex_roundtrip(pCap, pContEx, &ka);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.win11.ntcontinueex.roundtrip_bool0");
            _ret = (uint32_t)p20_ntcontinue_ex_roundtrip(pCap, pContEx, (PVOID)0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
#else
        p20_skip("p20.win11.ntcontinueex.roundtrip_karg", "x86");
        p20_skip("p20.win11.ntcontinueex.roundtrip_bool0", "x86");
#endif
    } else {
        p20_skip("p20.win11.ntcontinueex.null_ctx", "no NtContinueEx");
        p20_skip("p20.win11.ntcontinueex.bad_type", "no NtContinueEx");
        p20_skip("p20.win11.ntcontinueex.bad_flags", "no NtContinueEx");
        p20_skip("p20.win11.ntcontinueex.roundtrip_karg", "no NtContinueEx");
        p20_skip("p20.win11.ntcontinueex.roundtrip_bool0", "no NtContinueEx");
    }

    /* --- RtlAddGrowableFunctionTable / RtlGrowFunctionTable / RtlDeleteGrowableFunctionTable --- */
#ifdef _WIN64
    {
        typedef struct { DWORD BeginAddress; DWORD EndAddress; DWORD UnwindData; } P20_RF;
        typedef NTSTATUS (NTAPI *fn_AddGrow)(PVOID *, P20_RF *, DWORD, DWORD, ULONG_PTR, ULONG_PTR);
        typedef void     (NTAPI *fn_Grow)(PVOID, DWORD);
        typedef void     (NTAPI *fn_DelGrow)(PVOID);
        typedef P20_RF * (NTAPI *fn_LookupFE)(DWORD64, DWORD64 *, PVOID);

        fn_AddGrow pAdd = (fn_AddGrow)gpa("ntdll.dll", "RtlAddGrowableFunctionTable");
        fn_Grow pGrow = (fn_Grow)gpa("ntdll.dll", "RtlGrowFunctionTable");
        fn_DelGrow pDel = (fn_DelGrow)gpa("ntdll.dll", "RtlDeleteGrowableFunctionTable");
        fn_LookupFE pLFE = (fn_LookupFE)gpa("ntdll.dll", "RtlLookupFunctionEntry");

        if (pAdd && pGrow && pDel && pLFE) {
            BYTE *region = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            P20_RF rfs[4];
            memset(rfs, 0, sizeof(rfs));
            rfs[0].BeginAddress = 0x100; rfs[0].EndAddress = 0x200; rfs[0].UnwindData = 0x800;
            rfs[1].BeginAddress = 0x300; rfs[1].EndAddress = 0x400; rfs[1].UnwindData = 0x820;
            ULONG_PTR base = (ULONG_PTR)region;

            PROBE_BEGIN("p20.win11.growft.bad_counts");
                PVOID dt = NULL;
                _ret = (uint32_t)pAdd(&dt, rfs, 5, 4, base, base + 0x10000);
                if (dt) pDel(dt);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.growft.bad_range");
                PVOID dt = NULL;
                _ret = (uint32_t)pAdd(&dt, rfs, 1, 4, base + 0x1000, base);
                if (dt) pDel(dt);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PVOID dyn = NULL;
            NTSTATUS ast = 0;
            PROBE_BEGIN("p20.win11.growft.add_valid");
                ast = region ? pAdd(&dyn, rfs, 1, 4, base, base + 0x10000) : (NTSTATUS)0xC0000017u;
                _ret = (uint32_t)ast;
                snprintf(_extra, sizeof(_extra), "got=%d", dyn != NULL);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.growft.lookup_entry0");
                DWORD64 ib = 0;
                P20_RF *f = (ast == 0 && dyn) ? pLFE((DWORD64)(base + 0x120), &ib, NULL) : NULL;
                _ret = (f && f->BeginAddress == 0x100 && ib == (DWORD64)base) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.growft.lookup_entry1_before_grow");
                DWORD64 ib = 0;
                P20_RF *f = (ast == 0 && dyn) ? pLFE((DWORD64)(base + 0x320), &ib, NULL) : NULL;
                _ret = (f == NULL) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.growft.grow_and_lookup_entry1");
                if (ast == 0 && dyn) pGrow(dyn, 2);
                DWORD64 ib = 0;
                P20_RF *f = (ast == 0 && dyn) ? pLFE((DWORD64)(base + 0x320), &ib, NULL) : NULL;
                _ret = (f && f->BeginAddress == 0x300 && ib == (DWORD64)base) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.growft.delete_and_lookup");
                if (ast == 0 && dyn) { pDel(dyn); dyn = NULL; }
                DWORD64 ib1 = 0, ib2 = 0;
                P20_RF *f1 = region ? pLFE((DWORD64)(base + 0x120), &ib1, NULL) : NULL;
                P20_RF *f2 = region ? pLFE((DWORD64)(base + 0x320), &ib2, NULL) : NULL;
                _ret = (f1 == NULL && f2 == NULL) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (dyn) pDel(dyn);
            if (region) VirtualFree(region, 0, MEM_RELEASE);
        } else {
            p20_skip("p20.win11.growft.bad_counts", "no growft");
            p20_skip("p20.win11.growft.bad_range", "no growft");
            p20_skip("p20.win11.growft.add_valid", "no growft");
            p20_skip("p20.win11.growft.lookup_entry0", "no growft");
            p20_skip("p20.win11.growft.lookup_entry1_before_grow", "no growft");
            p20_skip("p20.win11.growft.grow_and_lookup_entry1", "no growft");
            p20_skip("p20.win11.growft.delete_and_lookup", "no growft");
        }
    }
#else
    p20_skip("p20.win11.growft.bad_counts", "x86");
    p20_skip("p20.win11.growft.bad_range", "x86");
    p20_skip("p20.win11.growft.add_valid", "x86");
    p20_skip("p20.win11.growft.lookup_entry0", "x86");
    p20_skip("p20.win11.growft.lookup_entry1_before_grow", "x86");
    p20_skip("p20.win11.growft.grow_and_lookup_entry1", "x86");
    p20_skip("p20.win11.growft.delete_and_lookup", "x86");
#endif

    /* --- SetUnhandledExceptionFilter chaining --- */
    {
        LPTOP_LEVEL_EXCEPTION_FILTER orig = SetUnhandledExceptionFilter(p20_dummy_uef1);

        PROBE_BEGIN("p20.win11.uef.chain_1_to_2");
            LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(p20_dummy_uef2);
            _ret = (prev == p20_dummy_uef1) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.win11.uef.chain_2_to_null");
            LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(NULL);
            _ret = (prev == p20_dummy_uef2) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p20.win11.uef.restore_from_null");
            LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(orig);
            _ret = (prev == NULL) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* --- SetThreadInformation / GetThreadInformation & GetProcessInformation --- */
    {
        typedef BOOL (WINAPI *fn_GetThreadInformation)(HANDLE, int, void *, DWORD);
        typedef BOOL (WINAPI *fn_SetThreadInformation)(HANDLE, int, void *, DWORD);
        typedef BOOL (WINAPI *fn_GetProcessInformation)(HANDLE, int, void *, DWORD);

        fn_GetThreadInformation pGTI = (fn_GetThreadInformation)gpa("kernel32.dll", "GetThreadInformation");
        fn_SetThreadInformation pSTI = (fn_SetThreadInformation)gpa("kernel32.dll", "SetThreadInformation");
        fn_GetProcessInformation pGPI = (fn_GetProcessInformation)gpa("kernel32.dll", "GetProcessInformation");

        if (pGTI && pSTI) {
            ULONG orig_mp = 5;
            PROBE_BEGIN("p20.win11.tinfo.mem_prio_get");
                ULONG mp = 0;
                BOOL ok = pGTI(GetCurrentThread(), 0 /* ThreadMemoryPriority */, &mp, sizeof(mp));
                if (ok) orig_mp = mp;
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "valid=%d", (mp >= 1 && mp <= 5));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.tinfo.mem_prio_roundtrip");
                ULONG setv = 4, gotv = 0;
                BOOL ok1 = pSTI(GetCurrentThread(), 0, &setv, sizeof(setv));
                BOOL ok2 = ok1 ? pGTI(GetCurrentThread(), 0, &gotv, sizeof(gotv)) : FALSE;
                pSTI(GetCurrentThread(), 0, &orig_mp, sizeof(orig_mp));
                _ret = (ok1 && ok2 && gotv == 4) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.tinfo.mem_prio_bad_val");
                ULONG bad = 99;
                _ret = pSTI(GetCurrentThread(), 0, &bad, sizeof(bad)) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p20.win11.tinfo.mem_prio_bad_sz");
                BYTE b = 0;
                _ret = pGTI(GetCurrentThread(), 0, &b, 1) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p20.win11.tinfo.power_throttling_set");
                P20_POWER_THROTTLING_STATE pts = { 1, 1, 1 };
                P20_POWER_THROTTLING_STATE clr = { 1, 1, 0 };
                BOOL ok1 = pSTI(GetCurrentThread(), 3 /* ThreadPowerThrottling */, &pts, sizeof(pts));
                BOOL ok2 = pSTI(GetCurrentThread(), 3, &clr, sizeof(clr));
                _ret = (ok1 && ok2) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.tinfo.power_throttling_bad_ver");
                P20_POWER_THROTTLING_STATE pts = { 99, 1, 1 };
                _ret = pSTI(GetCurrentThread(), 3, &pts, sizeof(pts)) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p20.win11.tinfo.dyn_code_get");
                DWORD pol = 99;
                BOOL ok = pGTI(GetCurrentThread(), 2 /* ThreadDynamicCodePolicy */, &pol, sizeof(pol));
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "pol=%lu", (unsigned long)pol);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.tinfo.bad_class");
                ULONG v = 0;
                _ret = pGTI(GetCurrentThread(), 99, &v, sizeof(v)) ? 1u : 0u;
            PROBE_END();
        } else {
            p20_skip("p20.win11.tinfo.mem_prio_get", "no Get/SetThreadInformation");
        }

        if (pGPI) {
            PROBE_BEGIN("p20.win11.pinfo.mem_prio");
                ULONG mp = 0;
                BOOL ok = pGPI(GetCurrentProcess(), 0 /* ProcessMemoryPriority */, &mp, sizeof(mp));
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "valid=%d", (mp >= 1 && mp <= 5));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.pinfo.app_mem_info");
                P20_APP_MEMORY_INFO ami;
                memset(&ami, 0, sizeof(ami));
                BOOL ok = pGPI(GetCurrentProcess(), 2 /* ProcessAppMemoryInfo */, &ami, sizeof(ami));
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "commit_gt0=%d", ami.TotalCommitUsage > 0);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.pinfo.app_mem_small");
                BYTE b[4] = { 0 };
                _ret = pGPI(GetCurrentProcess(), 2, b, sizeof(b)) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p20.win11.pinfo.power_throttling");
                P20_POWER_THROTTLING_STATE pts;
                memset(&pts, 0, sizeof(pts));
                pts.Version = 1;
                BOOL ok = pGPI(GetCurrentProcess(), 4 /* ProcessPowerThrottling */, &pts, sizeof(pts));
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.pinfo.bad_class");
                ULONG v = 0;
                _ret = pGPI(GetCurrentProcess(), 99, &v, sizeof(v)) ? 1u : 0u;
            PROBE_END();
        } else {
            p20_skip("p20.win11.pinfo.mem_prio", "no GetProcessInformation");
        }
    }

    /* --- NtQueryDirectoryFileEx --- */
    {
        typedef NTSTATUS (NTAPI *fn_NtQueryDirectoryFileEx)(HANDLE, HANDLE, PVOID, PVOID, TT_IO_STATUS_BLOCK *,
                                                            PVOID, ULONG, ULONG, ULONG, TT_UNICODE_STRING *);
        fn_NtQueryDirectoryFileEx pQDFEx = (fn_NtQueryDirectoryFileEx)gpa("ntdll.dll", "NtQueryDirectoryFileEx");

        if (pQDFEx) {
            WCHAR dirp[MAX_PATH], fa[MAX_PATH], fb[MAX_PATH];
            swprintf(dirp, P20_N(dirp), L"%ls\\tt_p20_dir_%lu", g_tmp_dir, (unsigned long)GetCurrentProcessId());
            swprintf(fa, P20_N(fa), L"%ls\\a.txt", dirp);
            swprintf(fb, P20_N(fb), L"%ls\\b.txt", dirp);
            CreateDirectoryW(dirp, NULL);
            {
                HANDLE h = CreateFileW(fa, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, "A", 1, &w, NULL); CloseHandle(h); }
                h = CreateFileW(fb, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, "BB", 2, &w, NULL); CloseHandle(h); }
            }

            HANDLE hDir = CreateFileW(dirp, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (hDir != INVALID_HANDLE_VALUE) {
                PROBE_BEGIN("p20.win11.qdir_ex.id_both_single_walk");
                    BYTE buf[1024];
                    TT_IO_STATUS_BLOCK iosb;
                    int cnt = 0, saw_a = 0, saw_b = 0;
                    NTSTATUS last_st = 0;
                    for (int step = 0; step < 16; step++) {
                        memset(&iosb, 0, sizeof(iosb));
                        memset(buf, 0, sizeof(buf));
                        ULONG fl = (step == 0) ? 0x03u /* SL_RESTART_SCAN | SL_RETURN_SINGLE_ENTRY */ : 0x02u;
                        NTSTATUS st = pQDFEx(hDir, NULL, NULL, NULL, &iosb, buf, sizeof(buf),
                                             37 /* FileIdBothDirectoryInformation */, fl, NULL);
                        if (st != 0) { last_st = st; break; }
                        /* FileNameLength is at offset 60, FileName at offset 104 in FILE_ID_BOTH_DIR_INFORMATION */
                        ULONG fn_len = 0;
                        memcpy(&fn_len, buf + 60, 4);
                        const WCHAR *fn = (const WCHAR *)(buf + 104);
                        if (fn_len == 10 && _wcsnicmp(fn, L"a.txt", 5) == 0) saw_a = 1;
                        if (fn_len == 10 && _wcsnicmp(fn, L"b.txt", 5) == 0) saw_b = 1;
                        cnt++;
                    }
                    _ret = (uint32_t)last_st;
                    snprintf(_extra, sizeof(_extra), "cnt=%d a=%d b=%d", cnt, saw_a, saw_b);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.win11.qdir_ex.full_dir_masked");
                    BYTE buf[1024];
                    TT_IO_STATUS_BLOCK iosb;
                    WCHAR mask_s[] = L"a.txt";
                    TT_UNICODE_STRING mask = { 10, 12, mask_s };
                    memset(&iosb, 0, sizeof(iosb));
                    memset(buf, 0, sizeof(buf));
                    NTSTATUS st1 = pQDFEx(hDir, NULL, NULL, NULL, &iosb, buf, sizeof(buf),
                                          2 /* FileFullDirectoryInformation */, 0x03u, &mask);
                    /* FileNameLength at offset 60, FileName at offset 68 in FILE_FULL_DIR_INFORMATION */
                    ULONG fn_len = 0;
                    memcpy(&fn_len, buf + 60, 4);
                    int is_a = (st1 == 0 && fn_len == 10 && _wcsnicmp((const WCHAR *)(buf + 68), L"a.txt", 5) == 0) ? 1 : 0;
                    memset(&iosb, 0, sizeof(iosb));
                    NTSTATUS st2 = pQDFEx(hDir, NULL, NULL, NULL, &iosb, buf, sizeof(buf), 2, 0x02u, NULL);
                    _ret = (uint32_t)st1;
                    snprintf(_extra, sizeof(_extra), "is_a=%d end=0x%lx", is_a, (unsigned long)(uint32_t)st2);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.win11.qdir_ex.bad_flags");
                    BYTE buf[256];
                    TT_IO_STATUS_BLOCK iosb;
                    memset(&iosb, 0, sizeof(iosb));
                    _ret = (uint32_t)pQDFEx(hDir, NULL, NULL, NULL, &iosb, buf, sizeof(buf), 2, 0x80000000u, NULL);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.win11.qdir_ex.bad_handle");
                    BYTE buf[256];
                    TT_IO_STATUS_BLOCK iosb;
                    memset(&iosb, 0, sizeof(iosb));
                    _ret = (uint32_t)pQDFEx(g_bogus_h, NULL, NULL, NULL, &iosb, buf, sizeof(buf), 2, 0x02u, NULL);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                CloseHandle(hDir);
            } else {
                p20_skip("p20.win11.qdir_ex.id_both_single_walk", "dir open failed");
                p20_skip("p20.win11.qdir_ex.full_dir_masked", "dir open failed");
                p20_skip("p20.win11.qdir_ex.bad_flags", "dir open failed");
                p20_skip("p20.win11.qdir_ex.bad_handle", "dir open failed");
            }
            DeleteFileW(fa);
            DeleteFileW(fb);
            RemoveDirectoryW(dirp);
        } else {
            p20_skip("p20.win11.qdir_ex.id_both_single_walk", "no NtQueryDirectoryFileEx");
            p20_skip("p20.win11.qdir_ex.full_dir_masked", "no NtQueryDirectoryFileEx");
            p20_skip("p20.win11.qdir_ex.bad_flags", "no NtQueryDirectoryFileEx");
            p20_skip("p20.win11.qdir_ex.bad_handle", "no NtQueryDirectoryFileEx");
        }
    }

    /* --- NtMapViewOfSectionEx & VirtualAlloc2 + MEM_EXTENDED_PARAMETER --- */
    {
        typedef NTSTATUS (NTAPI *fn_NtMapViewOfSectionEx)(HANDLE, HANDLE, PVOID *, PLARGE_INTEGER, PSIZE_T,
                                                          ULONG, ULONG, P20_MEM_EXT_PARAM *, ULONG);
        typedef NTSTATUS (NTAPI *fn_NtUnmapViewOfSection)(HANDLE, PVOID);
        typedef PVOID    (WINAPI *fn_VirtualAlloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, P20_MEM_EXT_PARAM *, ULONG);

        fn_NtMapViewOfSectionEx pMapEx = (fn_NtMapViewOfSectionEx)gpa("ntdll.dll", "NtMapViewOfSectionEx");
        fn_NtUnmapViewOfSection pUnmap = (fn_NtUnmapViewOfSection)gpa("ntdll.dll", "NtUnmapViewOfSection");
        fn_VirtualAlloc2 pVA2 = (fn_VirtualAlloc2)gpa("kernelbase.dll", "VirtualAlloc2");

        if (pMapEx && pUnmap) {
            HANDLE hSec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL);
            if (hSec) {
                PROBE_BEGIN("p20.win11.mapex.range_valid");
                    P20_MEM_ADDR_REQ req = { (PVOID)(uintptr_t)0x10000000u, (PVOID)(uintptr_t)0x7FFEFFFFu, 0 };
                    P20_MEM_EXT_PARAM ep;
                    memset(&ep, 0, sizeof(ep));
                    ep.TypeAndReserved = 1; /* MemExtendedParameterAddressRequirements */
                    ep.u.Pointer = &req;
                    PVOID base = NULL;
                    SIZE_T vsz = 65536;
                    NTSTATUS st = pMapEx(hSec, GetCurrentProcess(), &base, NULL, &vsz, 0, PAGE_READWRITE, &ep, 1);
                    int in_rng = (st == 0 && (uintptr_t)base >= 0x10000000u && (uintptr_t)base <= 0x7FFEFFFFu) ? 1 : 0;
                    int rw = 0;
                    if (st == 0 && base) {
                        volatile unsigned char *p = (volatile unsigned char *)base;
                        p[0] = 0x5Au;
                        rw = (p[0] == 0x5Au) ? 1 : 0;
                        pUnmap(GetCurrentProcess(), base);
                    }
                    _ret = (uint32_t)st;
                    snprintf(_extra, sizeof(_extra), "in_rng=%d rw=%d", in_rng, rw);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.win11.mapex.reject_nonzero_align");
                    P20_MEM_ADDR_REQ req = { NULL, NULL, 0x200000u };
                    P20_MEM_EXT_PARAM ep;
                    memset(&ep, 0, sizeof(ep));
                    ep.TypeAndReserved = 1;
                    ep.u.Pointer = &req;
                    PVOID base = NULL;
                    SIZE_T vsz = 65536;
                    NTSTATUS st = pMapEx(hSec, GetCurrentProcess(), &base, NULL, &vsz, 0, PAGE_READWRITE, &ep, 1);
                    if (st == 0 && base) pUnmap(GetCurrentProcess(), base);
                    _ret = (uint32_t)st;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.win11.mapex.bad_range");
                    P20_MEM_ADDR_REQ req = { (PVOID)(uintptr_t)0x40000000u, (PVOID)(uintptr_t)0x20000000u, 0 };
                    P20_MEM_EXT_PARAM ep;
                    memset(&ep, 0, sizeof(ep));
                    ep.TypeAndReserved = 1;
                    ep.u.Pointer = &req;
                    PVOID base = NULL;
                    SIZE_T vsz = 65536;
                    NTSTATUS st = pMapEx(hSec, GetCurrentProcess(), &base, NULL, &vsz, 0, PAGE_READWRITE, &ep, 1);
                    if (st == 0 && base) pUnmap(GetCurrentProcess(), base);
                    _ret = (uint32_t)st;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.win11.mapex.invalid_param_type");
                    P20_MEM_EXT_PARAM ep;
                    memset(&ep, 0, sizeof(ep));
                    ep.TypeAndReserved = 0; /* MemExtendedParameterInvalidType */
                    PVOID base = NULL;
                    SIZE_T vsz = 65536;
                    NTSTATUS st = pMapEx(hSec, GetCurrentProcess(), &base, NULL, &vsz, 0, PAGE_READWRITE, &ep, 1);
                    if (st == 0 && base) pUnmap(GetCurrentProcess(), base);
                    _ret = (uint32_t)st;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.win11.mapex.nonzero_reserved");
                    P20_MEM_ADDR_REQ req = { NULL, NULL, 0 };
                    P20_MEM_EXT_PARAM ep;
                    memset(&ep, 0, sizeof(ep));
                    ep.TypeAndReserved = 1ULL | (1ULL << 16);
                    ep.u.Pointer = &req;
                    PVOID base = NULL;
                    SIZE_T vsz = 65536;
                    NTSTATUS st = pMapEx(hSec, GetCurrentProcess(), &base, NULL, &vsz, 0, PAGE_READWRITE, &ep, 1);
                    if (st == 0 && base) pUnmap(GetCurrentProcess(), base);
                    _ret = (uint32_t)st;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                CloseHandle(hSec);
            }
        } else {
            p20_skip("p20.win11.mapex.range_valid", "no NtMapViewOfSectionEx");
            p20_skip("p20.win11.mapex.reject_nonzero_align", "no NtMapViewOfSectionEx");
            p20_skip("p20.win11.mapex.bad_range", "no NtMapViewOfSectionEx");
            p20_skip("p20.win11.mapex.invalid_param_type", "no NtMapViewOfSectionEx");
            p20_skip("p20.win11.mapex.nonzero_reserved", "no NtMapViewOfSectionEx");
        }

        if (pVA2) {
            PROBE_BEGIN("p20.win11.valloc2.aligned_2mb");
                P20_MEM_ADDR_REQ req = { NULL, NULL, 0x200000u };
                P20_MEM_EXT_PARAM ep;
                memset(&ep, 0, sizeof(ep));
                ep.TypeAndReserved = 1;
                ep.u.Pointer = &req;
                PVOID p = pVA2(GetCurrentProcess(), NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &ep, 1);
                int aligned = (p && (((uintptr_t)p & 0x1FFFFFu) == 0)) ? 1 : 0;
                if (p) VirtualFree(p, 0, MEM_RELEASE);
                _ret = p ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "aligned=%d", aligned);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.valloc2.bad_align_nonpow2");
                P20_MEM_ADDR_REQ req = { NULL, NULL, 0x30000u };
                P20_MEM_EXT_PARAM ep;
                memset(&ep, 0, sizeof(ep));
                ep.TypeAndReserved = 1;
                ep.u.Pointer = &req;
                PVOID p = pVA2(GetCurrentProcess(), NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &ep, 1);
                if (p) VirtualFree(p, 0, MEM_RELEASE);
                _ret = p ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p20.win11.valloc2.bad_align_small");
                P20_MEM_ADDR_REQ req = { NULL, NULL, 0x1000u };
                P20_MEM_EXT_PARAM ep;
                memset(&ep, 0, sizeof(ep));
                ep.TypeAndReserved = 1;
                ep.u.Pointer = &req;
                PVOID p = pVA2(GetCurrentProcess(), NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &ep, 1);
                if (p) VirtualFree(p, 0, MEM_RELEASE);
                _ret = p ? 1u : 0u;
            PROBE_END();
        } else {
            p20_skip("p20.win11.valloc2.aligned_2mb", "no VirtualAlloc2");
            p20_skip("p20.win11.valloc2.bad_align_nonpow2", "no VirtualAlloc2");
            p20_skip("p20.win11.valloc2.bad_align_small", "no VirtualAlloc2");
        }
    }

    /* --- GetSystemCpuSetInformation --- */
    {
        typedef BOOL (WINAPI *fn_GetSystemCpuSetInformation)(void *, ULONG, ULONG *, HANDLE, ULONG);
        fn_GetSystemCpuSetInformation pCpuSets = (fn_GetSystemCpuSetInformation)gpa("kernel32.dll", "GetSystemCpuSetInformation");
        if (pCpuSets) {
            ULONG req = 0;
            PROBE_BEGIN("p20.win11.cpuset.size_query");
                BOOL ok = pCpuSets(NULL, 0, &req, GetCurrentProcess(), 0);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "req_gt0=%d", req > 0);
            PROBE_END();

            PROBE_BEGIN("p20.win11.cpuset.small_buf");
                BYTE sm[4] = { 0 };
                ULONG r2 = 0;
                _ret = pCpuSets(sm, sizeof(sm), &r2, GetCurrentProcess(), 0) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p20.win11.cpuset.valid_walk");
                BYTE *buf = (req > 0) ? (BYTE *)calloc(1, req) : NULL;
                ULONG got = 0;
                BOOL ok = buf ? pCpuSets(buf, req, &got, GetCurrentProcess(), 0) : FALSE;
                int entries = 0, id0_nz = 0, type0 = -1;
                if (ok && got >= 12) {
                    ULONG off = 0;
                    while (off + 8 <= got) {
                        DWORD esz = 0, etype = 0;
                        memcpy(&esz, buf + off, 4);
                        memcpy(&etype, buf + off + 4, 4);
                        if (esz < 8 || off + esz > got) break;
                        if (entries == 0 && esz >= 12) {
                            DWORD id0 = 0;
                            memcpy(&id0, buf + off + 8, 4);
                            id0_nz = (id0 != 0) ? 1 : 0;
                            type0 = (int)etype;
                        }
                        entries++;
                        off += esz;
                    }
                }
                free(buf);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "ge1=%d type0=%d id0_nz=%d", entries >= 1, type0, id0_nz);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p20.win11.cpuset.bad_flags");
                BYTE *buf = (req > 0) ? (BYTE *)calloc(1, req) : NULL;
                ULONG got = 0;
                BOOL ok = buf ? pCpuSets(buf, req, &got, GetCurrentProcess(), 1) : FALSE;
                free(buf);
                _ret = ok ? 1u : 0u;
            PROBE_END();
        } else {
            p20_skip("p20.win11.cpuset.size_query", "no GetSystemCpuSetInformation");
        }
    }

    /* --- PROC_THREAD_ATTRIBUTE_HANDLE_LIST --- */
    {
        typedef BOOL (WINAPI *fn_InitAttrList)(void *, DWORD, DWORD, SIZE_T *);
        typedef BOOL (WINAPI *fn_UpdateAttr)(void *, DWORD, DWORD_PTR, void *, SIZE_T, void *, SIZE_T *);
        typedef void (WINAPI *fn_DelAttrList)(void *);

        fn_InitAttrList pInitAL = (fn_InitAttrList)gpa("kernel32.dll", "InitializeProcThreadAttributeList");
        fn_UpdateAttr pUpdAL = (fn_UpdateAttr)gpa("kernel32.dll", "UpdateProcThreadAttribute");
        fn_DelAttrList pDelAL = (fn_DelAttrList)gpa("kernel32.dll", "DeleteProcThreadAttributeList");

        WCHAR self_path[MAX_PATH];
        DWORD spl = GetModuleFileNameW(NULL, self_path, MAX_PATH);
        if (pInitAL && pUpdAL && pDelAL && spl > 0 && spl < MAX_PATH) {
            SECURITY_ATTRIBUTES sa_inh = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE };
            HANDLE hListed   = CreateEventW(&sa_inh, TRUE, FALSE, NULL);
            HANDLE hUnlisted = CreateEventW(&sa_inh, TRUE, FALSE, NULL);
            HANDLE hNonInh   = CreateEventW(NULL,    TRUE, FALSE, NULL);

            SIZE_T al_sz = 0;
            PROBE_BEGIN("p20.win11.hlist.attr_size");
                BOOL ok = pInitAL(NULL, 1, 0, &al_sz);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "sz_gt0=%d", al_sz > 0);
            PROBE_END();

            void *al = (al_sz > 0) ? calloc(1, al_sz) : NULL;
            BOOL al_ok = (al && pInitAL(al, 1, 0, &al_sz)) ? TRUE : FALSE;

            if (al_ok && hListed && hUnlisted && hNonInh) {
                HANDLE whitelist[1] = { hListed };
                PROBE_BEGIN("p20.win11.hlist.update_valid");
                    _ret = pUpdAL(al, 0, 0x00020002u /* PROC_THREAD_ATTRIBUTE_HANDLE_LIST */,
                                  whitelist, sizeof(whitelist), NULL, NULL) ? 1u : 0u;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.win11.hlist.child_inherits_only_listed");
                    WCHAR cmd[MAX_PATH + 128];
                    swprintf(cmd, P20_N(cmd), L"\"%ls\" --p7-inh %llx %llx %llx",
                             self_path,
                             (unsigned long long)(uintptr_t)hListed,
                             (unsigned long long)(uintptr_t)hUnlisted,
                             (unsigned long long)(uintptr_t)hNonInh);
                    P20_STARTUPINFOEXW si;
                    PROCESS_INFORMATION pi;
                    memset(&si, 0, sizeof(si));
                    memset(&pi, 0, sizeof(pi));
                    si.StartupInfo.cb = sizeof(si);
                    si.lpAttributeList = al;
                    BOOL sp = CreateProcessW(NULL, cmd, NULL, NULL, TRUE,
                                             0x00080000u /* EXTENDED_STARTUPINFO_PRESENT */,
                                             NULL, NULL, &si.StartupInfo, &pi);
                    DWORD ec = 0xFFFFFFFFu;
                    if (sp) {
                        if (WaitForSingleObject(pi.hProcess, 2000) == WAIT_OBJECT_0)
                            GetExitCodeProcess(pi.hProcess, &ec);
                        else
                            TerminateProcess(pi.hProcess, 0xFFu);
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                    }
                    _ret = sp ? ec : 0xDEADu;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p20.win11.hlist.inherit_false_fails");
                    WCHAR cmd[MAX_PATH + 64];
                    swprintf(cmd, P20_N(cmd), L"\"%ls\" --p7-inh 0", self_path);
                    P20_STARTUPINFOEXW si;
                    PROCESS_INFORMATION pi;
                    memset(&si, 0, sizeof(si));
                    memset(&pi, 0, sizeof(pi));
                    si.StartupInfo.cb = sizeof(si);
                    si.lpAttributeList = al;
                    BOOL sp = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0x00080000u,
                                             NULL, NULL, &si.StartupInfo, &pi);
                    if (sp) {
                        WaitForSingleObject(pi.hProcess, 2000);
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                    }
                    _ret = sp ? 1u : 0u;
                PROBE_END();

                /* Replace attribute list with non-inheritable handle -> CreateProcessW must reject */
                pDelAL(al);
                memset(al, 0, al_sz);
                if (pInitAL(al, 1, 0, &al_sz)) {
                    HANDLE badlist[1] = { hNonInh };
                    pUpdAL(al, 0, 0x00020002u, badlist, sizeof(badlist), NULL, NULL);
                    PROBE_BEGIN("p20.win11.hlist.non_inheritable_fails");
                        WCHAR cmd[MAX_PATH + 64];
                        swprintf(cmd, P20_N(cmd), L"\"%ls\" --p7-inh 0", self_path);
                        P20_STARTUPINFOEXW si;
                        PROCESS_INFORMATION pi;
                        memset(&si, 0, sizeof(si));
                        memset(&pi, 0, sizeof(pi));
                        si.StartupInfo.cb = sizeof(si);
                        si.lpAttributeList = al;
                        BOOL sp = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0x00080000u,
                                                 NULL, NULL, &si.StartupInfo, &pi);
                        if (sp) {
                            WaitForSingleObject(pi.hProcess, 2000);
                            CloseHandle(pi.hThread);
                            CloseHandle(pi.hProcess);
                        }
                        _ret = sp ? 1u : 0u;
                    PROBE_END();
                    pDelAL(al);
                }
            } else if (al_ok) {
                pDelAL(al);
            }

            free(al);
            if (hListed) CloseHandle(hListed);
            if (hUnlisted) CloseHandle(hUnlisted);
            if (hNonInh) CloseHandle(hNonInh);
        } else {
            p20_skip("p20.win11.hlist.attr_size", "no ProcThreadAttributeList");
        }
    }
}

static void probe_pass20_all(void)
{
    probe_p20_d3d();
    probe_p20_dev();
    probe_p20_msi();
    probe_p20_win11_bcrypt();
    probe_p20_win11_runtime();
}

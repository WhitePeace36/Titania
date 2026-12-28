/* test_stubs_p1_w2_1440: Regression test for Whole-Codebase P1 Stubs Wave 2:
 *   1. d3dcompiler_link: ID3D11Linker::AddClipPlaneFromCBuffer on precompiled DXBC VS
 *      + multi-library FLG CallFunction resolution via UseLibrary
 *   2. d2d1_ink: P2020/P010 & 2/3-plane planar YCbCr CreateImageSourceFromDxgi
 *   3. d2d1_list: BoundsSink gradient mesh & GDI metafile (DrawGdiMetafile1 dst==NULL, src!=NULL)
 *   4. uiautomation: C Pattern / TextRange APIs & UiaIAccessibleFromProvider
 *   5. shell32_ui: InitNetworkAddressControl registering msctls_netaddress + NCM_* messages
 *   6. shell_ext: AssocCreateForClasses multi-class fallback across rgClasses[0..cClasses-1]
 *   7. combase_internal_ext: InternalIrot*2 / *3 round-trip through live ROT
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <stddef.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oleacc.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <windns.h>
#include <iphlpapi.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <math.h>
#include "dxbc_test_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct ID2D1Image ID2D1Image;

/* Minimal C definitions for D3DCompiler linking & reflection interfaces */
typedef struct D3D_SHADER_MACRO_ { const char *Name; const char *Definition; } D3D_SHADER_MACRO_;
typedef struct D3D11_PARAMETER_DESC_ {
    const char *Name; const char *SemanticName;
    UINT Type, Class, Rows, Columns, InterpolationMode, Flags;
    UINT FirstInRegister, FirstInComponent, FirstOutRegister, FirstOutComponent;
} D3D11_PARAMETER_DESC_;
typedef struct D3D11_SHADER_DESC_ {
    UINT Version; const char *Creator; UINT Flags, ConstantBuffers, BoundResources;
    UINT InputParameters, OutputParameters, InstructionCount, TempRegisterCount;
    UINT TempArrayCount, DefCount, DclCount, TextureNormalInstructions, TextureLoadInstructions;
    UINT TextureCompInstructions, TextureBiasInstructions, TextureGradientInstructions;
    UINT FloatInstructionCount, IntInstructionCount, UintInstructionCount;
    UINT StaticFlowControlCount, DynamicFlowControlCount, MacroInstructionCount;
    UINT ArrayInstructionCount, CutInstructionCount, EmitInstructionCount;
    UINT GSOutputTopology, GSMaxOutputVertexCount, InputPrimitive, PatchConstantParameters;
    UINT cGSInstanceCount, cControlPoints, HSOutputPrimitive, HSPartitioning, TessellatorDomain;
    UINT cBarrierInstructions, cInterlockedInstructions, cTextureStoreInstructions;
} D3D11_SHADER_DESC_;
typedef struct D3D11_SIGNATURE_PARAMETER_DESC_ {
    const char *SemanticName; UINT SemanticIndex, Register, SystemValueType, ComponentType;
    BYTE Mask, ReadWriteMask; UINT Stream, MinPrecision;
} D3D11_SIGNATURE_PARAMETER_DESC_;

typedef struct IBlob_ { const struct IBlobVtbl_ *lpVtbl; } IBlob_;
struct IBlobVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IBlob_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IBlob_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IBlob_ *);
    void *(STDMETHODCALLTYPE *GetBufferPointer)(IBlob_ *);
    SIZE_T (STDMETHODCALLTYPE *GetBufferSize)(IBlob_ *);
};
typedef struct IModInst_ { const struct IModInstVtbl_ *lpVtbl; } IModInst_;
struct IModInstVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IModInst_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IModInst_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IModInst_ *);
    HRESULT (STDMETHODCALLTYPE *BindConstantBuffer)(IModInst_ *, UINT, UINT, UINT);
};
typedef struct IMod_ { const struct IModVtbl_ *lpVtbl; } IMod_;
struct IModVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMod_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IMod_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IMod_ *);
    HRESULT (STDMETHODCALLTYPE *CreateInstance)(IMod_ *, const char *, IModInst_ **);
};
typedef struct ILinker_ { const struct ILinkerVtbl_ *lpVtbl; } ILinker_;
struct ILinkerVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ILinker_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(ILinker_ *);
    ULONG (STDMETHODCALLTYPE *Release)(ILinker_ *);
    HRESULT (STDMETHODCALLTYPE *Link)(ILinker_ *, IModInst_ *, const char *, const char *, UINT, IBlob_ **, IBlob_ **);
    HRESULT (STDMETHODCALLTYPE *UseLibrary)(ILinker_ *, IModInst_ *);
    HRESULT (STDMETHODCALLTYPE *AddClipPlaneFromCBuffer)(ILinker_ *, UINT, UINT);
};
typedef struct ILinkNode_ { const struct IUnknownVtbl *lpVtbl; } ILinkNode_;
typedef struct IFLG_ { const struct IFLGVtbl_ *lpVtbl; } IFLG_;
struct IFLGVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IFLG_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IFLG_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IFLG_ *);
    HRESULT (STDMETHODCALLTYPE *CreateModuleInstance)(IFLG_ *, IModInst_ **, IBlob_ **);
    HRESULT (STDMETHODCALLTYPE *SetInputSignature)(IFLG_ *, const D3D11_PARAMETER_DESC_ *, UINT, ILinkNode_ **);
    HRESULT (STDMETHODCALLTYPE *SetOutputSignature)(IFLG_ *, const D3D11_PARAMETER_DESC_ *, UINT, ILinkNode_ **);
    HRESULT (STDMETHODCALLTYPE *CallFunction)(IFLG_ *, const char *, IMod_ *, const char *, ILinkNode_ **);
    HRESULT (STDMETHODCALLTYPE *PassValue)(IFLG_ *, ILinkNode_ *, INT, ILinkNode_ *, INT);
};
typedef struct IShRefl_ { const struct IShReflVtbl_ *lpVtbl; } IShRefl_;
struct IShReflVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IShRefl_ *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IShRefl_ *);
    ULONG (STDMETHODCALLTYPE *Release)(IShRefl_ *);
    HRESULT (STDMETHODCALLTYPE *GetDesc)(IShRefl_ *, D3D11_SHADER_DESC_ *);
    void *GetCBByIdx, *GetCBByName, *GetResBind, *GetInParam;
    HRESULT (STDMETHODCALLTYPE *GetOutputParameterDesc)(IShRefl_ *, UINT, D3D11_SIGNATURE_PARAMETER_DESC_ *);
};

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])
#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)

/* ============================================================================
 * 1. d3dcompiler_link: AddClipPlaneFromCBuffer (precompiled DXBC) + FLG CallFunction
 * ============================================================================ */
static void wr32_le(unsigned char *p, DWORD v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

static size_t make_dxbc_raw(unsigned char *out, DWORD nchunks, const DWORD *tags,
                            const unsigned char *const *datas, const DWORD *sizes)
{
    DWORD off = 32 + 4 * nchunks;
    memset(out, 0, 32);
    memcpy(out, "DXBC", 4);
    wr32_le(out + 20, 1);
    wr32_le(out + 28, nchunks);
    for (DWORD i = 0; i < nchunks; i++) {
        wr32_le(out + 32 + 4 * i, off);
        wr32_le(out + off, tags[i]);
        wr32_le(out + off + 4, sizes[i]);
        memcpy(out + off + 8, datas[i], sizes[i]);
        off += 8 + sizes[i];
    }
    wr32_le(out + 24, off);
    dxbc_test_stamp_md5(out, off);
    return off;
}

typedef HRESULT (WINAPI *pfn_D3DCompile)(const void *, SIZE_T, const char *, const D3D_SHADER_MACRO_ *,
                                         void *, const char *, const char *, UINT, UINT, IBlob_ **, IBlob_ **);
typedef HRESULT (WINAPI *pfn_D3DDisassemble)(const void *, SIZE_T, UINT, const char *, IBlob_ **);
typedef HRESULT (WINAPI *pfn_D3DReflect)(const void *, SIZE_T, REFIID, void **);
typedef HRESULT (WINAPI *pfn_D3DLoadModule)(const void *, SIZE_T, IMod_ **);
typedef HRESULT (WINAPI *pfn_D3DCreateLinker)(ILinker_ **);
typedef HRESULT (WINAPI *pfn_D3DCreateFLG)(UINT, IFLG_ **);

static const GUID IID_D3D11ShaderRefl_ = { 0x8d536ca1, 0x0cca, 0x4956, { 0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84 } };

static void test_d3dcompiler_link(void)
{
    HMODULE m = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(m != NULL, "LoadLibrary(d3dcompiler_47.dll)");
    if (!m) return;
    pfn_D3DCompile pCompile = (pfn_D3DCompile)(void *)GetProcAddress(m, "D3DCompile");
    pfn_D3DDisassemble pDisasm = (pfn_D3DDisassemble)(void *)GetProcAddress(m, "D3DDisassemble");
    pfn_D3DReflect pReflect = (pfn_D3DReflect)(void *)GetProcAddress(m, "D3DReflect");
    pfn_D3DLoadModule pLoadMod = (pfn_D3DLoadModule)(void *)GetProcAddress(m, "D3DLoadModule");
    pfn_D3DCreateLinker pCreateLinker = (pfn_D3DCreateLinker)(void *)GetProcAddress(m, "D3DCreateLinker");
    pfn_D3DCreateFLG pCreateFLG = (pfn_D3DCreateFLG)(void *)GetProcAddress(m, "D3DCreateFunctionLinkingGraph");
    CHECK(pCompile && pReflect && pLoadMod && pCreateLinker && pCreateFLG, "d3dcompiler_47 exports");
    if (!pCompile || !pReflect || !pLoadMod || !pCreateLinker || !pCreateFLG) return;

    /* 1A: AddClipPlaneFromCBuffer on a precompiled DXBC vertex shader */
    const char *vs_src =
        "struct VIn { float4 pos : POSITION; float4 col : COLOR; };\n"
        "struct VOut { float4 pos : SV_Position; float4 col : COLOR; };\n"
        "VOut main(VIn i) { VOut o; o.pos = i.pos; o.col = i.col; return o; }\n";
    IBlob_ *vs_blob = NULL, *err = NULL;
    HRESULT hr = pCompile(vs_src, strlen(vs_src), "vs.hlsl", NULL, NULL, "main", "vs_5_0", 0, 0, &vs_blob, &err);
    CHECK(hr == S_OK && vs_blob != NULL, "D3DCompile vs_5_0 hr=%#lx", (unsigned long)hr);
    REL(err);
    if (vs_blob) {
        /* Win11 26100 (p8s3 d3d_link flg=0): Link rejects standalone non-library vs_5_0 shader with E_FAIL */
        {
            IMod_ *raw_mod = NULL;
            IModInst_ *raw_inst = NULL;
            ILinker_ *raw_lnk = NULL;
            IBlob_ *raw_out = NULL, *raw_err = NULL;
            if (pLoadMod(vs_blob->lpVtbl->GetBufferPointer(vs_blob), vs_blob->lpVtbl->GetBufferSize(vs_blob), &raw_mod) == S_OK &&
                raw_mod && raw_mod->lpVtbl->CreateInstance(raw_mod, "", &raw_inst) == S_OK && raw_inst &&
                pCreateLinker(&raw_lnk) == S_OK && raw_lnk) {
                CHECK(raw_lnk->lpVtbl->Link(raw_lnk, raw_inst, "main", "vs_5_0", 0, &raw_out, &raw_err) == E_FAIL && !raw_out,
                      "Link standalone vs_5_0 -> E_FAIL");
            }
            REL(raw_out); REL(raw_err); REL(raw_lnk); REL(raw_inst); REL(raw_mod);
        }
        size_t lib_len = 0;
        unsigned char *lib_buf = dxbc_test_wrap_lib(vs_blob->lpVtbl->GetBufferPointer(vs_blob),
                                                    vs_blob->lpVtbl->GetBufferSize(vs_blob), "main", &lib_len);
        IMod_ *mod = NULL;
        IModInst_ *inst = NULL;
        ILinker_ *lnk = NULL;
        hr = lib_buf ? pLoadMod(lib_buf, lib_len, &mod) : E_OUTOFMEMORY;
        free(lib_buf);
        CHECK(hr == S_OK && mod != NULL, "D3DLoadModule VS lib hr=%#lx", (unsigned long)hr);
        if (mod) {
            hr = mod->lpVtbl->CreateInstance(mod, "", &inst);
            CHECK(hr == S_OK && inst != NULL, "CreateInstance VS hr=%#lx", (unsigned long)hr);
        }
        if (inst && pCreateLinker(&lnk) == S_OK && lnk) {
            CHECK(lnk->lpVtbl->AddClipPlaneFromCBuffer(lnk, 0, 1) == S_OK, "AddClipPlane 0,1");
            CHECK(lnk->lpVtbl->AddClipPlaneFromCBuffer(lnk, 0, 2) == S_OK, "AddClipPlane 0,2");
            IBlob_ *linked = NULL, *lerr = NULL;
            hr = lnk->lpVtbl->Link(lnk, inst, "main", "vs_5_0", 0, &linked, &lerr);
            CHECK(hr == S_OK && linked != NULL, "Link precompiled VS with clip planes hr=%#lx msg=%s",
                  (unsigned long)hr, lerr ? (const char *)lerr->lpVtbl->GetBufferPointer(lerr) : "");
            if (linked) {
                IShRefl_ *refl = NULL;
                hr = pReflect(linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked),
                              &IID_D3D11ShaderRefl_, (void **)&refl);
                CHECK(hr == S_OK && refl != NULL, "D3DReflect clip-plane VS hr=%#lx", (unsigned long)hr);
                if (refl) {
                    D3D11_SHADER_DESC_ sd;
                    memset(&sd, 0, sizeof(sd));
                    CHECK(refl->lpVtbl->GetDesc(refl, &sd) == S_OK, "GetDesc clip-plane VS");
                    CHECK(sd.OutputParameters == 3, "OutputParameters=%u want 3 (pos+col+clip)", sd.OutputParameters);
                    int saw_clip = 0;
                    for (UINT i = 0; i < sd.OutputParameters; i++) {
                        D3D11_SIGNATURE_PARAMETER_DESC_ pd;
                        memset(&pd, 0, sizeof(pd));
                        if (refl->lpVtbl->GetOutputParameterDesc(refl, i, &pd) == S_OK) {
                            if (pd.SystemValueType == 2 /* D3D_NAME_CLIP_DISTANCE */) {
                                saw_clip = 1;
                                CHECK(pd.Mask == 0x3, "clip mask=0x%x want 0x3", pd.Mask);
                            }
                        }
                    }
                    CHECK(saw_clip, "SV_ClipDistance present in OSGN");
                    REL(refl);
                }
                REL(linked);
            }
            REL(lerr);
            REL(lnk);
        }
        /* 5 clip planes => SV_ClipDistance0 (mask 0xf) + SV_ClipDistance1 (mask 0x1) */
        if (inst && pCreateLinker(&lnk) == S_OK && lnk) {
            for (UINT k = 0; k < 5; k++)
                CHECK(lnk->lpVtbl->AddClipPlaneFromCBuffer(lnk, 1, k) == S_OK, "AddClipPlane 1,%u", k);
            IBlob_ *linked = NULL, *lerr = NULL;
            hr = lnk->lpVtbl->Link(lnk, inst, "main", "vs_5_0", 0, &linked, &lerr);
            CHECK(hr == S_OK && linked != NULL, "Link 5 clip planes hr=%#lx", (unsigned long)hr);
            if (linked) {
                IShRefl_ *refl = NULL;
                if (pReflect(linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked),
                             &IID_D3D11ShaderRefl_, (void **)&refl) == S_OK && refl) {
                    D3D11_SHADER_DESC_ sd;
                    memset(&sd, 0, sizeof(sd));
                    refl->lpVtbl->GetDesc(refl, &sd);
                    CHECK(sd.OutputParameters == 4, "5 clips OutputParameters=%u want 4", sd.OutputParameters);
                    REL(refl);
                }
                REL(linked);
            }
            REL(lerr);
            REL(lnk);
        }
        REL(inst);
        REL(mod);
        REL(vs_blob);
    }

    /* 1A-rebind: BindConstantBuffer(0, 2, 0) + AddClipPlaneFromCBuffer(0, 0) must keep clip plane on cb0[0] */
    {
        const char *vs_cb =
            "cbuffer C0 : register(b0) { float4 scale; };\n"
            "float4 main(float4 pos : POSITION) : SV_Position { return pos * scale; }\n";
        IBlob_ *vb = NULL, *ve = NULL;
        hr = pCompile(vs_cb, strlen(vs_cb), "vscb.hlsl", NULL, NULL, "main", "vs_5_0", 0, 0, &vb, &ve);
        REL(ve);
        CHECK(hr == S_OK && vb != NULL, "Compile vs_cb hr=%#lx", (unsigned long)hr);
        if (vb) {
            size_t lib_len = 0;
            unsigned char *lib_buf = dxbc_test_wrap_lib(vb->lpVtbl->GetBufferPointer(vb),
                                                        vb->lpVtbl->GetBufferSize(vb), "main", &lib_len);
            IMod_ *mod = NULL; IModInst_ *inst = NULL; ILinker_ *lnk = NULL;
            if (lib_buf && pLoadMod(lib_buf, lib_len, &mod) == S_OK && mod &&
                mod->lpVtbl->CreateInstance(mod, "", &inst) == S_OK && inst &&
                pCreateLinker(&lnk) == S_OK && lnk) {
                CHECK(inst->lpVtbl->BindConstantBuffer(inst, 0, 2, 0) == S_OK, "BindConstantBuffer(0,2,0)");
                CHECK(lnk->lpVtbl->AddClipPlaneFromCBuffer(lnk, 0, 0) == S_OK, "AddClipPlaneFromCBuffer(0,0)");
                IBlob_ *linked = NULL, *lerr = NULL;
                hr = lnk->lpVtbl->Link(lnk, inst, "main", "vs_5_0", 0, &linked, &lerr);
                CHECK(hr == S_OK && linked != NULL, "Link rebind+clip hr=%#lx", (unsigned long)hr);
                if (linked && pDisasm) {
                    IBlob_ *asm_b = NULL;
                    if (pDisasm(linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), 0, NULL, &asm_b) == S_OK && asm_b) {
                        const char *txt = (const char *)asm_b->lpVtbl->GetBufferPointer(asm_b);
                        CHECK(txt && strstr(txt, "cb0[0]") != NULL && strstr(txt, "cb2[0]") != NULL,
                              "Rebind+clip keeps clip on cb0[0] and shader on cb2[0]");
                        REL(asm_b);
                    }
                }
                REL(linked); REL(lerr);
            }
            REL(lnk); REL(inst); REL(mod); REL(vb);
            free(lib_buf);
        }
    }

    /* 1B-movc: Multi-library FLG CallFunction with MOVC on -0.0f (bitwise non-zero per SM4/5) */
    {
        unsigned char lfs0[16 + 2 * 48 + 32];
        memset(lfs0, 0, sizeof(lfs0));
        wr32_le(lfs0 + 0, 1);
        wr32_le(lfs0 + 4, 16);
        wr32_le(lfs0 + 8, 16 + 2 * 48);
        wr32_le(lfs0 + 12, 0x00000050u);
        unsigned char *retp = lfs0 + 16;
        wr32_le(retp + 0, 16 + 2 * 48 + 16);
        wr32_le(retp + 4, 16 + 2 * 48 + 24);
        wr32_le(retp + 8, 3); wr32_le(retp + 12, 1); wr32_le(retp + 16, 1); wr32_le(retp + 20, 4);
        wr32_le(retp + 28, 2); wr32_le(retp + 32, 0xFFFFFFFFu); wr32_le(retp + 40, 0);
        unsigned char *in0 = lfs0 + 16 + 48;
        wr32_le(in0 + 0, 16 + 2 * 48 + 16); wr32_le(in0 + 4, 16 + 2 * 48 + 24);
        wr32_le(in0 + 8, 3); wr32_le(in0 + 12, 1); wr32_le(in0 + 16, 1); wr32_le(in0 + 20, 4);
        wr32_le(in0 + 28, 1); wr32_le(in0 + 32, 0); wr32_le(in0 + 40, 0xFFFFFFFFu);
        strcpy((char *)lfs0 + 16 + 2 * 48, "MovcNegZero");
        strcpy((char *)lfs0 + 16 + 2 * 48 + 16, "c");

        /* movc o0.xyzw, l(-0.0,-0.0,-0.0,-0.0), l(1.0,2.0,3.0,4.0), l(9.0,9.0,9.0,9.0); ret */
        DWORD shex_dw[21];
        shex_dw[0] = 0x00000050u;
        shex_dw[1] = 21u;
        shex_dw[2] = 0x12000037u; /* movc (0x37), len 18: tok(1) + dst(2) + 3*imm4(15) */
        shex_dw[3] = 0x001020F2u; shex_dw[4] = 0u; /* o0.xyzw */
        shex_dw[5] = 0x00004002u;
        shex_dw[6] = 0x80000000u; shex_dw[7] = 0x80000000u; shex_dw[8] = 0x80000000u; shex_dw[9] = 0x80000000u; /* -0.0f */
        shex_dw[10] = 0x00004002u;
        shex_dw[11] = 0x3F800000u; shex_dw[12] = 0x40000000u; shex_dw[13] = 0x40400000u; shex_dw[14] = 0x40800000u; /* 1,2,3,4 */
        shex_dw[15] = 0x00004002u;
        shex_dw[16] = 0x41100000u; shex_dw[17] = 0x41100000u; shex_dw[18] = 0x41100000u; shex_dw[19] = 0x41100000u; /* 9,9,9,9 */
        shex_dw[20] = 0x0100003Eu; /* ret */

        unsigned char inner_dxbc[512], libh[32], lib_dxbc[1024];
        DWORD itags[2] = { 0x3053464Cu, 0x58454853u };
        const unsigned char *idatas[2] = { lfs0, (const unsigned char *)shex_dw };
        DWORD isizes[2] = { sizeof(lfs0), sizeof(shex_dw) };
        size_t inner_len = make_dxbc_raw(inner_dxbc, 2, itags, idatas, isizes);
        memset(libh, 0, sizeof(libh)); wr32_le(libh + 0, 8); strcpy((char *)libh + 8, "MovcLib");
        DWORD otags[2] = { 0x4842494Cu, 0x4642494Cu };
        const unsigned char *odatas[2] = { libh, inner_dxbc };
        DWORD osizes[2] = { sizeof(libh), (DWORD)inner_len };
        size_t lib_len = make_dxbc_raw(lib_dxbc, 2, otags, odatas, osizes);

        IMod_ *lm = NULL; IModInst_ *li = NULL; IFLG_ *flg = NULL; ILinker_ *lnk = NULL;
        if (pLoadMod(lib_dxbc, lib_len, &lm) == S_OK && lm &&
            lm->lpVtbl->CreateInstance(lm, "ml", &li) == S_OK && li &&
            pCreateFLG(0, &flg) == S_OK && flg && pCreateLinker(&lnk) == S_OK && lnk) {
            D3D11_PARAMETER_DESC_ ip = { "inCol", "COLOR", 3, 1, 1, 4, 2, 1, 0, 0, 0, 0 };
            D3D11_PARAMETER_DESC_ op = { "outCol", "SV_Target", 3, 1, 1, 4, 0, 2, 0, 0, 0, 0 };
            ILinkNode_ *in_n = NULL, *out_n = NULL, *call_n = NULL;
            IModInst_ *fmi = NULL; IBlob_ *ferr = NULL, *linked = NULL, *lerr = NULL;
            flg->lpVtbl->SetInputSignature(flg, &ip, 1, &in_n);
            flg->lpVtbl->SetOutputSignature(flg, &op, 1, &out_n);
            flg->lpVtbl->CallFunction(flg, "ml", lm, "MovcNegZero", &call_n);
            if (in_n && out_n && call_n) {
                flg->lpVtbl->PassValue(flg, in_n, 0, call_n, 0);
                flg->lpVtbl->PassValue(flg, call_n, -1, out_n, 0);
                if (flg->lpVtbl->CreateModuleInstance(flg, &fmi, &ferr) == S_OK && fmi) {
                    lnk->lpVtbl->UseLibrary(lnk, li);
                    hr = lnk->lpVtbl->Link(lnk, fmi, "main", "ps_5_0", 0, &linked, &lerr);
                    CHECK(hr == S_OK && linked != NULL, "Link MOVC(-0.0f) hr=%#lx", (unsigned long)hr);
                    if (linked && pDisasm) {
                        IBlob_ *asm_b = NULL;
                        if (pDisasm(linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked), 0, NULL, &asm_b) == S_OK && asm_b) {
                            const char *txt = (const char *)asm_b->lpVtbl->GetBufferPointer(asm_b);
                            CHECK(txt && strstr(txt, "2.000000") != NULL && strstr(txt, "9.000000") == NULL,
                                  "MOVC(-0.0f) selects true branch (1,2,3,4), not false (9,9,9,9)");
                            REL(asm_b);
                        }
                    }
                    REL(linked); REL(lerr); REL(fmi);
                }
                REL(ferr);
            }
            REL(in_n); REL(out_n); REL(call_n);
        }
        REL(lnk); REL(flg); REL(li); REL(lm);
    }

    /* 1B: Multi-library FLG CallFunction resolution via ID3D11Linker::UseLibrary */
    {
        /* Build a real DXBC library container with LIBH + LIBF(LFS0 + SHEX) where ScaleColor(float4 c) returns c * 2.0 */
        unsigned char lfs0[16 + 2 * 48 + 32];
        memset(lfs0, 0, sizeof(lfs0));
        DWORD str_off = 16 + 2 * 48;
        strcpy((char *)lfs0 + str_off, "ScaleColor");
        DWORD p0_name = str_off + 11;
        strcpy((char *)lfs0 + p0_name, "color");
        DWORD p0_sem = p0_name + 6;
        strcpy((char *)lfs0 + p0_sem, "COLOR");
        wr32_le(lfs0 + 0, str_off);
        wr32_le(lfs0 + 4, 1); /* has_return */
        wr32_le(lfs0 + 8, 2); /* ret + 1 param */
        wr32_le(lfs0 + 12, 16);
        /* entry 0: return float4 at o0.xyzw */
        wr32_le(lfs0 + 16 + 8, 3 /* D3D_SVT_FLOAT */);
        wr32_le(lfs0 + 16 + 12, 1 /* D3D_SVC_VECTOR */);
        wr32_le(lfs0 + 16 + 16, 1);
        wr32_le(lfs0 + 16 + 20, 4);
        wr32_le(lfs0 + 16 + 40, 0); /* FirstOutRegister = 0 */
        wr32_le(lfs0 + 16 + 44, 0); /* FirstOutComponent = 0 */
        /* entry 1: param 0 float4 color at v0.xyzw */
        wr32_le(lfs0 + 16 + 48 + 0, p0_name);
        wr32_le(lfs0 + 16 + 48 + 4, p0_sem);
        wr32_le(lfs0 + 16 + 48 + 8, 3 /* D3D_SVT_FLOAT */);
        wr32_le(lfs0 + 16 + 48 + 12, 1 /* D3D_SVC_VECTOR */);
        wr32_le(lfs0 + 16 + 48 + 16, 1);
        wr32_le(lfs0 + 16 + 48 + 20, 4);
        wr32_le(lfs0 + 16 + 48 + 28, 1 /* D3D_PF_IN */);
        wr32_le(lfs0 + 16 + 48 + 32, 0); /* FirstInRegister = 0 */
        wr32_le(lfs0 + 16 + 48 + 36, 0); /* FirstInComponent = 0 */

        /* Minimal valid SM5 SHEX: mul o0.xyzw, v0.xyzw, l(0.5, 0.5, 0.5, 1.0); ret */
        DWORD shex_dw[13];
        shex_dw[0] = 0x00000050u; /* ps_5_0 (type 0, ver 5.0) */
        shex_dw[1] = 13u;         /* total dwords */
        /* mul (opcode 56 = 0x38), length 10 dwords: tok + dst(2) + src0(2) + imm4(5) */
        shex_dw[2] = 0x0A000038u;
        shex_dw[3] = 0x001020F2u; /* o0.xyzw (4-comp, mask xyzw, type OUTPUT=2, 1D IMM32) */
        shex_dw[4] = 0u;          /* reg 0 */
        shex_dw[5] = 0x00101E46u; /* v0.xyzw (4-comp, swizzle xyzw, type INPUT=1, 1D IMM32) */
        shex_dw[6] = 0u;          /* reg 0 */
        shex_dw[7] = 0x00004002u; /* l(...) (4-comp, type IMM32=4, 0D) */
        shex_dw[8] = 0x3F000000u; /* 0.5f */
        shex_dw[9] = 0x3F000000u; /* 0.5f */
        shex_dw[10] = 0x3F000000u;/* 0.5f */
        shex_dw[11] = 0x3F800000u;/* 1.0f */
        shex_dw[12] = 0x0100003Eu;/* ret (opcode 62 = 0x3E, len 1) */

        unsigned char inner_dxbc[512];
        DWORD itags[2] = { 0x3053464Cu /* LFS0 */, 0x58454853u /* SHEX */ };
        const unsigned char *idatas[2] = { lfs0, (const unsigned char *)shex_dw };
        DWORD isizes[2] = { sizeof(lfs0), sizeof(shex_dw) };
        size_t inner_len = make_dxbc_raw(inner_dxbc, 2, itags, idatas, isizes);

        unsigned char libh[32];
        memset(libh, 0, sizeof(libh));
        wr32_le(libh + 0, 8);
        wr32_le(libh + 4, 0);
        strcpy((char *)libh + 8, "TestLib");

        unsigned char lib_dxbc[1024];
        DWORD otags[2] = { 0x4842494Cu /* LIBH */, 0x4642494Cu /* LIBF */ };
        const unsigned char *odatas[2] = { libh, inner_dxbc };
        DWORD osizes[2] = { sizeof(libh), (DWORD)inner_len };
        size_t lib_len = make_dxbc_raw(lib_dxbc, 2, otags, odatas, osizes);

        IMod_ *lib_mod = NULL;
        IModInst_ *lib_inst = NULL;
        IFLG_ *flg = NULL;
        ILinker_ *lnk = NULL;
        CHECK(pLoadMod(lib_dxbc, lib_len, &lib_mod) == S_OK && lib_mod, "Load library module");
        if (lib_mod) CHECK(lib_mod->lpVtbl->CreateInstance(lib_mod, "mylib", &lib_inst) == S_OK && lib_inst, "CreateInstance mylib");
        CHECK(pCreateFLG(0, &flg) == S_OK && flg, "CreateFLG");
        if (lib_mod && lib_inst && flg && pCreateLinker(&lnk) == S_OK && lnk) {
            D3D11_PARAMETER_DESC_ ip = { "inCol", "COLOR", 3, 1, 1, 4, 2, 1, 0, 0, 0, 0 };
            D3D11_PARAMETER_DESC_ op = { "outCol", "SV_Target", 3, 1, 1, 4, 0, 2, 0, 0, 0, 0 };
            ILinkNode_ *in_n = NULL, *out_n = NULL, *call_n = NULL;
            CHECK(flg->lpVtbl->SetInputSignature(flg, &ip, 1, &in_n) == S_OK, "FLG SetInput");
            CHECK(flg->lpVtbl->SetOutputSignature(flg, &op, 1, &out_n) == S_OK, "FLG SetOutput");
            CHECK(flg->lpVtbl->CallFunction(flg, "mylib", lib_mod, "ScaleColor", &call_n) == S_OK && call_n, "FLG CallFunction");
            if (in_n && out_n && call_n) {
                CHECK(flg->lpVtbl->PassValue(flg, in_n, 0, call_n, 0) == S_OK, "PassValue in->call");
                CHECK(flg->lpVtbl->PassValue(flg, call_n, -1 /* D3D_RETURN_PARAMETER_INDEX */, out_n, 0) == S_OK, "PassValue call->out");
                IModInst_ *fmi = NULL;
                IBlob_ *ferr = NULL;
                CHECK(flg->lpVtbl->CreateModuleInstance(flg, &fmi, &ferr) == S_OK && fmi, "FLG CreateModuleInstance");
                REL(ferr);
                if (fmi) {
                    /* Without UseLibrary, Link must fail cleanly with error message */
                    IBlob_ *bad_sh = NULL, *bad_err = NULL;
                    hr = lnk->lpVtbl->Link(lnk, fmi, "main", "ps_5_0", 0, &bad_sh, &bad_err);
                    CHECK(FAILED(hr) && !bad_sh && bad_err != NULL, "Link without UseLibrary fails cleanly hr=%#lx", (unsigned long)hr);
                    REL(bad_sh); REL(bad_err);

                    /* With UseLibrary(lib_inst), Link must succeed and produce valid DXBC */
                    CHECK(lnk->lpVtbl->UseLibrary(lnk, lib_inst) == S_OK, "UseLibrary(lib_inst)");
                    IBlob_ *linked = NULL, *lerr = NULL;
                    hr = lnk->lpVtbl->Link(lnk, fmi, "main", "ps_5_0", 0, &linked, &lerr);
                    CHECK(hr == S_OK && linked != NULL && !memcmp(linked->lpVtbl->GetBufferPointer(linked), "DXBC", 4),
                          "Link FLG CallFunction hr=%#lx msg=%s", (unsigned long)hr,
                          lerr ? (const char *)lerr->lpVtbl->GetBufferPointer(lerr) : "");
                    if (linked) {
                        IShRefl_ *refl = NULL;
                        hr = pReflect(linked->lpVtbl->GetBufferPointer(linked), linked->lpVtbl->GetBufferSize(linked),
                                      &IID_D3D11ShaderRefl_, (void **)&refl);
                        CHECK(hr == S_OK && refl != NULL, "Reflect linked FLG+CallFunction hr=%#lx", (unsigned long)hr);
                        if (refl) {
                            D3D11_SHADER_DESC_ sd;
                            memset(&sd, 0, sizeof(sd));
                            refl->lpVtbl->GetDesc(refl, &sd);
                            CHECK(sd.InputParameters == 1 && sd.OutputParameters == 1,
                                  "FLG+CallFunction in=%u out=%u", sd.InputParameters, sd.OutputParameters);
                            REL(refl);
                        }
                        REL(linked);
                    }
                    REL(lerr);
                    REL(fmi);
                }
            }
            REL(in_n); REL(out_n); REL(call_n);
            REL(lnk);
        }
        REL(flg);
        REL(lib_inst);
        REL(lib_mod);
    }
}

/* ============================================================================
 * 2 & 3. d2d1_ink (P2020/P010 & 2/3-plane YCbCr) + d2d1_list (BoundsSink)
 * ============================================================================ */
static const GUID IID_D2D1Factory1_ = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_D2D1DC2_      = { 0x394ea6a3, 0x0c34, 0x4321, { 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7 } };

typedef struct {
    D2D1_POINT_2F p[16];
    D2D1_COLOR_F c00, c03, c30, c33;
    UINT32 top, left, bottom, right;
} GM_PATCH_;

static ULONG build_min_emf(BYTE *buf)
{
    memset(buf, 0, 120);
    /* EMR_HEADER (type=1, size=100) + EMR_EOF (type=14, size=20) */
    wr32_le(buf + 0, 1);
    wr32_le(buf + 4, 100);
    /* rclBounds: 0, 0, 80, 60 */
    wr32_le(buf + 8, 0); wr32_le(buf + 12, 0); wr32_le(buf + 16, 80); wr32_le(buf + 20, 60);
    /* rclFrame: 0, 0, 2540, 1270 => at 96 dpi: 96 x 48 DIPs */
    wr32_le(buf + 24, 0); wr32_le(buf + 28, 0); wr32_le(buf + 32, 2540); wr32_le(buf + 36, 1270);
    wr32_le(buf + 40, 0x464d4520u); /* " EMF" */
    wr32_le(buf + 44, 0x10000);
    wr32_le(buf + 48, 120);
    wr32_le(buf + 52, 2);
    wr32_le(buf + 72, 1920); wr32_le(buf + 76, 1080);
    wr32_le(buf + 80, 508);  wr32_le(buf + 84, 286);
    /* EMR_EOF */
    wr32_le(buf + 100, 14);
    wr32_le(buf + 104, 20);
    wr32_le(buf + 116, 20);
    return 120;
}

static void test_d2d1_list_bounds_on_dc(ID2D1Factory1 *fac, ID2D1DeviceContext *dc, IUnknown *dc2)
{
    typedef HRESULT (WINAPI *cgmesh_t)(void *, const GM_PATCH_ *, UINT32, void **);
    typedef void (WINAPI *dgm_t)(void *, void *);
    typedef void (WINAPI *dmf1_t)(void *, void *, const D2D1_RECT_F *, const D2D1_RECT_F *);
    HRESULT hr;

    /* 3: d2d1_list BoundsSink: GradientMesh + DrawGdiMetafile1(mf, NULL, &src_rect) */
    GM_PATCH_ patch;
    memset(&patch, 0, sizeof(patch));
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            patch.p[r * 4 + c] = (D2D1_POINT_2F){ 10.0f + c * 10.0f, 20.0f + r * 5.0f };
    patch.c00 = patch.c03 = patch.c30 = patch.c33 = (D2D1_COLOR_F){ 1, 1, 1, 1 };
    void *gm = NULL;
    hr = ((cgmesh_t)SLOT(dc2, 97))(dc2, &patch, 1, &gm);
    CHECK(hr == S_OK && gm != NULL, "CreateGradientMesh hr=%#lx", (unsigned long)hr);

    BYTE emf[120];
    build_min_emf(emf);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(emf));
    void *gp = GlobalLock(hg);
    memcpy(gp, emf, sizeof(emf));
    GlobalUnlock(hg);
    IStream *stm = NULL;
    CreateStreamOnHGlobal(hg, TRUE, &stm);
    void *mf = NULL;
    typedef HRESULT (WINAPI *cgm_t)(void *, IUnknown *, void **);
    hr = ((cgm_t)SLOT(fac, 21))(fac, (IUnknown *)stm, &mf);
    CHECK(hr == S_OK && mf != NULL, "CreateGdiMetafile hr=%#lx", (unsigned long)hr);
    REL(stm);

    /* CommandList with GradientMesh */
    ID2D1CommandList *cl1 = NULL;
    if (gm && ID2D1DeviceContext_CreateCommandList(dc, &cl1) == S_OK && cl1) {
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl1);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        ((dgm_t)SLOT(dc2, 103))(dc2, gm);
        ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
        CHECK(((HRESULT (WINAPI *)(void *))SLOT(cl1, 5))(cl1) == S_OK, "cl1 Close");
        D2D1_RECT_F b = { 0 };
        hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)cl1, &b);
        CHECK(hr == S_OK && fabsf(b.left - 10.0f) < 0.2f && fabsf(b.top - 20.0f) < 0.2f &&
              fabsf(b.right - 40.0f) < 0.2f && fabsf(b.bottom - 35.0f) < 0.2f,
              "CommandList GradientMesh bounds hr=%#lx (%.1f,%.1f,%.1f,%.1f)",
              (unsigned long)hr, b.left, b.top, b.right, b.bottom);
        REL(cl1);
    }

    /* CommandList with DrawGdiMetafile1(mf, NULL, &src) -> bounds should be {0,0,src.w,src.h}, NOT full mf bounds 96x48! */
    ID2D1CommandList *cl2 = NULL;
    if (mf && ID2D1DeviceContext_CreateCommandList(dc, &cl2) == S_OK && cl2) {
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl2);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        D2D1_RECT_F src = { 5.0f, 10.0f, 25.0f, 22.0f }; /* 20 x 12 */
        ((dmf1_t)SLOT(dc2, 104))(dc2, mf, NULL, &src);
        ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
        CHECK(((HRESULT (WINAPI *)(void *))SLOT(cl2, 5))(cl2) == S_OK, "cl2 Close");
        D2D1_RECT_F b = { 0 };
        hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)cl2, &b);
        CHECK(hr == S_OK && fabsf(b.left) < 0.2f && fabsf(b.top) < 0.2f &&
              fabsf(b.right - 20.0f) < 0.2f && fabsf(b.bottom - 12.0f) < 0.2f,
              "CommandList DrawGdiMetafile1(NULL, src) bounds hr=%#lx (%.1f,%.1f,%.1f,%.1f)",
              (unsigned long)hr, b.left, b.top, b.right, b.bottom);
        REL(cl2);
    }
    REL(gm); REL(mf);
}

static void test_d2d1_ink_and_list(int nogpu)
{
    if (nogpu) return;
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "d2d1.dll load");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pfn_D2D1CreateFactory pD2D1CreateFactory = (pfn_D2D1CreateFactory)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pD2D1CreateFactory != NULL, "D2D1CreateFactory export");
    if (!pD2D1CreateFactory) return;

    HMODULE hd3d = LoadLibraryA("d3d11.dll");
    if (!hd3d) {
        CHECK(0, "d3d11.dll load failed");
        return;
    }
    PFN_D3D11_CREATE_DEVICE pCreateDev = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(hd3d, "D3D11CreateDevice");
    CHECK(pCreateDev != NULL, "D3D11CreateDevice export");
    if (!pCreateDev) return;

    ID3D11Device *d3ddev = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    HRESULT hr = pCreateDev(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                            NULL, 0, D3D11_SDK_VERSION, &d3ddev, NULL, &d3dctx);
    if (FAILED(hr) || !d3ddev) {
        hr = pCreateDev(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                        NULL, 0, D3D11_SDK_VERSION, &d3ddev, NULL, &d3dctx);
    }
    CHECK(SUCCEEDED(hr) && d3ddev != NULL, "D3D11CreateDevice hr=%#lx", (unsigned long)hr);
    if (!d3ddev) return;

    IDXGIDevice *dxgi = NULL;
    ID2D1Factory1 *fac = NULL;
    ID2D1Device *d2dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    IUnknown *dc2 = NULL;
    ID3D11Device_QueryInterface(d3ddev, &IID_IDXGIDevice, (void **)&dxgi);
    hr = pD2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_D2D1Factory1_, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac && dxgi, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (fac && dxgi) hr = ID2D1Factory1_CreateDevice(fac, dxgi, &d2dev);
    if (d2dev) hr = ID2D1Device_CreateDeviceContext(d2dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    if (dc) IUnknown_QueryInterface((IUnknown *)dc, &IID_D2D1DC2_, (void **)&dc2);
    CHECK(dc && dc2, "D2D1 DeviceContext2 creation hr=%#lx", (unsigned long)hr);
    if (!dc || !dc2) goto done_d2d;

    /* Render target for readback */
    D3D11_TEXTURE2D_DESC rtd = { 16, 16, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 },
                                 D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, 0 };
    ID3D11Texture2D *rt_tex = NULL, *stg_tex = NULL;
    ID3D11Device_CreateTexture2D(d3ddev, &rtd, NULL, &rt_tex);
    rtd.Usage = D3D11_USAGE_STAGING; rtd.BindFlags = 0; rtd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Device_CreateTexture2D(d3ddev, &rtd, NULL, &stg_tex);
    IDXGISurface *rt_surf = NULL;
    ID2D1Bitmap1 *rt_bmp = NULL;
    if (rt_tex) {
        ID3D11Texture2D_QueryInterface(rt_tex, &IID_IDXGISurface, (void **)&rt_surf);
        D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96,
                                       D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
        ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, rt_surf, &bp, &rt_bmp);
        REL(rt_surf);
    }

    /* Slot numbers on ID2D1DeviceContext2 (ID2D1DeviceContext has 92 slots, DC1 adds 3 -> 95):
     * 95: CreateInk, 96: CreateInkStyle, 97: CreateGradientMesh, 98: CreateImageSourceFromWic,
     * 99: CreateLookupTable3D, 100: CreateImageSourceFromDxgi, 101: GetGradientMeshWorldBounds,
     * 102: DrawInk, 103: DrawGradientMesh, 104: DrawGdiMetafile1 */
    typedef HRESULT (WINAPI *from_dxgi_t)(void *, IDXGISurface **, UINT32, UINT32, UINT32, void **);
    from_dxgi_t pFromDxgi = (from_dxgi_t)SLOT(dc2, 100);

    /* 2A: NV12 with BT.2020 (DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P2020 = 10) */
    {
        BYTE bits[8 * 8 * 3 / 2];
        memset(bits, 235, 8 * 8);        /* studio white Y=235 */
        memset(bits + 8 * 8, 128, 32);   /* neutral chroma Cb=Cr=128 */
        D3D11_TEXTURE2D_DESC td = { 8, 8, 1, 1, DXGI_FORMAT_NV12, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE, 0, 0 };
        D3D11_SUBRESOURCE_DATA sd = { bits, 8, 0 };
        ID3D11Texture2D *t = NULL; IDXGISurface *s = NULL; void *is = NULL;
        if (SUCCEEDED(ID3D11Device_CreateTexture2D(d3ddev, &td, &sd, &t)) && t) {
            ID3D11Texture2D_QueryInterface(t, &IID_IDXGISurface, (void **)&s);
            hr = pFromDxgi(dc2, &s, 1, 10 /* YCBCR_STUDIO_G22_LEFT_P2020 */, 0, &is);
            CHECK(hr == S_OK && is != NULL, "NV12 P2020 hr=%#lx", (unsigned long)hr);
            if (is && rt_bmp && stg_tex) {
                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)rt_bmp);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                D2D1_COLOR_F blk = { 0, 0, 0, 1 };
                ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc, &blk);
                ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)is, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                ID3D11DeviceContext_CopyResource(d3dctx, (ID3D11Resource *)stg_tex, (ID3D11Resource *)rt_tex);
                D3D11_MAPPED_SUBRESOURCE ms;
                if (SUCCEEDED(ID3D11DeviceContext_Map(d3dctx, (ID3D11Resource *)stg_tex, 0, D3D11_MAP_READ, 0, &ms))) {
                    DWORD px = *(const DWORD *)ms.pData;
                    CHECK((px & 0xff) >= 250 && ((px >> 8) & 0xff) >= 250 && ((px >> 16) & 0xff) >= 250,
                          "NV12 P2020 white pixel=%08lx", (unsigned long)px);
                    ID3D11DeviceContext_Unmap(d3dctx, (ID3D11Resource *)stg_tex, 0);
                }
            }
            REL(is);

            /* 2A-spaces: verify exact DXGI_COLOR_SPACE_TYPE mappings (16/18/19/22/24 accepted, RGB 20/21 rejected) */
            UINT32 reject_sp[2] = { 20u /* RGB_STUDIO_G24_NONE_P709 */, 21u /* RGB_STUDIO_G24_NONE_P2020 */ };
            for (int ri = 0; ri < 2; ri++) {
                void *bad_is = NULL;
                hr = pFromDxgi(dc2, &s, 1, reject_sp[ri], 0, &bad_is);
                CHECK(hr == E_INVALIDARG && !bad_is, "NV12 rejects RGB space %u hr=%#lx", reject_sp[ri], (unsigned long)hr);
                REL(bad_is);
            }
            UINT32 accept_sp[5] = { 16u, 18u, 19u, 22u, 24u };
            for (int ai = 0; ai < 5; ai++) {
                void *ais = NULL;
                hr = pFromDxgi(dc2, &s, 1, accept_sp[ai], 0, &ais);
                CHECK(hr == S_OK && ais != NULL, "NV12 accepts YCbCr space %u hr=%#lx", accept_sp[ai], (unsigned long)hr);
                if (ais && rt_bmp && stg_tex && (accept_sp[ai] == 19u || accept_sp[ai] == 24u)) {
                    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)rt_bmp);
                    ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                    D2D1_COLOR_F blk = { 0, 0, 0, 1 };
                    ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc, &blk);
                    ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)ais, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                    ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                    ID3D11DeviceContext_CopyResource(d3dctx, (ID3D11Resource *)stg_tex, (ID3D11Resource *)rt_tex);
                    D3D11_MAPPED_SUBRESOURCE ms;
                    if (SUCCEEDED(ID3D11DeviceContext_Map(d3dctx, (ID3D11Resource *)stg_tex, 0, D3D11_MAP_READ, 0, &ms))) {
                        DWORD px = *(const DWORD *)ms.pData;
                        UINT ch = px & 0xff;
                        if (accept_sp[ai] == 19u)
                            CHECK(ch >= 228 && ch <= 242, "NV12 space 19 (FULL P2020) Y=235 -> ch=%u (~235)", ch);
                        else
                            CHECK(ch >= 250, "NV12 space 24 (STUDIO P2020) Y=235 -> ch=%u (>=250)", ch);
                        ID3D11DeviceContext_Unmap(d3dctx, (ID3D11Resource *)stg_tex, 0);
                    }
                }
                REL(ais);
            }
            REL(s); REL(t);
        }

        /* Verify space 22 (BT.709 studio) vs space 10 (BT.2020 studio) chroma matrix difference */
        BYTE cbits[8 * 8 * 3 / 2];
        memset(cbits, 128, 8 * 8);
        for (int i = 0; i < 16; i++) { cbits[64 + i * 2] = 128; cbits[64 + i * 2 + 1] = 240; } /* high Cr */
        D3D11_SUBRESOURCE_DATA csd = { cbits, 8, 0 };
        ID3D11Texture2D *ct = NULL; IDXGISurface *cs = NULL;
        if (SUCCEEDED(ID3D11Device_CreateTexture2D(d3ddev, &td, &csd, &ct)) && ct) {
            ID3D11Texture2D_QueryInterface(ct, &IID_IDXGISurface, (void **)&cs);
            void *is709 = NULL, *is2020 = NULL;
            DWORD g709 = 0, g2020 = 0;
            if (pFromDxgi(dc2, &cs, 1, 22u /* BT.709 studio */, 0, &is709) == S_OK && is709 && rt_bmp && stg_tex) {
                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)rt_bmp);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)is709, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                ID3D11DeviceContext_CopyResource(d3dctx, (ID3D11Resource *)stg_tex, (ID3D11Resource *)rt_tex);
                D3D11_MAPPED_SUBRESOURCE ms;
                if (SUCCEEDED(ID3D11DeviceContext_Map(d3dctx, (ID3D11Resource *)stg_tex, 0, D3D11_MAP_READ, 0, &ms))) {
                    g709 = ((*(const DWORD *)ms.pData) >> 8) & 0xff;
                    ID3D11DeviceContext_Unmap(d3dctx, (ID3D11Resource *)stg_tex, 0);
                }
            }
            if (pFromDxgi(dc2, &cs, 1, 10u /* BT.2020 studio */, 0, &is2020) == S_OK && is2020 && rt_bmp && stg_tex) {
                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)rt_bmp);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)is2020, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                ID3D11DeviceContext_CopyResource(d3dctx, (ID3D11Resource *)stg_tex, (ID3D11Resource *)rt_tex);
                D3D11_MAPPED_SUBRESOURCE ms;
                if (SUCCEEDED(ID3D11DeviceContext_Map(d3dctx, (ID3D11Resource *)stg_tex, 0, D3D11_MAP_READ, 0, &ms))) {
                    g2020 = ((*(const DWORD *)ms.pData) >> 8) & 0xff;
                    ID3D11DeviceContext_Unmap(d3dctx, (ID3D11Resource *)stg_tex, 0);
                }
            }
            CHECK(g709 > g2020 + 5, "Space 22 (BT.709 gv=0.468) G=%lu > Space 10 (BT.2020 gv=0.571) G=%lu",
                  (unsigned long)g709, (unsigned long)g2020);
            REL(is709); REL(is2020); REL(cs); REL(ct);
        }
    }

    /* 2B: P010 (DXGI_FORMAT_P010 = 104) with BT.2020 studio */
    {
        UINT16 bits[8 * 8 + 8 * 4];
        for (int i = 0; i < 64; i++) bits[i] = (UINT16)(940u << 6);     /* 10-bit studio white Y=940 */
        for (int i = 0; i < 32; i++) bits[64 + i] = (UINT16)(512u << 6);/* neutral Cb/Cr=512 */
        D3D11_TEXTURE2D_DESC td = { 8, 8, 1, 1, (DXGI_FORMAT)104 /* P010 */, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE, 0, 0 };
        D3D11_SUBRESOURCE_DATA sd = { bits, 8 * 2, 0 };
        ID3D11Texture2D *t = NULL; IDXGISurface *s = NULL; void *is = NULL;
        HRESULT chr = ID3D11Device_CreateTexture2D(d3ddev, &td, &sd, &t);
        if (SUCCEEDED(chr) && t) {
            ID3D11Texture2D_QueryInterface(t, &IID_IDXGISurface, (void **)&s);
            hr = pFromDxgi(dc2, &s, 1, 13 /* YCBCR_STUDIO_G2084_LEFT_P2020 */, 0, &is);
            CHECK(hr == S_OK && is != NULL, "P010 P2020 hr=%#lx", (unsigned long)hr);
            REL(is); REL(s); REL(t);
        }
    }

    /* 2C: 2-plane planar YCbCr (R8_UNORM + R8G8_UNORM) */
    {
        BYTE y_plane[8 * 8], uv_plane[4 * 4 * 2];
        memset(y_plane, 235, sizeof(y_plane));
        for (int i = 0; i < 16; i++) { uv_plane[i * 2] = 128; uv_plane[i * 2 + 1] = 128; }
        D3D11_TEXTURE2D_DESC tyd = { 8, 8, 1, 1, DXGI_FORMAT_R8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE, 0, 0 };
        D3D11_TEXTURE2D_DESC tuvd = { 4, 4, 1, 1, DXGI_FORMAT_R8G8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE, 0, 0 };
        D3D11_SUBRESOURCE_DATA syd = { y_plane, 8, 0 }, suvd = { uv_plane, 8, 0 };
        ID3D11Texture2D *ty = NULL, *tuv = NULL;
        IDXGISurface *surfs[2] = { NULL, NULL };
        void *is = NULL;
        ID3D11Device_CreateTexture2D(d3ddev, &tyd, &syd, &ty);
        ID3D11Device_CreateTexture2D(d3ddev, &tuvd, &suvd, &tuv);
        if (ty && tuv) {
            ID3D11Texture2D_QueryInterface(ty, &IID_IDXGISurface, (void **)&surfs[0]);
            ID3D11Texture2D_QueryInterface(tuv, &IID_IDXGISurface, (void **)&surfs[1]);
            hr = pFromDxgi(dc2, surfs, 2, 8 /* YCBCR_STUDIO_G22_LEFT_P709 */, 0, &is);
            CHECK(hr == S_OK && is != NULL, "2-plane R8+R8G8 YCbCr hr=%#lx", (unsigned long)hr);
            if (is) {
                D2D1_RECT_F b;
                CHECK(ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)is, &b) == S_OK &&
                      fabsf(b.right - 8.0f) < 0.1f && fabsf(b.bottom - 8.0f) < 0.1f,
                      "2-plane YCbCr bounds=(%.1f,%.1f,%.1f,%.1f)", b.left, b.top, b.right, b.bottom);
            }
            REL(is); REL(surfs[0]); REL(surfs[1]);
        }
        REL(ty); REL(tuv);
    }

    /* 2D: 3-plane planar YCbCr (3x R8_UNORM, I420) */
    {
        BYTE y_plane[8 * 8], u_plane[4 * 4], v_plane[4 * 4];
        memset(y_plane, 76, sizeof(y_plane));   /* BT.601 full-range red: Y~76, U~85, V~255 */
        memset(u_plane, 85, sizeof(u_plane));
        memset(v_plane, 255, sizeof(v_plane));
        D3D11_TEXTURE2D_DESC tyd = { 8, 8, 1, 1, DXGI_FORMAT_R8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE, 0, 0 };
        D3D11_TEXTURE2D_DESC tcd = { 4, 4, 1, 1, DXGI_FORMAT_R8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE, 0, 0 };
        D3D11_SUBRESOURCE_DATA syd = { y_plane, 8, 0 }, sud = { u_plane, 4, 0 }, svd = { v_plane, 4, 0 };
        ID3D11Texture2D *ty = NULL, *tu = NULL, *tv = NULL;
        IDXGISurface *surfs[3] = { NULL, NULL, NULL };
        void *is = NULL;
        ID3D11Device_CreateTexture2D(d3ddev, &tyd, &syd, &ty);
        ID3D11Device_CreateTexture2D(d3ddev, &tcd, &sud, &tu);
        ID3D11Device_CreateTexture2D(d3ddev, &tcd, &svd, &tv);
        if (ty && tu && tv) {
            ID3D11Texture2D_QueryInterface(ty, &IID_IDXGISurface, (void **)&surfs[0]);
            ID3D11Texture2D_QueryInterface(tu, &IID_IDXGISurface, (void **)&surfs[1]);
            ID3D11Texture2D_QueryInterface(tv, &IID_IDXGISurface, (void **)&surfs[2]);
            hr = pFromDxgi(dc2, surfs, 3, 7 /* YCBCR_FULL_G22_LEFT_P601 */, 0, &is);
            CHECK(hr == S_OK && is != NULL, "3-plane 3xR8 YCbCr hr=%#lx", (unsigned long)hr);
            if (is && rt_bmp && stg_tex) {
                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)rt_bmp);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                D2D1_COLOR_F blk = { 0, 0, 0, 1 };
                ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc, &blk);
                ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)is, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                ID3D11DeviceContext_CopyResource(d3dctx, (ID3D11Resource *)stg_tex, (ID3D11Resource *)rt_tex);
                D3D11_MAPPED_SUBRESOURCE ms;
                if (SUCCEEDED(ID3D11DeviceContext_Map(d3dctx, (ID3D11Resource *)stg_tex, 0, D3D11_MAP_READ, 0, &ms))) {
                    DWORD px = *(const DWORD *)ms.pData;
                    CHECK(((px >> 16) & 0xff) > 220 && ((px >> 8) & 0xff) < 30 && (px & 0xff) < 30,
                          "3-plane YCbCr red pixel=%08lx", (unsigned long)px);
                    ID3D11DeviceContext_Unmap(d3dctx, (ID3D11Resource *)stg_tex, 0);
                }
            }
            REL(is); REL(surfs[0]); REL(surfs[1]); REL(surfs[2]);
        }
        REL(ty); REL(tu); REL(tv);
    }

    /* 3: d2d1_list BoundsSink: GradientMesh + DrawGdiMetafile1(mf, NULL, &src_rect) */
    test_d2d1_list_bounds_on_dc(fac, dc, dc2);

    REL(rt_bmp); REL(rt_tex); REL(stg_tex);
done_d2d:
    REL(dc2); REL(dc); REL(d2dev); REL(fac); REL(dxgi); REL(d3dctx); REL(d3ddev);
}

/* ============================================================================
 * 4. uiautomation: C Pattern / TextRange APIs & UiaIAccessibleFromProvider
 * ============================================================================ */
static const GUID IID_IRawElProvSimple_ = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };
static const GUID IID_IRawElProvFrag_   = { 0xf7063da8, 0x8359, 0x439c, { 0x92, 0x97, 0xbb, 0xc5, 0x29, 0x9a, 0x7d, 0x87 } };
static const GUID IID_IInvokeProv_      = { 0x54fcb24b, 0xe18e, 0x47a2, { 0xb4, 0xd3, 0xec, 0xcb, 0xe7, 0x75, 0x99, 0xa2 } };
static const GUID IID_IToggleProv_      = { 0x56d00bd0, 0xc4f4, 0x433c, { 0xa8, 0x36, 0x1a, 0x52, 0xa5, 0x7e, 0x08, 0x92 } };
static const GUID IID_IValueProv_       = { 0xc7935180, 0x6fb3, 0x4201, { 0xb1, 0x74, 0x7d, 0xf7, 0x3a, 0xdb, 0xf6, 0x4a } };
static const GUID IID_IRangeValueProv_  = { 0x36dc7aef, 0x33e6, 0x4691, { 0xaf, 0xe1, 0x2b, 0xe7, 0x27, 0x4b, 0x3d, 0x33 } };
static const GUID IID_IGridProv_        = { 0xb17d6187, 0x0907, 0x464b, { 0xa1, 0x68, 0x0e, 0xf1, 0x7a, 0x15, 0x72, 0xb1 } };
static const GUID IID_ITextProv_        = { 0x3589c92c, 0x63f3, 0x4367, { 0x99, 0xbb, 0xad, 0xa6, 0x53, 0xb7, 0x7c, 0xf2 } };
static const GUID IID_ITextRangeProv_   = { 0x5347ad7b, 0xc355, 0x46f8, { 0xaf, 0xf5, 0x90, 0x90, 0x33, 0x58, 0x2f, 0x63 } };

typedef struct MockTextRange {
    const void *vtbl;
    LONG refs;
    int pos;
    void *enclosing;
} MockTextRange;

typedef struct MockProvider {
    const void *vtbl_simple;
    const void *vtbl_frag;
    const void *vtbl_invoke;
    const void *vtbl_toggle;
    const void *vtbl_value;
    const void *vtbl_range;
    const void *vtbl_grid;
    const void *vtbl_text;
    LONG refs;
    int invoked;
    int toggled;
    WCHAR value_buf[64];
    double range_val;
    int grid_r, grid_c;
    IUnknown *host_prov;
} MockProvider;

static MockTextRange *make_mock_tr(void *enclosing, int pos);

static HRESULT WINAPI tr_QI(MockTextRange *t, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ITextRangeProv_)) {
        InterlockedIncrement(&t->refs);
        *out = t;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tr_AddRef(MockTextRange *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI tr_Release(MockTextRange *t)
{
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) free(t);
    return (ULONG)r;
}
static HRESULT WINAPI tr_Clone(MockTextRange *t, void **out) { *out = make_mock_tr(t->enclosing, t->pos); return S_OK; }
static HRESULT WINAPI tr_Compare(MockTextRange *t, MockTextRange *o, BOOL *out) { *out = (o && t->pos == o->pos) ? TRUE : FALSE; return S_OK; }
static HRESULT WINAPI tr_CompareEndpoints(MockTextRange *t, int e1, MockTextRange *o, int e2, int *out) { (void)e1; (void)e2; *out = o ? (t->pos - o->pos) : 0; return S_OK; }
static HRESULT WINAPI tr_Expand(MockTextRange *t, int u) { (void)t; (void)u; return S_OK; }
static HRESULT WINAPI tr_FindAttr(MockTextRange *t, int a, VARIANT v, BOOL b, void **out) { (void)t; (void)a; (void)v; (void)b; *out = NULL; return S_OK; }
static HRESULT WINAPI tr_FindText(MockTextRange *t, BSTR s, BOOL b, BOOL ic, void **out) { (void)s; (void)b; (void)ic; *out = make_mock_tr(t->enclosing, t->pos + 1); return S_OK; }
static HRESULT WINAPI tr_GetAttr(MockTextRange *t, int a, VARIANT *out) { (void)t; (void)a; out->vt = VT_I4; out->lVal = 123; return S_OK; }
static HRESULT WINAPI tr_GetRects(MockTextRange *t, SAFEARRAY **out) { (void)t; *out = NULL; return S_OK; }
static HRESULT WINAPI tr_GetEnclosing(MockTextRange *t, void **out)
{
    IUnknown_AddRef((IUnknown *)t->enclosing);
    *out = t->enclosing;
    return S_OK;
}
static HRESULT WINAPI tr_GetText(MockTextRange *t, int maxLen, BSTR *out)
{
    (void)t; (void)maxLen;
    *out = SysAllocString(L"Hello UIA");
    return S_OK;
}
static HRESULT WINAPI tr_Move(MockTextRange *t, int u, int cnt, int *out) { (void)u; t->pos += cnt; *out = cnt; return S_OK; }
static HRESULT WINAPI tr_MoveEpUnit(MockTextRange *t, int ep, int u, int cnt, int *out) { (void)t; (void)ep; (void)u; *out = cnt; return S_OK; }
static HRESULT WINAPI tr_MoveEpRange(MockTextRange *t, int ep, MockTextRange *o, int ep2) { (void)ep; (void)ep2; if (o) t->pos = o->pos; return S_OK; }
static HRESULT WINAPI tr_Select(MockTextRange *t) { (void)t; return S_OK; }
static HRESULT WINAPI tr_AddSel(MockTextRange *t) { (void)t; return S_OK; }
static HRESULT WINAPI tr_RemSel(MockTextRange *t) { (void)t; return S_OK; }
static HRESULT WINAPI tr_Scroll(MockTextRange *t, BOOL top) { (void)t; (void)top; return S_OK; }
static HRESULT WINAPI tr_GetChildren(MockTextRange *t, SAFEARRAY **out) { (void)t; *out = NULL; return S_OK; }

static const void *const g_tr_vtbl[] = {
    (void *)tr_QI, (void *)tr_AddRef, (void *)tr_Release,
    (void *)tr_Clone, (void *)tr_Compare, (void *)tr_CompareEndpoints,
    (void *)tr_Expand, (void *)tr_FindAttr, (void *)tr_FindText,
    (void *)tr_GetAttr, (void *)tr_GetRects, (void *)tr_GetEnclosing,
    (void *)tr_GetText, (void *)tr_Move, (void *)tr_MoveEpUnit,
    (void *)tr_MoveEpRange, (void *)tr_Select, (void *)tr_AddSel,
    (void *)tr_RemSel, (void *)tr_Scroll, (void *)tr_GetChildren
};

static MockTextRange *make_mock_tr(void *enclosing, int pos)
{
    MockTextRange *r = (MockTextRange *)calloc(1, sizeof(*r));
    r->vtbl = g_tr_vtbl;
    r->refs = 1;
    r->pos = pos;
    r->enclosing = enclosing;
    return r;
}

static HRESULT WINAPI mp_QI(MockProvider *m, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IRawElProvSimple_)) *out = &m->vtbl_simple;
    else if (IsEqualGUID(iid, &IID_IRawElProvFrag_)) *out = &m->vtbl_frag;
    else if (IsEqualGUID(iid, &IID_IInvokeProv_)) *out = &m->vtbl_invoke;
    else if (IsEqualGUID(iid, &IID_IToggleProv_)) *out = &m->vtbl_toggle;
    else if (IsEqualGUID(iid, &IID_IValueProv_)) *out = &m->vtbl_value;
    else if (IsEqualGUID(iid, &IID_IRangeValueProv_)) *out = &m->vtbl_range;
    else if (IsEqualGUID(iid, &IID_IGridProv_)) *out = &m->vtbl_grid;
    else if (IsEqualGUID(iid, &IID_ITextProv_)) *out = &m->vtbl_text;
    else { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&m->refs);
    return S_OK;
}
static ULONG WINAPI mp_AddRef(MockProvider *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mp_Release(MockProvider *m) { return (ULONG)InterlockedDecrement(&m->refs); }

#define MP_FROM(iface_field, p) ((MockProvider *)((char *)(p) - offsetof(MockProvider, iface_field)))
static HRESULT WINAPI mp_frag_QI(void *p, REFIID i, void **o) { return mp_QI(MP_FROM(vtbl_frag, p), i, o); }
static ULONG WINAPI mp_frag_AR(void *p) { return mp_AddRef(MP_FROM(vtbl_frag, p)); }
static ULONG WINAPI mp_frag_RL(void *p) { return mp_Release(MP_FROM(vtbl_frag, p)); }
static HRESULT WINAPI mp_frag_Navigate(void *p, int dir, void **o)
{
    MockProvider *m = MP_FROM(vtbl_frag, p);
    if (dir == 1 /* NextSibling */ || dir == 3 /* FirstChild */) {
        mp_AddRef(m);
        *o = &m->vtbl_frag; /* Deliberately cyclic to test cycle termination */
        return S_OK;
    }
    *o = NULL;
    return S_OK;
}
static HRESULT WINAPI mp_frag_GetRuntimeId(void *p, SAFEARRAY **o) { (void)p; *o = NULL; return S_OK; }
static HRESULT WINAPI mp_frag_GetBBox(void *p, double *o) { (void)p; o[0] = 10; o[1] = 20; o[2] = 30; o[3] = 40; return S_OK; }
static HRESULT WINAPI mp_frag_GetEmbed(void *p, SAFEARRAY **o) { (void)p; *o = NULL; return S_OK; }
static HRESULT WINAPI mp_frag_SetFocus(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI mp_frag_GetRoot(void *p, void **o) { (void)p; *o = NULL; return S_OK; }
static const void *const g_mp_frag[] = {
    (void *)mp_frag_QI, (void *)mp_frag_AR, (void *)mp_frag_RL,
    (void *)mp_frag_Navigate, (void *)mp_frag_GetRuntimeId, (void *)mp_frag_GetBBox,
    (void *)mp_frag_GetEmbed, (void *)mp_frag_SetFocus, (void *)mp_frag_GetRoot
};

static HRESULT WINAPI mp_inv_QI(void *p, REFIID i, void **o) { return mp_QI(MP_FROM(vtbl_invoke, p), i, o); }
static ULONG WINAPI mp_inv_AR(void *p) { return mp_AddRef(MP_FROM(vtbl_invoke, p)); }
static ULONG WINAPI mp_inv_RL(void *p) { return mp_Release(MP_FROM(vtbl_invoke, p)); }
static HRESULT WINAPI mp_inv_Invoke(void *p) { MP_FROM(vtbl_invoke, p)->invoked++; return S_OK; }

static HRESULT WINAPI mp_tog_QI(void *p, REFIID i, void **o) { return mp_QI(MP_FROM(vtbl_toggle, p), i, o); }
static ULONG WINAPI mp_tog_AR(void *p) { return mp_AddRef(MP_FROM(vtbl_toggle, p)); }
static ULONG WINAPI mp_tog_RL(void *p) { return mp_Release(MP_FROM(vtbl_toggle, p)); }
static HRESULT WINAPI mp_tog_Toggle(void *p) { MP_FROM(vtbl_toggle, p)->toggled++; return S_OK; }
static HRESULT WINAPI mp_tog_State(void *p, int *o) { *o = MP_FROM(vtbl_toggle, p)->toggled & 1; return S_OK; }

static HRESULT WINAPI mp_val_QI(void *p, REFIID i, void **o) { return mp_QI(MP_FROM(vtbl_value, p), i, o); }
static ULONG WINAPI mp_val_AR(void *p) { return mp_AddRef(MP_FROM(vtbl_value, p)); }
static ULONG WINAPI mp_val_RL(void *p) { return mp_Release(MP_FROM(vtbl_value, p)); }
static HRESULT WINAPI mp_val_SetValue(void *p, const WCHAR *v) { lstrcpynW(MP_FROM(vtbl_value, p)->value_buf, v ? v : L"", 64); return S_OK; }
static HRESULT WINAPI mp_val_GetValue(void *p, BSTR *o) { *o = SysAllocString(MP_FROM(vtbl_value, p)->value_buf); return S_OK; }
static HRESULT WINAPI mp_val_IsRO(void *p, BOOL *o) { (void)p; *o = FALSE; return S_OK; }

static HRESULT WINAPI mp_rng_QI(void *p, REFIID i, void **o) { return mp_QI(MP_FROM(vtbl_range, p), i, o); }
static ULONG WINAPI mp_rng_AR(void *p) { return mp_AddRef(MP_FROM(vtbl_range, p)); }
static ULONG WINAPI mp_rng_RL(void *p) { return mp_Release(MP_FROM(vtbl_range, p)); }
static HRESULT WINAPI mp_rng_SetValue(void *p, double v) { MP_FROM(vtbl_range, p)->range_val = v; return S_OK; }

static HRESULT WINAPI mp_grd_QI(void *p, REFIID i, void **o) { return mp_QI(MP_FROM(vtbl_grid, p), i, o); }
static ULONG WINAPI mp_grd_AR(void *p) { return mp_AddRef(MP_FROM(vtbl_grid, p)); }
static ULONG WINAPI mp_grd_RL(void *p) { return mp_Release(MP_FROM(vtbl_grid, p)); }
static HRESULT WINAPI mp_grd_GetItem(void *p, int r, int c, void **o)
{
    MockProvider *m = MP_FROM(vtbl_grid, p);
    m->grid_r = r; m->grid_c = c;
    mp_AddRef(m);
    *o = &m->vtbl_simple;
    return S_OK;
}

static HRESULT WINAPI mp_txt_QI(void *p, REFIID i, void **o) { return mp_QI(MP_FROM(vtbl_text, p), i, o); }
static ULONG WINAPI mp_txt_AR(void *p) { return mp_AddRef(MP_FROM(vtbl_text, p)); }
static ULONG WINAPI mp_txt_RL(void *p) { return mp_Release(MP_FROM(vtbl_text, p)); }
static HRESULT WINAPI mp_txt_GetSel(void *p, SAFEARRAY **o)
{
    MockProvider *m = MP_FROM(vtbl_text, p);
    SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
    LONG idx = 0;
    MockTextRange *tr = make_mock_tr(&m->vtbl_simple, 5);
    SafeArrayPutElement(sa, &idx, tr);
    tr_Release(tr);
    *o = sa;
    return S_OK;
}
static HRESULT WINAPI mp_txt_GetVis(void *p, SAFEARRAY **o) { return mp_txt_GetSel(p, o); }
static HRESULT WINAPI mp_txt_FromChild(void *p, void *ch, void **o) { (void)ch; *o = make_mock_tr(&MP_FROM(vtbl_text, p)->vtbl_simple, 3); return S_OK; }
static HRESULT WINAPI mp_txt_FromPoint(void *p, double x, double y, void **o) { (void)x; (void)y; *o = make_mock_tr(&MP_FROM(vtbl_text, p)->vtbl_simple, 7); return S_OK; }
static HRESULT WINAPI mp_txt_DocRange(void *p, void **o) { *o = make_mock_tr(&MP_FROM(vtbl_text, p)->vtbl_simple, 0); return S_OK; }
static HRESULT WINAPI mp_txt_SuppSel(void *p, int *o) { (void)p; *o = 1; return S_OK; }

static HRESULT WINAPI mp_GetOpts(MockProvider *m, int *o) { (void)m; *o = 2; return S_OK; }
static HRESULT WINAPI mp_GetPattern(MockProvider *m, int pid, IUnknown **o)
{
    *o = NULL;
    if (pid == 10000) return mp_QI(m, &IID_IInvokeProv_, (void **)o);
    if (pid == 10015) return mp_QI(m, &IID_IToggleProv_, (void **)o);
    if (pid == 10002) return mp_QI(m, &IID_IValueProv_, (void **)o);
    if (pid == 10003) return mp_QI(m, &IID_IRangeValueProv_, (void **)o);
    if (pid == 10006) return mp_QI(m, &IID_IGridProv_, (void **)o);
    if (pid == 10014) return mp_QI(m, &IID_ITextProv_, (void **)o);
    return S_OK;
}
static HRESULT WINAPI mp_GetProp(MockProvider *m, int pid, VARIANT *o)
{
    (void)m;
    VariantInit(o);
    if (pid == 30005 /* Name */) { o->vt = VT_BSTR; o->bstrVal = SysAllocString(L"MockButton"); }
    else if (pid == 30003 /* ControlType */) { o->vt = VT_I4; o->lVal = 50000 /* Button */; }
    else if (pid == 30045 /* Value_Value */) { o->vt = VT_BSTR; o->bstrVal = SysAllocString(m->value_buf); }
    return S_OK;
}
static HRESULT WINAPI mp_GetHost(MockProvider *m, void **o)
{
    if (m->host_prov) {
        IUnknown_AddRef(m->host_prov);
        *o = m->host_prov;
    } else {
        *o = NULL;
    }
    return S_OK;
}

static const void *const g_mp_simple[] = { (void *)mp_QI, (void *)mp_AddRef, (void *)mp_Release, (void *)mp_GetOpts, (void *)mp_GetPattern, (void *)mp_GetProp, (void *)mp_GetHost };
static const void *const g_mp_invoke[] = { (void *)mp_inv_QI, (void *)mp_inv_AR, (void *)mp_inv_RL, (void *)mp_inv_Invoke };
static const void *const g_mp_toggle[] = { (void *)mp_tog_QI, (void *)mp_tog_AR, (void *)mp_tog_RL, (void *)mp_tog_Toggle, (void *)mp_tog_State };
static const void *const g_mp_value[]  = { (void *)mp_val_QI, (void *)mp_val_AR, (void *)mp_val_RL, (void *)mp_val_SetValue, (void *)mp_val_GetValue, (void *)mp_val_IsRO };
static const void *const g_mp_range[]  = { (void *)mp_rng_QI, (void *)mp_rng_AR, (void *)mp_rng_RL, (void *)mp_rng_SetValue };
static const void *const g_mp_grid[]   = { (void *)mp_grd_QI, (void *)mp_grd_AR, (void *)mp_grd_RL, (void *)mp_grd_GetItem };
static const void *const g_mp_text[]   = { (void *)mp_txt_QI, (void *)mp_txt_AR, (void *)mp_txt_RL, (void *)mp_txt_GetSel, (void *)mp_txt_GetVis, (void *)mp_txt_FromChild, (void *)mp_txt_FromPoint, (void *)mp_txt_DocRange, (void *)mp_txt_SuppSel };

static void test_uiautomation(void)
{
    HMODULE uia = LoadLibraryA("uiautomationcore.dll");
    CHECK(uia != NULL, "LoadLibrary(uiautomationcore.dll)");
    if (!uia) return;

    typedef HRESULT (WINAPI *pfn_NodeFromProv)(void *, void **);
    typedef BOOL (WINAPI *pfn_NodeRel)(void *);
    typedef HRESULT (WINAPI *pfn_GetPat)(void *, int, void **);
    typedef BOOL (WINAPI *pfn_PatRel)(void *);
    typedef BOOL (WINAPI *pfn_TrRel)(void *);
    typedef HRESULT (WINAPI *pfn_Invoke)(void *);
    typedef HRESULT (WINAPI *pfn_Toggle)(void *);
    typedef HRESULT (WINAPI *pfn_ValSet)(void *, const WCHAR *);
    typedef HRESULT (WINAPI *pfn_RngSet)(void *, double);
    typedef HRESULT (WINAPI *pfn_GridGet)(void *, int, int, void **);
    typedef HRESULT (WINAPI *pfn_TxtDoc)(void *, void **);
    typedef HRESULT (WINAPI *pfn_TxtSupp)(void *, int *);
    typedef HRESULT (WINAPI *pfn_TxtSel)(void *, SAFEARRAY **);
    typedef HRESULT (WINAPI *pfn_TxtFromChild)(void *, void *, void **);
    typedef HRESULT (WINAPI *pfn_TrText)(void *, int, BSTR *);
    typedef HRESULT (WINAPI *pfn_TrClone)(void *, void **);
    typedef HRESULT (WINAPI *pfn_TrCmp)(void *, void *, BOOL *);
    typedef HRESULT (WINAPI *pfn_TrMove)(void *, int, int, int *);
    typedef HRESULT (WINAPI *pfn_TrEnc)(void *, void **);
    typedef HRESULT (WINAPI *pfn_IAccFromProv)(void *, DWORD, IAccessible **, VARIANT *);

    pfn_NodeFromProv pNodeFromProv = (pfn_NodeFromProv)(void *)GetProcAddress(uia, "UiaNodeFromProvider");
    pfn_NodeRel pNodeRel = (pfn_NodeRel)(void *)GetProcAddress(uia, "UiaNodeRelease");
    pfn_GetPat pGetPat = (pfn_GetPat)(void *)GetProcAddress(uia, "UiaGetPatternProvider");
    pfn_PatRel pPatRel = (pfn_PatRel)(void *)GetProcAddress(uia, "UiaPatternRelease");
    pfn_TrRel pTrRel = (pfn_TrRel)(void *)GetProcAddress(uia, "UiaTextRangeRelease");
    pfn_Invoke pInvoke = (pfn_Invoke)(void *)GetProcAddress(uia, "InvokePattern_Invoke");
    pfn_Toggle pToggle = (pfn_Toggle)(void *)GetProcAddress(uia, "TogglePattern_Toggle");
    pfn_ValSet pValSet = (pfn_ValSet)(void *)GetProcAddress(uia, "ValuePattern_SetValue");
    pfn_RngSet pRngSet = (pfn_RngSet)(void *)GetProcAddress(uia, "RangeValuePattern_SetValue");
    pfn_GridGet pGridGet = (pfn_GridGet)(void *)GetProcAddress(uia, "GridPattern_GetItem");
    pfn_TxtDoc pTxtDoc = (pfn_TxtDoc)(void *)GetProcAddress(uia, "TextPattern_get_DocumentRange");
    pfn_TxtSupp pTxtSupp = (pfn_TxtSupp)(void *)GetProcAddress(uia, "TextPattern_get_SupportedTextSelection");
    pfn_TxtSel pTxtSel = (pfn_TxtSel)(void *)GetProcAddress(uia, "TextPattern_GetSelection");
    pfn_TxtFromChild pTxtFromChild = (pfn_TxtFromChild)(void *)GetProcAddress(uia, "TextPattern_RangeFromChild");
    pfn_TrText pTrText = (pfn_TrText)(void *)GetProcAddress(uia, "TextRange_GetText");
    pfn_TrClone pTrClone = (pfn_TrClone)(void *)GetProcAddress(uia, "TextRange_Clone");
    pfn_TrCmp pTrCmp = (pfn_TrCmp)(void *)GetProcAddress(uia, "TextRange_Compare");
    pfn_TrMove pTrMove = (pfn_TrMove)(void *)GetProcAddress(uia, "TextRange_Move");
    pfn_TrEnc pTrEnc = (pfn_TrEnc)(void *)GetProcAddress(uia, "TextRange_GetEnclosingElement");
    pfn_IAccFromProv pIAccFromProv = (pfn_IAccFromProv)(void *)GetProcAddress(uia, "UiaIAccessibleFromProvider");

    CHECK(pNodeFromProv && pGetPat && pInvoke && pToggle && pValSet && pRngSet && pGridGet && pTxtDoc && pTrText && pIAccFromProv,
          "uiautomationcore exports");

    MockProvider mp;
    memset(&mp, 0, sizeof(mp));
    mp.vtbl_simple = g_mp_simple;
    mp.vtbl_frag   = g_mp_frag;
    mp.vtbl_invoke = g_mp_invoke;
    mp.vtbl_toggle = g_mp_toggle;
    mp.vtbl_value  = g_mp_value;
    mp.vtbl_range  = g_mp_range;
    mp.vtbl_grid   = g_mp_grid;
    mp.vtbl_text   = g_mp_text;
    mp.refs = 1;

    void *hnode = NULL;
    HRESULT hr = pNodeFromProv(&mp.vtbl_simple, &hnode);
    CHECK(hr == S_OK && hnode != NULL, "UiaNodeFromProvider hr=%#lx", (unsigned long)hr);
    if (hnode) {
        void *hinv = NULL, *htog = NULL, *hval = NULL, *hrng = NULL, *hgrd = NULL, *htxt = NULL;
        CHECK(pGetPat(hnode, 10000, &hinv) == S_OK && hinv, "GetPattern Invoke");
        CHECK(pInvoke(hinv) == S_OK && mp.invoked == 1, "InvokePattern_Invoke invoked=%d", mp.invoked);
        if (hinv) pPatRel(hinv);

        CHECK(pGetPat(hnode, 10015, &htog) == S_OK && htog, "GetPattern Toggle");
        CHECK(pToggle(htog) == S_OK && mp.toggled == 1, "TogglePattern_Toggle toggled=%d", mp.toggled);
        if (htog) pPatRel(htog);

        CHECK(pGetPat(hnode, 10002, &hval) == S_OK && hval, "GetPattern Value");
        CHECK(pValSet(hval, L"hello1440") == S_OK && wcscmp(mp.value_buf, L"hello1440") == 0, "ValuePattern_SetValue");
        if (hval) pPatRel(hval);

        CHECK(pGetPat(hnode, 10003, &hrng) == S_OK && hrng, "GetPattern RangeValue");
        CHECK(pRngSet(hrng, 42.5) == S_OK && fabs(mp.range_val - 42.5) < 1e-6, "RangeValuePattern_SetValue");
        if (hrng) pPatRel(hrng);

        CHECK(pGetPat(hnode, 10006, &hgrd) == S_OK && hgrd, "GetPattern Grid");
        void *hitem = NULL;
        CHECK(pGridGet(hgrd, 2, 3, &hitem) == S_OK && hitem != NULL && mp.grid_r == 2 && mp.grid_c == 3, "GridPattern_GetItem");
        if (hitem) pNodeRel(hitem);
        if (hgrd) pPatRel(hgrd);

        CHECK(pGetPat(hnode, 10014, &htxt) == S_OK && htxt, "GetPattern Text");
        int supp = 0;
        CHECK(pTxtSupp(htxt, &supp) == S_OK && supp == 1, "TextPattern_get_SupportedTextSelection supp=%d", supp);
        void *htr = NULL, *htr2 = NULL;
        CHECK(pTxtDoc(htxt, &htr) == S_OK && htr != NULL, "TextPattern_get_DocumentRange");
        if (htr) {
            BSTR txt = NULL;
            CHECK(pTrText(htr, -1, &txt) == S_OK && txt && wcscmp(txt, L"Hello UIA") == 0, "TextRange_GetText");
            if (txt) SysFreeString(txt);
            CHECK(pTrClone(htr, &htr2) == S_OK && htr2 != NULL, "TextRange_Clone");
            if (htr2) {
                BOOL same = FALSE;
                CHECK(pTrCmp(htr, htr2, &same) == S_OK && same == TRUE, "TextRange_Compare same");
                int moved = 0;
                CHECK(pTrMove(htr2, 0, 4, &moved) == S_OK && moved == 4, "TextRange_Move");
                same = TRUE;
                CHECK(pTrCmp(htr, htr2, &same) == S_OK && same == FALSE, "TextRange_Compare diff after move");
                pTrRel(htr2);
            }
            void *henc = NULL;
            CHECK(pTrEnc(htr, &henc) == S_OK && henc != NULL, "TextRange_GetEnclosingElement");
            if (henc) pNodeRel(henc);
            pTrRel(htr);
        }
        SAFEARRAY *sel_sa = NULL;
        CHECK(pTxtSel(htxt, &sel_sa) == S_OK && sel_sa != NULL, "TextPattern_GetSelection");
        if (sel_sa) {
            LONG lb = 0, ub = -1;
            SafeArrayGetLBound(sel_sa, 1, &lb);
            SafeArrayGetUBound(sel_sa, 1, &ub);
            CHECK(ub >= lb, "TextPattern_GetSelection non-empty");
            SafeArrayDestroy(sel_sa);
        }
        if (pTxtFromChild) {
            void *bad_tr = (void *)(uintptr_t)0xdead;
            CHECK(pTxtFromChild(htxt, NULL, &bad_tr) == E_INVALIDARG && bad_tr == NULL,
                  "TextPattern_RangeFromChild(NULL) -> E_INVALIDARG");
        }
        if (htxt) pPatRel(htxt);
        pNodeRel(hnode);
    }

    /* UiaIAccessibleFromProvider (hostless orphaned fragment vs hosted provider) */
    typedef HRESULT (WINAPI *pfn_HostFromHwnd)(HWND, void **);
    pfn_HostFromHwnd pHostFromHwnd = (pfn_HostFromHwnd)(void *)GetProcAddress(uia, "UiaHostProviderFromHwnd");
    IAccessible *acc = NULL;
    VARIANT varChild;
    VariantInit(&varChild);
    CHECK(pIAccFromProv(&mp.vtbl_simple, 0x99, &acc, &varChild) == E_INVALIDARG && !acc, "UiaIAccessibleFromProvider bad flags");
    /* Hostless / rootless fragment: bridge returns S_OK but MSAA getters/DoDefaultAction fail without invoking */
    hr = pIAccFromProv(&mp.vtbl_simple, 0, &acc, &varChild);
    CHECK(hr == S_OK && acc != NULL && varChild.vt == VT_I4 && varChild.lVal == 0,
          "UiaIAccessibleFromProvider(hostless) hr=%#lx", (unsigned long)hr);
    if (acc) {
        BSTR nm0 = NULL;
        VARIANT rl0; VariantInit(&rl0);
        int inv0 = mp.invoked;
        CHECK(FAILED(acc->lpVtbl->get_accName(acc, varChild, &nm0)) && nm0 == NULL, "hostless get_accName fails");
        CHECK(FAILED(acc->lpVtbl->get_accRole(acc, varChild, &rl0)) && rl0.vt == VT_EMPTY, "hostless get_accRole fails");
        CHECK(FAILED(acc->lpVtbl->accDoDefaultAction(acc, varChild)) && mp.invoked == inv0, "hostless accDoDefaultAction no invoke");
        REL(acc);
        acc = NULL;
    }
    HWND uia_hw = CreateWindowExW(0, L"STATIC", L"UiaHost", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (uia_hw && pHostFromHwnd) pHostFromHwnd(uia_hw, (void **)&mp.host_prov);
    VariantInit(&varChild);
    hr = pIAccFromProv(&mp.vtbl_simple, 0, &acc, &varChild);
    CHECK(hr == S_OK && acc != NULL && varChild.vt == VT_I4 && varChild.lVal == 0,
          "UiaIAccessibleFromProvider hr=%#lx acc=%p vt=%u", (unsigned long)hr, (void *)acc, varChild.vt);
    if (acc) {
        BSTR name = NULL;
        hr = acc->lpVtbl->get_accName(acc, varChild, &name);
        CHECK(hr == S_OK && name && wcscmp(name, L"MockButton") == 0, "IAccessible::get_accName hr=%#lx", (unsigned long)hr);
        if (name) SysFreeString(name);
        VARIANT role;
        VariantInit(&role);
        hr = acc->lpVtbl->get_accRole(acc, varChild, &role);
        CHECK(hr == S_OK && role.vt == VT_I4 && role.lVal == ROLE_SYSTEM_PUSHBUTTON, "IAccessible::get_accRole=%ld", role.lVal);
        int prev_inv = mp.invoked;
        hr = acc->lpVtbl->accDoDefaultAction(acc, varChild);
        CHECK(hr == S_OK && mp.invoked == prev_inv + 1, "IAccessible::accDoDefaultAction invoked=%d", mp.invoked);

        /* Non-self varChild must zero *pszName before returning E_INVALIDARG */
        VARIANT non_self;
        VariantInit(&non_self);
        non_self.vt = VT_I4;
        non_self.lVal = 99;
        BSTR stale = (BSTR)(uintptr_t)0x1234;
        hr = acc->lpVtbl->get_accName(acc, non_self, &stale);
        CHECK(hr == E_INVALIDARG && stale == NULL, "get_accName(non-self) zeroes out-param hr=%#lx", (unsigned long)hr);

        /* Cyclic Navigate(FirstChild/NextSibling) must terminate cleanly */
        LONG ccnt = -1;
        hr = acc->lpVtbl->get_accChildCount(acc, &ccnt);
        CHECK(hr == S_OK && ccnt == 1, "get_accChildCount cyclic terminates hr=%#lx cnt=%ld", (unsigned long)hr, ccnt);
        VARIANT ch2;
        VariantInit(&ch2); ch2.vt = VT_I4; ch2.lVal = 2;
        IDispatch *disp2 = (IDispatch *)(uintptr_t)0x1234;
        hr = acc->lpVtbl->get_accChild(acc, ch2, &disp2);
        CHECK(hr == S_FALSE && disp2 == NULL, "get_accChild(2) cyclic terminates hr=%#lx", (unsigned long)hr);

        REL(acc);
    }
    if (mp.host_prov) { IUnknown_Release(mp.host_prov); mp.host_prov = NULL; }
    if (uia_hw) DestroyWindow(uia_hw);
}

/* ============================================================================
 * 5. shell32_ui: InitNetworkAddressControl + msctls_netaddress NCM_* messages
 * ============================================================================ */
#ifndef NCM_GETADDRESS
#define NCM_GETADDRESS (WM_USER + 1)
#define NCM_SETALLOWTYPE (WM_USER + 2)
#define NCM_GETALLOWTYPE (WM_USER + 3)
#define NCM_DISPLAYERRORTIP (WM_USER + 4)
#endif

typedef struct MY_NET_ADDRESS_INFO {
    int Format;
    union {
        struct {
            WCHAR Address[256];
            WCHAR Port[6];
        } NamedAddress;
        SOCKADDR_IN Ipv4Address;
        SOCKADDR_IN6 Ipv6Address;
        BYTE raw[524];
    };
} MY_NET_ADDRESS_INFO;

typedef struct MY_NC_ADDRESS {
    MY_NET_ADDRESS_INFO *pAddrInfo;
    USHORT PortNumber;
    BYTE PrefixLength;
} MY_NC_ADDRESS;

static void test_netaddress_control(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibrary(shell32.dll)");
    if (!sh32) return;
    typedef BOOL (WINAPI *pfn_InitNetAddr)(void);
    pfn_InitNetAddr pInit = (pfn_InitNetAddr)(void *)GetProcAddress(sh32, "InitNetworkAddressControl");
    CHECK(pInit != NULL, "InitNetworkAddressControl export");
    if (!pInit) return;

    CHECK(pInit() == TRUE, "InitNetworkAddressControl first call");
    CHECK(pInit() == TRUE, "InitNetworkAddressControl idempotent second call");

    HWND parent = CreateWindowExW(0, L"STATIC", L"p", WS_POPUP, 0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND hwnd = CreateWindowExW(0, L"msctls_netaddress", L"", WS_CHILD, 0, 0, 180, 24, parent, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowW(msctls_netaddress) gle=%lu", GetLastError());
    if (hwnd) {
        CHECK(SendMessageW(hwnd, NCM_GETALLOWTYPE, 0, 0) == 0x109, "default allowtype == 0x109 (Win11 26100)");
        CHECK(SendMessageW(hwnd, NCM_SETALLOWTYPE, 0, 0) == TRUE, "NCM_SETALLOWTYPE(0) returns TRUE");

        MY_NET_ADDRESS_INFO info;
        MY_NC_ADDRESS nc;
        memset(&info, 0, sizeof(info));
        memset(&nc, 0, sizeof(nc));
        nc.pAddrInfo = &info;
        SetWindowTextW(hwnd, L"192.168.1.42");
        LRESULT r = SendMessageW(hwnd, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(FAILED((HRESULT)r), "NCM_GETADDRESS fails when allowtype==0 r=%#lx", (unsigned long)r);

        DWORD allow = NET_STRING_IPV4_ADDRESS | NET_STRING_IPV4_SERVICE | NET_STRING_NAMED_ADDRESS;
        CHECK(SendMessageW(hwnd, NCM_SETALLOWTYPE, allow, 0) == TRUE, "NCM_SETALLOWTYPE returns TRUE");
        CHECK((DWORD)SendMessageW(hwnd, NCM_GETALLOWTYPE, 0, 0) == allow, "NCM_GETALLOWTYPE matches");

        memset(&info, 0, sizeof(info));
        r = SendMessageW(hwnd, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(r == S_OK && info.Format == NET_ADDRESS_IPV4, "NCM_GETADDRESS IPv4 r=%#lx fmt=%d", (unsigned long)r, info.Format);

        SetWindowTextW(hwnd, L"10.20.30.40:8080");
        memset(&info, 0, sizeof(info));
        nc.PortNumber = 0;
        r = SendMessageW(hwnd, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(r == S_OK && info.Format == NET_ADDRESS_IPV4 && nc.PortNumber == 8080,
              "NCM_GETADDRESS IPv4:port r=%#lx port=%u", (unsigned long)r, nc.PortNumber);

        SetWindowTextW(hwnd, L"example.com");
        memset(&info, 0, sizeof(info));
        r = SendMessageW(hwnd, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(r == S_OK && info.Format == NET_ADDRESS_DNS_NAME && wcscmp(info.NamedAddress.Address, L"example.com") == 0,
              "NCM_GETADDRESS DNS r=%#lx fmt=%d", (unsigned long)r, info.Format);

        SetWindowTextW(hwnd, L"bad host!!!");
        r = SendMessageW(hwnd, NCM_GETADDRESS, 0, (LPARAM)&nc);
        CHECK(FAILED((HRESULT)r), "NCM_GETADDRESS invalid host fails");
        SendMessageW(hwnd, NCM_DISPLAYERRORTIP, 0, 0);

        DestroyWindow(hwnd);
    }
    if (parent) DestroyWindow(parent);
}

/* ============================================================================
 * 6. shell_ext: AssocCreateForClasses multi-class fallback
 * ============================================================================ */
typedef struct MY_ASSOC_ELEM {
    int ac;
    HKEY hkClass;
    const WCHAR *pszClass;
} MY_ASSOC_ELEM;

static const GUID IID_IQueryAssoc_ = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe, 0xe6, 0x00, 0x00, 0xf8, 0x05, 0xca, 0x57 } };

static void test_assoc_create_for_classes(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    if (!sh32) return;
    typedef HRESULT (WINAPI *pfn_AssocCreateForClasses)(const MY_ASSOC_ELEM *, ULONG, REFIID, void **);
    pfn_AssocCreateForClasses pAssoc = (pfn_AssocCreateForClasses)(void *)GetProcAddress(sh32, "AssocCreateForClasses");
    CHECK(pAssoc != NULL, "AssocCreateForClasses export");
    if (!pAssoc) return;

    /* Create temporary HKCU\Software\Classes\TitaniaTestAssoc1440\shell\open\command */
    HKEY hk = NULL;
    const WCHAR *sub = L"Software\\Classes\\TitaniaTestAssoc1440\\shell\\open\\command";
    LONG rr = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rr == ERROR_SUCCESS && hk, "RegCreateKeyExW test progid rr=%ld", rr);
    if (hk) {
        const WCHAR *cmd = L"\"C:\\titania_test_viewer.exe\" \"%1\"";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)cmd, (DWORD)((wcslen(cmd) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    MY_ASSOC_ELEM els[3] = {
        { 2 /* ASSOC_PROGID_STR */, NULL, L"TitaniaMissingProgId_1440_XYZ" },
        { 2 /* ASSOC_PROGID_STR */, NULL, L"TitaniaTestAssoc1440" },
        { 9 /* ASSOC_STAR */,       NULL, NULL }
    };
    IQueryAssociations *qa = NULL;
    HRESULT hr = pAssoc(els, 3, &IID_IQueryAssoc_, (void **)&qa);
    CHECK(hr == S_OK && qa != NULL, "AssocCreateForClasses(3) hr=%#lx", (unsigned long)hr);
    if (qa) {
        DWORD sz = 0;
        hr = qa->lpVtbl->GetString(qa, 0, ASSOCSTR_COMMAND, L"open", NULL, &sz);
        CHECK(hr == S_FALSE && sz > 10, "GetString size query fallback hr=%#lx sz=%lu", (unsigned long)hr, (unsigned long)sz);

        WCHAR buf[256];
        DWORD len = 256;
        memset(buf, 0, sizeof(buf));
        hr = qa->lpVtbl->GetString(qa, 0, ASSOCSTR_COMMAND, L"open", buf, &len);
        CHECK(hr == S_OK && wcsstr(buf, L"titania_test_viewer.exe") != NULL,
              "GetString fallback rgClasses[0]->[1] hr=%#lx buf='%ls'", (unsigned long)hr, buf);

        HKEY outk = NULL;
        hr = qa->lpVtbl->GetKey(qa, 0, ASSOCKEY_SHELLEXECCLASS, L"open", &outk);
        CHECK(hr == S_OK && outk != NULL, "GetKey fallback hr=%#lx", (unsigned long)hr);
        if (outk) RegCloseKey(outk);

        /* GetData with len == NULL returns S_OK for HKCU\Software\Classes ProgID (Win11 26100) */
        hr = qa->lpVtbl->GetData(qa, 0, 4 /* ASSOCDATA_HASPERUSERASSOC */, NULL, NULL, NULL);
        CHECK(hr == S_OK, "GetData(HASPERUSERASSOC, len=NULL) hr=%#lx", (unsigned long)hr);

        /* GetEnum with NULL out -> E_POINTER; valid out -> zeroes *out and returns E_NOTIMPL */
        CHECK(qa->lpVtbl->GetEnum(qa, 0, 0, NULL, &IID_IUnknown, NULL) == E_POINTER, "GetEnum(NULL out) -> E_POINTER");
        void *enu = (void *)(uintptr_t)0x1234;
        CHECK(qa->lpVtbl->GetEnum(qa, 0, 0, NULL, &IID_IUnknown, &enu) == E_NOTIMPL && enu == NULL,
              "GetEnum zeroes out-param");

        REL(qa);
    }

    /* Small-buffer GetString on rgClasses[0] must return 0x8007007A + need without falling through to rgClasses[1] */
    {
        HKEY hk2 = NULL;
        const WCHAR *sub2 = L"Software\\Classes\\TitaniaTestAssoc1440_B\\shell\\open\\command";
        if (RegCreateKeyExW(HKEY_CURRENT_USER, sub2, 0, NULL, 0, KEY_WRITE, NULL, &hk2, NULL) == ERROR_SUCCESS && hk2) {
            const WCHAR *cmd2 = L"X";
            RegSetValueExW(hk2, NULL, 0, REG_SZ, (const BYTE *)cmd2, (DWORD)((wcslen(cmd2) + 1) * sizeof(WCHAR)));
            RegCloseKey(hk2);
        }
        MY_ASSOC_ELEM els2[2] = {
            { 2 /* ASSOC_PROGID_STR */, NULL, L"TitaniaTestAssoc1440" },
            { 2 /* ASSOC_PROGID_STR */, NULL, L"TitaniaTestAssoc1440_B" }
        };
        IQueryAssociations *qa2 = NULL;
        if (pAssoc(els2, 2, &IID_IQueryAssoc_, (void **)&qa2) == S_OK && qa2) {
            WCHAR small_buf[4];
            DWORD slen = 4;
            hr = qa2->lpVtbl->GetString(qa2, 0, ASSOCSTR_COMMAND, L"open", small_buf, &slen);
            CHECK(hr == (HRESULT)0x8007007Au && slen > 10,
                  "GetString small buffer stops at rgClasses[0] hr=%#lx len=%lu", (unsigned long)hr, (unsigned long)slen);
            REL(qa2);
        }
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaTestAssoc1440_B");
    }

    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaTestAssoc1440");

    /* S139-OPEN-15: uxtheme!DrawThemeTextEx bad dwSize -> E_FAIL & NULL hdc -> E_HANDLE */
    HMODULE uxt = LoadLibraryA("uxtheme.dll");
    if (uxt) {
        typedef HANDLE (WINAPI *pfn_OpenThemeData)(HWND, LPCWSTR);
        typedef HRESULT (WINAPI *pfn_CloseThemeData)(HANDLE);
        typedef HRESULT (WINAPI *pfn_DrawThemeTextEx)(HANDLE, HDC, int, int, LPCWSTR, int, DWORD, RECT *, const void *);
        pfn_OpenThemeData pOpen = (pfn_OpenThemeData)(void *)GetProcAddress(uxt, "OpenThemeData");
        pfn_CloseThemeData pClose = (pfn_CloseThemeData)(void *)GetProcAddress(uxt, "CloseThemeData");
        pfn_DrawThemeTextEx pDTTE = (pfn_DrawThemeTextEx)(void *)GetProcAddress(uxt, "DrawThemeTextEx");
        if (pOpen && pClose && pDTTE) {
            HWND hw = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            HANDLE ht = hw ? pOpen(hw, L"Button") : NULL;
            if (ht) {
                RECT rc = { 0, 0, 100, 30 };
                HDC hdc = CreateCompatibleDC(NULL);
                BYTE bad_opts[72];
                memset(bad_opts, 0, sizeof(bad_opts));
                wr32_le(bad_opts, 4); /* bad dwSize */
                CHECK(pDTTE(ht, NULL, 1, 1, L"Hi", -1, 0, &rc, NULL) == (HRESULT)0x80070006u,
                      "DrawThemeTextEx(NULL hdc) -> E_HANDLE");
                if (hdc) {
                    CHECK(pDTTE(ht, hdc, 1, 1, L"Hi", -1, 0, &rc, bad_opts) == E_FAIL,
                          "DrawThemeTextEx(bad dwSize) -> E_FAIL");
                    DeleteDC(hdc);
                }
                pClose(ht);
            }
            if (hw) DestroyWindow(hw);
        }
    }
}

/* ============================================================================
 * 7. combase_internal_ext: InternalIrot*2 / *3 round-trip through live ROT
 * ============================================================================ */
typedef struct IrotBuf_ {
    ULONG ulCntData;
    BYTE abData[32];
} IrotBuf_;

typedef struct IrotList_ {
    ULONG size;
    IrotBuf_ *interfaces[1];
} IrotList_;

static void test_combase_irot(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll)");
    if (!cb) return;

    typedef HRESULT (WINAPI *pfn_Reg)(const void *, const void *, const void *, const FILETIME *, DWORD, DWORD *, void **);
    typedef HRESULT (WINAPI *pfn_Rev)(DWORD, void **, void **, void **);
    typedef HRESULT (WINAPI *pfn_Note)(DWORD, const FILETIME *);
    typedef HRESULT (WINAPI *pfn_IsRun2)(DWORD, const void *);
    typedef HRESULT (WINAPI *pfn_GetObj2)(DWORD, const void *, void **, DWORD *, DWORD, DWORD);
    typedef HRESULT (WINAPI *pfn_GetObj3)(DWORD, DWORD, const void *, void **, DWORD *, DWORD, DWORD);
    typedef HRESULT (WINAPI *pfn_GetTime2)(DWORD, const void *, FILETIME *);
    typedef HRESULT (WINAPI *pfn_Enum2)(DWORD, void **);

    pfn_Reg pReg = (pfn_Reg)(void *)GetProcAddress(cb, "InternalIrotRegister");
    pfn_Rev pRev = (pfn_Rev)(void *)GetProcAddress(cb, "InternalIrotRevoke");
    pfn_Note pNote = (pfn_Note)(void *)GetProcAddress(cb, "InternalIrotNoteChangeTime");
    pfn_IsRun2 pIsRun2 = (pfn_IsRun2)(void *)GetProcAddress(cb, "InternalIrotIsRunning2");
    pfn_GetObj2 pGetObj2 = (pfn_GetObj2)(void *)GetProcAddress(cb, "InternalIrotGetObject2");
    pfn_GetObj3 pGetObj3 = (pfn_GetObj3)(void *)GetProcAddress(cb, "InternalIrotGetObject3");
    pfn_GetTime2 pGetTime2 = (pfn_GetTime2)(void *)GetProcAddress(cb, "InternalIrotGetTimeOfLastChange2");
    pfn_Enum2 pEnum2 = (pfn_Enum2)(void *)GetProcAddress(cb, "InternalIrotEnumRunning2");

    CHECK(pReg && pRev && pNote && pIsRun2 && pGetObj2 && pGetObj3 && pGetTime2 && pEnum2, "InternalIrot* exports");
    if (!pReg || !pRev || !pNote || !pIsRun2 || !pGetObj2 || !pGetObj3 || !pGetTime2 || !pEnum2) return;

    IrotBuf_ key = { 12, "irot-key-42!" };
    IrotBuf_ obj = { 10, "OBJ-DATA!!" };
    IrotBuf_ mk  = { 11, "MK-DATA-42!" };
    FILETIME ft1 = { 111, 222 }, ft2 = { 333, 444 }, ft_out = { 0, 0 };
    DWORD cookie = 0;
    void *ctx = NULL;

    hr = pReg(&key, &obj, &mk, &ft1, 0, &cookie, &ctx);
    CHECK(hr == S_OK && cookie != 0, "InternalIrotRegister hr=%#lx", (unsigned long)hr);
    if (hr == S_OK) {
        CHECK(pIsRun2(0, &key) == S_OK, "InternalIrotIsRunning2(0)");
        CHECK(pIsRun2(GetCurrentProcessId(), &key) == S_OK, "InternalIrotIsRunning2(self pid)");
        CHECK(pIsRun2(0x7FFFFFFEu, &key) == S_FALSE, "InternalIrotIsRunning2(other pid) -> S_FALSE");

        IrotBuf_ *got2 = NULL;
        DWORD ck2 = 0;
        hr = pGetObj2(0, &key, (void **)&got2, &ck2, 0, 0);
        CHECK(hr == S_OK && got2 && ck2 == cookie && got2->ulCntData == obj.ulCntData &&
              memcmp(got2->abData, obj.abData, obj.ulCntData) == 0,
              "InternalIrotGetObject2 hr=%#lx ck=%lu", (unsigned long)hr, (unsigned long)ck2);
        if (got2) CoTaskMemFree(got2);

        IrotBuf_ *got3 = NULL;
        DWORD ck3 = 0;
        hr = pGetObj3(GetCurrentProcessId(), 0, &key, (void **)&got3, &ck3, 0, 0);
        CHECK(hr == S_OK && got3 && ck3 == cookie && got3->ulCntData == obj.ulCntData &&
              memcmp(got3->abData, obj.abData, obj.ulCntData) == 0,
              "InternalIrotGetObject3 hr=%#lx ck=%lu", (unsigned long)hr, (unsigned long)ck3);
        if (got3) CoTaskMemFree(got3);

        CHECK(pNote(cookie, &ft2) == S_OK, "InternalIrotNoteChangeTime");
        hr = pGetTime2(0, &key, &ft_out);
        CHECK(hr == S_OK && ft_out.dwLowDateTime == 333 && ft_out.dwHighDateTime == 444,
              "InternalIrotGetTimeOfLastChange2 hr=%#lx (%lu,%lu)",
              (unsigned long)hr, (unsigned long)ft_out.dwLowDateTime, (unsigned long)ft_out.dwHighDateTime);

        IrotList_ *lst = NULL;
        hr = pEnum2(0, (void **)&lst);
        CHECK(hr == S_OK && lst && lst->size >= 1, "InternalIrotEnumRunning2 hr=%#lx sz=%lu",
              (unsigned long)hr, lst ? (unsigned long)lst->size : 0);
        if (lst) {
            int saw = 0;
            for (ULONG i = 0; i < lst->size; i++) {
                if (lst->interfaces[i]) {
                    if (lst->interfaces[i]->ulCntData == mk.ulCntData &&
                        memcmp(lst->interfaces[i]->abData, mk.abData, mk.ulCntData) == 0)
                        saw = 1;
                    CoTaskMemFree(lst->interfaces[i]);
                }
            }
            CHECK(saw == 1, "InternalIrotEnumRunning2 contains registered moniker");
            CoTaskMemFree(lst);
        }

        void *ro = NULL, *rm = NULL;
        CHECK(pRev(cookie, &ctx, &ro, &rm) == S_OK, "InternalIrotRevoke");
        if (ro) CoTaskMemFree(ro);
        if (rm) CoTaskMemFree(rm);

        CHECK(pIsRun2(0, &key) == S_FALSE, "InternalIrotIsRunning2 after revoke -> S_FALSE");
        got2 = NULL;
        CHECK(pGetObj2(0, &key, (void **)&got2, &ck2, 0, 0) == (HRESULT)0x800401E3, "InternalIrotGetObject2 after revoke -> MK_E_UNAVAILABLE");
    }
    CoUninitialize();
}

int main(int argc, char **argv)
{
    int nogpu = (argc > 1 && strcmp(argv[1], "nogpu") == 0);
    test_d3dcompiler_link();
    test_d2d1_ink_and_list(nogpu);
    test_uiautomation();
    test_netaddress_control();
    test_assoc_create_for_classes();
    test_combase_irot();

    printf("test_stubs_p1_w2_1440: %d checks, %d failures\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_STUBS_P1_W2_1440 OK\n");
        return 0;
    }
    return 1;
}

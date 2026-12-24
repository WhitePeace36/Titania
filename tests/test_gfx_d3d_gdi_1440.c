/*
 * Wave 1440 B12-GFX-D3D-GDI regression tests:
 *   d3dc: D3DC-1 (P2) HLSL float-minus-uint/int (1.0-(i>>1)*4, a-u, x-=u, float4-uint4,
 *         CSE shared uint-uint + float-uint, INT_MIN, symmetric add/mul/div) via D3DCompile +
 *         D3DDisassemble + real D3D11 (DXVK) offscreen draw verification.
 *   gfx6: GFX-6 (P2) GPU adapter name consistency across DXGI, EnumDisplayDevicesW,
 *         D3DKMTQueryAdapterInfo(ADAPTERREGISTRYINFO), SetupDi SPDRP_DEVICEDESC,
 *         PnP Enum registry DeviceDesc, and WMI Win32_VideoController.Name.
 *   gd2:  GD-2 (P2) Fault-safe GDI operations on protected/freed D3DKMTCreateDCFromMemory
 *         bitmaps (CreatePatternBrush, MaskBlt, PatBlt, BitBlt, 8bpp/32bpp) and
 *         CreateDIBSection on SEC_RESERVE mappings (non-zero offset, RO/NOACCESS/GUARD).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <setupapi.h>
#include <devguid.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_fails;
#define CHECK(c) do { if (!(c)) { if (InterlockedIncrement(&g_fails) <= 40) \
    printf("FAIL line %d: %s (le=%lu)\n", __LINE__, #c, GetLastError()); } } while (0)

/* ================================================================== D3DC-1 */
typedef HRESULT (WINAPI *pD3DCompile_t)(const void *, SIZE_T, const char *, const void *, void *,
                                        const char *, const char *, UINT, UINT, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *pD3DDisassemble_t)(const void *, SIZE_T, UINT, const char *, ID3DBlob **);
typedef HRESULT (WINAPI *pD3D11CreateDevice_t)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                               const D3D_FEATURE_LEVEL *, UINT, UINT,
                                               ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);

static int disasm_has_ineg_to_tof(const char *txt, size_t len)
{
    /* Look for "ineg " followed within 6 lines by "utof " or "itof " reading the same temp reg */
    char buf[8192];
    if (len >= sizeof buf) len = sizeof buf - 1;
    memcpy(buf, txt, len);
    buf[len] = 0;
    const char *lines[256];
    int nl = 0;
    for (char *p = buf; p && *p && nl < 256; ) {
        lines[nl++] = p;
        char *e = strchr(p, '\n');
        if (e) { *e = 0; p = e + 1; } else break;
    }
    for (int i = 0; i < nl; i++) {
        const char *l = lines[i];
        while (*l == ' ' || *l == '\t') l++;
        if (strncmp(l, "ineg ", 5) != 0) continue;
        const char *dst = l + 5;
        const char *comma = strchr(dst, ',');
        if (!comma) continue;
        size_t dlen = (size_t)(comma - dst);
        for (int j = i + 1; j < nl && j <= i + 6; j++) {
            const char *m = lines[j];
            while (*m == ' ' || *m == '\t') m++;
            if (strncmp(m, "utof ", 5) == 0 || strncmp(m, "itof ", 5) == 0) {
                const char *mc = strchr(m + 5, ',');
                if (mc) {
                    const char *tdst = m + 5;
                    size_t tdlen = (size_t)(mc - tdst);
                    mc++;
                    while (*mc == ' ') mc++;
                    if (strncmp(mc, dst, dlen) == 0 && (mc[dlen] == '\0' || mc[dlen] == '\r' || mc[dlen] == ' ')) {
                        /* Case B2 un-negate repair: ineg d, y; utof/itof d, d; mov[_sat] d, -d */
                        if (j == i + 1 && tdlen == dlen && strncmp(tdst, dst, dlen) == 0 && j + 1 < nl) {
                            const char *nx = lines[j + 1];
                            while (*nx == ' ' || *nx == '\t') nx++;
                            const char *rest = NULL;
                            if (strncmp(nx, "mov ", 4) == 0) rest = nx + 4;
                            else if (strncmp(nx, "mov_sat ", 8) == 0) rest = nx + 8;
                            if (rest && strncmp(rest, dst, dlen) == 0 && rest[dlen] == ',') {
                                const char *ns = rest + dlen + 1;
                                while (*ns == ' ') ns++;
                                if (*ns == '-' && strncmp(ns + 1, dst, dlen) == 0 &&
                                    (ns[1 + dlen] == '\0' || ns[1 + dlen] == '\r' || ns[1 + dlen] == ' '))
                                    break;
                            }
                        }
                        return 1;
                    }
                }
            }
            /* Stop if instruction j overwrites dst (e.g. iadd r0.w, ... before utof r0.w, r0.w) */
            const char *sp = strchr(m, ' ');
            if (sp) {
                while (*sp == ' ') sp++;
                if (strncmp(sp, dst, dlen) == 0 && sp[dlen] == ',') break;
            }
        }
    }
    return 0;
}

static ID3DBlob *compile_check(pD3DCompile_t comp, pD3DDisassemble_t dis,
                               const char *name, const char *src, const char *target)
{
    ID3DBlob *code = NULL, *err = NULL, *asmblob = NULL;
    HRESULT hr = comp(src, strlen(src), "test.hlsl", NULL, NULL, "main", target, 0, 0, &code, &err);
    if (FAILED(hr) || !code) {
        printf("FAIL D3DCompile(%s, %s) hr=0x%08lx: %.*s\n", name, target, (unsigned long)hr,
               err ? (int)ID3D10Blob_GetBufferSize(err) : 0,
               err ? (const char *)ID3D10Blob_GetBufferPointer(err) : "");
        InterlockedIncrement(&g_fails);
        if (err) ID3D10Blob_Release(err);
        if (code) ID3D10Blob_Release(code);
        return NULL;
    }
    if (err) ID3D10Blob_Release(err);
    HRESULT dhr = dis(ID3D10Blob_GetBufferPointer(code), ID3D10Blob_GetBufferSize(code), 0, NULL, &asmblob);
    CHECK(SUCCEEDED(dhr) && asmblob != NULL);
    if (asmblob) {
        const char *txt = (const char *)ID3D10Blob_GetBufferPointer(asmblob);
        size_t sz = ID3D10Blob_GetBufferSize(asmblob);
        if (disasm_has_ineg_to_tof(txt, sz)) {
            printf("FAIL %s (%s): bad ineg->utof/itof sequence in disassembly:\n%.*s\n", name, target, (int)sz, txt);
            InterlockedIncrement(&g_fails);
        }
        ID3D10Blob_Release(asmblob);
    }
    return code;
}

static int draw_and_sample_px(ID3D11Device *dev, ID3D11DeviceContext *ctx,
                              ID3D11RenderTargetView *rtv, ID3D11Texture2D *rt, ID3D11Texture2D *stg,
                              ID3DBlob *vsb, ID3DBlob *psb, const void *cb_data, UINT cb_size,
                              BYTE out_rgba[4])
{
    ID3D11VertexShader *vs = NULL;
    ID3D11PixelShader *ps = NULL;
    ID3D11Buffer *cb = NULL;
    HRESULT hr = ID3D11Device_CreateVertexShader(dev, ID3D10Blob_GetBufferPointer(vsb),
                                                 ID3D10Blob_GetBufferSize(vsb), NULL, &vs);
    if (FAILED(hr)) { printf("FAIL CreateVertexShader 0x%08lx\n", (unsigned long)hr); return 0; }
    hr = ID3D11Device_CreatePixelShader(dev, ID3D10Blob_GetBufferPointer(psb),
                                        ID3D10Blob_GetBufferSize(psb), NULL, &ps);
    if (FAILED(hr)) { printf("FAIL CreatePixelShader 0x%08lx\n", (unsigned long)hr); ID3D11VertexShader_Release(vs); return 0; }
    if (cb_data && cb_size) {
        D3D11_BUFFER_DESC bd = { cb_size, D3D11_USAGE_DEFAULT, D3D11_BIND_CONSTANT_BUFFER, 0, 0, 0 };
        D3D11_SUBRESOURCE_DATA sd = { cb_data, 0, 0 };
        hr = ID3D11Device_CreateBuffer(dev, &bd, &sd, &cb);
        if (FAILED(hr)) { ID3D11PixelShader_Release(ps); ID3D11VertexShader_Release(vs); return 0; }
    }
    float black[4] = { 0, 0, 0, 1 };
    D3D11_VIEWPORT vp = { 0, 0, 64, 64, 0, 1 };
    ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, black);
    ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &rtv, NULL);
    ID3D11DeviceContext_RSSetViewports(ctx, 1, &vp);
    ID3D11DeviceContext_IASetPrimitiveTopology(ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ID3D11DeviceContext_VSSetShader(ctx, vs, NULL, 0);
    ID3D11DeviceContext_PSSetShader(ctx, ps, NULL, 0);
    if (cb) {
        ID3D11DeviceContext_VSSetConstantBuffers(ctx, 0, 1, &cb);
        ID3D11DeviceContext_PSSetConstantBuffers(ctx, 0, 1, &cb);
    }
    ID3D11DeviceContext_Draw(ctx, 3, 0);
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)stg, (ID3D11Resource *)rt);
    D3D11_MAPPED_SUBRESOURCE map = { 0 };
    hr = ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)stg, 0, D3D11_MAP_READ, 0, &map);
    int ok = 0;
    if (SUCCEEDED(hr)) {
        const BYTE *p = (const BYTE *)map.pData + 32 * map.RowPitch + 32 * 4;
        memcpy(out_rgba, p, 4);
        ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)stg, 0);
        ok = 1;
    }
    if (cb) ID3D11Buffer_Release(cb);
    ID3D11PixelShader_Release(ps);
    ID3D11VertexShader_Release(vs);
    return ok;
}

static void part_d3dc(void)
{
    HMODULE mod47 = LoadLibraryA("d3dcompiler_47.dll");
    HMODULE mod46 = LoadLibraryA("d3dcompiler_46.dll");
    CHECK(mod47 != NULL && mod46 != NULL);
    if (!mod47) return;
    pD3DCompile_t comp = (pD3DCompile_t)(void *)GetProcAddress(mod47, "D3DCompile");
    pD3DDisassemble_t dis = (pD3DDisassemble_t)(void *)GetProcAddress(mod47, "D3DDisassemble");
    CHECK(comp && dis);
    if (!comp || !dis) return;

    static const char *vs_bug  = "float4 main(uint i : SV_VertexID) : SV_Position { return float4(i==1?3:-1, 1.0-(i>>1)*4, 0, 1); }";
    static const char *vs_ok1  = "float4 main(uint i : SV_VertexID) : SV_Position { return float4(i==1?3:-1, 1.0-(i>>1)*4.0, 0, 1); }";
    static const char *vs_ok2  = "float4 main(uint i : SV_VertexID) : SV_Position { return float4(i==1?3:-1, 1-float(i>>1)*4, 0, 1); }";
    static const char *vs_sub  = "cbuffer C { float a; uint u; int s; }; float4 main(uint i : SV_VertexID) : SV_Position { return float4(a - i, a - u, a + u, a - s); }";
    static const char *vs_vec  = "cbuffer C { float4 a; uint4 u; }; float4 main() : SV_Position { float4 x = a; x -= u; return x; }";
    static const char *vs_cse  = "cbuffer C { uint a; uint b; }; float4 main() : SV_Position { return float4(a - b, float(a) - b, a - float(b), 1); }";
    static const char *vs_sym  = "cbuffer C { float a; uint u; }; float4 main() : SV_Position { return float4(a + u, a * u, a / u, u - a); }";
    static const char *ps_red  = "float4 main() : SV_Target { return float4(1, 0, 0, 1); }";
    static const char *ps_math =
        "cbuffer C : register(b0) { float a; uint u; uint ua; uint ub; int imin; uint pad0; uint pad1; uint pad2; };\n"
        "float4 main() : SV_Target {\n"
        "    float r = (a - u) * 0.1;\n"          /* (10.0 - 3u)*0.1 = 0.7 */
        "    float g = (float(ua) - ub) * 0.1;\n" /* (10.0 - 4u)*0.1 = 0.6 */
        "    uint d = ua - ub;\n"                 /* shared CSE uint sub: 10u - 4u = 6u */
        "    float b = (float)d * 0.1;\n"         /* 0.6 */
        "    float x = a; x -= u;\n"              /* 7.0 */
        "    float m = (0.0 - imin) > 2e9 ? 1.0 : 0.0;\n" /* -INT_MIN = +2147483648.0 > 2e9 */
        "    return float4(r, (g + b) * 0.5, (x - (u & 1)) * 0.1, m);\n"
        "}";

    ID3DBlob *b_bug = compile_check(comp, dis, "vs_bug", vs_bug, "vs_4_0");
    ID3DBlob *b_ok1 = compile_check(comp, dis, "vs_ok1", vs_ok1, "vs_4_0");
    ID3DBlob *b_ok2 = compile_check(comp, dis, "vs_ok2", vs_ok2, "vs_4_0");
    ID3DBlob *b_sub = compile_check(comp, dis, "vs_sub", vs_sub, "vs_4_0");
    ID3DBlob *b_vec = compile_check(comp, dis, "vs_vec", vs_vec, "vs_5_0");
    ID3DBlob *b_cse = compile_check(comp, dis, "vs_cse", vs_cse, "vs_4_0");
    ID3DBlob *b_sym = compile_check(comp, dis, "vs_sym", vs_sym, "vs_4_0");
    ID3DBlob *b_red = compile_check(comp, dis, "ps_red", ps_red, "ps_4_0");
    ID3DBlob *b_mth = compile_check(comp, dis, "ps_math", ps_math, "ps_5_0");

    /* Also check d3dcompiler_46 */
    if (mod46) {
        pD3DCompile_t comp46 = (pD3DCompile_t)(void *)GetProcAddress(mod46, "D3DCompile");
        if (comp46) {
            ID3DBlob *b46 = compile_check(comp46, dis, "vs_bug_46", vs_bug, "vs_4_0");
            if (b46) ID3D10Blob_Release(b46);
        }
    }

    /* Real D3D11 (DXVK) 64x64 offscreen render check */
    HMODULE d3d11 = LoadLibraryA("d3d11.dll");
    CHECK(d3d11 != NULL);
    pD3D11CreateDevice_t pCreate = d3d11 ? (pD3D11CreateDevice_t)(void *)GetProcAddress(d3d11, "D3D11CreateDevice") : NULL;
    ID3D11Device *dev = NULL; ID3D11DeviceContext *ctx = NULL; D3D_FEATURE_LEVEL fl = 0;
    if (pCreate && b_bug && b_ok1 && b_ok2 && b_red && b_mth) {
        HRESULT hr = pCreate(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &dev, &fl, &ctx);
        CHECK(SUCCEEDED(hr) && dev && ctx);
        if (SUCCEEDED(hr) && dev && ctx) {
            D3D11_TEXTURE2D_DESC td = { 64, 64, 1, 1, DXGI_FORMAT_R8G8B8A8_UNORM, { 1, 0 },
                                        D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET, 0, 0 };
            D3D11_TEXTURE2D_DESC sd = td;
            sd.Usage = D3D11_USAGE_STAGING; sd.BindFlags = 0; sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
            ID3D11Texture2D *rt = NULL, *stg = NULL;
            ID3D11RenderTargetView *rtv = NULL;
            CHECK(SUCCEEDED(ID3D11Device_CreateTexture2D(dev, &td, NULL, &rt)));
            CHECK(SUCCEEDED(ID3D11Device_CreateTexture2D(dev, &sd, NULL, &stg)));
            CHECK(SUCCEEDED(ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)rt, NULL, &rtv)));
            if (rt && stg && rtv) {
                BYTE px[4] = { 0 };
                CHECK(draw_and_sample_px(dev, ctx, rtv, rt, stg, b_bug, b_red, NULL, 0, px));
                if (px[0] != 255 || px[1] != 0 || px[2] != 0)
                    printf("FAIL vs_bug rendered (%u,%u,%u,%u), want (255,0,0,255)\n", px[0], px[1], px[2], px[3]);
                CHECK(px[0] == 255 && px[1] == 0 && px[2] == 0);

                CHECK(draw_and_sample_px(dev, ctx, rtv, rt, stg, b_ok1, b_red, NULL, 0, px));
                CHECK(px[0] == 255 && px[1] == 0 && px[2] == 0);

                CHECK(draw_and_sample_px(dev, ctx, rtv, rt, stg, b_ok2, b_red, NULL, 0, px));
                CHECK(px[0] == 255 && px[1] == 0 && px[2] == 0);

                struct { float a; uint32_t u, ua, ub; int32_t imin; uint32_t p0, p1, p2; } cbd = {
                    10.0f, 3u, 10u, 4u, INT32_MIN, 0, 0, 0
                };
                CHECK(draw_and_sample_px(dev, ctx, rtv, rt, stg, b_bug, b_mth, &cbd, sizeof cbd, px));
                /* r=0.7 (~179), g=0.6 (~153), b=(7-1)*0.1=0.6 (~153), a=1.0 (255) */
                if (abs((int)px[0] - 179) > 2 || abs((int)px[1] - 153) > 2 || abs((int)px[2] - 153) > 2 || px[3] != 255)
                    printf("FAIL ps_math rendered (%u,%u,%u,%u), want (~179,~153,~153,255)\n", px[0], px[1], px[2], px[3]);
                CHECK(abs((int)px[0] - 179) <= 2 && abs((int)px[1] - 153) <= 2 && abs((int)px[2] - 153) <= 2 && px[3] == 255);

                /* Review #212 pins: high temp r66 (>= 64, self-clobbered vector ineg + iadd + utof),
                 * vector CSE uint2/float2 sub, and saturate(1.0 - u) */
                {
                    char src_r66[12288];
                    char *q = src_r66;
                    q += sprintf(q, "cbuffer C : register(b0) { float4 v[68]; uint4 u; };\nfloat4 main() : SV_Target {\n");
                    for (int k = 0; k < 66; k++)
                        q += sprintf(q, "  float4 t%d = v[%d] * v[%d];\n", k, k, (k + 1) % 68);
                    q += sprintf(q, "  uint x = u.x + 1u;\n  uint d = u.y - x;\n  float g = v[67].x - x;\n  float4 s = 0;\n");
                    for (int k = 0; k < 66; k++)
                        q += sprintf(q, "  s += t%d;\n", k);
                    q += sprintf(q, "  return float4((float)d * 0.1, g * 0.1, saturate(1.0 - (u.x & 1u)) + s.x * 0.0, 1);\n}\n");
                    ID3DBlob *b_r66 = compile_check(comp, dis, "ps_r66", src_r66, "ps_5_0");
                    if (b_r66) {
                        struct { float v[68][4]; uint32_t u[4]; } cb66;
                        memset(&cb66, 0, sizeof cb66);
                        cb66.v[67][0] = 10.0f;
                        cb66.u[0] = 2u; cb66.u[1] = 9u; /* x=3, d=6 -> 0.6 (~153), g=7 -> 0.7 (~179), sat(1-0)=1 (255) */
                        CHECK(draw_and_sample_px(dev, ctx, rtv, rt, stg, b_bug, b_r66, &cb66, sizeof cb66, px));
                        if (abs((int)px[0] - 153) > 2 || abs((int)px[1] - 179) > 2 || px[2] != 255)
                            printf("FAIL ps_r66 rendered (%u,%u,%u,%u), want (~153,~179,255,255)\n", px[0], px[1], px[2], px[3]);
                        CHECK(abs((int)px[0] - 153) <= 2 && abs((int)px[1] - 179) <= 2 && px[2] == 255);
                        ID3D10Blob_Release(b_r66);
                    }
                    static const char *ps_vcse =
                        "cbuffer C : register(b0) { uint2 a; uint2 b; float2 f; float2 pad; };\n"
                        "float4 main() : SV_Target {\n"
                        "  uint2 d = a - b;\n"
                        "  float2 g = f - b;\n"
                        "  return float4(d.x * 0.1, g.y * 0.1, d.y * 0.1, saturate(g.x * 0.1));\n"
                        "}";
                    ID3DBlob *b_vcse = compile_check(comp, dis, "ps_vcse", ps_vcse, "ps_5_0");
                    if (b_vcse) {
                        struct { uint32_t a[2], b[2]; float f[4]; } cbv = { { 10u, 8u }, { 4u, 3u }, { 9.0f, 7.0f, 0, 0 } };
                        /* d=(6,5), g=(5,4) -> RGBA = (0.6, 0.4, 0.5, 0.5) = (~153, ~102, ~128, ~128) */
                        CHECK(draw_and_sample_px(dev, ctx, rtv, rt, stg, b_bug, b_vcse, &cbv, sizeof cbv, px));
                        if (abs((int)px[0] - 153) > 2 || abs((int)px[1] - 102) > 2 || abs((int)px[2] - 128) > 2 || abs((int)px[3] - 128) > 2)
                            printf("FAIL ps_vcse rendered (%u,%u,%u,%u), want (~153,~102,~128,~128)\n", px[0], px[1], px[2], px[3]);
                        CHECK(abs((int)px[0] - 153) <= 2 && abs((int)px[1] - 102) <= 2 && abs((int)px[2] - 128) <= 2 && abs((int)px[3] - 128) <= 2);
                        ID3D10Blob_Release(b_vcse);
                    }
                }
            }
            if (rtv) ID3D11RenderTargetView_Release(rtv);
            if (stg) ID3D11Texture2D_Release(stg);
            if (rt) ID3D11Texture2D_Release(rt);
            ID3D11DeviceContext_Release(ctx);
            ID3D11Device_Release(dev);
        }
    }
    if (b_bug) ID3D10Blob_Release(b_bug);
    if (b_ok1) ID3D10Blob_Release(b_ok1);
    if (b_ok2) ID3D10Blob_Release(b_ok2);
    if (b_sub) ID3D10Blob_Release(b_sub);
    if (b_vec) ID3D10Blob_Release(b_vec);
    if (b_cse) ID3D10Blob_Release(b_cse);
    if (b_sym) ID3D10Blob_Release(b_sym);
    if (b_red) ID3D10Blob_Release(b_red);
    if (b_mth) ID3D10Blob_Release(b_mth);
}

/* ================================================================== GFX-6 */
typedef HRESULT (WINAPI *pCreateDXGIFactory1_t)(REFIID, void **);
typedef struct { WCHAR DeviceName[32]; UINT hAdapter; LUID AdapterLuid; UINT VidPnSourceId; } KMT_OPEN_GDI;
typedef struct { UINT hAdapter; UINT Type; void *pData; UINT Size; } KMT_QAI;
typedef struct { UINT hAdapter; } KMT_CLOSE;
typedef struct { WCHAR AdapterString[MAX_PATH], BiosString[MAX_PATH], DacType[MAX_PATH], ChipType[MAX_PATH]; } KMT_REGINFO;

static void part_gfx6(void)
{
    /* 1. DXGI adapter 0 description & LUID */
    WCHAR dxgi_name[128] = L"";
    LUID dxgi_luid = { 0, 0 };
    HMODULE dxgi = LoadLibraryA("dxgi.dll");
    CHECK(dxgi != NULL);
    pCreateDXGIFactory1_t pFactory = dxgi ? (pCreateDXGIFactory1_t)(void *)GetProcAddress(dxgi, "CreateDXGIFactory1") : NULL;
    CHECK(pFactory != NULL);
    if (pFactory) {
        IDXGIFactory1 *fac = NULL;
        HRESULT hr = pFactory(&IID_IDXGIFactory1, (void **)&fac);
        CHECK(SUCCEEDED(hr) && fac != NULL);
        if (fac) {
            IDXGIAdapter1 *ad = NULL;
            hr = IDXGIFactory1_EnumAdapters1(fac, 0, &ad);
            CHECK(SUCCEEDED(hr) && ad != NULL);
            if (ad) {
                DXGI_ADAPTER_DESC1 desc;
                memset(&desc, 0, sizeof desc);
                CHECK(SUCCEEDED(IDXGIAdapter1_GetDesc1(ad, &desc)));
                wcsncpy(dxgi_name, desc.Description, 127);
                dxgi_luid = desc.AdapterLuid;
                IDXGIAdapter1_Release(ad);
            }
            IDXGIFactory1_Release(fac);
        }
    }
    CHECK(dxgi_name[0] != 0);

    /* 2. EnumDisplayDevicesW */
    DISPLAY_DEVICEW dd;
    memset(&dd, 0, sizeof dd);
    dd.cb = sizeof dd;
    CHECK(EnumDisplayDevicesW(NULL, 0, &dd, 0) && dd.DeviceString[0] != 0);
    if (wcscmp(dd.DeviceString, dxgi_name) != 0)
        printf("FAIL GFX-6 EnumDisplayDevices='%ls' != DXGI='%ls'\n", dd.DeviceString, dxgi_name);
    CHECK(wcscmp(dd.DeviceString, dxgi_name) == 0);

    /* 3. D3DKMT ADAPTERREGISTRYINFO */
    HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
    LONG (WINAPI *pOpen)(KMT_OPEN_GDI *) = (void *)GetProcAddress(gdi, "D3DKMTOpenAdapterFromGdiDisplayName");
    LONG (WINAPI *pQuery)(const KMT_QAI *) = (void *)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
    LONG (WINAPI *pClose)(const KMT_CLOSE *) = (void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    CHECK(pOpen && pQuery && pClose);
    if (pOpen && pQuery && pClose) {
        KMT_OPEN_GDI og;
        memset(&og, 0, sizeof og);
        wcscpy(og.DeviceName, L"\\\\.\\DISPLAY1");
        CHECK(pOpen(&og) == 0);
        CHECK(og.AdapterLuid.LowPart == dxgi_luid.LowPart && og.AdapterLuid.HighPart == dxgi_luid.HighPart);
        KMT_REGINFO ri;
        memset(&ri, 0, sizeof ri);
        KMT_QAI q = { og.hAdapter, 8 /* KMTQAITYPE_ADAPTERREGISTRYINFO */, &ri, sizeof ri };
        CHECK(pQuery(&q) == 0 && ri.AdapterString[0] != 0);
        if (wcscmp(ri.AdapterString, dxgi_name) != 0)
            printf("FAIL GFX-6 D3DKMT='%ls' != DXGI='%ls'\n", ri.AdapterString, dxgi_name);
        CHECK(wcscmp(ri.AdapterString, dxgi_name) == 0);
        KMT_CLOSE cl = { og.hAdapter };
        pClose(&cl);
    }

    /* 4. SetupDi SPDRP_DEVICEDESC & HKLM\SYSTEM\ControlSet001\Enum\<inst>\DeviceDesc */
    HDEVINFO set = SetupDiGetClassDevsW(&GUID_DEVCLASS_DISPLAY, NULL, NULL, DIGCF_PRESENT);
    CHECK(set != INVALID_HANDLE_VALUE);
    if (set != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA dev = { sizeof dev };
        WCHAR desc[256] = L"", inst[256] = L"";
        CHECK(SetupDiEnumDeviceInfo(set, 0, &dev));
        CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_DEVICEDESC, NULL, (BYTE *)desc, sizeof desc, NULL));
        if (wcscmp(desc, dxgi_name) != 0)
            printf("FAIL GFX-6 SetupDi='%ls' != DXGI='%ls'\n", desc, dxgi_name);
        CHECK(wcscmp(desc, dxgi_name) == 0);
        if (SetupDiGetDeviceInstanceIdW(set, &dev, inst, 256, NULL) && inst[0]) {
            WCHAR path[320];
            _snwprintf(path, 320, L"SYSTEM\\ControlSet001\\Enum\\%ls", inst);
            path[319] = 0;
            HKEY hk = NULL;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) == ERROR_SUCCESS && hk) {
                WCHAR rdesc[256] = L"";
                DWORD type = 0, cb = sizeof rdesc;
                CHECK(RegQueryValueExW(hk, L"DeviceDesc", NULL, &type, (BYTE *)rdesc, &cb) == ERROR_SUCCESS && type == REG_SZ);
                if (wcscmp(rdesc, dxgi_name) != 0)
                    printf("FAIL GFX-6 EnumReg='%ls' != DXGI='%ls'\n", rdesc, dxgi_name);
                CHECK(wcscmp(rdesc, dxgi_name) == 0);
                RegCloseKey(hk);
            }
        }
        SetupDiDestroyDeviceInfoList(set);
    }

    /* 5. WMI Win32_VideoController.Name */
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    IEnumWbemClassObject *en = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) && loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        if (SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)) && svc) {
            BSTR lang = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT Name FROM Win32_VideoController");
            if (SUCCEEDED(IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && en) {
                IWbemClassObject *obj = NULL; ULONG got = 0;
                CHECK(en->lpVtbl->Next(en, WBEM_INFINITE, 1, &obj, &got) == S_OK && got == 1 && obj);
                if (obj) {
                    VARIANT v; VariantInit(&v);
                    CHECK(SUCCEEDED(obj->lpVtbl->Get(obj, L"Name", 0, &v, NULL, NULL)) && v.vt == VT_BSTR && v.bstrVal);
                    if (v.vt == VT_BSTR && v.bstrVal) {
                        if (wcscmp(v.bstrVal, dxgi_name) != 0)
                            printf("FAIL GFX-6 WMI='%ls' != DXGI='%ls'\n", v.bstrVal, dxgi_name);
                        CHECK(wcscmp(v.bstrVal, dxgi_name) == 0);
                    }
                    VariantClear(&v);
                    obj->lpVtbl->Release(obj);
                }
                en->lpVtbl->Release(en);
            }
            SysFreeString(lang); SysFreeString(q);
            svc->lpVtbl->Release(svc);
        }
        SysFreeString(ns);
        loc->lpVtbl->Release(loc);
    }
    CoUninitialize();
}

/* ================================================================== GD-2 */
typedef struct { void *mem; UINT format, w, h, pitch; HDC device; const void *table; HDC dc; HANDLE bmp; } KmtDc;
typedef struct { HDC dc; HANDLE bmp; } KmtDestroy;

static DWORD WINAPI lock_probe_thread(void *p)
{
    (void)p;
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 8, -8, 1, 32, BI_RGB } };
    DWORD *px = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    if (!dc || !bm || !px) return 1;
    HGDIOBJ old = SelectObject(dc, bm);
    COLORREF c = SetPixel(dc, 2, 2, RGB(0x12, 0x34, 0x56));
    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
    return (c == RGB(0x12, 0x34, 0x56)) ? 0 : 2;
}

static void part_gd2(void)
{
    HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
    LONG (WINAPI *kmt_create)(KmtDc *) = (void *)GetProcAddress(gdi, "D3DKMTCreateDCFromMemory");
    LONG (WINAPI *kmt_destroy)(const KmtDestroy *) = (void *)GetProcAddress(gdi, "D3DKMTDestroyDCFromMemory");
    CHECK(kmt_create && kmt_destroy);
    if (!kmt_create || !kmt_destroy) return;

    HDC screen = CreateCompatibleDC(NULL);
    BITMAPINFO bi32 = { { sizeof(BITMAPINFOHEADER), 32, -32, 1, 32, BI_RGB } };
    DWORD *dpx = NULL;
    HDC dst = CreateCompatibleDC(NULL);
    HBITMAP dbm = CreateDIBSection(dst, &bi32, DIB_RGB_COLORS, (void **)&dpx, NULL, 0);
    HGDIOBJ dold = SelectObject(dst, dbm);
    HBITMAP mask1 = CreateBitmap(32, 32, 1, 1, NULL);
    CHECK(screen && dst && dbm && dpx && mask1);

    /* 1. D3DKMTCreateDCFromMemory (32bpp and 8bpp P8): CreatePatternBrush + blits after PAGE_NOACCESS / PAGE_READONLY / VirtualFree */
    static const UINT fmts[2] = { 22 /* X8R8G8B8 */, 41 /* P8 */ };
    static const UINT pitches[2] = { 32 * 4, 32 };
    for (int fi = 0; fi < 2; fi++) {
        for (int do_free = 0; do_free < 2; do_free++) {
            BYTE *mem = VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(mem != NULL);
            memset(mem, 0x5A, 0x4000);
            KmtDc k = { mem, fmts[fi], 32, 32, pitches[fi], screen, NULL, NULL, NULL };
            CHECK(kmt_create(&k) == 0 && k.dc && k.bmp);

            DWORD oldp = 0;
            if (do_free) {
                CHECK(VirtualFree(mem, 0, MEM_RELEASE));
            } else {
                CHECK(VirtualProtect(mem, 0x4000, PAGE_READONLY, &oldp));
                PatBlt(k.dc, 0, 0, 32, 32, BLACKNESS);
                PatBlt(k.dc, 0, 0, 32, 32, WHITENESS);
                BitBlt(k.dc, 0, 0, 32, 32, dst, 0, 0, SRCCOPY);
                MaskBlt(k.dc, 0, 0, 32, 32, dst, 0, 0, mask1, 0, 0, MAKEROP4(SRCCOPY, PATCOPY));
                Rectangle(k.dc, 1, 1, 10, 10);
                CHECK(VirtualProtect(mem, 0x4000, PAGE_NOACCESS, &oldp));
            }
            /* This crashed golden at src/gdi.cpp:729 with raw memcpy under gdi_lock! */
            HBRUSH br = CreatePatternBrush((HBITMAP)k.bmp);
            if (br) DeleteObject(br);
            BitBlt(dst, 0, 0, 32, 32, k.dc, 0, 0, SRCCOPY);
            BitBlt(k.dc, 0, 0, 32, 32, dst, 0, 0, SRCCOPY);
            MaskBlt(dst, 0, 0, 32, 32, k.dc, 0, 0, mask1, 0, 0, MAKEROP4(SRCCOPY, PATCOPY));
            MaskBlt(k.dc, 0, 0, 32, 32, dst, 0, 0, mask1, 0, 0, MAKEROP4(SRCCOPY, PATCOPY));
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
            GdiAlphaBlend(dst, 0, 0, 32, 32, k.dc, 0, 0, 32, 32, bf);
            GdiTransparentBlt(dst, 0, 0, 32, 32, k.dc, 0, 0, 32, 32, 0);
            PatBlt(k.dc, 0, 0, 32, 32, BLACKNESS);
            Rectangle(k.dc, 1, 1, 10, 10);

            KmtDestroy kd = { k.dc, k.bmp };
            CHECK(kmt_destroy(&kd) == 0);
            if (!do_free) VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    /* 2. CreateDIBSection on SEC_RESERVE mapping with non-zero offset (only [0x1000..0x5000) committed!) */
    {
        BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 64, -64, 1, 32, BI_RGB } };
        HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x20000, NULL);
        CHECK(sec != NULL);
        BYTE *view = sec ? MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        CHECK(view != NULL);
        if (view) {
            /* Commit ONLY [0x1000, 0x5000); page [0, 0x1000) stays MEM_RESERVE */
            CHECK(VirtualAlloc(view + 0x1000, 0x4000, MEM_COMMIT, PAGE_READWRITE) != NULL);
            void *bits = NULL;
            SetLastError(0);
            HBITMAP hb = CreateDIBSection(screen, &bi, DIB_RGB_COLORS, &bits, sec, 0x1000);
            CHECK(hb != NULL && bits != NULL);
            if (hb) {
                HGDIOBJ o = SelectObject(screen, hb);
                CHECK(SetPixel(screen, 5, 5, RGB(0xAA, 0xBB, 0xCC)) == RGB(0xAA, 0xBB, 0xCC));
                CHECK((((DWORD *)(view + 0x1000))[5 * 64 + 5] & 0xFFFFFF) == 0xAABBCC);
                SelectObject(screen, o);
                DeleteObject(hb);
            }
            /* Commit [0x10000, 0x14000) as PAGE_NOACCESS / PAGE_READONLY / PAGE_GUARD: CreateDIBSection must reject cleanly */
            static const DWORD bad_prots[3] = { PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE | PAGE_GUARD };
            for (int pi = 0; pi < 3; pi++) {
                HANDLE s2 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x10000, NULL);
                BYTE *v2 = s2 ? MapViewOfFile(s2, FILE_MAP_WRITE, 0, 0, 0) : NULL;
                CHECK(s2 && v2 && VirtualAlloc(v2, 0x4000, MEM_COMMIT, bad_prots[pi]) != NULL);
                void *b2 = (void *)1;
                SetLastError(0);
                HBITMAP h2 = CreateDIBSection(screen, &bi, DIB_RGB_COLORS, &b2, s2, 0);
                if (h2) {
                    /* If accepted (e.g. separate view has RW), drawing on it MUST still not crash */
                    HGDIOBJ o = SelectObject(screen, h2);
                    SetPixel(screen, 0, 0, RGB(1, 2, 3));
                    BitBlt(screen, 0, 0, 64, 64, NULL, 0, 0, BLACKNESS);
                    SelectObject(screen, o);
                    DeleteObject(h2);
                }
                if (v2) UnmapViewOfFile(v2);
                if (s2) CloseHandle(s2);
            }
            UnmapViewOfFile(view);
        }
        if (sec) CloseHandle(sec);
    }

    /* 3. Verify gdi_lock is completely unheld on a worker thread */
    HANDLE th = CreateThread(NULL, 0, lock_probe_thread, NULL, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    DWORD rc = 99;
    CHECK(th && GetExitCodeThread(th, &rc) && rc == 0);
    if (th) CloseHandle(th);

    SelectObject(dst, dold);
    DeleteObject(mask1);
    DeleteObject(dbm);
    DeleteDC(dst);
    DeleteDC(screen);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int run_all = argc < 2;
    for (int i = 1; i < argc || run_all; i++) {
        const char *p = run_all ? NULL : argv[i];
        if (run_all || !strcmp(p, "d3dc")) part_d3dc();
        if (run_all || !strcmp(p, "gfx6")) part_gfx6();
        if (run_all || !strcmp(p, "gd2"))  part_gd2();
        if (run_all) break;
    }
    if (g_fails) {
        printf("TEST_GFX_D3D_GDI_1440 FAIL (%ld failures)\n", g_fails);
        return 1;
    }
    printf("TEST_GFX_D3D_GDI_1440 %s OK\n", argc > 1 ? argv[1] : "ALL");
    return 0;
}

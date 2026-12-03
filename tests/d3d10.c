/* d3d10.dll / d3d10_1.dll helpers that need no device (src/d3d10.cpp): the D3D10StateBlockMask*
 * functions in both DLLs, success and failure cases. Expected values are Windows' (Wine's
 * d3d10 device tests were run against it). */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <d3d10effect.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d (%s): %s\n", __LINE__, dll, #c); fails++; } } while (0)

typedef HRESULT (WINAPI *combine_t)(D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *);
typedef HRESULT (WINAPI *all_t)(D3D10_STATE_BLOCK_MASK *);
typedef HRESULT (WINAPI *capture_t)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT, UINT);
typedef BOOL (WINAPI *setting_t)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT);

static void test_masks(const char *dll)
{
    static const struct { UINT start, count; BYTE off[5], on[5]; } ranges[] = {
        { 8, 4, {0xff, 0xf0, 0xff, 0xff, 0xff}, {0x00, 0x0f, 0x00, 0x00, 0x00} },
        { 13, 4, {0xff, 0x1f, 0xfe, 0xff, 0xff}, {0x00, 0xe0, 0x01, 0x00, 0x00} },
        { 15, 4, {0xff, 0x7f, 0xf8, 0xff, 0xff}, {0x00, 0x80, 0x07, 0x00, 0x00} },
        { 8, 12, {0xff, 0x00, 0xf0, 0xff, 0xff}, {0x00, 0xff, 0x0f, 0x00, 0x00} },
        { 15, 12, {0xff, 0x7f, 0x00, 0xf8, 0xff}, {0x00, 0x80, 0xff, 0x07, 0x00} },
    };
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL);
    if (!m) return;
    combine_t diff = (combine_t)GetProcAddress(m, "D3D10StateBlockMaskDifference");
    combine_t isect = (combine_t)GetProcAddress(m, "D3D10StateBlockMaskIntersect");
    combine_t uni = (combine_t)GetProcAddress(m, "D3D10StateBlockMaskUnion");
    all_t disable_all = (all_t)GetProcAddress(m, "D3D10StateBlockMaskDisableAll");
    all_t enable_all = (all_t)GetProcAddress(m, "D3D10StateBlockMaskEnableAll");
    capture_t disable = (capture_t)GetProcAddress(m, "D3D10StateBlockMaskDisableCapture");
    capture_t enable = (capture_t)GetProcAddress(m, "D3D10StateBlockMaskEnableCapture");
    setting_t get = (setting_t)GetProcAddress(m, "D3D10StateBlockMaskGetSetting");
    CHECK(diff && isect && uni && disable_all && enable_all && disable && enable && get);
    if (!diff || !isect || !uni || !disable_all || !enable_all || !disable || !enable || !get) return;

    D3D10_STATE_BLOCK_MASK x, y, r;
    memset(&x, 0, sizeof(x)); memset(&y, 0, sizeof(y));
    x.VS = 0x33; y.VS = 0x55; x.Predication = 0x99; y.Predication = 0xaa;
    x.PSShaderResources[7] = 0xf0; y.PSShaderResources[7] = 0x3c;
    memset(&r, 0xcc, sizeof(r));
    CHECK(diff(&x, &y, &r) == S_OK && r.VS == 0x66 && r.Predication == 0x33 && r.PSShaderResources[7] == 0xcc && r.GS == 0);
    CHECK(isect(&x, &y, &r) == S_OK && r.VS == 0x11 && r.Predication == 0x88 && r.PSShaderResources[7] == 0x30);
    CHECK(uni(&x, &y, &r) == S_OK && r.VS == 0x77 && r.Predication == 0xbb && r.PSShaderResources[7] == 0xfc);
    CHECK(uni(&x, &x, &x) == S_OK && x.VS == 0x33);   /* in place */
    combine_t ops[3] = { diff, isect, uni };
    for (int i = 0; i < 3; i++) {
        CHECK(ops[i](NULL, &y, &r) == E_INVALIDARG);
        CHECK(ops[i](&x, NULL, &r) == E_INVALIDARG);
        CHECK(ops[i](&x, &y, NULL) == E_INVALIDARG);
    }

    memset(&r, 0xff, sizeof(r));
    CHECK(disable_all(&r) == S_OK && !r.VS && !r.Predication && !r.IAVertexBuffers[1]);
    CHECK(disable_all(NULL) == E_INVALIDARG);
    memset(&r, 0, sizeof(r));
    CHECK(enable_all(&r) == S_OK && r.VS == 0xff && r.Predication == 0xff && r.VSConstantBuffers[1] == 0xff);
    CHECK(enable_all(NULL) == E_INVALIDARG);

    /* single-slot states: only slot 0 exists */
    r.VS = 0xff;
    CHECK(disable(&r, D3D10_DST_VS, 0, 1) == S_OK && r.VS == 0xfe);
    CHECK(disable(&r, D3D10_DST_VS, 0, 4) == E_INVALIDARG);
    CHECK(disable(&r, D3D10_DST_VS, 1, 1) == E_INVALIDARG);
    CHECK(disable(NULL, D3D10_DST_VS, 0, 1) == E_INVALIDARG);
    CHECK(disable(&r, (D3D10_DEVICE_STATE_TYPES)0, 0, 1) == E_INVALIDARG);
    CHECK(disable(&r, (D3D10_DEVICE_STATE_TYPES)25, 0, 1) == E_INVALIDARG);
    r.VS = 0;
    CHECK(enable(&r, D3D10_DST_VS, 0, 1) == S_OK && r.VS == 0x01);
    CHECK(enable(&r, D3D10_DST_VS, 0, 4) == E_INVALIDARG);
    CHECK(enable(&r, D3D10_DST_VS, 1, 1) == E_INVALIDARG);
    CHECK(enable(NULL, D3D10_DST_VS, 0, 1) == E_INVALIDARG);
    CHECK(enable(&r, (D3D10_DEVICE_STATE_TYPES)25, 0, 1) == E_INVALIDARG);
    memset(&r, 0, sizeof(r));
    CHECK(enable(&r, D3D10_DST_PREDICATION, 0, 1) == S_OK && r.Predication == 1);
    CHECK(enable(&r, D3D10_DST_SO_BUFFERS, 0, 1) == S_OK && r.SOBuffers == 1);
    CHECK(enable(&r, D3D10_DST_OM_RENDER_TARGETS, 0, 1) == S_OK && r.OMRenderTargets == 1);
    CHECK(enable(&r, D3D10_DST_RS_VIEWPORTS, 0, 1) == S_OK && r.RSViewports == 1);

    /* slot ranges inside the 128 shader-resource slots, crossing byte borders */
    for (UINT i = 0; i < sizeof(ranges) / sizeof(ranges[0]); i++) {
        memset(&r, 0xff, sizeof(r));
        CHECK(disable(&r, D3D10_DST_VS_SHADER_RESOURCES, ranges[i].start, ranges[i].count) == S_OK);
        CHECK(!memcmp(r.VSShaderResources, ranges[i].off, 5) && r.VS == 0xff && r.VSConstantBuffers[0] == 0xff);
        memset(&r, 0, sizeof(r));
        CHECK(enable(&r, D3D10_DST_VS_SHADER_RESOURCES, ranges[i].start, ranges[i].count) == S_OK);
        CHECK(!memcmp(r.VSShaderResources, ranges[i].on, 5) && !r.VS && !r.VSConstantBuffers[0]);
    }
    /* the slot counts: 128 resources, 16 samplers, 14 constant buffers, 16 vertex buffers */
    memset(&r, 0, sizeof(r));
    CHECK(enable(&r, D3D10_DST_PS_SHADER_RESOURCES, 0, 128) == S_OK && r.PSShaderResources[15] == 0xff && !r.PSConstantBuffers[0]);
    CHECK(enable(&r, D3D10_DST_PS_SHADER_RESOURCES, 0, 129) == E_INVALIDARG);
    CHECK(enable(&r, D3D10_DST_PS_SHADER_RESOURCES, 128, 0) == E_INVALIDARG);
    CHECK(enable(&r, D3D10_DST_GS_SAMPLERS, 15, 1) == S_OK && r.GSSamplers[1] == 0x80);
    CHECK(enable(&r, D3D10_DST_GS_SAMPLERS, 15, 2) == E_INVALIDARG);
    CHECK(enable(&r, D3D10_DST_VS_CONSTANT_BUFFERS, 0, 14) == S_OK && r.VSConstantBuffers[0] == 0xff && r.VSConstantBuffers[1] == 0x3f);
    CHECK(enable(&r, D3D10_DST_VS_CONSTANT_BUFFERS, 14, 1) == E_INVALIDARG);
    CHECK(enable(&r, D3D10_DST_IA_VERTEX_BUFFERS, 8, 8) == S_OK && r.IAVertexBuffers[1] == 0xff && !r.IAVertexBuffers[0]);
    CHECK(enable(&r, D3D10_DST_VS_SAMPLERS, 2, 0xffffffffu) == E_INVALIDARG);   /* start + count wraps */

    r.VS = 0xff;
    CHECK(get(&r, D3D10_DST_VS, 0) == 1);
    CHECK(!get(&r, D3D10_DST_VS, 1));
    r.VS = 0xfe;
    CHECK(!get(&r, D3D10_DST_VS, 0));
    memset(&r, 0xff, sizeof(r));
    CHECK(get(&r, D3D10_DST_VS_SHADER_RESOURCES, 3) == 8);   /* the bit itself, not TRUE */
    CHECK(!get(&r, D3D10_DST_VS_SHADER_RESOURCES, 128));
    CHECK(!get(&r, D3D10_DST_VS_CONSTANT_BUFFERS, 14));   /* past the slot count, though the byte bit is set */
    CHECK(!get(&r, (D3D10_DEVICE_STATE_TYPES)25, 0));
    CHECK(!get(NULL, D3D10_DST_VS, 0));
    memset(&r, 0, sizeof(r));
    CHECK(!get(&r, D3D10_DST_VS_SHADER_RESOURCES, 3));
    r.IAIndexBuffer = 1;
    CHECK(get(&r, D3D10_DST_IA_INDEX_BUFFER, 0) == 1 && !get(&r, D3D10_DST_IA_INPUT_LAYOUT, 0));
}

int main(void)
{
    test_masks("d3d10.dll");
    test_masks("d3d10_1.dll");
    printf(fails ? "D3D10 FAIL (%d)\n" : "D3D10 OK\n", fails);
    return fails != 0;
}

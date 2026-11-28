/* D3D8 part of d3dbench (separate file: d3d8.h and d3d9.h conflict) */
#define COBJMACROS
#include "d3dbench.h"
#include <d3d8.h>
/* ---------------------------------------------------------------- D3D8 */
int run_d3d8(void)
{
    typedef IDirect3D8 *(WINAPI *create_t)(UINT);
    HMODULE m = LoadLibraryA("d3d8.dll");
    create_t create = m ? (create_t)GetProcAddress(m, "Direct3DCreate8") : NULL;
    FAILIF(!create, "d3d8.dll");
    IDirect3D8 *d3d = create(D3D_SDK_VERSION);
    FAILIF(!d3d, "Direct3DCreate8");
    D3DPRESENT_PARAMETERS pp = {0};
    pp.Windowed = TRUE; pp.SwapEffect = D3DSWAPEFFECT_DISCARD; pp.BackBufferFormat = D3DFMT_X8R8G8B8;
    pp.BackBufferWidth = 640; pp.BackBufferHeight = 360; pp.hDeviceWindow = wnd;
    IDirect3DDevice8 *dev;
    FAILIF(FAILED(IDirect3D8_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, wnd, D3DCREATE_HARDWARE_VERTEXPROCESSING, &pp, &dev)), "CreateDevice");
    IDirect3DVertexBuffer8 *vb; BYTE *p;
    FAILIF(FAILED(IDirect3DDevice8_CreateVertexBuffer(dev, 3 * 12, D3DUSAGE_WRITEONLY, D3DFVF_XYZ, D3DPOOL_DEFAULT, &vb)), "CreateVertexBuffer");
    static const float tri[] = { -1, -1, 0, 0, 1, 0, 1, -1, 0 };
    IDirect3DVertexBuffer8_Lock(vb, 0, 0, &p, 0); memcpy(p, tri, sizeof tri); IDirect3DVertexBuffer8_Unlock(vb);
    IDirect3DDevice8_SetRenderState(dev, D3DRS_LIGHTING, FALSE);
    IDirect3DDevice8_SetRenderState(dev, D3DRS_CULLMODE, D3DCULL_NONE);
    IDirect3DDevice8_SetTextureStageState(dev, 0, D3DTSS_COLOROP, D3DTOP_SELECTARG1);
    IDirect3DDevice8_SetTextureStageState(dev, 0, D3DTSS_COLORARG1, D3DTA_TFACTOR);
    IDirect3DDevice8_SetVertexShader(dev, D3DFVF_XYZ);
    IDirect3DDevice8_SetStreamSource(dev, 0, vb, 12);
    int frames = 0; double t0 = now(), t;
    do {
        IDirect3DDevice8_Clear(dev, 0, NULL, D3DCLEAR_TARGET, 0xFF202020, 1, 0);
        IDirect3DDevice8_BeginScene(dev);
        for (int i = 0; i < DRAWS; i++) {
            float x, y; place(i, &x, &y);
            D3DMATRIX w = {{{ 0.02f, 0, 0, 0, 0, 0.03f, 0, 0, 0, 0, 1, 0, x, y, 0.5f, 1 }}};
            IDirect3DDevice8_SetTransform(dev, D3DTS_WORLD, &w);
            IDirect3DDevice8_SetRenderState(dev, D3DRS_TEXTUREFACTOR, colour(i, frames));
            IDirect3DDevice8_DrawPrimitive(dev, D3DPT_TRIANGLELIST, 0, 1);
        }
        IDirect3DDevice8_EndScene(dev);
        FAILIF(FAILED(IDirect3DDevice8_Present(dev, NULL, NULL, NULL, NULL)), "Present");
        pump(); frames++;
    } while ((t = now() - t0) < SECONDS);
    IDirect3DVertexBuffer8_Release(vb); IDirect3DDevice8_Release(dev); IDirect3D8_Release(d3d);
    return report("d3d8", frames, t);
}


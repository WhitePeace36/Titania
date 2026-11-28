/* D3D9 part of d3dbench */
#define COBJMACROS
#include "d3dbench.h"
/* ---------------------------------------------------------------- D3D9 */
#include <d3d9.h>
int run_d3d9(void)
{
    typedef IDirect3D9 *(WINAPI *create_t)(UINT);
    HMODULE m = LoadLibraryA("d3d9.dll");
    create_t create = m ? (create_t)GetProcAddress(m, "Direct3DCreate9") : NULL;
    FAILIF(!create, "d3d9.dll");
    IDirect3D9 *d3d = create(D3D_SDK_VERSION);
    FAILIF(!d3d, "Direct3DCreate9");
    D3DPRESENT_PARAMETERS pp = {0};
    pp.Windowed = TRUE; pp.SwapEffect = D3DSWAPEFFECT_DISCARD; pp.BackBufferFormat = D3DFMT_X8R8G8B8;
    pp.BackBufferWidth = 640; pp.BackBufferHeight = 360; pp.hDeviceWindow = wnd; pp.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;
    IDirect3DDevice9 *dev;
    FAILIF(FAILED(IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, wnd, D3DCREATE_HARDWARE_VERTEXPROCESSING, &pp, &dev)), "CreateDevice");
    IDirect3DVertexBuffer9 *vb; void *p;
    FAILIF(FAILED(IDirect3DDevice9_CreateVertexBuffer(dev, 3 * 12, D3DUSAGE_WRITEONLY, D3DFVF_XYZ, D3DPOOL_DEFAULT, &vb, NULL)), "CreateVertexBuffer");
    static const float tri[] = { -1, -1, 0, 0, 1, 0, 1, -1, 0 };
    IDirect3DVertexBuffer9_Lock(vb, 0, 0, &p, 0); memcpy(p, tri, sizeof tri); IDirect3DVertexBuffer9_Unlock(vb);
    IDirect3DDevice9_SetRenderState(dev, D3DRS_LIGHTING, FALSE);
    IDirect3DDevice9_SetRenderState(dev, D3DRS_CULLMODE, D3DCULL_NONE);
    IDirect3DDevice9_SetTextureStageState(dev, 0, D3DTSS_COLOROP, D3DTOP_SELECTARG1);
    IDirect3DDevice9_SetTextureStageState(dev, 0, D3DTSS_COLORARG1, D3DTA_TFACTOR);
    IDirect3DDevice9_SetFVF(dev, D3DFVF_XYZ);
    IDirect3DDevice9_SetStreamSource(dev, 0, vb, 0, 12);
    int frames = 0; double t0 = now(), t;
    do {
        IDirect3DDevice9_Clear(dev, 0, NULL, D3DCLEAR_TARGET, 0xFF202020, 1, 0);
        IDirect3DDevice9_BeginScene(dev);
        for (int i = 0; i < DRAWS; i++) {
            float x, y; place(i, &x, &y);
            D3DMATRIX w = {{{ 0.02f, 0, 0, 0, 0, 0.03f, 0, 0, 0, 0, 1, 0, x, y, 0.5f, 1 }}};
            IDirect3DDevice9_SetTransform(dev, D3DTS_WORLD, &w);
            IDirect3DDevice9_SetRenderState(dev, D3DRS_TEXTUREFACTOR, colour(i, frames));
            IDirect3DDevice9_DrawPrimitive(dev, D3DPT_TRIANGLELIST, 0, 1);
        }
        IDirect3DDevice9_EndScene(dev);
        FAILIF(FAILED(IDirect3DDevice9_Present(dev, NULL, NULL, NULL, NULL)), "Present");
        pump(); frames++;
    } while ((t = now() - t0) < SECONDS);
    IDirect3DVertexBuffer9_Release(vb); IDirect3DDevice9_Release(dev); IDirect3D9_Release(d3d);
    return report("d3d9", frames, t);
}


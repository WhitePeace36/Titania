/* CPU-bound Direct3D benchmark, the same workload on D3D8, D3D9, D3D10 and D3D11 (through DXVK):
 * every frame DRAWS small triangles, each with its own transform/colour update (fixed-function
 * transform + texture factor on D3D8/9, a constant-buffer update on D3D10/11), 640x360, no vsync.
 * Prints "D3DBENCH api=... fps=..." and "D3DBENCH OK".
 * usage: d3dbench.exe d3d8|d3d9|d3d10|d3d11 [seconds] [draws] */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "d3dbench_shaders.h"
#include "d3dbench.h"
int run_d3d8(void);
int run_d3d9(void);

int DRAWS = 2000;
double SECONDS = 10;
HWND wnd;
static LARGE_INTEGER freq;
double now(void) { LARGE_INTEGER c; QueryPerformanceCounter(&c); return (double)c.QuadPart / freq.QuadPart; }
void pump(void) { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); }
void place(int i, float *x, float *y) { *x = -0.95f + 1.9f * (float)(i % 50) / 49.0f; *y = -0.95f + 1.9f * (float)((i / 50) % 40) / 39.0f; }
DWORD colour(int i, int f) { return 0xFF000000u | ((i * 37 + f) & 0xFF) << 16 | ((i * 11) & 0xFF) << 8 | ((f * 3) & 0xFF); }
int report(const char *api, int frames, double secs)
{
    printf("D3DBENCH api=%s draws=%d frames=%d seconds=%.2f fps=%.2f\n", api, DRAWS, frames, secs, frames / secs);
    if (frames > 0) printf("D3DBENCH OK\n");
    return frames > 0 ? 0 : 1;
}

/* ---------------------------------------------------------------- D3D10 */
#include <d3d10.h>
static int run_d3d10(void)
{
    typedef HRESULT (WINAPI *create_t)(IDXGIAdapter *, D3D10_DRIVER_TYPE, HMODULE, UINT, UINT, DXGI_SWAP_CHAIN_DESC *, IDXGISwapChain **, ID3D10Device **);
    HMODULE m = LoadLibraryA("d3d10.dll");
    create_t create = m ? (create_t)GetProcAddress(m, "D3D10CreateDeviceAndSwapChain") : NULL;
    FAILIF(!create, "d3d10.dll");
    DXGI_SWAP_CHAIN_DESC sd = {0};
    sd.BufferDesc.Width = 640; sd.BufferDesc.Height = 360; sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; sd.BufferCount = 2; sd.OutputWindow = wnd; sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
    IDXGISwapChain *sc; ID3D10Device *dev;
    HRESULT hr = create(NULL, D3D10_DRIVER_TYPE_HARDWARE, NULL, 0, D3D10_SDK_VERSION, &sd, &sc, &dev);
    if (FAILED(hr)) { printf("FAIL D3D10CreateDeviceAndSwapChain %#lx\n", hr); return 1; }
    ID3D10Texture2D *bb; ID3D10RenderTargetView *rtv;
    IDXGISwapChain_GetBuffer(sc, 0, &IID_ID3D10Texture2D, (void **)&bb);
    FAILIF(FAILED(ID3D10Device_CreateRenderTargetView(dev, (ID3D10Resource *)bb, NULL, &rtv)), "CreateRenderTargetView");
    ID3D10VertexShader *vs; ID3D10PixelShader *ps; ID3D10InputLayout *il; ID3D10Buffer *vb, *cb;
    FAILIF(FAILED(ID3D10Device_CreateVertexShader(dev, vs_code, sizeof vs_code, &vs)), "CreateVertexShader");
    FAILIF(FAILED(ID3D10Device_CreatePixelShader(dev, ps_code, sizeof ps_code, &ps)), "CreatePixelShader");
    D3D10_INPUT_ELEMENT_DESC el = { "POSITION", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, D3D10_INPUT_PER_VERTEX_DATA, 0 };
    FAILIF(FAILED(ID3D10Device_CreateInputLayout(dev, &el, 1, vs_code, sizeof vs_code, &il)), "CreateInputLayout");
    static const float tri[] = { -1, -1, 0, 1, 1, -1 };
    D3D10_BUFFER_DESC bd = { sizeof tri, D3D10_USAGE_IMMUTABLE, D3D10_BIND_VERTEX_BUFFER, 0, 0 };
    D3D10_SUBRESOURCE_DATA init = { tri, 0, 0 };
    FAILIF(FAILED(ID3D10Device_CreateBuffer(dev, &bd, &init, &vb)), "CreateBuffer vb");
    D3D10_BUFFER_DESC cd = { 32, D3D10_USAGE_DYNAMIC, D3D10_BIND_CONSTANT_BUFFER, D3D10_CPU_ACCESS_WRITE, 0 };
    FAILIF(FAILED(ID3D10Device_CreateBuffer(dev, &cd, NULL, &cb)), "CreateBuffer cb");
    D3D10_VIEWPORT vp = { 0, 0, 640, 360, 0, 1 };
    UINT stride = 8, off = 0;
    int frames = 0; double t0 = now(), t;
    do {
        static const float clear[4] = { 0.12f, 0.12f, 0.12f, 1 };
        ID3D10Device_ClearRenderTargetView(dev, rtv, clear);
        ID3D10Device_OMSetRenderTargets(dev, 1, &rtv, NULL);
        ID3D10Device_RSSetViewports(dev, 1, &vp);
        ID3D10Device_IASetInputLayout(dev, il);
        ID3D10Device_IASetPrimitiveTopology(dev, D3D10_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ID3D10Device_IASetVertexBuffers(dev, 0, 1, &vb, &stride, &off);
        ID3D10Device_VSSetShader(dev, vs); ID3D10Device_PSSetShader(dev, ps);
        ID3D10Device_VSSetConstantBuffers(dev, 0, 1, &cb);
        for (int i = 0; i < DRAWS; i++) {
            float *c;
            if (SUCCEEDED(ID3D10Buffer_Map(cb, D3D10_MAP_WRITE_DISCARD, 0, (void **)&c))) {
                place(i, &c[0], &c[1]); c[2] = c[3] = 0;
                DWORD k = colour(i, frames); c[4] = ((k >> 16) & 255) / 255.0f; c[5] = ((k >> 8) & 255) / 255.0f; c[6] = (k & 255) / 255.0f; c[7] = 1;
                ID3D10Buffer_Unmap(cb);
            }
            ID3D10Device_Draw(dev, 3, 0);
        }
        FAILIF(FAILED(IDXGISwapChain_Present(sc, 0, 0)), "Present");
        pump(); frames++;
    } while ((t = now() - t0) < SECONDS);
    ID3D10Buffer_Release(cb); ID3D10Buffer_Release(vb); ID3D10InputLayout_Release(il); ID3D10PixelShader_Release(ps); ID3D10VertexShader_Release(vs);
    ID3D10RenderTargetView_Release(rtv); ID3D10Texture2D_Release(bb); IDXGISwapChain_Release(sc); ID3D10Device_Release(dev);
    return report("d3d10", frames, t);
}

/* ---------------------------------------------------------------- D3D11 */
#include <d3d11.h>
static int run_d3d11(void)
{
    typedef HRESULT (WINAPI *create_t)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL *, UINT, UINT,
                                       const DXGI_SWAP_CHAIN_DESC *, IDXGISwapChain **, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    HMODULE m = LoadLibraryA("d3d11.dll");
    create_t create = m ? (create_t)GetProcAddress(m, "D3D11CreateDeviceAndSwapChain") : NULL;
    FAILIF(!create, "d3d11.dll");
    DXGI_SWAP_CHAIN_DESC sd = {0};
    sd.BufferDesc.Width = 640; sd.BufferDesc.Height = 360; sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; sd.BufferCount = 2; sd.OutputWindow = wnd; sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    IDXGISwapChain *sc; ID3D11Device *dev; ID3D11DeviceContext *ctx;
    HRESULT hr = create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &sd, &sc, &dev, NULL, &ctx);
    if (FAILED(hr)) { printf("FAIL D3D11CreateDeviceAndSwapChain %#lx\n", hr); return 1; }
    ID3D11Texture2D *bb; ID3D11RenderTargetView *rtv;
    IDXGISwapChain_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&bb);
    FAILIF(FAILED(ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)bb, NULL, &rtv)), "CreateRenderTargetView");
    ID3D11VertexShader *vs; ID3D11PixelShader *ps; ID3D11InputLayout *il; ID3D11Buffer *vb, *cb;
    FAILIF(FAILED(ID3D11Device_CreateVertexShader(dev, vs_code, sizeof vs_code, NULL, &vs)), "CreateVertexShader");
    FAILIF(FAILED(ID3D11Device_CreatePixelShader(dev, ps_code, sizeof ps_code, NULL, &ps)), "CreatePixelShader");
    D3D11_INPUT_ELEMENT_DESC el = { "POSITION", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, D3D11_INPUT_PER_VERTEX_DATA, 0 };
    FAILIF(FAILED(ID3D11Device_CreateInputLayout(dev, &el, 1, vs_code, sizeof vs_code, &il)), "CreateInputLayout");
    static const float tri[] = { -1, -1, 0, 1, 1, -1 };
    D3D11_BUFFER_DESC bd = { sizeof tri, D3D11_USAGE_IMMUTABLE, D3D11_BIND_VERTEX_BUFFER, 0, 0, 0 };
    D3D11_SUBRESOURCE_DATA init = { tri, 0, 0 };
    FAILIF(FAILED(ID3D11Device_CreateBuffer(dev, &bd, &init, &vb)), "CreateBuffer vb");
    D3D11_BUFFER_DESC cd = { 32, D3D11_USAGE_DYNAMIC, D3D11_BIND_CONSTANT_BUFFER, D3D11_CPU_ACCESS_WRITE, 0, 0 };
    FAILIF(FAILED(ID3D11Device_CreateBuffer(dev, &cd, NULL, &cb)), "CreateBuffer cb");
    D3D11_VIEWPORT vp = { 0, 0, 640, 360, 0, 1 };
    UINT stride = 8, off = 0;
    int frames = 0; double t0 = now(), t;
    do {
        static const float clear[4] = { 0.12f, 0.12f, 0.12f, 1 };
        ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, clear);
        ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &rtv, NULL);
        ID3D11DeviceContext_RSSetViewports(ctx, 1, &vp);
        ID3D11DeviceContext_IASetInputLayout(ctx, il);
        ID3D11DeviceContext_IASetPrimitiveTopology(ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ID3D11DeviceContext_IASetVertexBuffers(ctx, 0, 1, &vb, &stride, &off);
        ID3D11DeviceContext_VSSetShader(ctx, vs, NULL, 0); ID3D11DeviceContext_PSSetShader(ctx, ps, NULL, 0);
        ID3D11DeviceContext_VSSetConstantBuffers(ctx, 0, 1, &cb);
        for (int i = 0; i < DRAWS; i++) {
            D3D11_MAPPED_SUBRESOURCE ms;
            if (SUCCEEDED(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)cb, 0, D3D11_MAP_WRITE_DISCARD, 0, &ms))) {
                float *c = ms.pData;
                place(i, &c[0], &c[1]); c[2] = c[3] = 0;
                DWORD k = colour(i, frames); c[4] = ((k >> 16) & 255) / 255.0f; c[5] = ((k >> 8) & 255) / 255.0f; c[6] = (k & 255) / 255.0f; c[7] = 1;
                ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)cb, 0);
            }
            ID3D11DeviceContext_Draw(ctx, 3, 0);
        }
        FAILIF(FAILED(IDXGISwapChain_Present(sc, 0, 0)), "Present");
        pump(); frames++;
    } while ((t = now() - t0) < SECONDS);
    ID3D11Buffer_Release(cb); ID3D11Buffer_Release(vb); ID3D11InputLayout_Release(il); ID3D11PixelShader_Release(ps); ID3D11VertexShader_Release(vs);
    ID3D11RenderTargetView_Release(rtv); ID3D11Texture2D_Release(bb); IDXGISwapChain_Release(sc); ID3D11DeviceContext_Release(ctx); ID3D11Device_Release(dev);
    return report("d3d11", frames, t);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *api = argc > 1 ? argv[1] : "d3d11";
    if (argc > 2) SECONDS = atof(argv[2]);
    if (argc > 3) DRAWS = atoi(argv[3]);
    QueryPerformanceFrequency(&freq);
    WNDCLASSA wc = {0}; wc.lpfnWndProc = DefWindowProcA; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "D3DBench";
    RegisterClassA(&wc);
    RECT r = { 0, 0, 640, 360 }; AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    wnd = CreateWindowA("D3DBench", api, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, r.right - r.left, r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
    pump();
    if (!strcmp(api, "d3d8")) return run_d3d8();
    if (!strcmp(api, "d3d9")) return run_d3d9();
    if (!strcmp(api, "d3d10")) return run_d3d10();
    return run_d3d11();
}

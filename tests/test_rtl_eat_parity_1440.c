/* Focused dual-arch regression test for:
 *  1. ntdll PE EAT / GetProcAddress / LdrGetProcedureAddress / ordinal parity across
 *     the 6 Proton-shaped x64 nt_body exports (Bodycam Pass 17/19/20) + prologue preservation.
 *  2. Fiber-TLS isolation of tl_loader_callout_depth across SwitchToFiber inside
 *     LdrRegisterDllNotification callbacks (#50).
 *  3. D2D1 CommandList self-draw open list -> D2DERR_WRONG_STATE (not D2DERR_CYCLIC_GRAPH),
 *     plus O(1)-stack iterative deep nesting (both direct DrawImage and ImageBrush chains)
 *     and iterative GetImageLocalBounds.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1_1.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; char *Buffer; } ANSI_STR;
typedef LONG (WINAPI *ldr_gpa_t)(HMODULE, const ANSI_STR *, ULONG, void **);
typedef LONG (WINAPI *ldr_reg_notif_t)(ULONG, void (WINAPI *)(ULONG, const void *, void *), void *, void **);
typedef LONG (WINAPI *ldr_unreg_notif_t)(void *);

static void *eat_find(HMODULE mod, const char *name, WORD *out_ord)
{
    BYTE *b = (BYTE *)mod;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames);
    DWORD *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    long lo = 0, hi = (long)ed->NumberOfNames - 1;
    while (lo <= hi) {
        long mid = (lo + hi) / 2;
        int c = strcmp((const char *)(b + names[mid]), name);
        if (!c) {
            WORD idx = ords[mid];
            if (idx >= ed->NumberOfFunctions) return NULL;
            if (out_ord) *out_ord = (WORD)(ed->Base + idx);
            return b + funcs[idx];
        }
        if (c < 0) lo = mid + 1;
        else hi = mid - 1;
    }
    return NULL;
}

static void test_ntdll_eat_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (!nt) return;
    ldr_gpa_t p_ldr_gpa = (ldr_gpa_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddress");
    CHECK(p_ldr_gpa != NULL, "LdrGetProcedureAddress");

    static const char *const syms[] = {
        "RtlUserThreadStart",
        "KiUserApcDispatcher",
        "LdrInitializeThunk",
        "KiUserCallbackDispatcher",
        "__wine_unix_call",
        "wine_nt_to_unix_file_name",
        "wine_server_call",
    };
    for (size_t i = 0; i < sizeof(syms) / sizeof(syms[0]); i++) {
        WORD ord = 0;
        void *ew = eat_find(nt, syms[i], &ord);
        void *gp = (void *)GetProcAddress(nt, syms[i]);
        void *gp_ord = ord ? (void *)GetProcAddress(nt, MAKEINTRESOURCEA(ord)) : NULL;
        void *lo = NULL;
        ANSI_STR as = { (USHORT)strlen(syms[i]), (USHORT)(strlen(syms[i]) + 1), (char *)syms[i] };
        LONG st = p_ldr_gpa ? p_ldr_gpa(nt, &as, 0, &lo) : -1;
        CHECK(ew != NULL && gp == ew && gp_ord == ew && st == 0 && lo == ew,
              "ntdll!%s mismatch: eat=%p gpa=%p ord=%p ldr=%p st=0x%08lx",
              syms[i], ew, gp, gp_ord, lo, (unsigned long)st);
        if (ew) {
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(VirtualQuery(ew, &mbi, sizeof mbi) == sizeof mbi &&
                  mbi.Type == MEM_IMAGE && mbi.AllocationBase == (void *)nt &&
                  mbi.Protect == PAGE_EXECUTE_READ,
                  "ntdll!%s not MEM_IMAGE PAGE_EXECUTE_READ", syms[i]);
        }
    }
#ifdef _WIN64
    /* Verify Proton-shaped prologues remain intact (Bodycam Pass 17/19/20) */
    const BYTE *uts = (const BYTE *)eat_find(nt, "RtlUserThreadStart", NULL);
    const BYTE *kuad = (const BYTE *)eat_find(nt, "KiUserApcDispatcher", NULL);
    const BYTE *ldr  = (const BYTE *)eat_find(nt, "LdrInitializeThunk", NULL);
    const BYTE *kucb = (const BYTE *)eat_find(nt, "KiUserCallbackDispatcher", NULL);
    const BYTE *ucall = (const BYTE *)eat_find(nt, "__wine_unix_call", NULL);
    const BYTE *nt2u = (const BYTE *)eat_find(nt, "wine_nt_to_unix_file_name", NULL);
    const BYTE *wsc = (const BYTE *)eat_find(nt, "wine_server_call", NULL);
    CHECK(uts && memcmp(uts, "\x48\x83\xEC\x48\x48\x89\x4C\x24\x20\x48\x89\x54\x24\x28", 14) == 0 && uts[24] == 0xFF && uts[25] == 0x25,
          "RtlUserThreadStart prologue");
    CHECK(kuad && memcmp(kuad, "\x48\x8B\x0C\x24\x48\x8B\x54\x24\x08", 9) == 0 && kuad[22] == 0xFC && kuad[24] == 0xFF && kuad[25] == 0x25,
          "KiUserApcDispatcher prologue");
    CHECK(ldr && memcmp(ldr, "\x48\x83\xEC\x28\x48\x89\x4C\x24\x08\x48\x89\x54\x24\x10", 14) == 0 && ldr[22] == 0xFC && ldr[24] == 0xFF && ldr[25] == 0x25,
          "LdrInitializeThunk prologue");
    CHECK(kucb && memcmp(kucb, "\x48\x89\x4C\x24\x08\x48\x89\x54\x24\x10\x4C\x89\x44\x24\x18", 15) == 0 && kucb[23] == 0xFC && kucb[24] == 0xFF && kucb[25] == 0x25,
          "KiUserCallbackDispatcher prologue");
    CHECK(ucall && memcmp(ucall, "\x48\xFF\x25", 3) == 0, "__wine_unix_call prologue");
    CHECK(nt2u && memcmp(nt2u, "\x55\x48\x89\xE5\x48\x83\xEC\x40", 8) == 0 && nt2u[0x32] == 0xFF && nt2u[0x33] == 0x15,
          "wine_nt_to_unix_file_name prologue");
    CHECK(wsc && memcmp(wsc, "\xBA\x03\x00\x00\x00\x49\x89\xC8\x48\x8B\x0D", 11) == 0 &&
          wsc[15] == 0x48 && wsc[16] == 0xFF && wsc[17] == 0x25,
          "wine_server_call prologue");
#endif
}

typedef BOOLEAN (WINAPI *in_callout_t)(void);
static LPVOID g_main_fib, g_sub_fib;
static in_callout_t g_in_callout;
static int g_notif_hits, g_sub_fib_ran;

static VOID WINAPI sub_fiber_proc(LPVOID param)
{
    (void)param;
    g_sub_fib_ran++;
    /* Running on a separate fiber while main fiber is inside LdrRegisterDllNotification callback:
     * tl_loader_callout_depth is per-fiber, so RtlIsThreadWithinLoaderCallout() MUST be 0 here. */
    CHECK(g_in_callout && g_in_callout() == 0, "sub fiber RtlIsThreadWithinLoaderCallout != 0");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "sub fiber GetModuleHandleA");
    SwitchToFiber(g_main_fib);
}

static void WINAPI dll_notif_cb(ULONG reason, const void *data, void *ctx)
{
    (void)reason; (void)data; (void)ctx;
    if (g_notif_hits++ == 0 && g_sub_fib) {
        CHECK(g_in_callout && g_in_callout() == 1, "notif before SwitchToFiber RtlIsThreadWithinLoaderCallout != 1");
        SwitchToFiber(g_sub_fib);
        CHECK(g_in_callout && g_in_callout() == 1, "notif after SwitchToFiber RtlIsThreadWithinLoaderCallout != 1");
    }
}

static void test_loader_callout_fiber_tls(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ldr_reg_notif_t p_reg = (ldr_reg_notif_t)(void *)GetProcAddress(nt, "LdrRegisterDllNotification");
    ldr_unreg_notif_t p_unreg = (ldr_unreg_notif_t)(void *)GetProcAddress(nt, "LdrUnregisterDllNotification");
    g_in_callout = (in_callout_t)(void *)GetProcAddress(nt, "RtlIsThreadWithinLoaderCallout");
    CHECK(p_reg && p_unreg && g_in_callout, "Ldr*DllNotification + RtlIsThreadWithinLoaderCallout exports");
    if (!p_reg || !p_unreg || !g_in_callout) return;

    CHECK(g_in_callout() == 0, "before LoadLibraryA RtlIsThreadWithinLoaderCallout != 0");
    g_main_fib = ConvertThreadToFiber(NULL);
    CHECK(g_main_fib != NULL, "ConvertThreadToFiber");
    if (!g_main_fib) return;
    g_sub_fib = CreateFiber(0, sub_fiber_proc, NULL);
    CHECK(g_sub_fib != NULL, "CreateFiber");
    void *cookie = NULL;
    if (g_sub_fib && p_reg(0, dll_notif_cb, NULL, &cookie) == 0 && cookie) {
        HMODULE m = LoadLibraryA("version.dll");
        CHECK(m != NULL, "LoadLibraryA(version.dll) with fiber-switching notif");
        CHECK(g_in_callout() == 0, "after LoadLibraryA RtlIsThreadWithinLoaderCallout != 0");
        if (m) FreeLibrary(m);
        p_unreg(cookie);
    }
    CHECK(g_notif_hits >= 1 && g_sub_fib_ran == 1,
          "notif=%d sub_fib=%d", g_notif_hits, g_sub_fib_ran);
    if (g_sub_fib) { DeleteFiber(g_sub_fib); g_sub_fib = NULL; }
    ConvertFiberToThread();
    g_main_fib = NULL;
}

static const GUID IID_ID2D1Factory1_local = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_IDXGIDevice_local   = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };

typedef HRESULT (WINAPI *d3d11_create_t)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, ID3D11Device **, UINT *, ID3D11DeviceContext **);
typedef HRESULT (WINAPI *d2d1_create_t)(D2D1_FACTORY_TYPE, REFIID, const void *, void **);

static HRESULT close_cmdlist(struct ID2D1Image *cl)
{
    return ((HRESULT (WINAPI *)(void *))(*(void ***)cl)[5])(cl);
}

static void test_d2d1_commandlist_deep(void)
{
    HMODULE h_d3d = LoadLibraryA("d3d11.dll");
    HMODULE h_d2d = LoadLibraryA("d2d1.dll");
    if (!h_d3d || !h_d2d) return;
    d3d11_create_t p_d3d = (d3d11_create_t)(void *)GetProcAddress(h_d3d, "D3D11CreateDevice");
    d2d1_create_t p_d2d = (d2d1_create_t)(void *)GetProcAddress(h_d2d, "D2D1CreateFactory");
    if (!p_d3d || !p_d2d) return;

    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    UINT fl = D3D_FEATURE_LEVEL_11_0;
    if (FAILED(p_d3d(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                     &fl, 1, D3D11_SDK_VERSION, &d3d_dev, NULL, &d3d_ctx)) || !d3d_dev)
        return; /* no GPU/DXVK available */

    IDXGIDevice *dxgi = NULL;
    ID2D1Factory1 *fac = NULL;
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)d3d_dev, &IID_IDXGIDevice_local, (void **)&dxgi)) &&
        SUCCEEDED(p_d2d(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1_local, NULL, (void **)&fac)) &&
        SUCCEEDED(ID2D1Factory1_CreateDevice(fac, dxgi, &dev)) &&
        SUCCEEDED(ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc))) {
        ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
        D2D1_SIZE_U sz = { 16, 16 };
        D2D1_BITMAP_PROPERTIES1 bp;
        memset(&bp, 0, sizeof bp);
        bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        bp.dpiX = 96.0f; bp.dpiY = 96.0f;
        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
        ID2D1Bitmap1 *target = NULL;
        typedef HRESULT (WINAPI *cb1_t)(ID2D1DeviceContext *, D2D1_SIZE_U, const void *, UINT32, const D2D1_BITMAP_PROPERTIES1 *, ID2D1Bitmap1 **);
        cb1_t p_cb1 = (cb1_t)((*(void ***)dc)[57]);
        D2D1_COLOR_F green_c = { 0.0f, 1.0f, 0.0f, 1.0f };
        ID2D1SolidColorBrush *green = NULL;
        ID2D1RenderTarget_CreateSolidColorBrush(rt, &green_c, NULL, &green);

        if (SUCCEEDED(p_cb1(dc, sz, NULL, 0, &bp, &target)) && target && green) {
            /* 1. Self-draw of an open CommandList must return D2DERR_WRONG_STATE (0x88990001) */
            struct ID2D1Image *self_cl = NULL;
            CHECK(SUCCEEDED(ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&self_cl)) && self_cl,
                  "CreateCommandList self");
            if (self_cl) {
                ID2D1DeviceContext_SetTarget(dc, self_cl);
                ID2D1RenderTarget_BeginDraw(rt);
                ID2D1DeviceContext_DrawImage(dc, self_cl, NULL, NULL,
                                             D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                HRESULT hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                CHECK(hr == (HRESULT)0x88990001u, "self-draw open list hr=0x%08lx (want D2DERR_WRONG_STATE)", (unsigned long)hr);
                ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)target);
                IUnknown_Release((IUnknown *)self_cl);
            }

            /* 2. Deep direct DrawImage nesting (300 levels) + GetImageLocalBounds */
            D2D1_RECT_F all = { 0, 0, 16, 16 };
            struct ID2D1Image *l = NULL;
            ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&l);
            if (l) {
                ID2D1DeviceContext_SetTarget(dc, l);
                ID2D1RenderTarget_BeginDraw(rt);
                ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)green);
                ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)target);
                close_cmdlist(l);

                HRESULT hr = S_OK;
                int lv = 0;
                for (; hr == S_OK && lv < 300; lv++) {
                    struct ID2D1Image *next = NULL;
                    hr = ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&next);
                    if (FAILED(hr) || !next) break;
                    ID2D1DeviceContext_SetTarget(dc, next);
                    ID2D1RenderTarget_BeginDraw(rt);
                    ID2D1DeviceContext_DrawImage(dc, l, NULL, NULL,
                                                 D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                    ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)target);
                    close_cmdlist(next);
                    if (SUCCEEDED(hr)) { IUnknown_Release((IUnknown *)l); l = next; }
                    else IUnknown_Release((IUnknown *)next);
                }
                CHECK(lv == 300 && hr == S_OK, "direct 300-level build lv=%d hr=0x%08lx", lv, (unsigned long)hr);
                ID2D1RenderTarget_BeginDraw(rt);
                ID2D1DeviceContext_DrawImage(dc, l, NULL, NULL,
                                             D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                CHECK(hr == S_OK, "direct 300-level draw hr=0x%08lx", (unsigned long)hr);
                D2D1_RECT_F lb = { 0 };
                hr = ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb);
                CHECK(hr == S_OK && lb.right == 16.0f && lb.bottom == 16.0f,
                      "direct 300-level bounds hr=0x%08lx r=%f b=%f", (unsigned long)hr, lb.right, lb.bottom);
                IUnknown_Release((IUnknown *)l);
            }

            /* 3. Deep ImageBrush(CommandList) nesting (300 levels) */
            l = NULL;
            ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&l);
            if (l) {
                ID2D1DeviceContext_SetTarget(dc, l);
                ID2D1RenderTarget_BeginDraw(rt);
                ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)green);
                ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)target);
                close_cmdlist(l);

                D2D1_IMAGE_BRUSH_PROPERTIES ip = { { 0, 0, 8, 8 }, D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP, D2D1_INTERPOLATION_MODE_LINEAR };
                HRESULT hr = S_OK;
                int lv = 0;
                for (; hr == S_OK && lv < 300; lv++) {
                    ID2D1ImageBrush *ib = NULL;
                    hr = ID2D1DeviceContext_CreateImageBrush(dc, l, &ip, NULL, &ib);
                    if (FAILED(hr) || !ib) break;
                    struct ID2D1Image *next = NULL;
                    hr = ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&next);
                    if (FAILED(hr) || !next) { IUnknown_Release((IUnknown *)ib); break; }
                    ID2D1DeviceContext_SetTarget(dc, next);
                    ID2D1RenderTarget_BeginDraw(rt);
                    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)ib);
                    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                    ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)target);
                    close_cmdlist(next);
                    IUnknown_Release((IUnknown *)ib);
                    if (SUCCEEDED(hr)) { IUnknown_Release((IUnknown *)l); l = next; }
                    else IUnknown_Release((IUnknown *)next);
                }
                CHECK(lv == 300 && hr == S_OK, "brush 300-level build lv=%d hr=0x%08lx", lv, (unsigned long)hr);
                ID2D1RenderTarget_BeginDraw(rt);
                ID2D1DeviceContext_DrawImage(dc, l, NULL, NULL,
                                             D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                CHECK(hr == S_OK, "brush 300-level draw hr=0x%08lx", (unsigned long)hr);
                IUnknown_Release((IUnknown *)l);
            }
        }
        ID2D1DeviceContext_SetTarget(dc, NULL);
        if (green) IUnknown_Release((IUnknown *)green);
        if (target) IUnknown_Release((IUnknown *)target);
    }
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (dev) IUnknown_Release((IUnknown *)dev);
    if (fac) IUnknown_Release((IUnknown *)fac);
    if (dxgi) IUnknown_Release((IUnknown *)dxgi);
    if (d3d_ctx) IUnknown_Release((IUnknown *)d3d_ctx);
    IUnknown_Release((IUnknown *)d3d_dev);
}

int main(void)
{
    test_ntdll_eat_parity();
    test_loader_callout_fiber_tls();
    test_d2d1_commandlist_deep();
    if (g_fails) {
        fprintf(stderr, "TEST_RTL_EAT_PARITY_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_RTL_EAT_PARITY_1440 OK\n");
    return 0;
}

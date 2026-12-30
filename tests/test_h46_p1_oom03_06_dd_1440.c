/*
 * test_h46_p1_oom03_06_dd_1440.c — Hunt 46 P1 regression test (dual-arch x86_64 & i386):
 *   1. H46-PKO-10 (src/ddraw.cpp): DirectDraw copy_rect (IDirect3DDevice7::Load) downward
 *      self-overlap (dy > sy) on both non-client & client-memory 32-bit and 4-bit paletted
 *      surfaces, plus K_PAL4 horizontal rightward (dx > sx) & leftward (dx < sx) overlap.
 *   2. H46-OOM-06 (ddraw, msasn1, snmp_net_ext, p3_nobuiltin_c, kernel32_heap, msvcrt):
 *      zero-alloc C++17 extract/insert reallocation tracking across pointer relocations.
 *   3. H46-OOM-03 (perflib, dhcpcsvc, msi_db): properly probed unordered_map growth/rehash
 *      on PerfSetCounterSetInfo/PerfCreateInstance, Dhcpv6SetUserClass, and MSI aux_ensure_pos.
 *   4. H46-AV-03 (writewatch, snmp_net_ext/mprapi, ws2_32_ws1, ws2_32_dns, kernel32_nls_cal_ext):
 *      backwards tt_poke_copy -> tt_peek_copy fixes on valid & faulting guest pointers.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ddraw.h>
#include <d3d.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

/* ---- 1. H46-PKO-10: DirectDraw copy_rect self-overlapping Load ---- */
static uint8_t get_pal4(const uint8_t *row, int x)
{
    return (uint8_t)((row[x >> 1] >> ((x & 1) ? 0 : 4)) & 0xFu);
}
static void set_pal4(uint8_t *row, int x, uint8_t v)
{
    uint8_t *b = row + (x >> 1);
    if (x & 1) *b = (uint8_t)((*b & 0xF0u) | (v & 0xFu));
    else       *b = (uint8_t)((*b & 0x0Fu) | ((v & 0xFu) << 4));
}

static void test_ddraw_self_overlap(void)
{
    IDirectDraw7 *dd = NULL;
    HRESULT hr = DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd != NULL, "DirectDrawCreateEx hr=%#lx", (unsigned long)hr);
    if (!dd) return;
    hr = IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "SetCooperativeLevel hr=%#lx", (unsigned long)hr);

    IDirect3D7 *d3d = NULL;
    HMODULE h_d3d700 = LoadLibraryA("d3dim700.dll");
    typedef HRESULT (WINAPI *fn_d3d7_create)(void *, void **, void *);
    fn_d3d7_create pD3D7Create = h_d3d700 ? (fn_d3d7_create)GetProcAddress(h_d3d700, "Direct3DCreate") : NULL;
    hr = pD3D7Create ? pD3D7Create(dd, (void **)&d3d, NULL) : E_FAIL;
    CHECK(hr == DD_OK && d3d != NULL, "d3dim700 Direct3DCreate hr=%#lx", (unsigned long)hr);
    if (!d3d) { if (h_d3d700) FreeLibrary(h_d3d700); IDirectDraw7_Release(dd); return; }

    DDSURFACEDESC2 rtd = { sizeof(rtd) };
    rtd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    rtd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE | DDSCAPS_SYSTEMMEMORY;
    rtd.dwWidth = 16;
    rtd.dwHeight = 16;
    IDirectDrawSurface7 *rt = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &rtd, &rt, NULL);
    CHECK(hr == DD_OK && rt != NULL, "CreateSurface rt hr=%#lx", (unsigned long)hr);

    IDirect3DDevice7 *dev = NULL;
    if (rt) {
        hr = IDirect3D7_CreateDevice(d3d, &IID_IDirect3DTnLHalDevice, rt, &dev);
        CHECK(hr == D3D_OK && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    }
    if (!dev) {
        if (rt) IDirectDrawSurface7_Release(rt);
        IDirect3D7_Release(d3d);
        if (h_d3d700) FreeLibrary(h_d3d700);
        IDirectDraw7_Release(dd);
        return;
    }

    /* 1a. Non-client 32-bit RGBA texture: downward self-overlap dy=2 > sy=0 */
    {
        DDSURFACEDESC2 sd = { sizeof(sd) };
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
        sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_SYSTEMMEMORY;
        sd.dwWidth = 8;
        sd.dwHeight = 8;
        sd.ddpfPixelFormat.dwSize = sizeof(sd.ddpfPixelFormat);
        sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_ALPHAPIXELS;
        sd.ddpfPixelFormat.dwRGBBitCount = 32;
        sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
        sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
        sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;
        sd.ddpfPixelFormat.dwRGBAlphaBitMask = 0xFF000000u;
        IDirectDrawSurface7 *tex = NULL;
        hr = IDirectDraw7_CreateSurface(dd, &sd, &tex, NULL);
        CHECK(hr == DD_OK && tex != NULL, "CreateSurface 32bpp non-client hr=%#lx", (unsigned long)hr);
        if (tex) {
            DDSURFACEDESC2 lk = { sizeof(lk) };
            hr = IDirectDrawSurface7_Lock(tex, NULL, &lk, DDLOCK_WAIT, NULL);
            CHECK(hr == DD_OK, "Lock 32bpp hr=%#lx", (unsigned long)hr);
            if (hr == DD_OK) {
                for (int y = 0; y < 8; y++) {
                    uint32_t *row = (uint32_t *)((uint8_t *)lk.lpSurface + y * lk.lPitch);
                    for (int x = 0; x < 8; x++) row[x] = 0xA0000000u | ((uint32_t)y << 8) | (uint32_t)x;
                }
                IDirectDrawSurface7_Unlock(tex, NULL);
            }
            POINT dp = { 0, 2 };
            RECT sr = { 0, 0, 8, 6 };
            hr = IDirect3DDevice7_Load(dev, tex, &dp, tex, &sr, 0);
            CHECK(hr == D3D_OK, "Load 32bpp self-overlap hr=%#lx", (unsigned long)hr);
            memset(&lk, 0, sizeof(lk)); lk.dwSize = sizeof(lk);
            hr = IDirectDrawSurface7_Lock(tex, NULL, &lk, DDLOCK_READONLY | DDLOCK_WAIT, NULL);
            if (hr == DD_OK) {
                int bad = 0;
                for (int y = 0; y < 6; y++) {
                    const uint32_t *row = (const uint32_t *)((const uint8_t *)lk.lpSurface + (y + 2) * lk.lPitch);
                    for (int x = 0; x < 8; x++) {
                        uint32_t want = 0xA0000000u | ((uint32_t)y << 8) | (uint32_t)x;
                        if (row[x] != want) bad++;
                    }
                }
                CHECK(bad == 0, "32bpp non-client downward overlap corrupted %d pixels", bad);
                IDirectDrawSurface7_Unlock(tex, NULL);
            }
            IDirectDrawSurface7_Release(tex);
        }
    }

    /* 1b. Client-memory 32-bit RGBA texture: downward self-overlap dy=2 > sy=0 */
    {
        uint32_t pixels[8 * 8];
        for (int y = 0; y < 8; y++)
            for (int x = 0; x < 8; x++)
                pixels[y * 8 + x] = 0xB0000000u | ((uint32_t)y << 8) | (uint32_t)x;
        DDSURFACEDESC2 sd = { sizeof(sd) };
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH | DDSD_LPSURFACE | DDSD_PIXELFORMAT;
        sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_SYSTEMMEMORY;
        sd.dwWidth = 8;
        sd.dwHeight = 8;
        sd.lPitch = 8 * 4;
        sd.lpSurface = pixels;
        sd.ddpfPixelFormat.dwSize = sizeof(sd.ddpfPixelFormat);
        sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_ALPHAPIXELS;
        sd.ddpfPixelFormat.dwRGBBitCount = 32;
        sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
        sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
        sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;
        sd.ddpfPixelFormat.dwRGBAlphaBitMask = 0xFF000000u;
        IDirectDrawSurface7 *tex = NULL;
        hr = IDirectDraw7_CreateSurface(dd, &sd, &tex, NULL);
        CHECK(hr == DD_OK && tex != NULL, "CreateSurface 32bpp client hr=%#lx", (unsigned long)hr);
        if (tex) {
            POINT dp = { 0, 2 };
            RECT sr = { 0, 0, 8, 6 };
            hr = IDirect3DDevice7_Load(dev, tex, &dp, tex, &sr, 0);
            CHECK(hr == D3D_OK, "Load 32bpp client self-overlap hr=%#lx", (unsigned long)hr);
            int bad = 0;
            for (int y = 0; y < 6; y++)
                for (int x = 0; x < 8; x++)
                    if (pixels[(y + 2) * 8 + x] != (0xB0000000u | ((uint32_t)y << 8) | (uint32_t)x)) bad++;
            CHECK(bad == 0, "32bpp client downward overlap corrupted %d pixels", bad);
            IDirectDrawSurface7_Release(tex);
        }
    }

    /* 1c. Non-client K_PAL4 texture: downward (dy>sy) + horizontal rightward (dx>sx) + leftward (dx<sx) */
    {
        DDSURFACEDESC2 sd = { sizeof(sd) };
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
        sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_SYSTEMMEMORY;
        sd.dwWidth = 16;
        sd.dwHeight = 8;
        sd.ddpfPixelFormat.dwSize = sizeof(sd.ddpfPixelFormat);
        sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED4;
        sd.ddpfPixelFormat.dwRGBBitCount = 4;
        IDirectDrawSurface7 *tex = NULL;
        hr = IDirectDraw7_CreateSurface(dd, &sd, &tex, NULL);
        CHECK(hr == DD_OK && tex != NULL, "CreateSurface PAL4 non-client hr=%#lx", (unsigned long)hr);
        if (tex) {
            DDSURFACEDESC2 lk = { sizeof(lk) };
            hr = IDirectDrawSurface7_Lock(tex, NULL, &lk, DDLOCK_WAIT, NULL);
            if (hr == DD_OK) {
                for (int y = 0; y < 8; y++) {
                    uint8_t *row = (uint8_t *)lk.lpSurface + y * lk.lPitch;
                    for (int x = 0; x < 16; x++) set_pal4(row, x, (uint8_t)((y * 3 + x) & 0xFu));
                }
                IDirectDrawSurface7_Unlock(tex, NULL);
            }
            /* Downward overlap dy=2 > sy=0 */
            POINT dp = { 0, 2 };
            RECT sr = { 0, 0, 16, 6 };
            hr = IDirect3DDevice7_Load(dev, tex, &dp, tex, &sr, 0);
            CHECK(hr == D3D_OK, "Load PAL4 downward hr=%#lx", (unsigned long)hr);
            memset(&lk, 0, sizeof(lk)); lk.dwSize = sizeof(lk);
            if (IDirectDrawSurface7_Lock(tex, NULL, &lk, DDLOCK_READONLY | DDLOCK_WAIT, NULL) == DD_OK) {
                int bad = 0;
                for (int y = 0; y < 6; y++) {
                    const uint8_t *row = (const uint8_t *)lk.lpSurface + (y + 2) * lk.lPitch;
                    for (int x = 0; x < 16; x++)
                        if (get_pal4(row, x) != (uint8_t)((y * 3 + x) & 0xFu)) bad++;
                }
                CHECK(bad == 0, "PAL4 non-client downward overlap corrupted %d nibbles", bad);
                IDirectDrawSurface7_Unlock(tex, NULL);
            }
            /* Reset row 0 and test same-row rightward odd-nibble shift dx=1 > sx=0 */
            memset(&lk, 0, sizeof(lk)); lk.dwSize = sizeof(lk);
            if (IDirectDrawSurface7_Lock(tex, NULL, &lk, DDLOCK_WAIT, NULL) == DD_OK) {
                uint8_t *row = (uint8_t *)lk.lpSurface;
                for (int x = 0; x < 16; x++) set_pal4(row, x, (uint8_t)(x & 0xFu));
                IDirectDrawSurface7_Unlock(tex, NULL);
            }
            POINT dp_r = { 1, 0 };
            RECT sr_r = { 0, 0, 12, 1 };
            hr = IDirect3DDevice7_Load(dev, tex, &dp_r, tex, &sr_r, 0);
            CHECK(hr == D3D_OK, "Load PAL4 rightward hr=%#lx", (unsigned long)hr);
            memset(&lk, 0, sizeof(lk)); lk.dwSize = sizeof(lk);
            if (IDirectDrawSurface7_Lock(tex, NULL, &lk, DDLOCK_READONLY | DDLOCK_WAIT, NULL) == DD_OK) {
                const uint8_t *row = (const uint8_t *)lk.lpSurface;
                int bad = 0;
                for (int x = 0; x < 12; x++)
                    if (get_pal4(row, x + 1) != (uint8_t)(x & 0xFu)) bad++;
                CHECK(bad == 0, "PAL4 non-client rightward overlap corrupted %d nibbles", bad);
                IDirectDrawSurface7_Unlock(tex, NULL);
            }
            /* Same-row leftward odd-nibble shift dx=0 < sx=1 */
            POINT dp_l = { 0, 0 };
            RECT sr_l = { 1, 0, 13, 1 };
            hr = IDirect3DDevice7_Load(dev, tex, &dp_l, tex, &sr_l, 0);
            CHECK(hr == D3D_OK, "Load PAL4 leftward hr=%#lx", (unsigned long)hr);
            memset(&lk, 0, sizeof(lk)); lk.dwSize = sizeof(lk);
            if (IDirectDrawSurface7_Lock(tex, NULL, &lk, DDLOCK_READONLY | DDLOCK_WAIT, NULL) == DD_OK) {
                const uint8_t *row = (const uint8_t *)lk.lpSurface;
                int bad = 0;
                for (int x = 0; x < 12; x++)
                    if (get_pal4(row, x) != (uint8_t)(x & 0xFu)) bad++;
                CHECK(bad == 0, "PAL4 non-client leftward overlap corrupted %d nibbles", bad);
                IDirectDrawSurface7_Unlock(tex, NULL);
            }
            IDirectDrawSurface7_Release(tex);
        }
    }

    /* 1d. Client-memory K_PAL4 texture: downward self-overlap dy=2 > sy=0 */
    {
        uint8_t buf[8 * 8];
        for (int y = 0; y < 8; y++)
            for (int x = 0; x < 16; x++)
                set_pal4(buf + y * 8, x, (uint8_t)((y * 5 + x + 1) & 0xFu));
        DDSURFACEDESC2 sd = { sizeof(sd) };
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH | DDSD_LPSURFACE | DDSD_PIXELFORMAT;
        sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_SYSTEMMEMORY;
        sd.dwWidth = 16;
        sd.dwHeight = 8;
        sd.lPitch = 8;
        sd.lpSurface = buf;
        sd.ddpfPixelFormat.dwSize = sizeof(sd.ddpfPixelFormat);
        sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED4;
        sd.ddpfPixelFormat.dwRGBBitCount = 4;
        IDirectDrawSurface7 *tex = NULL;
        hr = IDirectDraw7_CreateSurface(dd, &sd, &tex, NULL);
        CHECK(hr == DD_OK && tex != NULL, "CreateSurface PAL4 client hr=%#lx", (unsigned long)hr);
        if (tex) {
            POINT dp = { 0, 2 };
            RECT sr = { 0, 0, 16, 6 };
            hr = IDirect3DDevice7_Load(dev, tex, &dp, tex, &sr, 0);
            CHECK(hr == D3D_OK, "Load PAL4 client downward hr=%#lx", (unsigned long)hr);
            int bad = 0;
            for (int y = 0; y < 6; y++)
                for (int x = 0; x < 16; x++)
                    if (get_pal4(buf + (y + 2) * 8, x) != (uint8_t)((y * 5 + x + 1) & 0xFu)) bad++;
            CHECK(bad == 0, "PAL4 client downward overlap corrupted %d nibbles", bad);
            IDirectDrawSurface7_Release(tex);
        }
    }

    IDirect3DDevice7_Release(dev);
    IDirectDrawSurface7_Release(rt);
    IDirect3D7_Release(d3d);
    if (h_d3d700) FreeLibrary(h_d3d700);
    IDirectDraw7_Release(dd);
}

/* ---- 2. H46-OOM-06: Zero-alloc extract/insert reallocation tracking ---- */
static int g_onexit_hits = 0;
static int __cdecl onexit_cb(void) { g_onexit_hits++; return 0; }

typedef struct { void *first, *last, *end; } test_onexit_table_t;

static void test_realloc_extract_tracking(void)
{
    /* 2a. d3dim700 D3DMalloc / D3DRealloc / D3DFree */
    HMODULE h_d3dim = LoadLibraryA("d3dim700.dll");
    CHECK(h_d3dim != NULL, "LoadLibrary d3dim700");
    if (h_d3dim) {
        typedef HRESULT (WINAPI *fn_d3dm)(void **, size_t);
        typedef void    (WINAPI *fn_d3df)(void *);
        fn_d3dm pMalloc  = (fn_d3dm)GetProcAddress(h_d3dim, "D3DMalloc");
        fn_d3dm pRealloc = (fn_d3dm)GetProcAddress(h_d3dim, "D3DRealloc");
        fn_d3df pFree    = (fn_d3df)GetProcAddress(h_d3dim, "D3DFree");
        CHECK(pMalloc && pRealloc && pFree, "d3dim700 exports");
        if (pMalloc && pRealloc && pFree) {
            void *p = NULL;
            CHECK(pMalloc(&p, 32) == DD_OK && p != NULL, "D3DMalloc");
            if (p) {
                memset(p, 0x5A, 32);
                /* Grow across several sizes to force relocation */
                void *holder = NULL;
                pMalloc(&holder, 64);
                CHECK(pRealloc(&p, 8192) == DD_OK && p != NULL, "D3DRealloc 32->8192");
                if (p) {
                    const uint8_t *b = (const uint8_t *)p;
                    CHECK(b[0] == 0x5A && b[31] == 0x5A && b[32] == 0 && b[8191] == 0, "D3DRealloc preserve+zero");
                    CHECK(pRealloc(&p, 65536) == DD_OK && p != NULL, "D3DRealloc 8192->65536");
                    pFree(p);
                }
                if (holder) pFree(holder);
            }
        }
        FreeLibrary(h_d3dim);
    }

    /* 2b. msasn1 ASN1EncAlloc / ASN1EncRealloc / ASN1EncFree */
    HMODULE h_asn1 = LoadLibraryA("msasn1.dll");
    CHECK(h_asn1 != NULL, "LoadLibrary msasn1");
    if (h_asn1) {
        typedef void *(WINAPI *fn_ea)(void *, DWORD);
        typedef void *(WINAPI *fn_er)(void *, void *, DWORD);
        typedef void  (WINAPI *fn_ef)(void *, void *);
        fn_ea pAlloc   = (fn_ea)GetProcAddress(h_asn1, "ASN1EncAlloc");
        fn_er pRealloc = (fn_er)GetProcAddress(h_asn1, "ASN1EncRealloc");
        fn_ef pFree    = (fn_ef)GetProcAddress(h_asn1, "ASN1EncFree");
        CHECK(pAlloc && pRealloc && pFree, "msasn1 exports");
        if (pAlloc && pRealloc && pFree) {
            void *p = pAlloc(NULL, 32);
            void *h2 = pAlloc(NULL, 64);
            CHECK(p != NULL, "ASN1EncAlloc");
            if (p) {
                memset(p, 0x3C, 32);
                void *np = pRealloc(NULL, p, 32768);
                CHECK(np != NULL, "ASN1EncRealloc 32->32768");
                if (np) {
                    CHECK(((uint8_t *)np)[0] == 0x3C && ((uint8_t *)np)[31] == 0x3C, "ASN1EncRealloc data");
                    void *np2 = pRealloc(NULL, np, 131072);
                    CHECK(np2 != NULL, "ASN1EncRealloc 32768->131072");
                    pFree(NULL, np2 ? np2 : np);
                } else {
                    pFree(NULL, p);
                }
            }
            if (h2) pFree(NULL, h2);
        }
        FreeLibrary(h_asn1);
    }

    /* 2c. snmpapi SnmpUtilMemAlloc / SnmpUtilMemReAlloc / SnmpUtilMemFree */
    HMODULE h_snmp = LoadLibraryA("snmpapi.dll");
    CHECK(h_snmp != NULL, "LoadLibrary snmpapi");
    if (h_snmp) {
        typedef void *(WINAPI *fn_sa)(UINT);
        typedef void *(WINAPI *fn_sr)(void *, UINT);
        typedef void  (WINAPI *fn_sf)(void *);
        fn_sa pAlloc   = (fn_sa)GetProcAddress(h_snmp, "SnmpUtilMemAlloc");
        fn_sr pRealloc = (fn_sr)GetProcAddress(h_snmp, "SnmpUtilMemReAlloc");
        fn_sf pFree    = (fn_sf)GetProcAddress(h_snmp, "SnmpUtilMemFree");
        CHECK(pAlloc && pRealloc && pFree, "snmpapi exports");
        if (pAlloc && pRealloc && pFree) {
            void *p = pAlloc(24);
            void *h2 = pAlloc(64);
            CHECK(p != NULL, "SnmpUtilMemAlloc");
            if (p) {
                memset(p, 0x7E, 24);
                void *np = pRealloc(p, 65536);
                CHECK(np != NULL, "SnmpUtilMemReAlloc");
                if (np) {
                    const uint8_t *b = (const uint8_t *)np;
                    CHECK(b[0] == 0x7E && b[23] == 0x7E && b[24] == 0 && b[65535] == 0, "SnmpUtilMemReAlloc data+zero");
                    pFree(np);
                } else {
                    pFree(p);
                }
            }
            if (h2) pFree(h2);
        }
        FreeLibrary(h_snmp);
    }

    /* 2d. chakra MemProtectHeap & npptools NmHeap */
    HMODULE h_chakra = LoadLibraryA("chakra.dll");
    if (h_chakra) {
        typedef HRESULT (WINAPI *fn_c)(HANDLE *, DWORD);
        typedef void   *(WINAPI *fn_a)(HANDLE, size_t);
        typedef void   *(WINAPI *fn_r)(HANDLE, void *, size_t);
        typedef BOOL    (WINAPI *fn_u)(HANDLE, void *);
        typedef BOOL    (WINAPI *fn_d)(HANDLE);
        fn_c pCreate  = (fn_c)GetProcAddress(h_chakra, "MemProtectHeapCreate");
        fn_a pAlloc   = (fn_a)GetProcAddress(h_chakra, "MemProtectHeapRootAlloc");
        fn_r pRealloc = (fn_r)GetProcAddress(h_chakra, "MemProtectHeapRootRealloc");
        fn_u pFree    = (fn_u)GetProcAddress(h_chakra, "MemProtectHeapUnrootAndZero");
        fn_d pDestroy = (fn_d)GetProcAddress(h_chakra, "MemProtectHeapDestroy");
        if (pCreate && pAlloc && pRealloc && pFree && pDestroy) {
            HANDLE hh = NULL;
            CHECK(pCreate(&hh, 0) == S_OK && hh != NULL, "MemProtectHeapCreate");
            if (hh) {
                void *p = pAlloc(hh, 32);
                void *pin = pAlloc(hh, 64);
                CHECK(p != NULL, "MemProtectHeapRootAlloc");
                if (p) {
                    memset(p, 0x42, 32);
                    void *np = pRealloc(hh, p, 32768);
                    CHECK(np != NULL && ((uint8_t *)np)[31] == 0x42, "MemProtectHeapRootRealloc");
                    CHECK(pFree(hh, np ? np : p) == TRUE, "MemProtectHeapUnrootAndZero");
                }
                if (pin) pFree(hh, pin);
                CHECK(pDestroy(hh) == TRUE, "MemProtectHeapDestroy");
            }
        }
        FreeLibrary(h_chakra);
    }

    HMODULE h_npp = LoadLibraryA("npptools.dll");
    if (h_npp) {
        typedef void *(WINAPI *fn_na)(DWORD);
        typedef void *(WINAPI *fn_nr)(void *, DWORD);
        typedef DWORD (WINAPI *fn_ns)(void *);
        typedef BOOL  (WINAPI *fn_nf)(void *);
        fn_na pAlloc   = (fn_na)GetProcAddress(h_npp, "NmHeapAllocate");
        fn_nr pRealloc = (fn_nr)GetProcAddress(h_npp, "NmHeapReallocate");
        fn_ns pSize    = (fn_ns)GetProcAddress(h_npp, "NmHeapSize");
        fn_nf pFree    = (fn_nf)GetProcAddress(h_npp, "NmHeapFree");
        if (pAlloc && pRealloc && pSize && pFree) {
            void *p = pAlloc(32);
            void *pin = pAlloc(64);
            CHECK(p != NULL && pSize(p) == 32, "NmHeapAllocate");
            if (p) {
                memset(p, 0x61, 32);
                void *np = pRealloc(p, 16384);
                CHECK(np != NULL && pSize(np) == 16384 && ((uint8_t *)np)[31] == 0x61, "NmHeapReallocate");
                CHECK(pFree(np ? np : p) == TRUE, "NmHeapFree");
            }
            if (pin) pFree(pin);
        }
        FreeLibrary(h_npp);
    }

    /* 2e. kernel32_heap: RtlSetUserValueHeap / RtlGetUserInfoHeap across relocating HeapReAlloc */
    HMODULE h_nt = GetModuleHandleA("ntdll.dll");
    if (h_nt) {
        typedef BOOLEAN (WINAPI *fn_setuv)(HANDLE, ULONG, void *, void *);
        typedef BOOLEAN (WINAPI *fn_getui)(HANDLE, ULONG, void *, void **, ULONG *);
        fn_setuv pSetUV = (fn_setuv)GetProcAddress(h_nt, "RtlSetUserValueHeap");
        fn_getui pGetUI = (fn_getui)GetProcAddress(h_nt, "RtlGetUserInfoHeap");
        if (pSetUV && pGetUI) {
            HANDLE heap = HeapCreate(0, 0, 0);
            CHECK(heap != NULL, "HeapCreate");
            if (heap) {
                void *p = HeapAlloc(heap, 0, 32);
                void *pin = HeapAlloc(heap, 0, 64);
                CHECK(p != NULL, "HeapAlloc");
                if (p) {
                    void *tag = (void *)(uintptr_t)0x12345678u;
                    CHECK(pSetUV(heap, 0, p, tag), "RtlSetUserValueHeap");
                    void *np = HeapReAlloc(heap, 0, p, 65536);
                    CHECK(np != NULL, "HeapReAlloc 32->65536");
                    if (np) {
                        void *got = NULL;
                        ULONG fl = 0;
                        CHECK(pGetUI(heap, 0, np, &got, &fl) && got == tag,
                              "RtlGetUserInfoHeap after move got=%p want=%p", got, tag);
                        HeapFree(heap, 0, np);
                    } else {
                        HeapFree(heap, 0, p);
                    }
                }
                if (pin) HeapFree(heap, 0, pin);
                HeapDestroy(heap);
            }
        }
    }

    /* 2f. msvcrt/ucrtbase: _initialize_onexit_table / _register_onexit_function growth + execute */
    HMODULE h_ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(h_ucrt != NULL, "LoadLibrary ucrtbase");
    if (h_ucrt) {
        typedef int (__cdecl *fn_init)(test_onexit_table_t *);
        typedef int (__cdecl *fn_reg)(test_onexit_table_t *, int (__cdecl *)(void));
        typedef int (__cdecl *fn_exec)(test_onexit_table_t *);
        fn_init pInit = (fn_init)GetProcAddress(h_ucrt, "_initialize_onexit_table");
        fn_reg  pReg  = (fn_reg)GetProcAddress(h_ucrt, "_register_onexit_function");
        fn_exec pExec = (fn_exec)GetProcAddress(h_ucrt, "_execute_onexit_table");
        CHECK(pInit && pReg && pExec, "ucrtbase onexit exports");
        if (pInit && pReg && pExec) {
            test_onexit_table_t tab = { NULL, NULL, NULL };
            CHECK(pInit(&tab) == 0, "_initialize_onexit_table");
            g_onexit_hits = 0;
            int reg_ok = 1;
            /* 100 registrations force 0->32->64->128 buffer growth & node extract/re-key */
            for (int i = 0; i < 100; i++) {
                if (pReg(&tab, onexit_cb) != 0) { reg_ok = 0; break; }
            }
            CHECK(reg_ok, "_register_onexit_function 100 entries");
            CHECK(pExec(&tab) == 0 && g_onexit_hits == 100,
                  "_execute_onexit_table hits=%d want=100", g_onexit_hits);
        }
        FreeLibrary(h_ucrt);
    }
}

/* ---- 3. H46-OOM-03: perflib, dhcpcsvc, msi_db ---- */
typedef struct {
    GUID  CounterSetGuid;
    GUID  ProviderGuid;
    ULONG NumCounters;
    ULONG InstanceType;
} test_perf_cs_info_t;

typedef struct {
    ULONG     CounterId;
    ULONG     Type;
    ULONGLONG Attrib;
    ULONG     Size;
    ULONG     DetailLevel;
    LONG      Scale;
    ULONG     Offset;
} test_perf_c_info_t;

static void test_oom03_maps(void)
{
    /* 3a. perflib: register 24 countersets + 24 instances (exercises bc=1->13 & rehash) */
    HMODULE h_adv = LoadLibraryA("advapi32.dll");
    if (h_adv) {
        typedef ULONG (WINAPI *fn_start)(GUID *, void *, HANDLE *);
        typedef ULONG (WINAPI *fn_set)(HANDLE, void *, ULONG);
        typedef void *(WINAPI *fn_ci)(HANDLE, const GUID *, const WCHAR *, ULONG);
        typedef ULONG (WINAPI *fn_di)(HANDLE, void *);
        typedef ULONG (WINAPI *fn_stop)(HANDLE);
        fn_start pStart = (fn_start)GetProcAddress(h_adv, "PerfStartProvider");
        fn_set   pSet   = (fn_set)GetProcAddress(h_adv, "PerfSetCounterSetInfo");
        fn_ci    pCI    = (fn_ci)GetProcAddress(h_adv, "PerfCreateInstance");
        fn_di    pDI    = (fn_di)GetProcAddress(h_adv, "PerfDeleteInstance");
        fn_stop  pStop  = (fn_stop)GetProcAddress(h_adv, "PerfStopProvider");
        if (pStart && pSet && pCI && pDI && pStop) {
            GUID prov = { 0x14401001, 0x0001, 0x4000, { 0x80,0,0,0,0,0,0,1 } };
            HANDLE ph = NULL;
            CHECK(pStart(&prov, NULL, &ph) == ERROR_SUCCESS && ph != NULL, "PerfStartProvider");
            if (ph) {
                int cs_ok = 1, inst_ok = 1;
                for (ULONG i = 0; i < 24; i++) {
                    struct {
                        test_perf_cs_info_t hdr;
                        test_perf_c_info_t  ctr;
                    } tmpl;
                    memset(&tmpl, 0, sizeof(tmpl));
                    tmpl.hdr.CounterSetGuid = prov;
                    tmpl.hdr.CounterSetGuid.Data1 = 0x14402000u + i;
                    tmpl.hdr.ProviderGuid = prov;
                    tmpl.hdr.NumCounters = 1;
                    tmpl.hdr.InstanceType = 2; /* PERF_COUNTERSET_MULTI_INSTANCES */
                    tmpl.ctr.CounterId = 1;
                    tmpl.ctr.Type = 0x00010000u; /* PERF_COUNTER_RAWCOUNT */
                    tmpl.ctr.Size = 4;
                    if (pSet(ph, &tmpl, (ULONG)sizeof(tmpl)) != ERROR_SUCCESS) { cs_ok = 0; break; }
                    WCHAR nm[32];
                    wsprintfW(nm, L"inst_%lu", (unsigned long)i);
                    void *inst = pCI(ph, &tmpl.hdr.CounterSetGuid, nm, i + 1);
                    if (!inst) { inst_ok = 0; break; }
                    pDI(ph, inst);
                }
                CHECK(cs_ok && inst_ok, "perflib 24 countersets+instances");
                CHECK(pStop(ph) == ERROR_SUCCESS, "PerfStopProvider");
            }
        }
        FreeLibrary(h_adv);
    }

    /* 3b. dhcpcsvc: Dhcpv6SetUserClass (nonexistent adapter returns FILE_NOT_FOUND cleanly) */
    HMODULE h_dhcp = LoadLibraryA("dhcpcsvc.dll");
    if (h_dhcp) {
        typedef DWORD (WINAPI *fn_setuc)(WCHAR *, DWORD, BYTE *);
        fn_setuc pSetUC = (fn_setuc)GetProcAddress(h_dhcp, "Dhcpv6SetUserClass");
        if (pSetUC) {
            BYTE cls[4] = { 1, 2, 3, 4 };
            DWORD rc = pSetUC(L"__nonexistent_if_1440__", 4, cls);
            CHECK(rc == ERROR_FILE_NOT_FOUND || rc == ERROR_SUCCESS, "Dhcpv6SetUserClass rc=%lu", (unsigned long)rc);
            /* Also test loopback "lo" if present */
            DWORD rc2 = pSetUC(L"lo", 4, cls);
            if (rc2 == ERROR_SUCCESS) {
                CHECK(pSetUC(L"lo", 4, cls) == ERROR_SUCCESS, "Dhcpv6SetUserClass overwrite");
                CHECK(pSetUC(L"lo", 0, NULL) == ERROR_SUCCESS, "Dhcpv6SetUserClass clear");
            }
        }
        FreeLibrary(h_dhcp);
    }

    /* 3c. msi_db: create temp MSI DB, insert 40 rows, fetch/modify to exercise aux_ensure_pos */
    HMODULE h_msi = LoadLibraryA("msi.dll");
    if (h_msi) {
        typedef UINT (WINAPI *fn_open)(const WCHAR *, const WCHAR *, ULONG *);
        typedef UINT (WINAPI *fn_view)(ULONG, const WCHAR *, ULONG *);
        typedef UINT (WINAPI *fn_exec)(ULONG, ULONG);
        typedef UINT (WINAPI *fn_mod)(ULONG, int, ULONG);
        typedef UINT (WINAPI *fn_fetch)(ULONG, ULONG *);
        typedef ULONG (WINAPI *fn_crec)(UINT);
        typedef UINT (WINAPI *fn_seti)(ULONG, UINT, int);
        typedef UINT (WINAPI *fn_geti)(ULONG, UINT);
        typedef UINT (WINAPI *fn_close)(ULONG);
        fn_open  pOpen  = (fn_open)GetProcAddress(h_msi, "MsiOpenDatabaseW");
        fn_view  pView  = (fn_view)GetProcAddress(h_msi, "MsiDatabaseOpenViewW");
        fn_exec  pExec  = (fn_exec)GetProcAddress(h_msi, "MsiViewExecute");
        fn_mod   pMod   = (fn_mod)GetProcAddress(h_msi, "MsiViewModify");
        fn_fetch pFetch = (fn_fetch)GetProcAddress(h_msi, "MsiViewFetch");
        fn_crec  pCRec  = (fn_crec)GetProcAddress(h_msi, "MsiCreateRecord");
        fn_seti  pSetI  = (fn_seti)GetProcAddress(h_msi, "MsiRecordSetInteger");
        fn_geti  pGetI  = (fn_geti)GetProcAddress(h_msi, "MsiRecordGetInteger");
        fn_close pClose = (fn_close)GetProcAddress(h_msi, "MsiCloseHandle");
        if (pOpen && pView && pExec && pMod && pFetch && pCRec && pSetI && pGetI && pClose) {
            WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpdir);
            wsprintfW(dbpath, L"%sh46_oom03_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
            ULONG hdb = 0;
            /* MSIDBOPEN_CREATE = (LPCWSTR)3 */
            UINT rc = pOpen(dbpath, (const WCHAR *)(uintptr_t)3, &hdb);
            CHECK(rc == ERROR_SUCCESS && hdb != 0, "MsiOpenDatabaseW rc=%u", rc);
            if (rc == ERROR_SUCCESS && hdb) {
                ULONG hv = 0;
                CHECK(pView(hdb, L"CREATE TABLE `T1440` (`Id` INT NOT NULL, `Val` INT PRIMARY KEY `Id`)", &hv) == ERROR_SUCCESS,
                      "MSI CREATE TABLE view");
                if (hv) { CHECK(pExec(hv, 0) == ERROR_SUCCESS, "MSI CREATE TABLE exec"); pClose(hv); hv = 0; }
                CHECK(pView(hdb, L"SELECT `Id`, `Val` FROM `T1440`", &hv) == ERROR_SUCCESS, "MSI SELECT view");
                if (hv) {
                    CHECK(pExec(hv, 0) == ERROR_SUCCESS, "MSI SELECT exec");
                    int ins_ok = 1;
                    for (int i = 1; i <= 40; i++) {
                        ULONG r = pCRec(2);
                        pSetI(r, 1, i);
                        pSetI(r, 2, i * 10);
                        if (pMod(hv, 1 /* MSIMODIFY_INSERT */, r) != ERROR_SUCCESS) ins_ok = 0;
                        pClose(r);
                    }
                    CHECK(ins_ok, "MSI insert 40 rows");
                    pClose(hv); hv = 0;
                }
                CHECK(pView(hdb, L"SELECT `Id`, `Val` FROM `T1440` ORDER BY `Id`", &hv) == ERROR_SUCCESS, "MSI ORDER BY view");
                if (hv) {
                    CHECK(pExec(hv, 0) == ERROR_SUCCESS, "MSI ORDER BY exec");
                    int cnt = 0;
                    ULONG rec = 0;
                    while (pFetch(hv, &rec) == ERROR_SUCCESS) {
                        if (pGetI(rec, 1) == cnt + 1 && pGetI(rec, 2) == (cnt + 1) * 10) cnt++;
                        pClose(rec);
                    }
                    CHECK(cnt == 40, "MSI fetched %d/40 rows", cnt);
                    pClose(hv);
                }
                pClose(hdb);
                DeleteFileW(dbpath);
            }
        }
        FreeLibrary(h_msi);
    }
}

/* ---- 4. H46-AV-03: fixed tt_peek_copy sites ---- */
typedef struct {
    void *Base;
    void *CommitLimit;
    void *ReserveLimit;
} test_vbuf_t;

static void test_av03_peek_paths(void)
{
    /* 4a. writewatch: GetWriteWatch valid + faulting count pointer */
    void *ww = VirtualAlloc(NULL, 16384, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(ww != NULL, "VirtualAlloc MEM_WRITE_WATCH");
    if (ww) {
        ((volatile uint8_t *)ww)[0] = 1;
        ((volatile uint8_t *)ww)[4096] = 2;
        void *addrs[8];
        ULONG_PTR cnt = 8;
        ULONG gran = 0;
        UINT rc = GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 16384, addrs, &cnt, &gran);
        CHECK(rc == 0 && cnt == 2 && gran == 4096, "GetWriteWatch rc=%u cnt=%lu gran=%lu",
              rc, (unsigned long)cnt, (unsigned long)gran);
        /* Unmapped count pointer must fail cleanly (not crash or STATUS_GUARD_PAGE_VIOLATION) */
        SetLastError(0);
        UINT rc_bad = GetWriteWatch(0, ww, 16384, addrs, (ULONG_PTR *)(uintptr_t)0x1000, &gran);
        CHECK(rc_bad != 0 && GetLastError() == ERROR_NOACCESS,
              "GetWriteWatch bad count rc=%u gle=%lu", rc_bad, (unsigned long)GetLastError());
        VirtualFree(ww, 0, MEM_RELEASE);
    }

    /* 4b. snmp_net_ext (mprapi): MprInfoCreate/BlockAdd/Find/Duplicate/Remove/Delete + IpInIp */
    HMODULE h_mpr = LoadLibraryA("mprapi.dll");
    CHECK(h_mpr != NULL, "LoadLibrary mprapi");
    if (h_mpr) {
        typedef DWORD (WINAPI *fn_ic)(DWORD, void **);
        typedef DWORD (WINAPI *fn_ia)(void *, DWORD, DWORD, DWORD, BYTE *, void **);
        typedef DWORD (WINAPI *fn_if)(void *, DWORD, DWORD *, DWORD *, BYTE **);
        typedef DWORD (WINAPI *fn_idup)(void *, void **);
        typedef DWORD (WINAPI *fn_ir)(void *, DWORD, void **);
        typedef DWORD (WINAPI *fn_idel)(void *);
        fn_ic   pCreate = (fn_ic)GetProcAddress(h_mpr, "MprInfoCreate");
        fn_ia   pAdd    = (fn_ia)GetProcAddress(h_mpr, "MprInfoBlockAdd");
        fn_if   pFind   = (fn_if)GetProcAddress(h_mpr, "MprInfoBlockFind");
        fn_idup pDup    = (fn_idup)GetProcAddress(h_mpr, "MprInfoDuplicate");
        fn_ir   pRem    = (fn_ir)GetProcAddress(h_mpr, "MprInfoBlockRemove");
        fn_idel pDel    = (fn_idel)GetProcAddress(h_mpr, "MprInfoDelete");
        CHECK(pCreate && pAdd && pFind && pDup && pRem && pDel, "mprapi info exports");
        if (pCreate && pAdd && pFind && pDup && pRem && pDel) {
            void *h1 = NULL, *h2 = NULL, *h3 = NULL, *h4 = NULL;
            BYTE payload[16] = "TITANIA_H46_AV3";
            CHECK(pCreate(1, &h1) == ERROR_SUCCESS && h1 != NULL, "MprInfoCreate");
            if (h1) {
                CHECK(pAdd(h1, 0x100, 16, 1, payload, &h2) == ERROR_SUCCESS && h2 != NULL, "MprInfoBlockAdd");
                if (h2) {
                    DWORD isz = 0, icnt = 0;
                    BYTE *idata = NULL;
                    CHECK(pFind(h2, 0x100, &isz, &icnt, &idata) == ERROR_SUCCESS &&
                          isz == 16 && icnt == 1 && idata && memcmp(idata, payload, 16) == 0,
                          "MprInfoBlockFind");
                    CHECK(pDup(h2, &h3) == ERROR_SUCCESS && h3 != NULL, "MprInfoDuplicate");
                    if (h3) {
                        CHECK(pRem(h3, 0x100, &h4) == ERROR_SUCCESS && h4 != NULL, "MprInfoBlockRemove");
                        if (h4) {
                            CHECK(pFind(h4, 0x100, NULL, NULL, NULL) != ERROR_SUCCESS, "MprInfoBlockFind after remove");
                            pDel(h4);
                        }
                        pDel(h3);
                    }
                    pDel(h2);
                }
                pDel(h1);
            }
            /* Invalid source pointer returns ERROR_INVALID_PARAMETER cleanly */
            CHECK(pDup((void *)(uintptr_t)0x1000, &h3) == ERROR_INVALID_PARAMETER, "MprInfoDuplicate bad ptr");
        }
        FreeLibrary(h_mpr);
    }

    /* 4c. ws2_32_ws1 & ws2_32_dns: WSAConnectByNameA & GetAddrInfoExCancel */
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
        HMODULE h_ws = GetModuleHandleA("ws2_32.dll");
        if (h_ws) {
            typedef int (WINAPI *fn_cancel)(HANDLE *);
            fn_cancel pCancel = (fn_cancel)GetProcAddress(h_ws, "GetAddrInfoExCancel");
            if (pCancel) {
                HANDLE dummy = (HANDLE)(uintptr_t)0x1440;
                CHECK(pCancel(&dummy) == WSA_INVALID_HANDLE, "GetAddrInfoExCancel dummy");
                CHECK(pCancel((HANDLE *)(uintptr_t)0x1000) == WSAEFAULT, "GetAddrInfoExCancel bad ptr");
            }
            typedef BOOL (WINAPI *fn_cbn)(SOCKET, LPCSTR, LPCSTR, LPDWORD, LPSOCKADDR, LPDWORD, LPSOCKADDR, const struct timeval *, LPWSAOVERLAPPED);
            fn_cbn pCBN = (fn_cbn)GetProcAddress(h_ws, "WSAConnectByNameA");
            if (pCBN) {
                SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (s != INVALID_SOCKET) {
                    DWORD lcap = 4, rcap = 4; /* too small -> WSAEFAULT after reading via tt_peek_copy */
                    struct sockaddr_in la, ra;
                    BOOL ok = pCBN(s, "127.0.0.1", "1", &lcap, (LPSOCKADDR)&la, &rcap, (LPSOCKADDR)&ra, NULL, NULL);
                    CHECK(!ok && WSAGetLastError() == WSAEFAULT, "WSAConnectByNameA small cap gle=%d", WSAGetLastError());
                    closesocket(s);
                }
            }
        }
        WSACleanup();
    }

    /* 4d. kernel32_nls_cal_ext: CreateVirtualBuffer / FreeVirtualBuffer */
    HMODULE h_k32 = GetModuleHandleA("kernel32.dll");
    if (h_k32) {
        typedef BOOL (WINAPI *fn_cvb)(test_vbuf_t *, SIZE_T, SIZE_T);
        typedef BOOL (WINAPI *fn_fvb)(test_vbuf_t *);
        fn_cvb pCVB = (fn_cvb)GetProcAddress(h_k32, "CreateVirtualBuffer");
        fn_fvb pFVB = (fn_fvb)GetProcAddress(h_k32, "FreeVirtualBuffer");
        if (pCVB && pFVB) {
            test_vbuf_t vb = { 0 };
            CHECK(pCVB(&vb, 4096, 65536) == TRUE && vb.Base != NULL, "CreateVirtualBuffer");
            if (vb.Base) {
                CHECK(pFVB(&vb) == TRUE && vb.Base == NULL, "FreeVirtualBuffer");
            }
            SetLastError(0);
            CHECK(pFVB((test_vbuf_t *)(uintptr_t)0x1000) == FALSE && GetLastError() == ERROR_NOACCESS,
                  "FreeVirtualBuffer bad ptr gle=%lu", (unsigned long)GetLastError());
        }
    }
}

int main(void)
{
    test_ddraw_self_overlap();
    test_realloc_extract_tracking();
    test_oom03_maps();
    test_av03_peek_paths();
    if (g_fails) {
        fprintf(stderr, "TEST_H46_P1_OOM03_06_DD_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H46_P1_OOM03_06_DD_1440 OK (%d checks)\n", g_checks);
    return 0;
}

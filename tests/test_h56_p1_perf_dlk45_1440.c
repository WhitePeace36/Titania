/*
 * Focused regression tests for Bug Hunt 56 P1 Perf, Lock, NoStop & OOM-Probe Wave:
 *   H56-PRF-02: cursoricon!GetCursorFrameInfo ScopedRdLock fast-path + off-lock frame allocation
 *   H56-PRF-03 + H56-UNI-01: powrprof kept-FD ProcessorInformation & TTL-cached on_battery_machine;
 *                            wmi cached btime, off-lock kept-FD cpu_times & EINTR-safe getline;
 *                            kernel32_ext single energy_full read & EINTR-safe /proc maps reads
 *   H56-DLK-04: mmdevapi DrvMidi & gdiplus_text ScratchFontDC allocations strictly before NoStop
 *   H56-DLK-05: ScopedLock released before tt_probe_poke_copy/tt_probe_peek_copy across
 *               p4_satellites, dmusic, vfw_codecs, mfsinks, p2_inst_ext
 *   H56-AV-04:  Zero-allocation-gap OOM probes in avrt, cfgmgr32_ext, crypt_cmsg_param
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H56-PRF-02: GetCursorFrameInfo concurrent ScopedRdLock fast path ---- */
typedef HCURSOR (WINAPI *GetCursorFrameInfo_t)(HCURSOR, DWORD, DWORD, DWORD *, DWORD *);

static BYTE *build_cur_frame(DWORD *out_sz, BYTE color_byte)
{
    /* Minimal 1x1 32bpp CUR: 6B ICONDIR + 16B ICONDIRENTRY + 40B BITMAPINFOHEADER + 4B XOR + 4B AND = 70 bytes */
    DWORD sz = 6 + 16 + 40 + 4 + 4;
    BYTE *b = (BYTE *)calloc(1, sz);
    if (!b) return NULL;
    b[2] = 2; /* type = cursor */
    b[4] = 1; /* count = 1 */
    b[6] = 1; b[7] = 1; /* 1x1 */
    b[10] = 0; b[12] = 0; /* hotspot (0,0) */
    *(DWORD *)(b + 14) = 48; /* bytes in res */
    *(DWORD *)(b + 18) = 22; /* offset */
    *(DWORD *)(b + 22) = 40; /* biSize */
    *(LONG *)(b + 26) = 1;   /* biWidth */
    *(LONG *)(b + 30) = 2;   /* biHeight (XOR+AND) */
    *(WORD *)(b + 34) = 1;   /* biPlanes */
    *(WORD *)(b + 36) = 32;  /* biBitCount */
    b[62] = color_byte; b[63] = 0x80; b[64] = 0x40; b[65] = 0xFF;
    *out_sz = sz;
    return b;
}

typedef struct {
    GetCursorFrameInfo_t fn;
    HCURSOR cur;
    HCURSOR f0, f1;
    int bad;
} cur_thr_ctx;

static DWORD WINAPI cur_worker(void *arg)
{
    cur_thr_ctx *c = (cur_thr_ctx *)arg;
    for (int i = 0; i < 400; i++) {
        DWORD rate = 0, steps = 0;
        HCURSOR h0 = c->fn(c->cur, 0, 0, &rate, &steps);
        if (!h0 || h0 != c->f0 || steps != 2 || rate != 10) { c->bad++; break; }
        HCURSOR h1 = c->fn(c->cur, 0, 1, &rate, &steps);
        if (!h1 || h1 != c->f1 || steps != 2 || rate != 10) { c->bad++; break; }
    }
    return 0;
}

static void test_cursoricon_rdlock(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    GetCursorFrameInfo_t pGCFI = u32 ? (GetCursorFrameInfo_t)GetProcAddress(u32, "GetCursorFrameInfo") : NULL;
    CHECK(pGCFI != NULL, "GetCursorFrameInfo missing");
    if (!pGCFI) return;

    DWORD f0sz = 0, f1sz = 0;
    BYTE *f0 = build_cur_frame(&f0sz, 0x11);
    BYTE *f1 = build_cur_frame(&f1sz, 0x22);
    CHECK(f0 && f1, "cur frame alloc");
    if (!f0 || !f1) { free(f0); free(f1); return; }

    /* Build minimal 2-frame RIFF ACON file */
    DWORD anih[9] = { 36, 2, 2, 1, 1, 32, 1, 10, 1 }; /* AF_ICON = 1 */
    DWORD list_data = 4 + (8 + f0sz) + (8 + f1sz);
    DWORD riff_data = 4 + (8 + 36) + (8 + list_data);
    BYTE *ani = (BYTE *)calloc(1, 8 + riff_data);
    BYTE *p = ani;
    memcpy(p, "RIFF", 4); *(DWORD *)(p + 4) = riff_data; p += 8;
    memcpy(p, "ACON", 4); p += 4;
    memcpy(p, "anih", 4); *(DWORD *)(p + 4) = 36; memcpy(p + 8, anih, 36); p += 44;
    memcpy(p, "LIST", 4); *(DWORD *)(p + 4) = list_data; p += 8;
    memcpy(p, "fram", 4); p += 4;
    memcpy(p, "icon", 4); *(DWORD *)(p + 4) = f0sz; memcpy(p + 8, f0, f0sz); p += 8 + f0sz;
    memcpy(p, "icon", 4); *(DWORD *)(p + 4) = f1sz; memcpy(p + 8, f1, f1sz); p += 8 + f1sz;

    WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h56", 0, tpath);
    HANDLE hf = CreateFileW(tpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp ani");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, ani, (DWORD)(p - ani), &wr, NULL);
        CloseHandle(hf);
    }

    HCURSOR cur = LoadCursorFromFileW(tpath);
    CHECK(cur != NULL, "LoadCursorFromFileW failed");
    if (cur) {
        DWORD rate = 0, steps = 0;
        HCURSOR h0 = pGCFI(cur, 0, 0, &rate, &steps);
        HCURSOR h1 = pGCFI(cur, 0, 1, &rate, &steps);
        CHECK(h0 != NULL && h1 != NULL && h0 != h1 && steps == 2 && rate == 10,
              "GetCursorFrameInfo initial frames h0=%p h1=%p steps=%lu rate=%lu",
              (void *)h0, (void *)h1, (unsigned long)steps, (unsigned long)rate);
        if (h0 && h1) {
            cur_thr_ctx ctx = { pGCFI, cur, h0, h1, 0 };
            HANDLE th[4];
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, cur_worker, &ctx, 0, NULL);
            WaitForMultipleObjects(4, th, TRUE, 10000);
            for (int i = 0; i < 4; i++) CloseHandle(th[i]);
            CHECK(ctx.bad == 0, "concurrent GetCursorFrameInfo mismatches=%d", ctx.bad);
        }
        DestroyCursor(cur);
    }
    DeleteFileW(tpath);
    free(ani); free(f0); free(f1);
}

/* ---- 2. H56-PRF-03 + H56-UNI-01: powrprof, wmi, kernel32_ext ---- */
typedef struct {
    ULONG Number, MaxMhz, CurrentMhz, MhzLimit, MaxIdleState, CurrentIdleState;
} PROC_POWER_INFO_;

typedef LONG (WINAPI *CallNtPowerInformation_t)(int, void *, ULONG, void *, ULONG);
typedef BOOLEAN (WINAPI *GetPwrCapabilities_t)(void *);

static DWORD WINAPI powr_worker(void *arg)
{
    CallNtPowerInformation_t pCall = (CallNtPowerInformation_t)arg;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD n = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
    PROC_POWER_INFO_ *buf = (PROC_POWER_INFO_ *)calloc(n, sizeof(PROC_POWER_INFO_));
    if (!buf) return 1;
    DWORD bad = 0;
    for (int iter = 0; iter < 50; iter++) {
        LONG st = pCall(11 /* ProcessorInformation */, NULL, 0, buf, n * sizeof(PROC_POWER_INFO_));
        if (st != 0) { bad++; break; }
        for (DWORD i = 0; i < n; i++) {
            if (buf[i].Number != i || buf[i].MaxMhz == 0 || buf[i].CurrentMhz == 0 || buf[i].MhzLimit == 0) {
                bad++; break;
            }
        }
    }
    free(buf);
    return bad;
}

static void test_powrprof_and_k32(void)
{
    HMODULE pp = LoadLibraryA("powrprof.dll");
    CHECK(pp != NULL, "load powrprof");
    if (pp) {
        CallNtPowerInformation_t pCall = (CallNtPowerInformation_t)GetProcAddress(pp, "CallNtPowerInformation");
        GetPwrCapabilities_t pCap = (GetPwrCapabilities_t)GetProcAddress(pp, "GetPwrCapabilities");
        CHECK(pCall && pCap, "powrprof exports");
        if (pCall && pCap) {
            HANDLE th[4];
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, powr_worker, (void *)pCall, 0, NULL);
            WaitForMultipleObjects(4, th, TRUE, 10000);
            for (int i = 0; i < 4; i++) {
                DWORD rc = 1; GetExitCodeThread(th[i], &rc); CloseHandle(th[i]);
                CHECK(rc == 0, "powr_worker %d bad=%lu", i, (unsigned long)rc);
            }
            BYTE cap[128] = {0};
            for (int i = 0; i < 20; i++) {
                CHECK(pCap(cap) != 0, "GetPwrCapabilities iter %d", i);
            }
        }
        FreeLibrary(pp);
    }

    SYSTEM_POWER_STATUS sps = {0};
    CHECK(GetSystemPowerStatus(&sps) != 0, "GetSystemPowerStatus");
    CHECK(sps.ACLineStatus == 0 || sps.ACLineStatus == 1 || sps.ACLineStatus == 255, "ACLineStatus=%u", sps.ACLineStatus);

    /* Exercise /proc/self/maps EINTR-safe tt_getline_str via ReadProcessMemory on self */
    DWORD src = 0x12345678u, dst = 0;
    SIZE_T got = 0;
    CHECK(ReadProcessMemory(GetCurrentProcess(), &src, &dst, sizeof(src), &got) && got == sizeof(src) && dst == src,
          "ReadProcessMemory self");
}

/* ---- 3. H56-PRF-03 + H56-UNI-01: WMI boot_time, cpu_load_percent, memory_devices ---- */
static const GUID CLSID_WbemLocator_ = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const GUID IID_IWbemLocator_  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *ConnectServer)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **);
} WbemLocVtbl_;
typedef struct { WbemLocVtbl_ *lpVtbl; } WbemLoc_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *pad[17];
    HRESULT (WINAPI *ExecQuery)(void *, BSTR, BSTR, LONG, void *, void **);
} WbemSvcVtbl_;
typedef struct { WbemSvcVtbl_ *lpVtbl; } WbemSvc_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Next)(void *, LONG, ULONG, void **, ULONG *);
} WbemEnumVtbl_;
typedef struct { WbemEnumVtbl_ *lpVtbl; } WbemEnum_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *pad[1];
    HRESULT (WINAPI *Get)(void *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *);
} WbemObjVtbl_;
typedef struct { WbemObjVtbl_ *lpVtbl; } WbemObj_;

static void test_wmi_proc_reads(void)
{
    WbemLoc_ *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance WbemLocator hr=0x%lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    WbemSvc_ *svc = NULL;
    hr = loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, (void **)&svc);
    SysFreeString(ns);
    CHECK(SUCCEEDED(hr) && svc != NULL, "ConnectServer hr=0x%lx", (unsigned long)hr);
    if (svc) {
        BSTR wql = SysAllocString(L"WQL");
        const WCHAR *queries[3] = {
            L"SELECT LastBootUpTime FROM Win32_OperatingSystem",
            L"SELECT LoadPercentage FROM Win32_Processor",
            L"SELECT Capacity FROM Win32_PhysicalMemory"
        };
        const WCHAR *props[3] = { L"LastBootUpTime", L"LoadPercentage", L"Capacity" };
        for (int pass = 0; pass < 2; pass++) {
            for (int q = 0; q < 3; q++) {
                BSTR qs = SysAllocString(queries[q]);
                WbemEnum_ *en = NULL;
                hr = svc->lpVtbl->ExecQuery(svc, wql, qs, 0, NULL, (void **)&en);
                SysFreeString(qs);
                CHECK(SUCCEEDED(hr) && en != NULL, "ExecQuery %d pass %d hr=0x%lx", q, pass, (unsigned long)hr);
                if (en) {
                    WbemObj_ *obj = NULL; ULONG got = 0;
                    hr = en->lpVtbl->Next(en, 5000, 1, (void **)&obj, &got);
                    CHECK(SUCCEEDED(hr) && got == 1 && obj != NULL, "Next %d pass %d", q, pass);
                    if (obj) {
                        VARIANT v; VariantInit(&v);
                        hr = obj->lpVtbl->Get(obj, props[q], 0, &v, NULL, NULL);
                        CHECK(SUCCEEDED(hr), "Get prop %d pass %d", q, pass);
                        VariantClear(&v);
                        obj->lpVtbl->Release(obj);
                    }
                    en->lpVtbl->Release(en);
                }
            }
        }
        SysFreeString(wql);
        svc->lpVtbl->Release(svc);
    }
    loc->lpVtbl->Release(loc);
}

/* ---- 4. H56-DLK-04: gdiplus_text & mmdevapi NoStop alloc move ---- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN_;
typedef struct { float X, Y, Width, Height; } GP_RECTF_;
typedef int (WINAPI *GdiplusStartup_t)(ULONG_PTR *, const GP_IN_ *, void *);
typedef void (WINAPI *GdiplusShutdown_t)(ULONG_PTR);
typedef int (WINAPI *GdipCreateFromHDC_t)(HDC, void **);
typedef int (WINAPI *GdipDeleteGraphics_t)(void *);
typedef int (WINAPI *GdipGetGenericFontFamilySansSerif_t)(void **);
typedef int (WINAPI *GdipCreateFont_t)(void *, float, int, int, void **);
typedef int (WINAPI *GdipDeleteFont_t)(void *);
typedef int (WINAPI *GdipDeleteFontFamily_t)(void *);
typedef int (WINAPI *GdipMeasureString_t)(void *, const WCHAR *, int, void *, const GP_RECTF_ *, void *, GP_RECTF_ *, int *, int *);

typedef struct {
    GdipCreateFromHDC_t pCreateG;
    GdipDeleteGraphics_t pDelG;
    GdipMeasureString_t pMeasure;
    void *font;
    int bad;
} gp_thr_ctx;

static DWORD WINAPI gp_worker(void *arg)
{
    gp_thr_ctx *c = (gp_thr_ctx *)arg;
    HDC hdc = CreateCompatibleDC(NULL);
    void *g = NULL;
    if (!hdc || c->pCreateG(hdc, &g) != 0 || !g) { c->bad++; if (hdc) DeleteDC(hdc); return 1; }
    GP_RECTF_ lay = { 0, 0, 400, 100 }, out = { 0 };
    for (int i = 0; i < 40; i++) {
        int chars = 0, lines = 0;
        if (c->pMeasure(g, L"Hunt56 NoStop ScratchFontDC", -1, c->font, &lay, NULL, &out, &chars, &lines) != 0 ||
            out.Width <= 0.0f) {
            c->bad++; break;
        }
    }
    c->pDelG(g);
    DeleteDC(hdc);
    return 0;
}

static void test_dlk04_nostop(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "load gdiplus");
    if (gp) {
        GdiplusStartup_t pStart = (GdiplusStartup_t)GetProcAddress(gp, "GdiplusStartup");
        GdiplusShutdown_t pStop = (GdiplusShutdown_t)GetProcAddress(gp, "GdiplusShutdown");
        GdipCreateFromHDC_t pCG = (GdipCreateFromHDC_t)GetProcAddress(gp, "GdipCreateFromHDC");
        GdipDeleteGraphics_t pDG = (GdipDeleteGraphics_t)GetProcAddress(gp, "GdipDeleteGraphics");
        GdipGetGenericFontFamilySansSerif_t pFF = (GdipGetGenericFontFamilySansSerif_t)GetProcAddress(gp, "GdipGetGenericFontFamilySansSerif");
        GdipCreateFont_t pCF = (GdipCreateFont_t)GetProcAddress(gp, "GdipCreateFont");
        GdipDeleteFont_t pDF = (GdipDeleteFont_t)GetProcAddress(gp, "GdipDeleteFont");
        GdipDeleteFontFamily_t pDFF = (GdipDeleteFontFamily_t)GetProcAddress(gp, "GdipDeleteFontFamily");
        GdipMeasureString_t pMS = (GdipMeasureString_t)GetProcAddress(gp, "GdipMeasureString");
        ULONG_PTR tok = 0;
        GP_IN_ in = { 1, NULL, FALSE, FALSE };
        if (pStart && pStart(&tok, &in, NULL) == 0) {
            void *fam = NULL, *font = NULL;
            CHECK(pFF(&fam) == 0 && fam != NULL, "GdipGetGenericFontFamilySansSerif");
            CHECK(pCF(fam, 14.0f, 0, 2 /* UnitPixel */, &font) == 0 && font != NULL, "GdipCreateFont");
            if (font) {
                gp_thr_ctx ctx = { pCG, pDG, pMS, font, 0 };
                HANDLE th[4];
                for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, gp_worker, &ctx, 0, NULL);
                WaitForMultipleObjects(4, th, TRUE, 10000);
                for (int i = 0; i < 4; i++) CloseHandle(th[i]);
                CHECK(ctx.bad == 0, "gdiplus_text concurrent measure bad=%d", ctx.bad);
                pDF(font);
            }
            if (fam) pDFF(fam);
            pStop(tok);
        }
        FreeLibrary(gp);
    }

    HMODULE wd = LoadLibraryA("wdmaud.drv");
    CHECK(wd != NULL, "load wdmaud.drv");
    if (wd) {
        typedef DWORD (WINAPI *mmsg_t)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
        mmsg_t pMod = (mmsg_t)GetProcAddress(wd, "modMessage");
        mmsg_t pMid = (mmsg_t)GetProcAddress(wd, "midMessage");
        CHECK(pMod && pMid, "wdmaud modMessage/midMessage");
        if (pMod) {
            UINT ndev = pMod(0, 1 /* MODM_GETNUMDEVS */, 0, 0, 0);
            if (ndev > 0) {
                struct { HANDLE hMidi; DWORD_PTR cb, inst, dn; GUID guid; } desc = { 0 };
                DWORD_PTR user = 0;
                DWORD r = pMod(0, 3 /* MODM_OPEN */, (DWORD_PTR)&user, (DWORD_PTR)&desc, 0);
                CHECK(r == 0 && user != 0, "MODM_OPEN r=%lu", (unsigned long)r);
                if (r == 0) {
                    DWORD rc = pMod(0, 4 /* MODM_CLOSE */, user, 0, 0);
                    CHECK(rc == 0, "MODM_CLOSE r=%lu", (unsigned long)rc);
                }
            }
        }
        FreeLibrary(wd);
    }
}

/* ---- 5. H56-DLK-05: Off-lock probe_peek/poke in dmusic, vfw_codecs, p2_inst_ext, p4_satellites ---- */
static const GUID CLSID_DirectMusicSynth_     = { 0x58C2B4D0, 0x46E7, 0x11D1, { 0x89, 0xAC, 0x00, 0xA0, 0xC9, 0x05, 0x41, 0x29 } };
static const GUID IID_IDirectMusicSynth_      = { 0x09823661, 0x5C85, 0x11D2, { 0xAF, 0xA6, 0x00, 0xAA, 0x00, 0x24, 0xD8, 0xB6 } };
static const GUID CLSID_DirectMusicSynthSink_ = { 0xAEC17CE3, 0xA514, 0x11D1, { 0xAF, 0xA6, 0x00, 0xAA, 0x00, 0x24, 0xD8, 0xB6 } };
static const GUID IID_IDirectMusicSynthSink_  = { 0x09823663, 0x5C85, 0x11D2, { 0xAF, 0xA6, 0x00, 0xAA, 0x00, 0x24, 0xD8, 0xB6 } };
static const GUID CLSID_DirectMusicPerf_      = { 0xD2AC2881, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID IID_IDirectMusicPerf8_  = { 0x679C4137, 0xC62E, 0x4147, { 0xB2, 0xB4, 0x9D, 0x56, 0x9A, 0xCB, 0x25, 0x4C } };
static const GUID GUID_PerfMasterTempo_   = { 0xD2AC28B0, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID CLSID_DirectMusic_      = { 0x636B9F10, 0x0C7D, 0x11D1, { 0x95, 0xB2, 0x00, 0x20, 0xAF, 0xDC, 0x74, 0x21 } };
static const GUID IID_IDirectMusic8_      = { 0x2D3629F7, 0x813D, 0x4939, { 0x85, 0x08, 0xF0, 0x5C, 0x6B, 0x75, 0xFD, 0x97 } };

typedef struct {
    DWORD dwSize, dwValidParams, dwVoices, dwChannelGroups, dwAudioChannels, dwSampleRate, dwEffectFlags, fShare;
    DWORD dwFeatures;
} DMUS_PORTPARAMS8_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Open)(void *, DMUS_PORTPARAMS8_ *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *SetNumChannelGroups)(void *, DWORD);
    HRESULT (WINAPI *Download)(void *, HANDLE *, void *, BOOL *);
    HRESULT (WINAPI *Unload)(void *, HANDLE, void *, HANDLE);
    HRESULT (WINAPI *PlayBuffer)(void *, int64_t, BYTE *, DWORD);
    HRESULT (WINAPI *GetRunningStats)(void *, void *);
    HRESULT (WINAPI *GetPortCaps)(void *, void *);
    HRESULT (WINAPI *SetMasterClock)(void *, void *);
    HRESULT (WINAPI *GetLatencyClock)(void *, void **);
    HRESULT (WINAPI *Activate)(void *, BOOL);
    HRESULT (WINAPI *SetSynthSink)(void *, void *);
    HRESULT (WINAPI *Render)(void *, int16_t *, DWORD, int64_t);
    HRESULT (WINAPI *SetChannelPriority)(void *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetChannelPriority)(void *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *GetFormat)(void *, void *, DWORD *);
    HRESULT (WINAPI *GetAppend)(void *, DWORD *);
    HRESULT (WINAPI *PlayVoice)(void *, int64_t, DWORD, DWORD, DWORD, DWORD, LONG, LONG, int64_t, int64_t, int64_t);
    HRESULT (WINAPI *StopVoice)(void *, int64_t, DWORD);
    HRESULT (WINAPI *GetVoiceState)(void *, DWORD *, DWORD, void *);
} DMSynthVtbl_;
typedef struct { DMSynthVtbl_ *lpVtbl; } DMSynth_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *pad[30];
    HRESULT (WINAPI *GetGlobalParam)(void *, const GUID *, void *, DWORD);
    HRESULT (WINAPI *SetGlobalParam)(void *, const GUID *, void *, DWORD);
} DMPerfVtbl_;
typedef struct { DMPerfVtbl_ *lpVtbl; } DMPerf_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *EnumPort)(void *, DWORD, void *);
    HRESULT (WINAPI *CreateMusicBuffer)(void *, void *, void **, void *);
} DM8Vtbl_;
typedef struct { DM8Vtbl_ *lpVtbl; } DM8_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Flush)(void *);
    HRESULT (WINAPI *TotalTime)(void *, int64_t *);
    HRESULT (WINAPI *PackStructured)(void *, int64_t, DWORD, DWORD);
    HRESULT (WINAPI *PackUnstructured)(void *, int64_t, DWORD, DWORD, BYTE *);
    HRESULT (WINAPI *ResetReadPtr)(void *);
    HRESULT (WINAPI *GetNextEvent)(void *, int64_t *, DWORD *, DWORD *, BYTE **);
    HRESULT (WINAPI *GetRawBufferPtr)(void *, BYTE **);
    HRESULT (WINAPI *GetStartTime)(void *, int64_t *);
    HRESULT (WINAPI *GetUsedBytes)(void *, DWORD *);
} DMBufVtbl_;
typedef struct { DMBufVtbl_ *lpVtbl; } DMBuf_;

static void test_dlk05_offlock_probes(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO page");

    /* 5a. dmusic: Synth Open/Render/GetVoiceState + Buffer PackUnstructured + Perf GlobalParam */
    DMSynth_ *syn = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DirectMusicSynth_, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSynth_, (void **)&syn);
    CHECK(SUCCEEDED(hr) && syn != NULL, "CoCreateInstance DirectMusicSynth hr=0x%lx", (unsigned long)hr);
    if (syn) {
        DMUS_PORTPARAMS8_ pp = { 0 };
        pp.dwSize = sizeof(pp);
        pp.dwValidParams = 0x1F;
        pp.dwVoices = 32; pp.dwChannelGroups = 2; pp.dwAudioChannels = 2; pp.dwSampleRate = 44100;
        CHECK(syn->lpVtbl->Open(syn, (DMUS_PORTPARAMS8_ *)ro) == E_POINTER ||
              syn->lpVtbl->Open(syn, (DMUS_PORTPARAMS8_ *)ro) == E_INVALIDARG, "Synth Open RO rejected");
        hr = syn->lpVtbl->Open(syn, &pp);
        CHECK(SUCCEEDED(hr) && pp.dwSampleRate == 44100, "Synth Open hr=0x%lx", (unsigned long)hr);
        IUnknown *sink = NULL;
        hr = CoCreateInstance(&CLSID_DirectMusicSynthSink_, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSynthSink_, (void **)&sink);
        CHECK(SUCCEEDED(hr) && sink != NULL, "CoCreateInstance SynthSink hr=0x%lx", (unsigned long)hr);
        if (sink) {
            CHECK(SUCCEEDED(syn->lpVtbl->SetSynthSink(syn, sink)), "Synth SetSynthSink");
            sink->lpVtbl->Release(sink);
        }
        CHECK(SUCCEEDED(syn->lpVtbl->Activate(syn, TRUE)), "Synth Activate");
        int16_t pcm[512] = {0};
        CHECK(syn->lpVtbl->Render(syn, (int16_t *)ro, 64, 0) == E_POINTER, "Synth Render RO -> E_POINTER");
        CHECK(SUCCEEDED(syn->lpVtbl->Render(syn, pcm, 256, 0)), "Synth Render 256 frames");
        DWORD vids[2] = { 1, 2 };
        struct { BOOL ex; uint64_t pos; } vstates[2] = { { 0 } };
        CHECK(SUCCEEDED(syn->lpVtbl->GetVoiceState(syn, vids, 2, vstates)), "Synth GetVoiceState");
        CHECK(syn->lpVtbl->GetVoiceState(syn, vids, 2, ro) == E_POINTER, "Synth GetVoiceState RO -> E_POINTER");
        DWORD prio = 0;
        CHECK(SUCCEEDED(syn->lpVtbl->GetChannelPriority(syn, 1, 0, &prio)), "Synth GetChannelPriority");
        syn->lpVtbl->Close(syn);
        syn->lpVtbl->Release(syn);
    }

    DM8_ *dm8 = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusic_, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusic8_, (void **)&dm8);
    if (SUCCEEDED(hr) && dm8) {
        struct { DWORD dwSize, dwFlags; GUID guidBufferFormat; DWORD cbBuffer; } bdesc = { 0 };
        bdesc.dwSize = sizeof(bdesc);
        bdesc.cbBuffer = 8192;
        DMBuf_ *mb = NULL;
        hr = dm8->lpVtbl->CreateMusicBuffer(dm8, &bdesc, (void **)&mb, NULL);
        CHECK(SUCCEEDED(hr) && mb != NULL, "CreateMusicBuffer hr=0x%lx", (unsigned long)hr);
        if (mb) {
            BYTE payload[5000];
            memset(payload, 0x5A, sizeof(payload));
            CHECK(mb->lpVtbl->PackUnstructured(mb, 1000, 1, 16, (BYTE *)0x1000) == E_POINTER, "PackUnstructured bad ptr");
            CHECK(SUCCEEDED(mb->lpVtbl->PackUnstructured(mb, 1000, 1, sizeof(payload), payload)), "PackUnstructured 5000B");
            DWORD used = 0;
            CHECK(SUCCEEDED(mb->lpVtbl->GetUsedBytes(mb, &used)) && used >= sizeof(payload), "GetUsedBytes=%lu", (unsigned long)used);
            int64_t tt = -1;
            CHECK(SUCCEEDED(mb->lpVtbl->TotalTime(mb, &tt)) && tt == 0, "TotalTime");
            mb->lpVtbl->Release(mb);
        }
        dm8->lpVtbl->Release(dm8);
    }

#ifndef _WIN64
    /* dmime.dll (DirectMusicPerformance) is 32-bit-only on Win11 */
    DMPerf_ *perf = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicPerf_, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicPerf8_, (void **)&perf);
    CHECK(SUCCEEDED(hr) && perf != NULL, "CoCreateInstance DirectMusicPerf hr=0x%lx", (unsigned long)hr);
    if (perf) {
        float tempo = 2.0f, got_t = 0.0f;
        CHECK(SUCCEEDED(perf->lpVtbl->SetGlobalParam(perf, &GUID_PerfMasterTempo_, &tempo, sizeof(tempo))), "SetGlobalParam Tempo");
        CHECK(perf->lpVtbl->GetGlobalParam(perf, &GUID_PerfMasterTempo_, ro, sizeof(got_t)) == E_POINTER, "GetGlobalParam RO -> E_POINTER");
        CHECK(SUCCEEDED(perf->lpVtbl->GetGlobalParam(perf, &GUID_PerfMasterTempo_, &got_t, sizeof(got_t))) && got_t == 2.0f,
              "GetGlobalParam Tempo=%f", got_t);
        perf->lpVtbl->Release(perf);
    }
#endif

    /* 5b. vfw_codecs: mciavi32 DriverProc MCI_STATUS/MCI_SEEK/MCI_SET/MCI_WHERE with RO fault check */
    HMODULE mci = LoadLibraryA("mciavi32.dll");
    CHECK(mci != NULL, "load mciavi32");
    if (mci) {
        typedef LRESULT (WINAPI *dp_t)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
        dp_t pDP = (dp_t)GetProcAddress(mci, "DriverProc");
        CHECK(pDP != NULL, "mciavi32 DriverProc");
        if (pDP) {
            DWORD_PTR id = (DWORD_PTR)pDP(0, NULL, 3 /* DRV_OPEN */, 0, 0);
            CHECK(id != 0, "mciavi32 DRV_OPEN");
            if (id) {
                struct { DWORD_PTR cb; DWORD_PTR ret; DWORD item; DWORD track; } st = { 0, 0, 4 /* MCI_STATUS_MODE */, 0 };
                CHECK(pDP(id, NULL, 0x0814 /* MCI_STATUS */, 0x100 /* MCI_STATUS_ITEM */, (LPARAM)ro) != 0, "MCI_STATUS RO rejected");
                CHECK(pDP(id, NULL, 0x0814 /* MCI_STATUS */, 0x100 /* MCI_STATUS_ITEM */, (LPARAM)&st) == 0, "MCI_STATUS ok");
                struct { DWORD_PTR cb; DWORD to; } sk = { 0, 123 };
                CHECK(pDP(id, NULL, 0x0807 /* MCI_SEEK */, 0, (LPARAM)&sk) == 0, "MCI_SEEK ok");
                struct { DWORD_PTR cb; DWORD tf; DWORD aud; } sp = { 0, 3, 0 };
                CHECK(pDP(id, NULL, 0x080D /* MCI_SET */, 0x400, (LPARAM)&sp) == 0, "MCI_SET ok");
                struct { DWORD_PTR cb; RECT rc; } rc = { 0, { 1, 2, 300, 200 } };
                CHECK(pDP(id, NULL, 0x0842 /* MCI_PUT */, 0, (LPARAM)&rc) == 0, "MCI_PUT ok");
                struct { DWORD_PTR cb; RECT rc; } wrc = { 0 };
                CHECK(pDP(id, NULL, 0x0843 /* MCI_WHERE */, 0, (LPARAM)ro) != 0, "MCI_WHERE RO rejected");
                CHECK(pDP(id, NULL, 0x0843 /* MCI_WHERE */, 0, (LPARAM)&wrc) == 0 && wrc.rc.right == 300, "MCI_WHERE ok");
                pDP(id, NULL, 4 /* DRV_CLOSE */, 0, 0);
            }
        }
        FreeLibrary(mci);
    }

    /* 5c. p2_inst_ext: WIMCreateFile off-lock creation_result poke */
    HMODULE wim = LoadLibraryA("wimgapi.dll");
    CHECK(wim != NULL, "load wimgapi");
    if (wim) {
        typedef HANDLE (WINAPI *wim_create_t)(LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD *);
        typedef BOOL (WINAPI *wim_close_t)(HANDLE);
        wim_create_t pWC = (wim_create_t)GetProcAddress(wim, "WIMCreateFile");
        wim_close_t pWCl = (wim_close_t)GetProcAddress(wim, "WIMCloseHandle");
        CHECK(pWC && pWCl, "wimgapi exports");
        if (pWC && pWCl) {
            WCHAR tdir[MAX_PATH], wpath[MAX_PATH];
            GetTempPathW(MAX_PATH, tdir);
            GetTempFileNameW(tdir, L"wim", 0, wpath);
            DeleteFileW(wpath);
            HANDLE badh = pWC(wpath, 0x40000000u /* WIM_GENERIC_WRITE */, 2 /* WIM_CREATE_ALWAYS */, 0, 0, (DWORD *)ro);
            CHECK(badh == NULL, "WIMCreateFile RO creation_result rejected");
            DWORD cres = 99;
            HANDLE goodh = pWC(wpath, 0x40000000u /* WIM_GENERIC_WRITE */, 2 /* WIM_CREATE_ALWAYS */, 0, 0, &cres);
            CHECK(goodh != NULL && cres == 0 /* WIM_CREATED_NEW */, "WIMCreateFile ok after RO fail (cres=%lu)", (unsigned long)cres);
            if (goodh) CHECK(pWCl(goodh), "WIMCloseHandle");
            DeleteFileW(wpath);
        }
        FreeLibrary(wim);
    }

    /* 5d. p4_satellites: inetcomm virtual stream Write/Read >4KB + RO fault */
    HMODULE ic = LoadLibraryA("inetcomm.dll");
    CHECK(ic != NULL, "load inetcomm");
    if (ic) {
        typedef HRESULT (WINAPI *mk_vs_t)(void *, ULARGE_INTEGER, ULARGE_INTEGER, IStream **);
        mk_vs_t pMk = (mk_vs_t)GetProcAddress(ic, "MimeOleCreateVirtualStream");
        if (pMk) {
            IStream *stm = NULL;
            ULARGE_INTEGER z = { { 0, 0 } };
            hr = pMk(NULL, z, z, &stm);
            if (SUCCEEDED(hr) && stm) {
                BYTE wbuf[5000], rbuf[5000];
                for (int i = 0; i < (int)sizeof(wbuf); i++) wbuf[i] = (BYTE)(i & 0xFF);
                ULONG wr = 0, rd = 0;
                CHECK(stm->lpVtbl->Write(stm, wbuf, sizeof(wbuf), &wr) == S_OK && wr == sizeof(wbuf), "vstream Write 5000B");
                LARGE_INTEGER zero = { { 0, 0 } };
                stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
                CHECK(stm->lpVtbl->Read(stm, ro, 64, &rd) == E_POINTER, "vstream Read RO -> E_POINTER");
                CHECK(stm->lpVtbl->Read(stm, rbuf, sizeof(rbuf), &rd) == S_OK && rd == sizeof(rbuf) &&
                      memcmp(wbuf, rbuf, sizeof(wbuf)) == 0, "vstream Read 5000B intact after RO fault");
                stm->lpVtbl->Release(stm);
            }
        }
        FreeLibrary(ic);
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---- 6. H56-AV-04: avrt, cfgmgr32_ext, crypt_cmsg_param OOM-probe paths ---- */
static void test_av04_oom_paths(void)
{
    /* 6a. avrt: register 32 distinct tasks to exercise hash rehash & cleanup */
    HMODULE av = LoadLibraryA("avrt.dll");
    CHECK(av != NULL, "load avrt");
    if (av) {
        typedef HANDLE (WINAPI *set_t)(LPCWSTR, LPDWORD);
        typedef BOOL (WINAPI *rev_t)(HANDLE);
        set_t pSet = (set_t)GetProcAddress(av, "AvSetMmThreadCharacteristicsW");
        rev_t pRev = (rev_t)GetProcAddress(av, "AvRevertMmThreadCharacteristics");
        CHECK(pSet && pRev, "avrt exports");
        if (pSet && pRev) {
            HANDLE hs[32];
            for (int i = 0; i < 32; i++) {
                WCHAR nm[32];
                swprintf(nm, 32, L"Audio");
                DWORD idx = 0;
                hs[i] = pSet(nm, &idx);
                CHECK(hs[i] != NULL && idx == (DWORD)(i + 1), "avrt register %d idx=%lu", i, (unsigned long)idx);
            }
            for (int i = 0; i < 32; i++) {
                if (hs[i]) CHECK(pRev(hs[i]), "avrt revert %d", i);
            }
        }
        FreeLibrary(av);
    }

    /* 6b. cfgmgr32_ext: DevGetObjects (DevObjectTypeDevice = 3) */
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    CHECK(cm != NULL, "load cfgmgr32");
    if (cm) {
        typedef HRESULT (WINAPI *dgo_t)(DWORD, DWORD, ULONG, const void *, ULONG, const void *, ULONG *, const void **);
        typedef void (WINAPI *dfo_t)(ULONG, const void *);
        dgo_t pDGO = (dgo_t)GetProcAddress(cm, "DevGetObjects");
        dfo_t pDFO = (dfo_t)GetProcAddress(cm, "DevFreeObjects");
        CHECK(pDGO && pDFO, "cfgmgr32 DevGetObjects/DevFreeObjects");
        if (pDGO && pDFO) {
            ULONG cnt = 0;
            const void *objs = NULL;
            HRESULT hr = pDGO(3 /* DevObjectTypeDevice */, 0, 0, NULL, 0, NULL, &cnt, &objs);
            CHECK(SUCCEEDED(hr), "DevGetObjects hr=0x%lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
            if (objs) pDFO(cnt, objs);
        }
        FreeLibrary(cm);
    }

    /* 6c. crypt_cmsg_param: decode signed CMSG and exercise CMSG_CTRL_ADD_SIGNER (add_signer_locked) */
    {
        BYTE sub_der[64]; DWORD sub_len = sizeof(sub_der);
        CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=H56Signer", CERT_X500_NAME_STR, NULL, sub_der, &sub_len, NULL), "CertStrToNameA");
        CERT_NAME_BLOB sub = { sub_len, sub_der };
        PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &sub, 0, NULL, NULL, NULL, NULL, NULL);
        CHECK(cert != NULL, "CertCreateSelfSignCertificate");
        if (cert) {
            HCRYPTPROV_OR_NCRYPT_KEY_HANDLE prov = 0;
            DWORD kspec = 0; BOOL must_free = FALSE;
            CHECK(CryptAcquireCertificatePrivateKey(cert, 0, NULL, &prov, &kspec, &must_free), "CryptAcquireCertificatePrivateKey");
            if (prov) {
                CMSG_SIGNER_ENCODE_INFO s1 = { 0 };
                s1.cbSize = sizeof(s1);
                s1.pCertInfo = cert->pCertInfo;
                s1.hCryptProv = prov;
                s1.dwKeySpec = kspec;
                s1.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
                CMSG_SIGNED_ENCODE_INFO sei = { 0 };
                sei.cbSize = sizeof(sei);
                sei.cSigners = 1;
                sei.rgSigners = &s1;
                HCRYPTMSG he = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_SIGNED, &sei, NULL, NULL);
                CHECK(he != NULL, "CryptMsgOpenToEncode CMSG_SIGNED");
                if (he) {
                    const BYTE msg[] = "h56-cmsg-payload";
                    CHECK(CryptMsgUpdate(he, msg, sizeof(msg) - 1, TRUE), "CryptMsgUpdate encode");
                    DWORD blen = 0;
                    CHECK(CryptMsgGetParam(he, CMSG_CONTENT_PARAM, 0, NULL, &blen) && blen > 0, "CMSG_CONTENT_PARAM size");
                    BYTE *der = (BYTE *)malloc(blen ? blen : 1);
                    if (der && blen && CryptMsgGetParam(he, CMSG_CONTENT_PARAM, 0, der, &blen)) {
                        HCRYPTMSG hd = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
                        CHECK(hd != NULL, "CryptMsgOpenToDecode");
                        if (hd) {
                            CHECK(CryptMsgUpdate(hd, der, blen, TRUE), "CryptMsgUpdate decode");
                            CMSG_SIGNER_ENCODE_INFO s2 = s1;
                            s2.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha384; /* forces !known path in add_signer_locked */
                            CHECK(CryptMsgControl(hd, 0, CMSG_CTRL_ADD_SIGNER, &s2), "CMSG_CTRL_ADD_SIGNER new digest");
                            DWORD sc = 0, scsz = sizeof(sc);
                            CHECK(CryptMsgGetParam(hd, CMSG_SIGNER_COUNT_PARAM, 0, &sc, &scsz) && sc == 2,
                                  "CMSG_SIGNER_COUNT_PARAM=%lu", (unsigned long)sc);
                            CryptMsgClose(hd);
                        }
                    }
                    free(der);
                    CryptMsgClose(he);
                }
                if (must_free) CryptReleaseContext((HCRYPTPROV)prov, 0);
            }
            CertFreeCertificateContext(cert);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_cursoricon_rdlock();
    test_powrprof_and_k32();
    test_wmi_proc_reads();
    test_dlk04_nostop();
    test_dlk05_offlock_probes();
    test_av04_oom_paths();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H56_P1_PERF_DLK45_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H56_P1_PERF_DLK45_1440 OK\n");
    return 0;
}

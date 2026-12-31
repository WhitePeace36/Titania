/*
 * Regression test for w1440-sib-cxa-api-direct12:
 * Exercises hot paths across the 28 modified source files where uncached
 * tt_builtin_lookup calls (and guarded static init / wrapper helpers) were
 * replaced with per-call-site compile-time-literal-enforced tt_cached_builtin
 * slots. Covers first-call slow path, repeated cached-slot fast path,
 * split ternary slots, pthread_once init structs, and concurrent threads.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
    } \
} while (0)

/* ---- 1. src/rtl.cpp: GetComputerNameExA -> cached GetComputerNameExW ---- */
static void test_rtl(void)
{
    char buf[256];
    DWORD n = 0;
    BOOL ok = GetComputerNameExA(ComputerNameDnsHostname, NULL, &n);
    CHECK(!ok && GetLastError() == ERROR_MORE_DATA && n > 1,
          "size query ok=%d n=%lu", ok, (unsigned long)n);
    for (int i = 0; i < 4; i++) {
        DWORD sz = (DWORD)sizeof(buf);
        memset(buf, 0, sizeof(buf));
        ok = GetComputerNameExA(ComputerNameDnsHostname, buf, &sz);
        CHECK(ok && sz > 0 && buf[0] != 0, "iter=%d ok=%d sz=%lu", i, ok, (unsigned long)sz);
    }
}

/* ---- 2. src/rpcrt4.cpp: UuidCreateSequential -> cached GetAdaptersInfo ---- */
static void test_rpcrt4(void)
{
    HMODULE h = LoadLibraryA("rpcrt4.dll");
    CHECK(h != NULL, "load rpcrt4");
    if (!h) return;
    typedef LONG (WINAPI *ucs_t)(GUID *);
    ucs_t pUcs = (ucs_t)GetProcAddress(h, "UuidCreateSequential");
    CHECK(pUcs != NULL, "UuidCreateSequential");
    if (!pUcs) return;
    GUID g1 = {0}, g2 = {0};
    LONG r1 = pUcs(&g1);
    LONG r2 = pUcs(&g2);
    CHECK(r1 == 0 || r1 == 1824 /* RPC_S_UUID_LOCAL_ONLY */, "r1=%ld", (long)r1);
    CHECK(r2 == 0 || r2 == 1824, "r2=%ld", (long)r2);
    CHECK(memcmp(&g1, &g2, sizeof(GUID)) != 0, "sequential UUIDs must differ");
    CHECK(((g1.Data3 >> 12) & 0xF) == 1, "UUID v1 version nibble");
}

/* ---- 3. src/file.cpp: GetVolumePathNameW -> cached GetFullPathNameW ---- */
static void test_file(void)
{
    WCHAR out[MAX_PATH];
    for (int i = 0; i < 4; i++) {
        memset(out, 0, sizeof(out));
        BOOL ok = GetVolumePathNameW(L"C:\\Windows\\System32", out, MAX_PATH);
        CHECK(ok && out[0] != 0, "iter=%d ok=%d", i, ok);
    }
}

/* ---- 4. src/fltlib.cpp: FilterVolumeFindFirst -> cached GetLogicalDrives ---- */
static void test_fltlib(void)
{
    HMODULE h = LoadLibraryA("fltlib.dll");
    CHECK(h != NULL, "load fltlib");
    if (!h) return;
    typedef HRESULT (WINAPI *fvff_t)(DWORD, void *, DWORD, DWORD *, HANDLE *);
    typedef HRESULT (WINAPI *fvfc_t)(HANDLE);
    fvff_t pFirst = (fvff_t)GetProcAddress(h, "FilterVolumeFindFirst");
    fvfc_t pClose = (fvfc_t)GetProcAddress(h, "FilterVolumeFindClose");
    CHECK(pFirst && pClose, "fltlib exports");
    if (!pFirst || !pClose) return;
    BYTE buf[1024];
    for (int i = 0; i < 3; i++) {
        DWORD ret = 0;
        HANDLE fh = INVALID_HANDLE_VALUE;
        HRESULT hr = pFirst(0 /* FilterVolumeBasicInformation */, buf, sizeof(buf), &ret, &fh);
        CHECK(SUCCEEDED(hr) && fh != INVALID_HANDLE_VALUE && ret > 0,
              "iter=%d hr=0x%08lx ret=%lu", i, (unsigned long)hr, (unsigned long)ret);
        if (SUCCEEDED(hr) && fh != INVALID_HANDLE_VALUE) pClose(fh);
    }
}

/* ---- 5. src/dwmapi_ext.cpp + src/gdi_blit.cpp ---- */
static void test_dwm_and_gdi_blit(void)
{
    /* gdi_blit: FillRect with COLOR_WINDOW+1 brush hits gdi_get_sys_color_ms */
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 16, 16);
    CHECK(dc && bm, "dc/bm");
    if (dc && bm) {
        HGDIOBJ old = SelectObject(dc, bm);
        RECT r = { 0, 0, 16, 16 };
        HBRUSH br = GetSysColorBrush(COLOR_WINDOW);
        for (int i = 0; i < 4; i++) {
            int fr = FillRect(dc, &r, br);
            CHECK(fr != 0, "FillRect iter=%d", i);
        }
        SelectObject(dc, old);
        DeleteObject(bm);
        DeleteDC(dc);
    }

    HMODULE hd = LoadLibraryA("dwmapi.dll");
    CHECK(hd != NULL, "load dwmapi");
    if (!hd) return;
    typedef HRESULT (WINAPI *dgwa_t)(HWND, DWORD, void *, DWORD);
    dgwa_t pGet = (dgwa_t)GetProcAddress(hd, "DwmGetWindowAttribute");
    CHECK(pGet != NULL, "DwmGetWindowAttribute");
    if (!pGet) return;
    HWND hw = CreateWindowExW(0, L"STATIC", L"dwm", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW STATIC");
    if (hw) {
        for (int i = 0; i < 3; i++) {
            BOOL cloaked = 0;
            HRESULT hr = pGet(hw, 14 /* DWMWA_CLOAKED */, &cloaked, sizeof(cloaked));
            CHECK(SUCCEEDED(hr), "DwmGetWindowAttribute valid iter=%d hr=0x%08lx", i, (unsigned long)hr);
            HRESULT hr2 = pGet((HWND)(uintptr_t)0xDEAD1234u, 14, &cloaked, sizeof(cloaked));
            CHECK(FAILED(hr2), "DwmGetWindowAttribute invalid iter=%d hr=0x%08lx", i, (unsigned long)hr2);
        }
        DestroyWindow(hw);
    }
}

/* ---- 6. src/cfb.cpp: non-ASCII stream name upcase -> cached RtlUpcaseUnicodeChar ---- */
static void test_cfb(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    if (!n) return;
    wsprintfW(path, L"%ls\\sib_cxa_direct12_%lu.stg", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        /* Non-ASCII name forces upcase_fn() -> cached RtlUpcaseUnicodeChar */
        static const WCHAR s_lower[] = { L'c', L'a', L'f', 0x00e9, 0 };
        static const WCHAR s_upper[] = { L'C', L'A', L'F', 0x00c9, 0 };
        IStream *stm = NULL;
        hr = stg->lpVtbl->CreateStream(stg, s_lower, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStream hr=0x%08lx", (unsigned long)hr);
        if (stm) {
            ULONG written = 0;
            const char msg[] = "cfb_cached_ok";
            hr = stm->lpVtbl->Write(stm, msg, (ULONG)sizeof(msg), &written);
            CHECK(SUCCEEDED(hr) && written == sizeof(msg), "Write hr=0x%08lx", (unsigned long)hr);
            stm->lpVtbl->Release(stm);
        }
        IStream *stm2 = NULL;
        hr = stg->lpVtbl->OpenStream(stg, s_upper, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm2);
        CHECK(SUCCEEDED(hr) && stm2 != NULL, "OpenStream case-insensitive non-ASCII hr=0x%08lx", (unsigned long)hr);
        if (stm2) stm2->lpVtbl->Release(stm2);
        stg->lpVtbl->Release(stg);
    }
    DeleteFileW(path);
}

/* ---- 7. src/crt_locale.cpp: _create_locale -> cached GetStringTypeW ---- */
static void test_crt_locale(void)
{
    HMODULE h = LoadLibraryA("msvcrt.dll");
    CHECK(h != NULL, "load msvcrt");
    if (!h) return;
    typedef void *(__cdecl *cl_t)(int, const char *);
    typedef void (__cdecl *fl_t)(void *);
    cl_t pCreate = (cl_t)GetProcAddress(h, "_create_locale");
    fl_t pFree = (fl_t)GetProcAddress(h, "_free_locale");
    CHECK(pCreate && pFree, "_create_locale/_free_locale");
    if (!pCreate || !pFree) return;
    for (int i = 0; i < 3; i++) {
        void *loc = pCreate(0 /* LC_ALL */, "English_United States.1252");
        if (!loc) loc = pCreate(0, "C");
        CHECK(loc != NULL, "_create_locale iter=%d", i);
        if (loc) pFree(loc);
    }
}

/* ---- 8. src/crypt32.cpp + src/crypt_chain.cpp ---- */
static void test_crypt32_and_chain(void)
{
    HMODULE h = LoadLibraryA("crypt32.dll");
    CHECK(h != NULL, "load crypt32");
    if (!h) return;
    typedef HANDLE (WINAPI *cos_t)(LPCSTR, DWORD, ULONG_PTR, DWORD, const void *);
    typedef BOOL (WINAPI *ccs_t)(HANDLE, DWORD);
    typedef const void *(WINAPI *cec_t)(HANDLE, const void *);
    cos_t pOpen = (cos_t)GetProcAddress(h, "CertOpenStore");
    ccs_t pClose = (ccs_t)GetProcAddress(h, "CertCloseStore");
    cec_t pEnum = (cec_t)GetProcAddress(h, "CertEnumCertificatesInStore");
    CHECK(pOpen && pClose && pEnum, "crypt32 exports");
    if (!pOpen || !pClose || !pEnum) return;
    for (int i = 0; i < 3; i++) {
        HANDLE st = pOpen((LPCSTR)(uintptr_t)10 /* CERT_STORE_PROV_SYSTEM_W */, 0, 0,
                          0x00010000u /* CERT_SYSTEM_STORE_CURRENT_USER */, L"MY");
        CHECK(st != NULL, "CertOpenStore MY iter=%d", i);
        if (st) {
            const void *ctx = pEnum(st, NULL);
            while (ctx) ctx = pEnum(st, ctx);
            CHECK(pClose(st, 0), "CertCloseStore iter=%d", i);
        }
    }
}

/* ---- 9. src/cursoricon.cpp: CreateIconIndirect + GetIconInfo + DrawIconEx ---- */
static void test_cursoricon(void)
{
    HBITMAP mask = CreateBitmap(16, 16, 1, 1, NULL);
    HBITMAP color = CreateBitmap(16, 16, 1, 32, NULL);
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP dst = CreateCompatibleBitmap(dc, 32, 32);
    CHECK(mask && color && dc && dst, "icon bitmaps/dc");
    if (mask && color && dc && dst) {
        HGDIOBJ old = SelectObject(dc, dst);
        ICONINFO ii = {0};
        ii.fIcon = TRUE;
        ii.hbmMask = mask;
        ii.hbmColor = color;
        for (int i = 0; i < 3; i++) {
            HICON ic = CreateIconIndirect(&ii);
            CHECK(ic != NULL, "CreateIconIndirect iter=%d", i);
            if (ic) {
                ICONINFO got = {0};
                CHECK(GetIconInfo(ic, &got), "GetIconInfo iter=%d", i);
                if (got.hbmMask) DeleteObject(got.hbmMask);
                if (got.hbmColor) DeleteObject(got.hbmColor);
                CHECK(DrawIconEx(dc, 0, 0, ic, 16, 16, 0, NULL, DI_NORMAL), "DrawIconEx iter=%d", i);
                CHECK(DestroyIcon(ic), "DestroyIcon iter=%d", i);
            }
        }
        SelectObject(dc, old);
    }
    if (dst) DeleteObject(dst);
    if (dc) DeleteDC(dc);
    if (color) DeleteObject(color);
    if (mask) DeleteObject(mask);
}

/* ---- 10. src/controls.cpp + src/combobox.cpp + src/dialog.cpp ---- */
static INT_PTR CALLBACK dummy_dlg_proc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)hdlg; (void)wp; (void)lp;
    return msg == WM_INITDIALOG ? TRUE : FALSE;
}

static void test_controls_combo_dialog(void)
{
    /* ListBox (LBS_SORT -> CompareStringW, U32 macro, painting/invalidate) */
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_POPUP | LBS_SORT | LBS_HASSTRINGS,
                              0, 0, 120, 80, NULL, NULL, NULL, NULL);
    CHECK(lb != NULL, "CreateWindowExW LISTBOX");
    if (lb) {
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"banana");
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"apple");
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"cherry");
        LRESULT cnt = SendMessageW(lb, LB_GETCOUNT, 0, 0);
        CHECK(cnt == 3, "LB_GETCOUNT=%ld", (long)cnt);
        WCHAR txt[32] = {0};
        SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)txt);
        CHECK(wcscmp(txt, L"apple") == 0, "sorted first item");
        SendMessageW(lb, LB_SETCURSEL, 1, 0);
        CHECK(SendMessageW(lb, LB_GETCURSEL, 0, 0) == 1, "LB_GETCURSEL");
        DestroyWindow(lb);
    }

    /* MDICLIENT (exercises controls.cpp mdi_api() pthread_once init) */
    HWND frame = CreateWindowExW(0, L"STATIC", L"frame", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    if (frame) {
        CLIENTCREATESTRUCT ccs = {0};
        ccs.idFirstChild = 100;
        HWND mdi = CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_CLIPCHILDREN,
                                   0, 0, 200, 200, frame, NULL, NULL, &ccs);
        CHECK(mdi != NULL, "CreateWindowExW MDICLIENT");
        if (mdi) {
            for (int i = 0; i < 3; i++) {
                LRESULT act = SendMessageW(mdi, WM_MDIGETACTIVE, 0, 0);
                CHECK(act == 0, "WM_MDIGETACTIVE empty iter=%d", i);
            }
            DestroyWindow(mdi);
        }
        DestroyWindow(frame);
    }

    /* ComboBox (combobox.cpp FN macro) */
    HWND cb = CreateWindowExW(0, L"COMBOBOX", L"", WS_POPUP | CBS_DROPDOWNLIST,
                              0, 0, 120, 80, NULL, NULL, NULL, NULL);
    CHECK(cb != NULL, "CreateWindowExW COMBOBOX");
    if (cb) {
        SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"one");
        SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"two");
        SendMessageW(cb, CB_SETCURSEL, 1, 0);
        CHECK(SendMessageW(cb, CB_GETCURSEL, 0, 0) == 1, "CB_GETCURSEL");
        WCHAR buf[32] = {0};
        SendMessageW(cb, CB_GETLBTEXT, 1, (LPARAM)buf);
        CHECK(wcscmp(buf, L"two") == 0, "CB_GETLBTEXT");
        DestroyWindow(cb);
    }

    /* Modeless dialog (dialog.cpp FN macro) */
    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.dt.style = WS_POPUP | DS_MODALFRAME;
    tmpl.dt.cx = 80;
    tmpl.dt.cy = 40;
    for (int i = 0; i < 3; i++) {
        HWND hd = CreateDialogIndirectParamW(NULL, &tmpl.dt, NULL, dummy_dlg_proc, 0);
        CHECK(hd != NULL, "CreateDialogIndirectParamW iter=%d", i);
        if (hd) DestroyWindow(hd);
    }
}

/* ---- 11. src/d3d10.cpp: D3D10CompileShader + D3D10GetInput/OutputSignatureBlob ---- */
static void test_d3d10(void)
{
    HMODULE h = LoadLibraryA("d3d10.dll");
    CHECK(h != NULL, "load d3d10");
    if (!h) return;
    typedef HRESULT (WINAPI *compile_t)(const char *, SIZE_T, const char *, const void *, void *,
                                        const char *, const char *, UINT, void **, void **);
    typedef HRESULT (WINAPI *sig_t)(const void *, SIZE_T, void **);
    typedef HRESULT (WINAPI *dis_t)(const void *, SIZE_T, BOOL, const char *, void **);
    compile_t pCompile = (compile_t)GetProcAddress(h, "D3D10CompileShader");
    sig_t pInSig = (sig_t)GetProcAddress(h, "D3D10GetInputSignatureBlob");
    sig_t pOutSig = (sig_t)GetProcAddress(h, "D3D10GetOutputSignatureBlob");
    dis_t pDis = (dis_t)GetProcAddress(h, "D3D10DisassembleShader");
    CHECK(pCompile && pInSig && pOutSig && pDis, "d3d10 exports");
    if (!pCompile || !pInSig || !pOutSig || !pDis) return;

    static const char hlsl[] =
        "float4 main(float4 pos : POSITION) : SV_POSITION { return pos; }\n";
    typedef struct {
        void *(WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *(WINAPI *GetBufferPointer)(void *);
        SIZE_T (WINAPI *GetBufferSize)(void *);
    } blob_vtbl_t;
    typedef struct { blob_vtbl_t *v; } blob_t;

    for (int i = 0; i < 2; i++) {
        blob_t *code = NULL, *err = NULL;
        HRESULT hr = pCompile(hlsl, sizeof(hlsl) - 1, "t.hlsl", NULL, NULL,
                              "main", "vs_4_0", 0, (void **)&code, (void **)&err);
        if (err) err->v->Release(err);
#ifndef __x86_64__
        if (hr == (HRESULT)0x8007007eu /* ERROR_MOD_NOT_FOUND: no 32-bit libvkd3d-utils.so.1 */) {
            static const BYTE dummy[16] = { 'D', 'X', 'B', 'C' };
            void *tmp = NULL;
            (void)pInSig(dummy, sizeof(dummy), &tmp);
            (void)pOutSig(dummy, sizeof(dummy), &tmp);
            (void)pDis(dummy, sizeof(dummy), FALSE, NULL, &tmp);
            continue;
        }
#endif
        CHECK(SUCCEEDED(hr) && code != NULL, "D3D10CompileShader iter=%d hr=0x%08lx", i, (unsigned long)hr);
        if (code) {
            const void *ptr = code->v->GetBufferPointer(code);
            SIZE_T sz = code->v->GetBufferSize(code);
            blob_t *isig = NULL, *osig = NULL, *asm_b = NULL;
            CHECK(SUCCEEDED(pInSig(ptr, sz, (void **)&isig)) && isig, "D3D10GetInputSignatureBlob iter=%d", i);
            CHECK(SUCCEEDED(pOutSig(ptr, sz, (void **)&osig)) && osig, "D3D10GetOutputSignatureBlob iter=%d", i);
            CHECK(SUCCEEDED(pDis(ptr, sz, FALSE, NULL, (void **)&asm_b)) && asm_b, "D3D10DisassembleShader iter=%d", i);
            if (isig) isig->v->Release(isig);
            if (osig) osig->v->Release(osig);
            if (asm_b) asm_b->v->Release(asm_b);
            code->v->Release(code);
        }
    }
}

/* ---- 12. src/gdiplus.cpp: Bitmap <-> HBITMAP / HICON (GP_API) ---- */
static void test_gdiplus(void)
{
    HMODULE h = LoadLibraryA("gdiplus.dll");
    CHECK(h != NULL, "load gdiplus");
    if (!h) return;
    typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; } gpsi_t;
    typedef int (WINAPI *startup_t)(ULONG_PTR *, const gpsi_t *, void *);
    typedef void (WINAPI *shutdown_t)(ULONG_PTR);
    typedef int (WINAPI *cb_t)(int, int, int, int, BYTE *, void **);
    typedef int (WINAPI *to_hbm_t)(void *, HBITMAP *, DWORD);
    typedef int (WINAPI *from_hbm_t)(HBITMAP, HPALETTE, void **);
    typedef int (WINAPI *to_ico_t)(void *, HICON *);
    typedef int (WINAPI *from_ico_t)(HICON, void **);
    typedef int (WINAPI *disp_t)(void *);

    startup_t pStart = (startup_t)GetProcAddress(h, "GdiplusStartup");
    shutdown_t pStop = (shutdown_t)GetProcAddress(h, "GdiplusShutdown");
    cb_t pNew = (cb_t)GetProcAddress(h, "GdipCreateBitmapFromScan0");
    to_hbm_t pToHbm = (to_hbm_t)GetProcAddress(h, "GdipCreateHBITMAPFromBitmap");
    from_hbm_t pFromHbm = (from_hbm_t)GetProcAddress(h, "GdipCreateBitmapFromHBITMAP");
    to_ico_t pToIco = (to_ico_t)GetProcAddress(h, "GdipCreateHICONFromBitmap");
    from_ico_t pFromIco = (from_ico_t)GetProcAddress(h, "GdipCreateBitmapFromHICON");
    disp_t pDisp = (disp_t)GetProcAddress(h, "GdipDisposeImage");
    CHECK(pStart && pStop && pNew && pToHbm && pFromHbm && pToIco && pFromIco && pDisp, "gdiplus exports");
    if (!pStart || !pStop || !pNew || !pToHbm || !pFromHbm || !pToIco || !pFromIco || !pDisp) return;

    ULONG_PTR tok = 0;
    gpsi_t in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");
    for (int i = 0; i < 2; i++) {
        void *bmp = NULL;
        CHECK(pNew(8, 8, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp, "GdipCreateBitmapFromScan0");
        if (bmp) {
            HBITMAP hbm = NULL;
            CHECK(pToHbm(bmp, &hbm, 0xFF000000u) == 0 && hbm, "GdipCreateHBITMAPFromBitmap");
            if (hbm) {
                void *bmp2 = NULL;
                CHECK(pFromHbm(hbm, NULL, &bmp2) == 0 && bmp2, "GdipCreateBitmapFromHBITMAP");
                if (bmp2) pDisp(bmp2);
                DeleteObject(hbm);
            }
            HICON ico = NULL;
            CHECK(pToIco(bmp, &ico) == 0 && ico, "GdipCreateHICONFromBitmap");
            if (ico) {
                void *bmp3 = NULL;
                CHECK(pFromIco(ico, &bmp3) == 0 && bmp3, "GdipCreateBitmapFromHICON");
                if (bmp3) pDisp(bmp3);
                DestroyIcon(ico);
            }
            pDisp(bmp);
        }
    }
    pStop(tok);
}

/* ---- 13. src/fwpuclnt.cpp, src/cfgmgr32_ext.cpp, src/avicap32.cpp, src/dssenh.cpp, src/comm.cpp, src/console_output.cpp ---- */
static void test_misc_dlls(void)
{
    /* fwpuclnt.cpp */
    HMODULE hf = LoadLibraryA("fwpuclnt.dll");
    CHECK(hf != NULL, "load fwpuclnt");
    if (hf) {
        typedef DWORD (WINAPI *open_t)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
        typedef DWORD (WINAPI *close_t)(HANDLE);
        open_t pOpen = (open_t)GetProcAddress(hf, "FwpmEngineOpen0");
        close_t pClose = (close_t)GetProcAddress(hf, "FwpmEngineClose0");
        CHECK(pOpen && pClose, "fwpuclnt exports");
        if (pOpen && pClose) {
            for (int i = 0; i < 2; i++) {
                HANDLE eng = NULL;
                DWORD r = pOpen(L"localhost", 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng);
                CHECK(r == 0 && eng != NULL, "FwpmEngineOpen0 iter=%d r=%lu", i, (unsigned long)r);
                if (eng) pClose(eng);
            }
        }
    }

    /* cfgmgr32_ext.cpp */
    HMODULE hc = LoadLibraryA("cfgmgr32.dll");
    CHECK(hc != NULL, "load cfgmgr32");
    if (hc) {
        typedef DWORD (WINAPI *sz_t)(ULONG *, LPCWSTR, ULONG);
        sz_t pSz = (sz_t)GetProcAddress(hc, "CM_Get_Device_ID_List_SizeW");
        CHECK(pSz != NULL, "CM_Get_Device_ID_List_SizeW");
        if (pSz) {
            for (int i = 0; i < 2; i++) {
                ULONG len = 0;
                DWORD r = pSz(&len, NULL, 0);
                CHECK(r == 0 && len > 0, "CM_Get_Device_ID_List_SizeW iter=%d r=%lu len=%lu",
                      i, (unsigned long)r, (unsigned long)len);
            }
        }
    }

    /* avicap32.cpp */
    HMODULE ha = LoadLibraryA("avicap32.dll");
    CHECK(ha != NULL, "load avicap32");
    if (ha) {
        typedef HWND (WINAPI *ccw_t)(LPCWSTR, DWORD, int, int, int, int, HWND, int);
        ccw_t pCap = (ccw_t)GetProcAddress(ha, "capCreateCaptureWindowW");
        CHECK(pCap != NULL, "capCreateCaptureWindowW");
        if (pCap) {
            for (int i = 0; i < 2; i++) {
                HWND hw = pCap(L"cap", WS_POPUP, 0, 0, 32, 32, NULL, 0);
                CHECK(hw != NULL, "capCreateCaptureWindowW iter=%d", i);
                if (hw) DestroyWindow(hw);
            }
        }
    }

    /* dssenh.cpp */
    HMODULE hds = LoadLibraryA("advapi32.dll");
    if (hds) {
        typedef BOOL (WINAPI *cac_t)(ULONG_PTR *, LPCSTR, LPCSTR, DWORD, DWORD);
        typedef BOOL (WINAPI *crc_t)(ULONG_PTR, DWORD);
        cac_t pAcq = (cac_t)GetProcAddress(hds, "CryptAcquireContextA");
        crc_t pRel = (crc_t)GetProcAddress(hds, "CryptReleaseContext");
        if (pAcq && pRel) {
            for (int i = 0; i < 2; i++) {
                ULONG_PTR prov = 0;
                BOOL ok = pAcq(&prov, NULL, "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider",
                               13 /* PROV_DSS_DH */, 0xF0000000u /* CRYPT_VERIFYCONTEXT */);
                CHECK(ok && prov != 0, "CryptAcquireContextA PROV_DSS_DH iter=%d", i);
                if (prov) pRel(prov, 0);
            }
        }
    }

    /* comm.cpp: GetDefaultCommConfigW (non-existent COM returns FALSE/FILE_NOT_FOUND cleanly) */
    COMMCONFIG cc;
    DWORD ccsz = sizeof(cc);
    memset(&cc, 0, sizeof(cc));
    BOOL okc = GetDefaultCommConfigW(L"COM99", &cc, &ccsz);
    CHECK(!okc && GetLastError() == ERROR_FILE_NOT_FOUND, "GetDefaultCommConfigW COM99");

    /* console_output.cpp */
    WCHAR title[256];
    memset(title, 0, sizeof(title));
    DWORD tl = GetConsoleTitleW(title, 256);
    CHECK(tl < 256, "GetConsoleTitleW len=%lu", (unsigned long)tl);
}

/* ---- 14. src/dsound.cpp + src/dsound_ds.cpp + src/audio.cpp ---- */
static BOOL CALLBACK ds_enum_cb(LPGUID lpGuid, LPCWSTR lpcstrDescription, LPCWSTR lpcstrModule, LPVOID lpContext)
{
    (void)lpGuid; (void)lpcstrDescription; (void)lpcstrModule;
    (*(int *)lpContext)++;
    return TRUE;
}

static void test_audio_dsound(void)
{
    HMODULE h = LoadLibraryA("dsound.dll");
    CHECK(h != NULL, "load dsound");
    if (!h) return;
    typedef HRESULT (WINAPI *enum_t)(BOOL (CALLBACK *)(LPGUID, LPCWSTR, LPCWSTR, LPVOID), LPVOID);
    typedef HRESULT (WINAPI *dsc8_t)(const GUID *, void **, void *);
    enum_t pEnum = (enum_t)GetProcAddress(h, "DirectSoundEnumerateW");
    dsc8_t pDsc8 = (dsc8_t)GetProcAddress(h, "DirectSoundCreate8");
    CHECK(pEnum && pDsc8, "dsound exports");
    if (pEnum) {
        int count = 0;
        HRESULT hr = pEnum(ds_enum_cb, &count);
        CHECK(SUCCEEDED(hr) && count >= 1, "DirectSoundEnumerateW hr=0x%08lx count=%d", (unsigned long)hr, count);
    }
    if (pDsc8) {
        for (int i = 0; i < 2; i++) {
            IUnknown *ds = NULL;
            HRESULT hr = pDsc8(NULL, (void **)&ds, NULL);
            CHECK(SUCCEEDED(hr) && ds != NULL, "DirectSoundCreate8 iter=%d hr=0x%08lx", i, (unsigned long)hr);
            if (ds) ds->lpVtbl->Release(ds);
        }
    }
}

/* ---- 15. src/qmgr.cpp: BackgroundCopyManager CreateJob/Cancel ---- */
static void test_qmgr(void)
{
    static const GUID CLSID_BCM = { 0x4991d34b, 0x80a1, 0x4291, { 0x83, 0xb6, 0x33, 0x28, 0x36, 0x6b, 0x90, 0x97 } };
    static const GUID IID_IBCM  = { 0x5ce34c0d, 0x0dc9, 0x4c1f, { 0x89, 0x7c, 0xda, 0xa1, 0xb7, 0x8c, 0xee, 0x7c } };
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *CreateJob)(void *, LPCWSTR, DWORD, GUID *, void **);
    } ibcm_vtbl_t;
    typedef struct { ibcm_vtbl_t *v; } ibcm_t;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *pad[5];
        HRESULT (WINAPI *Cancel)(void *);
    } job_vtbl_t;
    typedef struct { job_vtbl_t *v; } job_t;

    ibcm_t *bcm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BCM, NULL, CLSCTX_ALL, &IID_IBCM, (void **)&bcm);
    CHECK(SUCCEEDED(hr) && bcm != NULL, "CoCreateInstance BackgroundCopyManager hr=0x%08lx", (unsigned long)hr);
    if (bcm) {
        GUID jid = {0};
        job_t *job = NULL;
        hr = bcm->v->CreateJob(bcm, L"sib_cxa_direct12_job", 0 /* BG_JOB_TYPE_DOWNLOAD */, &jid, (void **)&job);
        CHECK(SUCCEEDED(hr) && job != NULL, "CreateJob hr=0x%08lx", (unsigned long)hr);
        if (job) {
            CHECK(SUCCEEDED(job->v->Cancel(job)), "Cancel job");
            job->v->Release(job);
        }
        bcm->v->Release(bcm);
    }
}

/* ---- 16. Concurrent multithreaded slot stress ---- */
static DWORD WINAPI worker_thread(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 16; i++) {
        char buf[128];
        DWORD sz = sizeof(buf);
        if (!GetComputerNameExA(ComputerNameDnsHostname, buf, &sz)) return 1;
        WCHAR vol[MAX_PATH];
        if (!GetVolumePathNameW(L"C:\\Windows", vol, MAX_PATH)) return 2;
    }
    return 0;
}

static void test_mt_stress(void)
{
    HANDLE ts[4];
    for (int i = 0; i < 4; i++) {
        ts[i] = CreateThread(NULL, 0, worker_thread, NULL, 0, NULL);
        CHECK(ts[i] != NULL, "CreateThread %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (!ts[i]) continue;
        CHECK(WaitForSingleObject(ts[i], 10000) == WAIT_OBJECT_0, "wait thread %d", i);
        DWORD ec = 99;
        GetExitCodeThread(ts[i], &ec);
        CHECK(ec == 0, "thread %d ec=%lu", i, (unsigned long)ec);
        CloseHandle(ts[i]);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_rtl();
    test_rpcrt4();
    test_file();
    test_fltlib();
    test_dwm_and_gdi_blit();
    test_cfb();
    test_crt_locale();
    test_crypt32_and_chain();
    test_cursoricon();
    test_controls_combo_dialog();
    test_d3d10();
    test_gdiplus();
    test_misc_dlls();
    test_audio_dsound();
    test_qmgr();
    test_mt_stress();

    CoUninitialize();
    if (g_fails) {
        printf("TEST_SIB_CXA_API_DIRECT12_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT12_1440 OK\n");
    return 0;
}

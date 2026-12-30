/* Regression test for Bug Hunt 54 P0 Wave 1 (w-h54-p0-av1-abi1):
 * - H54-AV-01:  Raw COM vtable deref & post-probe TOCTOU elimination (oledlg, iertutil,
 *               ndr_call ObjectStublessClient, mf_d3d, d2d1_internal, mshtml_location)
 * - H54-ABI-01: Non-LAA i386 host-heap (>= 2 GiB) I/O through FileBacking (ole32_storage)
 *               and cli::write_to (cmd.exe stdout pipe)
 * - H54-AV-02:  Snapshot-once + tt_probe_peek_copy/tt_probe_poke_copy (dwrite ComputeGlyphOrigins,
 *               imagehlp MapAndLoad/UnMapAndLoad/GetImageUnusedHeaderBytes, listview WM_NOTIFY HDN_ITEMCHANGED)
 * - H54-AV-05 & H54-UNI-02: Post-writeback *out re-read removal & BSTR bounds (scrrun DoOpenPipeStream /
 *               PipeTextStreamObj Read/ReadLine/ReadAll, comdlg IFileOpenDialog / IFileDialogCustomize)
 */
#define _WIN32_WINNT 0x0600
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commctrl.h>
#include <dwrite_3.h>
#include <math.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ---- 1. H54-AV-01: bogus / unmapped / non-callable COM vtable safety ---- */
typedef struct { void **lpVtbl; } FakeComObj;

static void test_h54_av01_com_vtables(void *unmapped, void *nonexec_rw)
{
    void **bad_vtbl = (void **)nonexec_rw;
    for (int i = 0; i < 32; i++) bad_vtbl[i] = (char *)nonexec_rw + 256;

    FakeComObj obj_unmapped_vt = { (void **)unmapped };
    FakeComObj obj_nonexec_vt  = { bad_vtbl };

    /* oledlg: OleUIAddVerbMenuW & OleUIUpdateLinksW */
    HMODULE holedlg = LoadLibraryA("oledlg.dll");
    CHECK(holedlg != NULL, "LoadLibrary oledlg.dll");
    if (holedlg) {
        typedef BOOL (WINAPI *pAddVerbW)(void *, LPCWSTR, HMENU, UINT, UINT, UINT, BOOL, UINT, HMENU *);
        typedef BOOL (WINAPI *pUpdLinksW)(void *, HWND, LPWSTR, int);
        pAddVerbW fn_add = (pAddVerbW)GetProcAddress(holedlg, "OleUIAddVerbMenuW");
        pUpdLinksW fn_upd = (pUpdLinksW)GetProcAddress(holedlg, "OleUIUpdateLinksW");
        CHECK(fn_add != NULL && fn_upd != NULL, "oledlg exports");
        if (fn_add && fn_upd) {
            HMENU hm = CreatePopupMenu();
            CHECK(hm != NULL, "CreatePopupMenu");
            if (hm) {
                AppendMenuW(hm, MF_STRING, 1, L"placeholder");
                BOOL r1 = fn_add(&obj_unmapped_vt, L"Item", hm, 0, 100, 200, FALSE, 0, NULL);
                CHECK(!r1, "OleUIAddVerbMenuW unmapped vtable returned %d", (int)r1);
                BOOL r2 = fn_add(&obj_nonexec_vt, L"Item", hm, 0, 100, 200, FALSE, 0, NULL);
                CHECK(!r2, "OleUIAddVerbMenuW non-exec vtable returned %d", (int)r2);
                DestroyMenu(hm);
            }
            CHECK(!fn_upd(&obj_unmapped_vt, NULL, NULL, 1), "OleUIUpdateLinksW unmapped vtable");
            CHECK(!fn_upd(&obj_nonexec_vt, NULL, NULL, 1), "OleUIUpdateLinksW non-exec vtable");
        }
    }

    /* iertutil: PrivateCoInternetCanonicalizeIUri & IUriBuilderInternalCreateDomain */
    HMODULE hiert = LoadLibraryA("iertutil.dll");
    CHECK(hiert != NULL, "LoadLibrary iertutil.dll");
    if (hiert) {
        typedef HRESULT (WINAPI *pCanon)(void *, DWORD, void **);
        typedef HRESULT (WINAPI *pDom)(void *, DWORD, WCHAR **);
        pCanon fn_canon = (pCanon)GetProcAddress(hiert, "PrivateCoInternetCanonicalizeIUri");
        pDom fn_dom = (pDom)GetProcAddress(hiert, "IUriBuilderInternalCreateDomain");
        if (fn_canon) {
            void *out = (void *)0x1;
            HRESULT hr1 = fn_canon(&obj_unmapped_vt, 0, &out);
            CHECK(hr1 == E_INVALIDARG && out == NULL, "CanonicalizeIUri unmapped vt hr=0x%lx", (unsigned long)hr1);
            out = (void *)0x1;
            HRESULT hr2 = fn_canon(&obj_nonexec_vt, 0, &out);
            CHECK(hr2 == E_INVALIDARG && out == NULL, "CanonicalizeIUri non-exec vt hr=0x%lx", (unsigned long)hr2);
        }
        if (fn_dom) {
            WCHAR *dom = (WCHAR *)0x1;
            HRESULT hr1 = fn_dom(&obj_unmapped_vt, 0, &dom);
            CHECK(hr1 == E_INVALIDARG && dom == NULL, "IUriBuilderInternalCreateDomain unmapped vt hr=0x%lx", (unsigned long)hr1);
            dom = (WCHAR *)0x1;
            HRESULT hr2 = fn_dom(&obj_nonexec_vt, 0, &dom);
            CHECK(hr2 == E_INVALIDARG && dom == NULL, "IUriBuilderInternalCreateDomain non-exec vt hr=0x%lx", (unsigned long)hr2);
        }
    }

    /* ndr_call proxy_call: ObjectStublessClient3 with bogus this / vtable / vtbl[-2] */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *pOsc3)(void *self);
        pOsc3 osc3 = (pOsc3)GetProcAddress(hcb, "ObjectStublessClient3");
        CHECK(osc3 != NULL, "combase!ObjectStublessClient3");
        if (osc3) {
            HRESULT hr1 = osc3(unmapped);
            CHECK(hr1 == E_NOTIMPL, "ObjectStublessClient3(unmapped self) hr=0x%lx", (unsigned long)hr1);
            HRESULT hr2 = osc3(&obj_unmapped_vt);
            CHECK(hr2 == E_NOTIMPL, "ObjectStublessClient3(unmapped vtbl) hr=0x%lx", (unsigned long)hr2);
            /* vtbl placed at start of committed page whose preceding page is unmapped (or vtbl[-2] = unmapped) */
            void *fake_hdr[4] = { unmapped, NULL, NULL, NULL };
            FakeComObj obj_bad_info = { &fake_hdr[2] };
            HRESULT hr3 = osc3(&obj_bad_info);
            CHECK(hr3 == E_NOTIMPL, "ObjectStublessClient3(unmapped info) hr=0x%lx", (unsigned long)hr3);
        }
    }

    /* mf_d3d.h: MFCreateDXGIDeviceManager -> ResetDevice with bogus ID3D11Device vtable */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *pCreateMgr)(UINT *, IUnknown **);
        pCreateMgr fn_mgr = (pCreateMgr)GetProcAddress(hmf, "MFCreateDXGIDeviceManager");
        if (fn_mgr) {
            UINT tok = 0;
            IUnknown *mgr = NULL;
            HRESULT hr = fn_mgr(&tok, &mgr);
            CHECK(SUCCEEDED(hr) && mgr != NULL, "MFCreateDXGIDeviceManager hr=0x%lx", (unsigned long)hr);
            if (mgr) {
                /* IMFDXGIDeviceManager::ResetDevice is slot 7 */
                typedef HRESULT (WINAPI *pReset)(IUnknown *, IUnknown *, UINT);
                pReset fn_reset = (pReset)(*(void ***)mgr)[7];
                HRESULT rhr = fn_reset(mgr, (IUnknown *)&obj_unmapped_vt, tok);
                (void)rhr; /* must not crash on unmapped device vtable */
                CHECK(1, "IMFDXGIDeviceManager::ResetDevice unmapped vtable survived");
                IUnknown_Release(mgr);
            }
        }
    }
}

/* ---- 2. H54-ABI-01: ole32 StgCreateDocfile/StgOpenStorage + cmd.exe redirected output ---- */
static void test_h54_abi01_ole32_and_cli(void)
{
    WCHAR tdir[MAX_PATH], stg_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    wsprintfW(stg_path, L"%sh54_stg_%lu.stg", tdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(stg_path);

    const DWORD PAYLOAD_SZ = 12288;
    BYTE *src = (BYTE *)HeapAlloc(GetProcessHeap(), 0, PAYLOAD_SZ);
    BYTE *dst = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, PAYLOAD_SZ);
    CHECK(src != NULL && dst != NULL, "HeapAlloc compound payload");
    if (src && dst) {
        for (DWORD i = 0; i < PAYLOAD_SZ; i++) src[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

        IStorage *stg = NULL;
        HRESULT hr = StgCreateDocfile(stg_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%lx", (unsigned long)hr);
        if (stg) {
            IStream *stm = NULL;
            hr = IStorage_CreateStream(stg, L"BigData", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
            CHECK(hr == S_OK && stm != NULL, "IStorage::CreateStream hr=0x%lx", (unsigned long)hr);
            if (stm) {
                ULONG wr = 0;
                hr = IStream_Write(stm, src, PAYLOAD_SZ, &wr);
                CHECK(hr == S_OK && wr == PAYLOAD_SZ, "IStream::Write hr=0x%lx wr=%lu", (unsigned long)hr, (unsigned long)wr);
                IStream_Release(stm);
            }
            hr = IStorage_Commit(stg, STGC_DEFAULT);
            CHECK(hr == S_OK, "IStorage::Commit hr=0x%lx", (unsigned long)hr);
            IStorage_Release(stg);
        }

        stg = NULL;
        hr = StgOpenStorage(stg_path, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
        CHECK(hr == S_OK && stg != NULL, "StgOpenStorage hr=0x%lx", (unsigned long)hr);
        if (stg) {
            IStream *stm = NULL;
            hr = IStorage_OpenStream(stg, L"BigData", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm);
            CHECK(hr == S_OK && stm != NULL, "IStorage::OpenStream hr=0x%lx", (unsigned long)hr);
            if (stm) {
                ULONG rd = 0;
                hr = IStream_Read(stm, dst, PAYLOAD_SZ, &rd);
                CHECK(hr == S_OK && rd == PAYLOAD_SZ && memcmp(src, dst, PAYLOAD_SZ) == 0,
                      "StgOpenStorage round-trip hr=0x%lx rd=%lu", (unsigned long)hr, (unsigned long)rd);
                IStream_Release(stm);
            }
            IStorage_Release(stg);
        }
    }
    if (src) HeapFree(GetProcessHeap(), 0, src);
    if (dst) HeapFree(GetProcessHeap(), 0, dst);
    DeleteFileW(stg_path);

    /* cli::write_to via cmd.exe stdout pipe */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE hRd = NULL, hWr = NULL;
    CHECK(CreatePipe(&hRd, &hWr, &sa, 0), "CreatePipe for cmd.exe");
    if (hRd && hWr) {
        SetHandleInformation(hRd, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = hWr;
        si.hStdError = hWr;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        WCHAR cmd[] = L"cmd.exe /c echo H54-ABI-01-CLI-OK";
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
        CloseHandle(hWr);
        CHECK(ok, "CreateProcessW cmd.exe gle=%lu", GetLastError());
        if (ok) {
            char buf[256] = { 0 };
            DWORD total = 0, got = 0;
            while (total + 1 < sizeof(buf) && ReadFile(hRd, buf + total, sizeof(buf) - 1 - total, &got, NULL) && got)
                total += got;
            WaitForSingleObject(pi.hProcess, 15000);
            DWORD ec = 1;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CHECK(ec == 0 && strstr(buf, "H54-ABI-01-CLI-OK") != NULL,
                  "cmd.exe echo output ec=%lu out='%s'", (unsigned long)ec, buf);
        }
        CloseHandle(hRd);
    }
}

/* ---- 3. H54-AV-02: dwrite ComputeGlyphOrigins, imagehlp LOADED_IMAGE, listview WM_NOTIFY ---- */
typedef struct {
    char *ModuleName;
    HANDLE hFile;
    BYTE *MappedAddress;
    void *FileHeader;
    void *LastRvaSection;
    ULONG NumberOfSections;
    void *Sections;
    ULONG Characteristics;
    BOOLEAN fSystemImage;
    BOOLEAN fDOSImage;
    BOOLEAN fReadOnly;
    UCHAR Version;
    LIST_ENTRY Links;
    ULONG SizeOfImage;
} IMG_LOADED;

static void test_h54_av02_probes(void *unmapped, void *ro_page)
{
    /* dwrite IDWriteFactory4::ComputeGlyphOrigins */
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary dwrite.dll");
    if (hdw) {
        static const GUID kIID_IDWriteFactory  = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        static const GUID kIID_IDWriteFactory4 = { 0x4b0b5bd3, 0x0797, 0x4549, { 0x8a, 0xc5, 0xfe, 0x91, 0x5c, 0xc5, 0x38, 0x56 } };
        typedef HRESULT (WINAPI *pDwCreate)(UINT, REFIID, IUnknown **);
        pDwCreate fn_dw = (pDwCreate)GetProcAddress(hdw, "DWriteCreateFactory");
        if (fn_dw) {
            IUnknown *f0 = NULL;
            HRESULT hr = fn_dw(0 /* SHARED */, &kIID_IDWriteFactory, &f0);
            CHECK(SUCCEEDED(hr) && f0 != NULL, "DWriteCreateFactory hr=0x%lx", (unsigned long)hr);
            if (f0) {
                IDWriteFactory4 *f4 = NULL;
                hr = IUnknown_QueryInterface(f0, &kIID_IDWriteFactory4, (void **)&f4);
                CHECK(SUCCEEDED(hr) && f4 != NULL, "QI IDWriteFactory4 hr=0x%lx", (unsigned long)hr);
                if (f4) {
                    UINT16 gidx[3] = { 1, 2, 3 };
                    FLOAT gadv[3] = { 10.0f, 15.0f, 20.0f };
                    DWRITE_GLYPH_OFFSET goff[3] = { { 1.0f, 2.0f }, { -1.0f, 0.5f }, { 0.0f, -1.0f } };
                    D2D1_POINT_2F org = { 5.0f, 10.0f };
                    D2D1_POINT_2F out[3] = { {0, 0}, {0, 0}, {0, 0} };
                    DWRITE_GLYPH_RUN run = { NULL, 12.0f, 3, gidx, gadv, goff, FALSE, 0 };
                    hr = IDWriteFactory4_ComputeGlyphOrigins(f4, &run, DWRITE_MEASURING_MODE_NATURAL, org, NULL, out);
                    CHECK(hr == S_OK &&
                          fabsf(out[0].x - 6.0f) < 0.01f && fabsf(out[0].y - 8.0f) < 0.01f &&
                          fabsf(out[1].x - 14.0f) < 0.01f && fabsf(out[1].y - 9.5f) < 0.01f &&
                          fabsf(out[2].x - 30.0f) < 0.01f && fabsf(out[2].y - 11.0f) < 0.01f,
                          "ComputeGlyphOrigins valid hr=0x%lx (%.1f,%.1f) (%.1f,%.1f) (%.1f,%.1f)",
                          (unsigned long)hr, out[0].x, out[0].y, out[1].x, out[1].y, out[2].x, out[2].y);

                    DWRITE_GLYPH_RUN bad_adv = run; bad_adv.glyphAdvances = (const FLOAT *)unmapped;
                    CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &bad_adv, DWRITE_MEASURING_MODE_NATURAL, org, NULL, out) == E_INVALIDARG, "ComputeGlyphOrigins unmapped advances");
                    DWRITE_GLYPH_RUN bad_off = run; bad_off.glyphOffsets = (const DWRITE_GLYPH_OFFSET *)unmapped;
                    CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &bad_off, DWRITE_MEASURING_MODE_NATURAL, org, NULL, out) == E_INVALIDARG, "ComputeGlyphOrigins unmapped offsets");
                    DWRITE_GLYPH_RUN bad_idx = run; bad_idx.glyphIndices = (const UINT16 *)unmapped;
                    CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &bad_idx, DWRITE_MEASURING_MODE_NATURAL, org, NULL, out) == E_INVALIDARG, "ComputeGlyphOrigins unmapped indices");
                    CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &run, DWRITE_MEASURING_MODE_NATURAL, org, NULL, (D2D1_POINT_2F *)ro_page) == E_INVALIDARG, "ComputeGlyphOrigins RO origins");
                    IDWriteFactory4_Release(f4);
                }
                IUnknown_Release(f0);
            }
        }
    }

    /* imagehlp: MapAndLoad / GetImageUnusedHeaderBytes / UnMapAndLoad */
    HMODULE himg = LoadLibraryA("imagehlp.dll");
    CHECK(himg != NULL, "LoadLibrary imagehlp.dll");
    if (himg) {
        typedef BOOL (WINAPI *pMap)(const char *, const char *, IMG_LOADED *, BOOL, BOOL);
        typedef BOOL (WINAPI *pUnmap)(IMG_LOADED *);
        typedef DWORD (WINAPI *pUnused)(IMG_LOADED *, DWORD *);
        pMap fn_map = (pMap)GetProcAddress(himg, "MapAndLoad");
        pUnmap fn_unmap = (pUnmap)GetProcAddress(himg, "UnMapAndLoad");
        pUnused fn_unused = (pUnused)GetProcAddress(himg, "GetImageUnusedHeaderBytes");
        CHECK(fn_map && fn_unmap && fn_unused, "imagehlp exports");
        if (fn_map && fn_unmap && fn_unused) {
            char exe[MAX_PATH] = { 0 };
            GetModuleFileNameA(NULL, exe, MAX_PATH);
            IMG_LOADED li;
            memset(&li, 0, sizeof(li));
            BOOL ok = fn_map(exe, NULL, &li, FALSE, TRUE);
            CHECK(ok && li.MappedAddress != NULL, "MapAndLoad self ok=%d gle=%lu", (int)ok, GetLastError());
            if (ok) {
                DWORD unused = 0xDEADu;
                DWORD first_free = fn_unused(&li, &unused);
                CHECK(first_free > 0, "GetImageUnusedHeaderBytes first_free=%lu unused=%lu",
                      (unsigned long)first_free, (unsigned long)unused);
                CHECK(fn_unmap(&li), "UnMapAndLoad self");
            }
            /* Bad MappedAddress pointing to unmapped page must not crash */
            IMG_LOADED bad;
            memset(&bad, 0, sizeof(bad));
            bad.MappedAddress = (BYTE *)unmapped;
            bad.SizeOfImage = 4096;
            bad.fReadOnly = FALSE;
            DWORD unused = 123;
            CHECK(fn_unused(&bad, &unused) == 0 && unused == 0, "GetImageUnusedHeaderBytes unmapped MappedAddress");
            CHECK(fn_unmap(&bad), "UnMapAndLoad unmapped MappedAddress survived");
        }
    }

    /* listview WM_NOTIFY HDN_ITEMCHANGEDW with unmapped pitem and valid pitem */
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    HWND lv = CreateWindowExW(0, L"SysListView32", L"", WS_POPUP | LVS_REPORT,
                              0, 0, 300, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(lv != NULL, "CreateWindowExW SysListView32");
    if (lv) {
        LVCOLUMNW col;
        memset(&col, 0, sizeof(col));
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.cx = 80;
        col.pszText = (LPWSTR)L"Col0";
        int idx = (int)SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
        CHECK(idx == 0, "LVM_INSERTCOLUMNW idx=%d", idx);
        HWND hdr = (HWND)SendMessageW(lv, LVM_GETHEADER, 0, 0);
        CHECK(hdr != NULL, "LVM_GETHEADER");
        if (hdr) {
            NMHEADERW nh;
            memset(&nh, 0, sizeof(nh));
            nh.hdr.hwndFrom = hdr;
            nh.hdr.code = (UINT)-321; /* HDN_ITEMCHANGEDW */
            nh.iItem = 0;
            nh.pitem = (HDITEMW *)unmapped;
            SendMessageW(lv, WM_NOTIFY, 0, (LPARAM)&nh);
            int w0 = (int)SendMessageW(lv, LVM_GETCOLUMNWIDTH, 0, 0);
            CHECK(w0 == 80, "ListView HDN_ITEMCHANGEDW unmapped pitem left width=%d", w0);

            HDITEMW hdi;
            memset(&hdi, 0, sizeof(hdi));
            hdi.mask = HDI_WIDTH;
            hdi.cxy = 123;
            nh.pitem = &hdi;
            SendMessageW(lv, WM_NOTIFY, 0, (LPARAM)&nh);
            int w1 = (int)SendMessageW(lv, LVM_GETCOLUMNWIDTH, 0, 0);
            CHECK(w1 == 123, "ListView HDN_ITEMCHANGEDW valid pitem updated width=%d", w1);
        }
        DestroyWindow(lv);
    }
}

/* ---- 4. H54-AV-05 & H54-UNI-02: PipeTextStreamObj + comdlg IFileOpenDialog *out safety ---- */
static void test_h54_av05_uni02_outputs(void *ro_page)
{
    /* scrrun!DoOpenPipeStream & PipeTextStreamObj Read/ReadLine/ReadAll */
    HMODULE hscr = LoadLibraryA("scrrun.dll");
    CHECK(hscr != NULL, "LoadLibrary scrrun.dll");
    if (hscr) {
        typedef HRESULT (WINAPI *pOpenPipe)(HANDLE, LONG, IUnknown **);
        pOpenPipe fn_open = (pOpenPipe)GetProcAddress(hscr, "DoOpenPipeStream");
        CHECK(fn_open != NULL, "scrrun!DoOpenPipeStream");
        if (fn_open) {
            HANDLE hrp = NULL, hwp = NULL;
            CHECK(CreatePipe(&hrp, &hwp, NULL, 0), "CreatePipe for scrrun");
            if (hrp && hwp) {
                const char *data = "Hello\r\nWorld";
                DWORD wr = 0;
                WriteFile(hwp, data, (DWORD)strlen(data), &wr, NULL);
                CloseHandle(hwp);

                /* RO out pointer must fail cleanly with E_POINTER */
                CHECK(fn_open(hrp, 1, (IUnknown **)ro_page) == E_POINTER, "DoOpenPipeStream RO *ret");

                IUnknown *ts = NULL;
                HRESULT hr = fn_open(hrp, 1 /* ForReading */, &ts);
                CHECK(hr == S_OK && ts != NULL, "DoOpenPipeStream hr=0x%lx", (unsigned long)hr);
                if (ts) {
                    /* ITextStream vtable: IUnknown 0..2, IDispatch 3..6, Line 7, Column 8,
                     * AtEndOfStream 9, AtEndOfLine 10, Read 11, ReadLine 12, ReadAll 13 */
                    typedef HRESULT (WINAPI *pRead)(IUnknown *, LONG, BSTR *);
                    typedef HRESULT (WINAPI *pReadLine)(IUnknown *, BSTR *);
                    typedef HRESULT (WINAPI *pReadAll)(IUnknown *, BSTR *);
                    void **vt = *(void ***)ts;
                    pRead fn_read = (pRead)vt[11];
                    pReadLine fn_rl = (pReadLine)vt[12];
                    pReadAll fn_ra = (pReadAll)vt[13];

                    CHECK(fn_read(ts, 0, (BSTR *)ro_page) == E_POINTER, "ITextStream::Read(0, RO)");
                    BSTR b0 = NULL;
                    hr = fn_read(ts, 0, &b0);
                    CHECK(hr == S_OK && b0 != NULL && SysStringLen(b0) == 0, "ITextStream::Read(0) hr=0x%lx", (unsigned long)hr);
                    if (b0) SysFreeString(b0);

                    BSTR b1 = NULL;
                    hr = fn_rl(ts, &b1);
                    CHECK(hr == S_OK && b1 != NULL && wcscmp(b1, L"Hello") == 0,
                          "ITextStream::ReadLine hr=0x%lx", (unsigned long)hr);
                    if (b1) SysFreeString(b1);

                    BSTR b2 = NULL;
                    hr = fn_ra(ts, &b2);
                    CHECK(hr == S_OK && b2 != NULL && wcscmp(b2, L"World") == 0,
                          "ITextStream::ReadAll hr=0x%lx", (unsigned long)hr);
                    if (b2) SysFreeString(b2);

                    IUnknown_Release(ts);
                }
                CloseHandle(hrp);
            }
        }
    }

    /* comdlg IFileOpenDialog::GetFileName / GetResults & IFileDialogCustomize::GetEditBoxText */
    static const GUID kCLSID_FileOpenDialog = { 0xdc1c5a9c, 0xe88a, 0x4dde, { 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7 } };
    static const GUID kIID_IFileOpenDialog  = { 0xd57c7288, 0xd4ad, 0x4768, { 0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60 } };
    static const GUID kIID_IFileDialogCust  = { 0xe6fdd21a, 0x163f, 0x4975, { 0x9c, 0x8c, 0xa6, 0x9f, 0x1b, 0xa3, 0x70, 0x34 } };
    IUnknown *fod = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileOpenDialog, (void **)&fod);
    CHECK(SUCCEEDED(hr) && fod != NULL, "CoCreateInstance FileOpenDialog hr=0x%lx", (unsigned long)hr);
    if (fod) {
        void **vt = *(void ***)fod;
        /* IFileDialog: SetFileName=15, GetFileName=16; IFileOpenDialog: GetResults=27 */
        typedef HRESULT (WINAPI *pSetName)(IUnknown *, LPCWSTR);
        typedef HRESULT (WINAPI *pGetName)(IUnknown *, LPWSTR *);
        typedef HRESULT (WINAPI *pGetRes)(IUnknown *, void **);
        hr = ((pSetName)vt[15])(fod, L"h54_test.dat");
        CHECK(hr == S_OK, "IFileDialog::SetFileName hr=0x%lx", (unsigned long)hr);
        LPWSTR got = NULL;
        hr = ((pGetName)vt[16])(fod, &got);
        CHECK(hr == S_OK && got != NULL && wcscmp(got, L"h54_test.dat") == 0,
              "IFileDialog::GetFileName hr=0x%lx", (unsigned long)hr);
        if (got) CoTaskMemFree(got);
        CHECK(((pGetName)vt[16])(fod, (LPWSTR *)ro_page) == E_INVALIDARG, "IFileDialog::GetFileName(RO)");
        CHECK(((pGetRes)vt[27])(fod, (void **)ro_page) == E_INVALIDARG, "IFileOpenDialog::GetResults(RO)");

        IUnknown *cust = NULL;
        hr = IUnknown_QueryInterface(fod, &kIID_IFileDialogCust, (void **)&cust);
        CHECK(SUCCEEDED(hr) && cust != NULL, "QI IFileDialogCustomize hr=0x%lx", (unsigned long)hr);
        if (cust) {
            void **cvt = *(void ***)cust;
            /* AddEditBox=9, GetEditBoxText=15 */
            typedef HRESULT (WINAPI *pAddEdit)(IUnknown *, DWORD, LPCWSTR);
            typedef HRESULT (WINAPI *pGetEdit)(IUnknown *, DWORD, LPWSTR *);
            hr = ((pAddEdit)cvt[9])(cust, 42, L"box_text");
            CHECK(hr == S_OK, "AddEditBox hr=0x%lx", (unsigned long)hr);
            LPWSTR txt = NULL;
            hr = ((pGetEdit)cvt[15])(cust, 42, &txt);
            CHECK(hr == S_OK && txt != NULL && wcscmp(txt, L"box_text") == 0,
                  "GetEditBoxText hr=0x%lx", (unsigned long)hr);
            if (txt) CoTaskMemFree(txt);
            CHECK(((pGetEdit)cvt[15])(cust, 42, (LPWSTR *)ro_page) == E_POINTER, "GetEditBoxText(RO)");
            IUnknown_Release(cust);
        }
        IUnknown_Release(fod);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    void *unmapped = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    void *nonexec_rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(unmapped && nonexec_rw && ro_page, "VirtualAlloc test pages");
    if (ro_page) {
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    }

    if (unmapped && nonexec_rw && ro_page) {
        test_h54_av01_com_vtables(unmapped, nonexec_rw);
        test_h54_abi01_ole32_and_cli();
        test_h54_av02_probes(unmapped, ro_page);
        test_h54_av05_uni02_outputs(ro_page);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (nonexec_rw) VirtualFree(nonexec_rw, 0, MEM_RELEASE);
    if (unmapped) VirtualFree(unmapped, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H54_P0_AV1_ABI1_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H54_P0_AV1_ABI1_1440 OK (%d checks)\n", g_checks);
    return 0;
}

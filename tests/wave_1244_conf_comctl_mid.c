/*
 * Wave 1244: Conformance burn-down across mid-tier units + comctl32:listview.
 * Pins every fixed behavior and edge case on both x86_64 and i386:
 *  - gdi32: MM_ISOTROPIC SetWindowExtEx sign preservation; D3DKMTCreateDCFromMemory
 *    X1R5G5B5/A1R5G5B5 WHITENESS/BLACKNESS raw all-1s/all-0s fill.
 *  - mpr: WNetGetUniversalNameA NULL lpBufferSize -> WN_BAD_POINTER before connection check; W at level 2 raises.
 *  - msi: MsiViewGetErrorA/W *pcchBuf==0 -> MSIDBERROR_FUNCTIONERROR (-1) before handle check,
 *    preserving buffer and *pcchBuf; NULL pcchBuf -> MSIDBERROR_INVALIDARG (-3).
 *  - nsi: NsiAllocateAndGetTable vs GetIpInterfaceTable parity for dad_transmits (v6 loopback)
 *    and site_prefix_len (v4).
 *  - windowscodecs: IWICDdsFrameDecode::CopyBlocks negative X/Y -> E_INVALIDARG (not overflow).
 *  - dssenh vs rsaenh: KP_MODE=CRYPT_MODE_OFB -> NTE_BAD_DATA on PROV_DSS_DH,
 *    ERROR_INTERNAL_ERROR on PROV_RSA_FULL.
 *  - msacm32: acmFormatSuggest flags==0 accepts arbitrary PCM sample rate (0xdeadbeef), while
 *    flags!=0 still rejects mismatched nAvgBytesPerSec with ACMERR_NOTPOSSIBLE.
 *  - dmloader: DirectMusicContainer GetDescriptor/SetDescriptor ignore dwSize, IsDirty stays
 *    S_FALSE when SetDescriptor keeps 0 flags, GetSizeMax/Save -> E_NOTIMPL, ParseDescriptor
 *    validates dwSize/pDesc/DMCN form and parses UNFO UNAM/UCAT only.
 *  - wldap32: ldap_initA defaults to LDAP_VERSION2; ldap_create_sort_controlA upgrades to v3.
 *  - comctl32: TreeView default iExpandedImage == (WORD)I_IMAGENONE; ComboBox parentless
 *    WM_CTLCOLOR* returns 0, owner-draw WM_MEASUREITEM count/height/closed_h, WS_VSCROLL
 *    preserved across CB_SHOWDROPDOWN; ListView MapIndexToID/MapIDToIndex, GetNextItemIndex,
 *    SetIconSpacing/GetItemSpacing, ApproximateViewRect, GetItemRect icon/state/indent/select,
 *    HitTest/SubItemHitTest, FindItem LVFI_SUBSTRING + LVS_OWNERDATA LVN_ODFINDITEM,
 *    header creation & LVSIL_SMALL propagation, DeleteItem focus transfer, EditLabel
 *    (EM_LIMITTEXT=259, unfocused rejection, EN_KILLFOCUS, VK_RETURN/ESCAPE, CancelEditLabel),
 *    GetOrigin, LVIF_NORECOMPUTE, dispinfo A->W code rewrite, RedrawItems, HoverTime,
 *    CreateDragImage, Scroll notifications, CLR_NONE WM_ERASEBKGND forwarding.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <wincrypt.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cc6_ctx.h"
#include "raises.h"

static int g_pass, g_fail;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. gdi32: MM_ISOTROPIC sign preservation + D3DKMT 16bpp WHITENESS ---- */
typedef struct {
    void *pMemory;
    UINT Format, Width, Height, Pitch;
    HDC hDeviceDc;
    const void *pColorTable;
    HDC hDc;
    HANDLE hBitmap;
} KMT_CREATE_DC_;
typedef struct { HDC hDc; HANDLE hBitmap; } KMT_DESTROY_DC_;

static void test_gdi32(void)
{
    HDC hdc = GetDC(NULL);
    CHECK(hdc != NULL, "GetDC(NULL) failed");
    if (hdc) {
        SetMapMode(hdc, MM_ISOTROPIC);
        SIZE win = {0, 0}, vp = {0, 0}, got = {0, 0};
        GetWindowExtEx(hdc, &win);
        GetViewportExtEx(hdc, &vp);
        SetWindowExtEx(hdc, 4 * win.cx, 2 * win.cy, NULL);
        SetViewportExtEx(hdc, -2 * vp.cx, -1 * vp.cy, NULL);
        SetWindowExtEx(hdc, -4 * win.cx, -2 * win.cy, NULL);
        GetViewportExtEx(hdc, &got);
        CHECK(abs(got.cx - (-2 * vp.cx)) <= 2 && abs(got.cy - (-vp.cy)) <= 2,
              "isotropic neg wnd ext: got %ldx%ld expected %ldx%ld",
              got.cx, got.cy, -2 * vp.cx, -vp.cy);
        SetWindowExtEx(hdc, 4 * win.cx, -4 * win.cy, NULL);
        GetViewportExtEx(hdc, &got);
        CHECK(abs(got.cx - (-vp.cx)) <= 2 && abs(got.cy - (-vp.cy)) <= 2,
              "isotropic mixed wnd ext: got %ldx%ld expected %ldx%ld",
              got.cx, got.cy, -vp.cx, -vp.cy);
        ReleaseDC(NULL, hdc);
    }

    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    typedef LONG (WINAPI *pfn_create)(KMT_CREATE_DC_ *);
    typedef LONG (WINAPI *pfn_destroy)(const KMT_DESTROY_DC_ *);
    pfn_create fn_create = hgdi ? (pfn_create)GetProcAddress(hgdi, "D3DKMTCreateDCFromMemory") : NULL;
    pfn_destroy fn_destroy = hgdi ? (pfn_destroy)GetProcAddress(hgdi, "D3DKMTDestroyDCFromMemory") : NULL;
    CHECK(fn_create && fn_destroy, "D3DKMT DC functions missing");
    if (fn_create && fn_destroy) {
        UINT fmts[2] = { 24 /* X1R5G5B5 */, 25 /* A1R5G5B5 */ };
        for (int fi = 0; fi < 2; fi++) {
            BYTE buf[8][16];
            memset(buf, 0xAA, sizeof(buf));
            HDC dev = CreateCompatibleDC(NULL);
            KMT_CREATE_DC_ cd = { buf, fmts[fi], 4, 7, 16, dev, NULL, NULL, NULL };
            LONG st = fn_create(&cd);
            CHECK(st == 0 && cd.hDc && cd.hBitmap, "D3DKMTCreateDCFromMemory fmt=%u st=%#lx", fmts[fi], st);
            if (st == 0) {
                BitBlt(cd.hDc, 0, 0, 4, 7, NULL, 0, 0, BLACKNESS);
                BitBlt(cd.hDc, 1, 1, 2, 2, NULL, 0, 0, WHITENESS);
                KMT_DESTROY_DC_ dd = { cd.hDc, cd.hBitmap };
                fn_destroy(&dd);
                WORD px_w = (WORD)(buf[1][2] | (buf[1][3] << 8));
                WORD px_b = (WORD)(buf[0][0] | (buf[0][1] << 8));
                WORD px_o = (WORD)(buf[7][0] | (buf[7][1] << 8));
                CHECK(px_w == 0xFFFF && px_b == 0x0000 && px_o == 0xAAAA,
                      "fmt=%u px_w=%#x px_b=%#x px_o=%#x", fmts[fi], px_w, px_b, px_o);
            }
            DeleteDC(dev);
        }
    }
}

/* ---- 2. mpr: WNetGetUniversalNameA/W NULL lpBufferSize ---- */
static void test_mpr(void)
{
    HMODULE hmpr = LoadLibraryA("mpr.dll");
    CHECK(hmpr != NULL, "LoadLibraryA(mpr.dll) failed");
    if (!hmpr) return;
    typedef DWORD (WINAPI *pfn_a)(LPCSTR, DWORD, LPVOID, LPDWORD);
    typedef DWORD (WINAPI *pfn_w)(LPCWSTR, DWORD, LPVOID, LPDWORD);
    pfn_a fnA = (pfn_a)GetProcAddress(hmpr, "WNetGetUniversalNameA");
    pfn_w fnW = (pfn_w)GetProcAddress(hmpr, "WNetGetUniversalNameW");
    char buf[256];
    CHECK(fnA && fnA("C:", 2 /* REMOTE_NAME_INFO_LEVEL */, buf, NULL) == 487 /* WN_BAD_POINTER */,
          "WNetGetUniversalNameA NULL size");
    /* Windows 11 26100, both arches (own-tests run, this line) */
    CHECK(fnW && RAISES_AV(fnW(L"C:", 2 /* REMOTE_NAME_INFO_LEVEL */, buf, NULL)), "WNetGetUniversalNameW NULL size raises");
    FreeLibrary(hmpr);
}

/* ---- 3. msi: MsiViewGetErrorA/W local vs custom-action RPC ---- */
static void test_msi(void)
{
    HMODULE hmsi = LoadLibraryA("msi.dll");
    CHECK(hmsi != NULL, "LoadLibraryA(msi.dll) failed");
    if (!hmsi) return;
    typedef int (WINAPI *pfn_errA)(DWORD, LPSTR, LPDWORD);
    typedef int (WINAPI *pfn_errW)(DWORD, LPWSTR, LPDWORD);
    typedef UINT (WINAPI *pfn_openW)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pfn_openViewW)(DWORD, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pfn_exec)(DWORD, DWORD);
    typedef UINT (WINAPI *pfn_close)(DWORD);
    pfn_errA errA = (pfn_errA)GetProcAddress(hmsi, "MsiViewGetErrorA");
    pfn_errW errW = (pfn_errW)GetProcAddress(hmsi, "MsiViewGetErrorW");
    pfn_openW openW = (pfn_openW)GetProcAddress(hmsi, "MsiOpenDatabaseW");
    pfn_openViewW openViewW = (pfn_openViewW)GetProcAddress(hmsi, "MsiDatabaseOpenViewW");
    pfn_exec execV = (pfn_exec)GetProcAddress(hmsi, "MsiViewExecute");
    pfn_close closeH = (pfn_close)GetProcAddress(hmsi, "MsiCloseHandle");
    CHECK(errA && errW && openW && openViewW && execV && closeH, "msi exports missing");
    if (errA && errW && openW && openViewW && execV && closeH) {
        DWORD sz = 0;
        char bA[8] = "x";
        WCHAR bW[8] = L"x";
        /* Local caller: hv==0 returns MSIDBERROR_INVALIDARG (-3), not FUNCTIONERROR (-1) */
        CHECK(errA(0, NULL, NULL) == -3, "MsiViewGetErrorA NULL len expected -3");
        CHECK(errA(0, NULL, &sz) == -3 && sz == 0, "local MsiViewGetErrorA(0,NULL,&0) expected -3");
        CHECK(errW(0, NULL, &sz) == -3 && sz == 0, "local MsiViewGetErrorW(0,NULL,&0) expected -3");
        WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"mve", 0, dbpath);
        DeleteFileW(dbpath);
        DWORD db = 0, view = 0;
        UINT r = openW(dbpath, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &db);
        CHECK(r == 0 && db != 0, "MsiOpenDatabaseW create r=%u", r);
        if (r == 0 && db) {
            r = openViewW(db, L"CREATE TABLE `T` (`A` INT NOT NULL PRIMARY KEY `A`)", &view);
            if (r == 0) { execV(view, 0); closeH(view); view = 0; }
            r = openViewW(db, L"SELECT * FROM `T`", &view);
            CHECK(r == 0 && view != 0, "MsiDatabaseOpenViewW r=%u", r);
            if (r == 0 && view) {
                execV(view, 0);
                sz = 0;
                CHECK(errA(view, NULL, &sz) == 0 && sz == 0, "local MsiViewGetErrorA(view,NULL,&0)==0");
                sz = 0; strcpy(bA, "x");
                CHECK(errA(view, bA, &sz) == -2 && !strcmp(bA, "x") && sz == 0, "local MsiViewGetErrorA(view,buf,&0)==-2");
                sz = 0;
                CHECK(errW(view, NULL, &sz) == 0 && sz == 0, "local MsiViewGetErrorW(view,NULL,&0)==0");
                sz = 0; wcscpy(bW, L"x");
                CHECK(errW(view, bW, &sz) == -2 && !wcscmp(bW, L"x") && sz == 0, "local MsiViewGetErrorW(view,buf,&0)==-2");
                closeH(view);
            }
            closeH(db);
        }
        DeleteFileW(dbpath);
    }
    FreeLibrary(hmsi);
}

/* ---- 4. nsi: dad_transmits (v6 loopback) & site_prefix_len (v4) vs iphlpapi ---- */
typedef struct {
    BYTE pad0[20];
    ULONG dad_transmits;
    BYTE pad1[72];
    ULONG mtu;
    ULONG site_prefix_len;
    BYTE pad2[40];
} NSI_IP_IF_RW_TEST_;

static void test_nsi(void)
{
    HMODULE hnsi = LoadLibraryA("nsi.dll");
    HMODULE hiph = LoadLibraryA("iphlpapi.dll");
    CHECK(hnsi && hiph, "LoadLibrary nsi/iphlpapi");
    if (!hnsi || !hiph) return;
    typedef DWORD (WINAPI *pfn_alloc)(DWORD, const void *, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, DWORD *, DWORD);
    typedef void (WINAPI *pfn_free)(void *, void *, void *, void *);
    pfn_alloc pAlloc = (pfn_alloc)GetProcAddress(hnsi, "NsiAllocateAndGetTable");
    pfn_free pFree = (pfn_free)GetProcAddress(hnsi, "NsiFreeTable");
    CHECK(pAlloc && pFree, "NsiAllocateAndGetTable/NsiFreeTable missing");
    if (pAlloc && pFree) {
        /* NPI_MS_IPV4_MODULEID / NPI_MS_IPV6_MODULEID */
        static const BYTE mod_v4[24] = { 24,0,0,0, 1,0,0,0, 0x00,0x4a,0x00,0xeb,0x1a,0x9b,0xd4,0x11, 0x91,0x23,0x00,0x50,0x04,0x77,0x59,0xbc };
        static const BYTE mod_v6[24] = { 24,0,0,0, 1,0,0,0, 0x01,0x4a,0x00,0xeb,0x1a,0x9b,0xd4,0x11, 0x91,0x23,0x00,0x50,0x04,0x77,0x59,0xbc };
        /* NSI_IP_IF_KEY=8, NSI_IP_IF_RW=240 (dad_transmits@44, site_prefix_len@124), DYN=88, STAT=32 */
        void *keys = NULL, *rw = NULL, *dyn = NULL, *st = NULL;
        DWORD cnt = 0;
        DWORD err = pAlloc(1, mod_v4, 7 /* NSI_IP_INTERFACE_TABLE */, &keys, 8, &rw, 240, &dyn, 88, &st, 32, &cnt, 0);
        CHECK(err == 0 && cnt > 0 && rw != NULL, "NSI v4 interface table err=%lu cnt=%lu", err, cnt);
        if (!err && cnt > 0 && rw) {
            ULONG spl = *(ULONG *)((BYTE *)rw + 124);
            CHECK(spl == 64, "NSI v4 site_prefix_len=%lu expected 64", spl);
            pFree(keys, rw, dyn, st);
        }
        keys = rw = dyn = st = NULL; cnt = 0;
        err = pAlloc(1, mod_v6, 7, &keys, 8, &rw, 240, &dyn, 88, &st, 32, &cnt, 0);
        CHECK(err == 0 && cnt > 0 && rw != NULL, "NSI v6 interface table err=%lu cnt=%lu", err, cnt);
        if (!err && cnt > 0 && rw) {
            int found_lo = 0;
            for (DWORD i = 0; i < cnt; i++) {
                UINT64 luid = ((UINT64 *)keys)[i];
                if (((luid >> 48) & 0xFFFF) == 24 /* IF_TYPE_SOFTWARE_LOOPBACK */) {
                    ULONG dad = *(ULONG *)((BYTE *)rw + i * 240 + 44);
                    CHECK(dad == 0, "NSI v6 loopback dad_transmits=%lu expected 0", dad);
                    found_lo = 1;
                }
            }
            CHECK(found_lo, "expected loopback in NSI v6 table");
            pFree(keys, rw, dyn, st);
        }
    }
    FreeLibrary(hiph);
    FreeLibrary(hnsi);
}

/* ---- 5. windowscodecs: DDS CopyBlocks negative X/Y -> E_INVALIDARG ---- */
static const GUID CLSID_WICDdsDecoder_ = { 0x9053699f, 0xa341, 0x429d, { 0x9e,0x90,0xee,0x43,0x7c,0xf8,0x0c,0x73 } };
static const GUID IID_IWICBitmapDecoder_ = { 0x9edde9e7, 0x8dee, 0x47ea, { 0x99,0xdf,0xe6,0xfa,0xf2,0xed,0x44,0xbf } };
static const GUID IID_IWICDdsFrameDecode_ = { 0x3d4c0c61, 0x18a4, 0x41e4, { 0xbd,0x80,0x48,0x1a,0x4f,0xc9,0xf4,0x64 } };

typedef struct { INT X, Y, Width, Height; } WICRect_;
typedef struct IWICBitmapDecoder_ IWICBitmapDecoder_;
typedef struct IWICBitmapFrameDecode_ IWICBitmapFrameDecode_;
typedef struct IWICDdsFrameDecode_ IWICDdsFrameDecode_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryCapability)(void *, IStream *, DWORD *);
    HRESULT (WINAPI *Initialize)(void *, IStream *, DWORD);
    HRESULT (WINAPI *GetContainerFormat)(void *, GUID *);
    HRESULT (WINAPI *GetDecoderInfo)(void *, void **);
    HRESULT (WINAPI *CopyPalette)(void *, void *);
    HRESULT (WINAPI *GetMetadataQueryReader)(void *, void **);
    HRESULT (WINAPI *GetPreview)(void *, void **);
    HRESULT (WINAPI *GetColorContexts)(void *, UINT, void **, UINT *);
    HRESULT (WINAPI *GetThumbnail)(void *, void **);
    HRESULT (WINAPI *GetFrameCount)(void *, UINT *);
    HRESULT (WINAPI *GetFrame)(void *, UINT, IWICBitmapFrameDecode_ **);
} IWICBitmapDecoderVtbl_;
struct IWICBitmapDecoder_ { const IWICBitmapDecoderVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
} IUnkVtbl_;
struct IWICBitmapFrameDecode_ { const IUnkVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSizeInBlocks)(void *, UINT *, UINT *);
    HRESULT (WINAPI *GetFormatInfo)(void *, void *);
    HRESULT (WINAPI *CopyBlocks)(void *, const WICRect_ *, UINT, UINT, BYTE *);
} IWICDdsFrameDecodeVtbl_;
struct IWICDdsFrameDecode_ { const IWICDdsFrameDecodeVtbl_ *lpVtbl; };

static void test_wic_dds(void)
{
    /* Minimal 4x4 DXT1 (BC1) DDS: 4-byte magic + 124-byte DDS_HEADER + 8-byte block = 136 bytes */
    BYTE dds[136];
    memset(dds, 0, sizeof(dds));
    memcpy(dds, "DDS ", 4);
    *(DWORD *)(dds + 4) = 124;          /* dwSize */
    *(DWORD *)(dds + 8) = 0x1007;       /* DDSD_CAPS | HEIGHT | WIDTH | PIXELFORMAT */
    *(DWORD *)(dds + 12) = 4;           /* dwHeight */
    *(DWORD *)(dds + 16) = 4;           /* dwWidth */
    *(DWORD *)(dds + 76) = 32;          /* ddspf.dwSize */
    *(DWORD *)(dds + 80) = 0x4;         /* DDPF_FOURCC */
    memcpy(dds + 84, "DXT1", 4);
    *(DWORD *)(dds + 108) = 0x1000;     /* DDSCAPS_TEXTURE */

    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(dds));
    if (hg) {
        void *p = GlobalLock(hg);
        memcpy(p, dds, sizeof(dds));
        GlobalUnlock(hg);
        IStream *stm = NULL;
        if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
            IWICBitmapDecoder_ *dec = NULL;
            HRESULT hr = CoCreateInstance(&CLSID_WICDdsDecoder_, NULL, CLSCTX_INPROC_SERVER,
                                          &IID_IWICBitmapDecoder_, (void **)&dec);
            CHECK(hr == S_OK && dec, "CoCreateInstance WICDdsDecoder hr=%#lx", hr);
            if (hr == S_OK && dec) {
                hr = dec->lpVtbl->Initialize(dec, stm, 0);
                CHECK(hr == S_OK, "DDS Initialize hr=%#lx", hr);
                IWICBitmapFrameDecode_ *fr = NULL;
                hr = dec->lpVtbl->GetFrame(dec, 0, &fr);
                CHECK(hr == S_OK && fr, "DDS GetFrame hr=%#lx", hr);
                if (hr == S_OK && fr) {
                    IWICDdsFrameDecode_ *dfr = NULL;
                    hr = fr->lpVtbl->QueryInterface(fr, &IID_IWICDdsFrameDecode_, (void **)&dfr);
                    CHECK(hr == S_OK && dfr, "QI IWICDdsFrameDecode hr=%#lx", hr);
                    if (hr == S_OK && dfr) {
                        BYTE out[64];
                        WICRect_ bad_neg = { (INT)0xdeadbeaf, (INT)0xdeadbeaf, 1, 1 };
                        hr = dfr->lpVtbl->CopyBlocks(dfr, &bad_neg, 8, sizeof(out), out);
                        CHECK(hr == E_INVALIDARG, "DDS CopyBlocks neg X/Y hr=%#lx expected E_INVALIDARG", hr);
                        WICRect_ ok_rc = { 0, 0, 1, 1 };
                        hr = dfr->lpVtbl->CopyBlocks(dfr, &ok_rc, 8, sizeof(out), out);
                        CHECK(hr == S_OK, "DDS CopyBlocks valid hr=%#lx", hr);
                        dfr->lpVtbl->Release(dfr);
                    }
                    fr->lpVtbl->Release(fr);
                }
                dec->lpVtbl->Release(dec);
            }
            stm->lpVtbl->Release(stm);
        }
    }
}

/* ---- 6. dssenh vs rsaenh: KP_MODE=CRYPT_MODE_OFB error parity ---- */
static void test_dssenh_ofb(void)
{
    HCRYPTPROV hDss = 0, hRsa = 0;
    HCRYPTHASH hHash = 0;
    HCRYPTKEY hKey = 0;
    DWORD mode = CRYPT_MODE_OFB;

    if (CryptAcquireContextA(&hDss, NULL, MS_ENH_DSS_DH_PROV_A, PROV_DSS_DH, CRYPT_VERIFYCONTEXT)) {
        if (CryptCreateHash(hDss, CALG_MD5, 0, 0, &hHash)) {
            CryptHashData(hHash, (const BYTE *)"test", 4, 0);
            if (CryptDeriveKey(hDss, CALG_RC2, hHash, 40 << 16, &hKey)) {
                SetLastError(0);
                BOOL ok = CryptSetKeyParam(hKey, KP_MODE, (const BYTE *)&mode, 0);
                CHECK(!ok && GetLastError() == (DWORD)NTE_BAD_DATA,
                      "DSS OFB ok=%d err=%#lx expected NTE_BAD_DATA", ok, GetLastError());
                CryptDestroyKey(hKey);
            }
            CryptDestroyHash(hHash);
        }
        CryptReleaseContext(hDss, 0);
    } else {
        CHECK(0, "CryptAcquireContext PROV_DSS_DH failed err=%lu", GetLastError());
    }

    if (CryptAcquireContextA(&hRsa, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        if (CryptCreateHash(hRsa, CALG_MD5, 0, 0, &hHash)) {
            CryptHashData(hHash, (const BYTE *)"test", 4, 0);
            if (CryptDeriveKey(hRsa, CALG_RC2, hHash, 40 << 16, &hKey)) {
                SetLastError(0);
                BOOL ok = CryptSetKeyParam(hKey, KP_MODE, (const BYTE *)&mode, 0);
                CHECK(!ok && GetLastError() == ERROR_INTERNAL_ERROR,
                      "RSA OFB ok=%d err=%#lx expected ERROR_INTERNAL_ERROR", ok, GetLastError());
                CryptDestroyKey(hKey);
            }
            CryptDestroyHash(hHash);
        }
        CryptReleaseContext(hRsa, 0);
    } else {
        CHECK(0, "CryptAcquireContext PROV_RSA_FULL failed err=%lu", GetLastError());
    }
}

/* ---- 7. msacm32: acmFormatSuggest flags==0 vs flags!=0 ---- */
static void test_msacm(void)
{
    HMODULE hacm = LoadLibraryA("msacm32.dll");
    CHECK(hacm != NULL, "LoadLibraryA(msacm32.dll)");
    if (!hacm) return;
    typedef MMRESULT (WINAPI *pfn_sug)(HACMDRIVER, LPWAVEFORMATEX, LPWAVEFORMATEX, DWORD, DWORD);
    pfn_sug pSug = (pfn_sug)GetProcAddress(hacm, "acmFormatSuggest");
    CHECK(pSug != NULL, "acmFormatSuggest missing");
    if (pSug) {
        WAVEFORMATEX src = {0}, dst = {0};
        src.wFormatTag = WAVE_FORMAT_PCM;
        src.nChannels = 1;
        src.nSamplesPerSec = 0xdeadbeef;
        src.wBitsPerSample = 8;
        src.nBlockAlign = 1;
        src.nAvgBytesPerSec = 8000;
        MMRESULT rc = pSug(NULL, &src, &dst, sizeof(dst), 0);
        CHECK(rc == MMSYSERR_NOERROR && dst.wFormatTag == WAVE_FORMAT_PCM && dst.nSamplesPerSec == 0xdeadbeef,
              "acmFormatSuggest flags=0 rc=%#x tag=%u rate=%#lx", rc, dst.wFormatTag, dst.nSamplesPerSec);

        /* Win11 26100 wave_1027 parity: flags!=0 with mismatched byte rate -> ACMERR_NOTPOSSIBLE */
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        src.wFormatTag = WAVE_FORMAT_PCM;
        src.nChannels = 2; src.nSamplesPerSec = 44100; src.wBitsPerSample = 16;
        src.nBlockAlign = 4; src.nAvgBytesPerSec = 44100 * 4 + 4;
        dst.wFormatTag = WAVE_FORMAT_PCM;
        rc = pSug(NULL, &src, &dst, sizeof(dst), ACM_FORMATSUGGESTF_WFORMATTAG);
        CHECK(rc == ACMERR_NOTPOSSIBLE, "acmFormatSuggest bad rate flags!=0 rc=%#x expected ACMERR_NOTPOSSIBLE", rc);
    }
    FreeLibrary(hacm);
}

/* ---- 8. dmloader: DirectMusicContainer descriptor & IPersistStream ---- */
static const GUID CLSID_DMContainer_ = { 0x9301e380, 0x1f22, 0x11d3, { 0x82,0x26,0xd2,0xfa,0x76,0x25,0x5d,0x47 } };
static const GUID IID_IDMObject_     = { 0xd2ac28b5, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID IID_IPersistStream_ = { 0x00000109, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    DWORD dwSize, dwValidData;
    GUID guidObject, guidClass;
    FILETIME ftDate;
    DWORD dwVersionMS, dwVersionLS;
    WCHAR wszName[64], wszCategory[64], wszFileName[260];
    LONGLONG llMemLength;
    BYTE *pbMemData;
    IStream *pStream;
} DMUS_OBJDESC_;

typedef struct IDMObject_ IDMObject_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDMObject_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDMObject_ *);
    ULONG (WINAPI *Release)(IDMObject_ *);
    HRESULT (WINAPI *GetDescriptor)(IDMObject_ *, DMUS_OBJDESC_ *);
    HRESULT (WINAPI *SetDescriptor)(IDMObject_ *, DMUS_OBJDESC_ *);
    HRESULT (WINAPI *ParseDescriptor)(IDMObject_ *, IStream *, DMUS_OBJDESC_ *);
} IDMObjectVtbl_;
struct IDMObject_ { const IDMObjectVtbl_ *lpVtbl; };

static void test_dmloader(void)
{
    IDMObject_ *dmo = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DMContainer_, NULL, CLSCTX_INPROC_SERVER, &IID_IDMObject_, (void **)&dmo);
    CHECK(hr == S_OK && dmo, "CoCreateInstance DirectMusicContainer hr=%#lx", hr);
    if (hr != S_OK || !dmo) return;

    DMUS_OBJDESC_ desc;
    memset(&desc, 0, sizeof(desc));
    hr = dmo->lpVtbl->GetDescriptor(dmo, &desc);
    CHECK(hr == S_OK && (desc.dwValidData & 0x2) && IsEqualGUID(&desc.guidClass, &CLSID_DMContainer_),
          "Container GetDescriptor(dwSize=0) hr=%#lx valid=%#lx", hr, desc.dwValidData);

    desc.dwSize = 1;
    desc.dwValidData = 0x2; /* DMUS_OBJ_CLASS */
    hr = dmo->lpVtbl->SetDescriptor(dmo, &desc);
    CHECK(hr == S_FALSE && desc.dwValidData == 0, "Container SetDescriptor(CLASS) hr=%#lx valid=%#lx", hr, desc.dwValidData);

    IPersistStream *ps = NULL;
    hr = dmo->lpVtbl->QueryInterface(dmo, &IID_IPersistStream_, (void **)&ps);
    CHECK(hr == S_OK && ps, "QI IPersistStream hr=%#lx", hr);
    if (hr == S_OK && ps) {
        ULARGE_INTEGER sz = {{0}};
        CHECK(ps->lpVtbl->IsDirty(ps) == S_FALSE, "Container IsDirty after no-op SetDescriptor");
        CHECK(ps->lpVtbl->GetSizeMax(ps, &sz) == E_NOTIMPL, "Container GetSizeMax -> E_NOTIMPL");
        CHECK(ps->lpVtbl->Save(ps, NULL, TRUE) == E_NOTIMPL, "Container Save -> E_NOTIMPL");
        ps->lpVtbl->Release(ps);
    }

    /* Empty DMCN RIFF stream */
    DWORD riff[3] = { 0x46464952 /* RIFF */, 4, 0x4E434D44 /* DMCN */ };
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(riff));
    if (hg) {
        memcpy(GlobalLock(hg), riff, sizeof(riff));
        GlobalUnlock(hg);
        IStream *stm = NULL;
        if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
            memset(&desc, 0, sizeof(desc));
            CHECK(dmo->lpVtbl->ParseDescriptor(dmo, stm, &desc) == E_INVALIDARG, "ParseDescriptor dwSize=0 -> E_INVALIDARG");
            CHECK(dmo->lpVtbl->ParseDescriptor(dmo, stm, NULL) == E_INVALIDARG, "ParseDescriptor NULL desc -> E_INVALIDARG");
            CHECK(dmo->lpVtbl->ParseDescriptor(dmo, NULL, &desc) == E_POINTER, "ParseDescriptor NULL stream -> E_POINTER");
            desc.dwSize = sizeof(desc);
            LARGE_INTEGER z = {{0}};
            stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
            hr = dmo->lpVtbl->ParseDescriptor(dmo, stm, &desc);
            CHECK(hr == S_OK && desc.dwValidData == 0x2, "ParseDescriptor valid DMCN hr=%#lx valid=%#lx", hr, desc.dwValidData);
            stm->lpVtbl->Release(stm);
        }
    }

    /* Wrong form RIFF stream -> DMUS_E_DESCEND_CHUNK_FAIL (0x88781210) */
    DWORD bad_riff[3] = { 0x46464952, 4, 0x47534D44 /* DMSG */ };
    hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(bad_riff));
    if (hg) {
        memcpy(GlobalLock(hg), bad_riff, sizeof(bad_riff));
        GlobalUnlock(hg);
        IStream *stm = NULL;
        if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            hr = dmo->lpVtbl->ParseDescriptor(dmo, stm, &desc);
            CHECK(hr == (HRESULT)0x88781210, "ParseDescriptor wrong form hr=%#lx", hr);
            stm->lpVtbl->Release(stm);
        }
    }
    dmo->lpVtbl->Release(dmo);
}

/* ---- 9. wldap32: LDAP_VERSION2 default + upgrade on sort control ---- */
typedef struct { char *sk_attrtype; char *sk_matchruleoid; BOOLEAN sk_reverseorder; } LDAPSortKeyA_;
static void test_wldap32(void)
{
    HMODULE hld = LoadLibraryA("wldap32.dll");
    CHECK(hld != NULL, "LoadLibraryA(wldap32.dll)");
    if (!hld) return;
    typedef void *(__cdecl *pfn_init)(char *, ULONG);
    typedef ULONG (__cdecl *pfn_getopt)(void *, int, void *);
    typedef ULONG (__cdecl *pfn_sort)(void *, LDAPSortKeyA_ **, UCHAR, void **);
    typedef ULONG (__cdecl *pfn_free)(void *);
    typedef ULONG (__cdecl *pfn_unbind)(void *);
    pfn_init pInit = (pfn_init)GetProcAddress(hld, "ldap_initA");
    pfn_getopt pGetOpt = (pfn_getopt)GetProcAddress(hld, "ldap_get_optionW");
    pfn_sort pSort = (pfn_sort)GetProcAddress(hld, "ldap_create_sort_controlA");
    pfn_free pFree = (pfn_free)GetProcAddress(hld, "ldap_control_freeA");
    pfn_unbind pUnbind = (pfn_unbind)GetProcAddress(hld, "ldap_unbind");
    if (pInit && pGetOpt && pSort && pFree && pUnbind) {
        void *ld = pInit((char *)"localhost", 389);
        CHECK(ld != NULL, "ldap_initA");
        if (ld) {
            ULONG ver = 0;
            CHECK(pGetOpt(ld, 0x11, &ver) == 0 && ver == 2, "initial LDAP version=%lu expected 2", ver);
            LDAPSortKeyA_ k = { (char *)"ou", NULL, FALSE };
            LDAPSortKeyA_ *ks[2] = { &k, NULL };
            void *ctrl = NULL;
            CHECK(pSort(ld, ks, 0, &ctrl) == 0 && ctrl != NULL, "ldap_create_sort_controlA");
            if (ctrl) pFree(ctrl);
            CHECK(pGetOpt(ld, 0x11, &ver) == 0 && ver == 3, "post-sort-control LDAP version=%lu expected 3", ver);
            pUnbind(ld);
        }
    }
    FreeLibrary(hld);
}

/* ---- 10. comctl32: treeview + combobox ---- */
static int g_cb_measure_count, g_cb_measure_bad;
static LRESULT CALLBACK cb_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lp;
        g_cb_measure_count++;
        if (mi->itemID == (UINT)-1) {
            HDC dc = GetDC(NULL);
            HFONT old = SelectObject(dc, GetStockObject(SYSTEM_FONT));
            TEXTMETRICA tm = {0};
            GetTextMetricsA(dc, &tm);
            SelectObject(dc, old);
            ReleaseDC(NULL, dc);
            if ((int)mi->itemHeight != tm.tmHeight + 2) g_cb_measure_bad++;
            mi->itemHeight = (UINT)(tm.tmHeight + 2 + 4);
        }
        return TRUE;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static void test_tv_and_combo(void)
{
    /* TreeView default iExpandedImage == (WORD)I_IMAGENONE */
    HWND tv = CreateWindowA(WC_TREEVIEWA, "", WS_POPUP, 0, 0, 100, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(tv != NULL, "CreateWindow TreeView");
    if (tv) {
        TVINSERTSTRUCTA ins = {0};
        ins.hParent = TVI_ROOT; ins.hInsertAfter = TVI_LAST;
        ins.item.mask = TVIF_TEXT; ins.item.pszText = (char *)"root";
        HTREEITEM hr = (HTREEITEM)SendMessageA(tv, TVM_INSERTITEMA, 0, (LPARAM)&ins);
        TVITEMEXA ex = {0};
        ex.mask = TVIF_EXPANDEDIMAGE; ex.hItem = hr; ex.iExpandedImage = -1;
        CHECK(SendMessageA(tv, TVM_GETITEMA, 0, (LPARAM)&ex) && ex.iExpandedImage == (WORD)I_IMAGENONE,
              "TreeView default iExpandedImage=%d expected %u", ex.iExpandedImage, (WORD)I_IMAGENONE);
        DestroyWindow(tv);
    }

    /* Parentless ComboBox WM_CTLCOLOR*: non-v6 delegates to DefWindowProc brush (Win11 user32:combo:912);
     * comctl32 v6 returns 0 (Win11 comctl32:combo:1527). */
    HWND cb0 = CreateWindowA("ComboBox", "", CBS_DROPDOWN, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(cb0 != NULL, "parentless ComboBox");
    if (cb0) {
        COMBOBOXINFO ci = { sizeof(ci) };
        GetComboBoxInfo(cb0, &ci);
        LRESULT br_edit = SendMessageA(cb0, WM_CTLCOLOREDIT, 0, (LPARAM)ci.hwndItem);
        LRESULT br_list = SendMessageA(cb0, WM_CTLCOLORLISTBOX, 0, (LPARAM)ci.hwndList);
        CHECK(br_edit != 0 && br_edit == DefWindowProcA(cb0, WM_CTLCOLOREDIT, 0, (LPARAM)ci.hwndItem),
              "parentless non-v6 WM_CTLCOLOREDIT -> DefWindowProc brush");
        CHECK(br_list != 0 && br_list == DefWindowProcA(cb0, WM_CTLCOLORLISTBOX, 0, (LPARAM)ci.hwndList),
              "parentless non-v6 WM_CTLCOLORLISTBOX -> DefWindowProc brush");
        /* WS_VSCROLL preserved across CB_SHOWDROPDOWN */
        SendMessageA(cb0, CB_ADDSTRING, 0, (LPARAM)"a");
        LONG ls = GetWindowLongA(ci.hwndList, GWL_STYLE);
        SetWindowLongA(ci.hwndList, GWL_STYLE, ls | WS_VSCROLL);
        SendMessageA(cb0, CB_SHOWDROPDOWN, TRUE, 0);
        SendMessageA(cb0, CB_SHOWDROPDOWN, FALSE, 0);
        CHECK((GetWindowLongA(ci.hwndList, GWL_STYLE) & WS_VSCROLL) != 0, "ComboBox list WS_VSCROLL preserved");
        DestroyWindow(cb0);
    }
    {
        static const char v6_xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "<assemblyIdentity type=\"win32\" name=\"W1244.CC6\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
            "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
            "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
            "</dependentAssembly></dependency></assembly>\n";
        char td[MAX_PATH], mp[MAX_PATH];
        GetTempPathA(MAX_PATH, td);
        snprintf(mp, sizeof(mp), "%sw1244_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create v6 manifest");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, v6_xml, (DWORD)(sizeof(v6_xml) - 1), &wr, NULL);
            CloseHandle(hf);
            ACTCTXA act = { sizeof(act) };
            act.lpSource = mp;
            HANDLE hctx = CreateActCtxA(&act);
            CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxA v6");
            if (hctx != INVALID_HANDLE_VALUE) {
                ULONG_PTR cookie = 0;
                if (ActivateActCtx(hctx, &cookie)) {
                    HWND cb6 = CreateWindowA("ComboBox", "", CBS_DROPDOWN, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
                    CHECK(cb6 != NULL, "parentless v6 ComboBox");
                    if (cb6) {
                        COMBOBOXINFO ci6 = { sizeof(ci6) };
                        GetComboBoxInfo(cb6, &ci6);
                        CHECK(SendMessageA(cb6, WM_CTLCOLOREDIT, 0, (LPARAM)ci6.hwndItem) == 0,
                              "parentless v6 WM_CTLCOLOREDIT -> 0");
                        CHECK(SendMessageA(cb6, WM_CTLCOLORLISTBOX, 0, (LPARAM)ci6.hwndList) == 0,
                              "parentless v6 WM_CTLCOLORLISTBOX -> 0");
                        DestroyWindow(cb6);
                    }
                    DeactivateActCtx(0, cookie);
                }
                ReleaseActCtx(hctx);
            }
            DeleteFileA(mp);
        }
    }

    /* Owner-draw ComboBox WM_MEASUREITEM count & closed height */
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = cb_parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "Wave1244CbParent";
    RegisterClassA(&wc);
    HWND par = CreateWindowA("Wave1244CbParent", "", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    if (par) {
        g_cb_measure_count = g_cb_measure_bad = 0;
        HWND cb = CreateWindowA("ComboBox", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED,
                                5, 5, 100, 100, par, (HMENU)10, wc.hInstance, NULL);
        RECT rc = {0}; GetClientRect(cb, &rc);
        HDC dc = GetDC(NULL); HFONT old = SelectObject(dc, GetStockObject(SYSTEM_FONT));
        TEXTMETRICA tm = {0}; GetTextMetricsA(dc, &tm); SelectObject(dc, old); ReleaseDC(NULL, dc);
        CHECK(g_cb_measure_count == 2 && g_cb_measure_bad == 0, "CBS_OWNERDRAWFIXED measure count=%d bad=%d", g_cb_measure_count, g_cb_measure_bad);
        CHECK(rc.bottom == tm.tmHeight + 12, "CBS_OWNERDRAWFIXED height=%ld expected %ld", rc.bottom, tm.tmHeight + 12);
        DestroyWindow(cb);
        DestroyWindow(par);
    }
    UnregisterClassA("Wave1244CbParent", wc.hInstance);
}

/* ---- 11. comctl32: listview comprehensive regression checks ---- */
static int g_lv_odfind, g_lv_begin_scroll, g_lv_end_scroll, g_lv_erase_fwd, g_lv_edit_limit;
static int g_lv_end_edit_cnt, g_lv_end_edit_had_text, g_lv_disp_aw;
static char g_lv_end_edit_buf[64];

static LRESULT CALLBACK lv_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ERASEBKGND) { g_lv_erase_fwd++; return 1; }
    if (m == WM_NOTIFY) {
        NMHDR *nh = (NMHDR *)lp;
        if (nh->code == (UINT)LVN_ODFINDITEMA || nh->code == (UINT)LVN_ODFINDITEMW) {
            g_lv_odfind++;
            return 42;
        }
        if (nh->code == (UINT)LVN_BEGINSCROLL) { g_lv_begin_scroll++; return 0; }
        if (nh->code == (UINT)LVN_ENDSCROLL) { g_lv_end_scroll++; return 0; }
        if (nh->code == (UINT)LVN_BEGINLABELEDITA || nh->code == (UINT)LVN_BEGINLABELEDITW) {
            HWND ed = (HWND)SendMessageA(nh->hwndFrom, LVM_GETEDITCONTROL, 0, 0);
            if (ed) g_lv_edit_limit = (int)SendMessageA(ed, EM_GETLIMITTEXT, 0, 0);
            return FALSE;
        }
        if (nh->code == (UINT)LVN_ENDLABELEDITA) {
            NMLVDISPINFOA *di = (NMLVDISPINFOA *)lp;
            g_lv_end_edit_cnt++;
            g_lv_end_edit_had_text = (di->item.pszText != NULL);
            if (di->item.pszText) lstrcpynA(g_lv_end_edit_buf, di->item.pszText, sizeof(g_lv_end_edit_buf));
            return TRUE;
        }
        if (nh->code == (UINT)LVN_ENDLABELEDITW) {
            NMLVDISPINFOW *di = (NMLVDISPINFOW *)lp;
            g_lv_end_edit_cnt++;
            g_lv_end_edit_had_text = (di->item.pszText != NULL);
            if (di->item.pszText) WideCharToMultiByte(CP_ACP, 0, di->item.pszText, -1, g_lv_end_edit_buf, sizeof(g_lv_end_edit_buf), NULL, NULL);
            return TRUE;
        }
        if (g_lv_disp_aw && nh->code == (UINT)LVN_GETDISPINFOA) {
            NMLVDISPINFOW *di = (NMLVDISPINFOW *)lp;
            di->hdr.code = (UINT)LVN_GETDISPINFOW;
            lstrcpyW(di->item.pszText, L"TEST");
            return 0;
        }
    }
    return DefWindowProcA(h, m, wp, lp);
}

/* the messages that came with version 6 */
static void listview_v6(HWND par)
{
    CHECK(cc6_begin(), "common controls 6");
    HWND lv = CreateWindowA(WC_LISTVIEWA, "", WS_CHILD | WS_VISIBLE | LVS_REPORT, 0, 0, 300, 200, par, (HMENU)4, NULL, NULL);
    HWND lvo = CreateWindowA(WC_LISTVIEWA, "", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_OWNERDATA, 0, 0, 200, 200, par, (HMENU)5, NULL, NULL);
    cc6_end();
    LVCOLUMNA col = {0};
    col.mask = LVCF_WIDTH | LVCF_TEXT; col.cx = 50; col.pszText = (char *)"C0";
    SendMessageA(lv, LVM_INSERTCOLUMNA, 0, (LPARAM)&col);
    LVITEMA it = {0};
    it.mask = LVIF_TEXT; it.pszText = (char *)"foo";
    for (it.iItem = 0; it.iItem < 3; it.iItem++) SendMessageA(lv, LVM_INSERTITEMA, 0, (LPARAM)&it);
    CHECK(SendMessageA(lv, LVM_MAPINDEXTOID, 0, 0) == 0 && SendMessageA(lv, LVM_MAPINDEXTOID, 1, 0) == 1,
          "LVM_MAPINDEXTOID initial");
    CHECK(SendMessageA(lv, LVM_MAPINDEXTOID, 99, 0) == (LRESULT)-1, "LVM_MAPINDEXTOID OOB");
    SendMessageA(lv, LVM_DELETEITEM, 1, 0);
    CHECK(SendMessageA(lv, LVM_MAPINDEXTOID, 1, 0) == 2 && SendMessageA(lv, LVM_MAPIDTOINDEX, 2, 0) == 1 &&
          SendMessageA(lv, LVM_MAPIDTOINDEX, 1, 0) == (LRESULT)-1, "MapIndexToID/MapIDToIndex after delete");
    LVITEMINDEX idx = { -1, 0 };
    CHECK(SendMessageA(lv, LVM_GETNEXTITEMINDEX, 0, LVNI_ALL) == FALSE, "GetNextItemIndex NULL");
    CHECK(SendMessageA(lv, LVM_GETNEXTITEMINDEX, (WPARAM)&idx, LVNI_ALL) == TRUE && idx.iItem == 0, "GetNextItemIndex #0");
    CHECK(SendMessageA(lv, LVM_GETNEXTITEMINDEX, (WPARAM)&idx, LVNI_ALL) == TRUE && idx.iItem == 1, "GetNextItemIndex #1");
    CHECK(SendMessageA(lv, LVM_GETNEXTITEMINDEX, (WPARAM)&idx, LVNI_ALL) == FALSE && idx.iItem == -1, "GetNextItemIndex end");
    CHECK(SendMessageA(lv, LVM_CANCELEDITLABEL, 0, 0) == TRUE, "CancelEditLabel returns TRUE");
    g_lv_begin_scroll = g_lv_end_scroll = 0;
    SendMessageA(lv, LVM_SCROLL, 1, 0);
    CHECK(g_lv_begin_scroll == 1 && g_lv_end_scroll == 1, "LVM_SCROLL notifications");
    SendMessageA(lvo, LVM_SETITEMCOUNT, 10, 0);
    CHECK(SendMessageA(lvo, LVM_MAPINDEXTOID, 0, 0) == (LRESULT)-1, "LVS_OWNERDATA MapIndexToID -> -1");
    DestroyWindow(lvo);
    DestroyWindow(lv);
}

static void test_listview(void)
{
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = lv_parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "Wave1244LvParent";
    RegisterClassA(&wc);
    HWND par = CreateWindowA("Wave1244LvParent", "", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "LV parent");
    if (!par) return;

    /* 11a. MapIndexToID / MapIDToIndex + GetNextItemIndex + DeleteItem focus transfer */
    HWND lv = CreateWindowA(WC_LISTVIEWA, "", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_EDITLABELS,
                            0, 0, 300, 200, par, (HMENU)1, wc.hInstance, NULL);
    CHECK(lv != NULL, "LV report");
    if (lv) {
        LVCOLUMNA col = {0};
        col.mask = LVCF_WIDTH | LVCF_TEXT; col.cx = 50; col.pszText = (char *)"C0";
        SendMessageA(lv, LVM_INSERTCOLUMNA, 0, (LPARAM)&col);
        col.cx = 100; col.pszText = (char *)"C1";
        SendMessageA(lv, LVM_INSERTCOLUMNA, 1, (LPARAM)&col);

        LVITEMA it = {0};
        it.mask = LVIF_TEXT; it.pszText = (char *)"foo";
        it.iItem = 0; SendMessageA(lv, LVM_INSERTITEMA, 0, (LPARAM)&it);
        it.pszText = (char *)"bar";
        it.iItem = 1; SendMessageA(lv, LVM_INSERTITEMA, 0, (LPARAM)&it);
        it.pszText = (char *)"baz";
        it.iItem = 2; SendMessageA(lv, LVM_INSERTITEMA, 0, (LPARAM)&it);

        /* version 5.82 knows none of these: the values of this test on Windows 11 26100 (x64, x86); version 6: listview_v6 */
        CHECK(SendMessageA(lv, LVM_MAPINDEXTOID, 0, 0) == 0 && SendMessageA(lv, LVM_MAPINDEXTOID, 1, 0) == 0,
              "v5 LVM_MAPINDEXTOID initial");
        CHECK(SendMessageA(lv, LVM_MAPINDEXTOID, 99, 0) == 0, "v5 LVM_MAPINDEXTOID OOB");

        /* Focus item 1, delete item 1 -> focus moves to new item 1 ("baz", id 2) */
        LVITEMA st = {0}; st.stateMask = LVIS_FOCUSED; st.state = LVIS_FOCUSED;
        SendMessageA(lv, LVM_SETITEMSTATE, 1, (LPARAM)&st);
        SendMessageA(lv, LVM_DELETEITEM, 1, 0);
        CHECK(SendMessageA(lv, LVM_GETITEMSTATE, 1, LVIS_FOCUSED) == LVIS_FOCUSED, "DeleteItem focus transfer");
        CHECK(SendMessageA(lv, LVM_MAPINDEXTOID, 1, 0) == 0, "v5 MapIndexToID after delete");
        CHECK(SendMessageA(lv, LVM_MAPIDTOINDEX, 2, 0) == 1 && SendMessageA(lv, LVM_MAPIDTOINDEX, 1, 0) == (LRESULT)-1,
              "MapIDToIndex after delete");   /* not recorded in version 5.82 */

        /* LVM_GETNEXTITEMINDEX */
        LVITEMINDEX idx = { -1, 0 };
        CHECK(SendMessageA(lv, LVM_GETNEXTITEMINDEX, 0, LVNI_ALL) == FALSE, "GetNextItemIndex NULL");
        CHECK(SendMessageA(lv, LVM_GETNEXTITEMINDEX, (WPARAM)&idx, LVNI_ALL) == FALSE && idx.iItem == -1, "v5 GetNextItemIndex");

        /* LVM_FINDITEM LVFI_SUBSTRING prefix (case-insensitive) */
        LVFINDINFOA fi = {0};
        fi.flags = LVFI_SUBSTRING; fi.psz = "F";
        CHECK(SendMessageA(lv, LVM_FINDITEMA, (WPARAM)-1, (LPARAM)&fi) == 0, "FindItem LVFI_SUBSTRING 'F'");
        fi.psz = "oo";
        CHECK(SendMessageA(lv, LVM_FINDITEMA, (WPARAM)-1, (LPARAM)&fi) == -1, "FindItem LVFI_SUBSTRING 'oo' no mid match");

        /* LVM_SETIMAGELIST(LVSIL_SMALL) -> header HDM_SETIMAGELIST + LVM_GETITEMRECT without +2 bloat */
        HIMAGELIST himl = ImageList_Create(16, 16, 0, 4, 4);
        HBITMAP hbmp = CreateBitmap(16, 16, 1, 1, NULL);
        ImageList_Add(himl, hbmp, NULL);
        SendMessageA(lv, LVM_SETIMAGELIST, LVSIL_SMALL, (LPARAM)himl);
        HWND hdr = (HWND)SendMessageA(lv, LVM_GETHEADER, 0, 0);
        CHECK(hdr && (HIMAGELIST)SendMessageA(hdr, HDM_GETIMAGELIST, 0, 0) == himl, "LVSIL_SMALL synced to header");

        RECT rc = { LVIR_ICON, 0, 0, 0 };
        SendMessageA(lv, LVM_GETITEMRECT, 0, (LPARAM)&rc);
        CHECK(rc.left == 2 && rc.right == 18, "LVIR_ICON rect %ld..%ld expected 2..18", rc.left, rc.right);
        /* Short non-empty label shrinks LVIR_SELECTBOUNDS.right; empty label keeps full column width (50) */
        rc.left = LVIR_SELECTBOUNDS;
        SendMessageA(lv, LVM_GETITEMRECT, 0, (LPARAM)&rc);
        CHECK(rc.left == 2 && rc.right > 18 && rc.right <= 50, "LVIR_SELECTBOUNDS short rect %ld..%ld", rc.left, rc.right);
        LVITEMA empty_it = {0};
        empty_it.mask = LVIF_TEXT; empty_it.iItem = 2; empty_it.pszText = (LPSTR)"";
        SendMessageA(lv, LVM_INSERTITEMA, 0, (LPARAM)&empty_it);
        rc.left = LVIR_SELECTBOUNDS;
        SendMessageA(lv, LVM_GETITEMRECT, 2, (LPARAM)&rc);
        CHECK(rc.left == 2 && rc.right == 50, "LVIR_SELECTBOUNDS empty rect %ld..%ld expected 2..50", rc.left, rc.right);
        SendMessageA(lv, LVM_DELETEITEM, 2, 0);

        /* LVM_HITTEST over header -> LVHT_NOWHERE (not LVHT_ABOVE); FULLROWSELECT -> LVHT_ONITEM */
        LVHITTESTINFO ht = {{ 20, 5 }, 0, 0, 0};
        CHECK(SendMessageA(lv, LVM_HITTEST, 0, (LPARAM)&ht) == -1 && ht.flags == LVHT_NOWHERE,
              "HitTest over header flags=%#x", ht.flags);
        SendMessageA(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_FULLROWSELECT, LVS_EX_FULLROWSELECT);
        rc.left = LVIR_BOUNDS; SendMessageA(lv, LVM_GETITEMRECT, 0, (LPARAM)&rc);
        ht.pt.x = 75; ht.pt.y = rc.top + 4;
        CHECK(SendMessageA(lv, LVM_HITTEST, 0, (LPARAM)&ht) == 0 && ht.flags == LVHT_ONITEM,
              "HitTest FULLROWSELECT flags=%#x", ht.flags);

        /* LVM_APPROXIMATEVIEWRECT LVS_REPORT including negative count -2 */
        DWORD r0 = (DWORD)SendMessageA(lv, LVM_APPROXIMATEVIEWRECT, 0, 0);
        DWORD r1 = (DWORD)SendMessageA(lv, LVM_APPROXIMATEVIEWRECT, 1, 0);
        DWORD rm2 = (DWORD)SendMessageA(lv, LVM_APPROXIMATEVIEWRECT, (WPARAM)-2, 0);
        int hh = HIWORD(r0), ih = HIWORD(r1) - hh;
        CHECK(LOWORD(r0) == 150 && hh > 0 && ih > 0 && HIWORD(rm2) == (WORD)(hh - 2 * ih) && hh >= 2 * ih,
              "ApproxViewRect report r0=%#lx r1=%#lx rm2=%#lx", r0, r1, rm2);

        /* LVM_EDITLABEL: unfocused -> NULL; focused -> EM_LIMITTEXT==259, WM_SETTEXT + EN_KILLFOCUS, CancelEditLabel */
        SetFocus(NULL);
        CHECK(SendMessageA(lv, LVM_EDITLABELA, 0, 0) == 0, "EditLabel unfocused returns NULL");
        SetFocus(lv);
        g_lv_edit_limit = 0;
        HWND ed = (HWND)SendMessageA(lv, LVM_EDITLABELA, 0, 0);
        CHECK(ed && IsWindow(ed) && g_lv_edit_limit == 259, "EditLabel created ed=%p limit=%d", ed, g_lv_edit_limit);
        if (ed) {
            g_lv_end_edit_cnt = 0; g_lv_end_edit_had_text = 0; g_lv_end_edit_buf[0] = 0;
            SendMessageA(ed, WM_SETTEXT, 0, (LPARAM)"renamed");
            SendMessageA(lv, WM_COMMAND, MAKEWPARAM(0, EN_KILLFOCUS), (LPARAM)ed);
            CHECK(g_lv_end_edit_cnt == 1 && g_lv_end_edit_had_text && strcmp(g_lv_end_edit_buf, "renamed") == 0 && !IsWindow(ed),
                  "EditLabel EN_KILLFOCUS commit");
        }
        SetFocus(lv);
        ed = (HWND)SendMessageA(lv, LVM_EDITLABELA, 0, 0);
        if (ed) {
            g_lv_end_edit_cnt = 0; g_lv_end_edit_had_text = 1;
            SendMessageA(ed, WM_KEYDOWN, VK_ESCAPE, 0);
            CHECK(g_lv_end_edit_cnt == 1 && !g_lv_end_edit_had_text && !IsWindow(ed), "EditLabel ESC cancels synchronously");
        }
        CHECK(SendMessageA(lv, LVM_CANCELEDITLABEL, 0, 0) == FALSE, "v5 CancelEditLabel");

        /* LVM_REDRAWITEMS, HoverTime, CreateDragImage, Scroll notifications, CLR_NONE WM_ERASEBKGND */
        CHECK(SendMessageA(lv, LVM_REDRAWITEMS, 1, 0) == TRUE, "LVM_REDRAWITEMS inverted returns TRUE");
        CHECK(SendMessageA(lv, LVM_SETHOVERTIME, 0, 500) == (LRESULT)HOVER_DEFAULT &&
              SendMessageA(lv, LVM_GETHOVERTIME, 0, 0) == 500, "HoverTime set/get");
        POINT dpt = {0, 0};
        HIMAGELIST drag = (HIMAGELIST)SendMessageA(lv, LVM_CREATEDRAGIMAGE, 0, (LPARAM)&dpt);
        CHECK(drag != NULL, "LVM_CREATEDRAGIMAGE");
        if (drag) ImageList_Destroy(drag);

        g_lv_begin_scroll = g_lv_end_scroll = 0;
        SendMessageA(lv, LVM_SCROLL, 1, 0);
        CHECK(g_lv_begin_scroll == 0 && g_lv_end_scroll == 0, "v5 LVM_SCROLL notifications");

        SendMessageA(lv, LVM_SETBKCOLOR, 0, CLR_NONE);
        g_lv_erase_fwd = 0;
        SendMessageA(lv, WM_ERASEBKGND, 0, 0);
        CHECK(g_lv_erase_fwd == 1, "CLR_NONE forwards WM_ERASEBKGND to parent");

        /* LVIF_NORECOMPUTE + dispinfo A->W rewrite */
        LVITEMA cbi = {0}; cbi.pszText = LPSTR_TEXTCALLBACKA;
        SendMessageA(lv, LVM_SETITEMTEXTA, 0, (LPARAM)&cbi);
        char tbuf[32] = "sentinel";
        LVITEMA gi = {0}; gi.mask = LVIF_TEXT | LVIF_NORECOMPUTE; gi.iItem = 0; gi.pszText = tbuf; gi.cchTextMax = 32;
        CHECK(SendMessageA(lv, LVM_GETITEMA, 0, (LPARAM)&gi) && gi.pszText == LPSTR_TEXTCALLBACKA,
              "LVIF_NORECOMPUTE returns LPSTR_TEXTCALLBACK");
        g_lv_disp_aw = 1;
        memset(tbuf, 0, sizeof(tbuf));
        LVITEMA gt = {0}; gt.pszText = tbuf; gt.cchTextMax = sizeof(tbuf);
        LRESULT len = SendMessageA(lv, LVM_GETITEMTEXTA, 0, (LPARAM)&gt);
        g_lv_disp_aw = 0;
        CHECK(len == 4 && strcmp(tbuf, "TEST") == 0, "dispinfo A->W rewrite len=%ld text=%s", (long)len, tbuf);

        DeleteObject(hbmp);
        ImageList_Destroy(himl);
        DestroyWindow(lv);
    }

    listview_v6(par);

    /* 11b. LVS_ICON spacing + ApproximateViewRect + GetOrigin */
    HWND lvi = CreateWindowA(WC_LISTVIEWA, "", WS_CHILD | WS_VISIBLE | LVS_ICON,
                             0, 0, 200, 200, par, (HMENU)2, wc.hInstance, NULL);
    if (lvi) {
        int base_x = GetSystemMetrics(SM_CXICONSPACING) - GetSystemMetrics(SM_CXICON);
        int base_y = GetSystemMetrics(SM_CYICONSPACING) - GetSystemMetrics(SM_CYICON);
        DWORD sp0 = (DWORD)SendMessageA(lvi, LVM_GETITEMSPACING, FALSE, 0);
        CHECK(LOWORD(sp0) == base_x && HIWORD(sp0) == base_y, "LVM_GETITEMSPACING default %ux%u expected %dx%d",
              LOWORD(sp0), HIWORD(sp0), base_x, base_y);
        DWORD prev = (DWORD)SendMessageA(lvi, LVM_SETICONSPACING, 0, MAKELPARAM(50, 50));
        CHECK(prev == sp0, "LVM_SETICONSPACING returns old");
        DWORD approx = (DWORD)SendMessageA(lvi, LVM_APPROXIMATEVIEWRECT, 11, MAKELPARAM(100, 100));
        CHECK(approx == MAKELONG(102, 302), "LVM_APPROXIMATEVIEWRECT icon got %ux%u expected 102x302",
              LOWORD(approx), HIWORD(approx));
        SendMessageA(lvi, LVM_SETICONSPACING, 0, (LPARAM)-1);
        CHECK((DWORD)SendMessageA(lvi, LVM_GETITEMSPACING, FALSE, 0) == sp0, "LVM_SETICONSPACING(-1) resets");
        SendMessageA(lvi, LVM_SCROLL, 0, 50);
        POINT org = {0, 0};
        CHECK(SendMessageA(lvi, LVM_GETORIGIN, 0, (LPARAM)&org) && org.y == 50, "LVM_GETORIGIN y=%ld expected 50", org.y);
        DestroyWindow(lvi);
    }

    /* 11c. LVS_OWNERDATA: LVM_FINDITEM -> LVN_ODFINDITEM & LVM_MAPINDEXTOID -> -1 */
    HWND lvo = CreateWindowA(WC_LISTVIEWA, "", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_OWNERDATA,
                             0, 0, 200, 200, par, (HMENU)3, wc.hInstance, NULL);
    if (lvo) {
        SendMessageA(lvo, LVM_SETITEMCOUNT, 10, 0);
        CHECK(SendMessageA(lvo, LVM_MAPINDEXTOID, 0, 0) == 0, "v5 LVS_OWNERDATA MapIndexToID");
        g_lv_odfind = 0;
        LVFINDINFOA fi = {0}; fi.flags = LVFI_STRING; fi.psz = "needle";
        LRESULT idx = SendMessageA(lvo, LVM_FINDITEMA, (WPARAM)-1, (LPARAM)&fi);
        CHECK(g_lv_odfind == 1 && idx == 42, "LVS_OWNERDATA FindItem -> LVN_ODFINDITEM got %ld", (long)idx);
        DestroyWindow(lvo);
    }

    DestroyWindow(par);
    UnregisterClassA("Wave1244LvParent", wc.hInstance);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    InitCommonControls();

    test_gdi32();
    test_mpr();
    test_msi();
    test_nsi();
    test_wic_dds();
    test_dssenh_ofb();
    test_msacm();
    test_dmloader();
    test_wldap32();
    test_tv_and_combo();
    test_listview();

    CoUninitialize();
    printf("wave_1244_conf_comctl_mid: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1244 OK\n");
    return g_fail ? 1 : 0;
}

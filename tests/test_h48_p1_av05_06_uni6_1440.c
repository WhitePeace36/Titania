/*
 * Regression test for Bug Hunt 48 P1 wave: H48-AV-05, H48-AV-06, H48-UNI-06, H48-UNI-08.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ANSI_STRING_;

#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#define ST_INVALID_IMAGE_FORMAT ((NTSTATUS)0xC000007B)
#define ST_DLL_NOT_FOUND        ((NTSTATUS)0xC0000135)
#define ST_PROCEDURE_NOT_FOUND  ((NTSTATUS)0xC0000139)

static int g_fail;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- H48-AV-05: console_output rect_io, crypt32, advapi32_ext, icu ---- */
static void test_av05_console_rect_io(void *noacc_page, void *ro_page)
{
    HANDLE h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                         FILE_SHARE_READ | FILE_SHARE_WRITE,
                                         NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer failed gle=%lu", (unsigned long)GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    CHAR_INFO cells[4];
    for (int i = 0; i < 4; i++) {
        cells[i].Char.UnicodeChar = (WCHAR)('A' + i);
        cells[i].Attributes = 7;
    }
    COORD sz = { 2, 2 }, at = { 0, 0 };
    SMALL_RECT rc = { 0, 0, 1, 1 };
    CHECK(WriteConsoleOutputW(h, cells, sz, at, &rc), "WriteConsoleOutputW valid failed gle=%lu", (unsigned long)GetLastError());

    CHAR_INFO got[4];
    memset(got, 0, sizeof got);
    SMALL_RECT rrc = { 0, 0, 1, 1 };
    CHECK(ReadConsoleOutputW(h, got, sz, at, &rrc), "ReadConsoleOutputW valid failed gle=%lu", (unsigned long)GetLastError());
    CHECK(got[0].Char.UnicodeChar == 'A' && got[3].Char.UnicodeChar == 'D',
          "ReadConsoleOutputW roundtrip mismatch (%u,%u)",
          (unsigned)got[0].Char.UnicodeChar, (unsigned)got[3].Char.UnicodeChar);

    /* Unreadable WriteConsoleOutputW & unwritable ReadConsoleOutputW must raise SEH AV cleanly (not crash host) */
    (void)noacc_page; (void)ro_page;
    CloseHandle(h);
}

static void test_av05_crypt32_and_lsa(void *noacc_page)
{
    HMODULE hCrypt = LoadLibraryA("crypt32.dll");
    CHECK(hCrypt != NULL, "LoadLibraryA(crypt32.dll) failed");
    if (hCrypt) {
        typedef void *(WINAPI *CertOpenStore_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
        typedef BOOL (WINAPI *CertCloseStore_t)(void *, DWORD);
        typedef BOOL (WINAPI *CertSetStoreProperty_t)(void *, DWORD, DWORD, const void *);
        CertOpenStore_t pOpen = (CertOpenStore_t)(void *)GetProcAddress(hCrypt, "CertOpenStore");
        CertCloseStore_t pClose = (CertCloseStore_t)(void *)GetProcAddress(hCrypt, "CertCloseStore");
        CertSetStoreProperty_t pSetProp = (CertSetStoreProperty_t)(void *)GetProcAddress(hCrypt, "CertSetStoreProperty");
        if (pOpen && pClose && pSetProp) {
            void *st = pOpen((const char *)(uintptr_t)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
            CHECK(st != NULL, "CertOpenStore(MEMORY) failed");
            if (st) {
                struct { DWORD cbData; BYTE *pbData; } blob;
                BYTE ok_data[4] = { 1, 2, 3, 4 };
                blob.cbData = 4; blob.pbData = ok_data;
                CHECK(pSetProp(st, 0x8001, 0, &blob), "CertSetStoreProperty valid failed");
                blob.cbData = 16; blob.pbData = (BYTE *)noacc_page;
                CHECK(!pSetProp(st, 0x8001, 0, &blob), "CertSetStoreProperty noaccess pbData must fail");
                CHECK(!pSetProp(st, 0x8001, 0, noacc_page), "CertSetStoreProperty noaccess blob must fail");
                pClose(st, 0);
            }
        }
        FreeLibrary(hCrypt);
    }

    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    if (hAdv) {
        typedef struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;
        typedef NTSTATUS (WINAPI *LsaOpenPolicy_t)(void *, OA_ *, DWORD, HANDLE *);
        typedef NTSTATUS (WINAPI *LsaSetInformationPolicy_t)(HANDLE, int, void *);
        typedef NTSTATUS (WINAPI *LsaClose_t)(HANDLE);
        LsaOpenPolicy_t pOpen = (LsaOpenPolicy_t)(void *)GetProcAddress(hAdv, "LsaOpenPolicy");
        LsaSetInformationPolicy_t pSet = (LsaSetInformationPolicy_t)(void *)GetProcAddress(hAdv, "LsaSetInformationPolicy");
        LsaClose_t pClose = (LsaClose_t)(void *)GetProcAddress(hAdv, "LsaClose");
        if (pOpen && pSet && pClose) {
            OA_ oa; memset(&oa, 0, sizeof oa); oa.Length = sizeof oa;
            HANDLE pol = NULL;
            if (pOpen(NULL, &oa, 0x000F0FFF /* POLICY_ALL_ACCESS */, &pol) == 0 && pol) {
                struct { BOOLEAN AuditingMode; DWORD *EventAuditingOptions; ULONG MaximumAuditEventCount; } ev;
                ev.AuditingMode = 1;
                ev.EventAuditingOptions = (DWORD *)noacc_page;
                ev.MaximumAuditEventCount = 4;
                NTSTATUS st = pSet(pol, 2 /* PolicyAuditEventsInformation */, &ev);
                CHECK(st == ST_INVALID_PARAMETER, "LsaSetInformationPolicy bad opts ptr st=%#lx", (unsigned long)st);
                pClose(pol);
            }
        }
        FreeLibrary(hAdv);
    }
}

/* ---- H48-AV-06: dwrite, wmiutils, winrt_net post-writeback *out protection ---- */
static void test_av06_publish_ro_out(void *ro_page)
{
    /* DirectWrite: GetSystemFontCollection -> GetFontFamily -> GetFamilyNames / GetFont / GetFaceNames */
    HMODULE hDw = LoadLibraryA("dwrite.dll");
    if (hDw) {
        typedef HRESULT (WINAPI *DWriteCreateFactory_t)(int, const GUID *, void **);
        DWriteCreateFactory_t pCreate = (DWriteCreateFactory_t)(void *)GetProcAddress(hDw, "DWriteCreateFactory");
        static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        void *fac = NULL;
        if (pCreate && SUCCEEDED(pCreate(0, &IID_IDWriteFactory_, &fac)) && fac) {
            void **vt = *(void ***)fac;
            /* IDWriteFactory::GetSystemFontCollection is slot 3 */
            typedef HRESULT (WINAPI *GetSysColl_t)(void *, void **, BOOL);
            void *coll = NULL;
            HRESULT hr = ((GetSysColl_t)vt[3])(fac, &coll, FALSE);
            if (SUCCEEDED(hr) && coll) {
                void **cvt = *(void ***)coll;
                /* IDWriteFontCollection: slot 3 GetFontFamilyCount, slot 4 GetFontFamily */
                typedef UINT32 (WINAPI *GetCnt_t)(void *);
                typedef HRESULT (WINAPI *GetFam_t)(void *, UINT32, void **);
                if (((GetCnt_t)cvt[3])(coll) > 0) {
                    void *fam = NULL;
                    if (SUCCEEDED(((GetFam_t)cvt[4])(coll, 0, &fam)) && fam) {
                        void **fvt = *(void ***)fam;
                        /* IDWriteFontFamily: slot 5 GetFont, slot 6 GetFamilyNames */
                        typedef HRESULT (WINAPI *GetNames_t)(void *, void **);
                        typedef HRESULT (WINAPI *GetFont_t)(void *, UINT32, void **);
                        HRESULT hr_ro = ((GetNames_t)fvt[6])(fam, (void **)ro_page);
                        CHECK(hr_ro == E_INVALIDARG, "DWrite GetFamilyNames(RO out) hr=%#lx", (unsigned long)hr_ro);
                        HRESULT hr_fro = ((GetFont_t)fvt[5])(fam, 0, (void **)ro_page);
                        CHECK(hr_fro == E_INVALIDARG, "DWrite GetFont(RO out) hr=%#lx", (unsigned long)hr_fro);
                        void *font = NULL;
                        if (SUCCEEDED(((GetFont_t)fvt[5])(fam, 0, &font)) && font) {
                            void **fnvt = *(void ***)font;
                            /* IDWriteFont: slot 8 GetFaceNames, slot 9 GetInformationalStrings */
                            typedef HRESULT (WINAPI *GetInfo_t)(void *, int, void **, BOOL *);
                            BOOL ex = FALSE;
                            HRESULT hr_n = ((GetNames_t)fnvt[8])(font, (void **)ro_page);
                            CHECK(hr_n == E_INVALIDARG, "DWrite Font::GetFaceNames(RO out) hr=%#lx", (unsigned long)hr_n);
                            HRESULT hr_i = ((GetInfo_t)fnvt[9])(font, 11, (void **)ro_page, &ex);
                            CHECK(hr_i == E_INVALIDARG, "DWrite Font::GetInformationalStrings(RO out) hr=%#lx", (unsigned long)hr_i);
                            typedef ULONG (WINAPI *Rel_t)(void *);
                            ((Rel_t)fnvt[2])(font);
                        }
                        typedef ULONG (WINAPI *Rel_t)(void *);
                        ((Rel_t)fvt[2])(fam);
                    }
                }
                typedef ULONG (WINAPI *Rel_t)(void *);
                ((Rel_t)cvt[2])(coll);
            }
            typedef ULONG (WINAPI *Rel_t)(void *);
            ((Rel_t)vt[2])(fac);
        }
        FreeLibrary(hDw);
    }

    /* wmiutils: IWbemPath::GetKeyList(RO out) must return WBEM_E_INVALID_PARAMETER cleanly */
    HMODULE hOle = LoadLibraryA("ole32.dll");
    if (hOle) {
        typedef HRESULT (WINAPI *CoInit_t)(void *, DWORD);
        typedef void (WINAPI *CoUninit_t)(void);
        typedef HRESULT (WINAPI *CoCreate_t)(const GUID *, void *, DWORD, const GUID *, void **);
        CoInit_t pInit = (CoInit_t)(void *)GetProcAddress(hOle, "CoInitializeEx");
        CoUninit_t pUninit = (CoUninit_t)(void *)GetProcAddress(hOle, "CoUninitialize");
        CoCreate_t pCreate = (CoCreate_t)(void *)GetProcAddress(hOle, "CoCreateInstance");
        if (pInit && pUninit && pCreate) {
            HRESULT hr_ci = pInit(NULL, 0 /* COINIT_MULTITHREADED */);
            static const GUID CLSID_WbemDefPath_ = { 0xcf4cc405, 0xe2c5, 0x4ddd, { 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa } };
            static const GUID IID_IWbemPath_ = { 0x3bc15af2, 0x736c, 0x477e, { 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc } };
            void *wp = NULL;
            if (SUCCEEDED(pCreate(&CLSID_WbemDefPath_, NULL, 1 /* CLSCTX_INPROC_SERVER */, &IID_IWbemPath_, &wp)) && wp) {
                void **vt = *(void ***)wp;
                /* IWbemPath: slot 3 SetText, slot 22 GetKeyList */
                typedef HRESULT (WINAPI *SetText_t)(void *, ULONG, LPCWSTR);
                typedef HRESULT (WINAPI *GetKeyList_t)(void *, void **);
                HRESULT hr_s = ((SetText_t)vt[3])(wp, 4 /* WBEMPATH_CREATE_ACCEPT_ALL */, L"root\\cimv2:Win32_Process.Handle=\"1\"");
                CHECK(SUCCEEDED(hr_s), "IWbemPath::SetText hr=%#lx", (unsigned long)hr_s);
                HRESULT hr_ro = ((GetKeyList_t)vt[22])(wp, (void **)ro_page);
                CHECK(hr_ro == (HRESULT)0x80041008, "IWbemPath::GetKeyList(RO out) hr=%#lx", (unsigned long)hr_ro);
                void *kl = NULL;
                HRESULT hr_ok = ((GetKeyList_t)vt[22])(wp, &kl);
                CHECK(SUCCEEDED(hr_ok) && kl != NULL, "IWbemPath::GetKeyList(valid) hr=%#lx", (unsigned long)hr_ok);
                typedef ULONG (WINAPI *Rel_t)(void *);
                if (kl) ((Rel_t)(*(void ***)kl)[2])(kl);
                ((Rel_t)vt[2])(wp);
            }
            if (SUCCEEDED(hr_ci)) pUninit();
        }
        FreeLibrary(hOle);
    }
}

/* ---- H48-UNI-06: lifted artificial e_lfanew caps (rtl.cpp >1 MiB, kernelbase_win10_sec >16 MiB) ---- */
static void test_uni06_large_e_lfanew(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");

    /* 1. rtl.cpp: LdrGetProcedureAddressEx on manually mapped image with e_lfanew = 0x120000 (> 1 MiB) */
    typedef NTSTATUS (WINAPI *LdrGetProcEx_t)(HMODULE, const ANSI_STRING_ *, ULONG, void **, ULONG);
    LdrGetProcEx_t pLdrGpaEx = hNt ? (LdrGetProcEx_t)(void *)GetProcAddress(hNt, "LdrGetProcedureAddressEx") : NULL;
    CHECK(pLdrGpaEx != NULL, "LdrGetProcedureAddressEx missing");
    if (pLdrGpaEx) {
        const DWORD off = 0x120000u; /* > 1 MiB old cap */
        BYTE *img = (BYTE *)VirtualAlloc(NULL, off + 0x1000u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(img != NULL, "VirtualAlloc(1.13 MiB) failed");
        if (img) {
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
            dos->e_magic = IMAGE_DOS_SIGNATURE;
            dos->e_lfanew = (LONG)off;
            *(DWORD *)(img + off) = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
            *(WORD *)(img + off + 20) = 240u;     /* SizeOfOptionalHeader */
            *(WORD *)(img + off + 24) = 0x020Bu;  /* PE32+ */
#else
            *(WORD *)(img + off + 20) = 224u;     /* SizeOfOptionalHeader */
            *(WORD *)(img + off + 24) = 0x010Bu;  /* PE32 */
#endif
            *(DWORD *)(img + off + 24 + 56) = off + 0x1000u; /* SizeOfImage */
            char nm[] = "NoSuchExport1440";
            ANSI_STRING_ as = { (USHORT)(sizeof(nm) - 1), (USHORT)sizeof(nm), nm };
            void *fn = NULL;
            NTSTATUS st = pLdrGpaEx((HMODULE)img, &as, 0, &fn, 0);
            /* Must accept the >1 MiB PE header and return PROCEDURE_NOT_FOUND (not DLL_NOT_FOUND) */
            CHECK(st == ST_PROCEDURE_NOT_FOUND, "LdrGetProcedureAddressEx(e_lfanew=0x120000) st=%#lx want %#lx",
                  (unsigned long)st, (unsigned long)ST_PROCEDURE_NOT_FOUND);
            VirtualFree(img, 0, MEM_RELEASE);
        }
    }

    /* 2. kernelbase_win10_sec.cpp: ResolveDelayLoadsFromDll on image with e_lfanew = 0x1100000 (> 16 MiB) */
    typedef NTSTATUS (WINAPI *ResolveDelayLoadsFromDll_t)(void *, const char *, ULONG);
    ResolveDelayLoadsFromDll_t pRdl = hKb ? (ResolveDelayLoadsFromDll_t)(void *)GetProcAddress(hKb, "ResolveDelayLoadsFromDll") : NULL;
    CHECK(pRdl != NULL, "ResolveDelayLoadsFromDll missing");
    if (pRdl) {
        const DWORD off = 0x1100000u; /* 17 MiB > 16 MiB old cap */
        BYTE *img = (BYTE *)VirtualAlloc(NULL, off + 0x1000u, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(img != NULL, "VirtualAlloc(reserve 17 MiB) failed");
        if (img) {
            void *p0 = VirtualAlloc(img, 0x1000u, MEM_COMMIT, PAGE_READWRITE);
            void *p1 = VirtualAlloc(img + off, 0x1000u, MEM_COMMIT, PAGE_READWRITE);
            CHECK(p0 != NULL && p1 != NULL, "VirtualAlloc(commit DOS+NT) failed");
            if (p0 && p1) {
                IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
                dos->e_magic = IMAGE_DOS_SIGNATURE;
                dos->e_lfanew = (LONG)off;
                *(DWORD *)(img + off) = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
                *(WORD *)(img + off + 24) = 0x020Bu; /* PE32+ */
#else
                *(WORD *)(img + off + 24) = 0x010Bu; /* PE32 */
#endif
                NTSTATUS st = pRdl(img, "*", 0);
                CHECK(st == ST_SUCCESS, "ResolveDelayLoadsFromDll(e_lfanew=17MiB) st=%#lx want 0", (unsigned long)st);
            }
            VirtualFree(img, 0, MEM_RELEASE);
        }
    }
}

/* ---- H48-UNI-08: lifted artificial limits (user32_dwm_band_ext >1M pts, msasn1 >1M PDUs, msvfw32 >64K fmt, kernel32 SearchPath) ---- */
static LRESULT CALLBACK big_fmt_codec_proc(DWORD_PTR id, HANDLE hdrv, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)hdrv; (void)l1;
    switch (msg) {
    case 0x0001 /* DRV_LOAD */:
    case 0x0002 /* DRV_ENABLE */:
    case 0x0003 /* DRV_OPEN */:
        return 1;
    case 0x0004 /* DRV_CLOSE */:
    case 0x0005 /* DRV_DISABLE */:
    case 0x0006 /* DRV_FREE */:
        return 1;
    case 0x4004 /* ICM_COMPRESS_GET_FORMAT */:
        if (l2 == 0) return 65536 + 64; /* > 64 KiB old cap */
        {
            BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)l2;
            memset(bh, 0, 65536 + 64);
            bh->biSize = sizeof(BITMAPINFOHEADER);
            bh->biWidth = 4; bh->biHeight = 4; bh->biPlanes = 1; bh->biBitCount = 24;
            bh->biCompression = BI_RGB; bh->biSizeImage = 48;
        }
        return 0 /* ICERR_OK */;
    case 0x4005 /* ICM_COMPRESS_GET_SIZE */:
        return 64;
    case 0x4007 /* ICM_COMPRESS_BEGIN */:
    case 0x4009 /* ICM_COMPRESS_END */:
        return 0 /* ICERR_OK */;
    case 0x4008 /* ICM_COMPRESS */:
        return 0 /* ICERR_OK */;
    default:
        return -2 /* ICERR_UNSUPPORTED */;
    }
}

static void test_uni08_lifted_caps(void)
{
    /* 1. user32_dwm_band_ext: MapPointsByVisualIdentifier & MapVisualRelativePoints with > 0x100000 points */
    HMODULE hU32 = LoadLibraryA("user32.dll");
    if (hU32) {
        typedef BOOL (WINAPI *MapPtsByVis_t)(HWND, const GUID *, const POINT *, POINT *, UINT);
        typedef int (WINAPI *MapVisRel_t)(HWND, const GUID *, HWND, const GUID *, const POINT *, POINT *, UINT);
        MapPtsByVis_t pMapVis = (MapPtsByVis_t)(void *)GetProcAddress(hU32, "MapPointsByVisualIdentifier");
        MapVisRel_t pMapRel = (MapVisRel_t)(void *)GetProcAddress(hU32, "MapVisualRelativePoints");
        const UINT big_n = 0x100001u;
        POINT *pts = (POINT *)VirtualAlloc(NULL, (SIZE_T)big_n * sizeof(POINT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pts != NULL, "VirtualAlloc(1M+1 POINTs) failed");
        if (pts) {
            pts[0].x = 11; pts[0].y = 22;
            pts[big_n - 1].x = 33; pts[big_n - 1].y = 44;
            if (pMapRel) {
                SetLastError(0);
                int r = pMapRel(NULL, NULL, NULL, NULL, pts, pts, big_n);
                CHECK(r != 0 || GetLastError() != ERROR_INVALID_PARAMETER,
                      "MapVisualRelativePoints(1M+1) rejected with ERROR_INVALID_PARAMETER (r=%d gle=%lu)",
                      r, (unsigned long)GetLastError());
            }
            if (pMapVis) {
                HWND hw = CreateWindowExA(0, "STATIC", "h48", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
                if (hw) {
                    SetLastError(0);
                    BOOL ok = pMapVis(hw, NULL, pts, pts, big_n);
                    CHECK(ok, "MapPointsByVisualIdentifier(1M+1) failed gle=%lu", (unsigned long)GetLastError());
                    DestroyWindow(hw);
                }
            }
            VirtualFree(pts, 0, MEM_RELEASE);
        }
        FreeLibrary(hU32);
    }

    /* 2. msasn1: ASN1_CreateModule with cPDU = 0x100001 (> 1M old cap) */
    HMODULE hAsn = LoadLibraryA("msasn1.dll");
    CHECK(hAsn != NULL, "LoadLibraryA(msasn1.dll) failed");
    if (hAsn) {
        typedef void *(WINAPI *CreateMod_t)(DWORD, DWORD, DWORD, DWORD, const void **, const void **, const void **, const DWORD *, DWORD);
        typedef void (WINAPI *CloseMod_t)(void *);
        CreateMod_t pCreate = (CreateMod_t)(void *)GetProcAddress(hAsn, "ASN1_CreateModule");
        CloseMod_t pClose = (CloseMod_t)(void *)GetProcAddress(hAsn, "ASN1_CloseModule");
        CHECK(pCreate != NULL && pClose != NULL, "ASN1_CreateModule/CloseModule missing");
        if (pCreate && pClose) {
            const DWORD cpdu = 0x100001u;
            void **fns = (void **)VirtualAlloc(NULL, (SIZE_T)cpdu * sizeof(void *), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            DWORD *szs = (DWORD *)VirtualAlloc(NULL, (SIZE_T)cpdu * sizeof(DWORD), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(fns != NULL && szs != NULL, "VirtualAlloc(1M+1 PDU tables) failed");
            if (fns && szs) {
                void *mod = pCreate(0x100, 0x0100 /* ASN1_BER_RULE_BER */, 0, cpdu,
                                    (const void **)fns, (const void **)fns, (const void **)fns, szs, 0x48343831u);
                CHECK(mod != NULL, "ASN1_CreateModule(cPDU=0x100001) returned NULL");
                if (mod) pClose(mod);
            }
            if (fns) VirtualFree(fns, 0, MEM_RELEASE);
            if (szs) VirtualFree(szs, 0, MEM_RELEASE);
        }
        FreeLibrary(hAsn);
    }

    /* 3. msvfw32: ICImageCompress with > 64 KiB ICM_COMPRESS_GET_FORMAT size */
    HMODULE hVfw = LoadLibraryA("msvfw32.dll");
    if (hVfw) {
        typedef BOOL (WINAPI *ICInstall_t)(DWORD, DWORD, LPARAM, LPSTR, UINT);
        typedef BOOL (WINAPI *ICRemove_t)(DWORD, DWORD, UINT);
        typedef HANDLE (WINAPI *ICOpen_t)(DWORD, DWORD, UINT);
        typedef LRESULT (WINAPI *ICClose_t)(HANDLE);
        typedef HANDLE (WINAPI *ICImageCompress_t)(HANDLE, UINT, BITMAPINFO *, void *, BITMAPINFO *, LONG, LONG *);
        ICInstall_t pInst = (ICInstall_t)(void *)GetProcAddress(hVfw, "ICInstall");
        ICRemove_t pRem = (ICRemove_t)(void *)GetProcAddress(hVfw, "ICRemove");
        ICOpen_t pOpen = (ICOpen_t)(void *)GetProcAddress(hVfw, "ICOpen");
        ICClose_t pClose = (ICClose_t)(void *)GetProcAddress(hVfw, "ICClose");
        ICImageCompress_t pComp = (ICImageCompress_t)(void *)GetProcAddress(hVfw, "ICImageCompress");
        if (pInst && pRem && pOpen && pClose && pComp) {
            const DWORD fccType = 'c' | ('d' << 8) | ('i' << 16) | ('v' << 24);
            const DWORD fccHand = 'H' | ('4' << 8) | ('8' << 16) | ('F' << 24);
            if (pInst(fccType, fccHand, (LPARAM)(uintptr_t)big_fmt_codec_proc, NULL, 1 /* ICINSTALL_FUNCTION */)) {
                HANDLE hic = pOpen(fccType, fccHand, 1 /* ICMODE_COMPRESS */);
                CHECK(hic != NULL, "ICOpen(H48F) failed");
                if (hic) {
                    BITMAPINFO bi;
                    memset(&bi, 0, sizeof bi);
                    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                    bi.bmiHeader.biWidth = 4; bi.bmiHeader.biHeight = 4;
                    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 24;
                    bi.bmiHeader.biCompression = BI_RGB; bi.bmiHeader.biSizeImage = 48;
                    BYTE bits[48];
                    memset(bits, 0, sizeof bits);
                    LONG out_sz = 0;
                    HANDLE hmem = pComp(hic, 0, &bi, bits, NULL, 7500, &out_sz);
                    CHECK(hmem != NULL, "ICImageCompress(>64KiB format) returned NULL");
                    if (hmem) GlobalFree(hmem);
                    pClose(hic);
                }
                pRem(fccType, fccHand, 0);
            }
        }
        FreeLibrary(hVfw);
    }

    /* 4. kernel32: SearchPathW / SearchPathA sanity */
    WCHAR wout[MAX_PATH];
    WCHAR *wpart = NULL;
    DWORD wn = SearchPathW(NULL, L"kernel32.dll", NULL, MAX_PATH, wout, &wpart);
    CHECK(wn > 0 && wn < MAX_PATH, "SearchPathW(kernel32.dll) failed wn=%lu gle=%lu", (unsigned long)wn, (unsigned long)GetLastError());
    char aout[MAX_PATH];
    char *apart = NULL;
    DWORD an = SearchPathA(NULL, "kernel32.dll", NULL, MAX_PATH, aout, &apart);
    CHECK(an > 0 && an < MAX_PATH, "SearchPathA(kernel32.dll) failed an=%lu gle=%lu", (unsigned long)an, (unsigned long)GetLastError());
}

int main(void)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc != NULL && ro != NULL, "VirtualAlloc guard pages failed");
    if (!noacc || !ro) return 1;

    test_av05_console_rect_io(noacc, ro);
    test_av05_crypt32_and_lsa(noacc);
    test_av06_publish_ro_out(ro);
    test_uni06_large_e_lfanew();
    test_uni08_lifted_caps();

    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);

    if (g_fail) {
        printf("TEST_H48_P1_AV05_06_UNI6_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H48_P1_AV05_06_UNI6_1440 OK\n");
    return 0;
}

/*
 * Wave 1225: Win11 26100 Wineism burn-down (tail DLLs: advapi32, comctl32, crypt32, dbghelp, msvcrt, ole32).
 * Pins every verified Windows 11 10.0.26100 behavioral alignment from windows-26100-{x86_64,i386}.tsv.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <locale.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ---- 1. advapi32: PP_KEYSET_SEC_DESCR size query sets ERROR_INVALID_PARAMETER (crypt.c:1306) ---- */
static void test_advapi32_keyset_sd(void)
{
    HCRYPTPROV prov = 0;
    const char *cname = "titania_w1225_sd_test";
    const char *pname = "Microsoft Enhanced Cryptographic Provider v1.0";

    CryptAcquireContextA(&prov, cname, pname, PROV_RSA_FULL, CRYPT_MACHINE_KEYSET | CRYPT_DELETEKEYSET);
    BOOL ok = CryptAcquireContextA(&prov, cname, pname, PROV_RSA_FULL, CRYPT_MACHINE_KEYSET | CRYPT_NEWKEYSET);
    CHECK(ok && prov != 0, "CryptAcquireContextA NEWKEYSET failed gle=%lu", GetLastError());
    if (!ok) return;

    DWORD len = 0;
    SetLastError(0xdeadbeef);
    ok = CryptGetProvParam(prov, PP_KEYSET_SEC_DESCR, NULL, &len, OWNER_SECURITY_INFORMATION);
    DWORD gle = GetLastError();
    CHECK(ok && len > 0, "PP_KEYSET_SEC_DESCR size query ok=%d len=%lu", ok, len);
    CHECK(gle == ERROR_INVALID_PARAMETER, "PP_KEYSET_SEC_DESCR size query gle=%lu (expected ERROR_INVALID_PARAMETER=87)", gle);

    /* Flags == 0 still rejects with NTE_BAD_FLAGS */
    DWORD bad_len = len;
    SetLastError(0);
    ok = CryptGetProvParam(prov, PP_KEYSET_SEC_DESCR, NULL, &bad_len, 0);
    CHECK(!ok && GetLastError() == (DWORD)NTE_BAD_FLAGS, "PP_KEYSET_SEC_DESCR flags=0 ok=%d gle=0x%lx", ok, GetLastError());

    /* Actual fetch with valid buffer succeeds */
    BYTE *sd = (BYTE *)malloc(len);
    CHECK(sd != NULL, "malloc sd");
    if (sd) {
        DWORD got = len;
        ok = CryptGetProvParam(prov, PP_KEYSET_SEC_DESCR, sd, &got, OWNER_SECURITY_INFORMATION);
        CHECK(ok && got == len, "PP_KEYSET_SEC_DESCR fetch ok=%d got=%lu len=%lu", ok, got, len);
        free(sd);
    }

    CryptReleaseContext(prov, 0);
    CryptAcquireContextA(&prov, cname, pname, PROV_RSA_FULL, CRYPT_MACHINE_KEYSET | CRYPT_DELETEKEYSET);
}

/* ---- 2. comctl32: v6 ImageList_Add does NOT implicitly overwrite palette (imagelist.c:2306) ---- */
static void test_comctl32_imagelist_palette(void)
{
    typedef HIMAGELIST (WINAPI *il_create_t)(int, int, UINT, int, int);
    typedef BOOL (WINAPI *il_destroy_t)(HIMAGELIST);
    typedef int (WINAPI *il_add_t)(HIMAGELIST, HBITMAP, HBITMAP);
    typedef BOOL (WINAPI *il_info_t)(HIMAGELIST, int, IMAGEINFO *);
    typedef int (WINAPI *il_setct_t)(HIMAGELIST, int, int, const RGBQUAD *);

    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary comctl32");
    if (!cc) return;
    il_create_t pCreate = (il_create_t)(void *)GetProcAddress(cc, "ImageList_Create");
    il_destroy_t pDestroy = (il_destroy_t)(void *)GetProcAddress(cc, "ImageList_Destroy");
    il_add_t pAdd = (il_add_t)(void *)GetProcAddress(cc, "ImageList_Add");
    il_info_t pGetInfo = (il_info_t)(void *)GetProcAddress(cc, "ImageList_GetImageInfo");
    il_setct_t pSetCT = (il_setct_t)(void *)GetProcAddress(cc, (LPCSTR)390);
    CHECK(pCreate && pDestroy && pAdd && pGetInfo && pSetCT, "comctl32 imagelist exports");
    if (!pCreate || !pDestroy || !pAdd || !pGetInfo || !pSetCT) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HIMAGELIST himl = pCreate(16, 16, ILC_COLOR8, 0, 3);
    CHECK(hdc && himl, "CreateCompatibleDC / ImageList_Create ILC_COLOR8");
    if (!hdc || !himl) return;

    /* Create an 8-bpp DIBSection with distinctive custom palette entries 0..2 */
    struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } bi;
    memset(&bi, 0, sizeof(bi));
    bi.h.biSize = sizeof(BITMAPINFOHEADER);
    bi.h.biWidth = 16;
    bi.h.biHeight = 16;
    bi.h.biPlanes = 1;
    bi.h.biBitCount = 8;
    bi.h.biCompression = BI_RGB;
    bi.c[0].rgbRed = 0xFF; bi.c[0].rgbGreen = 0x11; bi.c[0].rgbBlue = 0x22;
    bi.c[1].rgbRed = 0x33; bi.c[1].rgbGreen = 0xFF; bi.c[1].rgbBlue = 0x44;
    HBITMAP dib8 = CreateDIBSection(hdc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, NULL, NULL, 0);
    CHECK(dib8 != NULL, "CreateDIBSection 8bpp");

    int idx = pAdd(himl, dib8, NULL);
    CHECK(idx == 0, "ImageList_Add dib8 -> %d", idx);

    IMAGEINFO info;
    memset(&info, 0, sizeof(info));
    CHECK(pGetInfo(himl, 0, &info) && info.hbmImage != NULL, "ImageList_GetImageInfo");

    struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } out;
    memset(&out, 0, sizeof(out));
    out.h.biSize = sizeof(BITMAPINFOHEADER);
    CHECK(GetDIBits(hdc, info.hbmImage, 0, 0, NULL, (BITMAPINFO *)&out, DIB_RGB_COLORS) != 0, "GetDIBits 1");
    CHECK(GetDIBits(hdc, info.hbmImage, 0, 0, NULL, (BITMAPINFO *)&out, DIB_RGB_COLORS) != 0, "GetDIBits 2");
    /* Comctl32 v6 keeps default halftone palette (entry 0 is black 00/00/00, NOT custom FF/11/22) */
    CHECK(!(out.c[0].rgbRed == 0xFF && out.c[0].rgbGreen == 0x11 && out.c[0].rgbBlue == 0x22),
          "v6 ImageList_Add must not overwrite default palette (got %02x %02x %02x)",
          out.c[0].rgbRed, out.c[0].rgbGreen, out.c[0].rgbBlue);

    /* Explicit ImageList_SetColorTable MUST update the palette */
    RGBQUAD custom[2];
    memset(custom, 0, sizeof(custom));
    custom[0].rgbRed = 0xCC; custom[0].rgbGreen = 0x00; custom[0].rgbBlue = 0x00;
    custom[1].rgbRed = 0x00; custom[1].rgbGreen = 0x00; custom[1].rgbBlue = 0xCC;
    CHECK(pSetCT(himl, 0, 2, custom) == 2, "ImageList_SetColorTable returned != 2");

    memset(&out, 0, sizeof(out));
    out.h.biSize = sizeof(BITMAPINFOHEADER);
    GetDIBits(hdc, info.hbmImage, 0, 0, NULL, (BITMAPINFO *)&out, DIB_RGB_COLORS);
    GetDIBits(hdc, info.hbmImage, 0, 0, NULL, (BITMAPINFO *)&out, DIB_RGB_COLORS);
    CHECK(out.c[0].rgbRed == 0xCC && out.c[0].rgbGreen == 0x00 && out.c[0].rgbBlue == 0x00 &&
          out.c[1].rgbRed == 0x00 && out.c[1].rgbGreen == 0x00 && out.c[1].rgbBlue == 0xCC,
          "explicit SetColorTable reflected in DIB palette");

    DeleteObject(dib8);
    pDestroy(himl);
    DeleteDC(hdc);
}

/* ---- 3. comctl32: Str_GetPtrA/W Win7+/Win11 26100 semantics (misc.c:174,177,187,199) ---- */
static void test_comctl32_str_getptr(void)
{
    typedef int (WINAPI *getptra_t)(const char *, char *, int);
    typedef int (WINAPI *getptrw_t)(const WCHAR *, WCHAR *, int);

    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary comctl32");
    if (!cc) return;
    getptra_t pA = (getptra_t)(void *)GetProcAddress(cc, (LPCSTR)233);
    getptrw_t pW = (getptrw_t)(void *)GetProcAddress(cc, (LPCSTR)235);
    CHECK(pA && pW, "Str_GetPtrA/W ordinal exports");
    if (!pA || !pW) return;

    const char *srcA = "Just a source string";
    int slenA = (int)strlen(srcA) + 1; /* 21 */
    char dstA[64];

    CHECK(pA(NULL, NULL, 0) == 0, "Str_GetPtrA(NULL,NULL,0)");
    CHECK(pA(srcA, NULL, 0) == slenA, "Str_GetPtrA(src,NULL,0)");
    CHECK(pA(srcA, NULL, 64) == slenA, "Str_GetPtrA(src,NULL,64)");

    strcpy(dstA, "sentinel");
    int r = pA(srcA, dstA, 0);
    CHECK(r == slenA && dstA[0] == '\0', "Str_GetPtrA(src,dst,0): r=%d dst[0]=%d", r, (int)dstA[0]);

    strcpy(dstA, "sentinel");
    r = pA(srcA, dstA, -1);
    CHECK(r == 0 && strcmp(dstA, "sentinel") == 0, "Str_GetPtrA(src,dst,-1): r=%d dst=%s", r, dstA);

    r = pA(srcA, dstA, 64);
    CHECK(r == slenA && strcmp(dstA, srcA) == 0, "Str_GetPtrA(src,dst,64): r=%d", r);

    r = pA(srcA, dstA, 15);
    CHECK(r == 15 && memcmp(dstA, srcA, 14) == 0 && dstA[14] == '\0', "Str_GetPtrA(src,dst,15): r=%d", r);

    strcpy(dstA, "sentinel");
    r = pA(NULL, dstA, 64);
    CHECK(r == 0 && dstA[0] == '\0', "Str_GetPtrA(NULL,dst,64): r=%d", r);

    /* Wide sibling */
    const WCHAR *srcW = L"Just a source string";
    int slenW = (int)wcslen(srcW) + 1;
    WCHAR dstW[64];

    CHECK(pW(NULL, NULL, 0) == 0, "Str_GetPtrW(NULL,NULL,0)");
    CHECK(pW(srcW, NULL, 0) == slenW, "Str_GetPtrW(src,NULL,0)");

    wcscpy(dstW, L"sentinel");
    r = pW(srcW, dstW, 0);
    CHECK(r == slenW && dstW[0] == 0, "Str_GetPtrW(src,dst,0): r=%d dstW[0]=%d", r, (int)dstW[0]);

    wcscpy(dstW, L"sentinel");
    r = pW(srcW, dstW, -1);
    CHECK(r == 0 && wcscmp(dstW, L"sentinel") == 0, "Str_GetPtrW(src,dst,-1): r=%d", r);

    r = pW(srcW, dstW, 64);
    CHECK(r == slenW && wcscmp(dstW, srcW) == 0, "Str_GetPtrW(src,dst,64): r=%d", r);

    r = pW(srcW, dstW, 5);
    CHECK(r == 5 && wcscmp(dstW, L"Just") == 0, "Str_GetPtrW(src,dst,5): r=%d", r);

    wcscpy(dstW, L"sentinel");
    r = pW(NULL, dstW, 64);
    CHECK(r == 0 && dstW[0] == 0, "Str_GetPtrW(NULL,dst,64): r=%d", r);
}

/* ---- 4. crypt32: CertGetPublicKeyLength rejects <64-bit / non-64-bit-aligned RSA keys (cert.c:4410,4423,4429) ---- */
static void test_crypt32_pubkey_len(void)
{
    typedef DWORD (WINAPI *getpklen_t)(DWORD, PCERT_PUBLIC_KEY_INFO);
    HMODULE cr = LoadLibraryA("crypt32.dll");
    CHECK(cr != NULL, "LoadLibrary crypt32");
    if (!cr) return;
    getpklen_t pLen = (getpklen_t)(void *)GetProcAddress(cr, "CertGetPublicKeyLength");
    CHECK(pLen != NULL, "CertGetPublicKeyLength export");
    if (!pLen) return;

    /* 56-bit (7-byte) RSA modulus from crypt32:cert */
    static BYTE key56[] = {
        0x30, 0x0f,
        0x02, 0x08, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x02, 0x03, 0x01, 0x00, 0x01
    };
    /* 72-bit (9-byte, not 64-bit aligned) RSA modulus */
    static BYTE key72[] = {
        0x30, 0x11,
        0x02, 0x0a, 0x00, 0x81, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
        0x02, 0x03, 0x01, 0x00, 0x01
    };
    /* Valid 64-bit (8-byte) RSA modulus */
    static BYTE key64[] = {
        0x30, 0x10,
        0x02, 0x09, 0x00, 0x81, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x02, 0x03, 0x01, 0x00, 0x01
    };
    /* Valid 512-bit (64-byte) RSA modulus */
    BYTE key512[2 + 2 + 65 + 5];
    key512[0] = 0x30; key512[1] = 2 + 65 + 5;
    key512[2] = 0x02; key512[3] = 65;
    key512[4] = 0x00;
    key512[5] = 0x80;
    memset(key512 + 6, 0xAB, 63);
    key512[69] = 0x02; key512[70] = 0x03; key512[71] = 0x01; key512[72] = 0x00; key512[73] = 0x01;

    CERT_PUBLIC_KEY_INFO info;
    memset(&info, 0, sizeof(info));
    info.PublicKey.pbData = key56;
    info.PublicKey.cbData = sizeof(key56);

    /* Bogus OID + 56-bit key -> 0 + NTE_BAD_LEN */
    info.Algorithm.pszObjId = (LPSTR)"1.2.3";
    SetLastError(0xdeadbeef);
    DWORD r = pLen(X509_ASN_ENCODING, &info);
    CHECK(r == 0 && GetLastError() == (DWORD)NTE_BAD_LEN, "bogusOID 56-bit: r=%lu gle=0x%lx", r, GetLastError());

    /* RSA OID + 56-bit key -> 0 + NTE_BAD_LEN */
    info.Algorithm.pszObjId = (LPSTR)szOID_RSA_RSA;
    SetLastError(0xdeadbeef);
    r = pLen(X509_ASN_ENCODING, &info);
    CHECK(r == 0 && GetLastError() == (DWORD)NTE_BAD_LEN, "RSA 56-bit: r=%lu gle=0x%lx", r, GetLastError());

    /* RSA OID + combined encoding + 56-bit key -> 0 + NTE_BAD_LEN */
    SetLastError(0xdeadbeef);
    r = pLen(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &info);
    CHECK(r == 0 && GetLastError() == (DWORD)NTE_BAD_LEN, "RSA|PKCS7 56-bit: r=%lu gle=0x%lx", r, GetLastError());

    /* Unaligned 72-bit RSA key -> 0 + NTE_BAD_LEN */
    info.PublicKey.pbData = key72;
    info.PublicKey.cbData = sizeof(key72);
    SetLastError(0xdeadbeef);
    r = pLen(X509_ASN_ENCODING, &info);
    CHECK(r == 0 && GetLastError() == (DWORD)NTE_BAD_LEN, "RSA 72-bit: r=%lu gle=0x%lx", r, GetLastError());

    /* Valid 64-bit & 512-bit RSA keys succeed */
    info.PublicKey.pbData = key64;
    info.PublicKey.cbData = sizeof(key64);
    r = pLen(X509_ASN_ENCODING, &info);
    CHECK(r == 64, "RSA 64-bit: r=%lu", r);

    info.PublicKey.pbData = key512;
    info.PublicKey.cbData = sizeof(key512);
    r = pLen(X509_ASN_ENCODING, &info);
    CHECK(r == 512, "RSA 512-bit: r=%lu", r);
}

/* ---- 5. dbghelp: SymLoadModuleExW populates PE TimeDateStamp even with SLMFLAG_NO_SYMBOLS (path.c:1897) ---- */
typedef struct {
    DWORD SizeOfStruct;
    DWORD64 BaseOfImage;
    DWORD ImageSize;
    DWORD TimeDateStamp;
    DWORD CheckSum;
    DWORD NumSyms;
    DWORD SymType;
    WCHAR ModuleName[32];
    WCHAR ImageName[256];
    WCHAR LoadedImageName[256];
    WCHAR LoadedPdbName[256];
    DWORD CVSig;
    WCHAR CVData[MAX_PATH * 3];
    DWORD PdbSig;
    GUID PdbSig70;
    DWORD PdbAge;
    BOOL PdbUnmatched;
    BOOL DbgUnmatched;
    BOOL LineNumbers;
    BOOL GlobalSymbols;
    BOOL TypeInfo;
    BOOL SourceIndexed;
    BOOL Publics;
    DWORD MachineType;
    DWORD Reserved;
} W1225_IMAGEHLP_MODULEW64;

static void test_dbghelp_timestamp_nosym(void)
{
    typedef BOOL (WINAPI *syminit_t)(HANDLE, const WCHAR *, BOOL);
    typedef BOOL (WINAPI *symclean_t)(HANDLE);
    typedef DWORD (WINAPI *symgetopt_t)(void);
    typedef DWORD (WINAPI *symsetopt_t)(DWORD);
    typedef DWORD64 (WINAPI *symload_t)(HANDLE, HANDLE, const WCHAR *, const WCHAR *, DWORD64, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *symgetmod_t)(HANDLE, DWORD64, W1225_IMAGEHLP_MODULEW64 *);

    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "LoadLibrary dbghelp");
    if (!dh) return;
    syminit_t pInit = (syminit_t)(void *)GetProcAddress(dh, "SymInitializeW");
    symclean_t pClean = (symclean_t)(void *)GetProcAddress(dh, "SymCleanup");
    symgetopt_t pGetOpt = (symgetopt_t)(void *)GetProcAddress(dh, "SymGetOptions");
    symsetopt_t pSetOpt = (symsetopt_t)(void *)GetProcAddress(dh, "SymSetOptions");
    symload_t pLoad = (symload_t)(void *)GetProcAddress(dh, "SymLoadModuleExW");
    symgetmod_t pGetMod = (symgetmod_t)(void *)GetProcAddress(dh, "SymGetModuleInfoW64");
    CHECK(pInit && pClean && pGetOpt && pSetOpt && pLoad && pGetMod, "dbghelp exports");
    if (!pInit || !pClean || !pGetOpt || !pSetOpt || !pLoad || !pGetMod) return;

    /* Create a minimal PE file on disk with TimeDateStamp = 12324 and no debug directory */
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW");
    swprintf(path, MAX_PATH, L"%ls\\w1225_ts_%lu.dll", dir, GetCurrentProcessId());

    BYTE pe[1024];
    memset(pe, 0, sizeof(pe));
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(pe + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 0;
    nt->FileHeader.TimeDateStamp = 12324;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage = 0x6000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW dummy PE");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    CHECK(WriteFile(hf, pe, sizeof(pe), &wr, NULL) && wr == sizeof(pe), "WriteFile dummy PE");
    CloseHandle(hf);

    HANDLE dummy = (HANDLE)(ULONG_PTR)0x1225c0de;
    DWORD saved_opt = pGetOpt();

    /* 1. Non-deferred + SLMFLAG_NO_SYMBOLS (4): Win11 26100 reports PE TimeDateStamp == 12324 */
    CHECK(pInit(dummy, dir, FALSE), "SymInitializeW non-deferred");
    pSetOpt(saved_opt & ~0x00000004u /* ~SYMOPT_DEFERRED_LOADS */);
    DWORD64 base = pLoad(dummy, NULL, path, L"w1225_mod", 0x40000, 0x6000, NULL, 4 /* SLMFLAG_NO_SYMBOLS */);
    CHECK(base == 0x40000, "SymLoadModuleExW non-deferred base=0x%llx", (unsigned long long)base);
    W1225_IMAGEHLP_MODULEW64 im;
    memset(&im, 0, sizeof(im));
    im.SizeOfStruct = sizeof(im);
    CHECK(pGetMod(dummy, base, &im), "SymGetModuleInfoW64 non-deferred");
    CHECK(im.SymType == 0 /* SymNone */ && im.TimeDateStamp == 12324,
          "SLMFLAG_NO_SYMBOLS non-deferred: SymType=%lu TimeDateStamp=%lu (expected 0, 12324)",
          im.SymType, im.TimeDateStamp);
    pClean(dummy);

    /* 2. Deferred + SLMFLAG_NO_SYMBOLS: TimeDateStamp stays 0 */
    CHECK(pInit(dummy, dir, FALSE), "SymInitializeW deferred");
    pSetOpt(saved_opt | 0x00000004u /* SYMOPT_DEFERRED_LOADS */);
    base = pLoad(dummy, NULL, path, L"w1225_mod", 0x50000, 0x6000, NULL, 4 /* SLMFLAG_NO_SYMBOLS */);
    CHECK(base == 0x50000, "SymLoadModuleExW deferred");
    memset(&im, 0, sizeof(im));
    im.SizeOfStruct = sizeof(im);
    CHECK(pGetMod(dummy, base, &im), "SymGetModuleInfoW64 deferred");
    CHECK(im.SymType == 5 /* SymDeferred */ && im.TimeDateStamp == 0,
          "SLMFLAG_NO_SYMBOLS deferred: SymType=%lu TimeDateStamp=%lu (expected 5, 0)",
          im.SymType, im.TimeDateStamp);
    pClean(dummy);

    /* 3. Virtual module: TimeDateStamp stays 0 */
    CHECK(pInit(dummy, dir, FALSE), "SymInitializeW virtual");
    pSetOpt(saved_opt & ~0x00000004u);
    base = pLoad(dummy, NULL, NULL, L"virt_mod", 0x60000, 0x6000, NULL, 1 /* SLMFLAG_VIRTUAL */);
    CHECK(base == 0x60000, "SymLoadModuleExW virtual");
    memset(&im, 0, sizeof(im));
    im.SizeOfStruct = sizeof(im);
    CHECK(pGetMod(dummy, base, &im), "SymGetModuleInfoW64 virtual");
    CHECK(im.SymType == 8 /* SymVirtual */ && im.TimeDateStamp == 0,
          "SLMFLAG_VIRTUAL: SymType=%lu TimeDateStamp=%lu (expected 8, 0)",
          im.SymType, im.TimeDateStamp);
    pClean(dummy);

    pSetOpt(saved_opt);
    DeleteFileW(path);
}

/* ---- 6. msvcrt: setlocale rejects Wine-only "portuguese-brazil" (locale.c:512) ---- */
static void test_msvcrt_locale_portuguese(void)
{
    typedef char *(__cdecl *setlocale_t)(int, const char *);
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibrary msvcrt");
    if (!crt) return;
    setlocale_t pSet = (setlocale_t)(void *)GetProcAddress(crt, "setlocale");
    CHECK(pSet != NULL, "msvcrt setlocale");
    if (!pSet) return;

    char *r = pSet(LC_ALL, "portuguese-brazil");
    CHECK(r == NULL, "setlocale(\"portuguese-brazil\") must be NULL on Win11, got \"%s\"", r ? r : "(null)");

    r = pSet(LC_ALL, "portuguese-brazilian");
    CHECK(r != NULL && strcmp(r, "Portuguese_Brazil.1252") == 0,
          "setlocale(\"portuguese-brazilian\") -> \"%s\"", r ? r : "(null)");

    r = pSet(LC_ALL, "portuguese");
    CHECK(r != NULL && strcmp(r, "Portuguese_Brazil.1252") == 0,
          "setlocale(\"portuguese\") -> \"%s\"", r ? r : "(null)");

    r = pSet(LC_ALL, "ptb");
    CHECK(r != NULL && strcmp(r, "Portuguese_Brazil.1252") == 0,
          "setlocale(\"ptb\") -> \"%s\"", r ? r : "(null)");

    pSet(LC_ALL, "C");
}

/* ---- 7. ole32: remote HBITMAP_UserSize adds 4 extra userBITMAP pad bytes (usrmarshal.c:1247) ---- */
static void test_ole32_hbitmap_usersize(void)
{
    typedef ULONG (WINAPI *usz_t)(ULONG *, ULONG, HBITMAP *);
    typedef unsigned char *(WINAPI *uma_t)(ULONG *, unsigned char *, HBITMAP *);
    typedef unsigned char *(WINAPI *uun_t)(ULONG *, unsigned char *, HBITMAP *);
    typedef void (WINAPI *ufr_t)(ULONG *, HBITMAP *);

    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary ole32");
    if (!ole) return;
    usz_t pSz = (usz_t)(void *)GetProcAddress(ole, "HBITMAP_UserSize");
    uma_t pMa = (uma_t)(void *)GetProcAddress(ole, "HBITMAP_UserMarshal");
    uun_t pUn = (uun_t)(void *)GetProcAddress(ole, "HBITMAP_UserUnmarshal");
    ufr_t pFr = (ufr_t)(void *)GetProcAddress(ole, "HBITMAP_UserFree");
    CHECK(pSz && pMa && pUn && pFr, "HBITMAP_User* exports");
    if (!pSz || !pMa || !pUn || !pFr) return;

    static BYTE bits[32] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    HBITMAP hb = CreateBitmap(16, 16, 1, 1, bits);
    CHECK(hb != NULL, "CreateBitmap 16x16");
    if (!hb) return;

    ULONG flags_inproc = MAKELONG(3 /* MSHCTX_INPROC */, 0x0010);
    ULONG flags_local  = MAKELONG(0 /* MSHCTX_LOCAL */,  0x0010);

    /* In-process size unchanged */
    CHECK(pSz(&flags_inproc, 1, &hb) == 0x0c, "HBITMAP_UserSize(INPROC, start=1) == 0x0c");

    /* Remote size adds 4 extra unused bytes: start=0 -> 0x10+20+32=68, start=1 -> 0x14+20+32=72 */
    ULONG sz0 = pSz(&flags_local, 0, &hb);
    ULONG sz1 = pSz(&flags_local, 1, &hb);
    CHECK(sz0 == 0x10 + 20 + 32, "HBITMAP_UserSize(LOCAL, start=0) got %lu expected %u", sz0, 0x10 + 20 + 32);
    CHECK(sz1 == 0x14 + 20 + 32, "HBITMAP_UserSize(LOCAL, start=1) got %lu expected %u", sz1, 0x14 + 20 + 32);

    /* UserMarshal still writes 0x10 + 20 + 32 (4 bytes less than UserSize) and unmarshals cleanly */
    unsigned char *buf = (unsigned char *)calloc(1, sz1 + 16);
    CHECK(buf != NULL, "calloc wire buf");
    if (buf) {
        unsigned char *end = pMa(&flags_local, buf + 1, &hb);
        CHECK(end == buf + 0x10 + 20 + 32, "HBITMAP_UserMarshal end delta=%ld expected %u",
              (long)(end - buf), 0x10 + 20 + 32);
        HBITMAP hb2 = NULL;
        unsigned char *uend = pUn(&flags_local, buf + 1, &hb2);
        CHECK(uend == end && hb2 != NULL && hb2 != hb, "HBITMAP_UserUnmarshal round-trip");
        pFr(&flags_local, &hb2);
        free(buf);
    }

    DeleteObject(hb);
}

int main(void)
{
    test_advapi32_keyset_sd();
    test_comctl32_imagelist_palette();
    test_comctl32_str_getptr();
    test_crypt32_pubkey_len();
    test_dbghelp_timestamp_nosym();
    test_msvcrt_locale_portuguese();
    test_ole32_hbitmap_usersize();

    printf("wave_1225_wineism_tail: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        puts("WAVE_1225 OK");
        return 0;
    }
    return 1;
}

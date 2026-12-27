/*
 * Wave 1397 regression test: Hunt-3D Code Unification & Active Bug Fixes
 * (sid.h, random.h, poll_eintr.h, pe_view.h, winhttp guest_probe.h)
 * + Hunt-3E p2_web_script_classes.cpp RegExp global scaling & Win11 parity.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oaidl.h>
#include <oleauto.h>
#include <sddl.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <rpc.h>
#include <activscp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

#define DEF_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    static const GUID name = { l, w1, w2, { b1, b2, b3, b4, b5, b6, b7, b8 } }

DEF_GUID(kCLSID_VBScriptRegExp, 0x3F4DACA4, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
DEF_GUID(kCLSID_JScript,        0xF414C260, 0x6AC0, 0x11CF, 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58);
DEF_GUID(kIID_IRegExp2,         0x3F4DACB0, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
DEF_GUID(kIID_IMatch2,          0x3F4DACB1, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
DEF_GUID(kIID_IMatchColl2,      0x3F4DACB2, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
#ifdef _WIN64
DEF_GUID(kIID_IActiveScriptParse, 0xC7EF7658, 0xE1EE, 0x480E, 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17);
#else
DEF_GUID(kIID_IActiveScriptParse, 0xBB1A2AE2, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
#endif

typedef struct IRegExp2_c IRegExp2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRegExp2_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRegExp2_c *);
    ULONG   (WINAPI *Release)(IRegExp2_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IRegExp2_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IRegExp2_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IRegExp2_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IRegExp2_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Pattern)(IRegExp2_c *, BSTR *);
    HRESULT (WINAPI *put_Pattern)(IRegExp2_c *, BSTR);
    HRESULT (WINAPI *get_IgnoreCase)(IRegExp2_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_IgnoreCase)(IRegExp2_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Global)(IRegExp2_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_Global)(IRegExp2_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Multiline)(IRegExp2_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_Multiline)(IRegExp2_c *, VARIANT_BOOL);
    HRESULT (WINAPI *Execute)(IRegExp2_c *, BSTR, IDispatch **);
    HRESULT (WINAPI *Test)(IRegExp2_c *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *Replace)(IRegExp2_c *, BSTR, VARIANT, BSTR *);
} IRegExp2Vtbl_c;
struct IRegExp2_c { const IRegExp2Vtbl_c *lpVtbl; };

typedef struct IMatchColl2_c IMatchColl2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMatchColl2_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMatchColl2_c *);
    ULONG   (WINAPI *Release)(IMatchColl2_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMatchColl2_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMatchColl2_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IMatchColl2_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMatchColl2_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Item)(IMatchColl2_c *, LONG, IDispatch **);
    HRESULT (WINAPI *get_Count)(IMatchColl2_c *, LONG *);
    HRESULT (WINAPI *get__NewEnum)(IMatchColl2_c *, IUnknown **);
} IMatchColl2Vtbl_c;
struct IMatchColl2_c { const IMatchColl2Vtbl_c *lpVtbl; };

typedef struct IMatch2_c IMatch2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMatch2_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMatch2_c *);
    ULONG   (WINAPI *Release)(IMatch2_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMatch2_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMatch2_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IMatch2_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMatch2_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Value)(IMatch2_c *, BSTR *);
    HRESULT (WINAPI *get_FirstIndex)(IMatch2_c *, LONG *);
    HRESULT (WINAPI *get_Length)(IMatch2_c *, LONG *);
    HRESULT (WINAPI *get_SubMatches)(IMatch2_c *, IDispatch **);
} IMatch2Vtbl_c;
struct IMatch2_c { const IMatch2Vtbl_c *lpVtbl; };

/* =========================================================================
 * 1. Hunt-3D P1-6: Shared SID parser (adsldpc + security_sd)
 * ========================================================================= */
static void test_sid_parser(void)
{
    /* advapi32 ConvertStringSidToSidW/A parity */
    PSID ps = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-5-18", &ps) && ps && IsValidSid(ps), "S-1-5-18");
    if (ps) { LocalFree(ps); ps = NULL; }

    /* Leading zero in SID subauth MUST stay decimal (10, NOT octal 8) */
    CHECK(ConvertStringSidToSidA("S-1-5-010", &ps) && ps, "S-1-5-010");
    if (ps) {
        DWORD sub = 0;
        memcpy(&sub, (const BYTE *)ps + 8, 4);
        CHECK(sub == 10u, "S-1-5-010 decimal expected 10, got %lu", (unsigned long)sub);
        LocalFree(ps); ps = NULL;
    }

    /* Hex components & lowercase s- */
    CHECK(ConvertStringSidToSidA("s-0x1-0XC-0x1a", &ps) && ps, "s-0x1-0XC-0x1a");
    if (ps) {
        const BYTE *b = (const BYTE *)ps;
        DWORD sub = 0;
        memcpy(&sub, b + 8, 4);
        CHECK(b[0] == 1 && b[1] == 1 && b[7] == 12 && sub == 26u, "hex SID bytes");
        LocalFree(ps); ps = NULL;
    }

    /* Win11 ConvertStringSidToSid preserves arbitrary byte rev (S-2-1-0) and rejects >=256 */
    CHECK(ConvertStringSidToSidW(L"S-2-1-0", &ps) && ps && ((const BYTE *)ps)[0] == 2, "S-2-1-0");
    if (ps) { LocalFree(ps); ps = NULL; }
    CHECK(!ConvertStringSidToSidW(L"S-257-1-0", &ps) && GetLastError() == ERROR_INVALID_SID, "S-257-1-0 rejected");
    CHECK(!ConvertStringSidToSidW(L"S-1-5", &ps) && GetLastError() == ERROR_INVALID_SID, "S-1-5 no subauth");
    CHECK(!ConvertStringSidToSidW(L"S-1-5-18-", &ps) && GetLastError() == ERROR_INVALID_SID, "trailing dash");
    CHECK(!ConvertStringSidToSidW(L"S-1-5-18x", &ps) && GetLastError() == ERROR_INVALID_SID, "trailing char");
    CHECK(!ConvertStringSidToSidW(L"S-1-5--1", &ps) && GetLastError() == ERROR_INVALID_SID, "negative subauth");

    /* adsldpc ConvertU2TrusteeToSid (exercises strict tt_sid_parse_w bug fixes) */
    HMODULE hads = LoadLibraryA("adsldpc.dll");
    CHECK(hads != NULL, "LoadLibrary adsldpc.dll");
    if (hads) {
        typedef HRESULT (WINAPI *conv_t)(const WCHAR *, void *, const WCHAR *, BYTE **, DWORD *);
        typedef BOOL (WINAPI *free_t)(void *);
        conv_t pConv = (conv_t)GetProcAddress(hads, "ConvertU2TrusteeToSid");
        free_t pFree = (free_t)GetProcAddress(hads, "FreeADsMem");
        CHECK(pConv != NULL && pFree != NULL, "adsldpc exports");
        if (pConv && pFree) {
            BYTE *sid = NULL;
            DWORD slen = 0;

            /* Valid decimal, hex authority/subauth, leading-zero decimal, 48-bit authority, 15 subauths */
            CHECK(pConv(NULL, NULL, L"S-1-5-010", &sid, &slen) == S_OK && sid && slen == 12, "ads S-1-5-010");
            if (sid) {
                DWORD sub = 0;
                memcpy(&sub, sid + 8, 4);
                CHECK(sid[0] == 1 && sid[1] == 1 && sid[7] == 5 && sub == 10u, "ads decimal 010 -> 10 (got %lu)", (unsigned long)sub);
                pFree(sid); sid = NULL;
            }

            CHECK(pConv(NULL, NULL, L"S-1-0x10203040506-0x12", &sid, &slen) == S_OK && sid && slen == 12, "ads 48-bit hex auth");
            if (sid) {
                DWORD sub = 0;
                memcpy(&sub, sid + 8, 4);
                CHECK(sid[2] == 1 && sid[3] == 2 && sid[4] == 3 && sid[5] == 4 && sid[6] == 5 && sid[7] == 6 && sub == 0x12u,
                      "ads 48-bit auth bytes");
                pFree(sid); sid = NULL;
            }

            CHECK(pConv(NULL, NULL, L"S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15", &sid, &slen) == S_OK && sid && slen == 68,
                  "ads 15 subauths");
            if (sid) { pFree(sid); sid = NULL; }

            /* Fixed bugs: all of these MUST be rejected */
            const WCHAR *bad_sids[] = {
                L"S-1-5",                                              /* 0 subauths */
                L"S-0-5-18",                                           /* revision != 1 */
                L"S-2-1-0",                                            /* revision != 1 */
                L"S-257-1-0",                                          /* revision overflow */
                L"S-1-0x1000000000000-1",                              /* 48-bit authority overflow */
                L"S-1-5-4294967296",                                   /* 32-bit subauth overflow */
                L"S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",       /* 16 subauths > 15 */
                L"S-1-5--1",                                           /* negative subauth */
                L"S-1-5-",                                             /* trailing dash */
                L"S- 1-5-18",                                          /* leading space in number */
                L"S-1-5-+18",                                          /* leading plus */
                L"S-1-5-18abc",                                        /* trailing garbage */
                L"S-1-5-\x0131",                                       /* non-ASCII truncation */
            };
            for (size_t i = 0; i < sizeof(bad_sids) / sizeof(bad_sids[0]); i++) {
                sid = NULL; slen = 0;
                HRESULT hr = pConv(NULL, NULL, bad_sids[i], &sid, &slen);
                CHECK(FAILED(hr) && !sid, "ads bad SID #%zu rejected (hr=0x%08lx)", i, (unsigned long)hr);
                if (sid) pFree(sid);
            }
        }
        FreeLibrary(hads);
    }
}

/* =========================================================================
 * 2. Hunt-3D P1-1: tt_getrandom_full migrations (rpcrt4, crypto, mfplat, dnsapi)
 * ========================================================================= */
static void test_random_apis(void)
{
    UUID u1, u2;
    memset(&u1, 0, sizeof u1);
    memset(&u2, 0, sizeof u2);
    CHECK(UuidCreate(&u1) == RPC_S_OK, "UuidCreate 1");
    CHECK(UuidCreate(&u2) == RPC_S_OK, "UuidCreate 2");
    CHECK((u1.Data3 & 0xF000) == 0x4000 && (u1.Data4[0] & 0xC0) == 0x80, "UuidCreate v4 bits");
    CHECK(memcmp(&u1, &u2, sizeof u1) != 0, "UuidCreate distinct");

    UUID seq1, seq2;
    RPC_STATUS st1 = UuidCreateSequential(&seq1);
    RPC_STATUS st2 = UuidCreateSequential(&seq2);
    CHECK((st1 == RPC_S_OK || st1 == RPC_S_UUID_LOCAL_ONLY) && (st2 == RPC_S_OK || st2 == RPC_S_UUID_LOCAL_ONLY),
          "UuidCreateSequential status");
    CHECK((seq1.Data3 & 0xF000) == 0x1000 && memcmp(&seq1, &seq2, sizeof seq1) != 0, "UuidCreateSequential v1 distinct");

    HCRYPTPROV hp = 0;
    CHECK(CryptAcquireContextA(&hp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "CryptAcquireContext");
    if (hp) {
        BYTE b1[64], b2[64];
        memset(b1, 0, sizeof b1); memset(b2, 0, sizeof b2);
        CHECK(CryptGenRandom(hp, sizeof b1, b1) && CryptGenRandom(hp, sizeof b2, b2), "CryptGenRandom");
        CHECK(memcmp(b1, b2, sizeof b1) != 0, "CryptGenRandom distinct");
        CryptReleaseContext(hp, 0);
    }

    BYTE cng1[64], cng2[64];
    memset(cng1, 0, sizeof cng1); memset(cng2, 0, sizeof cng2);
    CHECK(BCryptGenRandom(NULL, cng1, sizeof cng1, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0, "BCryptGenRandom 1");
    CHECK(BCryptGenRandom(NULL, cng2, sizeof cng2, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0, "BCryptGenRandom 2");
    CHECK(memcmp(cng1, cng2, sizeof cng1) != 0, "BCryptGenRandom distinct");

    HMODULE hmf = LoadLibraryA("mfplat.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *mf_rnd_t)(BYTE *, DWORD);
        mf_rnd_t pRnd = (mf_rnd_t)GetProcAddress(hmf, "MFGetRandomNumber");
        CHECK(pRnd != NULL, "MFGetRandomNumber export");
        if (pRnd) {
            BYTE r1[32] = {0}, r2[32] = {0};
            CHECK(pRnd(r1, sizeof r1) == S_OK && pRnd(r2, sizeof r2) == S_OK && memcmp(r1, r2, sizeof r1) != 0,
                  "MFGetRandomNumber distinct");
        }
        FreeLibrary(hmf);
    }
}

/* =========================================================================
 * 3. Hunt-3D P1-7: PE view/checksum unification (imagehlp, version, apphelp)
 * ========================================================================= */
static void wr16_le(BYTE *p, WORD v)  { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32_le(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static void test_pe_helpers(void)
{
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    DWORD dl = GetTempPathW(MAX_PATH, tmp_dir);
    if (!dl || dl >= MAX_PATH - 40) wcscpy(tmp_dir, L"Z:\\tmp\\");

    /* Build a minimal valid PE64 image on disk and verify ImageAddCertificate checksum matches CheckSumMappedFile */
    BYTE pe[1024];
    memset(pe, 0, sizeof pe);
    wr16_le(pe + 0, 0x5A4Du);             /* MZ */
    wr32_le(pe + 0x3C, 0x80u);            /* e_lfanew */
    wr32_le(pe + 0x80, 0x00004550u);      /* PE\0\0 */
    wr16_le(pe + 0x84, 0x8664u);          /* Machine = AMD64 */
    wr16_le(pe + 0x86, 1u);               /* NumberOfSections */
    wr16_le(pe + 0x94, 0xF0u);            /* SizeOfOptionalHeader (112 + 16*8) */
    wr16_le(pe + 0x96, 0x0022u);          /* Characteristics */
    wr16_le(pe + 0x98, 0x020Bu);          /* PE32+ Magic */
    wr32_le(pe + 0x98 + 56, 0x2000u);     /* SizeOfImage */
    wr32_le(pe + 0x98 + 60, 0x200u);      /* SizeOfHeaders */
    wr32_le(pe + 0x98 + 64, 0xDEADBEEFu); /* Initial stale CheckSum */
    wr16_le(pe + 0x98 + 68, 3u);          /* Subsystem = CUI */
    wr32_le(pe + 0x98 + 108, 16u);        /* NumberOfRvaAndSizes */
    /* Section 0 at 0x98 + 0xF0 = 0x188 */
    memcpy(pe + 0x188, ".text\0\0\0", 8);
    wr32_le(pe + 0x188 + 8,  0x200u);     /* VirtualSize */
    wr32_le(pe + 0x188 + 12, 0x1000u);    /* VirtualAddress */
    wr32_le(pe + 0x188 + 16, 0x200u);     /* SizeOfRawData */
    wr32_le(pe + 0x188 + 20, 0x200u);     /* PointerToRawData */
    for (int i = 0; i < 0x200; i++) pe[0x200 + i] = (BYTE)(i * 7 + 3);

    /* If prefix temp dir is read-only under bwrap, fall back to Z:\tmp\ */
    swprintf(path, MAX_PATH, L"%ls\\w1397_pe64_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        wcscpy(tmp_dir, L"Z:\\tmp");
        swprintf(path, MAX_PATH, L"%ls\\w1397_pe64_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
        hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW PE64");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(hf, pe, sizeof pe, &wr, NULL) && wr == sizeof pe, "WriteFile PE64");

        HMODULE himg = LoadLibraryA("imagehlp.dll");
        HMODULE hdbg = LoadLibraryA("dbghelp.dll");
        if (himg && hdbg) {
            typedef BOOL (WINAPI *add_cert_t)(HANDLE, void *, DWORD *);
            typedef void *(WINAPI *chk_t)(void *, DWORD, DWORD *, DWORD *);
            add_cert_t pAdd = (add_cert_t)GetProcAddress(himg, "ImageAddCertificate");
            chk_t pChk = (chk_t)GetProcAddress(himg, "CheckSumMappedFile");   /* dbghelp.dll has none */
            CHECK(pAdd && pChk, "imagehlp/dbghelp exports");
            if (pAdd && pChk) {
                struct { DWORD len; WORD rev; WORD type; BYTE data[16]; } cert;
                cert.len = sizeof(cert);
                cert.rev = 0x0200;
                cert.type = 2; /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */
                memset(cert.data, 0x5A, sizeof cert.data);
                DWORD idx = 99;
                CHECK(pAdd(hf, &cert, &idx) && idx == 0, "ImageAddCertificate");

                DWORD fsz = GetFileSize(hf, NULL);
                CHECK(fsz > sizeof pe, "PE grew after cert");
                BYTE *buf = (BYTE *)malloc(fsz);
                if (buf) {
                    DWORD rd = 0;
                    SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                    CHECK(ReadFile(hf, buf, fsz, &rd, NULL) && rd == fsz, "ReadFile updated PE");
                    DWORD hdr_sum = 0, calc_sum = 0;
                    CHECK(pChk(buf, fsz, &hdr_sum, &calc_sum) != NULL, "CheckSumMappedFile");
                    CHECK(hdr_sum == calc_sum && hdr_sum != 0xDEADBEEFu,
                          "imagehlp checksum matches CheckSumMappedFile (hdr=0x%08lx calc=0x%08lx)",
                          (unsigned long)hdr_sum, (unsigned long)calc_sum);
                    free(buf);
                }
            }
        }
        if (hdbg) FreeLibrary(hdbg);
        if (himg) FreeLibrary(himg);
        CloseHandle(hf);

        /* apphelp!SdbGetFileImageType: PE64 = 4, PE32 = 3, NE = 2, DOS = 1 */
        HMODULE happ = LoadLibraryA("apphelp.dll");
        if (happ) {
            typedef DWORD (WINAPI *img_type_t)(LPCWSTR);
            img_type_t pType = (img_type_t)GetProcAddress(happ, "SdbGetFileImageType");
            CHECK(pType != NULL, "SdbGetFileImageType export");
            if (pType) {
                CHECK(pType(path) == 4u, "SdbGetFileImageType PE64 == 4 (got %lu)", (unsigned long)pType(path));

                /* Minimal 88-byte COFF-only PE32 (no optional header) must still return 3 */
                BYTE min_pe32[88];
                memset(min_pe32, 0, sizeof min_pe32);
                wr16_le(min_pe32, 0x5A4Du);
                wr32_le(min_pe32 + 0x3C, 64u);
                wr32_le(min_pe32 + 64, 0x00004550u);
                wr16_le(min_pe32 + 68, 0x014Cu);
                WCHAR p2[MAX_PATH];
                swprintf(p2, MAX_PATH, L"%ls\\w1397_min32_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
                HANDLE h2 = CreateFileW(p2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (h2 != INVALID_HANDLE_VALUE) {
                    WriteFile(h2, min_pe32, sizeof min_pe32, &wr, NULL);
                    CloseHandle(h2);
                    CHECK(pType(p2) == 3u, "SdbGetFileImageType minimal PE32 == 3 (got %lu)", (unsigned long)pType(p2));
                    DeleteFileW(p2);
                }

                /* NE (Win16) must return 2 */
                wr32_le(min_pe32 + 64, 0x0000454Eu);
                h2 = CreateFileW(p2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (h2 != INVALID_HANDLE_VALUE) {
                    WriteFile(h2, min_pe32, sizeof min_pe32, &wr, NULL);
                    CloseHandle(h2);
                    CHECK(pType(p2) == 2u, "SdbGetFileImageType NE == 2 (got %lu)", (unsigned long)pType(p2));
                    DeleteFileW(p2);
                }
            }
            FreeLibrary(happ);
        }
        DeleteFileW(path);
    }

    /* version.dll: exercise read_version_resource via GetFileVersionInfoSizeW on kernel32.dll */
    DWORD vh = 0;
    DWORD vsz = GetFileVersionInfoSizeW(L"kernel32.dll", &vh);
    CHECK(vsz > 0, "GetFileVersionInfoSizeW kernel32.dll");
}

/* =========================================================================
 * 4. Hunt-3D P2-13: winhttp read_guest_wstr_u8 (WinHttpGetProxyForUrl)
 * ========================================================================= */
static void test_winhttp_probe(void)
{
    HINTERNET h = WinHttpOpen(L"w1397/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(h != NULL, "WinHttpOpen");
    if (!h) return;

    WINHTTP_AUTOPROXY_OPTIONS opts;
    memset(&opts, 0, sizeof opts);
    opts.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
    opts.lpszAutoConfigUrl = L"http://127.0.0.1:1/nonexistent.pac";
    WINHTTP_PROXY_INFO info;
    memset(&info, 0, sizeof info);

    /* Unmapped URL pointer must cleanly return ERROR_INVALID_PARAMETER without crashing */
    SetLastError(0);
    CHECK(!WinHttpGetProxyForUrl(h, (LPCWSTR)(ULONG_PTR)0x1234, &opts, &info) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpGetProxyForUrl bad ptr");

    /* Uncapped (>32768 WCHAR) URL must NOT be rejected with ERROR_INVALID_PARAMETER;
     * it proceeds to PAC download and fails cleanly with ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT (12167). */
    WCHAR *huge = (WCHAR *)malloc(33000 * sizeof(WCHAR));
    CHECK(huge != NULL, "malloc huge URL");
    if (huge) {
        memcpy(huge, L"http://example.invalid/", 23 * sizeof(WCHAR));
        for (int i = 23; i < 32900; i++) huge[i] = L'a';
        huge[32900] = 0;
        SetLastError(0);
        BOOL ok = WinHttpGetProxyForUrl(h, huge, &opts, &info);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT,
              "WinHttpGetProxyForUrl >32K URL proceeds to PAC download (ok=%d gle=%lu)", ok, (unsigned long)gle);
        if (info.lpszProxy) GlobalFree(info.lpszProxy);
        if (info.lpszProxyBypass) GlobalFree(info.lpszProxyBypass);
        free(huge);
    }
    WinHttpCloseHandle(h);
}

/* =========================================================================
 * 5. Hunt-3E P1-9: VBScript.RegExp & JScript RegExp scaling + Win11 parity
 * ========================================================================= */
static void check_vbs_matches(IRegExp2_c *re, const WCHAR *pat, VARIANT_BOOL gl, VARIANT_BOOL ic, VARIANT_BOOL ml,
                              const WCHAR *src, LONG want_cnt, const LONG *want_idx, const char *label)
{
    BSTR bp = SysAllocString(pat);
    BSTR bs = SysAllocString(src);
    re->lpVtbl->put_Pattern(re, bp);
    re->lpVtbl->put_Global(re, gl);
    re->lpVtbl->put_IgnoreCase(re, ic);
    re->lpVtbl->put_Multiline(re, ml);
    IDispatch *mcd = NULL;
    HRESULT hr = re->lpVtbl->Execute(re, bs, &mcd);
    CHECK(hr == S_OK && mcd != NULL, "%s: Execute hr=0x%08lx", label, (unsigned long)hr);
    if (mcd) {
        IMatchColl2_c *mc = NULL;
        if (IDispatch_QueryInterface(mcd, &kIID_IMatchColl2, (void **)&mc) == S_OK && mc) {
            LONG cnt = -1;
            mc->lpVtbl->get_Count(mc, &cnt);
            CHECK(cnt == want_cnt, "%s: count=%ld want=%ld", label, (long)cnt, (long)want_cnt);
            if (want_idx && cnt == want_cnt) {
                for (LONG i = 0; i < cnt; i++) {
                    IDispatch *md = NULL;
                    if (mc->lpVtbl->get_Item(mc, i, &md) == S_OK && md) {
                        IMatch2_c *m = NULL;
                        if (IDispatch_QueryInterface(md, &kIID_IMatch2, (void **)&m) == S_OK && m) {
                            LONG fi = -1;
                            m->lpVtbl->get_FirstIndex(m, &fi);
                            CHECK(fi == want_idx[i], "%s[%ld]: FirstIndex=%ld want=%ld", label, (long)i, (long)fi, (long)want_idx[i]);
                            m->lpVtbl->Release(m);
                        }
                        IDispatch_Release(md);
                    }
                }
            }
            mc->lpVtbl->Release(mc);
        }
        IDispatch_Release(mcd);
    }
    SysFreeString(bp);
    SysFreeString(bs);
}

static void test_vbscript_regexp(void)
{
    IRegExp2_c *re = NULL;
    CHECK(CoCreateInstance(&kCLSID_VBScriptRegExp, NULL, CLSCTX_INPROC_SERVER, &kIID_IRegExp2, (void **)&re) == S_OK && re,
          "CoCreate VBScript.RegExp");
    if (!re) return;

    /* Zero-length matches & Multiline parity (no duplicate matches on ^ / $) */
    const LONG idx_bol1[] = { 0 };
    const LONG idx_bol3[] = { 0, 2, 4 };
    const LONG idx_eol1[] = { 5 };
    const LONG idx_eol3[] = { 1, 3, 5 };
    const LONG idx_empty[] = { 0, 1, 2 };
    const LONG idx_star[] = { 0, 2 };
    check_vbs_matches(re, L"^",  VARIANT_TRUE, VARIANT_FALSE, VARIANT_FALSE, L"a\nb\nc", 1, idx_bol1, "VBS ^ ml=0");
    check_vbs_matches(re, L"^",  VARIANT_TRUE, VARIANT_FALSE, VARIANT_TRUE,  L"a\nb\nc", 3, idx_bol3, "VBS ^ ml=1");
    check_vbs_matches(re, L"$",  VARIANT_TRUE, VARIANT_FALSE, VARIANT_FALSE, L"a\nb\nc", 1, idx_eol1, "VBS $ ml=0");
    check_vbs_matches(re, L"$",  VARIANT_TRUE, VARIANT_FALSE, VARIANT_TRUE,  L"a\nb\nc", 3, idx_eol3, "VBS $ ml=1");
    check_vbs_matches(re, L"",   VARIANT_TRUE, VARIANT_FALSE, VARIANT_FALSE, L"ab",      3, idx_empty, "VBS empty pat");
    check_vbs_matches(re, L".*", VARIANT_TRUE, VARIANT_FALSE, VARIANT_FALSE, L"ab",      2, idx_star, "VBS .*");

    /* Non-ASCII UTF-16 FirstIndex (BMP + surrogate pair U+1F600 = 2 UTF-16 code units) */
    WCHAR utf_src[] = { 0x00E9, L'x', 0xD83D, 0xDE00, L'x', 0 }; /* "éx😀x" -> x at 1 and 4 */
    const LONG idx_utf[] = { 1, 4 };
    check_vbs_matches(re, L"x", VARIANT_TRUE, VARIANT_FALSE, VARIANT_FALSE, utf_src, 2, idx_utf, "VBS UTF-16 FirstIndex");

    /* Review #546-1: VBScript '.' across multi-byte UTF-8 ("€a", "éa") must not drift FirstIndex of 'a' */
    {
        const WCHAR euro_a[] = { 0x20AC, L'a', 0 }; /* 3-byte UTF-8 + 'a' at UTF-16 index 1 */
        const WCHAR eac_a[]  = { 0x00E9, L'a', 0 }; /* 2-byte UTF-8 + 'a' at UTF-16 index 1 */
        const WCHAR *cases[2] = { euro_a, eac_a };
        for (int ci = 0; ci < 2; ci++) {
            BSTR bp = SysAllocString(L".");
            BSTR bs = SysAllocString(cases[ci]);
            re->lpVtbl->put_Pattern(re, bp);
            re->lpVtbl->put_Global(re, VARIANT_TRUE);
            re->lpVtbl->put_IgnoreCase(re, VARIANT_FALSE);
            re->lpVtbl->put_Multiline(re, VARIANT_FALSE);
            IDispatch *mcd = NULL;
            CHECK(re->lpVtbl->Execute(re, bs, &mcd) == S_OK && mcd != NULL, "VBS UTF-8 '.' Execute[%d]", ci);
            if (mcd) {
                IMatchColl2_c *mc = NULL;
                if (IDispatch_QueryInterface(mcd, &kIID_IMatchColl2, (void **)&mc) == S_OK && mc) {
                    LONG cnt = 0;
                    mc->lpVtbl->get_Count(mc, &cnt);
                    CHECK(cnt >= 2, "VBS UTF-8 '.' count[%d]=%ld", ci, (long)cnt);
                    if (cnt >= 2) {
                        IDispatch *md = NULL;
                        if (mc->lpVtbl->get_Item(mc, cnt - 1, &md) == S_OK && md) {
                            IMatch2_c *m = NULL;
                            if (IDispatch_QueryInterface(md, &kIID_IMatch2, (void **)&m) == S_OK && m) {
                                BSTR mv = NULL;
                                LONG fi = -1;
                                m->lpVtbl->get_Value(m, &mv);
                                m->lpVtbl->get_FirstIndex(m, &fi);
                                CHECK(mv && wcscmp(mv, L"a") == 0 && fi == 1,
                                      "VBS UTF-8 '.' last match[%d]: val=%ls FirstIndex=%ld (want 'a' @ 1)",
                                      ci, mv ? mv : L"(null)", (long)fi);
                                if (mv) SysFreeString(mv);
                                m->lpVtbl->Release(m);
                            }
                            IDispatch_Release(md);
                        }
                    }
                    mc->lpVtbl->Release(mc);
                }
                IDispatch_Release(mcd);
            }
            SysFreeString(bp);
            SysFreeString(bs);
        }
    }

    /* Scaling test: 100,000-char string (50,000 matches) — O(N) must complete quickly (< 5s) */
    const int PAIRS = 50000;
    WCHAR *big = (WCHAR *)malloc(((size_t)PAIRS * 2 + 1) * sizeof(WCHAR));
    CHECK(big != NULL, "alloc big VBS string");
    if (big) {
        for (int i = 0; i < PAIRS; i++) { big[i * 2] = L'a'; big[i * 2 + 1] = L'b'; }
        big[PAIRS * 2] = 0;

        BSTR bpat = SysAllocString(L"(a)(b)");
        BSTR bsrc = SysAllocStringLen(big, PAIRS * 2);
        re->lpVtbl->put_Pattern(re, bpat);
        re->lpVtbl->put_Global(re, VARIANT_TRUE);
        re->lpVtbl->put_IgnoreCase(re, VARIANT_FALSE);
        re->lpVtbl->put_Multiline(re, VARIANT_FALSE);

        ULONGLONG t0 = GetTickCount64();
        VARIANT_BOOL matched = VARIANT_FALSE;
        CHECK(re->lpVtbl->Test(re, bsrc, &matched) == S_OK && matched == VARIANT_TRUE, "VBS big Test");
        ULONGLONG t_test = GetTickCount64() - t0;
        CHECK(t_test < 2000, "VBS big Test fast (%llu ms)", (unsigned long long)t_test);

        t0 = GetTickCount64();
        IDispatch *mcd = NULL;
        CHECK(re->lpVtbl->Execute(re, bsrc, &mcd) == S_OK && mcd != NULL, "VBS big Execute");
        ULONGLONG t_exec = GetTickCount64() - t0;
        CHECK(t_exec < 5000, "VBS big Execute linear scaling (%llu ms)", (unsigned long long)t_exec);
        if (mcd) {
            IMatchColl2_c *mc = NULL;
            if (IDispatch_QueryInterface(mcd, &kIID_IMatchColl2, (void **)&mc) == S_OK && mc) {
                LONG cnt = 0;
                mc->lpVtbl->get_Count(mc, &cnt);
                CHECK(cnt == PAIRS, "VBS big Execute count=%ld want=%d", (long)cnt, PAIRS);
                /* Verify first, middle, and last match FirstIndex */
                const LONG checks[3][2] = { { 0, 0 }, { PAIRS / 2, PAIRS }, { PAIRS - 1, (PAIRS - 1) * 2 } };
                for (int c = 0; c < 3 && cnt == PAIRS; c++) {
                    IDispatch *md = NULL;
                    if (mc->lpVtbl->get_Item(mc, checks[c][0], &md) == S_OK && md) {
                        IMatch2_c *m = NULL;
                        if (IDispatch_QueryInterface(md, &kIID_IMatch2, (void **)&m) == S_OK && m) {
                            LONG fi = -1;
                            m->lpVtbl->get_FirstIndex(m, &fi);
                            CHECK(fi == checks[c][1], "VBS big match[%ld] FirstIndex=%ld want=%ld",
                                  (long)checks[c][0], (long)fi, (long)checks[c][1]);
                            m->lpVtbl->Release(m);
                        }
                        IDispatch_Release(md);
                    }
                }
                mc->lpVtbl->Release(mc);
            }
            IDispatch_Release(mcd);
        }

        t0 = GetTickCount64();
        VARIANT rvar;
        VariantInit(&rvar);
        rvar.vt = VT_BSTR;
        rvar.bstrVal = SysAllocString(L"$2$1");
        BSTR dst = NULL;
        CHECK(re->lpVtbl->Replace(re, bsrc, rvar, &dst) == S_OK && dst != NULL, "VBS big Replace");
        ULONGLONG t_rep = GetTickCount64() - t0;
        CHECK(t_rep < 5000, "VBS big Replace linear scaling (%llu ms)", (unsigned long long)t_rep);
        if (dst) {
            CHECK(SysStringLen(dst) == (UINT)(PAIRS * 2) &&
                  dst[0] == L'b' && dst[1] == L'a' &&
                  dst[PAIRS * 2 - 2] == L'b' && dst[PAIRS * 2 - 1] == L'a', "VBS big Replace content");
            SysFreeString(dst);
        }
        VariantClear(&rvar);
        SysFreeString(bpat);
        SysFreeString(bsrc);
        free(big);
    }

    re->lpVtbl->Release(re);
}

/* Minimal IActiveScriptSite for JScript evaluation */
typedef struct { const IActiveScriptSiteVtbl *lpVtbl; } MiniSite;
static HRESULT WINAPI ms_qi(IActiveScriptSite *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IActiveScriptSite)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG   WINAPI ms_add(IActiveScriptSite *s) { (void)s; return 2; }
static ULONG   WINAPI ms_rel(IActiveScriptSite *s) { (void)s; return 1; }
static HRESULT WINAPI ms_lcid(IActiveScriptSite *s, LCID *l) { (void)s; *l = LOCALE_USER_DEFAULT; return S_OK; }
static HRESULT WINAPI ms_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)s; (void)n; (void)m; (void)u; (void)t; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI ms_doc(IActiveScriptSite *s, BSTR *p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_st(IActiveScriptSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI ms_sc(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI ms_err(IActiveScriptSite *s, IActiveScriptError *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI ms_ent(IActiveScriptSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms_lv(IActiveScriptSite *s) { (void)s; return S_OK; }
static const IActiveScriptSiteVtbl kSiteVtbl = {
    ms_qi, ms_add, ms_rel, ms_lcid, ms_item, ms_doc, ms_st, ms_sc, ms_err, ms_ent, ms_lv
};
static MiniSite g_site = { &kSiteVtbl };

static void test_jscript_regexp(void)
{
    IActiveScript *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreate JScript");
    if (!as) return;

    IActiveScriptParse *parse = NULL;
    hr = IActiveScript_QueryInterface(as, &kIID_IActiveScriptParse, (void **)&parse);
    CHECK(hr == S_OK && parse != NULL, "QI IActiveScriptParse");
    if (parse) {
        IActiveScript_SetScriptSite(as, (IActiveScriptSite *)&g_site);
        parse->lpVtbl->InitNew(parse);
        IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED);

        /* Correctness: zero-length, multiline, ignoreCase, ordered alternation, $1/$& + UTF-16 indices */
        const WCHAR *js_correct =
            L"(function() {\n"
            L"  var ok = 1;\n"
            L"  var m1 = 'a\\nb\\nc'.match(/^/gm); if (!m1 || m1.length !== 3) ok = 0;\n"
            L"  var m2 = 'a\\nb\\nc'.match(/$/gm); if (!m2 || m2.length !== 3) ok = 0;\n"
            L"  var m3 = 'ab'.match(/.*/g); if (!m3 || m3.length !== 2 || m3[0] !== 'ab' || m3[1] !== '') ok = 0;\n"
            L"  var m4 = 'ab'.match(/(?:)/g); if (!m4 || m4.length !== 3) ok = 0;\n"
            L"  var r1 = 'AbC aBc'.replace(/abc/gi, '[$&]'); if (r1 !== '[AbC] [aBc]') ok = 0;\n"
            L"  var r2 = 'x1y2'.replace(/([a-z])(\\d)/g, '$2:$1'); if (r2 !== '1:x2:y') ok = 0;\n"
            L"  var r3 = 'ab'.match(/a|ab/g); if (!r3 || r3.length !== 1 || r3[0] !== 'a') ok = 0;\n"
            L"  var r4 = 'foo bar foo bar'.replace(/foo|bar/g, 'Z'); if (r4 !== 'Z Z Z Z') ok = 0;\n"
            L"  var s1 = 'a,b,,c'.split(/,/); if (!s1 || s1.length !== 3 || s1[0] !== 'a' || s1[2] !== 'c') ok = 0;\n"
            L"  /* Review #546-2: split UTF-8 continuation-byte matches must not delete 'x' or push lastIndex > len */\n"
            L"  var u1 = '\\u00e9xy'.replace(/[\\u00a9]|y/g, 'X'); if (u1.indexOf('x') < 0) ok = 0;\n"
            L"  var re1 = /[\\u00a9]x/g; var ex1 = re1.exec('\\u00e9x');\n"
            L"  if (re1.lastIndex > 2) ok = 0;\n"
            L"  var u2 = '\\u00e9x'.replace(/[\\u00a9]x/g, 'X'); if (u2.length > 2) ok = 0;\n"
            L"  var re2 = /[\\u00a9]|y/g; var ex2 = re2.exec('\\u00e9xy');\n"
            L"  if (re2.lastIndex > 3) ok = 0;\n"
            L"  return ok;\n"
            L"})()";
        VARIANT res;
        VariantInit(&res);
        EXCEPINFO ei;
        memset(&ei, 0, sizeof ei);
        hr = parse->lpVtbl->ParseScriptText(parse, js_correct, NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &res, &ei);
        CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == 1, "JScript RegExp correctness (hr=0x%08lx vt=%u val=%ld)",
              (unsigned long)hr, (unsigned)res.vt, (long)res.lVal);
        VariantClear(&res);

        /* Scaling test: 16,384 matches across match/replace/alternation/split — O(N) must finish fast */
        const WCHAR *js_scale =
            L"(function() {\n"
            L"  var s = 'ab';\n"
            L"  for (var i = 0; i < 14; i++) s = s + s; /* 32768 chars, 16384 'ab' pairs */\n"
            L"  var m = s.match(/ab/g);\n"
            L"  if (!m || m.length !== 16384) return -1;\n"
            L"  var r = s.replace(/(a)(b)/g, '$2$1');\n"
            L"  if (r.length !== 32768 || r.charAt(0) !== 'b' || r.charAt(32767) !== 'a') return -2;\n"
            L"  var alt = s.replace(/cd|ab/g, 'x');\n"
            L"  if (alt.length !== 16384 || alt.charAt(0) !== 'x' || alt.charAt(16383) !== 'x') return -3;\n"
            L"  var sp = s.split(/a/);\n"
            L"  if (!sp || sp.length !== 16384) return -4;\n"
            L"  return 1;\n"
            L"})()";
        ULONGLONG t0 = GetTickCount64();
        VariantInit(&res);
        memset(&ei, 0, sizeof ei);
        hr = parse->lpVtbl->ParseScriptText(parse, js_scale, NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &res, &ei);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == 1, "JScript RegExp scale result (hr=0x%08lx vt=%u val=%ld)",
              (unsigned long)hr, (unsigned)res.vt, (long)res.lVal);
        CHECK(dt < 6000, "JScript RegExp global linear scaling (%llu ms)", (unsigned long long)dt);
        VariantClear(&res);

        parse->lpVtbl->Release(parse);
    }
    IActiveScript_Close(as);
    IActiveScript_Release(as);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_sid_parser();
    test_random_apis();
    test_pe_helpers();
    test_winhttp_probe();
    test_vbscript_regexp();
    test_jscript_regexp();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "WAVE_1397_H3D_UNIFY_BUGS FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1397_H3D_UNIFY_BUGS OK\n");
    return 0;
}

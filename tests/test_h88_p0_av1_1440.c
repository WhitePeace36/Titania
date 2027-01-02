/*
 * Bug Hunt 88 Wave 1 (w-h88-p0-av1) regression test:
 *  - H88-AV-01: i386/x64 RtlInitializeAffinityEx (@4 1-arg) & shell32!#259 LinkWindow_UnregisterClass (@4 1-arg)
 *  - H88-AV-03: CNG ML-KEM BCrypt/NCrypt Encapsulate/Decapsulate pbBuf==NULL, cbBuf!=0 size-query parity
 *  - H88-AV-04: win32u_ext (NtGdiCreatePaletteInternal, NtUserQueryDisplayConfig), mpr (WNetEnumCachedPasswords),
 *               p3_nobuiltin_b (slbcsp CPExportKey), crypt32 (CERT_ISSUER_SERIAL_NUMBER_MD5_HASH_PROP_ID)
 *  - H88-AV-05: Artificial cap removals across powrprof (>4096W), odbcbcp bcp_columns (>4096), shlwapi UrlCompareA (>1 MiB),
 *               nls GetStringTypeExA, registry RegSetValueA, user32 DrawCaptionTempA (>1 MiB), wininet IsDomainLegalCookieDomainW/A (>64K)
 *  - H88-AV-06: shlwapi_url (UrlCompareW, UrlCreateFromPathW/A, PathCreateFromUrlW/A) & shlwapi_str
 *               (SHAnsiToAnsi, SHUnicodeToUnicode, SHAnsiToUnicodeCP, SHUnicodeToAnsiCP) bad/RO pointer probes
 *  - H88-AV-07 & H88-AV-08: ScriptControl GetSizeMax & devenum/setupapi SetupDi* large-count without 65536 probe clamp
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_OK              ((NTSTATUS_)0x00000000L)
#define ST_INVALID_PARAM   ((NTSTATUS_)0xC000000DL)
#define NTE_INVALID_PARAM_ ((LONG)0x80090027L)

typedef struct {
    USHORT Count;
    USHORT Size;
    ULONG Reserved;
    ULONG_PTR Bitmap[4];
} KAFFINITY_EX_T;

static void *g_noaccess = NULL;
static void *g_ro_page = NULL;

#ifdef __i386__
static int call_stdcall_pop(FARPROC fn, unsigned a0)
{
    int delta = 0;
    __asm__ __volatile__(
        "movl %%esp, %%esi\n\t"
        "pushl %2\n\t"
        "call *%1\n\t"
        "movl %%esp, %%eax\n\t"
        "subl %%esi, %%eax\n\t"
        "movl %%esi, %%esp\n\t"
        : "=&a"(delta)
        : "r"(fn), "r"(a0)
        : "ecx", "edx", "esi", "memory", "cc");
    return delta + 4; /* bytes popped by callee */
}
#endif

static void test_h88_av01(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE shell32 = LoadLibraryA("shell32.dll");
    CHECK(ntdll && shell32, "H88-AV-01: ntdll/shell32 loaded");
    if (!ntdll || !shell32) return;

    typedef void (WINAPI *init_aff_t)(KAFFINITY_EX_T *);
    init_aff_t pInitAff = (init_aff_t)(void *)GetProcAddress(ntdll, "RtlInitializeAffinityEx");
    CHECK(pInitAff != NULL, "H88-AV-01: RtlInitializeAffinityEx export");
    if (pInitAff) {
        KAFFINITY_EX_T aff;
        memset(&aff, 0xCC, sizeof aff);
        pInitAff(&aff);
        CHECK(aff.Count == 1 && aff.Size == 1 && aff.Reserved == 0 && aff.Bitmap[0] == 0 &&
              aff.Bitmap[1] == (ULONG_PTR)0xCCCCCCCCCCCCCCCCULL,
              "H88-AV-01: RtlInitializeAffinityEx init fields & preserve Bitmap[1]");
        pInitAff(NULL);
        pInitAff((KAFFINITY_EX_T *)g_ro_page);
        pInitAff((KAFFINITY_EX_T *)g_noaccess);
#ifdef __i386__
        int popped = call_stdcall_pop((FARPROC)pInitAff, (unsigned)(uintptr_t)&aff);
        CHECK(popped == 4, "H88-AV-01: RtlInitializeAffinityEx i386 popped=%d (want 4)", popped);
#endif
    }

    typedef BOOL (WINAPI *link_reg_t)(void);
    typedef BOOL (WINAPI *link_unreg_t)(HINSTANCE);
    link_reg_t pReg = (link_reg_t)(void *)GetProcAddress(shell32, (LPCSTR)(ULONG_PTR)258);
    link_unreg_t pUnreg = (link_unreg_t)(void *)GetProcAddress(shell32, (LPCSTR)(ULONG_PTR)259);
    CHECK(pReg && pUnreg, "H88-AV-01: shell32 #258/#259 exports");
    if (pReg && pUnreg) {
        CHECK(pReg(), "H88-AV-01: LinkWindow_RegisterClass (1)");
        CHECK(pUnreg(NULL), "H88-AV-01: #259(NULL)");
        CHECK(!pUnreg(NULL), "H88-AV-01: #259(NULL) second returns FALSE");
        CHECK(pReg(), "H88-AV-01: LinkWindow_RegisterClass (2)");
        CHECK(pUnreg(shell32), "H88-AV-01: #259(shell32)");
        CHECK(!pUnreg(shell32), "H88-AV-01: #259(shell32) second returns FALSE");
#ifdef __i386__
        int popped = call_stdcall_pop((FARPROC)pUnreg, (unsigned)(uintptr_t)shell32);
        CHECK(popped == 4, "H88-AV-01: shell32!#259 i386 popped=%d (want 4)", popped);
#endif
    }
}

static void test_h88_av03(void)
{
    HMODULE hb = LoadLibraryA("bcrypt.dll");
    HMODULE hn = LoadLibraryA("ncrypt.dll");
    CHECK(hb && hn, "H88-AV-03: bcrypt/ncrypt loaded");
    if (!hb || !hn) return;

    typedef NTSTATUS_ (WINAPI *bc_open_t)(void **, LPCWSTR, LPCWSTR, ULONG);
    typedef NTSTATUS_ (WINAPI *bc_close_t)(void *, ULONG);
    typedef NTSTATUS_ (WINAPI *bc_gen_t)(void *, void **, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *bc_setp_t)(void *, LPCWSTR, BYTE *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *bc_fin_t)(void *, ULONG);
    typedef NTSTATUS_ (WINAPI *bc_dest_t)(void *);
    typedef NTSTATUS_ (WINAPI *bc_enc_t)(void *, BYTE *, ULONG, ULONG *, BYTE *, ULONG, ULONG *, ULONG);
    typedef NTSTATUS_ (WINAPI *bc_dec_t)(void *, BYTE *, ULONG, BYTE *, ULONG, ULONG *, ULONG);

    bc_open_t pOpen = (bc_open_t)(void *)GetProcAddress(hb, "BCryptOpenAlgorithmProvider");
    bc_close_t pClose = (bc_close_t)(void *)GetProcAddress(hb, "BCryptCloseAlgorithmProvider");
    bc_gen_t pGen = (bc_gen_t)(void *)GetProcAddress(hb, "BCryptGenerateKeyPair");
    bc_setp_t pSetP = (bc_setp_t)(void *)GetProcAddress(hb, "BCryptSetProperty");
    bc_fin_t pFin = (bc_fin_t)(void *)GetProcAddress(hb, "BCryptFinalizeKeyPair");
    bc_dest_t pDest = (bc_dest_t)(void *)GetProcAddress(hb, "BCryptDestroyKey");
    bc_enc_t pEnc = (bc_enc_t)(void *)GetProcAddress(hb, "BCryptEncapsulate");
    bc_dec_t pDec = (bc_dec_t)(void *)GetProcAddress(hb, "BCryptDecapsulate");
    CHECK(pOpen && pClose && pGen && pSetP && pFin && pDest && pEnc && pDec, "H88-AV-03: bcrypt exports");
    if (!pOpen || !pEnc || !pDec) return;

    void *alg = NULL, *key = NULL;
    CHECK(pOpen(&alg, L"ML-KEM", NULL, 0) == ST_OK && alg, "H88-AV-03: open ML-KEM");
    if (alg) {
        const WCHAR ps[] = L"768";
        CHECK(pGen(alg, &key, 0, 0) == ST_OK && key, "H88-AV-03: gen ML-KEM");
        if (key) {
            CHECK(pSetP(key, L"ParameterSetName", (BYTE *)ps, sizeof ps, 0) == ST_OK, "H88-AV-03: set ps 768");
            CHECK(pFin(key, 0) == ST_OK, "H88-AV-03: finalize ML-KEM");

            ULONG cbs = 0, cbc = 0;
            CHECK(pEnc(key, NULL, 32, &cbs, NULL, 1088, &cbc, 0) == ST_OK && cbs == 32 && cbc == 1088,
                  "H88-AV-03: BCryptEncapsulate(NULL, 32, NULL, 1088) size query");
            cbs = 0; cbc = 0;
            CHECK(pEnc(key, NULL, 99999, &cbs, NULL, 99999, &cbc, 0) == ST_OK && cbs == 32 && cbc == 1088,
                  "H88-AV-03: BCryptEncapsulate(NULL, 99999, NULL, 99999) size query");

            BYTE ss[32], ct[1088];
            CHECK(pEnc(key, NULL, 32, &cbs, ct, sizeof ct, &cbc, 0) == ST_INVALID_PARAM,
                  "H88-AV-03: BCryptEncapsulate half-NULL rejected");
            CHECK(pEnc(key, (BYTE *)g_noaccess, 32, &cbs, ct, sizeof ct, &cbc, 0) == ST_INVALID_PARAM,
                  "H88-AV-03: BCryptEncapsulate bad non-NULL rejected");
            CHECK(pEnc(key, ss, sizeof ss, &cbs, ct, sizeof ct, &cbc, 0) == ST_OK && cbs == 32 && cbc == 1088,
                  "H88-AV-03: BCryptEncapsulate real");

            cbs = 0;
            CHECK(pDec(key, ct, sizeof ct, NULL, 32, &cbs, 0) == ST_OK && cbs == 32,
                  "H88-AV-03: BCryptDecapsulate(ct, NULL, 32) size query");
            cbs = 0;
            CHECK(pDec(key, NULL, 0, NULL, 12345, &cbs, 0) == ST_OK && cbs == 32,
                  "H88-AV-03: BCryptDecapsulate(NULL, 0, NULL, 12345) size query");
            CHECK(pDec(key, NULL, 1088, ss, sizeof ss, &cbs, 0) == ST_INVALID_PARAM,
                  "H88-AV-03: BCryptDecapsulate input NULL+1088 rejected");
            pDest(key);
        }
        pClose(alg, 0);
    }

    typedef LONG (WINAPI *nc_open_t)(ULONG_PTR *, LPCWSTR, DWORD);
    typedef LONG (WINAPI *nc_free_t)(ULONG_PTR);
    typedef LONG (WINAPI *nc_create_t)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef LONG (WINAPI *nc_setp_t)(ULONG_PTR, LPCWSTR, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *nc_fin_t)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *nc_enc_t)(ULONG_PTR, BYTE *, DWORD, DWORD *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *nc_dec_t)(ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);

    nc_open_t pNcOpen = (nc_open_t)(void *)GetProcAddress(hn, "NCryptOpenStorageProvider");
    nc_free_t pNcFree = (nc_free_t)(void *)GetProcAddress(hn, "NCryptFreeObject");
    nc_create_t pNcCreate = (nc_create_t)(void *)GetProcAddress(hn, "NCryptCreatePersistedKey");
    nc_setp_t pNcSetP = (nc_setp_t)(void *)GetProcAddress(hn, "NCryptSetProperty");
    nc_fin_t pNcFin = (nc_fin_t)(void *)GetProcAddress(hn, "NCryptFinalizeKey");
    nc_enc_t pNcEnc = (nc_enc_t)(void *)GetProcAddress(hn, "NCryptEncapsulate");
    nc_dec_t pNcDec = (nc_dec_t)(void *)GetProcAddress(hn, "NCryptDecapsulate");
    CHECK(pNcOpen && pNcFree && pNcCreate && pNcSetP && pNcFin && pNcEnc && pNcDec, "H88-AV-03: ncrypt exports");
    if (pNcOpen && pNcEnc && pNcDec) {
        ULONG_PTR prov = 0, nk = 0;
        CHECK(pNcOpen(&prov, L"Microsoft Software Key Storage Provider", 0) == 0 && prov, "H88-AV-03: NCryptOpen");
        if (prov) {
            const WCHAR ps[] = L"768";
            CHECK(pNcCreate(prov, &nk, L"ML-KEM", NULL, 0, 0) == 0 && nk, "H88-AV-03: NCryptCreate ML-KEM");
            if (nk) {
                CHECK(pNcSetP(nk, L"ParameterSetName", (BYTE *)ps, sizeof ps, 0) == 0, "H88-AV-03: NCrypt set ps");
                CHECK(pNcFin(nk, 0) == 0, "H88-AV-03: NCrypt finalize");
                DWORD cbs = 0, cbc = 0;
                CHECK(pNcEnc(nk, NULL, 32, &cbs, NULL, 1088, &cbc, 0) == 0 && cbs == 32 && cbc == 1088,
                      "H88-AV-03: NCryptEncapsulate(NULL, 32, NULL, 1088) size query");
                BYTE ss[32], ct[1088];
                CHECK(pNcEnc(nk, NULL, 32, &cbs, ct, sizeof ct, &cbc, 0) == NTE_INVALID_PARAM_,
                      "H88-AV-03: NCryptEncapsulate half-NULL rejected");
                CHECK(pNcEnc(nk, ss, sizeof ss, &cbs, ct, sizeof ct, &cbc, 0) == 0 && cbs == 32 && cbc == 1088,
                      "H88-AV-03: NCryptEncapsulate real");
                cbs = 0;
                CHECK(pNcDec(nk, ct, sizeof ct, NULL, 32, &cbs, 0) == 0 && cbs == 32,
                      "H88-AV-03: NCryptDecapsulate(ct, NULL, 32) size query");
                CHECK(pNcDec(nk, NULL, 1088, ss, sizeof ss, &cbs, 0) == NTE_INVALID_PARAM_,
                      "H88-AV-03: NCryptDecapsulate input NULL+1088 rejected");
                pNcFree(nk);
            }
            pNcFree(prov);
        }
    }
}

static BOOL WINAPI dummy_pw_cb(void *pce, DWORD param) { (void)pce; (void)param; return TRUE; }

static void test_h88_av04(void)
{
    /* win32u: NtGdiCreatePaletteInternal & NtUserQueryDisplayConfig */
    HMODULE w32 = LoadLibraryA("win32u.dll");
    if (w32) {
        typedef HANDLE (WINAPI *pal_t)(const LOGPALETTE *, UINT);
        pal_t pPal = (pal_t)(void *)GetProcAddress(w32, "NtGdiCreatePaletteInternal");
        if (pPal) {
            struct { WORD ver, num; PALETTEENTRY e[4]; } lp = { 0x300, 4, {{1,2,3,0},{4,5,6,0},{7,8,9,0},{10,11,12,0}} };
            HANDLE hpal = pPal((const LOGPALETTE *)&lp, 4);
            CHECK(hpal != NULL, "H88-AV-04: NtGdiCreatePaletteInternal valid");
            if (hpal) DeleteObject(hpal);
            SetLastError(0);
            CHECK(pPal((const LOGPALETTE *)g_noaccess, 4) == NULL, "H88-AV-04: NtGdiCreatePaletteInternal bad ptr");
        }
#ifdef _WIN64
        typedef LONG (WINAPI *qdc_t)(UINT32, UINT32 *, void *, UINT32 *, void *, UINT32 *);
        qdc_t pQdc = (qdc_t)(void *)GetProcAddress(w32, "NtUserQueryDisplayConfig");
        if (pQdc) {
            UINT32 np = 4, nm = 4;
            CHECK(pQdc(2, &np, g_noaccess, &nm, g_noaccess, NULL) == ERROR_NOACCESS,
                  "H88-AV-04: NtUserQueryDisplayConfig bad paths/modes x64");
            CHECK(pQdc(2, (UINT32 *)g_noaccess, NULL, &nm, NULL, NULL) == ERROR_INVALID_PARAMETER,
                  "H88-AV-04: NtUserQueryDisplayConfig bad paths_count x64");
        }
#else
        typedef LONG (WINAPI *qdc_t)(UINT32, UINT32 *, void *, UINT32 *, void *);
        qdc_t pQdc = (qdc_t)(void *)GetProcAddress(w32, "NtUserQueryDisplayConfig");
        if (pQdc) {
            UINT32 np = 4, nm = 4;
            CHECK(pQdc(2, &np, g_noaccess, &nm, g_noaccess) == ERROR_NOACCESS,
                  "H88-AV-04: NtUserQueryDisplayConfig bad paths/modes i386");
            CHECK(pQdc(2, (UINT32 *)g_noaccess, NULL, &nm, NULL) == ERROR_INVALID_PARAMETER,
                  "H88-AV-04: NtUserQueryDisplayConfig bad paths_count i386");
        }
#endif
    }

    /* mpr: WNetEnumCachedPasswords */
    HMODULE mpr = LoadLibraryA("mpr.dll");
    if (mpr) {
        typedef UINT (WINAPI *enum_pw_t)(LPSTR, WORD, BYTE, BOOL (WINAPI *)(void *, DWORD), DWORD);
        enum_pw_t pEnum = (enum_pw_t)(void *)GetProcAddress(mpr, "WNetEnumCachedPasswords");
        if (pEnum) {
            CHECK(pEnum((LPSTR)g_noaccess, 16, 0xFF, dummy_pw_cb, 0) == 487 /* WN_BAD_POINTER */,
                  "H88-AV-04: WNetEnumCachedPasswords bad prefix");
            CHECK(pEnum((LPSTR)"h88_prefix", 10, 0xFF, dummy_pw_cb, 0) == 0,
                  "H88-AV-04: WNetEnumCachedPasswords valid prefix");
        }
    }

    /* p3_nobuiltin_b: slbcsp CPExportKey */
    HMODULE csp = LoadLibraryA("slbcsp.dll");
    if (csp) {
        typedef BOOL (WINAPI *acq_t)(ULONG_PTR *, const char *, DWORD, void *);
        typedef BOOL (WINAPI *rel_t)(ULONG_PTR, DWORD);
        typedef BOOL (WINAPI *gen_t)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
        typedef BOOL (WINAPI *exp_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, DWORD, DWORD, BYTE *, DWORD *);
        typedef BOOL (WINAPI *des_t)(ULONG_PTR, ULONG_PTR);
        acq_t pAcq = (acq_t)(void *)GetProcAddress(csp, "CPAcquireContext");
        rel_t pRel = (rel_t)(void *)GetProcAddress(csp, "CPReleaseContext");
        gen_t pGen = (gen_t)(void *)GetProcAddress(csp, "CPGenKey");
        exp_t pExp = (exp_t)(void *)GetProcAddress(csp, "CPExportKey");
        des_t pDes = (des_t)(void *)GetProcAddress(csp, "CPDestroyKey");
        if (pAcq && pRel && pGen && pExp && pDes) {
            ULONG_PTR hProv = 0, hKey = 0;
            if (pAcq(&hProv, NULL, 0xF0000000u /* CRYPT_VERIFYCONTEXT */, NULL) && hProv) {
                if (pGen(hProv, 0x0000660Eu /* CALG_AES_128 */, 1 /* CRYPT_EXPORTABLE */, &hKey) && hKey) {
                    DWORD blen = 0;
                    CHECK(pExp(hProv, hKey, 0, 8 /* PLAINTEXTKEYBLOB */, 0, NULL, &blen) && blen == 28,
                          "H88-AV-04: slbcsp CPExportKey size=%lu", (unsigned long)blen);
                    BYTE buf[64];
                    CHECK(pExp(hProv, hKey, 0, 8, 0, buf, &blen) && blen == 28,
                          "H88-AV-04: slbcsp CPExportKey plaintext");
                    pDes(hProv, hKey);
                }
                pRel(hProv, 0);
            }
        }
    }
}

static void test_h88_av05(void)
{
    /* 1. powrprof: >4096W path & SDDL */
    HMODULE pwr = LoadLibraryA("powrprof.dll");
    if (pwr) {
        typedef DWORD (WINAPI *imp_t)(HANDLE, const WCHAR *, GUID **);
        typedef DWORD (WINAPI *wsd_t)(DWORD, const GUID *, const WCHAR *);
        imp_t pImp = (imp_t)(void *)GetProcAddress(pwr, "PowerImportPowerScheme");
        wsd_t pWsd = (wsd_t)(void *)GetProcAddress(pwr, "PowerWriteSecurityDescriptor");
        WCHAR *bigw = (WCHAR *)VirtualAlloc(NULL, 6000 * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(bigw != NULL, "H88-AV-05: alloc 6000 WCHARs");
        if (bigw) {
            memcpy(bigw, L"\\\\?\\C:\\", 7 * sizeof(WCHAR));
            for (int i = 7; i < 5000; i++) bigw[i] = L'a';
            bigw[5000] = 0;
            if (pImp) {
                GUID *out_g = NULL;
                DWORD rc = pImp(NULL, bigw, &out_g);
                CHECK(rc == ERROR_SUCCESS && out_g != NULL,
                      "H88-AV-05: PowerImportPowerScheme >4096W rc=%lu", (unsigned long)rc);
                if (out_g) LocalFree(out_g);
            }
            if (pWsd) {
                DWORD rc = pWsd(0, NULL, bigw);
                CHECK(rc == ERROR_SUCCESS,
                      "H88-AV-05: PowerWriteSecurityDescriptor >4096W rc=%lu", (unsigned long)rc);
            }
            VirtualFree(bigw, 0, MEM_RELEASE);
        }
    }

    /* 2. odbcbcp: bcp_columns > 4096 */
    HMODULE bcp = LoadLibraryA("odbcbcp.dll");
    if (bcp) {
        typedef INT (WINAPI *init_t)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, INT);
        typedef INT (WINAPI *cols_t)(HANDLE, INT);
        init_t pInit = (init_t)(void *)GetProcAddress(bcp, "bcp_initW");
        cols_t pCols = (cols_t)(void *)GetProcAddress(bcp, "bcp_columns");
        if (pInit && pCols) {
            HANDLE hdbc = (HANDLE)(uintptr_t)0x14408805u;
            CHECK(pInit(hdbc, L"dbo.WideTable", NULL, NULL, 1) == 1, "H88-AV-05: bcp_initW");
            CHECK(pCols(hdbc, 5000) == 1, "H88-AV-05: bcp_columns(5000) > 4096 succeeds");
            CHECK(pCols(hdbc, 0) == 0, "H88-AV-05: bcp_columns(0) fails");
        }
    }

    /* 3. shlwapi: UrlCompareA > 1 MiB */
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    if (shl) {
        typedef int (WINAPI *ucmp_a_t)(const char *, const char *, BOOL);
        ucmp_a_t pCmpA = (ucmp_a_t)(void *)GetProcAddress(shl, "UrlCompareA");
        if (pCmpA) {
            size_t len = 0x110000u; /* > 1 MiB */
            char *s1 = (char *)VirtualAlloc(NULL, len + 16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            char *s2 = (char *)VirtualAlloc(NULL, len + 16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (s1 && s2) {
                memset(s1, 'a', len); s1[len] = 0;
                memset(s2, 'a', len); s2[len] = 0;
                memcpy(s1, "http://", 7); memcpy(s2, "http://", 7);
                s2[len - 1] = 'b';
                CHECK(pCmpA(s1, s2, FALSE) < 0, "H88-AV-05: UrlCompareA >1MiB diff");
                s2[len - 1] = 'a';
                CHECK(pCmpA(s1, s2, FALSE) == 0, "H88-AV-05: UrlCompareA >1MiB equal");
            }
            if (s1) VirtualFree(s1, 0, MEM_RELEASE);
            if (s2) VirtualFree(s2, 0, MEM_RELEASE);
        }
    }

    /* 4. user32: DrawCaptionTempA > 1 MiB + invalid HDC precedence */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (u32) {
        typedef BOOL (WINAPI *dct_a_t)(HWND, HDC, const RECT *, HFONT, HICON, LPCSTR, UINT);
        dct_a_t pDctA = (dct_a_t)(void *)GetProcAddress(u32, "DrawCaptionTempA");
        if (pDctA) {
            HDC hdc = CreateCompatibleDC(NULL);
            RECT rc = { 0, 0, 100, 20 };
            size_t len = 0x110000u;
            char *big = (char *)VirtualAlloc(NULL, len + 16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (hdc && big) {
                memset(big, 'X', len); big[len] = 0;
                SetLastError(0);
                CHECK(pDctA(NULL, hdc, &rc, NULL, NULL, big, 0x0008 /* DC_TEXT */),
                      "H88-AV-05: DrawCaptionTempA >1MiB succeeds");
                SetLastError(0);
                CHECK(!pDctA(NULL, NULL, &rc, NULL, NULL, (LPCSTR)g_noaccess, 0x0008) &&
                      GetLastError() == ERROR_INVALID_HANDLE,
                      "H88-AV-05: DrawCaptionTempA invalid HDC before bad str");
                SetLastError(0);
                CHECK(!pDctA(NULL, hdc, &rc, NULL, NULL, (LPCSTR)g_noaccess, 0x0008) &&
                      GetLastError() == ERROR_NOACCESS,
                      "H88-AV-05: DrawCaptionTempA valid HDC + bad str -> ERROR_NOACCESS");
            }
            if (big) VirtualFree(big, 0, MEM_RELEASE);
            if (hdc) DeleteDC(hdc);
        }
    }

    /* 5. wininet: IsDomainLegalCookieDomainW/A > 64K */
    HMODULE wi = LoadLibraryA("wininet.dll");
    if (wi) {
        typedef BOOL (WINAPI *dom_w_t)(const WCHAR *, const WCHAR *);
        typedef BOOL (WINAPI *dom_a_t)(const char *, const char *);
        dom_w_t pDomW = (dom_w_t)(void *)GetProcAddress(wi, "IsDomainLegalCookieDomainW");
        dom_a_t pDomA = (dom_a_t)(void *)GetProcAddress(wi, (LPCSTR)(ULONG_PTR)116);
        size_t n = 70000; /* > 65536 */
        WCHAR *fw = (WCHAR *)VirtualAlloc(NULL, (n + 32) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        char *fa = (char *)VirtualAlloc(NULL, n + 32, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (fw && fa) {
            for (size_t i = 0; i < n; i++) { fw[i] = L'a'; fa[i] = 'a'; }
            memcpy(fw + n, L".example.com", 13 * sizeof(WCHAR));
            memcpy(fa + n, ".example.com", 13);
            if (pDomW) CHECK(pDomW(L"example.com", fw), "H88-AV-05: IsDomainLegalCookieDomainW >64K");
            if (pDomA) CHECK(pDomA("example.com", fa), "H88-AV-05: IsDomainlegalCookieDomainA >64K");
        }
        if (fw) VirtualFree(fw, 0, MEM_RELEASE);
        if (fa) VirtualFree(fa, 0, MEM_RELEASE);
    }

    /* 6. nls: GetStringTypeExA slow path & registry: RegSetValueA uncapped (>16 MiB) */
    {
        size_t len = 0x1000010u; /* 16 MiB + 16 bytes (> old 0x1000000 cap) */
        char *big = (char *)VirtualAlloc(NULL, len + 16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (big) {
            memset(big, 'A', len);
            big[0] = (char)0xE9; /* non-ASCII lead forces get_string_type_ex_a_slow */
            big[len] = 0;
            WORD *ct = (WORD *)VirtualAlloc(NULL, (len + 16) * sizeof(WORD), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (ct) {
                CHECK(GetStringTypeExA(LOCALE_USER_DEFAULT, CT_CTYPE1, big, -1, ct) && (ct[1] & C1_UPPER),
                      "H88-AV-05: GetStringTypeExA >16MiB slow path succeeds");
                VirtualFree(ct, 0, MEM_RELEASE);
            }
            /* RegSetValueA on a volatile key (>16 MiB) */
            HKEY hk = NULL;
            if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTestH88Vol", 0, NULL,
                                REG_OPTION_VOLATILE, KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
                big[0] = 'Z';
                LONG rr = RegSetValueA(hk, NULL, REG_SZ, big, 0);
                CHECK(rr == ERROR_SUCCESS, "H88-AV-05: RegSetValueA >16MiB rc=%ld", (long)rr);
                RegCloseKey(hk);
                RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTestH88Vol");
            }
            VirtualFree(big, 0, MEM_RELEASE);
        }
    }
}

static void test_h88_av06(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "H88-AV-06: shlwapi loaded");
    if (!shl) return;

    typedef int (WINAPI *ucmp_w_t)(const WCHAR *, const WCHAR *, BOOL);
    typedef HRESULT (WINAPI *ufromp_w_t)(const WCHAR *, WCHAR *, DWORD *, DWORD);
    typedef HRESULT (WINAPI *ufromp_a_t)(const char *, char *, DWORD *, DWORD);
    typedef HRESULT (WINAPI *pfromu_w_t)(const WCHAR *, WCHAR *, DWORD *, DWORD);
    typedef HRESULT (WINAPI *pfromu_a_t)(const char *, char *, DWORD *, DWORD);
    typedef DWORD (WINAPI *a2a_t)(const char *, char *, int);
    typedef DWORD (WINAPI *u2u_t)(const WCHAR *, WCHAR *, int);
    typedef int (WINAPI *a2ucp_t)(UINT, const char *, WCHAR *, int);
    typedef int (WINAPI *u2acp_t)(UINT, const WCHAR *, char *, int);

    ucmp_w_t pCmpW = (ucmp_w_t)(void *)GetProcAddress(shl, "UrlCompareW");
    ufromp_w_t pUfpW = (ufromp_w_t)(void *)GetProcAddress(shl, "UrlCreateFromPathW");
    ufromp_a_t pUfpA = (ufromp_a_t)(void *)GetProcAddress(shl, "UrlCreateFromPathA");
    pfromu_w_t pPfuW = (pfromu_w_t)(void *)GetProcAddress(shl, "PathCreateFromUrlW");
    pfromu_a_t pPfuA = (pfromu_a_t)(void *)GetProcAddress(shl, "PathCreateFromUrlA");
    a2a_t pA2A = (a2a_t)(void *)GetProcAddress(shl, "SHAnsiToAnsi");
    u2u_t pU2U = (u2u_t)(void *)GetProcAddress(shl, "SHUnicodeToUnicode");
    a2ucp_t pA2UCP = (a2ucp_t)(void *)GetProcAddress(shl, "SHAnsiToUnicodeCP");
    u2acp_t pU2ACP = (u2acp_t)(void *)GetProcAddress(shl, "SHUnicodeToAnsiCP");

    if (pCmpW) {
        SetLastError(0);
        CHECK(pCmpW((const WCHAR *)g_noaccess, L"http://a", FALSE) == -2 && GetLastError() == ERROR_INVALID_PARAMETER,
              "H88-AV-06: UrlCompareW bad a");
        CHECK(pCmpW(L"http://a", (const WCHAR *)g_noaccess, FALSE) == -2 && GetLastError() == ERROR_INVALID_PARAMETER,
              "H88-AV-06: UrlCompareW bad b");
    }

    WCHAR wb[128]; char ab[128]; DWORD n = 128;
    if (pUfpW) {
        CHECK(pUfpW((const WCHAR *)g_noaccess, wb, &n, 0) == E_POINTER, "H88-AV-06: UrlCreateFromPathW bad p");
        CHECK(pUfpW(L"C:\\a", wb, (DWORD *)g_noaccess, 0) == E_POINTER, "H88-AV-06: UrlCreateFromPathW bad n");
        n = 128;
        CHECK(pUfpW(L"C:\\a", (WCHAR *)g_ro_page, &n, 0) == E_POINTER, "H88-AV-06: UrlCreateFromPathW RO out");
        n = 128;
        CHECK(pUfpW(L"C:\\a", wb, &n, 0) == S_OK && wcscmp(wb, L"file:///C:/a") == 0, "H88-AV-06: UrlCreateFromPathW ok");
    }
    if (pUfpA) {
        n = 128;
        CHECK(pUfpA((const char *)g_noaccess, ab, &n, 0) == E_POINTER, "H88-AV-06: UrlCreateFromPathA bad p");
        CHECK(pUfpA("C:\\a", ab, (DWORD *)g_noaccess, 0) == E_POINTER, "H88-AV-06: UrlCreateFromPathA bad n");
        n = 128;
        CHECK(pUfpA("C:\\a", (char *)g_ro_page, &n, 0) == E_POINTER, "H88-AV-06: UrlCreateFromPathA RO out");
        n = 128;
        CHECK(pUfpA("C:\\a", ab, &n, 0) == S_OK && strcmp(ab, "file:///C:/a") == 0, "H88-AV-06: UrlCreateFromPathA ok");
    }
    if (pPfuW) {
        n = 128;
        CHECK(pPfuW((const WCHAR *)g_noaccess, wb, &n, 0) == E_POINTER, "H88-AV-06: PathCreateFromUrlW bad u");
        CHECK(pPfuW(L"file:///C:/a", wb, (DWORD *)g_noaccess, 0) == E_POINTER, "H88-AV-06: PathCreateFromUrlW bad n");
        n = 128;
        CHECK(pPfuW(L"file:///C:/a", (WCHAR *)g_ro_page, &n, 0) == E_POINTER, "H88-AV-06: PathCreateFromUrlW RO out");
        n = 128;
        CHECK(pPfuW(L"file:///C:/a", wb, &n, 0) == S_OK && wcscmp(wb, L"C:\\a") == 0, "H88-AV-06: PathCreateFromUrlW ok");
    }
    if (pPfuA) {
        n = 128;
        CHECK(pPfuA((const char *)g_noaccess, ab, &n, 0) == E_POINTER, "H88-AV-06: PathCreateFromUrlA bad u");
        CHECK(pPfuA("file:///C:/a", ab, (DWORD *)g_noaccess, 0) == E_POINTER, "H88-AV-06: PathCreateFromUrlA bad n");
        n = 128;
        CHECK(pPfuA("file:///C:/a", (char *)g_ro_page, &n, 0) == E_POINTER, "H88-AV-06: PathCreateFromUrlA RO out");
        n = 128;
        CHECK(pPfuA("file:///C:/a", ab, &n, 0) == S_OK && strcmp(ab, "C:\\a") == 0, "H88-AV-06: PathCreateFromUrlA ok");
    }

    if (pA2A) {
        CHECK(pA2A((const char *)g_noaccess, ab, 16) == 0, "H88-AV-06: SHAnsiToAnsi bad s");
        CHECK(pA2A("hi", (char *)g_ro_page, 16) == 0, "H88-AV-06: SHAnsiToAnsi RO d");
        CHECK(pA2A(NULL, (char *)g_ro_page, 16) == 0, "H88-AV-06: SHAnsiToAnsi NULL s + RO d");
        CHECK(pA2A("hi", ab, 16) == 3 && strcmp(ab, "hi") == 0, "H88-AV-06: SHAnsiToAnsi ok");
    }
    if (pU2U) {
        CHECK(pU2U((const WCHAR *)g_noaccess, wb, 16) == 0, "H88-AV-06: SHUnicodeToUnicode bad s");
        CHECK(pU2U(L"hi", (WCHAR *)g_ro_page, 16) == 0, "H88-AV-06: SHUnicodeToUnicode RO d");
        CHECK(pU2U(NULL, (WCHAR *)g_ro_page, 16) == 0, "H88-AV-06: SHUnicodeToUnicode NULL s + RO d");
        CHECK(pU2U(L"hi", wb, 16) == 3 && wcscmp(wb, L"hi") == 0, "H88-AV-06: SHUnicodeToUnicode ok");
    }
    if (pA2UCP) {
        CHECK(pA2UCP(CP_UTF8, (const char *)g_noaccess, wb, 16) == 0, "H88-AV-06: SHAnsiToUnicodeCP bad s");
        CHECK(pA2UCP(CP_UTF8, "hi", (WCHAR *)g_ro_page, 16) == 0, "H88-AV-06: SHAnsiToUnicodeCP RO d");
        CHECK(pA2UCP(CP_UTF8, "hi", wb, 16) == 3 && wcscmp(wb, L"hi") == 0, "H88-AV-06: SHAnsiToUnicodeCP ok");
    }
    if (pU2ACP) {
        CHECK(pU2ACP(CP_UTF8, (const WCHAR *)g_noaccess, ab, 16) == 0, "H88-AV-06: SHUnicodeToAnsiCP bad s");
        CHECK(pU2ACP(CP_UTF8, L"hi", (char *)g_ro_page, 16) == 0, "H88-AV-06: SHUnicodeToAnsiCP RO d");
        CHECK(pU2ACP(CP_UTF8, L"hi", ab, 16) == 3 && strcmp(ab, "hi") == 0, "H88-AV-06: SHUnicodeToAnsiCP ok");
    }
}

static void test_h88_av08(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "H88-AV-08: setupapi loaded");
    if (!sa) return;

    typedef BOOL (WINAPI *gfn_w_t)(const WCHAR *, GUID *, DWORD, DWORD *);
    typedef BOOL (WINAPI *nfg_w_t)(const GUID *, WCHAR *, DWORD, DWORD *);
    typedef BOOL (WINAPI *bcil_t)(DWORD, GUID *, DWORD, DWORD *);
    gfn_w_t pGfn = (gfn_w_t)(void *)GetProcAddress(sa, "SetupDiClassGuidsFromNameW");
    nfg_w_t pNfg = (nfg_w_t)(void *)GetProcAddress(sa, "SetupDiClassNameFromGuidW");
    bcil_t pBcil = (bcil_t)(void *)GetProcAddress(sa, "SetupDiBuildClassInfoList");

    /* Allocate 1 RW page immediately followed by 1 NOACCESS guard page */
    BYTE *region = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(region != NULL, "H88-AV-08: alloc guarded pair");
    if (!region) return;
    DWORD oldp = 0;
    VirtualProtect(region + 4096, 4096, PAGE_NOACCESS, &oldp);

    static const GUID g_hid = { 0x745a17a0, 0x74d3, 0x11d0, { 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda } };
    DWORD req = 0;

    if (pGfn) {
        /* 1 GUID right before guard page, passing huge size=1000000 (previously failed 65536-elem probe!) */
        GUID *g_edge = (GUID *)(region + 4096 - sizeof(GUID));
        CHECK(pGfn(L"HIDClass", g_edge, 1000000, &req) && req == 1 && memcmp(g_edge, &g_hid, sizeof g_hid) == 0,
              "H88-AV-08: SetupDiClassGuidsFromNameW edge buf + huge size succeeds");
        CHECK(!pGfn(L"HIDClass", (GUID *)g_ro_page, 4, &req) && GetLastError() == ERROR_INVALID_USER_BUFFER,
              "H88-AV-08: SetupDiClassGuidsFromNameW RO out rejected");
    }
    if (pNfg) {
        /* 16 WCHARs right before guard page, passing huge size=1000000 */
        WCHAR *w_edge = (WCHAR *)(region + 4096 - 16 * sizeof(WCHAR));
        CHECK(pNfg(&g_hid, w_edge, 1000000, &req) && wcscmp(w_edge, L"HIDClass") == 0,
              "H88-AV-08: SetupDiClassNameFromGuidW edge buf + huge size succeeds");
        CHECK(!pNfg(&g_hid, (WCHAR *)g_ro_page, 64, &req) && GetLastError() == ERROR_INVALID_USER_BUFFER,
              "H88-AV-08: SetupDiClassNameFromGuidW RO out rejected");
    }
    if (pBcil) {
        /* 1 RW page holds 256 GUIDs (> class count), passing huge cap=1000000 */
        CHECK(pBcil(0, (GUID *)region, 1000000, &req) && req >= 8,
              "H88-AV-08: SetupDiBuildClassInfoList 1-page buf + huge cap succeeds");
        CHECK(!pBcil(0, (GUID *)g_ro_page, 1000, &req) && GetLastError() == ERROR_INVALID_USER_BUFFER,
              "H88-AV-08: SetupDiBuildClassInfoList RO out rejected");
    }

    VirtualFree(region, 0, MEM_RELEASE);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_ro_page) {
        DWORD oldp = 0;
        *(DWORD *)g_ro_page = 64;
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }
    CHECK(g_noaccess && g_ro_page, "setup guard/RO pages");
    if (g_noaccess && g_ro_page) {
        test_h88_av01();
        test_h88_av03();
        test_h88_av04();
        test_h88_av05();
        test_h88_av06();
        test_h88_av08();
    }
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (fails) {
        printf("TEST_H88_P0_AV1_1440 FAIL (%d)\n", fails);
        return 1;
    }
    printf("TEST_H88_P0_AV1_1440 OK\n");
    return 0;
}

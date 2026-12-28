/*
 * Regression tests for Hunt-12 Wave 1E:
 *   - H12S-4 (msasn1.cpp): copied module tables (safe after guest table unmap),
 *     tt_code_executable + tt::AppCall + tt::UnwindUndo across BER/PER callbacks
 *   - H12S-4 (eat_grouped_sat.cpp): MergeFontPackage & SetupColorMatchingA
 *     tt_code_executable + tt::AppCall + MergeFontPackage alloc output probe
 *   - H12S-4 (msvcirt.cpp): streambuf vtable / strstreambuf f_alloc/f_free /
 *     ostream & istream manipulators tt_code_executable + tt::AppCall +
 *     CRITICAL_SECTION UnwindUndo across guest callback longjmp/SEH unwind
 *   - H12S-7 (eat_grouped_sat.cpp): EnumerateIdentityProviders off-lock enum_ctx write
 *   - H12S-8 (msvcirt.cpp): streambuf::sputbackc bounds guard after Win11 EOF gptr++
 *   - H12S-9 & H12S-11 (wmiutils.cpp): new(std::nothrow) + guest pointer/string probes
 *     across WbemDefPath, PathKeyList, WbemStatusCodeText, DllGetClassObject
 *   - H12S-13 (eat_grouped_sat.cpp): ShowModelessHTMLDialog returns E_NOTIMPL (no fake S_OK)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <wbemcli.h>
#include <wmiutils.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN64
#define IRT_CALL __cdecl
#define M(x64, x86) x64
#else
#define IRT_CALL __thiscall
#define M(x64, x86) x86
#endif

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH trap for negative pointer/NX probe checks ---- */
static volatile LONG g_veh_armed = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define NO_AV_HR(label, call_expr, want_hr) do { \
    HRESULT _hr = (HRESULT)0xDEAD1440L; \
    int _av = 0; \
    if (setjmp(g_veh_jmp) == 0) { \
        g_veh_armed = 1; \
        _hr = (call_expr); \
        g_veh_armed = 0; \
    } else { \
        _av = 1; \
    } \
    CHECK(!_av && _hr == (want_hr), "%s: av=%d hr=0x%08lx want=0x%08lx", \
          (label), _av, (unsigned long)_hr, (unsigned long)(want_hr)); \
} while (0)

/* ================================================================== 1. msasn1 (H12S-4) */

typedef uint32_t ASN1uint32_t;
typedef int32_t  ASN1int32_t;
typedef uint8_t  ASN1octet_t;
typedef uint32_t ASN1magic_t;
typedef int32_t  ASN1error_e;
typedef uint32_t ASN1encodingrule_e;
typedef void *ASN1module_t;
typedef void *ASN1encoding_t;
typedef void *ASN1decoding_t;
typedef void (WINAPI *ASN1GenericFun_t)(void);
typedef void (WINAPI *ASN1FreeFun_t)(void *);
typedef ASN1int32_t (WINAPI *ASN1BerEncFun_t)(ASN1encoding_t, ASN1uint32_t, void *);
typedef ASN1int32_t (WINAPI *ASN1BerDecFun_t)(ASN1decoding_t, ASN1uint32_t, void *);
typedef ASN1int32_t (WINAPI *ASN1PerEncFun_t)(ASN1encoding_t, void *);
typedef ASN1int32_t (WINAPI *ASN1PerDecFun_t)(ASN1decoding_t, void *);

#define ASN1_BER_RULE_DER_ 0x0400u
#define ASN1_PER_RULE_ALIGNED_ 0x0001u
#define ASN1ENCODE_ALLOCATEBUFFER_ 0x0001u
#define ASN1DECODE_SETBUFFER_ 0x0001u

static int g_asn_enc_hits = 0;
static int g_asn_dec_hits = 0;
static int g_asn_free_hits = 0;
static jmp_buf g_asn_jmp;
static volatile int g_asn_should_jmp = 0;

static ASN1int32_t WINAPI test_ber_enc(ASN1encoding_t enc, ASN1uint32_t tag, void *data)
{
    (void)enc; (void)tag; (void)data;
    g_asn_enc_hits++;
    return 1;
}

static ASN1int32_t WINAPI test_ber_dec(ASN1decoding_t dec, ASN1uint32_t tag, void *data)
{
    (void)dec; (void)tag;
    g_asn_dec_hits++;
    if (g_asn_should_jmp) {
        g_asn_should_jmp = 0;
        longjmp(g_asn_jmp, 1);
    }
    if (data) *(uint32_t *)data = 0x12345678u;
    return 1;
}

static void WINAPI test_asn_free(void *data)
{
    (void)data;
    g_asn_free_hits++;
}

static void test_msasn1_h12s4(void)
{
    HMODULE h = LoadLibraryA("msasn1.dll");
    CHECK(h != NULL, "LoadLibrary msasn1.dll");
    if (!h) return;

    typedef ASN1module_t (WINAPI *pCreateMod)(ASN1uint32_t, ASN1encodingrule_e, ASN1uint32_t, ASN1uint32_t,
                                              const ASN1GenericFun_t[], const ASN1GenericFun_t[],
                                              const ASN1FreeFun_t[], const ASN1uint32_t[], ASN1magic_t);
    typedef void (WINAPI *pCloseMod)(ASN1module_t);
    typedef ASN1error_e (WINAPI *pCreateEnc)(ASN1module_t, ASN1encoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1encoding_t);
    typedef void (WINAPI *pCloseEnc)(ASN1encoding_t);
    typedef ASN1error_e (WINAPI *pEncode)(ASN1encoding_t, void *, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *, ASN1uint32_t);
    typedef ASN1error_e (WINAPI *pCreateDec)(ASN1module_t, ASN1decoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1decoding_t);
    typedef void (WINAPI *pCloseDec)(ASN1decoding_t);
    typedef ASN1error_e (WINAPI *pDecode)(ASN1decoding_t, void **, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *, ASN1uint32_t);
    typedef void (WINAPI *pFreeDec)(ASN1decoding_t, void *, ASN1uint32_t);
    typedef int (WINAPI *pPerEncChoice)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, const ASN1PerEncFun_t *, void *);
    typedef int (WINAPI *pPerEncSeqOf)(ASN1encoding_t, ASN1uint32_t, void *, ASN1uint32_t, ASN1PerEncFun_t);
    typedef int (WINAPI *pPerDecChoice)(ASN1decoding_t, ASN1uint32_t *, ASN1uint32_t, const ASN1PerDecFun_t *, void *);
    typedef int (WINAPI *pPerDecSeqOf)(ASN1decoding_t, ASN1uint32_t *, void **, ASN1uint32_t, ASN1PerDecFun_t);
    typedef void (WINAPI *pPerFreeSeqOf)(void *, ASN1uint32_t, ASN1uint32_t, ASN1FreeFun_t);

    pCreateMod    fnCreateMod    = (pCreateMod)(void *)GetProcAddress(h, "ASN1_CreateModule");
    pCloseMod     fnCloseMod     = (pCloseMod)(void *)GetProcAddress(h, "ASN1_CloseModule");
    pCreateEnc    fnCreateEnc    = (pCreateEnc)(void *)GetProcAddress(h, "ASN1_CreateEncoder");
    pCloseEnc     fnCloseEnc     = (pCloseEnc)(void *)GetProcAddress(h, "ASN1_CloseEncoder2");
    pEncode       fnEncode       = (pEncode)(void *)GetProcAddress(h, "ASN1_Encode");
    pCreateDec    fnCreateDec    = (pCreateDec)(void *)GetProcAddress(h, "ASN1_CreateDecoder");
    pCloseDec     fnCloseDec     = (pCloseDec)(void *)GetProcAddress(h, "ASN1_CloseDecoder");
    pDecode       fnDecode       = (pDecode)(void *)GetProcAddress(h, "ASN1_Decode");
    pFreeDec      fnFreeDec      = (pFreeDec)(void *)GetProcAddress(h, "ASN1_FreeDecoded");
    pPerEncChoice fnPerEncChoice = (pPerEncChoice)(void *)GetProcAddress(h, "ASN1PEREncSimpleChoice");
    pPerEncSeqOf  fnPerEncSeqOf  = (pPerEncSeqOf)(void *)GetProcAddress(h, "ASN1PEREncSeqOf_NoSize");
    pPerDecChoice fnPerDecChoice = (pPerDecChoice)(void *)GetProcAddress(h, "ASN1PERDecSimpleChoice");
    pPerDecSeqOf  fnPerDecSeqOf  = (pPerDecSeqOf)(void *)GetProcAddress(h, "ASN1PERDecSeqOf_NoSize");
    pPerFreeSeqOf fnPerFreeSeqOf = (pPerFreeSeqOf)(void *)GetProcAddress(h, "ASN1PERFreeSeqOf");

    CHECK(fnCreateMod && fnCloseMod && fnCreateEnc && fnCloseEnc && fnEncode &&
          fnCreateDec && fnCloseDec && fnDecode && fnFreeDec &&
          fnPerEncChoice && fnPerEncSeqOf && fnPerDecChoice && fnPerDecSeqOf && fnPerFreeSeqOf,
          "msasn1 exports");
    if (!fnCreateMod || !fnEncode || !fnDecode || !fnPerEncChoice) { FreeLibrary(h); return; }

    /* 1a. Copied module tables: unmap original guest table page immediately after CreateModule */
    uint8_t *tbl_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(tbl_page != NULL, "VirtualAlloc tbl_page");
    if (tbl_page) {
        ASN1GenericFun_t *encs = (ASN1GenericFun_t *)(tbl_page + 0);
        ASN1GenericFun_t *decs = (ASN1GenericFun_t *)(tbl_page + 64);
        ASN1FreeFun_t    *frees = (ASN1FreeFun_t *)(tbl_page + 128);
        ASN1uint32_t     *szs = (ASN1uint32_t *)(tbl_page + 192);
        encs[0] = (ASN1GenericFun_t)test_ber_enc;
        decs[0] = (ASN1GenericFun_t)test_ber_dec;
        frees[0] = test_asn_free;
        szs[0] = 16;

        ASN1module_t mod = fnCreateMod(0, ASN1_BER_RULE_DER_, 0, 1, encs, decs, frees, szs, 0x54455354u);
        CHECK(mod != NULL, "CreateModule BER");
        VirtualFree(tbl_page, 0, MEM_RELEASE); /* Guest unmaps original tables! */

        if (mod) {
            ASN1encoding_t enc = NULL;
            ASN1decoding_t dec = NULL;
            ASN1octet_t ebuf[64] = {0}, dbuf[16] = { 1, 2, 3, 4 };
            uint32_t dummy = 42;
            void *decoded = NULL;
            g_asn_enc_hits = g_asn_dec_hits = g_asn_free_hits = 0;

            CHECK(fnCreateEnc(mod, &enc, ebuf, sizeof ebuf, NULL) == 0 && enc != NULL, "CreateEncoder");
            int av = 0;
            ASN1error_e er = -999;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                er = fnEncode(enc, &dummy, 0, 0, NULL, 0);
                g_veh_armed = 0;
            } else { av = 1; }
            CHECK(!av && er == 0 && g_asn_enc_hits == 1, "Encode after table unmap: av=%d er=%d hits=%d", av, er, g_asn_enc_hits);

            CHECK(fnCreateDec(mod, &dec, dbuf, sizeof dbuf, NULL) == 0 && dec != NULL, "CreateDecoder");
            av = 0; er = -999;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                er = fnDecode(dec, &decoded, 0, 0, NULL, 0);
                g_veh_armed = 0;
            } else { av = 1; }
            CHECK(!av && (er == 0 || er == 1002 /* ASN1_WRN_NOEOD */) && decoded != NULL && g_asn_dec_hits == 1 && *(uint32_t *)decoded == 0x12345678u,
                  "Decode after table unmap: av=%d er=%d hits=%d", av, er, g_asn_dec_hits);

            av = 0;
            if (decoded) {
                if (setjmp(g_veh_jmp) == 0) {
                    g_veh_armed = 1;
                    fnFreeDec(dec, decoded, 0);
                    g_veh_armed = 0;
                } else { av = 1; }
            }
            CHECK(!av && g_asn_free_hits == 1, "FreeDecoded after table unmap: av=%d hits=%d", av, g_asn_free_hits);

            /* 1b. SEH/longjmp unwind out of ASN1_Decode callback must unwind cleanly without leaking/crashing */
            int unwound = 0;
            g_asn_should_jmp = 1;
            if (setjmp(g_asn_jmp) == 0) {
                void *d2 = NULL;
                fnDecode(dec, &d2, 0, ASN1DECODE_SETBUFFER_, dbuf, sizeof dbuf);
            } else {
                unwound = 1;
            }
            CHECK(unwound == 1, "ASN1_Decode longjmp unwind");

            fnCloseDec(dec);
            fnCloseEnc(enc);
            fnCloseMod(mod);
        }
    }

    /* 1c. Non-executable callback pointers rejected cleanly (no jump to NX data) */
    uint8_t *nx_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "VirtualAlloc nx_page");
    if (nx_page) {
        nx_page[0] = 0xC3; /* RET in RW non-exec memory -> would AV if jumped to */
        ASN1GenericFun_t nx_encs[1] = { (ASN1GenericFun_t)(void *)nx_page };
        ASN1GenericFun_t nx_decs[1] = { (ASN1GenericFun_t)(void *)nx_page };
        ASN1FreeFun_t    nx_frees[1] = { (ASN1FreeFun_t)(void *)nx_page };
        ASN1uint32_t     nx_szs[1] = { 16 };
        ASN1module_t mod = fnCreateMod(0, ASN1_BER_RULE_DER_, 0, 1, nx_encs, nx_decs, nx_frees, nx_szs, 0x4E584E58u);
        if (mod) {
            ASN1encoding_t enc = NULL;
            ASN1decoding_t dec = NULL;
            ASN1octet_t buf[64] = { 0, 0, 0, 0 };
            uint32_t dummy = 1;
            void *out = NULL;
            fnCreateEnc(mod, &enc, buf, sizeof buf, NULL);
            fnCreateDec(mod, &dec, buf, sizeof buf, NULL);

            int av = 0; ASN1error_e er = 0;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; er = fnEncode(enc, &dummy, 0, 0, NULL, 0); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av && er < 0, "ASN1_Encode NX callback rejected: av=%d er=%d", av, er);

            av = 0; er = 0;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; er = fnDecode(dec, &out, 0, 0, NULL, 0); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av && er < 0 && out == NULL, "ASN1_Decode NX callback rejected: av=%d er=%d", av, er);

            /* PER choice/seqof NX callback checks */
            ASN1PerEncFun_t per_enc_fns[1] = { (ASN1PerEncFun_t)(void *)nx_page };
            ASN1PerDecFun_t per_dec_fns[1] = { (ASN1PerDecFun_t)(void *)nx_page };
            int rc = -1;
            av = 0;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; rc = fnPerEncChoice(enc, 0, 1, per_enc_fns, &dummy); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av && rc == 0, "PEREncSimpleChoice NX rejected: av=%d rc=%d", av, rc);

            av = 0; rc = -1;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; rc = fnPerEncSeqOf(enc, 1, &dummy, 4, (ASN1PerEncFun_t)(void *)nx_page); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av && rc == 0, "PEREncSeqOf_NoSize NX rejected: av=%d rc=%d", av, rc);

            ASN1octet_t per_in[8] = { 0x00, 0x01, 0x00, 0x00 }; /* choice=0; then len=1 */
            ASN1decoding_t pdec = NULL;
            fnCreateDec(mod, &pdec, per_in, sizeof per_in, NULL);
            ASN1uint32_t ch = 99;
            av = 0; rc = -1;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; rc = fnPerDecChoice(pdec, &ch, 1, per_dec_fns, &dummy); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av && rc == 0, "PERDecSimpleChoice NX rejected: av=%d rc=%d", av, rc);

            ASN1octet_t per_seq[8] = { 0x01, 0xAA, 0xBB, 0xCC };
            ASN1decoding_t pdec2 = NULL;
            fnCreateDec(mod, &pdec2, per_seq, sizeof per_seq, NULL);
            ASN1uint32_t cnt = 99; void *items = (void *)1;
            av = 0; rc = -1;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; rc = fnPerDecSeqOf(pdec2, &cnt, &items, 4, (ASN1PerDecFun_t)(void *)nx_page); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av && rc == 0, "PERDecSeqOf_NoSize NX rejected: av=%d rc=%d", av, rc);

            av = 0;
            uint32_t stack_item = 7;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; fnPerFreeSeqOf(&stack_item, 1, 4, (ASN1FreeFun_t)(void *)nx_page); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av, "PERFreeSeqOf NX skipped safely: av=%d", av);

            fnCloseDec(pdec2);
            fnCloseDec(pdec);
            fnCloseDec(dec);
            fnCloseEnc(enc);
            fnCloseMod(mod);
        }
        VirtualFree(nx_page, 0, MEM_RELEASE);
    }

    FreeLibrary(h);
}

/* ================================================================== 2. eat_grouped_sat (H12S-4, H12S-7, H12S-13) */

static void *__cdecl bad_ro_alloc(size_t sz)
{
    (void)sz;
    return (void *)(uintptr_t)0x1000; /* unmapped! */
}
static void *__cdecl dummy_realloc(void *p, size_t sz) { return realloc(p, sz); }
static void  __cdecl dummy_free(void *p) { free(p); }

typedef struct {
    DWORD dwSize, dwVersion, dwFlags;
    HWND hwndOwner;
    const char *pSourceName, *pDisplayName, *pPrinterName;
    DWORD dwRenderIntent, dwProofingIntent;
    char *pMonitorProfile; DWORD ccMonitorProfile;
    char *pPrinterProfile; DWORD ccPrinterProfile;
    char *pTargetProfile;  DWORD ccTargetProfile;
    void *lpfnHook; LPARAM lParam;
    void *lpfnApplyCallback; LPARAM lParamApplyCallback;
} CMS_A_T;

static void test_eat_grouped_sat(void)
{
    uint8_t *nx_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "VirtualAlloc nx_page sat");
    if (!nx_page) return;
    nx_page[0] = 0xC3;

    /* 2a. fontsub!MergeFontPackage: NX alloc_fn + unwritable alloc output (H12S-4) */
    HMODULE hFont = LoadLibraryA("fontsub.dll");
    CHECK(hFont != NULL, "LoadLibrary fontsub.dll");
    if (hFont) {
        ULONG (__cdecl *pMerge)(const unsigned char *, ULONG, const unsigned char *, ULONG,
                                unsigned char **, ULONG *, ULONG *, unsigned short,
                                void *, void *, void *, void *) =
            (void *)GetProcAddress(hFont, "MergeFontPackage");
        CHECK(pMerge != NULL, "GetProcAddress MergeFontPackage");
        if (pMerge) {
            unsigned char sfnt[16] = { 0, 1, 0, 0 };
            unsigned char *dest = NULL; ULONG dsz = 0, wr = 0;
            int av = 0; ULONG rc = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                rc = pMerge(NULL, 0, sfnt, sizeof sfnt, &dest, &dsz, &wr, 0,
                            nx_page, dummy_realloc, dummy_free, NULL);
                g_veh_armed = 0;
            } else { av = 1; }
            CHECK(!av && rc == 1000, "MergeFontPackage NX alloc_fn: av=%d rc=%lu", av, (unsigned long)rc);

            av = 0; rc = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                rc = pMerge(NULL, 0, sfnt, sizeof sfnt, &dest, &dsz, &wr, 0,
                            bad_ro_alloc, dummy_realloc, dummy_free, NULL);
                g_veh_armed = 0;
            } else { av = 1; }
            CHECK(!av && rc == 1005, "MergeFontPackage unwritable alloc output: av=%d rc=%lu", av, (unsigned long)rc);
        }
        FreeLibrary(hFont);
    }

    /* 2b. icmui!SetupColorMatchingA: NX lpfnApplyCallback rejected cleanly (H12S-4) */
    HMODULE hIcm = LoadLibraryA("icmui.dll");
    CHECK(hIcm != NULL, "LoadLibrary icmui.dll");
    if (hIcm) {
        BOOL (WINAPI *pIcmA)(CMS_A_T *) = (void *)GetProcAddress(hIcm, "SetupColorMatchingA");
        CHECK(pIcmA != NULL, "GetProcAddress SetupColorMatchingA");
        if (pIcmA) {
            CMS_A_T cms;
            memset(&cms, 0, sizeof cms);
            cms.dwSize = sizeof cms;
            cms.dwVersion = 0x0200;
            cms.dwFlags = 0x0100; /* CMS_USEAPPLYCALLBACK */
            cms.lpfnApplyCallback = nx_page;
            int av = 0; BOOL ok = TRUE;
            SetLastError(0);
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                ok = pIcmA(&cms);
                g_veh_armed = 0;
            } else { av = 1; }
            CHECK(!av && !ok && GetLastError() == ERROR_INVALID_PARAMETER,
                  "SetupColorMatchingA NX callback: av=%d ok=%d err=%lu", av, ok, (unsigned long)GetLastError());
        }
        FreeLibrary(hIcm);
    }

    /* 2c. mshtml!ShowModelessHTMLDialog: must return E_NOTIMPL, never fake S_OK (H12S-13) */
    HMODULE hMshtml = LoadLibraryA("mshtml.dll");
    CHECK(hMshtml != NULL, "LoadLibrary mshtml.dll");
    if (hMshtml) {
        HRESULT (WINAPI *pShow)(HWND, void *, void *, void *, void **) =
            (void *)GetProcAddress(hMshtml, "ShowModelessHTMLDialog");
        CHECK(pShow != NULL, "GetProcAddress ShowModelessHTMLDialog");
        if (pShow) {
            int dummy_mk = 1;
            void *win = (void *)(uintptr_t)0x1234;
            CHECK(pShow(NULL, &dummy_mk, NULL, NULL, &win) == E_NOTIMPL && win == NULL,
                  "ShowModelessHTMLDialog non-NULL pmk -> E_NOTIMPL & *pp_win=NULL");
            win = (void *)(uintptr_t)0x5678;
            CHECK(pShow(NULL, NULL, NULL, NULL, &win) == E_INVALIDARG && win == NULL,
                  "ShowModelessHTMLDialog NULL pmk -> E_INVALIDARG");
            CHECK(pShow(NULL, &dummy_mk, NULL, NULL, (void **)(uintptr_t)0x1000) == E_POINTER,
                  "ShowModelessHTMLDialog bad pp_win -> E_POINTER");
        }
        FreeLibrary(hMshtml);
    }

    /* 2d. sechost!EnumerateIdentityProviders: off-lock enum_ctx write + valid/invalid (H12S-7) */
    HMODULE hSec = LoadLibraryA("sechost.dll");
    CHECK(hSec != NULL, "LoadLibrary sechost.dll");
    if (hSec) {
        DWORD (WINAPI *pEnum)(DWORD, void **, void **) = (void *)GetProcAddress(hSec, "EnumerateIdentityProviders");
        DWORD (WINAPI *pRel)(void *) = (void *)GetProcAddress(hSec, "ReleaseIdentityProviderEnumContext");
        CHECK(pEnum && pRel, "sechost IdP exports");
        if (pEnum && pRel) {
            void *ctx = NULL, *info = (void *)1;
            CHECK(pEnum(0, &ctx, &info) == ERROR_NO_MORE_ITEMS && ctx != NULL && info == NULL,
                  "EnumerateIdentityProviders valid");
            CHECK(pEnum(0, &ctx, &info) == ERROR_NO_MORE_ITEMS, "EnumerateIdentityProviders repeat");
            CHECK(pRel(ctx) == ERROR_SUCCESS, "ReleaseIdentityProviderEnumContext");
            CHECK(pEnum(0, (void **)(uintptr_t)0x1000, &info) == ERROR_INVALID_PARAMETER,
                  "EnumerateIdentityProviders bad enum_ctx");
        }
        FreeLibrary(hSec);
    }

    VirtualFree(nx_page, 0, MEM_RELEASE);
}

/* ================================================================== 3. msvcirt (H12S-4, H12S-8) */

struct sb_l {
    const void *const *vtable;
    int allocated, unbuffered, stored_char;
    char *base, *ebuf, *pbase, *pptr, *epptr, *eback, *gptr, *egptr;
    int do_lock;
    CRITICAL_SECTION lock;
};
struct ssb_l { struct sb_l base; int dynamic, increase, unknown, constant; void *f_alloc, *f_free; };
struct ios_l {
    const void *const *vtable;
    struct sb_l *sb;
    int state, special[4], delbuf;
    void *tie;
    LONG flags;
    int precision;
    char fill;
    int width, do_lock;
    CRITICAL_SECTION lock;
};
struct ostream_l { const int *vbtable; int unknown; struct ios_l base_ios; };
struct istream_l { const int *vbtable; int extract_delim, count; struct ios_l base_ios; };

static jmp_buf g_irt_jmp;
static volatile int g_irt_throw_sync = 0;

static int IRT_CALL mock_sync_unwind(struct sb_l *self)
{
    (void)self;
    if (g_irt_throw_sync) {
        g_irt_throw_sync = 0;
        longjmp(g_irt_jmp, 1);
    }
    return 0;
}

static int IRT_CALL mock_overflow_unwind(struct sb_l *self, int c)
{
    (void)self; (void)c;
    longjmp(g_irt_jmp, 2);
}

static void *IRT_CALL mock_vdtor_unwind(struct sb_l *self, unsigned flags)
{
    (void)self; (void)flags;
    longjmp(g_irt_jmp, 3);
}

static DWORD WINAPI lockc_probe_thread(LPVOID param)
{
    void (__cdecl *p_lockc)(void) = ((void (__cdecl **)(void))param)[0];
    void (__cdecl *p_unlockc)(void) = ((void (__cdecl **)(void))param)[1];
    p_lockc();
    p_unlockc();
    return 43;
}

static DWORD WINAPI lock_probe_thread(LPVOID param)
{
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)param;
    EnterCriticalSection(cs);
    LeaveCriticalSection(cs);
    return 42;
}

static void *__cdecl ssb_bad_alloc(LONG n)
{
    (void)n;
    return (void *)(uintptr_t)0x1000;
}

static void test_msvcirt_h12s4_h12s8(void)
{
    HMODULE h = LoadLibraryA("msvcirt.dll");
    CHECK(h != NULL, "LoadLibrary msvcirt.dll");
    if (!h) return;

    typedef void *(IRT_CALL *fn1_t)(void *);
    typedef int   (IRT_CALL *fn1i_t)(void *);
    typedef int   (IRT_CALL *fn_putback_t)(void *, char);
    typedef void *(IRT_CALL *fn3b_t)(void *, void *, BOOL);
    typedef void *(IRT_CALL *fn_put_t)(void *, char);
    typedef void *(IRT_CALL *fn_manip_t)(void *, void *);
    typedef void *(IRT_CALL *fn_ssb_af_t)(void *, void *, void *);

    fn1_t       p_sb_ctor     = (void *)GetProcAddress(h, M("??0streambuf@@IEAA@XZ", "??0streambuf@@IAE@XZ"));
    fn1_t       p_sb_dtor     = (void *)GetProcAddress(h, M("??1streambuf@@UEAA@XZ", "??1streambuf@@UAE@XZ"));
    fn1i_t      p_sb_sbumpc   = (void *)GetProcAddress(h, M("?sbumpc@streambuf@@QEAAHXZ", "?sbumpc@streambuf@@QAEHXZ"));
    fn_putback_t p_sb_putback = (void *)GetProcAddress(h, M("?sputbackc@streambuf@@QEAAHD@Z", "?sputbackc@streambuf@@QAEHD@Z"));
    fn3b_t      p_os_ctor     = (void *)GetProcAddress(h, M("??0ostream@@QEAA@PEAVstreambuf@@@Z", "??0ostream@@QAE@PAVstreambuf@@@Z"));
    fn1_t       p_os_vdtor    = (void *)GetProcAddress(h, M("??_Dostream@@QEAAXXZ", "??_Dostream@@QAEXXZ"));
    fn1_t       p_os_flush    = (void *)GetProcAddress(h, M("?flush@ostream@@QEAAAEAV1@XZ", "?flush@ostream@@QAEAAV1@XZ"));
    fn_put_t    p_os_put      = (void *)GetProcAddress(h, M("?put@ostream@@QEAAAEAV1@D@Z", "?put@ostream@@QAEAAV1@D@Z"));
    fn_manip_t  p_os_manip    = (void *)GetProcAddress(h, M("??6ostream@@QEAAAEAV0@P6AAEAV0@AEAV0@@Z@Z", "??6ostream@@QAEAAV0@P6AAAV0@AAV0@@Z@Z"));
    fn3b_t      p_is_ctor     = (void *)GetProcAddress(h, M("??0istream@@QEAA@PEAVstreambuf@@@Z", "??0istream@@QAE@PAVstreambuf@@@Z"));
    fn1_t       p_is_vdtor    = (void *)GetProcAddress(h, M("??_Distream@@QEAAXXZ", "??_Distream@@QAEXXZ"));
    fn_manip_t  p_is_manip    = (void *)GetProcAddress(h, M("??5istream@@QEAAAEAV0@P6AAEAV0@AEAV0@@Z@Z", "??5istream@@QAEAAV0@P6AAAV0@AAV0@@Z@Z"));
    fn_ssb_af_t p_ssb_af_ctor = (void *)GetProcAddress(h, M("??0strstreambuf@@QEAA@P6APEAXJ@ZP6AXPEAX@Z@Z", "??0strstreambuf@@QAE@P6APAXJ@ZP6AXPAX@Z@Z"));
    fn1_t       p_ssb_dtor    = (void *)GetProcAddress(h, M("??1strstreambuf@@UEAA@XZ", "??1strstreambuf@@UAE@XZ"));
    fn1i_t      p_ssb_ovf     = (void *)GetProcAddress(h, M("?overflow@strstreambuf@@UEAAHH@Z", "?overflow@strstreambuf@@UAEHH@Z"));

    CHECK(p_sb_ctor && p_sb_dtor && p_sb_sbumpc && p_sb_putback &&
          p_os_ctor && p_os_vdtor && p_os_flush && p_os_put && p_os_manip &&
          p_is_ctor && p_is_vdtor && p_is_manip && p_ssb_af_ctor && p_ssb_dtor && p_ssb_ovf,
          "msvcirt exports");
    if (!p_sb_ctor || !p_os_ctor || !p_os_flush || !p_os_put || !p_sb_putback) { FreeLibrary(h); return; }

    /* 3a. H12S-8: sputbackc after EOF sbumpc on NULL buffer must NOT deref 0x0 (and on page-end must NOT write OOB) */
    {
        struct sb_l sb;
        p_sb_ctor(&sb);
        CHECK(p_sb_sbumpc(&sb) == -1, "empty sbumpc EOF");
        int av = 0, rc = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            rc = p_sb_putback(&sb, 'x');
            g_veh_armed = 0;
        } else { av = 1; }
        CHECK(!av && rc == -1, "H12S-8 sputbackc after NULL EOF: av=%d rc=%d", av, rc);

        /* Border against PAGE_NOACCESS page */
        uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc guard pages");
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            sb.base = sb.eback = (char *)(pages + 4092);
            sb.ebuf = sb.egptr = (char *)(pages + 4096);
            sb.gptr = sb.egptr;
            CHECK(p_sb_sbumpc(&sb) == -1, "page-end sbumpc EOF");
            av = 0; rc = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                rc = p_sb_putback(&sb, 'y');
                g_veh_armed = 0;
            } else { av = 1; }
            CHECK(!av && rc == -1, "H12S-8 sputbackc after page-end EOF: av=%d rc=%d", av, rc);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
        p_sb_dtor(&sb);
    }

    /* 3b. H12S-4: CRITICAL_SECTION UnwindUndo across ostream::flush and ostream::put callback longjmp */
    {
        struct sb_l sb;
        struct ostream_l os;
        const void *vt[11];
        p_sb_ctor(&sb);
        memcpy(vt, sb.vtable, sizeof vt);
        vt[1] = (const void *)mock_sync_unwind;
        vt[7] = (const void *)mock_overflow_unwind;
        sb.vtable = vt;
        p_os_ctor(&os, &sb, TRUE);

        /* Test 1: longjmp from sync() under ostream_flush (holds sb->lock) */
        int jumped = 0;
        g_irt_throw_sync = 1;
        if (setjmp(g_irt_jmp) == 0) {
            p_os_flush(&os);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "ostream_flush sync longjmp");
        HANDLE th = CreateThread(NULL, 0, lock_probe_thread, &sb.lock, 0, NULL);
        CHECK(th != NULL, "CreateThread flush probe");
        if (th) {
            DWORD w = WaitForSingleObject(th, 1500);
            CHECK(w == WAIT_OBJECT_0, "H12S-4 sb->lock released after flush unwind (wait=%lu)", (unsigned long)w);
            if (w != WAIT_OBJECT_0) TerminateThread(th, 1);
            CloseHandle(th);
        }

        /* Test 2: longjmp from overflow() under ostream_put (holds os.base_ios.lock AND sb.lock) */
        jumped = 0;
        if (setjmp(g_irt_jmp) == 0) {
            p_os_put(&os, 'A');
        } else {
            jumped = 2;
        }
        CHECK(jumped == 2, "ostream_put overflow longjmp");
        HANDLE th1 = CreateThread(NULL, 0, lock_probe_thread, &sb.lock, 0, NULL);
        HANDLE th2 = CreateThread(NULL, 0, lock_probe_thread, &os.base_ios.lock, 0, NULL);
        if (th1) {
            DWORD w = WaitForSingleObject(th1, 1500);
            CHECK(w == WAIT_OBJECT_0, "H12S-4 sb->lock released after put unwind (wait=%lu)", (unsigned long)w);
            if (w != WAIT_OBJECT_0) TerminateThread(th1, 1);
            CloseHandle(th1);
        }
        if (th2) {
            DWORD w = WaitForSingleObject(th2, 1500);
            CHECK(w == WAIT_OBJECT_0, "H12S-4 ios->lock released after put unwind (wait=%lu)", (unsigned long)w);
            if (w != WAIT_OBJECT_0) TerminateThread(th2, 1);
            CloseHandle(th2);
        }

        p_os_vdtor(&os);
        p_sb_dtor(&sb);
    }

    /* 3b2. Review R1 #2: ios::sync_with_stdio must release ios_static_lock on vdtor longjmp */
    {
        void (__cdecl *p_sync)(void) = (void *)GetProcAddress(h, "?sync_with_stdio@ios@@SAXXZ");
        void (__cdecl *p_lockc)(void) = (void *)GetProcAddress(h, "?lockc@ios@@KAXXZ");
        void (__cdecl *p_unlockc)(void) = (void *)GetProcAddress(h, "?unlockc@ios@@KAXXZ");
        struct istream_l *p_cin = (struct istream_l *)GetProcAddress(h, "?cin@@3Vistream_withassign@@A");
        if (p_sync && p_lockc && p_unlockc && p_cin) {
            struct sb_l sb;
            const void *vt[11];
            p_sb_ctor(&sb);
            memcpy(vt, sb.vtable, sizeof vt);
            vt[0] = (const void *)mock_vdtor_unwind;
            sb.vtable = vt;

            struct ios_l *cin_ios = (struct ios_l *)((char *)p_cin + p_cin->vbtable[1]);
            struct sb_l *orig_sb = cin_ios->sb;
            int orig_delbuf = cin_ios->delbuf;
            cin_ios->sb = &sb;
            cin_ios->delbuf = 1;

            int jumped = 0;
            if (setjmp(g_irt_jmp) == 0) {
                p_sync();
            } else {
                jumped = 3;
            }
            cin_ios->sb = orig_sb;
            cin_ios->delbuf = orig_delbuf;
            CHECK(jumped == 3, "ios::sync_with_stdio vdtor longjmp");

            void (__cdecl *fns[2])(void) = { p_lockc, p_unlockc };
            HANDLE th = CreateThread(NULL, 0, lockc_probe_thread, fns, 0, NULL);
            CHECK(th != NULL, "CreateThread lockc probe");
            if (th) {
                DWORD w = WaitForSingleObject(th, 1500);
                CHECK(w == WAIT_OBJECT_0, "R1 #2 ios_static_lock released after sync_with_stdio unwind (wait=%lu)", (unsigned long)w);
                if (w != WAIT_OBJECT_0) TerminateThread(th, 1);
                CloseHandle(th);
            }
            p_sb_dtor(&sb);
        }
    }

    /* 3c. H12S-4: NX vtable slot / manipulator / strstreambuf f_alloc rejected cleanly */
    {
        uint8_t *nx = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(nx != NULL, "VirtualAlloc nx msvcirt");
        if (nx) {
            nx[0] = 0xC3;
            struct sb_l sb;
            struct ostream_l os;
            struct istream_l is;
            const void *vt[11];
            p_sb_ctor(&sb);
            memcpy(vt, sb.vtable, sizeof vt);
            vt[1] = nx; /* NX sync slot */
            sb.vtable = vt;
            p_os_ctor(&os, &sb, TRUE);
            p_is_ctor(&is, &sb, TRUE);

            int av = 0;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; p_os_flush(&os); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av && (os.base_ios.state & 2), "H12S-4 NX sync slot fails cleanly: av=%d", av);

            av = 0;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; p_os_manip(&os, nx); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av, "H12S-4 NX ostream manip rejected: av=%d", av);

            av = 0;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; p_is_manip(&is, nx); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av, "H12S-4 NX istream manip rejected: av=%d", av);

            struct ssb_l ssb;
            p_ssb_af_ctor(&ssb, nx, nx);
            int rc = 0; av = 0;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; rc = ((int (IRT_CALL *)(void *, int))p_ssb_ovf)(&ssb, 'x'); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av && rc == -1, "H12S-4 NX strstreambuf f_alloc rejected: av=%d rc=%d", av, rc);
            p_ssb_dtor(&ssb);

            p_ssb_af_ctor(&ssb, ssb_bad_alloc, dummy_free);
            rc = 0; av = 0;
            if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; rc = ((int (IRT_CALL *)(void *, int))p_ssb_ovf)(&ssb, 'x'); g_veh_armed = 0; }
            else { av = 1; }
            CHECK(!av && rc == -1, "H12S-4 unwritable strstreambuf f_alloc output rejected: av=%d rc=%d", av, rc);
            p_ssb_dtor(&ssb);

            p_is_vdtor(&is);
            p_os_vdtor(&os);
            p_sb_dtor(&sb);
            VirtualFree(nx, 0, MEM_RELEASE);
        }
    }

    FreeLibrary(h);
}

/* ================================================================== 4. wmiutils (H12S-9, H12S-11) */

static const GUID CLSID_WbemDefPath_t   = { 0xcf4cc405, 0xe2c5, 0x4ddd, { 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa } };
static const GUID CLSID_WbemStatusCode_t = { 0xeb87e1bd, 0x3233, 0x11d2, { 0xae, 0xc9, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
static const GUID IID_IWbemPath_t       = { 0x3bc15af2, 0x736c, 0x477e, { 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc } };
static const GUID IID_IWbemStatusCodeText_t = { 0xeb87e1bc, 0x3233, 0x11d2, { 0xae, 0xc9, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };

static void test_wmiutils_h12s9_h12s11(void)
{
    void *bad = (void *)(uintptr_t)0x1000;

    /* 4a. DllGetClassObject unprobed clsid/iid/out */
    HMODULE h = LoadLibraryA("wmiutils.dll");
    CHECK(h != NULL, "LoadLibrary wmiutils.dll");
    if (h) {
        HRESULT (WINAPI *pGco)(const GUID *, const GUID *, void **) =
            (void *)GetProcAddress(h, "DllGetClassObject");
        CHECK(pGco != NULL, "GetProcAddress wmiutils!DllGetClassObject");
        if (pGco) {
            void *cf = NULL;
            NO_AV_HR("DllGCO bad out",    pGco(&CLSID_WbemDefPath_t, &IID_IClassFactory, (void **)bad), E_POINTER);
            NO_AV_HR("DllGCO bad clsid",  pGco((const GUID *)bad, &IID_IClassFactory, &cf), E_INVALIDARG);
            NO_AV_HR("DllGCO bad iid",    pGco(&CLSID_WbemDefPath_t, (const GUID *)bad, &cf), E_INVALIDARG);
            CHECK(pGco(&CLSID_WbemDefPath_t, &IID_IClassFactory, &cf) == S_OK && cf != NULL, "DllGCO valid");
            if (cf) IUnknown_Release((IUnknown *)cf);
        }
        FreeLibrary(h);
    }

    /* 4b. IWbemPath & IWbemPathKeyList pointer/string probes */
    IWbemPath *wp = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemDefPath_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemPath_t, (void **)&wp) == S_OK && wp,
          "CoCreate WbemDefPath");
    if (wp) {
        CHECK(IWbemPath_SetText(wp, WBEMPATH_CREATE_ACCEPT_ALL, L"\\\\myhost\\root\\cimv2:Win32_Process.Handle=\"1\"") == S_OK,
              "SetText valid");
        CHECK(IWbemPath_SetScope(wp, 0, L"ScopeCls") == S_OK, "SetScope valid");

        ULONG len = 64;
        NO_AV_HR("SetText bad path",       IWbemPath_SetText(wp, WBEMPATH_CREATE_ACCEPT_ALL, (LPCWSTR)bad), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetText bad len",        IWbemPath_GetText(wp, 0, (ULONG *)bad, NULL), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetText bad buf",        IWbemPath_GetText(wp, 0, &len, (LPWSTR)bad), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetInfo bad resp",       IWbemPath_GetInfo(wp, 0, (ULONGLONG *)bad), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetServer bad len",      IWbemPath_GetServer(wp, (ULONG *)bad, NULL), WBEM_E_INVALID_PARAMETER);
        len = 64;
        NO_AV_HR("GetServer bad buf",      IWbemPath_GetServer(wp, &len, (LPWSTR)bad), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetNamespaceAt bad len", IWbemPath_GetNamespaceAt(wp, 0, (ULONG *)bad, NULL), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetScope bad cls_len",   IWbemPath_GetScope(wp, 0, (ULONG *)bad, NULL, NULL), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetScope bad keys",      IWbemPath_GetScope(wp, 0, NULL, NULL, (IWbemPathKeyList **)bad), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetScopeAsText bad len", IWbemPath_GetScopeAsText(wp, 0, (ULONG *)bad, NULL), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetClassName bad len",   IWbemPath_GetClassName(wp, (ULONG *)bad, NULL), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetKeyList bad out",     IWbemPath_GetKeyList(wp, (IWbemPathKeyList **)bad), WBEM_E_INVALID_PARAMETER);

        int av = 0; BOOL loc = TRUE;
        if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; loc = IWbemPath_IsLocal(wp, (LPCWSTR)bad); g_veh_armed = 0; }
        else { av = 1; }
        CHECK(!av && !loc, "IsLocal bad ptr: av=%d loc=%d", av, loc);

        IWbemPathKeyList *kl = NULL;
        CHECK(IWbemPath_GetKeyList(wp, &kl) == S_OK && kl != NULL, "GetKeyList valid");
        if (kl) {
            DWORD dv = 7;
            VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 5;
            VARIANT bad_bstr; VariantInit(&bad_bstr); bad_bstr.vt = VT_BSTR; bad_bstr.bstrVal = (BSTR)bad;
            VARIANT bad_vref; VariantInit(&bad_vref); bad_vref.vt = VT_VARIANT | VT_BYREF; bad_vref.pvarVal = (VARIANT *)bad;
            BSTR bad_bs_ptr = (BSTR)bad;
            VARIANT bad_bref; VariantInit(&bad_bref); bad_bref.vt = VT_BSTR | VT_BYREF; bad_bref.pbstrVal = &bad_bs_ptr;
            VARIANT bad_bref2; VariantInit(&bad_bref2); bad_bref2.vt = VT_BSTR | VT_BYREF; bad_bref2.pbstrVal = (BSTR *)bad;
            VARIANT bad_i4ref; VariantInit(&bad_i4ref); bad_i4ref.vt = VT_I4 | VT_BYREF; bad_i4ref.plVal = (LONG *)bad;
            IUnknown *bad_unk = (IUnknown *)bad;
            VARIANT bad_uref; VariantInit(&bad_uref); bad_uref.vt = VT_UNKNOWN | VT_BYREF; bad_uref.ppunkVal = &bad_unk;
            LONG good_i4 = 123;
            VARIANT ok_i4ref; VariantInit(&ok_i4ref); ok_i4ref.vt = VT_I4 | VT_BYREF; ok_i4ref.plVal = &good_i4;
            VARIANT ok_vref; VariantInit(&ok_vref); ok_vref.vt = VT_VARIANT | VT_BYREF; ok_vref.pvarVal = &ok_i4ref;

            NO_AV_HR("SetKey bad name",      IWbemPathKeyList_SetKey(kl, (LPCWSTR)bad, 0, CIM_UINT32, &dv), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("SetKey bad str val",   IWbemPathKeyList_SetKey(kl, L"K", 0, CIM_STRING, bad), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("SetKey bad num val",   IWbemPathKeyList_SetKey(kl, L"K", 0, CIM_UINT32, bad), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("SetKey2 bad var",      IWbemPathKeyList_SetKey2(kl, L"K", 0, 0, (VARIANT *)bad), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("SetKey2 bad name",     IWbemPathKeyList_SetKey2(kl, (LPCWSTR)bad, 0, 0, &v), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("SetKey2 bad bstr",     IWbemPathKeyList_SetKey2(kl, L"K", 0, 0, &bad_bstr), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("SetKey2 bad VT_VARIANT|BYREF", IWbemPathKeyList_SetKey2(kl, L"K", 0, 0, &bad_vref), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("SetKey2 bad BSTR|BYREF inner", IWbemPathKeyList_SetKey2(kl, L"K", 0, 0, &bad_bref), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("SetKey2 bad BSTR|BYREF ptr",   IWbemPathKeyList_SetKey2(kl, L"K", 0, 0, &bad_bref2), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("SetKey2 bad I4|BYREF ptr",     IWbemPathKeyList_SetKey2(kl, L"K", 0, 0, &bad_i4ref), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("SetKey2 bad UNK|BYREF",        IWbemPathKeyList_SetKey2(kl, L"K", 0, 0, &bad_uref), WBEM_E_INVALID_PARAMETER);
            CHECK(IWbemPathKeyList_SetKey2(kl, L"KRef", 0, 0, &ok_vref) == S_OK, "SetKey2 nested valid VT_VARIANT|BYREF->VT_I4|BYREF");
            NO_AV_HR("GetKey bad name_len",  IWbemPathKeyList_GetKey(kl, 0, 0, (ULONG *)bad, NULL, NULL, NULL, NULL), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("GetKey bad val_len",   IWbemPathKeyList_GetKey(kl, 0, 0, NULL, NULL, (ULONG *)bad, NULL, NULL), WBEM_E_INVALID_PARAMETER);
            len = 64;
            NO_AV_HR("GetKey bad val buf",   IWbemPathKeyList_GetKey(kl, 0, 0, NULL, NULL, &len, bad, NULL), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("GetKey bad cim_type",  IWbemPathKeyList_GetKey(kl, 0, 0, NULL, NULL, NULL, NULL, (ULONG *)bad), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("GetKey2 bad var",      IWbemPathKeyList_GetKey2(kl, 0, 0, NULL, NULL, (VARIANT *)bad, NULL), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("GetKey2 bad cim_type", IWbemPathKeyList_GetKey2(kl, 0, 0, NULL, NULL, &v, (ULONG *)bad), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("RemoveKey bad name",   IWbemPathKeyList_RemoveKey(kl, (LPCWSTR)bad, 0), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("KL GetInfo bad resp",  IWbemPathKeyList_GetInfo(kl, 0, (ULONGLONG *)bad), WBEM_E_INVALID_PARAMETER);
            NO_AV_HR("KL GetText bad len",   IWbemPathKeyList_GetText(kl, 0, (ULONG *)bad, NULL), WBEM_E_INVALID_PARAMETER);
            IWbemPathKeyList_Release(kl);
        }
        IWbemPath_Release(wp);
    }

    /* 4c. IWbemStatusCodeText bad BSTR* */
    IWbemStatusCodeText *sct = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemStatusCode_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemStatusCodeText_t, (void **)&sct) == S_OK && sct,
          "CoCreate WbemStatusCodeText");
    if (sct) {
        NO_AV_HR("GetErrorCodeText bad",    IWbemStatusCodeText_GetErrorCodeText(sct, S_OK, 0, 0, (BSTR *)bad), WBEM_E_INVALID_PARAMETER);
        NO_AV_HR("GetFacilityCodeText bad", IWbemStatusCodeText_GetFacilityCodeText(sct, S_OK, 0, 0, (BSTR *)bad), WBEM_E_INVALID_PARAMETER);
        IWbemStatusCodeText_Release(sct);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, av_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_msasn1_h12s4();
    test_eat_grouped_sat();
    test_msvcirt_h12s4_h12s8();
    test_wmiutils_h12s9_h12s11();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        fprintf(stderr, "TEST_H12_W1E_MSVCIRT_ASN_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H12_W1E_MSVCIRT_ASN_1440 OK\n");
    return 0;
}

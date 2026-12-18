/*
 * wave_1222_w23_s105_core.c - Regression test for Wave #23 sweep105 core parity
 *                             + sweep106 InitOnceComplete/RtlRunOnceComplete alignment.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#include <windows.h>
#include <sspi.h>
#include <schannel.h>
#include <dbghelp.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} W1222_USTR;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PCHAR  Buffer;
} W1222_ASTR;

static volatile LONG g_veh_armed;
static volatile DWORD g_veh_code;
static DWORD g_main_tid;
static jmp_buf g_veh_jb;

static LONG CALLBACK w1222_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed || GetCurrentThreadId() != g_main_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_veh_jb, 1);
}

static BOOL CALLBACK io_cb_unaligned(PINIT_ONCE io, PVOID param, PVOID *ctx)
{
    (void)io; (void)param;
    if (ctx) *ctx = (PVOID)(uintptr_t)0x1061u;
    return TRUE;
}

static BOOL CALLBACK io_cb_aligned(PINIT_ONCE io, PVOID param, PVOID *ctx)
{
    (void)io; (void)param;
    if (ctx) *ctx = (PVOID)(uintptr_t)0x1060u;
    return TRUE;
}

static void test_ntdll_parity(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleW(ntdll.dll)");
    if (!nt) return;

    typedef LONG (WINAPI *p_ustr2int_t)(const W1222_USTR *, ULONG, ULONG *);
    typedef LONG (WINAPI *p_chr2int_t)(const char *, ULONG, ULONG *);
    typedef LONG (WINAPI *p_gfpex_t)(LPCWSTR, ULONG, LPWSTR, LPWSTR *, ULONG *);
    typedef ULONG (WINAPI *p_gfp_t)(LPCWSTR, ULONG, LPWSTR, LPWSTR *);
    typedef LONG (WINAPI *p_rfm_t)(LPCWSTR, ULONG, BOOLEAN, BOOLEAN, BOOLEAN, void *, LPWSTR, ULONG, ULONG *);

    p_ustr2int_t pUstr2Int = (p_ustr2int_t)(void *)GetProcAddress(nt, "RtlUnicodeStringToInteger");
    p_chr2int_t  pChr2Int  = (p_chr2int_t)(void *)GetProcAddress(nt, "RtlCharToInteger");
    p_gfpex_t    pGfpEx    = (p_gfpex_t)(void *)GetProcAddress(nt, "RtlGetFullPathName_UEx");
    p_gfp_t      pGfp      = (p_gfp_t)(void *)GetProcAddress(nt, "RtlGetFullPathName_U");
    p_rfm_t      pRfm      = (p_rfm_t)(void *)GetProcAddress(nt, "RtlFormatMessage");
    CHECK(pUstr2Int && pChr2Int && pGfpEx && pGfp && pRfm, "ntdll exports missing");
    if (!pUstr2Int || !pChr2Int || !pGfpEx || !pGfp || !pRfm) return;

    /* 1. RtlUnicodeStringToInteger: empty and odd-length strings -> STATUS_INVALID_PARAMETER + *val = 0 */
    {
        static const ULONG bases[] = { 0, 2, 8, 10, 16 };
        WCHAR empty_w[] = L"";
        W1222_USTR u_empty = { 0, 2, empty_w };
        for (size_t i = 0; i < sizeof(bases) / sizeof(bases[0]); i++) {
            ULONG v = 0xDEADBEEFu;
            LONG st = pUstr2Int(&u_empty, bases[i], &v);
            CHECK(st == (LONG)0xC000000Du && v == 0,
                  "RtlUnicodeStringToInteger(empty, base=%lu) st=%08lX v=%08lX",
                  (unsigned long)bases[i], (unsigned long)st, (unsigned long)v);
        }
        WCHAR digits_w[] = L"1234";
        W1222_USTR u_odd = { 5, 10, digits_w };
        ULONG v = 0xDEADBEEFu;
        LONG st = pUstr2Int(&u_odd, 10, &v);
        CHECK(st == (LONG)0xC000000Du && v == 0,
              "RtlUnicodeStringToInteger(odd len=5) st=%08lX v=%08lX", (unsigned long)st, (unsigned long)v);

        WCHAR xyz_w[] = L"xyz";
        W1222_USTR u_xyz = { 6, 8, xyz_w };
        v = 0xDEADBEEFu;
        st = pUstr2Int(&u_xyz, 10, &v);
        CHECK(st == 0 && v == 0, "RtlUnicodeStringToInteger(xyz) st=%08lX v=%08lX", (unsigned long)st, (unsigned long)v);

        v = 0xDEADBEEFu;
        st = pChr2Int("", 10, &v);
        CHECK(st == 0 && v == 0, "RtlCharToInteger(\"\") st=%08lX v=%08lX", (unsigned long)st, (unsigned long)v);
    }

    /* 2. RtlGetFullPathName_UEx: too-small buffer returns STATUS_SUCCESS with required byte count */
    {
        WCHAR buf1[128], buf2[128];
        LPWSTR fp1 = (LPWSTR)(uintptr_t)0x1234, fp2 = (LPWSTR)(uintptr_t)0x1234;
        ULONG req = 0;
        LONG st = pGfpEx(L"C:\\a\\b\\..\\c\\file.txt", 8, buf1, &fp1, &req);
        ULONG r2 = pGfp(L"C:\\a\\b\\..\\c\\file.txt", 8, buf2, &fp2);
        CHECK(st == 0 && req == r2 && req > 8 && fp1 == NULL,
              "RtlGetFullPathName_UEx(small) st=%08lX req=%lu r2=%lu fp1=%p",
              (unsigned long)st, (unsigned long)req, (unsigned long)r2, (void *)fp1);

        req = 0; fp1 = NULL;
        st = pGfpEx(L"C:\\a\\b\\..\\c\\file.txt", sizeof(buf1), buf1, &fp1, &req);
        CHECK(st == 0 && req == 30 && fp1 != NULL && wcscmp(fp1, L"file.txt") == 0,
              "RtlGetFullPathName_UEx(fit) st=%08lX req=%lu fp1=%p", (unsigned long)st, (unsigned long)req, (void *)fp1);

        req = 99;
        st = pGfpEx(L"", sizeof(buf1), buf1, &fp1, &req);
        CHECK(st == (LONG)0xC0000033u && req == 0, "RtlGetFullPathName_UEx(empty) st=%08lX req=%lu",
              (unsigned long)st, (unsigned long)req);
    }

    /* 3. RtlFormatMessage: IgnoreInserts omits default !s! while preserving non-default !u! / !x! and %% */
    {
        ULONG_PTR args[2] = { (ULONG_PTR)L"alpha", (ULONG_PTR)42u };
        WCHAR buf[128];
        ULONG retlen = 0;
        memset(buf, 0, sizeof(buf));
        LONG st = pRfm(L"val=%1!s! num=%2!u! %% %nend", 0, TRUE, FALSE, TRUE, args, buf, sizeof(buf), &retlen);
        CHECK(st == 0 && retlen == 52 && wcslen(buf) == 25 && wcscmp(buf, L"val=%1 num=%2!u! %% \r\nend") == 0,
              "RtlFormatMessage(IgnoreInserts=TRUE) st=%08lX retlen=%lu len=%zu",
              (unsigned long)st, (unsigned long)retlen, wcslen(buf));

        memset(buf, 0, sizeof(buf)); retlen = 0;
        st = pRfm(L"val=%1!s! num=%2!u! %% %nend", 0, FALSE, FALSE, TRUE, args, buf, sizeof(buf), &retlen);
        CHECK(st == 0 && retlen == 50 && wcslen(buf) == 24 && wcscmp(buf, L"val=alpha num=42 % \r\nend") == 0,
              "RtlFormatMessage(IgnoreInserts=FALSE) st=%08lX retlen=%lu len=%zu",
              (unsigned long)st, (unsigned long)retlen, wcslen(buf));

        memset(buf, 0, sizeof(buf)); retlen = 0;
        st = pRfm(L"%1!x!%r%%%n%t", 0, TRUE, FALSE, TRUE, NULL, buf, sizeof(buf), &retlen);
        CHECK(st == 0 && wcscmp(buf, L"%1!x!\r%%\r\n\t") == 0,
              "RtlFormatMessage(IgnoreInserts !x!) st=%08lX", (unsigned long)st);

        st = pRfm(L"%1!", 0, TRUE, FALSE, TRUE, NULL, buf, sizeof(buf), &retlen);
        CHECK(st == (LONG)0xC000000Du, "RtlFormatMessage(unclosed ! with IgnoreInserts) st=%08lX", (unsigned long)st);
    }
}

static void test_initonce_alignment(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    typedef LONG (WINAPI *p_ro_begin_t)(PINIT_ONCE, ULONG, PVOID *);
    typedef LONG (WINAPI *p_ro_comp_t)(PINIT_ONCE, ULONG, PVOID);
    p_ro_begin_t pRoBegin = nt ? (p_ro_begin_t)(void *)GetProcAddress(nt, "RtlRunOnceBeginInitialize") : NULL;
    p_ro_comp_t  pRoComp  = nt ? (p_ro_comp_t)(void *)GetProcAddress(nt, "RtlRunOnceComplete") : NULL;
    CHECK(pRoBegin && pRoComp, "RtlRunOnce* exports missing");
    if (!pRoBegin || !pRoComp) return;

    /* RtlRunOnceComplete rejects low 2 bits with STATUS_INVALID_PARAMETER_3 (0xC00000F1) */
    INIT_ONCE io;
    InitOnceInitialize(&io);
    PVOID ctx = NULL;
    LONG st = pRoBegin(&io, 0, &ctx);
    CHECK(st == 0x00000103 /* STATUS_PENDING */, "RtlRunOnceBeginInitialize st=%08lX", (unsigned long)st);
    for (uintptr_t bad = 0x1061u; bad <= 0x1063u; bad++) {
        st = pRoComp(&io, 0, (PVOID)bad);
        CHECK(st == (LONG)0xC00000F1u, "RtlRunOnceComplete(ctx=%p) st=%08lX", (void *)bad, (unsigned long)st);
    }
    st = pRoComp(&io, 0, (PVOID)(uintptr_t)0x1064u);
    CHECK(st == 0, "RtlRunOnceComplete(aligned 0x1064) st=%08lX", (unsigned long)st);
    ctx = NULL;
    st = pRoBegin(&io, INIT_ONCE_CHECK_ONLY, &ctx);
    CHECK(st == 0 && ctx == (PVOID)(uintptr_t)0x1064u, "RtlRunOnceBeginInitialize(CHECK_ONLY) st=%08lX ctx=%p",
          (unsigned long)st, ctx);

    /* InitOnceComplete maps unaligned ctx to FALSE + ERROR_INVALID_PARAMETER */
    INIT_ONCE io2;
    InitOnceInitialize(&io2);
    BOOL pend = FALSE;
    CHECK(InitOnceBeginInitialize(&io2, 0, &pend, NULL) && pend, "InitOnceBeginInitialize failed");
    SetLastError(0);
    BOOL ok = InitOnceComplete(&io2, 0, (PVOID)(uintptr_t)0x1062u);
    DWORD err = GetLastError();
    CHECK(!ok && err == ERROR_INVALID_PARAMETER, "InitOnceComplete(0x1062) ok=%d err=%lu", ok, (unsigned long)err);
    CHECK(InitOnceComplete(&io2, 0, (PVOID)(uintptr_t)0x1064u), "InitOnceComplete(0x1064) failed");

    /* InitOnceExecuteOnce raises STATUS_INVALID_PARAMETER_3 (0xC00000F1) when callback returns unaligned ctx */
    INIT_ONCE io3;
    InitOnceInitialize(&io3);
    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        PVOID outc = NULL;
        (void)InitOnceExecuteOnce(&io3, io_cb_unaligned, NULL, &outc);
        g_veh_armed = 0;
        CHECK(0, "InitOnceExecuteOnce(unaligned 0x1061) did not raise STATUS_INVALID_PARAMETER_3");
    } else {
        CHECK(g_veh_code == 0xC00000F1u, "InitOnceExecuteOnce raised %08lX expected C00000F1", (unsigned long)g_veh_code);
    }

    /* Aligned callback succeeds */
    INIT_ONCE io4;
    InitOnceInitialize(&io4);
    PVOID outc4 = NULL;
    CHECK(InitOnceExecuteOnce(&io4, io_cb_aligned, NULL, &outc4) && outc4 == (PVOID)(uintptr_t)0x1060u,
          "InitOnceExecuteOnce(aligned 0x1060) failed outc=%p", outc4);
}

static void test_secur32_dbghelp(void)
{
    HMODULE hSec = LoadLibraryA("secur32.dll");
    HMODULE hDbg = LoadLibraryA("dbghelp.dll");
    CHECK(hSec && hDbg, "LoadLibrary secur32/dbghelp");
    if (!hSec || !hDbg) return;

    typedef SECURITY_STATUS (SEC_ENTRY *p_acq_t)(LPCWSTR, LPCWSTR, unsigned long, void *, void *, SEC_GET_KEY_FN, void *, PCredHandle, PTimeStamp);
    typedef SECURITY_STATUS (SEC_ENTRY *p_qca_t)(PCredHandle, unsigned long, void *);
    typedef SECURITY_STATUS (SEC_ENTRY *p_free_t)(PCredHandle);
    typedef LONG (WINAPI *p_lsac_t)(PHANDLE);
    typedef LONG (WINAPI *p_lsal_t)(HANDLE, W1222_ASTR *, PULONG);
    typedef LONG (WINAPI *p_lsad_t)(HANDLE);

    p_acq_t  pAcq  = (p_acq_t)(void *)GetProcAddress(hSec, "AcquireCredentialsHandleW");
    p_qca_t  pQca  = (p_qca_t)(void *)GetProcAddress(hSec, "QueryCredentialsAttributesW");
    p_free_t pFree = (p_free_t)(void *)GetProcAddress(hSec, "FreeCredentialsHandle");
    p_lsac_t pLsaC = (p_lsac_t)(void *)GetProcAddress(hSec, "LsaConnectUntrusted");
    p_lsal_t pLsaL = (p_lsal_t)(void *)GetProcAddress(hSec, "LsaLookupAuthenticationPackage");
    p_lsad_t pLsaD = (p_lsad_t)(void *)GetProcAddress(hSec, "LsaDeregisterLogonProcess");
    CHECK(pAcq && pQca && pFree && pLsaC && pLsaL && pLsaD, "secur32 exports missing");
    if (pAcq && pQca && pFree && pLsaC && pLsaL && pLsaD) {
        /* Schannel SECPKG_CRED_BOTH with SCHANNEL_CRED succeeds; NULL auth still returns SEC_E_NO_CREDENTIALS */
        SCHANNEL_CRED sc;
        memset(&sc, 0, sizeof(sc));
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        CredHandle cred;
        TimeStamp exp;
        SecInvalidateHandle(&cred);
        SECURITY_STATUS st = pAcq(NULL, L"Microsoft Unified Security Protocol Provider", SECPKG_CRED_BOTH,
                                  NULL, &sc, NULL, NULL, &cred, &exp);
        CHECK(st == SEC_E_OK, "Schannel SECPKG_CRED_BOTH with SCHANNEL_CRED st=%08lX", (unsigned long)st);
        if (st == SEC_E_OK) {
            SecPkgCredentials_NamesW names;
            memset(&names, 0, sizeof(names));
            SECURITY_STATUS qst = pQca(&cred, 999u, &names);
            CHECK(qst == SEC_E_UNSUPPORTED_FUNCTION, "Schannel QCA(999) st=%08lX", (unsigned long)qst);
            DWORD prot = 0;
            qst = pQca(&cred, 0x58 /* SECPKG_ATTR_SUPPORTED_PROTOCOLS */, &prot);
            CHECK(qst == SEC_E_OK && (prot & SP_PROT_TLS1_2_CLIENT) && (prot & SP_PROT_TLS1_2_SERVER),
                  "Schannel BOTH SUPPORTED_PROTOCOLS st=%08lX prot=%08lX", (unsigned long)qst, (unsigned long)prot);
            pFree(&cred);
        }
        SecInvalidateHandle(&cred);
        st = pAcq(NULL, L"Microsoft Unified Security Protocol Provider", SECPKG_CRED_BOTH,
                  NULL, NULL, NULL, NULL, &cred, &exp);
        CHECK(st == SEC_E_NO_CREDENTIALS, "Schannel SECPKG_CRED_BOTH(NULL auth) st=%08lX", (unsigned long)st);

        /* LsaLookupAuthenticationPackage writes 0xFFFFFFFF on STATUS_NO_SUCH_PACKAGE */
        HANDLE lsa = NULL;
        CHECK(pLsaC(&lsa) == 0 && lsa != NULL, "LsaConnectUntrusted");
        if (lsa) {
            char bad[] = "NoSuchAuth105";
            W1222_ASTR s = { (USHORT)strlen(bad), (USHORT)(strlen(bad) + 1), bad };
            ULONG pid = 0;
            LONG lst = pLsaL(lsa, &s, &pid);
            CHECK(lst == (LONG)0xC00000FEu && pid == 0xFFFFFFFFu,
                  "LsaLookupAuthenticationPackage(bad) st=%08lX pid=%08lX", (unsigned long)lst, (unsigned long)pid);
            char neg[] = "Negotiate";
            W1222_ASTR s2 = { (USHORT)strlen(neg), (USHORT)(strlen(neg) + 1), neg };
            pid = 99;
            lst = pLsaL(lsa, &s2, &pid);
            CHECK(lst == 0 && pid == 0, "LsaLookupAuthenticationPackage(Negotiate) st=%08lX pid=%lu",
                  (unsigned long)lst, (unsigned long)pid);
            pLsaD(lsa);
        }
    }

    /* dbghelp: SymGetSearchPathW / SymGetSearchPath too-small buffer writes empty string + returns TRUE */
    typedef BOOL (WINAPI *p_siw_t)(HANDLE, PCWSTR, BOOL);
    typedef BOOL (WINAPI *p_sgspw_t)(HANDLE, PWSTR, DWORD);
    typedef BOOL (WINAPI *p_sgspa_t)(HANDLE, PSTR, DWORD);
    typedef BOOL (WINAPI *p_sc_t)(HANDLE);
    typedef PIMAGE_NT_HEADERS (WINAPI *p_inth_t)(PVOID);
    typedef PIMAGE_SECTION_HEADER (WINAPI *p_irts_t)(PIMAGE_NT_HEADERS, PVOID, ULONG);
    typedef PVOID (WINAPI *p_irtv_t)(PIMAGE_NT_HEADERS, PVOID, ULONG, PIMAGE_SECTION_HEADER *);

    p_siw_t   pSiw   = (p_siw_t)(void *)GetProcAddress(hDbg, "SymInitializeW");
    p_sgspw_t pSgspW = (p_sgspw_t)(void *)GetProcAddress(hDbg, "SymGetSearchPathW");
    p_sgspa_t pSgspA = (p_sgspa_t)(void *)GetProcAddress(hDbg, "SymGetSearchPath");
    p_sc_t    pSc    = (p_sc_t)(void *)GetProcAddress(hDbg, "SymCleanup");
    p_inth_t  pInth  = (p_inth_t)(void *)GetProcAddress(hDbg, "ImageNtHeader");
    p_irts_t  pIrts  = (p_irts_t)(void *)GetProcAddress(hDbg, "ImageRvaToSection");
    p_irtv_t  pIrtv  = (p_irtv_t)(void *)GetProcAddress(hDbg, "ImageRvaToVa");
    CHECK(pSiw && pSgspW && pSgspA && pSc && pInth && pIrts && pIrtv, "dbghelp exports missing");
    if (pSiw && pSgspW && pSgspA && pSc) {
        HANDLE hp = (HANDLE)(uintptr_t)0x12220001u;
        CHECK(pSiw(hp, L"C:\\Symbols105", FALSE), "SymInitializeW");
        WCHAR spw[32] = L"XXXX";
        CHECK(pSgspW(hp, spw, 4) && spw[0] == 0, "SymGetSearchPathW(small=4) spw[0]=%04X", (unsigned)spw[0]);
        CHECK(pSgspW(hp, spw, 32) && wcscmp(spw, L"C:\\Symbols105") == 0, "SymGetSearchPathW(fit)");
        char spa[32] = "XXXX";
        CHECK(pSgspA(hp, spa, 4) && spa[0] == 0, "SymGetSearchPath(small=4) spa[0]=%02X", (unsigned)(unsigned char)spa[0]);
        CHECK(pSgspA(hp, spa, 32) && strcmp(spa, "C:\\Symbols105") == 0, "SymGetSearchPath(fit)");
        pSc(hp);
    }

    /* Builtin kernel32.dll has non-zero AddressOfEntryPoint inside .text (ImageRvaToSection/Va non-NULL & callable) */
    if (pInth && pIrts && pIrtv) {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        PIMAGE_NT_HEADERS nt = pInth(k32);
        CHECK(nt != NULL && nt->OptionalHeader.AddressOfEntryPoint != 0,
              "kernel32 AddressOfEntryPoint=%08lX", nt ? (unsigned long)nt->OptionalHeader.AddressOfEntryPoint : 0ul);
        if (nt && nt->OptionalHeader.AddressOfEntryPoint) {
            ULONG ep = nt->OptionalHeader.AddressOfEntryPoint;
            PIMAGE_SECTION_HEADER sec = pIrts(nt, k32, ep);
            PVOID va = pIrtv(nt, k32, ep, NULL);
            CHECK(sec != NULL && va != NULL, "kernel32 ImageRvaToSection=%p ImageRvaToVa=%p", (void *)sec, va);
            typedef BOOL (WINAPI *dllmain_t)(HINSTANCE, DWORD, LPVOID);
            dllmain_t dm = (dllmain_t)(void *)((BYTE *)k32 + ep);
            CHECK(dm((HINSTANCE)k32, DLL_THREAD_ATTACH, NULL) == TRUE, "kernel32 DllMain stub call");
        }
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        PIMAGE_NT_HEADERS nt2 = pInth(ntdll);
        CHECK(nt2 != NULL && nt2->OptionalHeader.AddressOfEntryPoint == 0,
              "ntdll AddressOfEntryPoint=%08lX (expected 0)", nt2 ? (unsigned long)nt2->OptionalHeader.AddressOfEntryPoint : 0ul);
    }
}

static void test_kernel32_disk(void)
{
    DWORD spc = 0, bps = 0, nfc = 0, tnc = 0;
    SetLastError(0);
    BOOL r = GetDiskFreeSpaceW(L"\\\\?\\NoSuchVol105\\", &spc, &bps, &nfc, &tnc);
    DWORD e = GetLastError();
    CHECK(!r && e == ERROR_PATH_NOT_FOUND, "GetDiskFreeSpaceW(\\\\?\\NoSuchVol105\\) r=%d e=%lu", r, (unsigned long)e);

    SetLastError(0);
    r = GetDiskFreeSpaceW(L"C:\\no_such_dir_1222_xyz\\", &spc, &bps, &nfc, &tnc);
    e = GetLastError();
    CHECK(!r && e == ERROR_PATH_NOT_FOUND, "GetDiskFreeSpaceW(C:\\no_such_dir\\) r=%d e=%lu", r, (unsigned long)e);

    SetLastError(0);
    r = GetDiskFreeSpaceW(L"C:\\no_such_file_1222_xyz", &spc, &bps, &nfc, &tnc);
    e = GetLastError();
    CHECK(!r && e == ERROR_FILE_NOT_FOUND, "GetDiskFreeSpaceW(C:\\no_such_file) r=%d e=%lu", r, (unsigned long)e);

    r = GetDiskFreeSpaceW(L"C:\\", &spc, &bps, &nfc, &tnc);
    CHECK(r && bps > 0 && spc > 0, "GetDiskFreeSpaceW(C:\\) r=%d bps=%lu", r, (unsigned long)bps);

    /* NtCreatePrivateNamespace/NtDeletePrivateNamespace must accept probed snapshot of boundary descriptor */
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    typedef LONG (WINAPI *p_ncpn_t)(HANDLE *, ACCESS_MASK, void *, void *);
    typedef LONG (WINAPI *p_ndpn_t)(HANDLE);
    p_ncpn_t pNcpn = nt ? (p_ncpn_t)(void *)GetProcAddress(nt, "NtCreatePrivateNamespace") : NULL;
    p_ndpn_t pNdpn = nt ? (p_ndpn_t)(void *)GetProcAddress(nt, "NtDeletePrivateNamespace") : NULL;
    if (pNcpn && pNdpn) {
        HANDLE bd = CreateBoundaryDescriptorW(L"w1222_pns_bd", 0);
        CHECK(bd != NULL, "CreateBoundaryDescriptorW");
        if (bd) {
            HANDLE ns = NULL;
            LONG st = pNcpn(&ns, MAXIMUM_ALLOWED, NULL, bd);
            CHECK(st == 0 && ns != NULL, "NtCreatePrivateNamespace st=%08lX ns=%p", (unsigned long)st, (void *)ns);
            if (ns) {
                CHECK(pNdpn(ns) == 0, "NtDeletePrivateNamespace");
                CloseHandle(ns);
            }
            DeleteBoundaryDescriptor(bd);
        }
    }
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, w1222_veh);

    test_ntdll_parity();
    test_initonce_alignment();
    test_secur32_dbghelp();
    test_kernel32_disk();

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        fprintf(stderr, "WAVE_1222 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1222 OK\n");
    return 0;
}

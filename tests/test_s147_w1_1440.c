/*
 * Regression tests for Sweep 147 P1 Core Bugs (S147-OPEN-1..4) & P2 Stub Parity (S147-OPEN-5..7):
 *   1. crypt32 (src/crypt_keys.cpp, S147-OPEN-1): PFXExportCertStoreEx writes PKCS#12 MAC;
 *      PFXVerifyPassword rejects wrong passwords on both MAC'd and MAC-less encrypted PFX blobs.
 *   2. advapi32/sechost ETW (src/etw.cpp, S147-OPEN-2): OpenTraceW/A returns (TRACEHANDLE)(ULONG_PTR)-1
 *      (0x00000000FFFFFFFF on i386, ~0ULL on x64); CloseTrace/ProcessTrace reject both values.
 *   3. kernel32 ActCtx (src/actctx.cpp, S147-OPEN-3): DeactivateActCtx(0, 0x12345678) raises
 *      STATUS_INVALID_PARAMETER on both arches (before & after activation), while c^0x100 raises
 *      STATUS_SXS_INVALID_DEACTIVATION and valid cookie on empty stack returns TRUE.
 *   4. ole32 monikers (src/ole32_moniker.cpp, src/ole32_ext.cpp, S147-OPEN-4):
 *      FileMoniker::RelativePathTo excludes `this` leaf filename segment across differing leading "..";
 *      ClassMoniker::BindToStorage returns 0x8007007E (ERROR_MOD_NOT_FOUND) on unregistered CLSID.
 *   5. cryptnet (src/cryptnet.cpp, S147-OPEN-5): I_CryptConvertIriToAsciiOrUnicode{,WithFlags}
 *      Win11 26100 scheme/non-ASCII/xn--/empty/NULL-AV semantics.
 *   6. msi (src/msi_product.cpp, S147-OPEN-6): MsiApplyPatchW/A missing .msp returns 1636
 *      (ERROR_PATCH_PACKAGE_INVALID).
 *   7. bcryptprimitives (src/bcryptprimitives.cpp, S147-OPEN-7):
 *      MSCryptConvertRsaPrivateBlobToFullRsaBlob validates blob before res_len==NULL (NTE_BAD_DATA).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <evntrace.h>
#include <objbase.h>
#include <msi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static jmp_buf g_jmp;
static volatile LONG g_arm = 0;
static volatile DWORD g_exc = 0;
static volatile DWORD g_exc_flags = 0;

static LONG CALLBACK s147_veh(PEXCEPTION_POINTERS ep)
{
    if (InterlockedCompareExchange(&g_arm, 0, 1) == 1) {
        g_exc = ep->ExceptionRecord->ExceptionCode;
        g_exc_flags = ep->ExceptionRecord->ExceptionFlags;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Strip optional trailing MacData (3rd element) from a DER-encoded PKCS#12 PFX SEQUENCE */
static int strip_pfx_mac(const BYTE *in, DWORD in_len, BYTE *out, DWORD *out_len)
{
    if (in_len < 6 || in[0] != 0x30) return 0;
    DWORD pos = 1, seq_len = 0;
    if (in[pos] & 0x80) {
        DWORD n = in[pos++] & 0x7Fu;
        if (!n || n > 4 || pos + n > in_len) return 0;
        for (DWORD i = 0; i < n; i++) seq_len = (seq_len << 8) | in[pos++];
    } else {
        seq_len = in[pos++];
    }
    if (pos + seq_len > in_len) return 0;
    DWORD body_start = pos, body_end = pos + seq_len;
    /* Skip 2 elements: version (INTEGER) and authSafe (ContentInfo SEQUENCE) */
    for (int elem = 0; elem < 2; elem++) {
        if (pos + 2 > body_end) return 0;
        pos++; /* tag */
        DWORD elen = 0;
        if (in[pos] & 0x80) {
            DWORD n = in[pos++] & 0x7Fu;
            if (!n || n > 4 || pos + n > body_end) return 0;
            for (DWORD i = 0; i < n; i++) elen = (elen << 8) | in[pos++];
        } else {
            elen = in[pos++];
        }
        if (pos + elen > body_end) return 0;
        pos += elen;
    }
    /* Remaining bytes [pos..body_end) must be the MacData SEQUENCE */
    if (pos >= body_end || in[pos] != 0x30) return 0;
    DWORD keep = pos - body_start;
    DWORD wp = 0;
    out[wp++] = 0x30;
    if (keep < 0x80) {
        out[wp++] = (BYTE)keep;
    } else if (keep <= 0xFF) {
        out[wp++] = 0x81; out[wp++] = (BYTE)keep;
    } else if (keep <= 0xFFFF) {
        out[wp++] = 0x82; out[wp++] = (BYTE)(keep >> 8); out[wp++] = (BYTE)(keep & 0xFF);
    } else {
        return 0;
    }
    memcpy(out + wp, in + body_start, keep);
    *out_len = wp + keep;
    return 1;
}

/* ============================================================================
 * 3. S147-OPEN-3: DeactivateActCtx (run BEFORE any ActivateActCtx in process!)
 * ============================================================================ */
static void test_actctx_cookie(void)
{
    /* Before any ActivateActCtx has ever run, bogus 0x12345678 must raise STATUS_INVALID_PARAMETER */
    g_exc = 0; g_exc_flags = 0;
    if (setjmp(g_jmp) == 0) {
        InterlockedExchange(&g_arm, 1);
        DeactivateActCtx(0, (ULONG_PTR)0x12345678u);
        InterlockedExchange(&g_arm, 0);
    }
    CHECK(g_exc == 0xC000000Du && (g_exc_flags & EXCEPTION_NONCONTINUABLE),
          "3: pre-init DeactivateActCtx(0x12345678) exc=%#lx flags=%#lx", (unsigned long)g_exc, (unsigned long)g_exc_flags);

    /* Activate process-default (NULL) context so per-process cookie prefix is initialized */
    ULONG_PTR ck = 0;
    CHECK(ActivateActCtx(NULL, &ck) && ck != 0, "3: ActivateActCtx(NULL) failed gle=%lu", GetLastError());
    CHECK(DeactivateActCtx(0, ck), "3: first DeactivateActCtx(ck) failed");

    /* Double-deactivate of genuinely issued cookie on empty stack returns TRUE & keeps LastError (S126-WO-03) */
    g_exc = 0;
    SetLastError(0x13572468u);
    BOOL ok2 = FALSE;
    if (setjmp(g_jmp) == 0) {
        InterlockedExchange(&g_arm, 1);
        ok2 = DeactivateActCtx(0, ck);
        InterlockedExchange(&g_arm, 0);
    }
    CHECK(g_exc == 0 && ok2 == TRUE && GetLastError() == 0x13572468u,
          "3: empty-stack valid cookie ok=%d gle=%#lx exc=%#lx", ok2, (unsigned long)GetLastError(), (unsigned long)g_exc);

    /* Bogus cookie with top nibble 0x1 on empty stack after init must still raise 0xC000000D */
    g_exc = 0;
    if (setjmp(g_jmp) == 0) {
        InterlockedExchange(&g_arm, 1);
        DeactivateActCtx(0, (ULONG_PTR)0x12345678u);
        InterlockedExchange(&g_arm, 0);
    }
    CHECK(g_exc == 0xC000000Du, "3: post-init empty-stack DeactivateActCtx(0x12345678) exc=%#lx", (unsigned long)g_exc);

    /* Cookie with matching prefix but zero sequence bits must raise 0xC000000D */
    g_exc = 0;
    ULONG_PTR zero_seq = ck & ~(ULONG_PTR)(sizeof(void *) == 8 ? 0xFFFFFFFFULL : 0xFFFu);
    if (setjmp(g_jmp) == 0) {
        InterlockedExchange(&g_arm, 1);
        DeactivateActCtx(0, zero_seq);
        InterlockedExchange(&g_arm, 0);
    }
    CHECK(g_exc == 0xC000000Du, "3: zero-seq cookie exc=%#lx", (unsigned long)g_exc);

    /* Active frame: c^0x100 raises STATUS_SXS_INVALID_DEACTIVATION, 0x12345678 raises STATUS_INVALID_PARAMETER */
    ULONG_PTR ck2 = 0;
    CHECK(ActivateActCtx(NULL, &ck2) && ck2 != 0, "3: ActivateActCtx #2");
    g_exc = 0;
    if (setjmp(g_jmp) == 0) {
        InterlockedExchange(&g_arm, 1);
        DeactivateActCtx(0, ck2 ^ (ULONG_PTR)0x100u);
        InterlockedExchange(&g_arm, 0);
    }
    CHECK(g_exc == 0xC0150010u, "3: ck2^0x100 exc=%#lx (want 0xC0150010)", (unsigned long)g_exc);

    g_exc = 0;
    if (setjmp(g_jmp) == 0) {
        InterlockedExchange(&g_arm, 1);
        DeactivateActCtx(0, (ULONG_PTR)0x12345678u);
        InterlockedExchange(&g_arm, 0);
    }
    CHECK(g_exc == 0xC000000Du, "3: active-stack 0x12345678 exc=%#lx", (unsigned long)g_exc);

    CHECK(DeactivateActCtx(0, 0), "3: cookie 0 no-op");
    CHECK(DeactivateActCtx(0, ck2), "3: cleanup DeactivateActCtx(ck2)");
}

/* ============================================================================
 * 1. S147-OPEN-1: crypt32 PFXExportCertStoreEx MAC + PFXVerifyPassword
 * ============================================================================ */
static void test_pfx_mac_and_verify(void)
{
    BYTE subj_der[128];
    DWORD subj_len = sizeof subj_der;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=S147PfxTest", CERT_X500_NAME_STR, NULL,
                         subj_der, &subj_len, NULL), "1: CertStrToNameW");
    CERT_NAME_BLOB subj = { subj_len, subj_der };
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "1: CertCreateSelfSignCertificate");
    if (!cert) return;

    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(store != NULL, "1: CertOpenStore(MEMORY)");
    if (!store) { CertFreeCertificateContext(cert); return; }
    CHECK(CertAddCertificateContextToStore(store, cert, CERT_STORE_ADD_ALWAYS, NULL), "1: add cert");

    /* 1a. Non-empty password export must include PKCS#12 MAC & reject wrong passwords */
    CRYPT_DATA_BLOB pfx = { 0, NULL };
    CHECK(PFXExportCertStoreEx(store, &pfx, L"s147pass", NULL, 0) && pfx.cbData > 0, "1a: size query");
    pfx.pbData = (BYTE *)malloc(pfx.cbData);
    CHECK(pfx.pbData != NULL && PFXExportCertStoreEx(store, &pfx, L"s147pass", NULL, 0), "1a: export");
    if (pfx.pbData) {
        CHECK(PFXIsPFXBlob(&pfx), "1a: PFXIsPFXBlob");
        CHECK(PFXVerifyPassword(&pfx, L"s147pass", 0) == TRUE, "1a: PFXVerifyPassword(right) == TRUE");
        CHECK(PFXVerifyPassword(&pfx, L"wrong", 0) == FALSE, "1a: PFXVerifyPassword(wrong) == FALSE");
        CHECK(PFXVerifyPassword(&pfx, L"", 0) == FALSE, "1a: PFXVerifyPassword(empty) == FALSE");
        CHECK(PFXVerifyPassword(&pfx, NULL, 0) == FALSE, "1a: PFXVerifyPassword(NULL) == FALSE");

        SetLastError(0);
        HCERTSTORE bad = PFXImportCertStore(&pfx, L"wrong", PKCS12_NO_PERSIST_KEY);
        CHECK(bad == NULL && GetLastError() == ERROR_INVALID_PASSWORD,
              "1a: PFXImportCertStore(wrong) -> 86 (got gle=%lu)", GetLastError());
        HCERTSTORE imp = PFXImportCertStore(&pfx, L"s147pass", PKCS12_NO_PERSIST_KEY);
        CHECK(imp != NULL, "1a: PFXImportCertStore(right) failed gle=%lu", GetLastError());
        if (imp) {
            int cnt = 0;
            PCCERT_CONTEXT c = NULL;
            while ((c = CertEnumCertificatesInStore(imp, c)) != NULL) cnt++;
            CHECK(cnt == 1, "1a: imported cert count=%d", cnt);
            CertCloseStore(imp, 0);
        }

        /* 1b. Strip MacData from exported PFX -> verify PFX has MAC AND MAC-less PFX still verifies password! */
        BYTE *nomac = (BYTE *)malloc(pfx.cbData);
        DWORD nomac_len = 0;
        int stripped = nomac ? strip_pfx_mac(pfx.pbData, pfx.cbData, nomac, &nomac_len) : 0;
        CHECK(stripped == 1 && nomac_len < pfx.cbData, "1b: exported PFX contains MacData (%lu -> %lu)",
              (unsigned long)pfx.cbData, (unsigned long)nomac_len);
        if (stripped) {
            CRYPT_DATA_BLOB nm = { nomac_len, nomac };
            CHECK(PFXIsPFXBlob(&nm), "1b: MAC-less PFXIsPFXBlob");
            CHECK(PFXVerifyPassword(&nm, L"s147pass", 0) == TRUE, "1b: MAC-less PFXVerifyPassword(right) == TRUE");
            CHECK(PFXVerifyPassword(&nm, L"wrong", 0) == FALSE, "1b: MAC-less PFXVerifyPassword(wrong) == FALSE");
        }
        free(nomac);
        free(pfx.pbData);
    }

    /* 1c. Empty password export accepts L"" and NULL, rejects L"wrong" */
    CRYPT_DATA_BLOB epfx = { 0, NULL };
    CHECK(PFXExportCertStoreEx(store, &epfx, L"", NULL, 0) && epfx.cbData > 0, "1c: empty pw size query");
    epfx.pbData = (BYTE *)malloc(epfx.cbData);
    if (epfx.pbData && PFXExportCertStoreEx(store, &epfx, L"", NULL, 0)) {
        CHECK(PFXVerifyPassword(&epfx, L"", 0) == TRUE, "1c: empty pw verify L\"\"");
        CHECK(PFXVerifyPassword(&epfx, NULL, 0) == TRUE, "1c: empty pw verify NULL");
        CHECK(PFXVerifyPassword(&epfx, L"wrong", 0) == FALSE, "1c: empty pw rejects L\"wrong\"");
    }
    free(epfx.pbData);

    CertCloseStore(store, 0);
    CertFreeCertificateContext(cert);
}

/* ============================================================================
 * 2. S147-OPEN-2: ETW OpenTraceW/A INVALID_PROCESSTRACE_HANDLE (i386 ABI!)
 * ============================================================================ */
static void test_etw_invalid_handle(void)
{
    const TRACEHANDLE expected = (TRACEHANDLE)(ULONG_PTR)-1;
    if (sizeof(void *) == 4) {
        CHECK(expected == 0x00000000FFFFFFFFULL, "2: i386 expected sentinel");
    } else {
        CHECK(expected == 0xFFFFFFFFFFFFFFFFULL, "2: x64 expected sentinel");
    }

    SetLastError(0);
    TRACEHANDLE h1 = OpenTraceW(NULL);
    CHECK(h1 == expected && GetLastError() == ERROR_INVALID_PARAMETER,
          "2: OpenTraceW(NULL) got 0x%016llx want 0x%016llx gle=%lu",
          (unsigned long long)h1, (unsigned long long)expected, GetLastError());
    if (sizeof(void *) == 4) {
        CHECK(h1 != ~0ULL, "2: i386 OpenTraceW(NULL) must not be ~0ULL");
    }

    EVENT_TRACE_LOGFILEW lfw;
    memset(&lfw, 0, sizeof lfw);
    lfw.LogFileName = (WCHAR *)L"C:\\no_such_s147_trace.etl";
    SetLastError(0);
    TRACEHANDLE h2 = OpenTraceW(&lfw);
    CHECK(h2 == expected && GetLastError() == ERROR_FILE_NOT_FOUND,
          "2: OpenTraceW(missing) got 0x%016llx gle=%lu", (unsigned long long)h2, GetLastError());

    EVENT_TRACE_LOGFILEA lfa;
    memset(&lfa, 0, sizeof lfa);
    lfa.LogFileName = (char *)"C:\\no_such_s147_trace.etl";
    SetLastError(0);
    TRACEHANDLE h3 = OpenTraceA(&lfa);
    CHECK(h3 == expected && GetLastError() == ERROR_FILE_NOT_FOUND,
          "2: OpenTraceA(missing) got 0x%016llx gle=%lu", (unsigned long long)h3, GetLastError());

    /* Both (ULONG_PTR)-1 and ~0ULL must be rejected by CloseTrace and ProcessTrace */
    CHECK(CloseTrace(expected) == ERROR_INVALID_HANDLE, "2: CloseTrace(expected)");
    CHECK(CloseTrace(~0ULL) == ERROR_INVALID_HANDLE, "2: CloseTrace(~0ULL)");
    TRACEHANDLE ha = expected, hb = ~0ULL;
    CHECK(ProcessTrace(&ha, 1, NULL, NULL) == ERROR_INVALID_HANDLE, "2: ProcessTrace(expected)");
    CHECK(ProcessTrace(&hb, 1, NULL, NULL) == ERROR_INVALID_HANDLE, "2: ProcessTrace(~0ULL)");
}

/* ============================================================================
 * 4. S147-OPEN-4: FileMoniker::RelativePathTo & ClassMoniker::BindToStorage
 * ============================================================================ */
static const CLSID kUnregClsid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
static const CLSID kGitClsid   = { 0x00000323, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void check_rel_path(IBindCtx *bc, const WCHAR *src, const WCHAR *dst, HRESULT want_hr, const WCHAR *want_dn)
{
    IMoniker *a = NULL, *b = NULL, *rel = NULL;
    CHECK(CreateFileMoniker(src, &a) == S_OK && a, "4: CreateFileMoniker(%ls)", src);
    CHECK(CreateFileMoniker(dst, &b) == S_OK && b, "4: CreateFileMoniker(%ls)", dst);
    if (a && b) {
        HRESULT hr = IMoniker_RelativePathTo(a, b, &rel);
        CHECK(hr == want_hr && rel != NULL, "4: RelativePathTo(%ls -> %ls) hr=%#lx want %#lx",
              src, dst, (unsigned long)hr, (unsigned long)want_hr);
        if (rel && want_dn) {
            LPOLESTR dn = NULL;
            CHECK(IMoniker_GetDisplayName(rel, bc, NULL, &dn) == S_OK && dn && wcscmp(dn, want_dn) == 0,
                  "4: RelativePathTo(%ls -> %ls) got '%ls' want '%ls'", src, dst, dn ? dn : L"(null)", want_dn);
            if (dn) CoTaskMemFree(dn);
        }
        if (rel) IMoniker_Release(rel);
    }
    if (a) IMoniker_Release(a);
    if (b) IMoniker_Release(b);
}

static void test_monikers(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "4: CoInitializeEx");
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc, "4: CreateBindCtx");
    if (bc) {
        /* Exact S147-RP-16 case + Win11 26100 edge cases (anti==0 vs anti>0 -> MK_S_HIM) */
        check_rel_path(bc, L"..\\a\\b.txt", L"..\\..\\c\\d.txt", S_OK, L"..\\..\\c\\d.txt");
        check_rel_path(bc, L"a\\b", L"..\\c", MK_S_HIM, L"..\\c");
        check_rel_path(bc, L"..\\x", L"..\\..\\y\\z", S_OK, L"..\\y\\z");
        check_rel_path(bc, L"..\\", L"..\\..\\c", S_OK, L"..\\c");
        check_rel_path(bc, L"..\\a\\", L"..\\..\\c", S_OK, L"..\\..\\c");
        check_rel_path(bc, L"..\\..\\x", L"..\\y", MK_S_HIM, L"..\\y");

        /* ClassMoniker::BindToStorage on unregistered CLSID -> 0x8007007E (ERROR_MOD_NOT_FOUND) */
        IMoniker *cm = NULL;
        CHECK(CreateClassMoniker(&kUnregClsid, &cm) == S_OK && cm, "4: CreateClassMoniker(unreg)");
        if (cm) {
            void *out = (void *)(uintptr_t)0xdeadbeef;
            HRESULT hr = IMoniker_BindToStorage(cm, bc, NULL, &IID_IUnknown, &out);
            CHECK(hr == (HRESULT)0x8007007Eu && out == NULL,
                  "4: ClassMoniker::BindToStorage(unreg) hr=%#lx (want 0x8007007E)", (unsigned long)hr);
            /* BindToObject preserves REGDB_E_CLASSNOTREG */
            out = (void *)(uintptr_t)0xdeadbeef;
            hr = IMoniker_BindToObject(cm, bc, NULL, &IID_IUnknown, &out);
            CHECK(hr == REGDB_E_CLASSNOTREG && out == NULL,
                  "4: ClassMoniker::BindToObject(unreg) hr=%#lx (want REGDB_E_CLASSNOTREG)", (unsigned long)hr);
            IMoniker_Release(cm);
        }

        /* Registered CLSID still binds cleanly via BindToStorage */
        IMoniker *cm_ok = NULL;
        CHECK(CreateClassMoniker(&kGitClsid, &cm_ok) == S_OK && cm_ok, "4: CreateClassMoniker(GIT)");
        if (cm_ok) {
            void *obj = NULL;
            HRESULT hr = IMoniker_BindToStorage(cm_ok, bc, NULL, &IID_IClassFactory, &obj);
            CHECK(hr == S_OK && obj != NULL, "4: ClassMoniker::BindToStorage(GIT) hr=%#lx", (unsigned long)hr);
            if (obj) IUnknown_Release((IUnknown *)obj);
            IMoniker_Release(cm_ok);
        }
        IBindCtx_Release(bc);
    }
    CoUninitialize();
}

/* ============================================================================
 * 5. S147-OPEN-5: cryptnet I_CryptConvertIriToAsciiOrUnicode{,WithFlags}
 * ============================================================================ */
static void test_cryptnet_iri(void)
{
    HMODULE h = LoadLibraryA("cryptnet.dll");
    CHECK(h != NULL, "5: LoadLibrary(cryptnet)");
    if (!h) return;
    typedef BOOL (WINAPI *iri_t)(BOOL, LPCWSTR, DWORD *, LPWSTR);
    typedef BOOL (WINAPI *iri_fl_t)(DWORD, LPCWSTR, DWORD *, LPWSTR);
    iri_t pIri = (iri_t)(void *)GetProcAddress(h, "I_CryptConvertIriToAsciiOrUnicode");
    iri_fl_t pIriFl = (iri_fl_t)(void *)GetProcAddress(h, "I_CryptConvertIriToAsciiOrUnicodeWithFlags");
    CHECK(pIri && pIriFl, "5: exports");
    if (!pIri || !pIriFl) { FreeLibrary(h); return; }

    WCHAR buf[128];
    DWORD cch;

    /* pn: bare non-ASCII host -> FALSE, ERROR_INVALID_NAME (123), cch untouched */
    cch = 128; SetLastError(0);
    CHECK(!pIri(FALSE, L"m\u00fcnchen.de", &cch, buf) && GetLastError() == ERROR_INVALID_NAME && cch == 128,
          "5: pn gle=%lu cch=%lu", GetLastError(), (unsigned long)cch);

    /* sh: bare non-ASCII host with short cch=4 -> FALSE, ERROR_INVALID_NAME (123), cch untouched */
    cch = 4; SetLastError(0);
    CHECK(!pIriFl(0x02000000u, L"m\u00fcnchen.de", &cch, buf) && GetLastError() == ERROR_INVALID_NAME && cch == 4,
          "5: sh gle=%lu cch=%lu", GetLastError(), (unsigned long)cch);

    /* un: bare xn-- with fToUnicode=TRUE -> TRUE, LastError kept, unchanged verbatim */
    cch = 128; SetLastError(0x13572468u);
    CHECK(pIri(TRUE, L"xn--mnchen-3ya.de", &cch, buf) && GetLastError() == 0x13572468u &&
          wcscmp(buf, L"xn--mnchen-3ya.de") == 0,
          "5: un gle=%#lx buf='%ls'", (unsigned long)GetLastError(), buf);

    /* em: empty string with 0x02000000 -> TRUE, LastError kept, cch adjusted 128 -> 121 */
    cch = 128; buf[0] = L'Z'; SetLastError(0x13572468u);
    CHECK(pIriFl(0x02000000u, L"", &cch, buf) && GetLastError() == 0x13572468u && buf[0] == 0 && cch == 121,
          "5: em gle=%#lx cch=%lu", (unsigned long)GetLastError(), (unsigned long)cch);

    /* f0: dwFlags=0 verbatim */
    cch = 128; SetLastError(0x13572468u);
    CHECK(pIriFl(0, L"https://a.example/%20b", &cch, buf) && GetLastError() == 0x13572468u &&
          cch == 128 && wcscmp(buf, L"https://a.example/%20b") == 0, "5: f0");

    /* ni & nc: NULL input and NULL pcchOut raise STATUS_ACCESS_VIOLATION */
    cch = 128; g_exc = 0;
    if (setjmp(g_jmp) == 0) {
        InterlockedExchange(&g_arm, 1);
        pIriFl(0, NULL, &cch, buf);
        InterlockedExchange(&g_arm, 0);
    }
    CHECK(g_exc == STATUS_ACCESS_VIOLATION, "5: ni exc=%#lx", (unsigned long)g_exc);

    g_exc = 0;
    if (setjmp(g_jmp) == 0) {
        InterlockedExchange(&g_arm, 1);
        pIriFl(0, L"abc", NULL, buf);
        InterlockedExchange(&g_arm, 0);
    }
    CHECK(g_exc == STATUS_ACCESS_VIOLATION, "5: nc exc=%#lx", (unsigned long)g_exc);

    FreeLibrary(h);
}

/* ============================================================================
 * 6. S147-OPEN-6: MsiApplyPatchW/A missing .msp -> 1636
 * ============================================================================ */
static void test_msi_apply_patch(void)
{
    CHECK(MsiApplyPatchW(NULL, NULL, INSTALLTYPE_DEFAULT, NULL) == ERROR_INVALID_PARAMETER, "6: NULL");
    CHECK(MsiApplyPatchW(L"", NULL, INSTALLTYPE_DEFAULT, NULL) == ERROR_INVALID_PARAMETER, "6: empty");
    CHECK(MsiApplyPatchW(L"C:\\no_such_s147_patch.msp", NULL, INSTALLTYPE_DEFAULT, NULL) == ERROR_PATCH_PACKAGE_INVALID,
          "6: MsiApplyPatchW missing -> 1636");
    CHECK(MsiApplyPatchA("C:\\no_such_s147_patch.msp", NULL, INSTALLTYPE_DEFAULT, NULL) == ERROR_PATCH_PACKAGE_INVALID,
          "6: MsiApplyPatchA missing -> 1636");
    CHECK(MsiApplyPatchW(L"C:\\no_such_s147_patch.msp", NULL, 99, NULL) == ERROR_INVALID_PARAMETER, "6: bad type");
}

/* ============================================================================
 * 7. S147-OPEN-7: bcryptprimitives MSCryptConvertRsaPrivateBlobToFullRsaBlob
 * ============================================================================ */
static void test_bcryptprimitives_precedence(void)
{
    HMODULE m = LoadLibraryA("bcryptprimitives.dll");
    CHECK(m != NULL, "7: LoadLibrary(bcryptprimitives)");
    if (!m) return;
    typedef NTSTATUS (WINAPI *conv_t)(const void *, ULONG, void *, ULONG, ULONG *);
    conv_t pConv = (conv_t)(void *)GetProcAddress(m, "MSCryptConvertRsaPrivateBlobToFullRsaBlob");
    CHECK(pConv != NULL, "7: GetProcAddress");
    if (!pConv) { FreeLibrary(m); return; }

    /* Bad/short/NULL blobs with res_len==NULL must return NTE_BAD_DATA (0x80090005), NOT STATUS_INVALID_PARAMETER */
    BYTE bad[64];
    memset(bad, 0, sizeof bad);
    CHECK(pConv(NULL, 0, NULL, 0, NULL) == (NTSTATUS)0x80090005u, "7: NULL blob + NULL res_len");
    CHECK(pConv(bad, 8, NULL, 0, NULL) == (NTSTATUS)0x80090005u, "7: short blob + NULL res_len");
    CHECK(pConv(bad, sizeof bad, NULL, 0, NULL) == (NTSTATUS)0x80090005u, "7: bad magic + NULL res_len");

    /* Generate a valid RSA-1024 private blob */
    BCRYPT_KEY_HANDLE k = NULL;
    CHECK(BCryptGenerateKeyPair(BCRYPT_RSA_ALG_HANDLE, &k, 1024, 0) == 0 &&
          BCryptFinalizeKeyPair(k, 0) == 0, "7: RSA-1024 gen");
    if (k) {
        BYTE priv[2048], full[2048];
        ULONG cb_priv = 0, cb_res = 0;
        CHECK(BCryptExportKey(k, NULL, BCRYPT_RSAPRIVATE_BLOB, priv, sizeof priv, &cb_priv, 0) == 0, "7: export");

        /* Corrupted prime + res_len==NULL -> STATUS_INVALID_PARAMETER (Win11 26100 p8s2 L450 mut_rsa2 seed 5) */
        priv[cb_priv - 1] ^= 0xFF;
        CHECK(pConv(priv, cb_priv, full, sizeof full, NULL) == (NTSTATUS)0xC000000Du,
              "7: corrupted prime + NULL res_len -> STATUS_INVALID_PARAMETER");
        priv[cb_priv - 1] ^= 0xFF;

        /* Valid blob + res_len==NULL -> STATUS_INVALID_PARAMETER */
        CHECK(pConv(priv, cb_priv, full, sizeof full, NULL) == (NTSTATUS)0xC000000Du,
              "7: valid blob + NULL res_len -> STATUS_INVALID_PARAMETER");

        /* Valid blob + valid res_len -> STATUS_SUCCESS */
        CHECK(pConv(priv, cb_priv, full, sizeof full, &cb_res) == 0 && cb_res > cb_priv &&
              *(const ULONG *)full == BCRYPT_RSAFULLPRIVATE_MAGIC, "7: valid conversion");
        BCryptDestroyKey(k);
    }
    FreeLibrary(m);
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, s147_veh);
    test_actctx_cookie(); /* MUST run first while act_cookie_prefix is still uninitialized */
    test_pfx_mac_and_verify();
    test_etw_invalid_handle();
    test_monikers();
    test_cryptnet_iri();
    test_msi_apply_patch();
    test_bcryptprimitives_precedence();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        printf("TEST_S147_W1_1440 FAILED (%d/%d)\n", g_fail, g_pass + g_fail);
        return 1;
    }
    printf("TEST_S147_W1_1440 OK (%d checks)\n", g_pass);
    return 0;
}

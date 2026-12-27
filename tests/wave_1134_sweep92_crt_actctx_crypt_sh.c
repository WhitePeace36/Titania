/* Wave 1134: Wave #16 sweep92 live Win11 26100 parity regression test covering:
 *   1. crt_stdio_fmt: msvcrt.dll _snprintf ERANGE on truncation, %a/%A 6-digit default precision,
 *      %n disabled by default (EINVAL + NUL buf[0]) and enabled via _set_printf_count_output(1),
 *      msvcrt.dll swscanf(L"", ...) -> 0; UCRT w+,ccs=UTF-8 EINVAL, _IONBF fgets 1-byte read,
 *      UCRT ungetc requiring read-mode (and setvbuf clearing read-mode), _ftelli64 after ungetc.
 *   2. k32_actctx_ldr: CreateActCtxW rejecting duplicate <windowsSettings> in one <application>,
 *      minimal ACTCTXW cbSize (up to lpSource), QueryActCtxW rejecting QUERY_ACTCTX_FLAG_NO_ADDREF
 *      for classes 2/3/4, QueryActCtxSettingsW zeroing *pdwWrittenOrRequired on error,
 *      DeactivateActCtx(FORCE_EARLY_DEACTIVATION) raising continuable 0xC015000F, unloaded builtin
 *      hidden from GetModuleHandle/Ex, LoadLibraryExW(LOAD_LIBRARY_AS_IMAGE_RESOURCE) on system
 *      builtin path, GetModuleHandleW("System32\\kernel32.dll"), GetModuleFileNameW(bad, buf, 0)
 *      -> ERROR_INSUFFICIENT_BUFFER, SearchPathW with relative subpath ("sub\\file.txt").
 *   3. crypt_cert_store: CertAddSerializedElementToStore truncated payload -> ERROR_END_OF_MEDIA,
 *      CertAddCertificateContextToStore not mutating detached source context with prop 3,
 *      CERT_STORE_ADD_REPLACE_EXISTING removing all duplicate copies, CERT_ARCHIVED_PROP_ID skipped
 *      unless CERT_STORE_ENUM_ARCHIVED_FLAG, CERT_KEY_IDENTIFIER_PROP_ID (20) cached,
 *      CertEnumCertificateContextProperties LIFO order, CryptBinaryToStringA NOCRLF|NOCR precedence,
 *      CryptStringToBinaryW(CRYPT_STRING_BINARY) prefix copy, CryptQueryObject empty BLOB -> E_INVALIDARG,
 *      CryptDecodeObjectEx zero-length INTEGER -> CRYPT_E_ASN1_CORRUPT, CRYPT_DECODE_NOCOPY_FLAG.
 *   4. sh_assoc_uri: StrToInt64ExW(..., NULL) -> TRUE (StrToIntExW -> FALSE), UrlApplySchemeW flags=0
 *      defaulting to URL_APPLY_DEFAULT, UrlEscapeW SPACES_ONLY|DONT_ESCAPE_EXTRA_INFO, UrlCombineW
 *      on opaque about:blank, AssocQueryStringW(ASSOCSTR_CONTENTTYPE, ".bat") -> ERROR_NO_ASSOCIATION,
 *      IUriBuilder omitting canonicalized default port under Uri_CREATE_NO_CANONICALIZE,
 *      IUriBuilder::RemoveProperties rejecting Uri_HAS_SCHEME_NAME without modifying,
 *      CoInternetParseIUri PARSE_CANONICALIZE / PARSE_ROOTDOCUMENT trailing slash / PARSE_DOCUMENT creds.
 */
#define COBJMACROS
#include <windows.h>
#include <wincrypt.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <errno.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "crypt32_fixtures.h"

#ifndef QUERY_ACTCTX_FLAG_NO_ADDREF
#define QUERY_ACTCTX_FLAG_NO_ADDREF 0x80000000
#endif
#ifndef DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION
#define DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION 0x00000001
#endif
#ifndef LOAD_LIBRARY_AS_IMAGE_RESOURCE
#define LOAD_LIBRARY_AS_IMAGE_RESOURCE 0x00000020
#endif
#ifndef CERT_STORE_ENUM_ARCHIVED_FLAG
#define CERT_STORE_ENUM_ARCHIVED_FLAG 0x00000200
#endif
#ifndef CERT_ARCHIVED_PROP_ID
#define CERT_ARCHIVED_PROP_ID 19
#endif
#ifndef CRYPT_STRING_NOCRLF
#define CRYPT_STRING_NOCRLF 0x40000000
#endif
#ifndef CRYPT_STRING_NOCR
#define CRYPT_STRING_NOCR 0x80000000
#endif
#ifndef CRYPT_DECODE_NOCOPY_FLAG
#define CRYPT_DECODE_NOCOPY_FLAG 0x00000001
#endif
#ifndef URL_DONT_ESCAPE_EXTRA_INFO
#define URL_DONT_ESCAPE_EXTRA_INFO 0x02000000
#endif
#ifndef URL_ESCAPE_SPACES_ONLY
#define URL_ESCAPE_SPACES_ONLY 0x04000000
#endif

static int fails = 0, checks = 0;
#define CHECK(cond, fmt, ...) do { \
    checks++; \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

static void make_temp_dir(WCHAR *out, DWORD cap)
{
    WCHAR base[MAX_PATH];
    GetTempPathW(MAX_PATH, base);
    _snwprintf(out, cap, L"%swave1134_%lu", base, (unsigned long)GetCurrentProcessId());
    out[cap - 1] = 0;
    CreateDirectoryW(out, NULL);
}

/* ================================================================== 1. crt_stdio_fmt */
static void test_crt_stdio_fmt(const WCHAR *tdir)
{
    HMODULE hm = LoadLibraryA("msvcrt.dll");
    CHECK(hm != NULL, "LoadLibrary(msvcrt.dll)");
    if (hm) {
        int *(__cdecl *p_errno)(void) = (void *)GetProcAddress(hm, "_errno");
        int (__cdecl *p_snprintf)(char *, size_t, const char *, ...) = (void *)GetProcAddress(hm, "_snprintf");
        int (__cdecl *p_set_count)(int) = (void *)GetProcAddress(hm, "_set_printf_count_output");
        int (__cdecl *p_swscanf)(const wchar_t *, const wchar_t *, ...) = (void *)GetProcAddress(hm, "swscanf");

        if (p_errno && p_snprintf) {
            char buf[64];
            /* _snprintf truncation sets ERANGE */
            *p_errno() = 0;
            int r = p_snprintf(buf, 4, "abcdef");
            CHECK(r == -1 && *p_errno() == ERANGE, "msvcrt _snprintf trunc r=%d errno=%d", r, *p_errno());

            /* %a/%A default precision is 6 hex digits on msvcrt.dll */
            memset(buf, 0, sizeof buf);
            r = p_snprintf(buf, sizeof buf, "%a", 1.5);
            CHECK(r > 0 && strcmp(buf, "0x1.800000p+0") == 0, "msvcrt %%a='%s'", buf);

            /* %n disabled by default: returns -1, EINVAL, zeroes buf[0] */
            int cnt = -7;
            strcpy(buf, "ZZZZ");
            *p_errno() = 0;
            r = p_snprintf(buf, sizeof buf, "ab%ncd", &cnt);
            CHECK(r == -1 && *p_errno() == EINVAL && buf[0] == '\0' && cnt == -7,
                  "msvcrt %%n disabled r=%d errno=%d buf0=%d cnt=%d", r, *p_errno(), (int)(unsigned char)buf[0], cnt);

            if (p_set_count) {
                int prev = p_set_count(1);
                CHECK(prev == 0, "msvcrt _set_printf_count_output prev=%d", prev);
                *p_errno() = 0;
                r = p_snprintf(buf, sizeof buf, "ab%ncd", &cnt);
                CHECK(r == 4 && cnt == 2 && strcmp(buf, "abcd") == 0,
                      "msvcrt %%n enabled r=%d cnt=%d buf='%s'", r, cnt, buf);
                p_set_count(0);
            }
        }
        if (p_swscanf) {
            int v = 99;
            int r = p_swscanf(L"", L"%d", &v);
            CHECK(r == 0 && v == 99, "msvcrt swscanf empty r=%d v=%d", r, v);
        }
        FreeLibrary(hm);
    }

    HMODULE hu = LoadLibraryA("ucrtbase.dll");
    CHECK(hu != NULL, "LoadLibrary(ucrtbase.dll)");
    if (hu) {
        int *(__cdecl *u_errno)(void) = (void *)GetProcAddress(hu, "_errno");
        FILE *(__cdecl *u_wfopen)(const wchar_t *, const wchar_t *) = (void *)GetProcAddress(hu, "_wfopen");
        int (__cdecl *u_fclose)(FILE *) = (void *)GetProcAddress(hu, "fclose");
        int (__cdecl *u_setvbuf)(FILE *, char *, int, size_t) = (void *)GetProcAddress(hu, "setvbuf");
        size_t (__cdecl *u_fwrite)(const void *, size_t, size_t, FILE *) = (void *)GetProcAddress(hu, "fwrite");
        int (__cdecl *u_fseeki64)(FILE *, long long, int) = (void *)GetProcAddress(hu, "_fseeki64");
        long long (__cdecl *u_ftelli64)(FILE *) = (void *)GetProcAddress(hu, "_ftelli64");
        char *(__cdecl *u_fgets)(char *, int, FILE *) = (void *)GetProcAddress(hu, "fgets");
        int (__cdecl *u_fgetc)(FILE *) = (void *)GetProcAddress(hu, "fgetc");
        int (__cdecl *u_ungetc)(int, FILE *) = (void *)GetProcAddress(hu, "ungetc");

        if (u_errno && u_wfopen && u_fclose && u_setvbuf && u_fwrite && u_fseeki64 && u_ftelli64 && u_fgets && u_fgetc && u_ungetc) {
            WCHAR p1[MAX_PATH], p2[MAX_PATH];
            _snwprintf(p1, MAX_PATH, L"%s\\u_ccs.txt", tdir);
            _snwprintf(p2, MAX_PATH, L"%s\\u_io.txt", tdir);
            DeleteFileW(p1);
            DeleteFileW(p2);

            /* w+,ccs=UTF-8 on a fresh file leaves errno == EINVAL */
            *u_errno() = 0;
            FILE *f = u_wfopen(p1, L"w+,ccs=UTF-8");
            CHECK(f != NULL && *u_errno() == EINVAL, "ucrt w+,ccs=UTF-8 f=%p errno=%d", (void *)f, *u_errno());
            if (f) u_fclose(f);
            DeleteFileW(p1);

            /* Create binary/text test file "ABCDE" */
            f = u_wfopen(p2, L"wb");
            CHECK(f != NULL, "ucrt wb open");
            if (f) {
                u_fwrite("ABCDE", 1, 5, f);
                u_fclose(f);
            }

            /* _IONBF text-mode fgets(buf, 2, f) reads 1 byte so _ftelli64 == 1 */
            f = u_wfopen(p2, L"r+");
            CHECK(f != NULL, "ucrt r+ open");
            if (f) {
                /* UCRT ungetc before any read fails with EOF */
                int ug0 = u_ungetc('Z', f);
                CHECK(ug0 == EOF, "ucrt ungetc before read got %d (want EOF)", ug0);

                CHECK(u_setvbuf(f, NULL, _IONBF, 0) == 0, "ucrt setvbuf _IONBF");
                char s[4] = { 0 };
                char *got = u_fgets(s, 2, f);
                long long pos = u_ftelli64(f);
                CHECK(got == s && strcmp(s, "A") == 0 && pos == 1,
                      "ucrt _IONBF fgets='%s' pos=%lld", s, pos);

                /* setvbuf on r+ clears read flag -> ungetc fails */
                CHECK(u_setvbuf(f, NULL, _IOFBF, 64) == 0, "ucrt setvbuf _IOFBF");
                int ug1 = u_ungetc('X', f);
                CHECK(ug1 == EOF, "ucrt ungetc after setvbuf got %d (want EOF)", ug1);

                /* Text-mode ungetc at EOF gives valid non-negative ftelli64 */
                CHECK(u_fseeki64(f, 0, SEEK_END) == 0, "fseeki64 end");
                CHECK(u_fgetc(f) == EOF, "fgetc at EOF");
                CHECK(u_ungetc('Q', f) == 'Q', "ungetc at EOF");
                long long peof = u_ftelli64(f);
                CHECK(peof == 4, "ucrt text ftelli64 after ungetc at EOF=%lld (want 4)", peof);
                u_fclose(f);
            }

            /* Binary-mode ungetc at start + EOF ftelli64 */
            f = u_wfopen(p2, L"rb");
            if (f) {
                int c0 = u_fgetc(f);
                CHECK(c0 == 'A', "rb fgetc=%d", c0);
                CHECK(u_ungetc('Z', f) == 'Z', "rb ungetc");
                long long p0 = u_ftelli64(f);
                CHECK(p0 == 0, "ucrt rb ftelli64 after ungetc=%lld (want 0)", p0);
                u_fclose(f);
            }
            DeleteFileW(p2);
        }
        FreeLibrary(hu);
    }
}

/* ================================================================== 2. k32_actctx_ldr */
static jmp_buf g_act_jmp;
static DWORD g_act_flags = 0;
static LONG CALLBACK act_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0xC015000Fu) {
        g_act_flags = ep->ExceptionRecord->ExceptionFlags;
        longjmp(g_act_jmp, (int)code);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void write_ascii_file(const WCHAR *path, const char *data)
{
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, data, (DWORD)strlen(data), &wr, NULL);
        CloseHandle(hf);
    }
}

static void test_k32_actctx_ldr(const WCHAR *tdir)
{
    WCHAR m_dup[MAX_PATH], m_ok[MAX_PATH], sub_dir[MAX_PATH], sub_file[MAX_PATH];
    _snwprintf(m_dup, MAX_PATH, L"%s\\dup_ws.manifest", tdir);
    _snwprintf(m_ok, MAX_PATH, L"%s\\ok.manifest", tdir);
    _snwprintf(sub_dir, MAX_PATH, L"%s\\sub1134", tdir);
    _snwprintf(sub_file, MAX_PATH, L"%s\\sub1134\\hello.txt", tdir);

    /* Manifest with two <asmv3:windowsSettings> inside one <asmv3:application> -> ERROR_SXS_CANT_GEN_ACTCTX (14001) */
    write_ascii_file(m_dup,
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\" xmlns:asmv3=\"urn:schemas-microsoft-com:asm.v3\">\n"
        "  <asmv3:application>\n"
        "    <asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\"><dpiAware>true</dpiAware></asmv3:windowsSettings>\n"
        "    <asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\"><longPathAware>true</longPathAware></asmv3:windowsSettings>\n"
        "  </asmv3:application>\n"
        "</assembly>\n");
    write_ascii_file(m_ok,
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"Wave1134.Test\" version=\"1.0.0.0\"/>\n"
        "</assembly>\n");

    ACTCTXW ac;
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.lpSource = m_dup;
    SetLastError(0);
    HANDLE hdup = CreateActCtxW(&ac);
    CHECK(hdup == INVALID_HANDLE_VALUE && GetLastError() == 14001,
          "duplicate windowsSettings h=%p err=%lu", (void *)hdup, (unsigned long)GetLastError());
    if (hdup != INVALID_HANDLE_VALUE) ReleaseActCtx(hdup);

    /* Minimal cbSize up to lpSource succeeds when dwFlags == 0 */
    memset(&ac, 0, sizeof ac);
    ac.cbSize = (ULONG)(offsetof(ACTCTXW, lpSource) + sizeof(ac.lpSource));
    ac.lpSource = m_ok;
    HANDLE hok = CreateActCtxW(&ac);
    CHECK(hok != INVALID_HANDLE_VALUE, "minimal ACTCTXW cbSize=%lu err=%lu",
          (unsigned long)ac.cbSize, (unsigned long)GetLastError());

    if (hok != INVALID_HANDLE_VALUE) {
        /* QueryActCtxW rejects QUERY_ACTCTX_FLAG_NO_ADDREF on classes 2, 3, 4 */
        BYTE qbuf[256];
        SIZE_T written = 0;
        DWORD idx = 0;
        SetLastError(0);
        CHECK(!QueryActCtxW(QUERY_ACTCTX_FLAG_NO_ADDREF, hok, NULL, 2, qbuf, sizeof qbuf, &written) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "QueryActCtxW cls=2 NO_ADDREF err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!QueryActCtxW(QUERY_ACTCTX_FLAG_NO_ADDREF, hok, &idx, 3, qbuf, sizeof qbuf, &written) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "QueryActCtxW cls=3 NO_ADDREF err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!QueryActCtxW(QUERY_ACTCTX_FLAG_NO_ADDREF, hok, &idx, 4, qbuf, sizeof qbuf, &written) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "QueryActCtxW cls=4 NO_ADDREF err=%lu", (unsigned long)GetLastError());

        /* QueryActCtxSettingsW zeroes *pdwWrittenOrRequired on failure */
        BOOL (WINAPI *pQSettings)(DWORD, HANDLE, PCWSTR, PCWSTR, PWSTR, SIZE_T, SIZE_T *) =
            (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueryActCtxSettingsW");
        if (pQSettings) {
            WCHAR sbuf[32];
            SIZE_T sw = 0x1234;
            BOOL ok = pQSettings(0, hok, L"http://schemas.microsoft.com/SMI/2005/WindowsSettings",
                                 L"noSuchSetting", sbuf, 32, &sw);
            CHECK(!ok && sw == 0, "QueryActCtxSettingsW fail ok=%d sw=%lu", ok, (unsigned long)sw);
        }

        /* DeactivateActCtx(FORCE_EARLY_DEACTIVATION) on non-top cookie raises continuable 0xC015000F */
        ULONG_PTR c1 = 0, c2 = 0;
        CHECK(ActivateActCtx(hok, &c1) && ActivateActCtx(hok, &c2), "ActivateActCtx x2");
        PVOID veh = AddVectoredExceptionHandler(TRUE, act_veh);
        g_act_flags = 0xFFFF;
        int ex = setjmp(g_act_jmp);
        if (!ex) DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, c1);
        RemoveVectoredExceptionHandler(veh);
        CHECK((DWORD)ex == 0xC015000Fu && !(g_act_flags & EXCEPTION_NONCONTINUABLE),
              "FORCE_EARLY_DEACTIVATION ex=0x%08x flags=0x%lx", ex, (unsigned long)g_act_flags);
        CHECK(DeactivateActCtx(0, c2) && DeactivateActCtx(0, c1), "cleanup DeactivateActCtx");
        ReleaseActCtx(hok);
    }

    /* Unloaded builtin DLL hidden from GetModuleHandleW / GetModuleHandleExW */
    HMODULE hms = LoadLibraryW(L"msimg32.dll");
    CHECK(hms != NULL, "LoadLibraryW(msimg32.dll)");
    if (hms) {
        CHECK(GetModuleHandleW(L"msimg32.dll") == hms, "GetModuleHandleW(msimg32) while loaded");
        CHECK(FreeLibrary(hms), "FreeLibrary(msimg32)");
        SetLastError(0);
        CHECK(GetModuleHandleW(L"msimg32.dll") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "GetModuleHandleW(msimg32) after unload err=%lu", (unsigned long)GetLastError());
        HMODULE hq = (HMODULE)(uintptr_t)1;
        SetLastError(0);
        CHECK(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, L"msimg32.dll", &hq) &&
              hq == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "GetModuleHandleExW(msimg32) after unload err=%lu", (unsigned long)GetLastError());
    }

    /* LoadLibraryExW with LOAD_LIBRARY_AS_IMAGE_RESOURCE on system builtin path */
    HMODULE hres = LoadLibraryExW(L"C:\\Windows\\System32\\kernel32.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    CHECK(hres != NULL, "LoadLibraryExW(kernel32, AS_IMAGE_RESOURCE) err=%lu", (unsigned long)GetLastError());
    if (hres) CHECK(FreeLibrary(hres), "FreeLibrary(AS_IMAGE_RESOURCE)");

    /* GetModuleHandleW("System32\\kernel32.dll") resolves against C:\Windows\ */
    CHECK(GetModuleHandleW(L"System32\\kernel32.dll") == GetModuleHandleW(L"kernel32.dll"),
          "GetModuleHandleW(System32\\kernel32.dll)");

    /* Win11 26100 (sweep121_win26100_{x64,x86}.tsv S121-LC-43): GetModuleFileNameW validates hModule before nSize==0 */
    WCHAR mf[4];
    SetLastError(0);
    DWORD mfr = GetModuleFileNameW((HMODULE)(uintptr_t)0x12345678, mf, 0);
    CHECK(mfr == 0 && GetLastError() == ERROR_MOD_NOT_FOUND,
          "GetModuleFileNameW(bad, buf, 0) r=%lu err=%lu", (unsigned long)mfr, (unsigned long)GetLastError());
    SetLastError(0);
    mfr = GetModuleFileNameW(GetModuleHandleW(L"kernel32.dll"), mf, 0);
    CHECK(mfr == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleFileNameW(k32, buf, 0) r=%lu err=%lu", (unsigned long)mfr, (unsigned long)GetLastError());

    /* SearchPathW with relative subpath containing '\' joins lpPath */
    CreateDirectoryW(sub_dir, NULL);
    write_ascii_file(sub_file, "ok");
    WCHAR spbuf[MAX_PATH];
    DWORD spr = SearchPathW(tdir, L"sub1134\\hello.txt", NULL, MAX_PATH, spbuf, NULL);
    CHECK(spr > 0 && spr < MAX_PATH, "SearchPathW relative subpath r=%lu err=%lu",
          (unsigned long)spr, (unsigned long)GetLastError());

    DeleteFileW(sub_file);
    RemoveDirectoryW(sub_dir);
    DeleteFileW(m_dup);
    DeleteFileW(m_ok);
}

/* ================================================================== 3. crypt_cert_store */
static void test_crypt_cert_store(void)
{
    PCCERT_CONTEXT cA = CertCreateCertificateContext(X509_ASN_ENCODING, fx_leaf_der, sizeof fx_leaf_der);
    CHECK(cA != NULL, "CertCreateCertificateContext");
    if (!cA) return;

    /* CertAddCertificateContextToStore must NOT mutate detached cA with prop 3 */
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(st != NULL, "CertOpenStore MEMORY");
    if (st) {
        CHECK(CertAddCertificateContextToStore(st, cA, CERT_STORE_ADD_ALWAYS, NULL), "ADD_ALWAYS #1");
        CHECK(CertAddCertificateContextToStore(st, cA, CERT_STORE_ADD_ALWAYS, NULL), "ADD_ALWAYS #2");
        CHECK(CertEnumCertificateContextProperties(cA, 0) == 0,
              "detached cA still has 0 props after add (got %lu)",
              (unsigned long)CertEnumCertificateContextProperties(cA, 0));

        /* CERT_STORE_ADD_REPLACE_EXISTING removes ALL matching duplicates */
        CHECK(CertAddCertificateContextToStore(st, cA, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "REPLACE_EXISTING");
        DWORD cnt = 0;
        PCCERT_CONTEXT it = NULL;
        while ((it = CertEnumCertificatesInStore(st, it)) != NULL) cnt++;
        CHECK(cnt == 1, "REPLACE_EXISTING left %lu certs (want 1)", (unsigned long)cnt);

        /* CERT_ARCHIVED_PROP_ID skipped unless CERT_STORE_ENUM_ARCHIVED_FLAG */
        it = CertEnumCertificatesInStore(st, NULL);
        CHECK(it != NULL, "enum stored cert");
        if (it) {
            CRYPT_DATA_BLOB empty = { 0, NULL };
            CHECK(CertSetCertificateContextProperty(it, CERT_ARCHIVED_PROP_ID, 0, &empty), "set ARCHIVED prop");
            CertFreeCertificateContext(it);
        }
        CHECK(CertEnumCertificatesInStore(st, NULL) == NULL, "archived cert hidden from default enum");
        CHECK(CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_ANY, NULL, NULL) == NULL,
              "archived cert hidden from default find");

        HCERTSTORE st_arch = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_ENUM_ARCHIVED_FLAG, NULL);
        if (st_arch) {
            PCCERT_CONTEXT sc = NULL;
            CHECK(CertAddCertificateContextToStore(st_arch, cA, CERT_STORE_ADD_NEW, &sc) && sc != NULL, "add to arch store");
            if (sc) {
                CRYPT_DATA_BLOB empty = { 0, NULL };
                CHECK(CertSetCertificateContextProperty(sc, CERT_ARCHIVED_PROP_ID, 0, &empty), "set ARCHIVED on arch store");
                CertFreeCertificateContext(sc);
            }
            PCCERT_CONTEXT found = CertEnumCertificatesInStore(st_arch, NULL);
            CHECK(found != NULL, "archived cert visible with CERT_STORE_ENUM_ARCHIVED_FLAG");
            if (found) CertFreeCertificateContext(found);
            CertCloseStore(st_arch, 0);
        }
        CertCloseStore(st, 0);
    }

    /* CERT_KEY_IDENTIFIER_PROP_ID (20) cached & CertEnumCertificateContextProperties LIFO order */
    BYTE tmp[64];
    DWORD tlen = sizeof tmp;
    CHECK(CertGetCertificateContextProperty(cA, CERT_MD5_HASH_PROP_ID, tmp, &tlen), "get MD5 prop (4)");
    CRYPT_DATA_BLOB fn = { 8, (BYTE *)L"abc\0" };
    CHECK(CertSetCertificateContextProperty(cA, CERT_FRIENDLY_NAME_PROP_ID, 0, &fn), "set FRIENDLY_NAME (11)");
    tlen = sizeof tmp;
    CHECK(CertGetCertificateContextProperty(cA, CERT_KEY_IDENTIFIER_PROP_ID, tmp, &tlen), "get KEY_ID prop (20)");
    DWORD p0 = CertEnumCertificateContextProperties(cA, 0);
    DWORD p1 = CertEnumCertificateContextProperties(cA, p0);
    DWORD p2 = CertEnumCertificateContextProperties(cA, p1);
    DWORD p3 = CertEnumCertificateContextProperties(cA, p2);
    CHECK(p0 == CERT_KEY_IDENTIFIER_PROP_ID && p1 == CERT_FRIENDLY_NAME_PROP_ID &&
          p2 == CERT_MD5_HASH_PROP_ID && p3 == 0,
          "LIFO props got %lu,%lu,%lu,%lu (want 20,11,4,0)",
          (unsigned long)p0, (unsigned long)p1, (unsigned long)p2, (unsigned long)p3);

    /* CertAddSerializedElementToStore truncated payload -> ERROR_END_OF_MEDIA (1100) */
    BYTE ser[4096];
    DWORD ser_len = sizeof ser;
    CHECK(CertSerializeCertificateStoreElement(cA, 0, ser, &ser_len) && ser_len > 20, "serialize elem");
    SetLastError(0);
    CHECK(!CertAddSerializedElementToStore(NULL, ser, ser_len - 5, CERT_STORE_ADD_NEW, 0,
                                           CERT_STORE_ALL_CONTEXT_FLAG, NULL, NULL) &&
          GetLastError() == ERROR_END_OF_MEDIA,
          "truncated serialized elem err=%lu (want 1100)", (unsigned long)GetLastError());
    CertFreeCertificateContext(cA);

    /* CryptBinaryToStringA: NOCRLF | NOCR omits newline */
    const BYTE raw2[2] = { 0x41, 0x42 };
    char bstr[16];
    DWORD blen = sizeof bstr;
    CHECK(CryptBinaryToStringA(raw2, 2, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF | CRYPT_STRING_NOCR, bstr, &blen) &&
          blen == 4 && strcmp(bstr, "QUI=") == 0,
          "CryptBinaryToStringA NOCRLF|NOCR len=%lu str='%s'", (unsigned long)blen, bstr);

    /* CryptStringToBinaryW(CRYPT_STRING_BINARY) prefix copy when *pcbBinary < len */
    BYTE bout[4] = { 0 };
    DWORD bcb = 2, bskip = 99, bused = 99;
    CHECK(CryptStringToBinaryW(L"SGVsbG8=", 0, CRYPT_STRING_BINARY, bout, &bcb, &bskip, &bused) &&
          bcb == 2 && bskip == 0 && bused == CRYPT_STRING_BINARY && bout[0] == 'S' && bout[1] == 'G',
          "CryptStringToBinaryW BINARY cap=2 cb=%lu used=%lu %02x%02x",
          (unsigned long)bcb, (unsigned long)bused, bout[0], bout[1]);

    /* CryptQueryObject empty BLOB -> E_INVALIDARG */
    CRYPT_DATA_BLOB empty_blob = { 0, NULL };
    SetLastError(0);
    CHECK(!CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &empty_blob, CERT_QUERY_CONTENT_FLAG_ALL,
                            CERT_QUERY_FORMAT_FLAG_ALL, 0, NULL, NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == (DWORD)E_INVALIDARG,
          "CryptQueryObject empty BLOB err=0x%08lx", (unsigned long)GetLastError());

    /* CryptDecodeObjectEx zero-length INTEGER -> CRYPT_E_ASN1_CORRUPT (0x80093103) */
    const BYTE empty_int[2] = { 0x02, 0x00 };
    int iv = 0;
    DWORD iv_len = sizeof iv;
    SetLastError(0);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, empty_int, sizeof empty_int,
                               0, NULL, &iv, &iv_len) &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_CORRUPT,
          "empty INTEGER err=0x%08lx (want 0x80093103)", (unsigned long)GetLastError());

    /* CryptDecodeObjectEx CRYPT_DECODE_NOCOPY_FLAG on X509_OCTET_STRING */
    const BYTE oct_der[6] = { 0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF };
    CRYPT_DATA_BLOB oct_out;
    DWORD oct_sz = sizeof oct_out;
    memset(&oct_out, 0, sizeof oct_out);
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, oct_der, sizeof oct_der,
                              CRYPT_DECODE_NOCOPY_FLAG, NULL, &oct_out, &oct_sz) &&
          oct_sz == sizeof oct_out && oct_out.cbData == 4 && oct_out.pbData == oct_der + 2,
          "NOCOPY OCTET_STRING sz=%lu cb=%lu ptr_ok=%d",
          (unsigned long)oct_sz, (unsigned long)oct_out.cbData, oct_out.pbData == oct_der + 2);
}

/* ================================================================== 4. sh_assoc_uri */
static void test_sh_assoc_uri(void)
{
    /* StrToInt64ExW(..., NULL) -> TRUE, StrToIntExW(..., NULL) -> FALSE */
    CHECK(StrToInt64ExW(L"12345", 0, NULL) == TRUE, "StrToInt64ExW NULL out -> TRUE");
    CHECK(StrToInt64ExW(L"0x10", STIF_SUPPORT_HEX, NULL) == TRUE, "StrToInt64ExW hex NULL out -> TRUE");
    CHECK(StrToInt64ExW(L"abc", 0, NULL) == FALSE, "StrToInt64ExW bad NULL out -> FALSE");
    CHECK(StrToIntExW(L"12345", 0, NULL) == FALSE, "StrToIntExW NULL out -> FALSE");

    /* UrlApplySchemeW flags=0 defaults to URL_APPLY_DEFAULT */
    WCHAR buf[300];
    DWORD n = 300;
    HRESULT hr = UrlApplySchemeW(L"ftp.example.com/x", buf, &n, 0);
    CHECK(hr == S_OK && wcscmp(buf, L"http://ftp.example.com/x") == 0,
          "UrlApplySchemeW(0) hr=0x%08lx buf='%ls'", (unsigned long)hr, buf);

    /* UrlEscapeW SPACES_ONLY | DONT_ESCAPE_EXTRA_INFO stops before ? and #,
     * whereas UrlCanonicalizeW ignores DONT_ESCAPE_EXTRA_INFO when SPACES_ONLY is set */
    n = 300;
    hr = UrlEscapeW(L"http://a b/c d?e f#g h", buf, &n, URL_ESCAPE_SPACES_ONLY | URL_DONT_ESCAPE_EXTRA_INFO);
    CHECK(hr == S_OK && wcscmp(buf, L"http://a%20b/c%20d?e f#g h") == 0,
          "UrlEscapeW SPACES_ONLY|DONT_ESCAPE_EXTRA_INFO hr=0x%08lx buf='%ls'", (unsigned long)hr, buf);
    n = 300;
    hr = UrlCanonicalizeW(L"http://a b/c d?e f", buf, &n, URL_ESCAPE_SPACES_ONLY | URL_DONT_ESCAPE_EXTRA_INFO);
    CHECK(hr == S_OK && wcscmp(buf, L"http://a%20b/c%20d?e%20f") == 0,
          "UrlCanonicalizeW SPACES_ONLY|DONT_ESCAPE_EXTRA_INFO hr=0x%08lx buf='%ls'", (unsigned long)hr, buf);

    /* UrlCombineW on opaque about:blank */
    n = 300;
    hr = UrlCombineW(L"about:blank", L"../x/y.htm", buf, &n, 0);
    CHECK(hr == S_OK && wcscmp(buf, L"about:blank../x/y.htm") == 0,
          "UrlCombineW(about:blank) hr=0x%08lx buf='%ls'", (unsigned long)hr, buf);

    /* AssocQueryStringW(ASSOCSTR_CONTENTTYPE, ".bat") -> ERROR_NO_ASSOCIATION (0x80070483) */
    n = 0;
    hr = AssocQueryStringW(0, ASSOCSTR_CONTENTTYPE, L".bat", NULL, NULL, &n);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION),
          "AssocQueryStringW(.bat, CONTENTTYPE) hr=0x%08lx", (unsigned long)hr);

    /* IUriBuilder omits canonicalized default port even when CreateUri uses Uri_CREATE_NO_CANONICALIZE */
    IUri *u1 = NULL, *u2 = NULL;
    IUriBuilder *ub = NULL;
    CHECK(CreateUri(L"http://User:Pass@example.com:80/a/b/../c%7e?q=1#frag", 0, 0, &u1) == S_OK && u1 != NULL,
          "CreateUri u1");
    if (u1) {
        CHECK(CreateIUriBuilder(u1, 0, 0, &ub) == S_OK && ub != NULL, "CreateIUriBuilder");
        if (ub) {
            CHECK(IUriBuilder_SetFragment(ub, L"#frag2") == S_OK, "SetFragment");
            CHECK(IUriBuilder_CreateUri(ub, Uri_CREATE_NO_CANONICALIZE, 0, 0, &u2) == S_OK && u2 != NULL,
                  "IUriBuilder::CreateUri(NO_CANONICALIZE)");
            if (u2) {
                BSTR b = NULL;
                CHECK(IUri_GetAbsoluteUri(u2, &b) == S_OK && b &&
                      wcscmp(b, L"http://User:Pass@example.com/a/c~?q=1#frag2") == 0,
                      "builder abs='%ls'", b ? b : L"(null)");
                if (b) SysFreeString(b);
                IUri_Release(u2);
            }
            IUriBuilder_Release(ub);
        }

        /* CoInternetParseIUri PARSE_DOCUMENT preserves credentials and strips #fragment */
        DWORD got = 0;
        hr = CoInternetParseIUri(u1, PARSE_DOCUMENT, 0, buf, 300, &got, 0);
        CHECK(hr == S_OK && wcscmp(buf, L"http://User:Pass@example.com/a/c~?q=1") == 0,
              "PARSE_DOCUMENT hr=0x%08lx got=%lu buf='%ls'", (unsigned long)hr, (unsigned long)got, buf);
        IUri_Release(u1);
    }

    /* IUriBuilder::RemoveProperties rejects Uri_HAS_SCHEME_NAME without setting modified */
    IUri *ujs = NULL;
    CHECK(CreateUri(L"javascript:alert(1)", 0, 0, &ujs) == S_OK && ujs != NULL, "CreateUri javascript");
    if (ujs) {
        ub = NULL;
        CHECK(CreateIUriBuilder(ujs, 0, 0, &ub) == S_OK && ub != NULL, "CreateIUriBuilder js");
        if (ub) {
            BOOL mod = TRUE;
            CHECK(IUriBuilder_RemoveProperties(ub, Uri_HAS_SCHEME_NAME) == E_INVALIDARG,
                  "RemoveProperties(SCHEME_NAME) -> E_INVALIDARG");
            CHECK(IUriBuilder_HasBeenModified(ub, &mod) == S_OK && mod == FALSE,
                  "RemoveProperties invalid did not modify (mod=%d)", mod);
            IUriBuilder_Release(ub);
        }
        IUri_Release(ujs);
    }

    /* CoInternetParseIUri PARSE_CANONICALIZE lowercases host from NO_CANONICALIZE URI */
    IUri *unc = NULL;
    CHECK(CreateUri(L"http://Host.Example/p", Uri_CREATE_NO_CANONICALIZE, 0, &unc) == S_OK && unc != NULL,
          "CreateUri Host.Example");
    if (unc) {
        DWORD got = 0;
        hr = CoInternetParseIUri(unc, PARSE_CANONICALIZE, 0, buf, 300, &got, 0);
        CHECK(hr == S_OK && wcscmp(buf, L"http://host.example/p") == 0,
              "PARSE_CANONICALIZE hr=0x%08lx buf='%ls'", (unsigned long)hr, buf);
        IUri_Release(unc);
    }

    /* CoInternetParseIUri PARSE_ROOTDOCUMENT appends trailing '/' */
    IUri *uftp = NULL;
    CHECK(CreateUri(L"ftp://User:Pass@example.com/dir/f", 0, 0, &uftp) == S_OK && uftp != NULL, "CreateUri ftp");
    if (uftp) {
        DWORD got = 0;
        hr = CoInternetParseIUri(uftp, PARSE_ROOTDOCUMENT, 0, buf, 300, &got, 0);
        CHECK(hr == S_OK && wcscmp(buf, L"ftp://User:Pass@example.com/") == 0,
              "PARSE_ROOTDOCUMENT hr=0x%08lx buf='%ls'", (unsigned long)hr, buf);
        IUri_Release(uftp);
    }
}

int main(void)
{
    WCHAR tdir[MAX_PATH];
    make_temp_dir(tdir, MAX_PATH);
    test_crt_stdio_fmt(tdir);
    test_k32_actctx_ldr(tdir);
    test_crypt_cert_store();
    test_sh_assoc_uri();
    RemoveDirectoryW(tdir);
    if (fails) {
        printf("WAVE_1134 FAIL (%d/%d failed)\n", fails, checks);
        return 1;
    }
    printf("WAVE_1134 OK (%d checks)\n", checks);
    return 0;
}

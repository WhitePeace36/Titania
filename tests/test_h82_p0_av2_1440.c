/* Regression test for Bug Hunt 82 Domain 2 Part B:
 *   - H82-AV-05 + H82-AV-17: p2_security_ext.cpp (DsMakePasswordCredentialsA/W >1024 chars, fault-safe pAuthIdentity, DsCrackSpnA >1024)
 *   - H82-AV-08: esent.cpp (JetGetSystemParameterA/W >65535 chars, truncation, fault-safe buffers, invalid instance precedence)
 *   - H82-AV-11: mmio.cpp (mmioRenameA/W file rename, custom MMIOPROC callback, fault-safe info/from/to)
 *   - H82-AV-12: ansi_compat.cpp (CreateAcceleratorTableA / CopyAcceleratorTableA fault-safe & non-ASCII masking)
 *   - H82-AV-13: kernel32_more (GetVolumePathNamesForVolumeNameA/W), mscms (Associate/DisassociateColorProfileFromDeviceA/W),
 *                advapi32_sec_audit_ext (AuditQuery/SetGlobalSaclA), p3_nobuiltin_a (RegCd/RegWinStation A),
 *                file / file_map / loader_api / ntdll_obj sanity checks
 *   - H82-AV-16: avicap32.cpp (capGetDriverDescriptionA/W large >65536 buffer & fault-safe output)
 *   - H82-AV-17: snmp_net_ext (CompressPhoneNumber >256, SnmpMgrStrToOid >2048), eat_grouped_sat (URLQualifyA/W >4096),
 *                p3_adsldpc (BuildADsParentPath >4096)
 *   - H82-AV-18: wininet.cpp (InternetQueryOptionA/W INTERNET_OPTION_PROXY zeroing, fault-safe buf/len, proxy/bypass round-trip)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H82-AV-05 + H82-AV-17: ntdsapi (p2_security_ext.cpp) ---- */
typedef struct {
    WCHAR *User;
    ULONG  UserLength;
    WCHAR *Domain;
    ULONG  DomainLength;
    WCHAR *Password;
    ULONG  PasswordLength;
    ULONG  Flags;
} SEC_WINNT_AUTH_IDENTITY_W_;

static void test_p2_security_ext(void *na_page, void *ro_page)
{
    HMODULE h = LoadLibraryA("ntdsapi.dll");
    CHECK(h != NULL, "LoadLibrary(ntdsapi.dll) err=%lu", (unsigned long)GetLastError());
    if (!h) return;

    typedef DWORD (WINAPI *pfn_make_a)(const char *, const char *, const char *, void **);
    typedef DWORD (WINAPI *pfn_make_w)(const WCHAR *, const WCHAR *, const WCHAR *, void **);
    typedef void  (WINAPI *pfn_free)(void *);
    typedef DWORD (WINAPI *pfn_crack_a)(const char *, DWORD *, char *, DWORD *, char *, DWORD *, char *, USHORT *);

    pfn_make_a pMakeA = (pfn_make_a)GetProcAddress(h, "DsMakePasswordCredentialsA");
    pfn_make_w pMakeW = (pfn_make_w)GetProcAddress(h, "DsMakePasswordCredentialsW");
    pfn_free   pFree  = (pfn_free)GetProcAddress(h, "DsFreePasswordCredentials");
    pfn_crack_a pCrackA = (pfn_crack_a)GetProcAddress(h, "DsCrackSpnA");
    CHECK(pMakeA && pMakeW && pFree && pCrackA, "ntdsapi exports missing");
    if (!pMakeA || !pMakeW || !pFree || !pCrackA) { FreeLibrary(h); return; }

    /* Fault-safe pAuthIdentity and string probes */
    CHECK(pMakeA("u", "d", "p", (void **)na_page) == ERROR_INVALID_PARAMETER, "DsMakePasswordCredentialsA(na out)");
    CHECK(pMakeA("u", "d", "p", (void **)ro_page) == ERROR_INVALID_PARAMETER, "DsMakePasswordCredentialsA(ro out)");
    CHECK(pMakeW(L"u", L"d", L"p", (void **)na_page) == ERROR_INVALID_PARAMETER, "DsMakePasswordCredentialsW(na out)");
    CHECK(pMakeW(L"u", L"d", L"p", (void **)ro_page) == ERROR_INVALID_PARAMETER, "DsMakePasswordCredentialsW(ro out)");

    void *id = (void *)(uintptr_t)0x1234;
    CHECK(pMakeA((const char *)na_page, "d", "p", &id) == ERROR_INVALID_PARAMETER && id == NULL,
          "DsMakePasswordCredentialsA(na user)");
    id = (void *)(uintptr_t)0x1234;
    CHECK(pMakeW(L"u", (const WCHAR *)na_page, L"p", &id) == ERROR_INVALID_PARAMETER && id == NULL,
          "DsMakePasswordCredentialsW(na domain)");

    /* >1024-char credentials (previously rejected by artificial 1024 cap) */
    const size_t N = 2000;
    char *ua = (char *)malloc(N + 1);
    char *da = (char *)malloc(N + 1);
    char *pa = (char *)malloc(N + 1);
    CHECK(ua && da && pa, "malloc creds");
    if (ua && da && pa) {
        memset(ua, 'u', N); ua[N] = 0;
        memset(da, 'd', N); da[N] = 0;
        memset(pa, 'p', N); pa[N] = 0;
        id = NULL;
        DWORD rc = pMakeA(ua, da, pa, &id);
        CHECK(rc == ERROR_SUCCESS && id != NULL, "DsMakePasswordCredentialsA(2000) rc=%lu", (unsigned long)rc);
        if (rc == ERROR_SUCCESS && id) {
            SEC_WINNT_AUTH_IDENTITY_W_ *wid = (SEC_WINNT_AUTH_IDENTITY_W_ *)id;
            CHECK(wid->UserLength == N && wid->DomainLength == N && wid->PasswordLength == N,
                  "DsMakePasswordCredentialsA lengths=%lu/%lu/%lu",
                  (unsigned long)wid->UserLength, (unsigned long)wid->DomainLength, (unsigned long)wid->PasswordLength);
            CHECK(wid->User && wid->User[0] == L'u' && wid->User[N - 1] == L'u' && wid->User[N] == 0, "User content");
            CHECK(wid->Domain && wid->Domain[0] == L'd' && wid->Domain[N - 1] == L'd' && wid->Domain[N] == 0, "Domain content");
            CHECK(wid->Password && wid->Password[0] == L'p' && wid->Password[N - 1] == L'p' && wid->Password[N] == 0, "Password content");
            pFree(id);
        }
    }
    free(ua); free(da); free(pa);

    /* >1024-char SPN in DsCrackSpnA */
    char *spn = (char *)malloc(2200);
    char *cls = (char *)malloc(2200);
    char *nm  = (char *)malloc(2200);
    if (spn && cls && nm) {
        memcpy(spn, "HTTP/", 5);
        memset(spn + 5, 'h', 1500);
        strcpy(spn + 1505, ".example.com:8080");
        DWORD c_len = 2200, n_len = 2200;
        USHORT port = 0;
        DWORD rc = pCrackA(spn, &c_len, cls, &n_len, nm, NULL, NULL, &port);
        CHECK(rc == ERROR_SUCCESS && strcmp(cls, "HTTP") == 0 && port == 8080 && strlen(nm) == 1512,
              "DsCrackSpnA(1522) rc=%lu cls=%s port=%u nlen=%zu", (unsigned long)rc, cls, (unsigned)port, strlen(nm));
    }
    free(spn); free(cls); free(nm);
    FreeLibrary(h);
}

/* ---- 2. H82-AV-08: esent.dll (JetGetSystemParameterA/W) ---- */
static void test_esent(void *na_page, void *ro_page)
{
    HMODULE h = LoadLibraryA("esent.dll");
    CHECK(h != NULL, "LoadLibrary(esent.dll) err=%lu", (unsigned long)GetLastError());
    if (!h) return;

    typedef LONG (WINAPI *pfn_create)(ULONG_PTR *, const char *);
    typedef LONG (WINAPI *pfn_term)(ULONG_PTR);
    typedef LONG (WINAPI *pfn_set_a)(ULONG_PTR *, ULONG_PTR, ULONG, ULONG_PTR, const char *);
    typedef LONG (WINAPI *pfn_get_a)(ULONG_PTR, ULONG_PTR, ULONG, ULONG_PTR *, char *, ULONG);
    typedef LONG (WINAPI *pfn_get_w)(ULONG_PTR, ULONG_PTR, ULONG, ULONG_PTR *, WCHAR *, ULONG);

    pfn_create pCreate = (pfn_create)GetProcAddress(h, "JetCreateInstanceA");
    pfn_term   pTerm   = (pfn_term)GetProcAddress(h, "JetTerm");
    pfn_set_a  pSetA   = (pfn_set_a)GetProcAddress(h, "JetSetSystemParameterA");
    pfn_get_a  pGetA   = (pfn_get_a)GetProcAddress(h, "JetGetSystemParameterA");
    pfn_get_w  pGetW   = (pfn_get_w)GetProcAddress(h, "JetGetSystemParameterW");
    CHECK(pCreate && pTerm && pSetA && pGetA && pGetW, "esent exports missing");
    if (!pCreate || !pTerm || !pSetA || !pGetA || !pGetW) { FreeLibrary(h); return; }

    ULONG_PTR inst = 0;
    LONG rc = pCreate(&inst, "h82_av2_inst");
    CHECK(rc == 0 && inst != 0, "JetCreateInstanceA rc=%ld", (long)rc);
    if (rc == 0 && inst) {
        const ULONG JET_paramSystemPath = 0;
        const size_t BIG = 70000;
        char *big_in = (char *)malloc(BIG + 1);
        char *big_out = (char *)calloc(BIG + 64, 1);
        CHECK(big_in && big_out, "malloc esent");
        if (big_in && big_out) {
            memset(big_in, 'E', BIG);
            big_in[0] = 'C'; big_in[1] = ':'; big_in[2] = '\\';
            big_in[BIG - 1] = 'Z';
            big_in[BIG] = 0;
            rc = pSetA(&inst, 0, JET_paramSystemPath, 0, big_in);
            CHECK(rc == 0, "JetSetSystemParameterA(70000) rc=%ld", (long)rc);

            /* Must retrieve full 70,000 bytes without 65535 truncation */
            rc = pGetA(inst, 0, JET_paramSystemPath, NULL, big_out, (ULONG)(BIG + 64));
            CHECK(rc == 0 && strlen(big_out) == BIG && memcmp(big_out, big_in, BIG + 1) == 0,
                  "JetGetSystemParameterA(70000) rc=%ld len=%zu", (long)rc, strlen(big_out));

            /* Truncation warning on small buffer */
            char small_buf[16];
            memset(small_buf, 0x55, sizeof(small_buf));
            rc = pGetA(inst, 0, JET_paramSystemPath, NULL, small_buf, 10);
            CHECK(rc == 1006 /* JET_wrnBufferTruncated */ && small_buf[9] == 0 && memcmp(small_buf, "C:\\EEEEEE", 9) == 0,
                  "JetGetSystemParameterA(trunc) rc=%ld buf=%s", (long)rc, small_buf);

            /* Fault-safe output buffer and invalid instance precedence */
            CHECK(pGetA(inst, 0, JET_paramSystemPath, NULL, (char *)na_page, 32) == -1003 /* JET_errInvalidParameter */,
                  "JetGetSystemParameterA(na_page)");
            CHECK(pGetA(inst, 0, JET_paramSystemPath, NULL, (char *)ro_page, 32) == -1003,
                  "JetGetSystemParameterA(ro_page)");
            CHECK(pGetW(inst, 0, JET_paramSystemPath, NULL, (WCHAR *)ro_page, 32) == -1003,
                  "JetGetSystemParameterW(ro_page)");
            CHECK(pGetA((ULONG_PTR)0xDEADBEEF, 0, JET_paramSystemPath, NULL, (char *)na_page, 32) == -1115 /* JET_errInvalidInstance */,
                  "JetGetSystemParameterA(invalid inst precedence)");
        }
        free(big_in);
        free(big_out);
        pTerm(inst);
    }
    FreeLibrary(h);
}

/* ---- 3. H82-AV-11: winmm.dll (mmioRenameA/W) ---- */
typedef struct {
    DWORD  dwFlags;
    DWORD  fccIOProc;
    void  *pIOProc;
    UINT   wErrorRet;
    HANDLE htask;
    LONG   cchBuffer;
    char  *pchBuffer;
    char  *pchNext;
    char  *pchEndRead;
    char  *pchEndWrite;
    LONG   lBufOffset;
    LONG   lDiskOffset;
    DWORD  adwInfo[3];
    DWORD  dwReserved1;
    DWORD  dwReserved2;
    HANDLE hmmio;
} MMIOINFO_T;

static int g_mmio_cb_called;
static LRESULT CALLBACK test_mmio_proc(char *lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    (void)lpmmioinfo;
    if (uMsg == 6 /* MMIOM_RENAME */) {
        g_mmio_cb_called++;
        const char *a = (const char *)lParam1;
        const char *b = (const char *)lParam2;
        if (a && b && strcmp(a, "src.dat") == 0 && strcmp(b, "dst.dat") == 0)
            return 0;
        return 77;
    }
    return 0;
}

static void test_mmio(void *na_page)
{
    HMODULE h = LoadLibraryA("winmm.dll");
    CHECK(h != NULL, "LoadLibrary(winmm.dll)");
    if (!h) return;
    typedef UINT (WINAPI *pfn_ren_a)(const char *, const char *, const MMIOINFO_T *, DWORD);
    typedef UINT (WINAPI *pfn_ren_w)(const WCHAR *, const WCHAR *, const MMIOINFO_T *, DWORD);
    pfn_ren_a pRenA = (pfn_ren_a)GetProcAddress(h, "mmioRenameA");
    pfn_ren_w pRenW = (pfn_ren_w)GetProcAddress(h, "mmioRenameW");
    CHECK(pRenA && pRenW, "mmioRenameA/W missing");
    if (!pRenA || !pRenW) { FreeLibrary(h); return; }

    /* Fault-safe info/from/to */
    CHECK(pRenA("a", "b", (const MMIOINFO_T *)na_page, 0) == 11 /* MMSYSERR_INVALPARAM */, "mmioRenameA(na info)");
    CHECK(pRenW(L"a", L"b", (const MMIOINFO_T *)na_page, 0) == 11, "mmioRenameW(na info)");
    CHECK(pRenA((const char *)na_page, "b", NULL, 0) == 11, "mmioRenameA(na from)");
    CHECK(pRenA("a", (const char *)na_page, NULL, 0) == 11, "mmioRenameA(na to)");

    /* Custom MMIOPROC callback */
    MMIOINFO_T mi;
    memset(&mi, 0, sizeof(mi));
    mi.pIOProc = (void *)test_mmio_proc;
    g_mmio_cb_called = 0;
    UINT r = pRenA("src.dat", "dst.dat", &mi, 0);
    CHECK(r == 0 && g_mmio_cb_called == 1, "mmioRenameA(pIOProc) r=%u called=%d", r, g_mmio_cb_called);

    /* Real file rename round-trip */
    char tmp[MAX_PATH] = {0}, f1[MAX_PATH] = {0}, f2[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tmp);
    snprintf(f1, sizeof(f1), "%sh82_mmio_%lu_a.tmp", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(f2, sizeof(f2), "%sh82_mmio_%lu_b.tmp", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA mmio src");
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        r = pRenA(f1, f2, NULL, 0);
        CHECK(r == 0 && GetFileAttributesA(f2) != INVALID_FILE_ATTRIBUTES, "mmioRenameA(file) r=%u", r);
        DeleteFileA(f2);
        DeleteFileA(f1);
    }
    FreeLibrary(h);
}

/* ---- 4. H82-AV-12: user32.dll (CreateAcceleratorTableA / CopyAcceleratorTableA) ---- */
static void test_accel(void *na_page, void *ro_page)
{
    SetLastError(0);
    HACCEL ha = CreateAcceleratorTableA((LPACCEL)na_page, 4);
    CHECK(ha == NULL && GetLastError() == ERROR_NOACCESS,
          "CreateAcceleratorTableA(na_page) ha=%p err=%lu", (void *)ha, (unsigned long)GetLastError());

    ACCEL in[2];
    in[0].fVirt = 0;         in[0].key = 0x0141; in[0].cmd = 10; /* high byte masked -> 'A' */
    in[1].fVirt = FVIRTKEY;  in[1].key = VK_F1;  in[1].cmd = 20;
    ha = CreateAcceleratorTableA(in, 2);
    CHECK(ha != NULL, "CreateAcceleratorTableA(valid) err=%lu", (unsigned long)GetLastError());
    if (ha) {
        SetLastError(0);
        int r = CopyAcceleratorTableA(ha, (LPACCEL)na_page, 2);
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "CopyAcceleratorTableA(na_page) r=%d err=%lu", r, (unsigned long)GetLastError());

        SetLastError(0);
        r = CopyAcceleratorTableA(ha, (LPACCEL)ro_page, 2);
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "CopyAcceleratorTableA(ro_page) r=%d err=%lu", r, (unsigned long)GetLastError());

        ACCEL out[2];
        memset(out, 0, sizeof(out));
        r = CopyAcceleratorTableA(ha, out, 2);
        CHECK(r == 2 && out[0].key == 'A' && out[0].cmd == 10 && out[1].key == VK_F1 && out[1].cmd == 20,
              "CopyAcceleratorTableA(valid) r=%d k0=0x%x k1=0x%x", r, out[0].key, out[1].key);
        DestroyAcceleratorTable(ha);
    }

    /* Non-ASCII wide char entry must be zeroed by CopyAcceleratorTableA */
    ACCEL win[1];
    win[0].fVirt = 0; win[0].key = 0x0100; win[0].cmd = 30;
    HACCEL hw = CreateAcceleratorTableW(win, 1);
    CHECK(hw != NULL, "CreateAcceleratorTableW(non-ascii)");
    if (hw) {
        ACCEL out[1] = {{ 0, 0xFFFF, 0 }};
        int r = CopyAcceleratorTableA(hw, out, 1);
        CHECK(r == 1 && out[0].key == 0 && out[0].cmd == 30, "CopyAcceleratorTableA(non-ascii) r=%d k=0x%x", r, out[0].key);
        DestroyAcceleratorTable(hw);
    }

    /* Invalid handle precedence before output probe */
    SetLastError(0);
    int r = CopyAcceleratorTableA((HACCEL)(uintptr_t)0x12345, (LPACCEL)na_page, 2);
    CHECK(r == 0 && GetLastError() == 1403 /* ERROR_INVALID_ACCEL_HANDLE */,
          "CopyAcceleratorTableA(bad handle) r=%d err=%lu", r, (unsigned long)GetLastError());
}

/* ---- 5. H82-AV-13: kernel32_more / mscms / advapi32_sec_audit_ext / p3_nobuiltin_a ---- */
static void test_av13(void *na_page, void *ro_page)
{
    /* GetVolumePathNamesForVolumeNameA/W fault safety */
    DWORD ret = 0;
    char vbuf[256];
    WCHAR wvbuf[256];
    SetLastError(0);
    BOOL ok = GetVolumePathNamesForVolumeNameA((LPCSTR)na_page, vbuf, sizeof(vbuf), &ret);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetVolumePathNamesForVolumeNameA(na vol) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    ok = GetVolumePathNamesForVolumeNameW((LPCWSTR)na_page, wvbuf, 256, &ret);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetVolumePathNamesForVolumeNameW(na vol) err=%lu", (unsigned long)GetLastError());

    char vname[128] = {0};
    if (GetVolumeNameForVolumeMountPointA("C:\\", vname, sizeof(vname))) {
        ret = 0;
        ok = GetVolumePathNamesForVolumeNameA(vname, vbuf, sizeof(vbuf), &ret);
        CHECK(ok && ret >= 4 && vbuf[0] == 'C' && vbuf[1] == ':', "GetVolumePathNamesForVolumeNameA(C:) ok=%d ret=%lu", ok, (unsigned long)ret);
    }

    /* mscms Associate/DisassociateColorProfileFromDeviceA/W */
    HMODULE hmscms = LoadLibraryA("mscms.dll");
    if (hmscms) {
        typedef BOOL (WINAPI *pfn_cms_a)(LPCSTR, LPCSTR, LPCSTR);
        typedef BOOL (WINAPI *pfn_cms_w)(LPCWSTR, LPCWSTR, LPCWSTR);
        pfn_cms_a pAssocA = (pfn_cms_a)GetProcAddress(hmscms, "AssociateColorProfileWithDeviceA");
        pfn_cms_w pAssocW = (pfn_cms_w)GetProcAddress(hmscms, "AssociateColorProfileWithDeviceW");
        pfn_cms_a pDisA   = (pfn_cms_a)GetProcAddress(hmscms, "DisassociateColorProfileFromDeviceA");
        pfn_cms_w pDisW   = (pfn_cms_w)GetProcAddress(hmscms, "DisassociateColorProfileFromDeviceW");
        CHECK(pAssocA && pAssocW && pDisA && pDisW, "mscms exports missing");
        if (pAssocA && pAssocW && pDisA && pDisW) {
            CHECK(!pAssocW(NULL, (LPCWSTR)na_page, L"h82_dev") && GetLastError() == ERROR_INVALID_PARAMETER, "AssociateW(na)");
            CHECK(pAssocW(NULL, L"h82_prof.icm", L"h82_dev"), "AssociateW(valid)");
            CHECK(pDisW(NULL, L"h82_prof.icm", L"h82_dev"), "DisassociateW(valid)");
            CHECK(!pDisA(NULL, (LPCSTR)na_page, "dev") && GetLastError() == ERROR_INVALID_PARAMETER, "DisassociateA(na)");
            CHECK(pAssocA(NULL, "h82_prof.icm", "h82_dev"), "AssociateA(valid)");
            CHECK(pDisA(NULL, "h82_prof.icm", "h82_dev"), "DisassociateA(valid)");
        }
        FreeLibrary(hmscms);
    }

    /* advapi32 AuditQuery/SetGlobalSaclA */
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    if (hadv) {
        typedef BOOLEAN (WINAPI *pfn_aq_a)(const char *, void **);
        typedef BOOLEAN (WINAPI *pfn_as_a)(const char *, void *);
        pfn_aq_a pAqA = (pfn_aq_a)GetProcAddress(hadv, "AuditQueryGlobalSaclA");
        pfn_as_a pAsA = (pfn_as_a)GetProcAddress(hadv, "AuditSetGlobalSaclA");
        CHECK(pAqA && pAsA, "Audit*GlobalSaclA exports missing");
        if (pAqA && pAsA) {
            void *acl = NULL;
            SetLastError(0);
            CHECK(!pAqA((const char *)na_page, &acl) && GetLastError() == ERROR_INVALID_PARAMETER, "AuditQueryGlobalSaclA(na type)");
            SetLastError(0);
            CHECK(!pAqA("File", (void **)ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "AuditQueryGlobalSaclA(ro out)");
            SetLastError(0);
            CHECK(!pAsA((const char *)na_page, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "AuditSetGlobalSaclA(na type)");
            CHECK(pAqA("File", &acl) != 0, "AuditQueryGlobalSaclA(File) err=%lu", (unsigned long)GetLastError());
        }
        FreeLibrary(hadv);
    }

    /* regapi (p3_nobuiltin_a.cpp): RegCd*A / RegWinStation*A */
    HMODULE hreg = LoadLibraryA("regapi.dll");
    if (hreg) {
        typedef HANDLE (WINAPI *pfn_open_a)(const char *);
        typedef BOOL   (WINAPI *pfn_close)(HANDLE);
        typedef DWORD  (WINAPI *pfn_cd_cr_a)(HANDLE, const char *, BOOL, const void *, DWORD);
        typedef DWORD  (WINAPI *pfn_cd_qr_a)(HANDLE, const char *, void *, DWORD, DWORD *);
        typedef DWORD  (WINAPI *pfn_cd_dl_a)(HANDLE, const char *);
        typedef DWORD  (WINAPI *pfn_ws_cr_a)(HANDLE, const char *, BOOL, const void *, DWORD);
        typedef DWORD  (WINAPI *pfn_ws_dl_a)(HANDLE, const char *);
        pfn_open_a  pOpen = (pfn_open_a)GetProcAddress(hreg, "RegOpenServerA");
        pfn_close   pClose = (pfn_close)GetProcAddress(hreg, "RegCloseServer");
        pfn_cd_cr_a pCdCr = (pfn_cd_cr_a)GetProcAddress(hreg, "RegCdCreateA");
        pfn_cd_qr_a pCdQr = (pfn_cd_qr_a)GetProcAddress(hreg, "RegCdQueryA");
        pfn_cd_dl_a pCdDl = (pfn_cd_dl_a)GetProcAddress(hreg, "RegCdDeleteA");
        pfn_ws_cr_a pWsCr = (pfn_ws_cr_a)GetProcAddress(hreg, "RegWinStationCreateA");
        pfn_ws_dl_a pWsDl = (pfn_ws_dl_a)GetProcAddress(hreg, "RegWinStationDeleteA");
        CHECK(pOpen && pClose && pCdCr && pCdQr && pCdDl && pWsCr && pWsDl, "regapi exports missing");
        if (pOpen && pClose && pCdCr && pCdQr && pCdDl && pWsCr && pWsDl) {
            HANDLE srv = pOpen(NULL);
            CHECK(srv != NULL, "RegOpenServerA(NULL)");
            if (srv) {
                const char payload[8] = "H82DATA";
                char out[16] = {0};
                DWORD got = 0;
                CHECK(pCdCr(srv, (const char *)na_page, TRUE, payload, sizeof(payload)) == ERROR_INVALID_PARAMETER, "RegCdCreateA(na)");
                CHECK(pCdCr(srv, "cd_h82", TRUE, payload, sizeof(payload)) == ERROR_SUCCESS, "RegCdCreateA(valid)");
                CHECK(pCdQr(srv, "cd_h82", out, sizeof(out), &got) == ERROR_SUCCESS && got == sizeof(payload) && memcmp(out, payload, sizeof(payload)) == 0,
                      "RegCdQueryA(valid)");
                CHECK(pCdDl(srv, "cd_h82") == ERROR_SUCCESS, "RegCdDeleteA(valid)");
                CHECK(pWsCr(srv, (const char *)na_page, TRUE, payload, sizeof(payload)) == ERROR_INVALID_PARAMETER, "RegWinStationCreateA(na)");
                CHECK(pWsCr(srv, "ws_h82", TRUE, payload, sizeof(payload)) == ERROR_SUCCESS, "RegWinStationCreateA(valid)");
                CHECK(pWsDl(srv, "ws_h82") == ERROR_SUCCESS, "RegWinStationDeleteA(valid)");
                pClose(srv);
            }
        }
        FreeLibrary(hreg);
    }
}

/* ---- 6. H82-AV-16: avicap32.dll ---- */
static void test_avicap32(void *ro_page)
{
    HMODULE h = LoadLibraryA("avicap32.dll");
    CHECK(h != NULL, "LoadLibrary(avicap32.dll)");
    if (!h) return;
    typedef BOOL (WINAPI *pfn_desc_a)(WORD, LPSTR, INT, LPSTR, INT);
    typedef BOOL (WINAPI *pfn_desc_w)(WORD, LPWSTR, INT, LPWSTR, INT);
    pfn_desc_a pDescA = (pfn_desc_a)GetProcAddress(h, "capGetDriverDescriptionA");
    pfn_desc_w pDescW = (pfn_desc_w)GetProcAddress(h, "capGetDriverDescriptionW");
    CHECK(pDescA && pDescW, "avicap32 exports missing");
    if (pDescA && pDescW) {
        char *na = (char *)calloc(70000, 1);
        char *va = (char *)calloc(70000, 1);
        WCHAR *nw = (WCHAR *)calloc(70000, sizeof(WCHAR));
        WCHAR *vw = (WCHAR *)calloc(70000, sizeof(WCHAR));
        if (na && va && nw && vw) {
            /* Large >65536 buffer must not fail/abort; result depends on presence of v4l2 cam */
            (void)pDescA(0, na, 70000, va, 70000);
            (void)pDescW(0, nw, 70000, vw, 70000);
            /* Read-only output page must not SIGSEGV */
            (void)pDescA(0, (LPSTR)ro_page, 64, (LPSTR)ro_page, 64);
            (void)pDescW(0, (LPWSTR)ro_page, 64, (LPWSTR)ro_page, 64);
        }
        free(na); free(va); free(nw); free(vw);
    }
    FreeLibrary(h);
}

/* ---- 7. H82-AV-17: snmp_net_ext / eat_grouped_sat / p3_adsldpc ---- */
typedef struct {
    BYTE  bfPrivilege;
    WCHAR wszPhoneNumber[129];
} RAS_USER_0_T;

static void test_av17(void *na_page, void *ro_page)
{
    /* mprapi.dll (snmp_net_ext.cpp): CompressPhoneNumber >256 + RasPrivilegeAndCallBackNumber fixed-field overflow guard */
    HMODULE hmpr = LoadLibraryA("mprapi.dll");
    if (hmpr) {
        typedef DWORD (WINAPI *pfn_cmp)(const WCHAR *, WCHAR *);
        typedef DWORD (WINAPI *pfn_ras_cb)(BOOL, RAS_USER_0_T *);
        pfn_cmp pCmp = (pfn_cmp)GetProcAddress(hmpr, "CompressPhoneNumber");
        pfn_ras_cb pRasCb = (pfn_ras_cb)GetProcAddress(hmpr, "RasPrivilegeAndCallBackNumber");
        CHECK(pCmp != NULL && pRasCb != NULL, "mprapi exports missing");
        if (pCmp) {
            const size_t N = 600;
            WCHAR *in = (WCHAR *)calloc(N + 1, sizeof(WCHAR));
            WCHAR *out = (WCHAR *)calloc(N + 1, sizeof(WCHAR));
            if (in && out) {
                for (size_t i = 0; i < N; i++) in[i] = (i % 2 == 0) ? L'5' : L'-';
                DWORD rc = pCmp(in, out);
                CHECK(rc == ERROR_SUCCESS && wcslen(out) == N / 2 && out[0] == L'5' && out[N / 2 - 1] == L'5',
                      "CompressPhoneNumber(600) rc=%lu len=%zu", (unsigned long)rc, wcslen(out));
            }
            free(in); free(out);
        }
        if (pRasCb) {
            CHECK(pRasCb(TRUE, (RAS_USER_0_T *)na_page) == ERROR_INVALID_PARAMETER, "RasPrivilegeAndCallBackNumber(na)");
            CHECK(pRasCb(TRUE, (RAS_USER_0_T *)ro_page) == ERROR_INVALID_PARAMETER, "RasPrivilegeAndCallBackNumber(ro)");
            /* Review regression: unterminated 129-WCHAR wszPhoneNumber followed by mapped non-NUL bytes must NOT smash host stack */
            struct { RAS_USER_0_T u; WCHAR tail[512]; } ovf;
            memset(&ovf, 0, sizeof(ovf));
            ovf.u.bfPrivilege = 1;
            for (size_t i = 0; i < 129; i++) ovf.u.wszPhoneNumber[i] = L'9';
            for (size_t i = 0; i < 511; i++) ovf.tail[i] = L'9';
            ovf.tail[511] = 0;
            CHECK(pRasCb(TRUE, &ovf.u) == ERROR_INVALID_PARAMETER, "RasPrivilegeAndCallBackNumber(unterminated 129)");
            /* Valid phone number compresses cleanly in-place */
            RAS_USER_0_T valid_u;
            memset(&valid_u, 0, sizeof(valid_u));
            valid_u.bfPrivilege = 1;
            wcscpy(valid_u.wszPhoneNumber, L"1-(800) 555-0199");
            CHECK(pRasCb(TRUE, &valid_u) == ERROR_SUCCESS && wcscmp(valid_u.wszPhoneNumber, L"18005550199") == 0,
                  "RasPrivilegeAndCallBackNumber(valid)");
        }
        FreeLibrary(hmpr);
    }

    /* shdocvw.dll (eat_grouped_sat.cpp): URLQualifyA/W with >4096-char URL */
    HMODULE hshd = LoadLibraryA("shdocvw.dll");
    if (hshd) {
        typedef HRESULT (WINAPI *pfn_uqa)(const char *, DWORD, char **);
        typedef HRESULT (WINAPI *pfn_uqw)(const WCHAR *, DWORD, WCHAR **);
        pfn_uqa pUqA = (pfn_uqa)GetProcAddress(hshd, "URLQualifyA");
        pfn_uqw pUqW = (pfn_uqw)GetProcAddress(hshd, "URLQualifyW");
        CHECK(pUqA && pUqW, "URLQualifyA/W missing");
        if (pUqA && pUqW) {
            const size_t N = 5000;
            char *ua = (char *)malloc(N + 32);
            WCHAR *uw = (WCHAR *)malloc((N + 32) * sizeof(WCHAR));
            if (ua && uw) {
                memcpy(ua, "https://example.com/", 20);
                memset(ua + 20, 'a', N);
                ua[20 + N] = 0;
                for (size_t i = 0; i <= 20 + N; i++) uw[i] = (WCHAR)(unsigned char)ua[i];
                char *oa = NULL;
                WCHAR *ow = NULL;
                HRESULT hra = pUqA(ua, 0, &oa);
                HRESULT hrw = pUqW(uw, 0, &ow);
                CHECK(hra == S_OK && oa != NULL && strlen(oa) >= 20 + N, "URLQualifyA(5020) hr=0x%08lx", (unsigned long)hra);
                CHECK(hrw == S_OK && ow != NULL && wcslen(ow) >= 20 + N, "URLQualifyW(5020) hr=0x%08lx", (unsigned long)hrw);
                if (oa) LocalFree(oa);
                if (ow) LocalFree(ow);
            }
            free(ua); free(uw);
        }
        FreeLibrary(hshd);
    }

    /* adsldpc.dll (p3_adsldpc.cpp): BuildADsParentPath with >4096-char DN */
    HMODULE hads = LoadLibraryA("adsldpc.dll");
    if (hads) {
        typedef HRESULT (WINAPI *pfn_bpp)(const WCHAR *, WCHAR **, WCHAR **);
        typedef BOOL    (WINAPI *pfn_fmem)(void *);
        pfn_bpp pBpp = (pfn_bpp)GetProcAddress(hads, "BuildADsParentPath");
        pfn_fmem pFree = (pfn_fmem)GetProcAddress(hads, "FreeADsMem");
        CHECK(pBpp != NULL, "BuildADsParentPath missing");
        if (pBpp) {
            const size_t N = 5000;
            WCHAR *dn = (WCHAR *)calloc(N + 64, sizeof(WCHAR));
            if (dn) {
                wcscpy(dn, L"LDAP://CN=");
                size_t pos = wcslen(dn);
                for (size_t i = 0; i < N; i++) dn[pos + i] = L'x';
                wcscpy(dn + pos + N, L",DC=corp,DC=local");
                WCHAR *parent = NULL, *cn = NULL;
                HRESULT hr = pBpp(dn, &parent, &cn);
                CHECK(hr == S_OK && parent && cn && wcslen(cn) == N + 3,
                      "BuildADsParentPath(5027) hr=0x%08lx cnlen=%zu", (unsigned long)hr, cn ? wcslen(cn) : 0);
                if (parent && pFree) pFree(parent);
                if (cn && pFree) pFree(cn);
            }
            free(dn);
        }
        FreeLibrary(hads);
    }
}

/* ---- 8. H82-AV-18: wininet.dll (INTERNET_OPTION_PROXY) ---- */
typedef struct {
    DWORD dwAccessType;
    const char *lpszProxy;
    const char *lpszProxyBypass;
} INET_PROXY_INFO_A_;

typedef struct {
    DWORD dwAccessType;
    const WCHAR *lpszProxy;
    const WCHAR *lpszProxyBypass;
} INET_PROXY_INFO_W_;

static void test_wininet_proxy(void *na_page, void *ro_page)
{
    HMODULE h = LoadLibraryA("wininet.dll");
    CHECK(h != NULL, "LoadLibrary(wininet.dll)");
    if (!h) return;

    typedef HANDLE (WINAPI *pfn_open_a)(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
    typedef BOOL   (WINAPI *pfn_qopt_a)(HANDLE, DWORD, LPVOID, LPDWORD);
    typedef BOOL   (WINAPI *pfn_qopt_w)(HANDLE, DWORD, LPVOID, LPDWORD);
    typedef BOOL   (WINAPI *pfn_close)(HANDLE);

    pfn_open_a pOpenA = (pfn_open_a)GetProcAddress(h, "InternetOpenA");
    pfn_qopt_a pQOptA = (pfn_qopt_a)GetProcAddress(h, "InternetQueryOptionA");
    pfn_qopt_w pQOptW = (pfn_qopt_w)GetProcAddress(h, "InternetQueryOptionW");
    pfn_close  pClose = (pfn_close)GetProcAddress(h, "InternetCloseHandle");
    CHECK(pOpenA && pQOptA && pQOptW && pClose, "wininet exports missing");
    if (!pOpenA || !pQOptA || !pQOptW || !pClose) { FreeLibrary(h); return; }

    HANDLE sess = pOpenA("h82-test", 3 /* INTERNET_OPEN_TYPE_PROXY */, "http=127.0.0.1:8080", "<local>", 0);
    CHECK(sess != NULL, "InternetOpenA(proxy) err=%lu", (unsigned long)GetLastError());
    if (sess) {
        const DWORD INTERNET_OPTION_PROXY_ = 38;

        /* Fault-safe len pointer */
        SetLastError(0);
        CHECK(!pQOptA(sess, INTERNET_OPTION_PROXY_, NULL, (LPDWORD)na_page) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetQueryOptionA(na len) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pQOptA(sess, INTERNET_OPTION_PROXY_, NULL, (LPDWORD)ro_page) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetQueryOptionA(ro len) err=%lu", (unsigned long)GetLastError());

        /* Size query */
        DWORD need = 0;
        SetLastError(0);
        CHECK(!pQOptA(sess, INTERNET_OPTION_PROXY_, NULL, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > sizeof(INET_PROXY_INFO_A_),
              "InternetQueryOptionA(size) err=%lu need=%lu", (unsigned long)GetLastError(), (unsigned long)need);

        /* Small buffer must be zeroed safely */
        BYTE small_b[8];
        memset(small_b, 0xAA, sizeof(small_b));
        DWORD slen = sizeof(small_b);
        CHECK(!pQOptA(sess, INTERNET_OPTION_PROXY_, small_b, &slen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && slen == need,
              "InternetQueryOptionA(small) slen=%lu", (unsigned long)slen);
        int all_zero = 1;
        for (size_t i = 0; i < sizeof(small_b); i++) if (small_b[i] != 0) all_zero = 0;
        CHECK(all_zero, "InternetQueryOptionA(small) buffer was not zeroed");

        /* Small read-only buffer must not SIGSEGV */
        slen = 8;
        CHECK(!pQOptA(sess, INTERNET_OPTION_PROXY_, ro_page, &slen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && slen == need,
              "InternetQueryOptionA(small ro_page)");

        /* Full query A */
        BYTE buf[512];
        DWORD blen = sizeof(buf);
        CHECK(pQOptA(sess, INTERNET_OPTION_PROXY_, buf, &blen) && blen == need,
              "InternetQueryOptionA(full) err=%lu blen=%lu", (unsigned long)GetLastError(), (unsigned long)blen);
        INET_PROXY_INFO_A_ *pia = (INET_PROXY_INFO_A_ *)buf;
        CHECK(pia->dwAccessType == 3 && pia->lpszProxy && strcmp(pia->lpszProxy, "http=127.0.0.1:8080") == 0 &&
              pia->lpszProxyBypass && strcmp(pia->lpszProxyBypass, "<local>") == 0,
              "InternetQueryOptionA content access=%lu", (unsigned long)pia->dwAccessType);

        /* Full query W */
        DWORD wlen = sizeof(buf);
        CHECK(pQOptW(sess, INTERNET_OPTION_PROXY_, buf, &wlen), "InternetQueryOptionW(full) err=%lu", (unsigned long)GetLastError());
        INET_PROXY_INFO_W_ *piw = (INET_PROXY_INFO_W_ *)buf;
        CHECK(piw->dwAccessType == 3 && piw->lpszProxy && wcscmp(piw->lpszProxy, L"http=127.0.0.1:8080") == 0 &&
              piw->lpszProxyBypass && wcscmp(piw->lpszProxyBypass, L"<local>") == 0,
              "InternetQueryOptionW content access=%lu", (unsigned long)piw->dwAccessType);

        pClose(sess);
    }
    FreeLibrary(h);
}

int main(void)
{
    void *na_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(na_page && ro_page, "VirtualAlloc guard pages");
    if (!na_page || !ro_page) return 1;

    test_p2_security_ext(na_page, ro_page);
    test_esent(na_page, ro_page);
    test_mmio(na_page);
    test_accel(na_page, ro_page);
    test_av13(na_page, ro_page);
    test_avicap32(ro_page);
    test_av17(na_page, ro_page);
    test_wininet_proxy(na_page, ro_page);

    VirtualFree(na_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H82_P0_AV2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H82_P0_AV2_1440 OK\n");
    return 0;
}

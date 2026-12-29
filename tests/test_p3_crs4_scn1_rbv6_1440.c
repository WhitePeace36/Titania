/*
 * Regression test for CRS-4, SCN-1, and RBV-6:
 *   1. CRS-4: DefineDosDevice persists across prefix processes (child / next program sees
 *      QueryDosDevice, GetLogicalDrives, GetDriveType, X:\ file access, and DDD_REMOVE_DEFINITION
 *      cleanup; GetVolumeNameForVolumeMountPoint on a subst drive still fails ERROR_INVALID_PARAMETER).
 *   2. SCN-1: TLS 1.2 client-initiated renegotiation via InitializeSecurityContext on a finished
 *      connection (both pInput == NULL and empty SECBUFFER_TOKEN), accepted by an in-process
 *      server (via DecryptMessage -> SEC_I_RENEGOTIATE and directly via AcceptSecurityContext),
 *      while invalid null-pBuffers SecBufferDesc (tests/schannel.c:281) still returns SEC_E_OK.
 *   3. RBV-6: DebugActiveProcess while a thread waits in CREATE_SUSPENDED delivers
 *      CREATE_THREAD_DEBUG_EVENT exactly once (never duplicated on ResumeThread), while threads
 *      created after attach still deliver CREATE_THREAD_DEBUG_EVENT once.
 */
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <direct.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* ============================================================================
 * 1. CRS-4: cross-process DefineDosDevice persistence + GetLogicalDrives
 * ============================================================================ */

static int run_child_self(const WCHAR *args)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH * 2];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return -1;
    _snwprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" %ls", exe, args);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return -2;
    DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 99;
    if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 98);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

static int crs4_child_present(WCHAR letter, const WCHAR *expected_nt)
{
    WCHAR dev[4] = { letter, L':', 0 };
    WCHAR root[4] = { letter, L':', L'\\', 0 };
    WCHAR probe[32];
    _snwprintf(probe, 32, L"%lc:\\crs4_probe.txt", letter);

    DWORD mask = GetLogicalDrives();
    DWORD bit = 1u << (letter - L'A');
    CHECK((mask & bit) != 0, "crs4-child: GetLogicalDrives 0x%lx missing %lc:", (unsigned long)mask, letter);
    CHECK(GetDriveTypeW(root) == DRIVE_FIXED, "crs4-child: GetDriveTypeW(%ls)=%u", root, GetDriveTypeW(root));

    WCHAR qbuf[512] = { 0 };
    DWORD qn = QueryDosDeviceW(dev, qbuf, 512);
    CHECK(qn > 0 && _wcsicmp(qbuf, expected_nt) == 0, "crs4-child: QueryDosDeviceW(%ls) n=%lu got='%ls' want='%ls'", dev, (unsigned long)qn, qbuf, expected_nt);
    /* Must not append a spurious \Device\HarddiskVolumeN entry */
    if (qn > 0) {
        size_t first_len = wcslen(qbuf);
        CHECK(qn == first_len + 2 && qbuf[first_len + 1] == 0, "crs4-child: extra QueryDosDevice entries n=%lu first=%zu", (unsigned long)qn, first_len);
    }

    WCHAR non_drv[256] = { 0 };
    CHECK(QueryDosDeviceW(L"TITANIA_CRS4_DEV", non_drv, 256) > 0 && _wcsicmp(non_drv, L"\\??\\C:\\Windows") == 0,
          "crs4-child: non-drive device got '%ls'", non_drv);

    DWORD attrs = GetFileAttributesW(root);
    CHECK(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY), "crs4-child: GetFileAttributesW(%ls)=0x%lx gle=%lu", root, (unsigned long)attrs, (unsigned long)GetLastError());

    HANDLE hf = CreateFileW(probe, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "crs4-child: CreateFileW(%ls) gle=%lu", probe, (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        char data[32] = { 0 };
        DWORD nr = 0;
        CHECK(ReadFile(hf, data, sizeof data - 1, &nr, NULL) && nr == 7 && memcmp(data, "CRS4-OK", 7) == 0,
              "crs4-child: read '%s' (%lu)", data, (unsigned long)nr);
        CloseHandle(hf);
    }

    /* Child removes non-drive custom device so parent verifies bidirectional sync */
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"TITANIA_CRS4_DEV", NULL), "crs4-child: remove TITANIA_CRS4_DEV gle=%lu", (unsigned long)GetLastError());
    return fails ? 1 : 0;
}

static int crs4_child_gone(WCHAR letter)
{
    WCHAR dev[4] = { letter, L':', 0 };
    WCHAR root[4] = { letter, L':', L'\\', 0 };
    DWORD bit = 1u << (letter - L'A');
    CHECK((GetLogicalDrives() & bit) == 0, "crs4-gone: GetLogicalDrives still has %lc:", letter);
    WCHAR qbuf[128] = { 0 };
    SetLastError(0);
    CHECK(QueryDosDeviceW(dev, qbuf, 128) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND,
          "crs4-gone: QueryDosDeviceW(%ls) gle=%lu", dev, (unsigned long)GetLastError());
    CHECK(GetFileAttributesW(root) == INVALID_FILE_ATTRIBUTES, "crs4-gone: GetFileAttributesW(%ls) succeeded", root);
    return fails ? 1 : 0;
}

static int crs4_child_retarget(WCHAR letter, const WCHAR *new_tgt)
{
    WCHAR dev[4] = { letter, L':', 0 };
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL), "crs4-retarget: remove gle=%lu", (unsigned long)GetLastError());
    CHECK(DefineDosDeviceW(0, dev, new_tgt), "crs4-retarget: add gle=%lu", (unsigned long)GetLastError());
    return fails ? 1 : 0;
}

static void test_crs4(void)
{
    WCHAR letter = 0;
    DWORD initial_mask = GetLogicalDrives();
    for (WCHAR c = L'W'; c >= L'M'; c--) {
        if (initial_mask & (1u << (c - L'A'))) continue;
        WCHAR d[4] = { c, L':', 0 }, qb[64];
        if (!QueryDosDeviceW(d, qb, 64)) { letter = c; break; }
    }
    CHECK(letter != 0, "CRS-4: no free drive letter");
    if (!letter) return;

    WCHAR tmp_root[MAX_PATH] = { 0 }, dir[MAX_PATH], probe[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp_root);
    CHECK(tn > 0 && tn < MAX_PATH - 40, "CRS-4: GetTempPathW");
    if (!tn) return;
    _snwprintf(dir, MAX_PATH, L"%ls\\tt_crs4_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    /* Collapse any double backslash after GetTempPathW trailing slash */
    if (tmp_root[tn - 1] == L'\\') _snwprintf(dir, MAX_PATH, L"%lstt_crs4_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    /* Before .tt_dosdevices exists, path resolution (dosdev_sync_if_needed) must preserve CRT errno. */
    errno = 0; _doserrno = 0;
    CHECK(CreateDirectoryW(dir, NULL) && errno == 0,
          "CRS-4: CreateDirectoryW clobbered errno=%d gle=%lu", errno, (unsigned long)GetLastError());
    WCHAR sub[MAX_PATH];
    _snwprintf(sub, MAX_PATH, L"%ls\\sub", dir);
    errno = 0; _doserrno = 0;
    CHECK(_wmkdir(sub) == 0 && errno == 0 && _doserrno == 0,
          "CRS-4: _wmkdir(sub) clobbered errno=%d doserrno=%lu", errno, (unsigned long)_doserrno);
    RemoveDirectoryW(sub);
    errno = 0; _doserrno = 0;
    CHECK(_wmkdir(L"nul") == 0 && errno == 0 && _doserrno == 0,
          "CRS-4: _wmkdir(nul) clobbered errno=%d doserrno=%lu", errno, (unsigned long)_doserrno);
    _snwprintf(probe, MAX_PATH, L"%ls\\crs4_probe.txt", dir);
    HANDLE hf = CreateFileW(probe, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CRS-4: create probe file gle=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(hf, "CRS4-OK", 7, &nw, NULL);
        CloseHandle(hf);
    }

    WCHAR dev[4] = { letter, L':', 0 };
    WCHAR root[4] = { letter, L':', L'\\', 0 };
    WCHAR expected_nt[MAX_PATH + 16];
    _snwprintf(expected_nt, MAX_PATH + 16, L"\\??\\%ls", dir);
    DWORD bit = 1u << (letter - L'A');

    errno = 0;
    CHECK(DefineDosDeviceW(0, dev, dir) && errno == 0,
          "CRS-4: DefineDosDeviceW(%ls -> %ls) gle=%lu errno=%d", dev, dir, (unsigned long)GetLastError(), errno);
    CHECK(DefineDosDeviceW(0, L"TITANIA_CRS4_DEV", L"C:\\Windows"), "CRS-4: DefineDosDeviceW(TITANIA_CRS4_DEV)");

    /* Parent sees GetLogicalDrives, GetDriveTypeW, QueryDosDeviceW, and still fails GetVolumeNameForVolumeMountPoint */
    CHECK((GetLogicalDrives() & bit) != 0, "CRS-4: parent GetLogicalDrives missing %lc:", letter);
    CHECK(GetDriveTypeW(root) == DRIVE_FIXED, "CRS-4: parent GetDriveTypeW(%ls)=%u", root, GetDriveTypeW(root));
    WCHAR qbuf[512] = { 0 };
    DWORD qn = QueryDosDeviceW(dev, qbuf, 512);
    CHECK(qn > 0 && _wcsicmp(qbuf, expected_nt) == 0, "CRS-4: parent QueryDosDeviceW got '%ls'", qbuf);
    WCHAR qnon[256] = { 0 };
    errno = 0;
    CHECK(QueryDosDeviceW(L"TITANIA_CRS4_DEV", qnon, 256) > 0 && _wcsicmp(qnon, L"\\??\\C:\\Windows") == 0 && errno == 0,
          "CRS-4: parent QueryDosDeviceW(TITANIA_CRS4_DEV) got '%ls' errno=%d", qnon, errno);
    WCHAR vname[128] = { 0 };
    SetLastError(0);
    CHECK(!GetVolumeNameForVolumeMountPointW(root, vname, 128) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CRS-4: GetVolumeNameForVolumeMountPoint(%ls) must fail INVALID_PARAMETER, gle=%lu", root, (unsigned long)GetLastError());

    /* Child sees persisted drive and removes TITANIA_CRS4_DEV */
    WCHAR cargs[MAX_PATH + 64];
    _snwprintf(cargs, MAX_PATH + 64, L"crs4-child %lc \"%ls\"", letter, expected_nt);
    CHECK(run_child_self(cargs) == 0, "CRS-4: child present check failed");

    /* Parent immediately sees child's removal of TITANIA_CRS4_DEV */
    SetLastError(0);
    CHECK(QueryDosDeviceW(L"TITANIA_CRS4_DEV", qbuf, 512) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND,
          "CRS-4: parent still saw TITANIA_CRS4_DEV after child removed it");

    /* Rapid same-tick cross-process remove + re-add with identical byte length (stat-cache racy-clean test) */
    WCHAR alt_dir[MAX_PATH], alt_nt[MAX_PATH + 16];
    wcscpy(alt_dir, dir);
    size_t dlen = wcslen(alt_dir);
    alt_dir[dlen - 1] = (alt_dir[dlen - 1] == L'9') ? L'8' : (WCHAR)(alt_dir[dlen - 1] + 1);
    _snwprintf(alt_nt, MAX_PATH + 16, L"\\??\\%ls", alt_dir);
    _snwprintf(cargs, MAX_PATH + 64, L"crs4-retarget %lc \"%ls\"", letter, alt_dir);
    CHECK(run_child_self(cargs) == 0, "CRS-4: child same-tick retarget failed");
    memset(qbuf, 0, sizeof qbuf);
    qn = QueryDosDeviceW(dev, qbuf, 512);
    CHECK(qn > 0 && _wcsicmp(qbuf, alt_nt) == 0,
          "CRS-4: parent stale stat cache after same-tick retarget: got='%ls' want='%ls'", qbuf, alt_nt);

    /* Remove drive definition and verify both parent and next child see it gone */
    errno = 0;
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL) && errno == 0,
          "CRS-4: DDD_REMOVE_DEFINITION gle=%lu errno=%d", (unsigned long)GetLastError(), errno);
    errno = 0; _doserrno = 0;
    CHECK(_wmkdir(L"nul") == 0 && errno == 0 && _doserrno == 0,
          "CRS-4: _wmkdir(nul) after remove clobbered errno=%d doserrno=%lu", errno, (unsigned long)_doserrno);
    CHECK((GetLogicalDrives() & bit) == 0, "CRS-4: parent GetLogicalDrives still has %lc: after remove", letter);
    SetLastError(0);
    CHECK(QueryDosDeviceW(dev, qbuf, 512) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND,
          "CRS-4: parent QueryDosDeviceW after remove gle=%lu", (unsigned long)GetLastError());

    _snwprintf(cargs, 64, L"crs4-gone %lc", letter);
    CHECK(run_child_self(cargs) == 0, "CRS-4: child gone check failed");

    DeleteFileW(probe);
    RemoveDirectoryW(dir);
}

/* ============================================================================
 * 2. SCN-1: TLS 1.2 client-initiated renegotiation via InitializeSecurityContext
 * ============================================================================ */

typedef struct { CredHandle cred[2]; CtxtHandle ctx[2]; DWORD header, trailer; } Tls;
static PCCERT_CONTEXT g_cert;

static PCCERT_CONTEXT make_cert(void)
{
    BYTE name[64]; DWORD n = sizeof name; HCRYPTPROV p; HCRYPTKEY k;
    if (!CertStrToNameA(X509_ASN_ENCODING, "CN=scn1_1440", CERT_X500_NAME_STR, NULL, name, &n, NULL) ||
        !CryptAcquireContextW(&p, L"scn1_1440", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET | CRYPT_SILENT)) {
        if (!CryptAcquireContextW(&p, L"scn1_1440", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_SILENT)) return NULL;
    }
    if (!CryptGenKey(p, AT_KEYEXCHANGE, 2048u << 16, &k)) { CryptReleaseContext(p, 0); return NULL; }
    CRYPT_KEY_PROV_INFO kpi = { (LPWSTR)L"scn1_1440", (LPWSTR)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    CERT_NAME_BLOB subject = { n, name };
    PCCERT_CONTEXT c = CertCreateSelfSignCertificate(p, &subject, 0, &kpi, NULL, NULL, NULL, NULL);
    CryptDestroyKey(k); CryptReleaseContext(p, 0);
    return c;
}

static SECURITY_STATUS tls_step(Tls *t, int server, void *in, DWORD n, BYTE *out, DWORD *len, BOOL pass_null_in)
{
    SecBuffer i[2] = { { n, SECBUFFER_TOKEN, in }, { 0, SECBUFFER_EMPTY, NULL } };
    SecBuffer o = { 0x8000, SECBUFFER_TOKEN, out };
    SecBufferDesc di = { SECBUFFER_VERSION, 2, i }, dn = { SECBUFFER_VERSION, 1, &o };
    CtxtHandle *c = &t->ctx[server];
    const BOOL first = !c->dwLower && !c->dwUpper;
    ULONG at = 0; TimeStamp ts;
    SECURITY_STATUS st = server
        ? AcceptSecurityContext(&t->cred[1], first ? NULL : c, &di, ASC_REQ_STREAM, 0, c, &dn, &at, &ts)
        : InitializeSecurityContextA(&t->cred[0], first ? NULL : c, (char *)"scn1_1440.test", ISC_REQ_STREAM, 0, 0,
                                     (first || pass_null_in) ? NULL : &di, 0, c, &dn, &at, &ts);
    *len = o.cbBuffer;
    return st;
}

static BOOL tls_flights(int line, Tls *t, int to, BYTE *a, DWORD n)
{
    static BYTE b[0x8000];
    SECURITY_STATUS st[2] = { SEC_I_CONTINUE_NEEDED, SEC_I_CONTINUE_NEEDED };
    for (int k = 0; k < 8 && n && st[0] >= 0 && st[1] >= 0; k++, to = !to) {
        DWORD m = 0;
        st[to] = tls_step(t, to, a, n, b, &m, FALSE);
        memcpy(a, b, n = m);
    }
    if (st[0] || st[1]) {
        printf("FAIL line %d: TLS flights client=%#lx server=%#lx\n", line, (unsigned long)st[0], (unsigned long)st[1]);
        fails++;
        return FALSE;
    }
    return TRUE;
}

static BOOL tls_roundtrip(Tls *t, int from, const char *msg)
{
    static BYTE buf[4096];
    DWORD mlen = (DWORD)strlen(msg);
    memcpy(buf + t->header, msg, mlen);
    SecBuffer eb[4] = {
        { t->header, SECBUFFER_STREAM_HEADER, buf },
        { mlen, SECBUFFER_DATA, buf + t->header },
        { t->trailer, SECBUFFER_STREAM_TRAILER, buf + t->header + mlen },
        { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
    if (EncryptMessage(&t->ctx[from], 0, &ed, 0) != SEC_E_OK) return FALSE;
    DWORD wire = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
    SecBuffer db[4] = { { wire, SECBUFFER_DATA, buf }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
    SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
    if (DecryptMessage(&t->ctx[!from], &dd, 0, NULL) != SEC_E_OK) return FALSE;
    return db[1].BufferType == SECBUFFER_DATA && db[1].cbBuffer == mlen && memcmp(db[1].pvBuffer, msg, mlen) == 0;
}

static void test_scn1(void)
{
    g_cert = make_cert();
    CHECK(g_cert != NULL, "SCN-1: make_cert");
    if (!g_cert) return;

    Tls t;
    memset(&t, 0, sizeof t);
    SCHANNEL_CRED cc = { SCHANNEL_CRED_VERSION }, sc = { SCHANNEL_CRED_VERSION, 1, &g_cert };
    cc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    cc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    TimeStamp ts;
    CHECK(AcquireCredentialsHandleA(NULL, (char *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &t.cred[0], &ts) == SEC_E_OK, "SCN-1: client cred");
    CHECK(AcquireCredentialsHandleA(NULL, (char *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &t.cred[1], &ts) == SEC_E_OK, "SCN-1: server cred");

    static BYTE a[0x8000];
    DWORD n = 0;
    SECURITY_STATUS st = tls_step(&t, 0, NULL, 0, a, &n, TRUE);
    CHECK(st == SEC_I_CONTINUE_NEEDED && n > 0, "SCN-1: initial ClientHello %#lx %lu", (unsigned long)st, (unsigned long)n);
    if (tls_flights(__LINE__, &t, 1, a, n)) {
        SecPkgContext_StreamSizes ss = { 0 };
        CHECK(QueryContextAttributesA(&t.ctx[0], SECPKG_ATTR_STREAM_SIZES, &ss) == SEC_E_OK, "SCN-1: stream sizes");
        t.header = ss.cbHeader; t.trailer = ss.cbTrailer;
        CHECK(tls_roundtrip(&t, 0, "before-reneg") && tls_roundtrip(&t, 1, "server-before"), "SCN-1: pre-reneg roundtrip");

        /* Preserve tests/schannel.c:281: invalid null-pBuffers SecBufferDesc returns SEC_E_OK without breaking conn */
        SecBufferDesc null_bufs = { SECBUFFER_VERSION, 2, NULL };
        DWORD tmp_attr = 0;
        st = InitializeSecurityContextA(&t.cred[0], &t.ctx[0], (char *)"scn1_1440.test", ISC_REQ_STREAM, 0, 0,
                                        &null_bufs, 0, NULL, &null_bufs, &tmp_attr, NULL);
        CHECK(st == SEC_E_OK, "SCN-1: null_bufs must stay SEC_E_OK, got %#lx", (unsigned long)st);
        CHECK(tls_roundtrip(&t, 0, "after-nullbufs"), "SCN-1: connection intact after null_bufs");

        /* Client-initiated TLS 1.2 renegotiation with pInput == NULL, server discovers via DecryptMessage */
        n = 0;
        st = tls_step(&t, 0, NULL, 0, a, &n, TRUE);
        CHECK(st == SEC_I_CONTINUE_NEEDED && n > 0 && a[0] == 0x16,
              "SCN-1: client reneg (pInput==NULL) st=%#lx n=%lu rec=%02x", (unsigned long)st, (unsigned long)n, n ? a[0] : 0);
        if (st == SEC_I_CONTINUE_NEEDED && n > 0) {
            SecBuffer db[4] = { { n, SECBUFFER_DATA, a }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
            st = DecryptMessage(&t.ctx[1], &dd, 0, NULL);
            CHECK(st == SEC_I_RENEGOTIATE && db[3].BufferType == SECBUFFER_EXTRA && db[3].cbBuffer == n,
                  "SCN-1: server DecryptMessage on client ClientHello st=%#lx extra=%lu:%lu", (unsigned long)st, (unsigned long)db[3].BufferType, (unsigned long)db[3].cbBuffer);
            if (st == SEC_I_RENEGOTIATE && db[3].BufferType == SECBUFFER_EXTRA) {
                memmove(a, db[3].pvBuffer, db[3].cbBuffer);
                if (tls_flights(__LINE__, &t, 1, a, db[3].cbBuffer)) {
                    CHECK(tls_roundtrip(&t, 0, "after-reneg-1") && tls_roundtrip(&t, 1, "server-after-1"), "SCN-1: roundtrip after reneg #1");
                }
            }
        }

        /* Second client-initiated renegotiation with empty SECBUFFER_TOKEN, passed directly to AcceptSecurityContext */
        n = 0;
        st = tls_step(&t, 0, NULL, 0, a, &n, FALSE);
        CHECK(st == SEC_I_CONTINUE_NEEDED && n > 0 && a[0] == 0x16,
              "SCN-1: client reneg (empty token) st=%#lx n=%lu", (unsigned long)st, (unsigned long)n);
        if (st == SEC_I_CONTINUE_NEEDED && n > 0 && tls_flights(__LINE__, &t, 1, a, n)) {
            CHECK(tls_roundtrip(&t, 0, "after-reneg-2") && tls_roundtrip(&t, 1, "server-after-2"), "SCN-1: roundtrip after reneg #2");
        }
    }

    DeleteSecurityContext(&t.ctx[0]);
    DeleteSecurityContext(&t.ctx[1]);
    FreeCredentialsHandle(&t.cred[0]);
    FreeCredentialsHandle(&t.cred[1]);
    CertFreeCertificateContext(g_cert);
}

/* ============================================================================
 * 3. RBV-6: DebugActiveProcess + CREATE_SUSPENDED thread -> 1 CREATE_THREAD event
 * ============================================================================ */

static DWORD WINAPI rbv6_worker(void *arg) { return (DWORD)(ULONG_PTR)arg; }

typedef LONG (NTAPI *nt_set_info_thread_fn)(HANDLE, ULONG, PVOID, ULONG);
static DWORD WINAPI rbv6_hide_worker(void *arg)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_set_info_thread_fn pSet = nt ? (nt_set_info_thread_fn)(void *)GetProcAddress(nt, "NtSetInformationThread") : NULL;
    if (pSet) pSet(GetCurrentThread(), 0x11 /* ThreadHideFromDebugger */, NULL, 0);
    return (DWORD)(ULONG_PTR)arg;
}

typedef struct {
    DWORD susp_tid;
    DWORD hide_tid;
    DWORD post_tid;
} Rbv6Shared;

static int rbv6_child(const char *tag)
{
    char n_map[64], n_ready[64], n_go[64];
    snprintf(n_map, sizeof n_map, "Local\\tt_rbv6_map_%s", tag);
    snprintf(n_ready, sizeof n_ready, "Local\\tt_rbv6_ready_%s", tag);
    snprintf(n_go, sizeof n_go, "Local\\tt_rbv6_go_%s", tag);

    HANDLE hmap = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, n_map);
    HANDLE hready = OpenEventA(EVENT_MODIFY_STATE, FALSE, n_ready);
    HANDLE hgo = OpenEventA(SYNCHRONIZE, FALSE, n_go);
    if (!hmap || !hready || !hgo) return 2;
    Rbv6Shared *sh = (Rbv6Shared *)MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *sh);
    if (!sh) return 3;

    DWORD susp_tid = 0, hide_tid = 0;
    HANDLE ts = CreateThread(NULL, 0, rbv6_worker, (void *)(ULONG_PTR)0x42, CREATE_SUSPENDED, &susp_tid);
    HANDLE th = CreateThread(NULL, 0, rbv6_hide_worker, (void *)(ULONG_PTR)0x44, CREATE_SUSPENDED, &hide_tid);
    if (!ts || !susp_tid || !th || !hide_tid) return 4;
    sh->susp_tid = susp_tid;
    sh->hide_tid = hide_tid;

    SetEvent(hready);
    if (WaitForSingleObject(hgo, 15000) != WAIT_OBJECT_0) return 5;

    /* Resume both pre-attach suspended threads (one hides from debugger before exit) */
    ResumeThread(ts);
    ResumeThread(th);
    WaitForSingleObject(ts, 10000);
    WaitForSingleObject(th, 10000);
    CloseHandle(ts);
    CloseHandle(th);

    DWORD post_tid = 0;
    HANDLE tp = CreateThread(NULL, 0, rbv6_worker, (void *)(ULONG_PTR)0x43, 0, &post_tid);
    if (!tp || !post_tid) return 6;
    sh->post_tid = post_tid;
    WaitForSingleObject(tp, 10000);
    CloseHandle(tp);

    UnmapViewOfFile(sh);
    CloseHandle(hmap); CloseHandle(hready); CloseHandle(hgo);
    return 0;
}

static void test_rbv6(void)
{
    char tag[32], n_map[64], n_ready[64], n_go[64];
    snprintf(tag, sizeof tag, "%lu", (unsigned long)GetCurrentProcessId());
    snprintf(n_map, sizeof n_map, "Local\\tt_rbv6_map_%s", tag);
    snprintf(n_ready, sizeof n_ready, "Local\\tt_rbv6_ready_%s", tag);
    snprintf(n_go, sizeof n_go, "Local\\tt_rbv6_go_%s", tag);

    HANDLE hmap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(Rbv6Shared), n_map);
    HANDLE hready = CreateEventA(NULL, TRUE, FALSE, n_ready);
    HANDLE hgo = CreateEventA(NULL, TRUE, FALSE, n_go);
    CHECK(hmap && hready && hgo, "RBV-6: ipc create");
    if (!hmap || !hready || !hgo) return;
    Rbv6Shared *sh = (Rbv6Shared *)MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *sh);
    CHECK(sh != NULL, "RBV-6: MapViewOfFile");
    if (!sh) return;
    memset(sh, 0, sizeof *sh);

    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" rbv6-child %s", exe, tag);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "RBV-6: CreateProcess gle=%lu", (unsigned long)GetLastError());
    if (!pi.hProcess) return;

    CHECK(WaitForSingleObject(hready, 10000) == WAIT_OBJECT_0 && sh->susp_tid != 0 && sh->hide_tid != 0,
          "RBV-6: child ready (susp_tid=%lu hide_tid=%lu)", (unsigned long)sh->susp_tid, (unsigned long)sh->hide_tid);
    const DWORD susp_tid = sh->susp_tid, hide_tid = sh->hide_tid;

    CHECK(DebugActiveProcess(pi.dwProcessId), "RBV-6: DebugActiveProcess gle=%lu", (unsigned long)GetLastError());
    int susp_creates = 0, susp_exits = 0, hide_creates = 0, hide_exits = 0, post_exits = 0;
    DWORD created_tids[64];
    int n_created_tids = 0;
    DWORD susp_exit_code = 0, post_exit_code = 0;
    BOOL go_sent = FALSE, exited = FALSE;
    DWORD t0 = GetTickCount();

    while (!exited && GetTickCount() - t0 < 15000) {
        DEBUG_EVENT ev;
        if (!WaitForDebugEvent(&ev, 100)) continue;
        DWORD cont = DBG_CONTINUE;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
            break;
        case LOAD_DLL_DEBUG_EVENT:
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            break;
        case CREATE_THREAD_DEBUG_EVENT:
            if (ev.dwThreadId == susp_tid) susp_creates++;
            if (ev.dwThreadId == hide_tid) hide_creates++;
            if (n_created_tids < 64) created_tids[n_created_tids++] = ev.dwThreadId;
            break;
        case EXIT_THREAD_DEBUG_EVENT:
            if (ev.dwThreadId == susp_tid) { susp_exits++; susp_exit_code = ev.u.ExitThread.dwExitCode; }
            else if (ev.dwThreadId == hide_tid) { hide_exits++; }
            else if (ev.u.ExitThread.dwExitCode == 0x43) { post_exits++; post_exit_code = ev.u.ExitThread.dwExitCode; }
            break;
        case EXCEPTION_DEBUG_EVENT:
            if (ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT && !go_sent) {
                go_sent = TRUE;
                SetEvent(hgo);
            } else if (ev.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT) {
                cont = DBG_EXCEPTION_NOT_HANDLED;
            }
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            exited = TRUE;
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }

    DWORD exit_code = 99;
    CHECK(exited && WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &exit_code) && exit_code == 0,
          "RBV-6: child exit exited=%d code=%lu", exited, (unsigned long)exit_code);
    int post_creates = 0;
    for (int i = 0; i < n_created_tids; i++) if (sh->post_tid && created_tids[i] == sh->post_tid) post_creates++;
    CHECK(susp_creates == 1, "RBV-6: CREATE_SUSPENDED thread got %d CREATE_THREAD_DEBUG_EVENTs (want 1)", susp_creates);
    CHECK(susp_exits == 1 && susp_exit_code == 0x42, "RBV-6: suspended thread exit count=%d code=0x%lx", susp_exits, (unsigned long)susp_exit_code);
    CHECK(hide_creates == 1 && hide_exits == 0, "RBV-6: ThreadHideFromDebugger attached thread creates=%d exits=%d (want 1,0)", hide_creates, hide_exits);
    CHECK(post_creates == 1, "RBV-6: post-attach thread got %d CREATE_THREAD_DEBUG_EVENTs (want 1)", post_creates);
    CHECK(post_exits == 1 && post_exit_code == 0x43, "RBV-6: post-attach thread exit count=%d code=0x%lx", post_exits, (unsigned long)post_exit_code);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    UnmapViewOfFile(sh);
    CloseHandle(hmap); CloseHandle(hready); CloseHandle(hgo);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 4 && !strcmp(argv[1], "crs4-child")) {
        WCHAR exp_w[MAX_PATH + 32] = { 0 };
        MultiByteToWideChar(CP_ACP, 0, argv[3], -1, exp_w, MAX_PATH + 32);
        return crs4_child_present((WCHAR)(unsigned char)argv[2][0], exp_w);
    }
    if (argc >= 3 && !strcmp(argv[1], "crs4-gone"))
        return crs4_child_gone((WCHAR)(unsigned char)argv[2][0]);
    if (argc >= 4 && !strcmp(argv[1], "crs4-retarget")) {
        WCHAR tgt_w[MAX_PATH + 32] = { 0 };
        MultiByteToWideChar(CP_ACP, 0, argv[3], -1, tgt_w, MAX_PATH + 32);
        return crs4_child_retarget((WCHAR)(unsigned char)argv[2][0], tgt_w);
    }
    if (argc >= 3 && !strcmp(argv[1], "rbv6-child"))
        return rbv6_child(argv[2]);

    test_crs4();
    test_scn1();
    test_rbv6();

    if (fails) {
        printf("TEST_P3_CRS4_SCN1_RBV6_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_P3_CRS4_SCN1_RBV6_1440 OK\n");
    return 0;
}

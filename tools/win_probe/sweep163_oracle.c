/*
 * sweep163_oracle.c - suite "q1440date": two-digit years in Expires (WinINet, WinHTTP), deleting a cookie with an old date, and a
 * certificate store in a file that is read-only before it is opened. Server and requests: sweep149_oracle.c. Output: see q1440.h.
 */
#define main main149
#define groups groups149
#include "sweep149_oracle.c"
#undef main
#undef groups
#include <wincrypt.h>
#include <aclapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "advapi32.lib")
#endif

/* the date ExportCookieFileW writes for a cookie of this host: "session" when it is not in the file */
static const char *exported(const char *host, const char *name)
{
    static char b[2000000], o[60]; static exp_t ex; WCHAR f[MAX_PATH]; DWORD n = 0; HANDLE h; char *p, *e, *q; int tab;
    if (!ex) ex = (exp_t)GET(LoadLibraryW(L"wininet.dll"), (const char *)111);
    path_in(f, L"exp.txt"); DeleteFileW(f); if (!ex || !ex(f, FALSE)) return "no_export";
    h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return "no_file";
    ReadFile(h, b, sizeof b - 1, &n, NULL); CloseHandle(h); b[n] = 0;
    for (p = b; (p = strstr(p, host)) != NULL; p = e) {
        LONGLONG t; ULONGLONG u; FILETIME ft; SYSTEMTIME st; e = strchr(p, '\n'); if (!e) e = p + strlen(p);
        for (q = p, tab = 0; q < e && tab < 4; q++) if (*q == '\t') tab++;
        t = _strtoi64(q, &q, 10); if (*q != '\t' || strncmp(q + 1, name, strlen(name)) || q[1 + strlen(name)] != '\t') continue;
        u = (ULONGLONG)(t + 11644473600LL) * 10000000; ft.dwLowDateTime = (DWORD)u; ft.dwHighDateTime = (DWORD)(u >> 32); FileTimeToSystemTime(&ft, &st); sprintf(o, "%04d-%02d-%02d", st.wYear, st.wMonth, st.wDay); return o;
    }
    return "session";
}
static int g_no;
static void one(int w, const char *first, const char *date)
{
    char host[60], head[300], d1[60]; Seen a, b; DWORD t = GetTickCount();
    snprintf(host, sizeof host, "h%lu-%d.dates%d.test", t, ++g_no, w);
    CALL(fetch(w, 0, host, 80, "/", NULL, first));
    fetch(w, 0, host, 80, "/", NULL, NULL); a = last();
    snprintf(head, sizeof head, "Set-Cookie: old=2; expires=%s\r\nSet-Cookie: new=1; expires=%s\r\n", date, date);
    fetch(w, 0, host, 80, "/", NULL, head); fetch(w, 0, host, 80, "/", NULL, NULL); b = last();
    strcpy(d1, w ? "not_readable" : strstr(b.cookie, "new=1") ? exported(host, "new") : "-");
    ROW("(first request's error) before=[%s] old_cookie=%s new_cookie=%s date=%s", a.cookie, strstr(b.cookie, "old=1") ? "unchanged" : strstr(b.cookie, "old=2") ? "replaced" : "DELETED", strstr(b.cookie, "new=1") ? "kept" : "gone", d1);
}
static void grp_years(int form)
{
    int y, w; char d[60]; net();
    for (w = 0; w < 2; w++) for (y = 1968; y <= 2040; y++) {
        snprintf(d, sizeof d, form ? "Thu, 01-Jan-%02d 00:00:01 GMT" : "Fri, 01 Jan %02d 00:00:00 GMT", y % 100);
        if (CASE("%s.year_%02d_[%s]", wn[w], y % 100, d)) one(w, "Set-Cookie: old=1\r\n", d);
    }
}
static void grp_delete(int arg)
{
    static const char *const d[] = { "Thu, 01-Jan-1970 00:00:01 GMT", "Thu, 01 Jan 1970 00:00:00 GMT", "Thu, 01 Jan 1970 00:00:01 GMT", "Thu, 01-Jan-1970 00:00:00 GMT", "Thu, 01-Jan-70 00:00:01 GMT", "Thu, 01-Jan-70 00:00:00 GMT", "Fri, 01 Jan 70 00:00:00 GMT", "Thu, 01 Jan 70 00:00:01 GMT", "Thu, 01 Jan 1970 00:00:10 GMT", "Thursday, 01-Jan-70 00:00:00 GMT", "Thu, 1 Jan 1970 00:00:00 GMT", "Fri, 02-Jan-1970 00:00:00 GMT", "Fri, 02 Jan 1970 00:00:01 GMT", "Sun, 01 Feb 1970 00:00:00 GMT", "Fri, 01-Jan-1971 00:00:01 GMT", "Fri, 31-Dec-1971 23:59:59 GMT", "Tue, 01 Jan 1980 00:00:00 GMT", "Mon, 01-Jan-1990 00:00:00 GMT", "Fri, 31-Dec-1999 23:59:59 GMT", "Sat, 01 Jan 2000 00:00:00 GMT", "Wed, 31-Dec-69 23:59:59 GMT", "Wed, 31 Dec 1969 23:59:59 GMT", "Sat, 01-Jan-2000 00:00:00 GMT", "Fri, 01-Jan-2038 00:00:00 GMT" };
    int i, w, k; (void)arg; net();
    for (w = 0; w < 2; w++) for (k = 0; k < 2; k++) for (i = 0; i < (int)(sizeof d / sizeof *d); i++)
        if (CASE("%s.%s.[%s]", wn[w], k ? "old_has_a_date" : "old_is_a_session_cookie", d[i])) one(w, k ? "Set-Cookie: old=1; expires=Fri, 01 Jan 2038 00:00:00 GMT\r\n" : "Set-Cookie: old=1\r\n", d[i]);
    for (i = 0; i < (int)(sizeof d / sizeof *d); i++) if (CASE("InternetSetCookieA.[%s]", d[i])) {
        char url[80], host[60], v[120], c[200] = ""; DWORD n = sizeof c; DWORD t = GetTickCount(); snprintf(host, sizeof host, "s%lu-%d.dates.test", t, i); snprintf(url, sizeof url, "http://%s/", host);
        InternetSetCookieA(url, NULL, "old=1"); snprintf(v, sizeof v, "old=2; expires=%s", d[i]); CALL(InternetSetCookieA(url, NULL, v)); { LONGLONG r = g_ret; DWORD e = g_err; if (!InternetGetCookieA(url, NULL, c, &n)) sprintf(c, "(error %lu)", GetLastError()); g_ret = r; g_err = e; }
        ROW("cookie_afterwards=[%s] date=%s", c, strstr(c, "old=2") ? exported(host, "old") : "-");
    }
}

/* ---- the store in a read-only file ---- */
static int in_file(const WCHAR *p) { HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_FILENAME_W, X509_ASN_ENCODING, 0, CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, p); PCCERT_CONTEXT c = NULL; int n = 0; if (!s) return -1; while ((c = CertEnumCertificatesInStore(s, c)) != NULL) n++; CertCloseStore(s, 0); return n; }
static BOOL deny_write(const WCHAR *p, BOOL on)
{
    EXPLICIT_ACCESSW e; PACL a = NULL; BYTE all[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }; DWORD r; memset(&e, 0, sizeof e); e.grfAccessPermissions = on ? GENERIC_READ | READ_CONTROL | WRITE_DAC | DELETE : GENERIC_ALL; e.grfAccessMode = SET_ACCESS; e.Trustee.TrusteeForm = TRUSTEE_IS_SID; e.Trustee.ptstrName = (WCHAR *)all;
    SetEntriesInAclW(1, &e, NULL, &a); r = SetNamedSecurityInfoW((WCHAR *)p, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, a, NULL); LocalFree(a); return r == 0;
}
static void grp_rostore(int arg)
{
    static const char *const sn[] = { "readonly_attribute", "write_denied_by_the_DACL", "held_by_a_handle_without_FILE_SHARE_WRITE", "writable", "created_by_the_open_then_readonly", "existing_then_readonly_after_the_open" }, *const fn[] = { "commit_enable_and_open_existing", "commit_enable", "commit_enable_and_READONLY_FLAG", "open_existing", "commit_enable_and_CREATE_NEW" };
    static const DWORD fl[] = { CERT_FILE_STORE_COMMIT_ENABLE_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, CERT_FILE_STORE_COMMIT_ENABLE_FLAG | CERT_STORE_READONLY_FLAG, CERT_STORE_OPEN_EXISTING_FLAG, CERT_FILE_STORE_COMMIT_ENABLE_FLAG | CERT_STORE_CREATE_NEW_FLAG };
    static const char *const on[] = { "open", "add", "add_then_COMMIT", "add_then_COMMIT_FORCE", "add_then_COMMIT_CLEAR", "add_then_close", "add_then_close_CHECK", "COMMIT_without_change", "COMMIT_FORCE_without_change" };
    HCERTSTORE root = CertOpenSystemStoreW(0, L"ROOT"); PCCERT_CONTEXT c1 = CertEnumCertificatesInStore(root, NULL), c2 = c1 ? CertEnumCertificatesInStore(root, CertDuplicateCertificateContext(c1)) : NULL; int s, f, k; (void)arg;
    INFO("setup", "certificates=%d", (c1 != NULL) + (c2 != NULL)); if (!c2) return;
    for (s = 0; s < 6; s++) for (f = 0; f < 5; f++) for (k = 0; k < 9; k++) {
        WCHAR p[MAX_PATH], nm[40]; HCERTSTORE st; HANDLE lock = NULL; BOOL add = -1, cl = -1; DWORD ae = SEED, ce = SEED, e, at; LONGLONG r; int before, after, made;
        if ((s == 4 && f != 1 && f != 4) || (s == 5 && f > 1)) continue;
        if (!CASE("%s.%s.%s", sn[s], fn[f], on[k])) continue;
        _snwprintf(nm, 40, L"r%d_%d_%d.sst", s, f, k); path_in(p, nm);
        st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL); CertAddCertificateContextToStore(st, c1, CERT_STORE_ADD_ALWAYS, NULL); CertSaveStore(st, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, p, 0); CertCloseStore(st, 0);
        if (s == 4) DeleteFileW(p);
        before = in_file(p);
        if (s == 0) SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY); else if (s == 1) deny_write(p, TRUE); else if (s == 2) lock = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        st = NULL; CALL((st = CertOpenStore(CERT_STORE_PROV_FILENAME_W, X509_ASN_ENCODING, 0, fl[f], p)) != NULL);
        made = GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; if (s >= 4) SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY);
        if (!st || !k) { r = g_ret; e = g_err; if (st) CertCloseStore(st, 0); if (lock) CloseHandle(lock); after = in_file(p); g_ret = r; g_err = e; ROW("(CertOpenStore) file_exists_after_the_open=%d certificates in the file: %d, afterwards %d", made, before, after); goto done; }
        if (k >= 1 && k <= 6) { SetLastError(SEED); add = CertAddCertificateContextToStore(st, c2, CERT_STORE_ADD_ALWAYS, NULL); ae = GetLastError(); }
        switch (k) {
        case 1: g_ret = add; g_err = ae; g_exc = 0; break;
        case 2: case 7: CALL(CertControlStore(st, 0, CERT_STORE_CTRL_COMMIT, NULL)); break; case 3: case 8: CALL(CertControlStore(st, CERT_STORE_CTRL_COMMIT_FORCE_FLAG, CERT_STORE_CTRL_COMMIT, NULL)); break; case 4: CALL(CertControlStore(st, CERT_STORE_CTRL_COMMIT_CLEAR_FLAG, CERT_STORE_CTRL_COMMIT, NULL)); break;
        case 5: CALL(CertCloseStore(st, 0)); st = NULL; break; case 6: CALL(CertCloseStore(st, CERT_CLOSE_STORE_CHECK_FLAG)); st = NULL; break;
        }
        r = g_ret; e = g_err; if (st) { SetLastError(SEED); cl = CertCloseStore(st, 0); ce = GetLastError(); }
        at = GetFileAttributesW(p); if (lock) CloseHandle(lock); after = in_file(p); g_ret = r; g_err = e; g_exc = 0;
        ROW("opened, file_exists_after_the_open=%d; add=%d/%ld CertCloseStore_afterwards=%d/%ld certificates in the file: %d, afterwards %d; attribute_readonly=%s", made, add, ae == SEED ? -1L : (long)ae, cl, ce == SEED ? -1L : (long)ce, before, after, at == INVALID_FILE_ATTRIBUTES ? "no file" : at & FILE_ATTRIBUTE_READONLY ? "1" : "0");
done:
        SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL); if (s == 1) deny_write(p, FALSE); DeleteFileW(p);
    }
}
#ifndef Q_NO_MAIN       /* sweep167 takes the cookie helpers */
static const Group groups[] = { { "rostore", grp_rostore, 0, 0, 15000 }, { "delete", grp_delete, 0, 0, 25000 }, { "years_blanks", grp_years, 0, 0, 20000 }, { "years_hyphens", grp_years, 1, 0, 20000 } };
int main(int argc, char **argv) { (void)main149; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440date"); }
#endif

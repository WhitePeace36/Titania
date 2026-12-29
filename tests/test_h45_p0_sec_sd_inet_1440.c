/*
 * Regression test for Hunt 45 P0/P1 fixes in security_objects.cpp, security_sd.cpp, and wininet.cpp:
 *   1. H45-SIB-01 [P0] (src/security_objects.cpp): sacl_label_needs_relabel & sibling 0x11 ACE loops
 *      enforce AclSize/lim bounds and ace_sz >= 20u before reading p+8..p+19 (no heap over-read on
 *      16-byte 0-subauthority 0x11 ACEs; still enforces SeRelabelPrivilege on following SYSTEM IL ACE).
 *   2. H43-SNI-01 [P0] + H43-SNI-11 (src/security_sd.cpp): write_sd opens a pinned O_NOFOLLOW fd under
 *      KeepErrno (refusing symlink targets, working on FILE_ATTRIBUTE_READONLY files via fchmod, preserving
 *      errno); security_sd exports use safe tt_peek_copy/tt_poke_copy with zero RW->RO clobber.
 *   3. H45-CS-03 [P1] (src/wininet.cpp): ImportCookieFileA/W & ExportCookieFileA/W (overwrite new,
 *      overwrite existing, append) stage ReadFile/WriteFile through < 2 GiB tt_heap_alloc so non-LAA
 *      i386 never hits clamped-probe ERROR_NOACCESS / ERROR_INVALID_USER_BUFFER.
 *   4. H45-CS-06 [P1] (src/wininet.cpp): UrlCacheRetrieveEntryFile/Stream/FindFirstEntry/GetContentPaths
 *      local staging & rollback on RO outputs (zero clobber, zero lock/handle leak), HttpWebSocketQueryCloseStatus
 *      RW->RO zero-clobber rollback, HttpOpenDependencyHandle/HttpPushEnable/InternetGetCookieEx2/
 *      InternetConvertUrlFromWireToWideChar/_GetFileExtensionFromUrl/IsDomainlegalCookieDomainA probes.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <wininet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0;
static LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d (gle=%lu): %s: " fmt "\n", __LINE__, (unsigned long)GetLastError(), #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static char *alloc_rw_ro_pages(void)
{
    char *base = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!base) return NULL;
    memset(base, 0xA5, 8192);
    DWORD old = 0;
    if (!VirtualProtect(base + 4096, 4096, PAGE_READONLY, &old)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    return base;
}

static char *alloc_rw_na_pages(void)
{
    char *base = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!base) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(base + 4096, 4096, PAGE_NOACCESS, &old)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    return base;
}

/* ================================================================== 1. H45-SIB-01 truncated 0x11 ACE */
static void test_h45_sib01_truncated_label_ace(const WCHAR *dir)
{
    WCHAR fpath[MAX_PATH];
    wsprintfW(fpath, L"%sh45_sib01.txt", dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create h45_sib01 file");
    if (hf == INVALID_HANDLE_VALUE) return;
    CloseHandle(hf);

    /* Case A: 16-byte 0x11 ACE with 0 sub-authorities (passes acl_ok, ace_sz=16 < 20).
     * sacl_label_needs_relabel and file_sec_access_check must NOT over-read p+16..p+19. */
    BYTE sacl16[24];
    memset(sacl16, 0, sizeof sacl16);
    ACL *a1 = (ACL *)sacl16;
    a1->AclRevision = ACL_REVISION;
    a1->AclSize = sizeof(sacl16);
    a1->AceCount = 1;
    BYTE *ace1 = sacl16 + sizeof(ACL);
    ace1[0] = 0x11; ace1[1] = 0; ace1[2] = 16; ace1[3] = 0;   /* type=0x11, size=16 */
    ace1[4] = 1; ace1[5] = 0; ace1[6] = 0; ace1[7] = 0;       /* NO_WRITE_UP */
    ace1[8] = 1; ace1[9] = 0;                                 /* SID rev=1, subauth=0 */
    ace1[15] = 16;                                            /* SECURITY_MANDATORY_LABEL_AUTHORITY */

    SECURITY_DESCRIPTOR sd1;
    InitializeSecurityDescriptor(&sd1, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorSacl(&sd1, TRUE, a1, FALSE);

    CHECK(SetFileSecurityW(fpath, LABEL_SECURITY_INFORMATION, &sd1),
          "SetFileSecurityW with 16-byte 0x11 ACE must succeed without over-read");

    /* Read back and re-set: exercises file_sec_access_check and finish_sd on stored 16-byte 0x11 ACE */
    BYTE qbuf[512];
    DWORD need = 0;
    CHECK(GetFileSecurityW(fpath, LABEL_SECURITY_INFORMATION, qbuf, sizeof qbuf, &need),
          "GetFileSecurityW on stored 16-byte 0x11 ACE");
    CHECK(SetFileSecurityW(fpath, LABEL_SECURITY_INFORMATION, &sd1),
          "second SetFileSecurityW on stored 16-byte 0x11 ACE");

    /* Kernel object creation with the 16-byte 0x11 ACE */
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd1, FALSE };
    HANDLE ev = CreateEventW(&sa, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW with 16-byte 0x11 ACE");
    if (ev) CloseHandle(ev);

    /* Case B: 16-byte 0x11 ACE followed by a real 20-byte SYSTEM IL (0x4000) 0x11 ACE.
     * Must skip the 16-byte ACE cleanly, advance to the second ACE, and require SeRelabelPrivilege. */
    BYTE sacl36[8 + 16 + 20];
    memset(sacl36, 0, sizeof sacl36);
    ACL *a2 = (ACL *)sacl36;
    a2->AclRevision = ACL_REVISION;
    a2->AclSize = sizeof(sacl36);
    a2->AceCount = 2;
    memcpy(sacl36 + 8, ace1, 16);
    BYTE *ace2 = sacl36 + 8 + 16;
    ace2[0] = 0x11; ace2[1] = 0; ace2[2] = 20; ace2[3] = 0;
    ace2[4] = 1; ace2[5] = 0; ace2[6] = 0; ace2[7] = 0;
    BYTE sys_il[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x40, 0, 0 }; /* S-1-16-16384 */
    memcpy(ace2 + 8, sys_il, 12);

    SECURITY_DESCRIPTOR sd2;
    InitializeSecurityDescriptor(&sd2, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorSacl(&sd2, TRUE, a2, FALSE);
    SetLastError(0);
    CHECK(!SetFileSecurityW(fpath, LABEL_SECURITY_INFORMATION, &sd2) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "SetFileSecurityW 16-byte + SYSTEM IL ACE must fail ERROR_PRIVILEGE_NOT_HELD");

    DeleteFileW(fpath);
}

/* ================================================================== 2. H43-SNI-01 write_sd + H43-SNI-11 security_sd */
static void test_h43_sni01_write_sd_and_probes(const WCHAR *dir, char *rw_ro, char *rw_na)
{
    char *ro = rw_ro + 4096;
    char *na = rw_na + 4096;

    /* 2a. Read-only file SD update via write_sd (pinned fd fstat/fchmod/fsetxattr + KeepErrno) */
    WCHAR ro_file[MAX_PATH], sym_file[MAX_PATH];
    wsprintfW(ro_file,  L"%sh45_ro_target.txt", dir);
    wsprintfW(sym_file, L"%sh45_symlink.txt",   dir);

    HANDLE hf = CreateFileW(ro_file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create ro_file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "data", 4, &wr, NULL);
        CloseHandle(hf);
    }

    PSECURITY_DESCRIPTOR sd_fr = NULL, sd_fa = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;WD)", SDDL_REVISION_1, &sd_fa, NULL), "parse sd_fa");
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FR;;;WD)", SDDL_REVISION_1, &sd_fr, NULL), "parse sd_fr");

    CHECK(SetFileAttributesW(ro_file, FILE_ATTRIBUTE_READONLY), "mark ro_file READONLY");
    errno = ENOENT;
    CHECK(SetFileSecurityW(ro_file, DACL_SECURITY_INFORMATION, sd_fa), "SetFileSecurityW on READONLY file");
    CHECK(errno == ENOENT, "write_sd on READONLY file preserved errno=%d", errno);

    /* Restore writable attribute so we can clean up later */
    CHECK(SetFileAttributesW(ro_file, FILE_ATTRIBUTE_NORMAL), "clear READONLY");

    /* 2b. Symlink non-follow: SetFileSecurityW / SetNamedSecurityInfoW must NOT follow symlink to target */
    CHECK(SetFileSecurityW(ro_file, DACL_SECURITY_INFORMATION, sd_fa), "set initial target DACL");
    DeleteFileW(sym_file);
    BOOL sym_ok = CreateSymbolicLinkW(sym_file, ro_file, 0);
    if (!sym_ok) sym_ok = CreateSymbolicLinkW(sym_file, ro_file, 0x2);
    CHECK(sym_ok, "CreateSymbolicLinkW for write_sd test");
    if (sym_ok) {
        errno = EACCES;
        SetLastError(0);
        CHECK(!SetFileSecurityW(sym_file, DACL_SECURITY_INFORMATION, sd_fr) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetFileSecurityW on symlink must fail ERROR_ACCESS_DENIED");
        CHECK(errno == EACCES, "symlink refusal preserved errno=%d", errno);

        /* Verify target's DACL stayed D:P(A;;FA;;;WD) */
        BYTE buf[2048];
        DWORD need = 0;
        CHECK(GetFileSecurityW(ro_file, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need), "GetFileSecurityW target");
        LPSTR sddl = NULL;
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(buf, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &sddl, NULL), "target to SDDL");
        if (sddl) {
            CHECK(strcmp(sddl, "D:P(A;;FA;;;WD)") == 0, "target SD untouched: got '%s'", sddl);
            LocalFree(sddl);
        }
        DeleteFileW(sym_file);
    }

    /* 2c. CreateDirectoryW with SECURITY_ATTRIBUTES triggers write_sd(-1, upath, ...) path-based pin */
    WCHAR sub_dir[MAX_PATH];
    wsprintfW(sub_dir, L"%sh45_subdir", dir);
    RemoveDirectoryW(sub_dir);
    SECURITY_ATTRIBUTES dsa = { sizeof dsa, sd_fa, FALSE };
    errno = ENOENT;
    CHECK(CreateDirectoryW(sub_dir, &dsa), "CreateDirectoryW with custom SD");
    CHECK(errno == ENOENT, "CreateDirectoryW -> write_sd(-1, upath) preserved errno=%d", errno);
    RemoveDirectoryW(sub_dir);

    if (sd_fa) LocalFree(sd_fa);
    if (sd_fr) LocalFree(sd_fr);
    DeleteFileW(ro_file);

    /* 2d. H43-SNI-11 probes in security_sd.cpp */
    void *out_sd = (void *)(uintptr_t)0xDEADBEEFu;
    SetLastError(0);
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;WD)", SDDL_REVISION_1, &out_sd, (ULONG *)ro) &&
          out_sd == (void *)(uintptr_t)0xDEADBEEFu,
          "ConvertStringSDToSDW RO len must not clobber out_sd=%p", out_sd);

    SetLastError(0);
    CHECK(!ConvertStringSidToSidW(L"S-1-1-0", (PSID *)ro), "ConvertStringSidToSidW RO out fails");

    SetLastError(0);
    CHECK(!InitializeSecurityDescriptor((PSECURITY_DESCRIPTOR)ro, SECURITY_DESCRIPTOR_REVISION),
          "InitializeSecurityDescriptor RO fails");
    CHECK(!InitializeAcl((PACL)ro, 64, ACL_REVISION), "InitializeAcl RO fails");
    CHECK(!InitializeSecurityDescriptor((PSECURITY_DESCRIPTOR)na, SECURITY_DESCRIPTOR_REVISION),
          "InitializeSecurityDescriptor NOACCESS fails");

    SECURITY_DESCRIPTOR abs_sd;
    InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
    CHECK(GetSecurityDescriptorLength(&abs_sd) == sizeof(SECURITY_DESCRIPTOR), "GetSecurityDescriptorLength valid");
    CHECK(GetSecurityDescriptorLength((PSECURITY_DESCRIPTOR)na) == 0, "GetSecurityDescriptorLength NOACCESS -> 0");

    BYTE acl_buf[64];
    CHECK(InitializeAcl((PACL)acl_buf, sizeof acl_buf, ACL_REVISION), "InitializeAcl valid");
    BYTE wd_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    CHECK(AddAccessAllowedAce((PACL)acl_buf, ACL_REVISION, FILE_ALL_ACCESS, wd_sid), "AddAccessAllowedAce valid");
    void *ace_ptr = NULL;
    CHECK(!GetAce((PACL)acl_buf, 0, (void **)ro), "GetAce RO out fails");
    CHECK(GetAce((PACL)acl_buf, 0, &ace_ptr) && ace_ptr != NULL, "GetAce valid");
    CHECK(!AddAce((PACL)acl_buf, ACL_REVISION, 0, na, 20), "AddAce NOACCESS list fails");
    CHECK(DeleteAce((PACL)acl_buf, 0), "DeleteAce valid");
}

/* ================================================================== 3. H45-CS-03 Import/ExportCookieFile */
typedef BOOL (WINAPI *pfn_ImportCookieFileA)(const char *path);
typedef BOOL (WINAPI *pfn_ExportCookieFileA)(const char *path, BOOL append);
typedef BOOL (WINAPI *pfn_ImportCookieFileW)(const WCHAR *path);
typedef BOOL (WINAPI *pfn_ExportCookieFileW)(const WCHAR *path, BOOL append);

static void test_h45_cs03_cookie_files(const WCHAR *dir, const char *dir_a, char *rw_na)
{
    HMODULE hm = GetModuleHandleW(L"wininet.dll");
    if (!hm) hm = LoadLibraryW(L"wininet.dll");
    CHECK(hm != NULL, "load wininet.dll");
    if (!hm) return;

    pfn_ImportCookieFileA pImpA = (pfn_ImportCookieFileA)(void *)GetProcAddress(hm, MAKEINTRESOURCEA(108));
    pfn_ExportCookieFileA pExpA = (pfn_ExportCookieFileA)(void *)GetProcAddress(hm, MAKEINTRESOURCEA(109));
    pfn_ImportCookieFileW pImpW = (pfn_ImportCookieFileW)(void *)GetProcAddress(hm, MAKEINTRESOURCEA(110));
    pfn_ExportCookieFileW pExpW = (pfn_ExportCookieFileW)(void *)GetProcAddress(hm, MAKEINTRESOURCEA(111));
    CHECK(pImpA && pExpA && pImpW && pExpW, "resolve wininet #108-#111");
    if (!pImpA || !pExpA || !pImpW || !pExpW) return;

    /* Set a persistent unexpired cookie (future year 2035) */
    CHECK(InternetSetCookieW(L"http://h45cookie.example.com/", L"h45key",
                             L"h45val; expires=Tue, 01-Jan-2035 00:00:00 GMT; path=/"),
          "InternetSetCookieW persistent cookie");

    WCHAR cpath[MAX_PATH];
    char cpath_a[MAX_PATH];
    wsprintfW(cpath, L"%sh45_cookies.txt", dir);
    snprintf(cpath_a, sizeof cpath_a, "%sh45_cookies_a.txt", dir_a);
    DeleteFileW(cpath);
    DeleteFileA(cpath_a);

    /* 1. ExportCookieFileW(FALSE) to a brand new file */
    SetLastError(0xdead);
    CHECK(pExpW(cpath, FALSE) && GetLastError() == 0, "ExportCookieFileW(new, FALSE)");

    /* 2. ExportCookieFileW(FALSE) overwriting an EXISTING > 28-byte file (non-LAA i386 clamped ReadFile/WriteFile!) */
    SetLastError(0xdead);
    CHECK(pExpW(cpath, FALSE) && GetLastError() == 0, "ExportCookieFileW(existing, FALSE)");

    /* 3. ExportCookieFileW(TRUE) appending to existing file */
    SetLastError(0xdead);
    CHECK(pExpW(cpath, TRUE) && GetLastError() == 0, "ExportCookieFileW(existing, TRUE)");

    /* 4. ExportCookieFileA(FALSE) & ExportCookieFileA(TRUE) */
    SetLastError(0xdead);
    CHECK(pExpA(cpath_a, FALSE) && GetLastError() == 0, "ExportCookieFileA(new, FALSE)");
    CHECK(pExpA(cpath_a, TRUE) && GetLastError() == 0, "ExportCookieFileA(existing, TRUE)");

    /* Verify exported file contains our cookie */
    HANDLE hf = CreateFileW(cpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open exported cookie file");
    if (hf != INVALID_HANDLE_VALUE) {
        char buf[4096] = {0};
        DWORD got = 0;
        CHECK(ReadFile(hf, buf, sizeof(buf) - 1, &got, NULL) && got > 28, "read exported file got=%lu", (unsigned long)got);
        CHECK(strstr(buf, "# Netscape HTTP Cookie File") != NULL && strstr(buf, "h45key") != NULL && strstr(buf, "h45val") != NULL,
              "exported content valid");
        CloseHandle(hf);
    }

    /* 5. Write a custom cookies.txt and import with ImportCookieFileW & ImportCookieFileA (non-LAA i386 ReadFile!) */
    WCHAR imp_w[MAX_PATH];
    char imp_a[MAX_PATH];
    wsprintfW(imp_w, L"%sh45_imp.txt", dir);
    snprintf(imp_a, sizeof imp_a, "%sh45_imp.txt", dir_a);
    hf = CreateFileW(imp_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create import cookie file");
    if (hf != INVALID_HANDLE_VALUE) {
        const char *txt =
            "# Netscape HTTP Cookie File\n"
            "h45imp.example.com\tFALSE\t/\tFALSE\t2051222400\timpw\tokw\n"
            "h45impa.example.com\tFALSE\t/\tFALSE\t2051222400\timpa\toka\n";
        DWORD wr = 0;
        WriteFile(hf, txt, (DWORD)strlen(txt), &wr, NULL);
        CloseHandle(hf);
    }

    CHECK(pImpW(imp_w), "ImportCookieFileW on non-LAA i386 & x64");
    CHECK(pImpA(imp_a), "ImportCookieFileA on non-LAA i386 & x64");

    WCHAR got_ck[256] = {0};
    DWORD got_len = 256;
    CHECK(InternetGetCookieW(L"http://h45imp.example.com/", NULL, got_ck, &got_len) &&
          wcsstr(got_ck, L"impw=okw") != NULL,
          "imported cookie readable via InternetGetCookieW");

    /* 6. cookie_path_w / cookie_path_a NOACCESS pointer rejected cleanly */
    char *na = rw_na + 4096;
    SetLastError(0);
    CHECK(!pImpW((const WCHAR *)na) && GetLastError() == ERROR_INVALID_PARAMETER, "ImportCookieFileW NOACCESS");
    SetLastError(0);
    CHECK(!pImpA(na) && GetLastError() == ERROR_INVALID_PARAMETER, "ImportCookieFileA NOACCESS");

    DeleteFileW(cpath);
    DeleteFileA(cpath_a);
    DeleteFileW(imp_w);
}

/* ================================================================== 4. H45-CS-06 UrlCache, WebSocket, Ex2 */
typedef struct {
    DWORD struct_size;
    WCHAR *source_url;
    WCHAR *local_file;
    DWORD entry_type;
    DWORD hit_rate;
    DWORD exempt_delta;
    DWORD reserved;
    FILETIME last_mod, expire, last_access, last_sync;
    BYTE *hdr_info;
    DWORD hdr_size;
    BYTE *extra_data;
    DWORD extra_size;
    DWORD file_size_lo, file_size_hi;
} Uc2EntryInfo;

typedef struct {
    WCHAR *name, *value, *domain, *path;
    DWORD flags;
    FILETIME expires;
    BOOL expires_set;
} InetCookie2;

typedef DWORD (WINAPI *pfn_UrlCacheRetrieveEntryFile)(void *, const WCHAR *, Uc2EntryInfo *, HANDLE *);
typedef DWORD (WINAPI *pfn_UrlCacheRetrieveEntryStream)(void *, const WCHAR *, DWORD, Uc2EntryInfo *, HANDLE *);
typedef DWORD (WINAPI *pfn_UrlCacheReadEntryStream)(HANDLE, ULONGLONG, void *, DWORD, DWORD *);
typedef DWORD (WINAPI *pfn_UrlCacheFindFirstEntry)(const WCHAR *, DWORD, DWORD, GROUPID, Uc2EntryInfo *, HANDLE *);
typedef DWORD (WINAPI *pfn_UrlCacheGetContentPaths)(WCHAR ***, DWORD *);
typedef void  (WINAPI *pfn_UrlCacheCloseEntryHandle)(HANDLE);
typedef DWORD (WINAPI *pfn_UrlCacheFreeEntryInfo)(Uc2EntryInfo *);
typedef DWORD (WINAPI *pfn_HttpOpenDependencyHandle)(HINTERNET, BOOL, void **);
typedef void  (WINAPI *pfn_HttpCloseDependencyHandle)(void *);
typedef DWORD (WINAPI *pfn_HttpPushEnable)(HINTERNET, const void *, void **);
typedef void  (WINAPI *pfn_HttpPushClose)(void *);
typedef DWORD (WINAPI *pfn_InternetGetCookieEx2)(const WCHAR *, const WCHAR *, DWORD, InetCookie2 **, DWORD *);
typedef void  (WINAPI *pfn_InternetFreeCookies)(InetCookie2 *, DWORD);
typedef DWORD (WINAPI *pfn_InternetConvertUrlFromWireToWideChar)(const char *, DWORD, const WCHAR *, DWORD, DWORD, BOOL, DWORD, WCHAR **);
typedef const char *(WINAPI *pfn__GetFileExtensionFromUrl)(const char *, DWORD, char *, DWORD *);
typedef BOOL  (WINAPI *pfn_IsDomainlegalCookieDomainA)(const char *, const char *);
typedef HINTERNET (WINAPI *pfn_HttpWebSocketCompleteUpgrade)(HINTERNET, DWORD_PTR);
typedef DWORD (WINAPI *pfn_HttpWebSocketClose)(HINTERNET, USHORT, void *, DWORD);
typedef DWORD (WINAPI *pfn_HttpWebSocketQueryCloseStatus)(HINTERNET, USHORT *, void *, DWORD, DWORD *);

static int send_all(SOCKET s, const void *buf, int len)
{
    const char *p = (const char *)buf;
    while (len > 0) {
        int r = send(s, p, len, 0);
        if (r <= 0) return -1;
        p += r;
        len -= r;
    }
    return 0;
}

static int recv_exact(SOCKET s, void *buf, int len)
{
    char *p = (char *)buf;
    while (len > 0) {
        int r = recv(s, p, len, 0);
        if (r <= 0) return -1;
        p += r;
        len -= r;
    }
    return 0;
}

static DWORD WINAPI ws_close_srv_thread(void *arg)
{
    SOCKET ls = (SOCKET)(uintptr_t)arg;
    struct timeval tv = { 5, 0 };
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(ls, &rfds);
    if (select(0, &rfds, NULL, NULL, &tv) <= 0) return 0;

    SOCKET c = accept(ls, NULL, NULL);
    if (c == INVALID_SOCKET) return 0;
    DWORD tmo = 5000;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);

    char req[2048];
    int used = 0;
    while (used < (int)sizeof(req) - 1) {
        int r = recv(c, req + used, (int)sizeof(req) - 1 - used, 0);
        if (r <= 0) { closesocket(c); return 0; }
        used += r;
        req[used] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }

    const char *kp = strstr(req, "Sec-WebSocket-Key: ");
    if (!kp) kp = strstr(req, "sec-websocket-key: ");
    if (!kp) { closesocket(c); return 0; }
    kp += 19;
    char key[64];
    int kl = 0;
    while (kp[kl] && kp[kl] != '\r' && kp[kl] != '\n' && kl < 60) { key[kl] = kp[kl]; kl++; }
    key[kl] = 0;

    char concat[128], accept_b64[64], resp[256];
    BYTE sha1[20];
    DWORD b64len = sizeof accept_b64;
    int m = snprintf(concat, sizeof concat, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    BCRYPT_ALG_HANDLE alg = NULL;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, NULL, 0) != 0 ||
        BCryptHash(alg, NULL, 0, (UCHAR *)concat, (ULONG)m, sha1, 20) != 0) {
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        closesocket(c);
        return 0;
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    CryptBinaryToStringA(sha1, 20, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, accept_b64, &b64len);

    int rlen = snprintf(resp, sizeof resp,
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: %s\r\n\r\n", accept_b64);
    if (send_all(c, resp, rlen) < 0) { closesocket(c); return 0; }

    /* Read client CLOSE frame header + payload (masked) */
    unsigned char h[2];
    if (recv_exact(c, h, 2) == 0) {
        int plen = h[1] & 0x7F;
        unsigned char mask[4], body[128];
        if (plen < 126 && recv_exact(c, mask, 4) == 0 && (!plen || recv_exact(c, body, plen) == 0)) {
            /* Reply with unmasked CLOSE(1001, "srv-bye") */
            unsigned char close_frame[2 + 2 + 7] = { 0x88, 9, 0x03, 0xE9, 's','r','v','-','b','y','e' };
            send_all(c, close_frame, sizeof close_frame);
        }
    }
    closesocket(c);
    return 0;
}

static void test_h45_cs06_wininet_probes(char *rw_ro, char *rw_na)
{
    char *rw = rw_ro;
    char *ro = rw_ro + 4096;
    char *na = rw_na + 4096;

    HMODULE hm = GetModuleHandleW(L"wininet.dll");
    if (!hm) hm = LoadLibraryW(L"wininet.dll");
    CHECK(hm != NULL, "load wininet.dll");
    if (!hm) return;

    pfn_UrlCacheRetrieveEntryFile   f_ret_file = (pfn_UrlCacheRetrieveEntryFile)(void *)GetProcAddress(hm, "UrlCacheRetrieveEntryFile");
    pfn_UrlCacheRetrieveEntryStream f_ret_stm  = (pfn_UrlCacheRetrieveEntryStream)(void *)GetProcAddress(hm, "UrlCacheRetrieveEntryStream");
    pfn_UrlCacheReadEntryStream     f_read_stm = (pfn_UrlCacheReadEntryStream)(void *)GetProcAddress(hm, "UrlCacheReadEntryStream");
    pfn_UrlCacheFindFirstEntry      f_find1    = (pfn_UrlCacheFindFirstEntry)(void *)GetProcAddress(hm, "UrlCacheFindFirstEntry");
    pfn_UrlCacheGetContentPaths     f_paths    = (pfn_UrlCacheGetContentPaths)(void *)GetProcAddress(hm, "UrlCacheGetContentPaths");
    pfn_UrlCacheCloseEntryHandle    f_close    = (pfn_UrlCacheCloseEntryHandle)(void *)GetProcAddress(hm, "UrlCacheCloseEntryHandle");
    pfn_UrlCacheFreeEntryInfo       f_free_inf = (pfn_UrlCacheFreeEntryInfo)(void *)GetProcAddress(hm, "UrlCacheFreeEntryInfo");
    pfn_HttpOpenDependencyHandle    f_dep_open = (pfn_HttpOpenDependencyHandle)(void *)GetProcAddress(hm, "HttpOpenDependencyHandle");
    pfn_HttpCloseDependencyHandle   f_dep_cls  = (pfn_HttpCloseDependencyHandle)(void *)GetProcAddress(hm, "HttpCloseDependencyHandle");
    pfn_HttpPushEnable              f_push_en  = (pfn_HttpPushEnable)(void *)GetProcAddress(hm, "HttpPushEnable");
    pfn_HttpPushClose               f_push_cls = (pfn_HttpPushClose)(void *)GetProcAddress(hm, "HttpPushClose");
    pfn_InternetGetCookieEx2        f_gck2     = (pfn_InternetGetCookieEx2)(void *)GetProcAddress(hm, "InternetGetCookieEx2");
    pfn_InternetFreeCookies         f_fck2     = (pfn_InternetFreeCookies)(void *)GetProcAddress(hm, "InternetFreeCookies");
    pfn_InternetConvertUrlFromWireToWideChar f_wire = (pfn_InternetConvertUrlFromWireToWideChar)(void *)GetProcAddress(hm, "InternetConvertUrlFromWireToWideChar");
    pfn__GetFileExtensionFromUrl    f_ext      = (pfn__GetFileExtensionFromUrl)(void *)GetProcAddress(hm, "_GetFileExtensionFromUrl");
    pfn_IsDomainlegalCookieDomainA  f_dom_a    = (pfn_IsDomainlegalCookieDomainA)(void *)GetProcAddress(hm, MAKEINTRESOURCEA(116));
    pfn_HttpWebSocketCompleteUpgrade f_ws_up   = (pfn_HttpWebSocketCompleteUpgrade)(void *)GetProcAddress(hm, "HttpWebSocketCompleteUpgrade");
    pfn_HttpWebSocketClose           f_ws_cls  = (pfn_HttpWebSocketClose)(void *)GetProcAddress(hm, "HttpWebSocketClose");
    pfn_HttpWebSocketQueryCloseStatus f_ws_qcs = (pfn_HttpWebSocketQueryCloseStatus)(void *)GetProcAddress(hm, "HttpWebSocketQueryCloseStatus");

    CHECK(f_ret_file && f_ret_stm && f_read_stm && f_find1 && f_paths && f_close && f_free_inf &&
          f_dep_open && f_dep_cls && f_push_en && f_push_cls && f_gck2 && f_fck2 && f_wire &&
          f_ext && f_dom_a && f_ws_up && f_ws_cls && f_ws_qcs, "resolve H45-CS-06 exports");
    if (!f_ret_file || !f_ret_stm || !f_read_stm || !f_find1 || !f_paths || !f_close || !f_free_inf) return;

    /* 4a. Create & commit a cache entry for UrlCache* rollback tests */
    const WCHAR *url = L"http://h45-cs06.invalid/entry";
    WCHAR local_path[MAX_PATH] = {0};
    CHECK(CreateUrlCacheEntryW(url, 8, L"txt", local_path, 0) && local_path[0], "CreateUrlCacheEntryW");
    HANDLE hf = CreateFileW(local_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "H45BYTES", 8, &wr, NULL);
        CloseHandle(hf);
    }
    FILETIME ft0 = {0, 0};
    CHECK(CommitUrlCacheEntryW(url, local_path, ft0, ft0, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL), "CommitUrlCacheEntryW");

    /* Straddling RW->RO Uc2EntryInfo + RW out_h: must fail cleanly with zero clobber */
    char *straddle_info = rw + 4096 - 8;
    memcpy(straddle_info, "12345678", 8);
    HANDLE h_sent = (HANDLE)(uintptr_t)0xDEADBEEFu;
    CHECK(f_ret_file(NULL, url, (Uc2EntryInfo *)straddle_info, &h_sent) == ERROR_INVALID_PARAMETER &&
          h_sent == (HANDLE)(uintptr_t)0xDEADBEEFu && memcmp(straddle_info, "12345678", 8) == 0,
          "UrlCacheRetrieveEntryFile straddling RW->RO info zero-clobber");
    CHECK(f_ret_stm(NULL, url, 0, (Uc2EntryInfo *)straddle_info, &h_sent) == ERROR_INVALID_PARAMETER &&
          h_sent == (HANDLE)(uintptr_t)0xDEADBEEFu && memcmp(straddle_info, "12345678", 8) == 0,
          "UrlCacheRetrieveEntryStream straddling RW->RO info zero-clobber");
    CHECK(f_find1(url, 0, 0, 0, (Uc2EntryInfo *)straddle_info, &h_sent) == ERROR_INVALID_PARAMETER &&
          h_sent == (HANDLE)(uintptr_t)0xDEADBEEFu && memcmp(straddle_info, "12345678", 8) == 0,
          "UrlCacheFindFirstEntry straddling RW->RO info zero-clobber");

    /* RW info + RO out_h: must fail cleanly with zero clobber */
    Uc2EntryInfo info;
    memset(&info, 0x5A, sizeof info);
    CHECK(f_ret_file(NULL, url, &info, (HANDLE *)ro) == ERROR_INVALID_PARAMETER &&
          info.struct_size == 0x5A5A5A5Au,
          "UrlCacheRetrieveEntryFile RO out_h zero-clobber");
    CHECK(f_ret_stm(NULL, url, 0, &info, (HANDLE *)ro) == ERROR_INVALID_PARAMETER &&
          info.struct_size == 0x5A5A5A5Au,
          "UrlCacheRetrieveEntryStream RO out_h zero-clobber");

    /* Valid retrieve + read + RO got_out + free */
    HANDLE h_stm = NULL;
    memset(&info, 0, sizeof info);
    CHECK(f_ret_stm(NULL, url, 0, &info, &h_stm) == 0 && h_stm != NULL, "UrlCacheRetrieveEntryStream valid");
    if (h_stm) {
        char rbuf[16] = {0};
        DWORD got = 0;
        CHECK(f_read_stm(h_stm, 0, rbuf, sizeof rbuf, (DWORD *)ro) == ERROR_INVALID_PARAMETER,
              "UrlCacheReadEntryStream RO got_out fails");
        CHECK(f_read_stm(h_stm, 0, rbuf, sizeof rbuf, &got) == 0 && got == 8 && memcmp(rbuf, "H45BYTES", 8) == 0,
              "UrlCacheReadEntryStream valid");
        f_close(h_stm);
        CHECK(f_free_inf((Uc2EntryInfo *)ro) == ERROR_INVALID_PARAMETER, "UrlCacheFreeEntryInfo RO fails");
        CHECK(f_free_inf(&info) == 0 && info.source_url == NULL, "UrlCacheFreeEntryInfo valid");
    }

    /* Entry must NOT have any leaked lock_count (DeleteUrlCacheEntryW succeeds immediately) */
    CHECK(DeleteUrlCacheEntryW(url), "DeleteUrlCacheEntryW proves zero lock leak");

    /* 4b. UrlCacheGetContentPaths RW+RO non-clobber + valid */
    WCHAR **paths = (WCHAR **)(uintptr_t)0xCAFEBABEu;
    DWORD pcnt = 0x12345678u;
    CHECK(f_paths(&paths, (DWORD *)ro) == ERROR_INVALID_PARAMETER && paths == (WCHAR **)(uintptr_t)0xCAFEBABEu,
          "UrlCacheGetContentPaths RO count zero-clobber");
    CHECK(f_paths((WCHAR ***)ro, &pcnt) == ERROR_INVALID_PARAMETER && pcnt == 0x12345678u,
          "UrlCacheGetContentPaths RO paths zero-clobber");
    paths = NULL; pcnt = 0;
    CHECK(f_paths(&paths, &pcnt) == 0 && pcnt == 1 && paths && paths[0], "UrlCacheGetContentPaths valid");
    if (paths) { if (paths[0]) LocalFree(paths[0]); LocalFree(paths); }

    /* 4c. HttpOpenDependencyHandle & HttpPushEnable RO out_h + valid */
    HINTERNET hi = InternetOpenA("h45-cs06", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET hc = hi ? InternetConnectA(hi, "127.0.0.1", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) : NULL;
    HINTERNET hr = hc ? HttpOpenRequestA(hc, "GET", "/", NULL, NULL, NULL, 0, 0) : NULL;
    CHECK(hi && hc && hr, "open internet/http handles");
    if (hr) {
        CHECK(f_dep_open(hr, FALSE, (void **)ro) == ERROR_INVALID_PARAMETER, "HttpOpenDependencyHandle RO out_h");
        void *dh = NULL;
        CHECK(f_dep_open(hr, FALSE, &dh) == 0 && dh != NULL, "HttpOpenDependencyHandle valid");
        if (dh) f_dep_cls(dh);

        CHECK(f_push_en(hr, NULL, (void **)ro) == ERROR_INVALID_PARAMETER, "HttpPushEnable RO out_h");
        void *ph = NULL;
        CHECK(f_push_en(hr, NULL, &ph) == 0 && ph != NULL, "HttpPushEnable valid");
        if (ph) f_push_cls(ph);
        InternetCloseHandle(hr);
    }
    if (hc) InternetCloseHandle(hc);

    /* 4d. InternetGetCookieEx2, ConvertUrlFromWireToWideChar, _GetFileExtensionFromUrl, IsDomainlegalCookieDomainA */
    InetCookie2 *cks = (InetCookie2 *)(uintptr_t)0xDEADBEEFu;
    DWORD ncks = 0x11223344u;
    CHECK(f_gck2(L"http://h45cookie.example.com/", NULL, 0, &cks, (DWORD *)ro) == ERROR_INVALID_PARAMETER &&
          cks == (InetCookie2 *)(uintptr_t)0xDEADBEEFu, "InternetGetCookieEx2 RO count zero-clobber");
    cks = NULL; ncks = 0;
    CHECK(f_gck2(L"http://h45cookie.example.com/", NULL, 0, &cks, &ncks) == 0 && ncks >= 1 && cks && cks[0].name,
          "InternetGetCookieEx2 valid ncks=%lu", (unsigned long)ncks);
    if (cks) f_fck2(cks, ncks);

    CHECK(f_wire("http://a.test/", 0, NULL, 0, 0, FALSE, 0, (WCHAR **)ro) == ERROR_INVALID_PARAMETER,
          "InternetConvertUrlFromWireToWideChar RO out");
    WCHAR *wurl = NULL;
    CHECK(f_wire("http://a.test/", 0, NULL, 0, 0, FALSE, 0, &wurl) == 0 && wurl && wcscmp(wurl, L"http://a.test/") == 0,
          "InternetConvertUrlFromWireToWideChar valid");
    if (wurl) HeapFree(GetProcessHeap(), 0, wurl);

    char extbuf[16] = "XXXX";
    DWORD extlen = sizeof extbuf;
    CHECK(f_ext("http://a.test/f.png", 0, extbuf, (DWORD *)ro) == NULL && memcmp(extbuf, "XXXX", 4) == 0,
          "_GetFileExtensionFromUrl RO ext_len");
    CHECK(f_ext("http://a.test/f.png", 0, ro, &extlen) == NULL && extlen == 4,
          "_GetFileExtensionFromUrl RO ext reports needed len=4 got=%lu", (unsigned long)extlen);
    extlen = sizeof extbuf;
    CHECK(f_ext("http://a.test/f.png", 0, extbuf, &extlen) == extbuf && strcmp(extbuf, "png") == 0 && extlen == 3,
          "_GetFileExtensionFromUrl valid");

    CHECK(f_dom_a("example.com", "www.example.com"), "IsDomainlegalCookieDomainA valid");
    CHECK(!f_dom_a(na, "www.example.com") && GetLastError() == ERROR_INVALID_PARAMETER, "IsDomainlegalCookieDomainA NOACCESS");

    /* 4e. HttpWebSocketQueryCloseStatus RW->RO zero-clobber rollback */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int salen = sizeof sa;
    CHECK(ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 &&
          listen(ls, 1) == 0 && getsockname(ls, (struct sockaddr *)&sa, &salen) == 0, "ws listen");
    if (ls != INVALID_SOCKET && hi) {
        HANDLE th = CreateThread(NULL, 0, ws_close_srv_thread, (void *)(uintptr_t)ls, 0, NULL);
        HINTERNET wc = InternetConnectA(hi, "127.0.0.1", ntohs(sa.sin_port), NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        HINTERNET wr = wc ? HttpOpenRequestA(wc, "GET", "/ws", NULL, NULL, NULL,
                                             INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_KEEP_CONNECTION, 0) : NULL;
        CHECK(wr != NULL, "ws request");
        if (wr) {
            CHECK(InternetSetOptionA(wr, 126 /* INTERNET_OPTION_UPGRADE_TO_WEB_SOCKET */, NULL, 0), "set ws upgrade");
            CHECK(HttpSendRequestA(wr, NULL, 0, NULL, 0), "ws send request");
            HINTERNET ws = f_ws_up(wr, 0);
            CHECK(ws != NULL, "HttpWebSocketCompleteUpgrade");
            if (ws) {
                CHECK(f_ws_cls(ws, 1000, (void *)"bye", 3) == 0, "HttpWebSocketClose");

                /* Straddling RW->RO reason (2 RW bytes before RO page, peer reason is "srv-bye" = 7 bytes):
                 * must return ERROR_INVALID_PARAMETER and leave st, got, and the 2 RW bytes untouched! */
                char *straddle_reason = rw + 4096 - 2;
                straddle_reason[0] = 'P';
                straddle_reason[1] = 'Q';
                USHORT st = 0xBEEFu;
                DWORD got = 0x12345678u;
                CHECK(f_ws_qcs(ws, &st, straddle_reason, 16, &got) == ERROR_INVALID_PARAMETER &&
                      st == 0xBEEFu && got == 0x12345678u &&
                      straddle_reason[0] == 'P' && straddle_reason[1] == 'Q',
                      "HttpWebSocketQueryCloseStatus straddling RW->RO reason zero-clobber: st=0x%x got=0x%lx",
                      st, (unsigned long)got);

                /* RW status + RO got => must NOT clobber status or reason */
                char reason_ok[32];
                memset(reason_ok, 'R', sizeof reason_ok);
                st = 0xCAFEu;
                CHECK(f_ws_qcs(ws, &st, reason_ok, sizeof reason_ok, (DWORD *)ro) == ERROR_INVALID_PARAMETER &&
                      st == 0xCAFEu && reason_ok[0] == 'R',
                      "HttpWebSocketQueryCloseStatus RO got zero-clobber: st=0x%x", st);

                /* RO status + RW got => must NOT clobber got or reason */
                got = 0x87654321u;
                CHECK(f_ws_qcs(ws, (USHORT *)ro, reason_ok, sizeof reason_ok, &got) == ERROR_INVALID_PARAMETER &&
                      got == 0x87654321u && reason_ok[0] == 'R',
                      "HttpWebSocketQueryCloseStatus RO status zero-clobber: got=0x%lx", (unsigned long)got);

                /* Valid query still succeeds cleanly */
                st = 0; got = 0;
                memset(reason_ok, 0, sizeof reason_ok);
                CHECK(f_ws_qcs(ws, &st, reason_ok, sizeof reason_ok, &got) == 0 &&
                      st == 1001 && got == 7 && memcmp(reason_ok, "srv-bye", 7) == 0,
                      "HttpWebSocketQueryCloseStatus valid st=%u got=%lu", st, (unsigned long)got);

                InternetCloseHandle(ws);
            }
            InternetCloseHandle(wr);
        }
        if (wc) InternetCloseHandle(wc);
        closesocket(ls);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    }
    if (hi) InternetCloseHandle(hi);
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    char *rw_ro = alloc_rw_ro_pages();
    char *rw_na = alloc_rw_na_pages();
    CHECK(rw_ro && rw_na, "alloc guard pages");
    if (!rw_ro || !rw_na) return 1;

    WCHAR tmp_w[MAX_PATH], dir_w[MAX_PATH];
    char tmp_a[MAX_PATH], dir_a[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_w);
    GetTempPathA(MAX_PATH, tmp_a);
    DWORD pid = GetCurrentProcessId();
    wsprintfW(dir_w, L"%sh45_sec_sd_inet_%lu\\", tmp_w, (unsigned long)pid);
    snprintf(dir_a, sizeof dir_a, "%sh45_sec_sd_inet_%lu\\", tmp_a, (unsigned long)pid);
    CreateDirectoryW(dir_w, NULL);

    test_h45_sib01_truncated_label_ace(dir_w);
    test_h43_sni01_write_sd_and_probes(dir_w, rw_ro, rw_na);
    test_h45_cs03_cookie_files(dir_w, dir_a, rw_na);
    test_h45_cs06_wininet_probes(rw_ro, rw_na);

    RemoveDirectoryW(dir_w);
    VirtualFree(rw_ro, 0, MEM_RELEASE);
    VirtualFree(rw_na, 0, MEM_RELEASE);
    WSACleanup();

    if (g_fail) {
        fprintf(stderr, "TEST_H45_P0_SEC_SD_INET_1440 FAILED: %ld passed, %ld failed\n", (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_H45_P0_SEC_SD_INET_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}

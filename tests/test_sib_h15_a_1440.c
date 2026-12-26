/*
 * Hunt-15 P1-P3 Sibling Pack A regression tests:
 *   SIB-H15-2  : NtQueryDirectoryFile literal fast path vs tt_dir_hides / ADS sidecars
 *   SIB-H15-3  : wldap32 extract_controls accepting host-calloc LDAPControl* on non-LAA i386
 *   SIB-H15-5  : RtlTraceDatabaseAdd/Find guest-heap RTL_TRACE_BLOCK_->Trace on non-LAA i386
 *   SIB-H15-12 : WinRT JsonDepthGuard SEH unwind across guest IJsonValue::Stringify
 *   SIB-H15-13 : winmm PlaySound decode_compressed_wave SwrContext reinit on mid-stream stereo->mono change
 *   SIB-H15-16 : SspiCopyAuthIdentity EX2 header TOCTOU snapshot & fault-safe copy
 *
 * (Note: SIB-H15-11 SaHold is intentionally NOT unwound per Win11 26100 sweep166,
 *  already pinned by tests/test_read_twice_1440.c.)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== SIB-H15-2 */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

typedef struct {
    union {
        LONG Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef LONG (WINAPI *PFN_NtQueryDirectoryFile)(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, PVOID, ULONG,
    int, BOOLEAN, UNICODE_STRING_ *, BOOLEAN);

static void test_sib_h15_2_ntquerydir_ads(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    PFN_NtQueryDirectoryFile pNtQueryDirectoryFile =
        (PFN_NtQueryDirectoryFile)(void *)GetProcAddress(ntdll, "NtQueryDirectoryFile");
    CHECK(pNtQueryDirectoryFile != NULL, "NtQueryDirectoryFile missing");
    if (!pNtQueryDirectoryFile) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], base_path[MAX_PATH], ads_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW failed");
    swprintf(dir, MAX_PATH, L"%ls\\tt_sib_h15_2_%lu", tmp, (unsigned long)GetCurrentProcessId());
    RemoveDirectoryW(dir);
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW failed (%lu)", GetLastError());

    swprintf(base_path, MAX_PATH, L"%ls\\foo.txt", dir);
    HANDLE hf = CreateFileW(base_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create base file failed (%lu)", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "base", 4, &wr, NULL);
        CloseHandle(hf);
    }

    swprintf(ads_path, MAX_PATH, L"%ls\\foo.txt:Zone.Identifier", dir);
    HANDLE ha = CreateFileW(ads_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(ha != INVALID_HANDLE_VALUE, "create ADS sidecar failed (%lu)", GetLastError());
    if (ha != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        const char z[] = "[ZoneTransfer]\r\nZoneId=3\r\n";
        WriteFile(ha, z, (DWORD)(sizeof(z) - 1), &wr, NULL);
        CloseHandle(ha);
    }

    HANDLE hd = CreateFileW(dir, FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open dir failed (%lu)", GetLastError());
    if (hd != INVALID_HANDLE_VALUE) {
        BYTE buf[1024];
        IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
        WCHAR ads_mask_w[] = L"foo.txt:Zone.Identifier";
        UNICODE_STRING_ ads_mask = {
            (USHORT)((wcslen(ads_mask_w)) * sizeof(WCHAR)),
            (USHORT)((wcslen(ads_mask_w) + 1) * sizeof(WCHAR)),
            ads_mask_w
        };
        LONG st = pNtQueryDirectoryFile(hd, NULL, NULL, NULL, &iosb, buf, sizeof(buf),
                                        1 /* FileDirectoryInformation */, TRUE, &ads_mask, TRUE);
        CHECK((ULONG)st == 0xC000000Fu /* STATUS_NO_SUCH_FILE */,
              "literal ADS mask exposed sidecar: st=0x%08lx", (unsigned long)st);

        WCHAR base_mask_w[] = L"foo.txt";
        UNICODE_STRING_ base_mask = {
            (USHORT)((wcslen(base_mask_w)) * sizeof(WCHAR)),
            (USHORT)((wcslen(base_mask_w) + 1) * sizeof(WCHAR)),
            base_mask_w
        };
        st = pNtQueryDirectoryFile(hd, NULL, NULL, NULL, &iosb, buf, sizeof(buf),
                                   1, TRUE, &base_mask, TRUE);
        CHECK(st == 0, "literal normal file failed: st=0x%08lx", (unsigned long)st);

        CloseHandle(hd);
    }

    DeleteFileW(ads_path);
    DeleteFileW(base_path);
    RemoveDirectoryW(dir);
}

/* ================================================================== SIB-H15-3 */
typedef struct { ULONG bv_len; char *bv_val; } BERVAL_;
typedef struct { char *ldctl_oid; BERVAL_ ldctl_value; BOOLEAN ldctl_iscritical; } LDAPControlA_;
typedef struct { WCHAR *ldctl_oid; BERVAL_ ldctl_value; BOOLEAN ldctl_iscritical; } LDAPControlW_;
typedef struct { LONG tv_sec; LONG tv_usec; } LDAP_TIMEVAL_;

typedef void *(__cdecl *PFN_ldap_initA)(char *, ULONG);
typedef ULONG (__cdecl *PFN_ldap_unbind)(void *);
typedef ULONG (__cdecl *PFN_ldap_create_page_controlA)(void *, ULONG, BERVAL_ *, UCHAR, LDAPControlA_ **);
typedef ULONG (__cdecl *PFN_ldap_create_page_controlW)(void *, ULONG, BERVAL_ *, UCHAR, LDAPControlW_ **);
typedef ULONG (__cdecl *PFN_ldap_control_freeA)(LDAPControlA_ *);
typedef ULONG (__cdecl *PFN_ldap_control_freeW)(LDAPControlW_ *);
typedef ULONG (__cdecl *PFN_ldap_controls_freeA)(LDAPControlA_ **);
typedef ULONG (__cdecl *PFN_ldap_delete_extA)(void *, char *, LDAPControlA_ **, LDAPControlA_ **, ULONG *);
typedef ULONG (__cdecl *PFN_ldap_delete_ext_sA)(void *, char *, LDAPControlA_ **, LDAPControlA_ **);
typedef ULONG (__cdecl *PFN_ldap_delete_ext_sW)(void *, WCHAR *, LDAPControlW_ **, LDAPControlW_ **);
typedef ULONG (__cdecl *PFN_ldap_result)(void *, ULONG, ULONG, LDAP_TIMEVAL_ *, void **);
typedef ULONG (__cdecl *PFN_ldap_parse_resultA)(void *, void *, ULONG *, char **, char **, char ***, LDAPControlA_ ***, BOOLEAN);
typedef ULONG (__cdecl *PFN_ldap_msgfree)(void *);

typedef int (WINAPI *PFN_WSAStartup)(WORD, WSADATA *);
typedef int (WINAPI *PFN_WSACleanup)(void);
typedef SOCKET (WINAPI *PFN_socket)(int, int, int);
typedef int (WINAPI *PFN_bind)(SOCKET, const struct sockaddr *, int);
typedef int (WINAPI *PFN_getsockname)(SOCKET, struct sockaddr *, int *);
typedef int (WINAPI *PFN_listen)(SOCKET, int);
typedef SOCKET (WINAPI *PFN_accept)(SOCKET, struct sockaddr *, int *);
typedef int (WINAPI *PFN_recv)(SOCKET, char *, int, int);
typedef int (WINAPI *PFN_send)(SOCKET, const char *, int, int);
typedef int (WINAPI *PFN_closesocket)(SOCKET);

struct mock_ldap_ctx {
    SOCKET lsock;
    PFN_accept p_accept;
    PFN_recv p_recv;
    PFN_send p_send;
    PFN_closesocket p_closesocket;
};

static DWORD WINAPI mock_ldap_server(void *arg)
{
    struct mock_ldap_ctx *c = (struct mock_ldap_ctx *)arg;
    SOCKET s = c->p_accept(c->lsock, NULL, NULL);
    if (s == INVALID_SOCKET) return 0;
    char req[256];
    int got = c->p_recv(s, req, (int)sizeof(req), 0);
    if (got >= 5) {
        /* Read 1-byte message ID from request (SEQUENCE { len, INTEGER 1 msgId, ... }) */
        unsigned char mid = 1;
        if (req[0] == 0x30 && req[2] == 0x02 && req[3] == 0x01)
            mid = (unsigned char)req[4];
        /* Send 34000 tiny controls (7 B each -> 238000 B) so calloc(34001, sizeof(void*)) >= 136004 B
         * uses glibc mmap (> MALLOC_MMAP_THRESHOLD_=16384) and lands above 0x7FFEFFFF on non-LAA i386. */
        const size_t nctrl = 34000;
        const size_t ctrl_len = 7; /* 30 05 04 03 "1.2" */
        const size_t ctrls_body = nctrl * ctrl_len; /* 238000 = 0x03A1B0 */
        const size_t del_len = 9; /* 6B 07 0A 01 00 04 00 04 00 */
        const size_t msg_body = 3 + del_len + (5 + ctrls_body); /* 238017 = 0x03A1C1 */
        unsigned char *resp = (unsigned char *)malloc(5 + msg_body);
        if (resp) {
            size_t p = 0;
            resp[p++] = 0x30; resp[p++] = 0x83;
            resp[p++] = (unsigned char)(msg_body >> 16); resp[p++] = (unsigned char)(msg_body >> 8); resp[p++] = (unsigned char)msg_body;
            resp[p++] = 0x02; resp[p++] = 0x01; resp[p++] = mid;
            resp[p++] = 0x6B; resp[p++] = 0x07; resp[p++] = 0x0A; resp[p++] = 0x01; resp[p++] = 0x00;
            resp[p++] = 0x04; resp[p++] = 0x00; resp[p++] = 0x04; resp[p++] = 0x00;
            resp[p++] = 0xA0; resp[p++] = 0x83;
            resp[p++] = (unsigned char)(ctrls_body >> 16); resp[p++] = (unsigned char)(ctrls_body >> 8); resp[p++] = (unsigned char)ctrls_body;
            for (size_t i = 0; i < nctrl; i++) {
                resp[p++] = 0x30; resp[p++] = 0x05; resp[p++] = 0x04; resp[p++] = 0x03;
                resp[p++] = '1'; resp[p++] = '.'; resp[p++] = '2';
            }
            size_t sent = 0;
            while (sent < p) {
                int w = c->p_send(s, (const char *)(resp + sent), (int)(p - sent), 0);
                if (w <= 0) break;
                sent += (size_t)w;
            }
            free(resp);
        }
        /* Keep socket briefly until client reads */
        c->p_recv(s, req, (int)sizeof(req), 0);
    }
    c->p_closesocket(s);
    return 0;
}

static void punch_high_hole_i386(void)
{
#ifndef _WIN64
    typedef LONGLONG (WINAPI *PFN_RegionTest)(int, DWORD);
    PFN_RegionTest rt = (PFN_RegionTest)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (rt) {
        LONGLONG h = rt(47, 0);
        CHECK(h > (LONGLONG)0x7FFEFFFFu, "TitaniaRegionTest(47, 0) did not punch high hole (0x%llx)", (unsigned long long)h);
    }
#endif
}

static void test_sib_h15_3_wldap32_controls(void)
{
    HMODULE wldap = LoadLibraryA("wldap32.dll");
    CHECK(wldap != NULL, "LoadLibraryA(wldap32.dll) failed");
    if (!wldap) return;

    PFN_ldap_initA p_init = (PFN_ldap_initA)(void *)GetProcAddress(wldap, "ldap_initA");
    PFN_ldap_unbind p_unbind = (PFN_ldap_unbind)(void *)GetProcAddress(wldap, "ldap_unbind");
    PFN_ldap_create_page_controlA p_cpa = (PFN_ldap_create_page_controlA)(void *)GetProcAddress(wldap, "ldap_create_page_controlA");
    PFN_ldap_create_page_controlW p_cpw = (PFN_ldap_create_page_controlW)(void *)GetProcAddress(wldap, "ldap_create_page_controlW");
    PFN_ldap_control_freeA p_cfa = (PFN_ldap_control_freeA)(void *)GetProcAddress(wldap, "ldap_control_freeA");
    PFN_ldap_control_freeW p_cfw = (PFN_ldap_control_freeW)(void *)GetProcAddress(wldap, "ldap_control_freeW");
    PFN_ldap_controls_freeA p_csfa = (PFN_ldap_controls_freeA)(void *)GetProcAddress(wldap, "ldap_controls_freeA");
    PFN_ldap_delete_extA p_dela = (PFN_ldap_delete_extA)(void *)GetProcAddress(wldap, "ldap_delete_extA");
    PFN_ldap_delete_ext_sA p_delsa = (PFN_ldap_delete_ext_sA)(void *)GetProcAddress(wldap, "ldap_delete_ext_sA");
    PFN_ldap_delete_ext_sW p_delsw = (PFN_ldap_delete_ext_sW)(void *)GetProcAddress(wldap, "ldap_delete_ext_sW");
    PFN_ldap_result p_res = (PFN_ldap_result)(void *)GetProcAddress(wldap, "ldap_result");
    PFN_ldap_parse_resultA p_pr = (PFN_ldap_parse_resultA)(void *)GetProcAddress(wldap, "ldap_parse_resultA");
    PFN_ldap_msgfree p_mf = (PFN_ldap_msgfree)(void *)GetProcAddress(wldap, "ldap_msgfree");
    CHECK(p_init && p_unbind && p_cpa && p_cpw && p_cfa && p_cfw && p_csfa && p_dela && p_delsa && p_delsw && p_res && p_pr && p_mf,
          "wldap32 exports missing");
    if (!p_init || !p_delsa || !p_delsw) return;

    void *ld = p_init("127.0.0.1", 1);
    CHECK(ld != NULL, "ldap_initA failed");
    if (!ld) return;

    /* 1. Host-calloc LDAPControlA* from ldap_create_page_controlA */
    LDAPControlA_ *ca = NULL;
    ULONG rc = p_cpa(ld, 10, NULL, 0, &ca);
    CHECK(rc == 0 && ca != NULL, "ldap_create_page_controlA failed (%lu)", (unsigned long)rc);
    if (ca) {
        LDAPControlA_ *sa[2] = { ca, NULL };
        rc = p_delsa(ld, "cn=t", sa, NULL);
        CHECK(rc != 0x59u /* LDAP_PARAM_ERROR */,
              "extract_controls rejected host-calloc LDAPControlA* %p (rc=0x%lx)", (void *)ca, (unsigned long)rc);
        p_cfa(ca);
    }

    /* 2. Host-calloc LDAPControlW* from ldap_create_page_controlW */
    LDAPControlW_ *cw = NULL;
    rc = p_cpw(ld, 10, NULL, 0, &cw);
    CHECK(rc == 0 && cw != NULL, "ldap_create_page_controlW failed (%lu)", (unsigned long)rc);
    if (cw) {
        LDAPControlW_ *sw[2] = { cw, NULL };
        rc = p_delsw(ld, L"cn=t", sw, NULL);
        CHECK(rc != 0x59u /* LDAP_PARAM_ERROR */,
              "extract_controls rejected host-calloc LDAPControlW* %p (rc=0x%lx)", (void *)cw, (unsigned long)rc);
        p_cfw(cw);
    }

    /* 3. Invalid control pointer still fails with LDAP_PARAM_ERROR */
    LDAPControlA_ *bad[2] = { (LDAPControlA_ *)(uintptr_t)0x1, NULL };
    rc = p_delsa(ld, "cn=t", bad, NULL);
    CHECK(rc == 0x59u, "invalid LDAPControlA* expected LDAP_PARAM_ERROR, got 0x%lx", (unsigned long)rc);

    /* 4. Host-calloc LDAPControlA** array returned by ldap_parse_resultA (above 0x7FFEFFFF on non-LAA i386) */
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "LoadLibraryA(ws2_32.dll) failed");
    if (ws2) {
        PFN_WSAStartup p_ws = (PFN_WSAStartup)(void *)GetProcAddress(ws2, "WSAStartup");
        PFN_WSACleanup p_wc = (PFN_WSACleanup)(void *)GetProcAddress(ws2, "WSACleanup");
        PFN_socket p_sock = (PFN_socket)(void *)GetProcAddress(ws2, "socket");
        PFN_bind p_bind = (PFN_bind)(void *)GetProcAddress(ws2, "bind");
        PFN_getsockname p_gsn = (PFN_getsockname)(void *)GetProcAddress(ws2, "getsockname");
        PFN_listen p_lis = (PFN_listen)(void *)GetProcAddress(ws2, "listen");
        PFN_accept p_acc = (PFN_accept)(void *)GetProcAddress(ws2, "accept");
        PFN_recv p_rcv = (PFN_recv)(void *)GetProcAddress(ws2, "recv");
        PFN_send p_snd = (PFN_send)(void *)GetProcAddress(ws2, "send");
        PFN_closesocket p_cls = (PFN_closesocket)(void *)GetProcAddress(ws2, "closesocket");
        WSADATA wd;
        BOOL ws_ok = (p_ws && p_ws(MAKEWORD(2, 2), &wd) == 0);
        CHECK(ws_ok, "WSAStartup failed");
        if (ws_ok) {
            SOCKET ls = p_sock(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = 0;
            int slen = sizeof(sin);
            BOOL lis_ok = (ls != INVALID_SOCKET && p_bind(ls, (struct sockaddr *)&sin, slen) == 0 &&
                           p_gsn(ls, (struct sockaddr *)&sin, &slen) == 0 && p_lis(ls, 1) == 0);
            CHECK(lis_ok, "loopback mock LDAP socket setup failed");
            if (lis_ok) {
                USHORT port = (USHORT)(((sin.sin_port & 0xFF) << 8) | ((sin.sin_port >> 8) & 0xFF));
                struct mock_ldap_ctx ctx = { ls, p_acc, p_rcv, p_snd, p_cls };
                HANDLE th = CreateThread(NULL, 0, mock_ldap_server, &ctx, 0, NULL);
                void *ldm = p_init("127.0.0.1", port);
                CHECK(ldm != NULL, "mock ldap_initA failed");
                if (ldm) {
                    ULONG mid = 0;
                    rc = p_dela(ldm, "cn=t", NULL, NULL, &mid);
                    CHECK(rc == 0, "ldap_delete_extA failed (0x%lx)", (unsigned long)rc);
                    if (rc == 0) {
                        LDAP_TIMEVAL_ tv = { 2, 0 };
                        void *msg = NULL;
                        ULONG rtype = p_res(ldm, mid, 1, &tv, &msg);
                        CHECK(rtype == 0x6Bu && msg != NULL, "ldap_result failed (0x%lx)", (unsigned long)rtype);
                        if (msg) {
                            /* Punch high hole right before ldap_parse_resultA so calloc(n+1, ptr) lands > 0x7FFEFFFF */
                            punch_high_hole_i386();
                            ULONG rcode = 99;
                            LDAPControlA_ **sctrls = NULL;
                            rc = p_pr(ldm, msg, &rcode, NULL, NULL, NULL, &sctrls, FALSE);
                            CHECK(rc == 0 && rcode == 0 && sctrls != NULL && sctrls[0] != NULL,
                                  "ldap_parse_resultA failed (rc=0x%lx rcode=%lu sctrls=%p)",
                                  (unsigned long)rc, (unsigned long)rcode, (void *)sctrls);
                            if (sctrls) {
                                ULONG rc2 = p_delsa(ld, "cn=t", sctrls, NULL);
                                CHECK(rc2 != 0x59u /* LDAP_PARAM_ERROR */,
                                      "extract_controls rejected host-calloc LDAPControlA** %p (rc=0x%lx)", (void *)sctrls, (unsigned long)rc2);
                                p_csfa(sctrls);
                            }
                            p_mf(msg);
                        }
                    }
                    p_unbind(ldm);
                }
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                p_cls(ls);
            }
            if (p_wc) p_wc();
        }
    }

    p_unbind(ld);
}

/* ================================================================== SIB-H15-5 */
typedef struct RTL_TRACE_BLOCK_ {
    ULONG Magic;
    ULONG Count;
    ULONG Size;
    ULONG UserCount;
    ULONG UserSize;
    void *UserContext;
    struct RTL_TRACE_BLOCK_ *Next;
    void **Trace;
} RTL_TRACE_BLOCK_;

typedef void *(WINAPI *PFN_RtlTraceDatabaseCreate)(ULONG, SIZE_T, ULONG, ULONG, void *);
typedef BOOLEAN (WINAPI *PFN_RtlTraceDatabaseDestroy)(void *);
typedef BOOLEAN (WINAPI *PFN_RtlTraceDatabaseAdd)(void *, ULONG, void **, RTL_TRACE_BLOCK_ **);
typedef BOOLEAN (WINAPI *PFN_RtlTraceDatabaseFind)(void *, ULONG, void **, RTL_TRACE_BLOCK_ **);

static void test_sib_h15_5_tracedb_blocks(void)
{
    punch_high_hole_i386();
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    PFN_RtlTraceDatabaseCreate p_create = (PFN_RtlTraceDatabaseCreate)(void *)GetProcAddress(ntdll, "RtlTraceDatabaseCreate");
    PFN_RtlTraceDatabaseDestroy p_destroy = (PFN_RtlTraceDatabaseDestroy)(void *)GetProcAddress(ntdll, "RtlTraceDatabaseDestroy");
    PFN_RtlTraceDatabaseAdd p_add = (PFN_RtlTraceDatabaseAdd)(void *)GetProcAddress(ntdll, "RtlTraceDatabaseAdd");
    PFN_RtlTraceDatabaseFind p_find = (PFN_RtlTraceDatabaseFind)(void *)GetProcAddress(ntdll, "RtlTraceDatabaseFind");
    CHECK(p_create && p_destroy && p_add && p_find, "RtlTraceDatabase* exports missing");
    if (!p_create || !p_destroy || !p_add || !p_find) return;

    void *db = p_create(16, 0, 0, 0, NULL);
    CHECK(db != NULL, "RtlTraceDatabaseCreate failed");
    if (!db) return;

    /* Large trace (>= 128 KiB -> glibc mmap > 0x7FFEFFFF on non-LAA i386 if host calloc) + small trace */
    const ULONG big_n = 34000;
    void **big_frames = (void **)calloc(big_n, sizeof(void *));
    CHECK(big_frames != NULL, "calloc big_frames failed");
    if (big_frames) {
        for (ULONG i = 0; i < big_n; i++) big_frames[i] = (void *)(uintptr_t)(0x1000u + i);
        RTL_TRACE_BLOCK_ *blk = NULL;
        CHECK(p_add(db, big_n, big_frames, &blk) == TRUE && blk != NULL && blk->Trace != NULL,
              "initial RtlTraceDatabaseAdd(big) failed");
        if (blk && blk->Trace) {
#ifndef _WIN64
            CHECK((uintptr_t)blk->Trace <= 0x7FFEFFFFu,
                  "RTL_TRACE_BLOCK_->Trace %p exceeds non-LAA i386 user space", (void *)blk->Trace);
#endif
            RTL_TRACE_BLOCK_ *found = NULL;
            CHECK(p_find(db, blk->Size, blk->Trace, &found) == TRUE && found == blk,
                  "RtlTraceDatabaseFind rejected blk->Trace (%p)", (void *)blk->Trace);
            RTL_TRACE_BLOCK_ *found2 = NULL;
            CHECK(p_add(db, blk->Size, blk->Trace, &found2) == TRUE && found2 == blk && blk->Count == 2,
                  "RtlTraceDatabaseAdd rejected blk->Trace (%p)", (void *)blk->Trace);
        }
        free(big_frames);
    }

    void *frames[3] = { (void *)(uintptr_t)0x1111, (void *)(uintptr_t)0x2222, (void *)(uintptr_t)0x3333 };
    RTL_TRACE_BLOCK_ *blk = NULL;
    CHECK(p_add(db, 3, frames, &blk) == TRUE && blk != NULL && blk->Trace != NULL,
          "initial RtlTraceDatabaseAdd(small) failed");
    if (blk && blk->Trace) {
        RTL_TRACE_BLOCK_ *found = NULL;
        CHECK(p_find(db, blk->Size, blk->Trace, &found) == TRUE && found == blk,
              "RtlTraceDatabaseFind(small) rejected blk->Trace (%p)", (void *)blk->Trace);
    }

    RTL_TRACE_BLOCK_ *bogus = NULL;
    CHECK(p_find(db, 3, (void **)(uintptr_t)0x1, &bogus) == FALSE,
          "invalid trace pointer should return FALSE");

    CHECK(p_destroy(db) == TRUE, "RtlTraceDatabaseDestroy failed");
}

/* ================================================================== SIB-H15-12 */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *PFN_RoInitialize)(int);
typedef void (WINAPI *PFN_RoUninitialize)(void);
typedef HRESULT (WINAPI *PFN_RoActivateInstance)(HSTRING_, void **);
typedef HRESULT (WINAPI *PFN_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *PFN_WindowsDeleteString)(HSTRING_);
typedef const WCHAR *(WINAPI *PFN_WindowsGetStringRawBuffer)(HSTRING_, UINT32 *);

static const GUID kIID_IJsonValue  = { 0xa3219ecb, 0xf0b3, 0x4dcd, { 0xbe,0xee, 0x19,0xd4,0x8c,0xd3,0xed,0x1e } };
static const GUID kIID_IJsonObject = { 0x064e24dd, 0x29c2, 0x4f83, { 0x9a,0xc1, 0x9e,0xe1,0x15,0x78,0xbe,0xb3 } };

struct IJsonValueVtbl_;
typedef struct IJsonValue_ { const struct IJsonValueVtbl_ *lpVtbl; } IJsonValue_;
struct IJsonValueVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IJsonValue_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IJsonValue_ *);
    ULONG   (WINAPI *Release)(IJsonValue_ *);
    HRESULT (WINAPI *GetIids)(IJsonValue_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IJsonValue_ *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IJsonValue_ *, int *);
    HRESULT (WINAPI *get_ValueType)(IJsonValue_ *, int32_t *);
    HRESULT (WINAPI *Stringify)(IJsonValue_ *, HSTRING_ *);
    HRESULT (WINAPI *GetString)(IJsonValue_ *, HSTRING_ *);
    HRESULT (WINAPI *GetNumber)(IJsonValue_ *, double *);
    HRESULT (WINAPI *GetBoolean)(IJsonValue_ *, uint8_t *);
    HRESULT (WINAPI *GetArray)(IJsonValue_ *, void **);
    HRESULT (WINAPI *GetObject)(IJsonValue_ *, void **);
};

struct IJsonObjectVtbl_;
typedef struct IJsonObject_ { const struct IJsonObjectVtbl_ *lpVtbl; } IJsonObject_;
struct IJsonObjectVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IJsonObject_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IJsonObject_ *);
    ULONG   (WINAPI *Release)(IJsonObject_ *);
    HRESULT (WINAPI *GetIids)(IJsonObject_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IJsonObject_ *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IJsonObject_ *, int *);
    HRESULT (WINAPI *GetNamedValue)(IJsonObject_ *, HSTRING_, IJsonValue_ **);
    HRESULT (WINAPI *SetNamedValue)(IJsonObject_ *, HSTRING_, IJsonValue_ *);
};

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static volatile LONG g_json_throw = 0;
static PFN_WindowsCreateString g_pWinCreateStr = NULL;

static LONG CALLBACK sib_veh(EXCEPTION_POINTERS *e)
{
    if (!g_seh_armed || GetCurrentThreadId() != g_seh_tid ||
        e->ExceptionRecord->ExceptionCode != 0xE0001512u)
        return EXCEPTION_CONTINUE_SEARCH;
    g_seh_armed = 0;
    longjmp(g_seh_jb, 1);
}

static HRESULT WINAPI fake_jv_qi(IJsonValue_ *t, const GUID *riid, void **ppv) { (void)riid; *ppv = t; return S_OK; }
static ULONG WINAPI fake_jv_addref(IJsonValue_ *t) { (void)t; return 2; }
static ULONG WINAPI fake_jv_release(IJsonValue_ *t) { (void)t; return 1; }
static HRESULT WINAPI fake_jv_getiids(IJsonValue_ *t, ULONG *c, GUID **g) { (void)t; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI fake_jv_name(IJsonValue_ *t, HSTRING_ *n) { (void)t; *n = NULL; return S_OK; }
static HRESULT WINAPI fake_jv_trust(IJsonValue_ *t, int *l) { (void)t; *l = 0; return S_OK; }
static HRESULT WINAPI fake_jv_type(IJsonValue_ *t, int32_t *v) { (void)t; *v = 2; return S_OK; }
static HRESULT WINAPI fake_jv_stringify(IJsonValue_ *t, HSTRING_ *v)
{
    (void)t;
    if (g_json_throw) RaiseException(0xE0001512u, 0, 0, NULL);
    return g_pWinCreateStr(L"42", 2, v);
}
static HRESULT WINAPI fake_jv_notimpl(IJsonValue_ *t, void *p) { (void)t; (void)p; return E_NOTIMPL; }

static const struct IJsonValueVtbl_ g_fake_jv_vtbl = {
    fake_jv_qi, fake_jv_addref, fake_jv_release, fake_jv_getiids, fake_jv_name, fake_jv_trust,
    fake_jv_type, fake_jv_stringify,
    (HRESULT (WINAPI *)(IJsonValue_ *, HSTRING_ *))(void *)fake_jv_notimpl,
    (HRESULT (WINAPI *)(IJsonValue_ *, double *))(void *)fake_jv_notimpl,
    (HRESULT (WINAPI *)(IJsonValue_ *, uint8_t *))(void *)fake_jv_notimpl,
    (HRESULT (WINAPI *)(IJsonValue_ *, void **))(void *)fake_jv_notimpl,
    (HRESULT (WINAPI *)(IJsonValue_ *, void **))(void *)fake_jv_notimpl
};

static void test_sib_h15_12_winrt_json_depth(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibraryA(combase.dll) failed");
    if (!combase) return;

    PFN_RoInitialize p_init = (PFN_RoInitialize)(void *)GetProcAddress(combase, "RoInitialize");
    PFN_RoUninitialize p_uninit = (PFN_RoUninitialize)(void *)GetProcAddress(combase, "RoUninitialize");
    PFN_RoActivateInstance p_act = (PFN_RoActivateInstance)(void *)GetProcAddress(combase, "RoActivateInstance");
    PFN_WindowsCreateString p_wcs = (PFN_WindowsCreateString)(void *)GetProcAddress(combase, "WindowsCreateString");
    PFN_WindowsDeleteString p_wds = (PFN_WindowsDeleteString)(void *)GetProcAddress(combase, "WindowsDeleteString");
    PFN_WindowsGetStringRawBuffer p_wgb = (PFN_WindowsGetStringRawBuffer)(void *)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    CHECK(p_init && p_uninit && p_act && p_wcs && p_wds && p_wgb, "combase exports missing");
    if (!p_init || !p_act || !p_wcs || !p_wds || !p_wgb) return;
    g_pWinCreateStr = p_wcs;

    HRESULT hr = p_init(1 /* RO_INIT_MULTITHREADED */);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE, "RoInitialize failed (0x%08lx)", (unsigned long)hr);

    const WCHAR cls_w[] = L"Windows.Data.Json.JsonObject";
    HSTRING_ cls = NULL, key = NULL;
    CHECK(p_wcs(cls_w, (UINT32)wcslen(cls_w), &cls) == S_OK, "WindowsCreateString(cls) failed");
    CHECK(p_wcs(L"k", 1, &key) == S_OK, "WindowsCreateString(k) failed");

    void *inst = NULL;
    hr = p_act(cls, &inst);
    CHECK(hr == S_OK && inst != NULL, "RoActivateInstance(JsonObject) failed (0x%08lx)", (unsigned long)hr);
    if (inst) {
        IJsonObject_ *obj = NULL;
        IJsonValue_ *val = NULL;
        IJsonValue_ *base = (IJsonValue_ *)inst;
        hr = base->lpVtbl->QueryInterface(base, &kIID_IJsonObject, (void **)&obj);
        CHECK(hr == S_OK && obj != NULL, "QI IJsonObject failed (0x%08lx)", (unsigned long)hr);
        hr = base->lpVtbl->QueryInterface(base, &kIID_IJsonValue, (void **)&val);
        CHECK(hr == S_OK && val != NULL, "QI IJsonValue failed (0x%08lx)", (unsigned long)hr);
        base->lpVtbl->Release(base);

        if (obj && val) {
            IJsonValue_ fake = { &g_fake_jv_vtbl };
            hr = obj->lpVtbl->SetNamedValue(obj, key, &fake);
            CHECK(hr == S_OK, "SetNamedValue failed (0x%08lx)", (unsigned long)hr);

            void *veh = AddVectoredExceptionHandler(1, sib_veh);
            g_json_throw = 1;
            int caught = 0;
            for (int i = 0; i < 70; i++) {
                HSTRING_ out = NULL;
                g_seh_tid = GetCurrentThreadId();
                if (!setjmp(g_seh_jb)) {
                    g_seh_armed = 1;
                    (void)val->lpVtbl->Stringify(val, &out);
                    g_seh_armed = 0;
                } else {
                    caught++;
                }
                g_seh_armed = 0;
                if (out) p_wds(out);
            }
            RemoveVectoredExceptionHandler(veh);
            CHECK(caught == 70, "expected 70 caught SEH unwinds, got %d", caught);

            g_json_throw = 0;
            HSTRING_ out = NULL;
            hr = val->lpVtbl->Stringify(val, &out);
            CHECK(hr == S_OK && out != NULL,
                  "JsonObject::Stringify permanently broken after 70 SEH unwinds (hr=0x%08lx)", (unsigned long)hr);
            if (out) {
                UINT32 len = 0;
                const WCHAR *raw = p_wgb(out, &len);
                CHECK(raw && wcscmp(raw, L"{\"k\":42}") == 0, "unexpected JSON output");
                p_wds(out);
            }
        }
        if (val) val->lpVtbl->Release(val);
        if (obj) obj->lpVtbl->Release(obj);
    }

    if (key) p_wds(key);
    if (cls) p_wds(cls);
    p_uninit();
}

/* ================================================================== SIB-H15-13 */
static void wr16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static void test_sib_h15_13_winmm_swr_reinit(void)
{
    HMODULE winmm = LoadLibraryA("winmm.dll");
    CHECK(winmm != NULL, "LoadLibraryA(winmm.dll) failed");
    if (!winmm) return;
    typedef BOOL (WINAPI *PFN_PlaySoundA)(LPCSTR, HMODULE, DWORD);
    PFN_PlaySoundA p_ps = (PFN_PlaySoundA)(void *)GetProcAddress(winmm, "PlaySoundA");
    CHECK(p_ps != NULL, "PlaySoundA missing");
    if (!p_ps) return;

    /* Build RIFF WAVE (wFormatTag = 0x0055 MPEGLAYER3) with 8 stereo 44100 Hz 320 kbps frames (1044 B each, ~209 ms)
     * followed by 1 mono 8000 Hz 32 kbps MPEG-2.5 Layer III frame (288 B, 576 samples = ~72 ms).
     * avformat_find_stream_info probes the entire buffer and sets codecpar to the final 8000 Hz mono stream.
     * True resampled duration is ~281 ms; without SwrContext reinit, swr treats all 8*1152=9216 44100 Hz samples
     * as 8000 Hz (~1152 ms + 72 ms = ~1224 ms). */
    const DWORD f0_sz = 1044; /* MPEG-1 L3 320 kbps 44100 Hz stereo */
    const DWORD f1_sz = 288;  /* MPEG-2.5 L3 32 kbps 8000 Hz mono */
    const DWORD n_hi = 8;
    const DWORD data_sz = f0_sz * n_hi + f1_sz;
    const DWORD fmt_sz = 30;  /* WAVEFORMATEX (18) + MPEGLAYER3WAVEFORMAT extra (12) */
    const DWORD total_sz = 12 + (8 + fmt_sz) + (8 + data_sz);
    BYTE *wav = (BYTE *)calloc(1, total_sz);
    CHECK(wav != NULL, "calloc wav failed");
    if (!wav) return;

    memcpy(wav + 0, "RIFF", 4);
    wr32(wav + 4, total_sz - 8);
    memcpy(wav + 8, "WAVE", 4);
    memcpy(wav + 12, "fmt ", 4);
    wr32(wav + 16, fmt_sz);
    BYTE *fmt = wav + 20;
    wr16(fmt + 0, 0x0055);       /* WAVE_FORMAT_MPEGLAYER3 */
    wr16(fmt + 2, 2);            /* nChannels */
    wr32(fmt + 4, 44100);        /* nSamplesPerSec */
    wr32(fmt + 8, 40000);        /* nAvgBytesPerSec (320 kbps) */
    wr16(fmt + 12, 1);           /* nBlockAlign */
    wr16(fmt + 14, 0);           /* wBitsPerSample */
    wr16(fmt + 16, 12);          /* cbSize */
    wr16(fmt + 18, 1);           /* wID = MPEGLAYER3_ID_MPEG */
    wr32(fmt + 20, 2);           /* fdwFlags = MPEGLAYER3_FLAG_PADDING_OFF */
    wr16(fmt + 24, (WORD)f0_sz); /* nBlockSize */
    wr16(fmt + 26, 1);           /* nFramesPerBlock */
    wr16(fmt + 28, 0);           /* nCodecDelay */

    BYTE *dchunk = wav + 20 + fmt_sz;
    memcpy(dchunk + 0, "data", 4);
    wr32(dchunk + 4, data_sz);
    BYTE *mp3 = dchunk + 8;
    for (DWORD i = 0; i < n_hi; i++) {
        BYTE *f = mp3 + i * f0_sz;
        f[0] = 0xFF; f[1] = 0xFB; f[2] = 0xE0; f[3] = 0x04; /* 44100 Hz 320 kbps stereo */
    }
    BYTE *tail = mp3 + n_hi * f0_sz;
    tail[0] = 0xFF; tail[1] = 0xE3; tail[2] = 0x48; tail[3] = 0xC4; /* MPEG-2.5 L3 8000 Hz 32 kbps mono */

    ULONGLONG t0 = GetTickCount64();
    BOOL ok = p_ps((LPCSTR)wav, NULL, SND_MEMORY | SND_SYNC | SND_NODEFAULT);
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(ok == TRUE, "PlaySoundA failed on mid-stream 44100-stereo->8000-mono MP3 WAV");
    CHECK(dt >= 150 && dt <= 650, "mid-stream rate/channel switch not resampled (elapsed %llums, expected 150..650ms)", (unsigned long long)dt);
    free(wav);
}

/* ================================================================== SIB-H15-16 */
typedef struct {
    ULONG  Version;
    USHORT cbHeaderLength;
    ULONG  cbStructureLength;
    ULONG  UserOffset;
    USHORT UserLength;
    ULONG  DomainOffset;
    USHORT DomainLength;
    ULONG  PackedCredentialsOffset;
    USHORT PackedCredentialsLength;
    ULONG  Flags;
    ULONG  PackageListOffset;
    USHORT PackageListLength;
} SSPI_AUTH_ID_EX2_;

typedef LONG (WINAPI *PFN_SspiCopyAuthIdentity)(void *, void **);
typedef void (WINAPI *PFN_SspiFreeAuthIdentity)(void *);

static volatile LONG g_toctou_stop = 0;
static SSPI_AUTH_ID_EX2_ *g_toctou_ex2 = NULL;

static DWORD WINAPI sspi_toctou_racer(void *arg)
{
    (void)arg;
    volatile ULONG *uo = &g_toctou_ex2->UserOffset;
    while (!InterlockedCompareExchange(&g_toctou_stop, 0, 0)) {
        InterlockedExchange((volatile LONG *)uo, (LONG)sizeof(SSPI_AUTH_ID_EX2_));
        InterlockedExchange((volatile LONG *)uo, (LONG)0xDEADBEEFu);
    }
    return 0;
}

static void test_sib_h15_16_sspi_copy_toctou(void)
{
    HMODULE sspi = LoadLibraryA("sspicli.dll");
    CHECK(sspi != NULL, "LoadLibraryA(sspicli.dll) failed");
    if (!sspi) return;
    PFN_SspiCopyAuthIdentity p_copy = (PFN_SspiCopyAuthIdentity)(void *)GetProcAddress(sspi, "SspiCopyAuthIdentity");
    PFN_SspiFreeAuthIdentity p_free = (PFN_SspiFreeAuthIdentity)(void *)GetProcAddress(sspi, "SspiFreeAuthIdentity");
    CHECK(p_copy && p_free, "SspiCopyAuthIdentity/Free missing");
    if (!p_copy || !p_free) return;

    BYTE buf[128];
    memset(buf, 0, sizeof(buf));
    SSPI_AUTH_ID_EX2_ *ex2 = (SSPI_AUTH_ID_EX2_ *)buf;
    ex2->Version = 0x201;
    ex2->cbHeaderLength = (USHORT)sizeof(SSPI_AUTH_ID_EX2_);
    ex2->cbStructureLength = sizeof(buf);
    ex2->UserOffset = (ULONG)sizeof(SSPI_AUTH_ID_EX2_);
    ex2->UserLength = 8;
    ex2->Flags = 2; /* SEC_WINNT_AUTH_IDENTITY_UNICODE */
    memcpy(buf + sizeof(SSPI_AUTH_ID_EX2_), L"user", 8);

    g_toctou_ex2 = ex2;
    g_toctou_stop = 0;
    HANDLE th = CreateThread(NULL, 0, sspi_toctou_racer, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");

    int ok_cnt = 0, corrupt_cnt = 0;
    ULONGLONG deadline = GetTickCount64() + 250;
    for (int i = 0; i < 20000 && GetTickCount64() < deadline; i++) {
        void *cp = NULL;
        LONG st = p_copy(ex2, &cp);
        if (st == 0 && cp != NULL) {
            SSPI_AUTH_ID_EX2_ *c2 = (SSPI_AUTH_ID_EX2_ *)cp;
            ok_cnt++;
            if (c2->Version != 0x201 || c2->cbHeaderLength != sizeof(SSPI_AUTH_ID_EX2_) ||
                c2->cbStructureLength != sizeof(buf) || c2->UserOffset != sizeof(SSPI_AUTH_ID_EX2_)) {
                corrupt_cnt++;
            }
            p_free(cp);
            if (corrupt_cnt > 0) break;
        }
    }

    InterlockedExchange(&g_toctou_stop, 1);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }

    /* Verify single-threaded valid copy also works after race */
    ex2->UserOffset = (ULONG)sizeof(SSPI_AUTH_ID_EX2_);
    void *cp = NULL;
    LONG st = p_copy(ex2, &cp);
    CHECK(st == 0 && cp != NULL, "single-threaded SspiCopyAuthIdentity failed (0x%08lx)", (unsigned long)st);
    if (cp) {
        SSPI_AUTH_ID_EX2_ *c2 = (SSPI_AUTH_ID_EX2_ *)cp;
        CHECK(c2->UserOffset == sizeof(SSPI_AUTH_ID_EX2_), "single-threaded UserOffset mismatch");
        p_free(cp);
    }
    CHECK(corrupt_cnt == 0, "SspiCopyAuthIdentity TOCTOU produced %d corrupt copies (ok=%d)", corrupt_cnt, ok_cnt);
}

int main(void)
{
    test_sib_h15_2_ntquerydir_ads();
    test_sib_h15_3_wldap32_controls();
    test_sib_h15_5_tracedb_blocks();
    test_sib_h15_12_winrt_json_depth();
    test_sib_h15_13_winmm_swr_reinit();
    test_sib_h15_16_sspi_copy_toctou();

    if (g_fails) {
        printf("TEST_SIB_H15_A_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_H15_A_1440 OK\n");
    return 0;
}

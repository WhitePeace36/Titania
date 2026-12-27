/*
 * sweep122_oracle.c - Sweep 122 Windows 11 26100 Leniency & Real-OSS Oracle (122 probes)
 *
 *   S122-CSN-01..11: Fixed & re-probed Sweep 121 dropped rows (pipes, crypto, SIDs, IOCP, WSAIoctl).
 *   S122-CSN-12..62: VM/Sections/Heaps, Jobs/Proc/Fibers/TP/Sync, BCrypt/NCrypt/Certs/Security,
 *                    NLS/Time/Format, WinHTTP/WinINet/Winsock/IPHelper.
 *   S122-GMU-01..60: User32 Menus/Accel/Icons/Carets/Regions/Hooks/Atoms/Coord, ComCtl32/RichEdit,
 *                    GDI+/WIC/DWrite/D2D1, MSI/SetupAPI, OLE Storage/PropSet/MSXML6/XmlLite/OleAut32.
 *
 * Strict C11 compatibility for BOTH MSVC VS 2026 (cl /std:c11) and MinGW GCC (-std=c11 -Wall -Wextra -Werror).
 */
#include "q1440.h"
#include <ws2tcpip.h>
#include <objbase.h>
#include <propidl.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <sddl.h>
#include <commctrl.h>
#include <richedit.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "uuid.lib")
#endif

/* ==== Common Helpers ==== */
#define S122_SENTINEL 0x12345678u

static const char *fmt_err(DWORD e, char buf[16])
{
    if (e == S122_SENTINEL || e == SEED) return "kept";
    snprintf(buf, 16, "%lu", (unsigned long)e);
    return buf;
}

static void **vtbl_of(void *obj) { return *(void ***)obj; }

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return obj ? ((fn_t)vtbl_of(obj)[2])(obj) : 0;
}

static void pipe_name(WCHAR out[128], const WCHAR *tag)
{
    _snwprintf(out, 128, L"\\\\.\\pipe\\TitaniaS122_%lu_%ls",
               (unsigned long)GetCurrentProcessId(), tag);
    out[127] = 0;
}

static int write_all_file(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nw = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = len ? WriteFile(h, data, len, &nw, NULL) : TRUE;
    CloseHandle(h);
    return ok && nw == len;
}

static void w_to_ascii(const WCHAR *ws, char *dst, int cap)
{
    int i = 0;
    if (!ws) { dst[0] = 0; return; }
    while (ws[i] && i < cap - 1) {
        WCHAR c = ws[i];
        dst[i] = (c >= 0x20 && c < 0x7F && c != '\t' && c != '\r' && c != '\n') ? (char)c : '?';
        i++;
    }
    dst[i] = 0;
}

static void make_tcp_pair(SOCKET *out_c, SOCKET *out_a, SOCKET *out_l, USHORT *out_port)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET c = INVALID_SOCKET, a = INVALID_SOCKET;
    struct sockaddr_in sa;
    int slen = (int)sizeof sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (l != INVALID_SOCKET && bind(l, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(l, 2) == 0) {
        getsockname(l, (struct sockaddr *)&sa, &slen);
        if (out_port) *out_port = ntohs(sa.sin_port);
        c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (c != INVALID_SOCKET && connect(c, (struct sockaddr *)&sa, sizeof sa) == 0) {
            a = accept(l, NULL, NULL);
        }
    }
    if (out_c) *out_c = c; else if (c != INVALID_SOCKET) closesocket(c);
    if (out_a) *out_a = a; else if (a != INVALID_SOCKET) closesocket(a);
    if (out_l) *out_l = l; else if (l != INVALID_SOCKET) closesocket(l);
}

static void get_cmd_exe(WCHAR out[MAX_PATH])
{
    WCHAR sys[MAX_PATH];
    UINT n = GetSystemDirectoryW(sys, MAX_PATH - 16);
    if (n == 0 || n >= MAX_PATH - 16) wcscpy(sys, L"C:\\Windows\\System32");
    _snwprintf(out, MAX_PATH, L"%ls\\cmd.exe", sys);
    out[MAX_PATH - 1] = 0;
}

/* ============================================================================
 * Group 1: csn_reprobe (S122-CSN-01 .. S122-CSN-11)
 * ============================================================================ */
static void grp_csn_reprobe(int arg)
{
    (void)arg;

    if (CASE("S122-CSN-01.pipe_zero_buf_peek")) {
        WCHAR nm0[128], nm1[128];
        HANDLE h0, hs0, hc0 = INVALID_HANDLE_VALUE, hs, hc = INVALID_HANDLE_VALUE, ar = NULL, aw = NULL;
        DWORD e0 = 0, e0_brk = 0, e4 = 0, ewn = 0, av = 0, nw = 0, nr = 0;
        BOOL pk0 = 0, pk0_brk = 0, pk1 = 0, pk2 = 0, pk3 = 0, pk4 = 0, pka = 0, wn = 0;
        char buf[8];
        pipe_name(nm0, L"p01_0");
        pipe_name(nm1, L"p01_1");
        SetLastError(0);
        h0 = CreateNamedPipeW(nm0, PIPE_ACCESS_DUPLEX, 0, 0, 0, 0, 0, NULL);
        e0 = GetLastError();
        if (h0 != INVALID_HANDLE_VALUE) CloseHandle(h0);

        hs0 = CreateNamedPipeW(nm0, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 0, 0, 0, NULL);
        if (hs0 != INVALID_HANDLE_VALUE) {
            hc0 = CreateFileW(nm0, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc0 != INVALID_HANDLE_VALUE) {
                pk0 = PeekNamedPipe(hs0, NULL, 0, NULL, NULL, NULL);
                CloseHandle(hc0);
                SetLastError(0);
                pk0_brk = PeekNamedPipe(hs0, NULL, 0, NULL, NULL, NULL);
                e0_brk = GetLastError();
            }
            CloseHandle(hs0);
        }

        hs = CreateNamedPipeW(nm1, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 64, 64, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE) {
            hc = CreateFileW(nm1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                pk1 = PeekNamedPipe(hs, NULL, 0, NULL, NULL, NULL);
                WriteFile(hc, "HI", 2, &nw, NULL);
                pk2 = PeekNamedPipe(hs, NULL, 0, NULL, NULL, NULL);
                pk3 = PeekNamedPipe(hs, NULL, 0, NULL, &av, NULL);
                CloseHandle(hc);
                ReadFile(hs, buf, 2, &nr, NULL);
                SetLastError(0);
                pk4 = PeekNamedPipe(hs, NULL, 0, NULL, NULL, NULL);
                e4 = GetLastError();
            }
            CloseHandle(hs);
        }

        if (CreatePipe(&ar, &aw, NULL, 0)) {
            pka = PeekNamedPipe(ar, NULL, 0, NULL, NULL, NULL);
            CloseHandle(ar); CloseHandle(aw);
        }
        SetLastError(0);
        wn = WaitNamedPipeW(L"\\\\.\\pipe\\S122_NO_SUCH_PIPE_XYZ", 10);
        ewn = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("m0=%d/%lu z0=%d/%d/%d/%lu pk=%d/%d/%d/%lu brk=%d/%lu anon=%d wait_miss=%d/%lu",
            h0 == INVALID_HANDLE_VALUE, (unsigned long)e0,
            hs0 != INVALID_HANDLE_VALUE, pk0 != 0, pk0_brk != 0, (unsigned long)e0_brk,
            pk1 != 0, pk2 != 0, pk3 != 0, (unsigned long)av,
            pk4 != 0, (unsigned long)e4, pka != 0, wn != 0, (unsigned long)ewn);
    }

    if (CASE("S122-CSN-02.cryptgenrandom_bcrypthashdata")) {
        typedef LONG (WINAPI *p_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef LONG (WINAPI *p_close)(void *, ULONG);
        typedef LONG (WINAPI *p_create)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *p_data)(void *, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *p_fin)(void *, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *p_dest)(void *);
        HCRYPTPROV hp = 0;
        BOOL c1 = 0, c2 = 0;
        DWORD ec1 = 0, ec2 = 0;
        char b1[16];
        HMODULE bm = LoadLibraryW(L"bcrypt.dll");
        LONG st1 = -1, st2 = -1, st3 = -1;
        int sha_ok = 0;
        if (CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            SetLastError(S122_SENTINEL);
            c1 = CryptGenRandom(hp, 0, NULL);
            ec1 = GetLastError();
            SetLastError(0);
            c2 = CryptGenRandom(hp, 0, (BYTE *)(ULONG_PTR)0x1234);
            ec2 = GetLastError();
            CryptReleaseContext(hp, 0);
        }
        if (bm) {
            p_open fn_o = (p_open)GET(bm, "BCryptOpenAlgorithmProvider");
            p_close fn_c = (p_close)GET(bm, "BCryptCloseAlgorithmProvider");
            p_create fn_cr = (p_create)GET(bm, "BCryptCreateHash");
            p_data fn_d = (p_data)GET(bm, "BCryptHashData");
            p_fin fn_f = (p_fin)GET(bm, "BCryptFinishHash");
            p_dest fn_de = (p_dest)GET(bm, "BCryptDestroyHash");
            void *ha = NULL, *hh = NULL;
            BYTE tmp[4] = { 0 }, dig[32] = { 0 };
            if (fn_o && fn_c && fn_cr && fn_d && fn_f && fn_de &&
                fn_o(&ha, L"SHA256", NULL, 0) == 0 &&
                fn_cr(ha, &hh, NULL, 0, NULL, 0, 0) == 0) {
                st1 = fn_d(hh, NULL, 0, 0);
                st2 = fn_d(hh, (PUCHAR)(ULONG_PTR)0x1234, 0, 0);
                st3 = fn_d(hh, tmp, 0, 1);
                if (fn_f(hh, dig, 32, 0) == 0)
                    sha_ok = (dig[0] == 0xe3 && dig[1] == 0xb0 && dig[2] == 0xc4 && dig[3] == 0x42);
                fn_de(hh);
            }
            if (ha && fn_c) fn_c(ha, 0);
            FreeLibrary(bm);
        }
        g_ret = 1; g_err = 0;
        ROW("cgr0=%d/%s cgr_bad=%d/%lu bhd0=%08lX bhd_bad=%08lX bhd_fl=%08lX sha=%d",
            c1 != 0, fmt_err(ec1, b1), c2 != 0, (unsigned long)ec2,
            (unsigned long)st1, (unsigned long)st2, (unsigned long)st3, sha_ok);
    }

    if (CASE("S122-CSN-03.cryptstringtobinary_leniency")) {
        BYTE out[64];
        DWORD cb1 = 64, cb2 = 64, cb3 = 64, cb4 = 64, cb5 = 64, skip4 = 0, fl4 = 0;
        BOOL ok1, ok2, ok3, ok4, ok5;
        int h1 = 0, h2 = 0, hex_ok = 0;
        memset(out, 0, sizeof out);
        ok1 = CryptStringToBinaryA(" SGVs \t\r\n bG8= ", 0, CRYPT_STRING_BASE64, out, &cb1, NULL, NULL);
        h1 = (ok1 && cb1 == 5 && memcmp(out, "Hello", 5) == 0);
        memset(out, 0, sizeof out);
        ok2 = CryptStringToBinaryA("SGVsbG8", 0, CRYPT_STRING_BASE64, out, &cb2, NULL, NULL);
        h2 = (ok2 && cb2 == 5 && memcmp(out, "Hello", 5) == 0);
        memset(out, 0, sizeof out);
        ok3 = CryptStringToBinaryA("SGVsbG8=!!!", 0, CRYPT_STRING_BASE64, out, &cb3, NULL, NULL);
        memset(out, 0, sizeof out);
        ok4 = CryptStringToBinaryA("JUNK-----BEGIN CERT-----\r\nSGVsbG8=\r\n-----END CERT-----", 0,
                                   CRYPT_STRING_BASE64_ANY, out, &cb4, &skip4, &fl4);
        memset(out, 0, sizeof out);
        ok5 = CryptStringToBinaryA("de-ad, be ef", 0, CRYPT_STRING_HEX, out, &cb5, NULL, NULL);
        hex_ok = (ok5 && cb5 == 4 && out[0] == 0xde && out[1] == 0xad && out[2] == 0xbe && out[3] == 0xef);
        g_ret = 1; g_err = 0;
        ROW("ws=%d/%lu/%d unpad=%d/%lu/%d junk=%d/%lu pem=%d/%lu/%lu/%lu hex=%d/%lu/%d",
            ok1 != 0, (unsigned long)cb1, h1, ok2 != 0, (unsigned long)cb2, h2,
            ok3 != 0, (unsigned long)cb3, ok4 != 0, (unsigned long)skip4, (unsigned long)fl4, (unsigned long)cb4,
            ok5 != 0, (unsigned long)cb5, hex_ok);
    }

    if (CASE("S122-CSN-04.sid_null_and_malformed_seh")) {
        PSID valid = NULL;
        volatile BOOL v1 = 0, eq1 = 0, eq2 = 0, v2 = 0, v3 = 0;
        volatile DWORD e1 = 0, e2 = 0, e3 = 0, e4 = 0, e5 = 0;
        DWORD exc1 = 0, exc2 = 0, exc3 = 0;
        BYTE bad[8 + 4 * 16] = { 1, 16, 0, 0, 0, 0, 0, 5 };
        BYTE rev2[12] = { 2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
        char b1[16], b2[16], b3[16], b4[16], b5[16];
        ConvertStringSidToSidW(L"S-1-5-18", &valid);

        g_exc = 0;
        TRY SetLastError(S122_SENTINEL); v1 = IsValidSid(NULL); e1 = GetLastError(); CATCH
        exc1 = g_exc;

        g_exc = 0;
        TRY SetLastError(S122_SENTINEL); eq1 = EqualSid(NULL, valid); e2 = GetLastError(); CATCH
        exc2 = g_exc;

        g_exc = 0;
        TRY SetLastError(S122_SENTINEL); eq2 = EqualSid(NULL, NULL); e3 = GetLastError(); CATCH
        exc3 = g_exc;

        SetLastError(S122_SENTINEL); v2 = IsValidSid((PSID)bad); e4 = GetLastError();
        SetLastError(S122_SENTINEL); v3 = IsValidSid((PSID)rev2); e5 = GetLastError();
        if (valid) LocalFree(valid);
        g_exc = 0; g_ret = 1; g_err = 0;
        ROW("inv_null=%d/%s/%08lX eq_nv=%d/%s/%08lX eq_nn=%d/%s/%08lX cnt16=%d/%s rev2=%d/%s",
            v1 != 0, fmt_err(e1, b1), (unsigned long)exc1,
            eq1 != 0, fmt_err(e2, b2), (unsigned long)exc2,
            eq2 != 0, fmt_err(e3, b3), (unsigned long)exc3,
            v2 != 0, fmt_err(e4, b4), v3 != 0, fmt_err(e5, b5));
    }

    if (CASE("S122-CSN-05.convertstringsid_leniency")) {
        PSID sys = NULL, ba = NULL, s1 = NULL, s2 = NULL, s3 = NULL, s4 = NULL, s5 = NULL, s6 = NULL, s7 = NULL;
        BOOL ok1, ok2, ok3, ok4, ok5, ok6, ok7;
        int m1 = 0, m2 = 0, m4 = 0, m5 = 0, iv6 = -1;
        DWORD e7 = 0;
        ConvertStringSidToSidW(L"S-1-5-18", &sys);
        ConvertStringSidToSidW(L"S-1-5-32-544", &ba);
        ok1 = ConvertStringSidToSidW(L"s-1-5-18", &s1);
        if (ok1 && s1 && sys) m1 = EqualSid(s1, sys) != 0;
        ok2 = ConvertStringSidToSidW(L"ba", &s2);
        if (ok2 && s2 && ba) m2 = EqualSid(s2, ba) != 0;
        ok3 = ConvertStringSidToSidW(L"wd", &s3);
        ok4 = ConvertStringSidToSidW(L"S-1-0x5-0x12", &s4);
        if (ok4 && s4 && sys) m4 = EqualSid(s4, sys) != 0;
        ok5 = ConvertStringSidToSidW(L"S-1-5-0018", &s5);
        if (ok5 && s5 && sys) m5 = EqualSid(s5, sys) != 0;
        ok6 = ConvertStringSidToSidW(L"S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", &s6);
        if (ok6 && s6) iv6 = IsValidSid(s6) != 0;
        SetLastError(0);
        ok7 = ConvertStringSidToSidW(L"S-1-5-18 ", &s7);
        e7 = GetLastError();
        if (sys) LocalFree(sys);
        if (ba) LocalFree(ba);
        if (s1) LocalFree(s1);
        if (s2) LocalFree(s2);
        if (s3) LocalFree(s3);
        if (s4) LocalFree(s4);
        if (s5) LocalFree(s5);
        if (s6) LocalFree(s6);
        if (s7) LocalFree(s7);
        g_ret = 1; g_err = 0;
        ROW("lc=%d/%d ba=%d/%d wd=%d hex=%d/%d lz=%d/%d sub16=%d/%d trsp=%d/%lu",
            ok1 != 0, m1, ok2 != 0, m2, ok3 != 0, ok4 != 0, m4, ok5 != 0, m5,
            ok6 != 0, iv6, ok7 != 0, (unsigned long)e7);
    }

    if (CASE("S122-CSN-06.sfcnm_iocp_skip_nonblocking")) {
        typedef BOOL (WINAPI *p_sfcnm)(HANDLE, UCHAR);
        p_sfcnm fn = (p_sfcnm)GET(g_k32, "SetFileCompletionNotificationModes");
        WCHAR p1[MAX_PATH], p2[MAX_PATH], pnm[128];
        HANDLE fs, fo, hp, hc, cp, ev;
        BOOL r_sync = 0, r_bad = 0, r_ok = 0, r_z = 0, r_pipe = 0, r_sock = 0, rr = 0, gq = 0;
        DWORD e_sync = 0, e_bad = 0, e_ok = 0, got = 0, nw = 0, b = 0;
        ULONG_PTR key = 0;
        OVERLAPPED ov, *pov = NULL;
        char buf[8], eb[16];
        WSADATA wd;
        SOCKET sock = INVALID_SOCKET;
        path_in(p1, L"csn06_s.dat");
        path_in(p2, L"csn06_o.dat");
        pipe_name(pnm, L"p06");
        write_all_file(p1, "ABCD", 4);
        write_all_file(p2, "ABCD", 4);

        fs = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fn && fs != INVALID_HANDLE_VALUE) {
            SetLastError(0); r_sync = fn(fs, 1); e_sync = GetLastError();
        }
        if (fs != INVALID_HANDLE_VALUE) CloseHandle(fs);

        fo = CreateFileW(p2, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (fn && fo != INVALID_HANDLE_VALUE) {
            SetLastError(0); r_bad = fn(fo, 4); e_bad = GetLastError();
            SetLastError(S122_SENTINEL); r_ok = fn(fo, 3); e_ok = GetLastError();
            r_z = fn(fo, 0);
        }
        if (fo != INVALID_HANDLE_VALUE) CloseHandle(fo);

        cp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        hp = CreateNamedPipeW(pnm, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE,
                              PIPE_UNLIMITED_INSTANCES, 64, 64, 0, NULL);
        if (hp != INVALID_HANDLE_VALUE && cp) {
            CreateIoCompletionPort(hp, cp, 0x55, 0);
            if (fn) r_pipe = fn(hp, 3);
            hc = CreateFileW(pnm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                WriteFile(hc, "ABCD", 4, &nw, NULL);
                memset(&ov, 0, sizeof ov);
                ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                ov.hEvent = ev;
                rr = ReadFile(hp, buf, 4, &got, &ov);
                if (!rr && GetLastError() == ERROR_IO_PENDING) {
                    GetOverlappedResult(hp, &ov, &got, TRUE);
                }
                gq = GetQueuedCompletionStatus(cp, &b, &key, &pov, 10);
                CloseHandle(ev);
                CloseHandle(hc);
            }
        }
        if (hp != INVALID_HANDLE_VALUE) CloseHandle(hp);
        if (cp) CloseHandle(cp);

        if (WSAStartup(0x0202, &wd) == 0) {
            sock = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
            if (sock != INVALID_SOCKET && fn) r_sock = fn((HANDLE)sock, 3);
            if (sock != INVALID_SOCKET) closesocket(sock);
            WSACleanup();
        }
        DeleteFileW(p1); DeleteFileW(p2);
        g_ret = 1; g_err = 0;
        ROW("sync=%d/%lu bad=%d/%lu ok=%d/%s z=%d rd=%d/%lu iocp_skipped=%d sock=%d pipe=%d",
            r_sync != 0, (unsigned long)e_sync, r_bad != 0, (unsigned long)e_bad,
            r_ok != 0, fmt_err(e_ok, eb), r_z != 0, rr != 0, (unsigned long)got,
            gq == 0, r_sock != 0, r_pipe != 0);
    }

    if (CASE("S122-CSN-07.cancelioex_vs_cancelio")) {
        typedef BOOL (WINAPI *p_ciex)(HANDLE, LPOVERLAPPED);
        p_ciex fn = (p_ciex)GET(g_k32, "CancelIoEx");
        WCHAR pnm[128];
        HANDLE hp, ev;
        OVERLAPPED fake, ov;
        BOOL r_ci = 0, r_ex0 = 0, r_exf = 0, r_ex1 = 0, gor_ok = 0, r_ex2 = 0;
        DWORD e_ex0 = 0, e_exf = 0, gor_err = 0, e_ex2 = 0, b = 0;
        pipe_name(pnm, L"p07");
        hp = CreateNamedPipeW(pnm, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE,
                              PIPE_UNLIMITED_INSTANCES, 64, 64, 0, NULL);
        if (hp != INVALID_HANDLE_VALUE) {
            r_ci = CancelIo(hp);
            if (fn) {
                SetLastError(0); r_ex0 = fn(hp, NULL); e_ex0 = GetLastError();
                memset(&fake, 0, sizeof fake);
                SetLastError(0); r_exf = fn(hp, &fake); e_exf = GetLastError();

                memset(&ov, 0, sizeof ov);
                ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                ov.hEvent = ev;
                ConnectNamedPipe(hp, &ov);
                r_ex1 = fn(hp, &ov);
                SetLastError(0);
                gor_ok = GetOverlappedResult(hp, &ov, &b, TRUE);
                gor_err = GetLastError();
                SetLastError(0);
                r_ex2 = fn(hp, &ov);
                e_ex2 = GetLastError();
                CloseHandle(ev);
            }
            CloseHandle(hp);
        }
        g_ret = 1; g_err = 0;
        ROW("ci_idle=%d ex_idle=%d/%lu ex_fake=%d/%lu cancel=%d/%d/%lu after=%d/%lu",
            r_ci != 0, r_ex0 != 0, (unsigned long)e_ex0, r_exf != 0, (unsigned long)e_exf,
            r_ex1 != 0, gor_ok != 0, (unsigned long)gor_err, r_ex2 != 0, (unsigned long)e_ex2);
    }

    if (CASE("S122-CSN-08.iocp_rebind_replace_completion")) {
        typedef NTS (WINAPI *p_nsif)(HANDLE, Iosb *, void *, ULONG, ULONG);
        p_nsif fn_nsif = (p_nsif)GET(g_nt, "NtSetInformationFile");
        WCHAR pf[MAX_PATH];
        HANDLE cp1, cp_bad, cp2, f;
        DWORD e_cr = 0, e_bad = 0, e_b2 = 0, nb = 0;
        int ok_b1 = 0, ok_b2 = 0, ok_b3 = 0, k_ok = 0;
        NTS st_det = -1;
        char eb[16];
        path_in(pf, L"csn08.dat");
        SetLastError(S122_SENTINEL);
        cp1 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        e_cr = GetLastError();
        SetLastError(0);
        cp_bad = CreateIoCompletionPort(INVALID_HANDLE_VALUE, cp1, 0, 0);
        e_bad = GetLastError();

        f = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
        if (f != INVALID_HANDLE_VALUE && cp1) {
            ok_b1 = (CreateIoCompletionPort(f, cp1, 0x11, 0) == cp1);
            SetLastError(0);
            ok_b2 = (CreateIoCompletionPort(f, cp1, 0x22, 0) != NULL);
            e_b2 = GetLastError();
            if (fn_nsif) {
                struct { HANDLE port; void *key; } rci = { NULL, NULL };
                Iosb iosb = { { 0 }, 0 };
                st_det = fn_nsif(f, &iosb, &rci, (ULONG)sizeof rci, 61 /* FileReplaceCompletionInformation */);
            }
            cp2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
            if (cp2) {
                ok_b3 = (CreateIoCompletionPort(f, cp2, 0x33, 0) == cp2);
                if (ok_b3) {
                    OVERLAPPED ov;
                    OVERLAPPED *pov = NULL;
                    ULONG_PTR k = 0;
                    memset(&ov, 0, sizeof ov);
                    WriteFile(f, "X", 1, &nb, &ov);
                    if (GetQueuedCompletionStatus(cp2, &nb, &k, &pov, 1000))
                        k_ok = (k == 0x33);
                }
                CloseHandle(cp2);
            }
            CloseHandle(f);
        }
        if (cp1) CloseHandle(cp1);
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("cr=%d/%s bad=%d/%lu b1=%d b2=%d/%lu det=%08lX rebind=%d/%d",
            cp1 != NULL, fmt_err(e_cr, eb), cp_bad == NULL, (unsigned long)e_bad,
            ok_b1, ok_b2, (unsigned long)e_b2, (unsigned long)st_det, ok_b3, k_ok);
    }

    if (CASE("S122-CSN-09.wsaioctl_base_bsp_loopback_fast_path")) {
        WSADATA wd;
        SOCKET st, su, out = INVALID_SOCKET;
        DWORD cb = 0;
        int rb = -1, eq_b = 0, r1 = -1, r2 = -1, r3 = -1, rsm = -1, esm = 0;
        int r_lfp_t = -1, e_lfp_t = 0, r_lfp_n = -1, e_lfp_n = 0, r_lfp_u = -1, e_lfp_u = 0;
        int opt = 1;
        char tiny[2] = { 0 };
        WSAStartup(0x0202, &wd);
        st = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        su = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (st != INVALID_SOCKET) {
            rb = WSAIoctl(st, 0x48000022u, NULL, 0, &out, sizeof out, &cb, NULL, NULL);
            eq_b = (rb == 0 && out == st);
            r1 = WSAIoctl(st, 0x4800001Bu, NULL, 0, &out, sizeof out, &cb, NULL, NULL);
            r2 = WSAIoctl(st, 0x4800001Cu, NULL, 0, &out, sizeof out, &cb, NULL, NULL);
            r3 = WSAIoctl(st, 0x4800001Du, NULL, 0, &out, sizeof out, &cb, NULL, NULL);
            WSASetLastError(0);
            rsm = WSAIoctl(st, 0x48000022u, NULL, 0, tiny, 2, &cb, NULL, NULL);
            esm = WSAGetLastError();
            WSASetLastError(0);
            r_lfp_t = WSAIoctl(st, 0x98000010u, &opt, sizeof opt, NULL, 0, &cb, NULL, NULL);
            e_lfp_t = WSAGetLastError();
            WSASetLastError(0);
            r_lfp_n = WSAIoctl(st, 0x98000010u, NULL, 0, NULL, 0, &cb, NULL, NULL);
            e_lfp_n = WSAGetLastError();
            closesocket(st);
        }
        if (su != INVALID_SOCKET) {
            WSASetLastError(0);
            r_lfp_u = WSAIoctl(su, 0x98000010u, &opt, sizeof opt, NULL, 0, &cb, NULL, NULL);
            e_lfp_u = WSAGetLastError();
            closesocket(su);
        }
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("base=%d/%d bsp=%d/%d/%d sm=%d/%d lfp_tcp=%d/%d lfp_null=%d/%d lfp_udp=%d/%d",
            rb, eq_b, r1, r2, r3, rsm, esm, r_lfp_t, e_lfp_t, r_lfp_n, e_lfp_n, r_lfp_u, e_lfp_u);
    }

    if (CASE("S122-CSN-10.wsaioctl_udp_connreset")) {
        WSADATA wd;
        SOCKET tmp, st, s1, s2;
        struct sockaddr_in dst, bind_sa, from;
        int slen = (int)sizeof dst, flen = (int)sizeof from;
        BYTE b0 = 0;
        DWORD cb = 0x77, tmo = 50;
        int r_tcp = -1, e_tcp = 0, r_off = -1, e_on = 0, e_off = 0;
        char buf[8];
        WSAStartup(0x0202, &wd);
        memset(&dst, 0, sizeof dst);
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        tmp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        bind(tmp, (struct sockaddr *)&dst, sizeof dst);
        getsockname(tmp, (struct sockaddr *)&dst, &slen);
        closesocket(tmp);

        st = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        WSASetLastError(0);
        r_tcp = WSAIoctl(st, 0x9800000Cu, &b0, 1, NULL, 0, &cb, NULL, NULL);
        e_tcp = WSAGetLastError();
        closesocket(st);

        memset(&bind_sa, 0, sizeof bind_sa);
        bind_sa.sin_family = AF_INET;
        bind_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        s1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        setsockopt(s1, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
        bind(s1, (struct sockaddr *)&bind_sa, sizeof bind_sa);
        sendto(s1, "x", 1, 0, (struct sockaddr *)&dst, sizeof dst);
        WSASetLastError(0);
        recvfrom(s1, buf, sizeof buf, 0, (struct sockaddr *)&from, &flen);
        e_on = WSAGetLastError();
        closesocket(s1);

        s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        setsockopt(s2, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
        bind(s2, (struct sockaddr *)&bind_sa, sizeof bind_sa);
        cb = 0x77;
        r_off = WSAIoctl(s2, 0x9800000Cu, &b0, 1, NULL, 0, &cb, NULL, NULL);
        sendto(s2, "x", 1, 0, (struct sockaddr *)&dst, sizeof dst);
        WSASetLastError(0);
        flen = (int)sizeof from;
        recvfrom(s2, buf, sizeof buf, 0, (struct sockaddr *)&from, &flen);
        e_off = WSAGetLastError();
        closesocket(s2);
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("tcp=%d/%d off1b=%d/%lu on_err=%d off_err=%d",
            r_tcp, e_tcp, r_off, (unsigned long)cb, e_on, e_off);
    }

    if (CASE("S122-CSN-11.pipe_connected_nowait_pids")) {
        typedef BOOL (WINAPI *p_pid)(HANDLE, PULONG);
        p_pid fn_cpid = (p_pid)GET(g_k32, "GetNamedPipeClientProcessId");
        p_pid fn_spid = (p_pid)GET(g_k32, "GetNamedPipeServerProcessId");
        WCHAR pnm[128], pf[MAX_PATH];
        HANDLE hs, hc, hf;
        BOOL rc = 0, r_nw = 0, r_file = 0;
        DWORD ec = 0, rd = 0, avail = 0, left = 0, nw = 0, nr = 0, e_empty = 0, e_file = 0;
        DWORD mode_nw = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
        DWORD mode_f = PIPE_NOWAIT;
        ULONG cpid = 0, spid = 0, me = GetCurrentProcessId();
        char buf[16];
        pipe_name(pnm, L"p11");
        path_in(pf, L"csn11.dat");
        hs = CreateNamedPipeW(pnm, PIPE_ACCESS_DUPLEX,
                              PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                              PIPE_UNLIMITED_INSTANCES, 64, 64, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE) {
            hc = CreateFileW(pnm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                SetLastError(0);
                rc = ConnectNamedPipe(hs, NULL);
                ec = GetLastError();
                WriteFile(hc, "HELLO", 5, &nw, NULL);
                PeekNamedPipe(hs, buf, 2, &rd, &avail, &left);
                if (fn_cpid) fn_cpid(hs, &cpid);
                if (fn_spid) fn_spid(hc, &spid);
                r_nw = SetNamedPipeHandleState(hs, &mode_nw, NULL, NULL);
                ReadFile(hs, buf, 5, &nr, NULL);
                SetLastError(0);
                ReadFile(hs, buf, 5, &nr, NULL);
                e_empty = GetLastError();
                CloseHandle(hc);
            }
            CloseHandle(hs);
        }
        hf = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            r_file = SetNamedPipeHandleState(hf, &mode_f, NULL, NULL);
            e_file = GetLastError();
            CloseHandle(hf);
        }
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("conn=%d/%lu peek=%lu/%lu/%lu pids=%d/%d nw=%d/%lu file=%d/%lu",
            rc != 0, (unsigned long)ec, (unsigned long)rd, (unsigned long)avail, (unsigned long)left,
            cpid == me, spid == me, r_nw != 0, (unsigned long)e_empty, r_file != 0, (unsigned long)e_file);
    }
}

/* ============================================================================
 * Group 2: csn_mem (S122-CSN-12 .. S122-CSN-21)
 * ============================================================================ */
static void grp_csn_mem(int arg)
{
    (void)arg;

    if (CASE("S122-CSN-12.filemapping_zero_grow_secreserve")) {
        WCHAR pf[MAX_PATH];
        HANDLE m_inv0, f, m_z0, m_ro, m_grow, m_ok, m_res;
        DWORD e_inv0 = 0, e_z0 = 0, e_ro = 0, grow_sz = 0;
        DWORD st1 = 0, st2 = 0;
        int c_ok = 0;
        path_in(pf, L"csn12.dat");
        SetLastError(0);
        m_inv0 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0, NULL);
        e_inv0 = GetLastError();
        if (m_inv0) CloseHandle(m_inv0);

        f = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        SetLastError(0);
        m_z0 = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0, NULL);
        e_z0 = GetLastError();
        if (m_z0) CloseHandle(m_z0);

        SetLastError(0);
        m_ro = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 4096, NULL);
        e_ro = GetLastError();
        if (m_ro) CloseHandle(m_ro);

        m_grow = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 4096, NULL);
        grow_sz = GetFileSize(f, NULL);
        if (m_grow) CloseHandle(m_grow);

        m_ok = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
        if (m_ok) CloseHandle(m_ok);
        CloseHandle(f);
        DeleteFileW(pf);

        m_res = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 65536, NULL);
        if (m_res) {
            void *v = MapViewOfFile(m_res, FILE_MAP_WRITE, 0, 0, 0);
            if (v) {
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof mbi);
                VirtualQuery(v, &mbi, sizeof mbi);
                st1 = mbi.State;
                if (VirtualAlloc(v, 4096, MEM_COMMIT, PAGE_READWRITE)) {
                    c_ok = 1;
                    *(BYTE *)v = 0x5A;
                }
                memset(&mbi, 0, sizeof mbi);
                VirtualQuery(v, &mbi, sizeof mbi);
                st2 = mbi.State;
                UnmapViewOfFile(v);
            }
            CloseHandle(m_res);
        }
        g_ret = 1; g_err = 0;
        ROW("inv0=%d/%lu z0=%d/%lu ro=%d/%lu grow=%d/%lu nonemp=%d secres=%08lX/%d/%08lX",
            m_inv0 == NULL, (unsigned long)e_inv0, m_z0 == NULL, (unsigned long)e_z0,
            m_ro == NULL, (unsigned long)e_ro, m_grow != NULL, (unsigned long)grow_sz,
            m_ok != NULL, (unsigned long)st1, c_ok, (unsigned long)st2);
    }

    if (CASE("S122-CSN-13.mapview_align_past_cow_unmap_int")) {
        HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 128 * 1024, NULL);
        BYTE *v1 = m ? (BYTE *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        void *va = NULL, *vp = NULL;
        BYTE *vc = NULL;
        DWORD ea = 0, ep = 0, e_un = 0;
        int cow_ok = 0;
        BOOL u_int = 0, u_null = 0;
        if (v1) v1[0] = 0xAA;
        SetLastError(0); va = MapViewOfFile(m, FILE_MAP_READ, 0, 4096, 4096); ea = GetLastError();
        if (va) UnmapViewOfFile(va);
        SetLastError(0); vp = MapViewOfFile(m, FILE_MAP_READ, 0, 65536, 128 * 1024); ep = GetLastError();
        if (vp) UnmapViewOfFile(vp);
        vc = (BYTE *)MapViewOfFile(m, FILE_MAP_COPY, 0, 0, 65536);
        if (vc && v1) {
            vc[0] = 0xBB;
            cow_ok = (v1[0] == 0xAA && vc[0] == 0xBB);
            u_int = UnmapViewOfFile(vc + 4096);
            if (!u_int) UnmapViewOfFile(vc);
        }
        SetLastError(0); u_null = UnmapViewOfFile(NULL); e_un = GetLastError();
        if (v1) UnmapViewOfFile(v1);
        if (m) CloseHandle(m);
        g_ret = 1; g_err = 0;
        ROW("align=%d/%lu past=%d/%lu cow=%d unmap_int=%d unmap_null=%d/%lu",
            va == NULL, (unsigned long)ea, vp == NULL, (unsigned long)ep,
            cow_ok, u_int != 0, u_null != 0, (unsigned long)e_un);
    }

    if (CASE("S122-CSN-14.virtualprotect_guard_oneshot_seh")) {
        void *r = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_READWRITE);
        void *p = NULL;
        DWORD old = 0, e_res = 0, e_null = 0, e_ng = 0;
        BOOL vp_res = 0, vp_null = 0, vp_ng = 0, vp_g = 0;
        volatile DWORD val = 0;
        DWORD exc1 = 0, exc2 = 0;
        int guard_cleared = 0;
        if (r) {
            SetLastError(0); vp_res = VirtualProtect(r, 4096, PAGE_READWRITE, &old); e_res = GetLastError();
            p = VirtualAlloc(r, 4096, MEM_COMMIT, PAGE_READWRITE);
            if (p) {
                *(DWORD *)p = 0x1234;
                SetLastError(0); vp_null = VirtualProtect(p, 4096, PAGE_READONLY, NULL); e_null = GetLastError();
                SetLastError(0); vp_ng = VirtualProtect(p, 4096, PAGE_NOACCESS | PAGE_GUARD, &old); e_ng = GetLastError();
                vp_g = VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
                g_exc = 0;
                TRY val = *(volatile DWORD *)p; CATCH
                exc1 = g_exc;
                g_exc = 0;
                TRY val = *(volatile DWORD *)p; CATCH
                exc2 = g_exc;
                {
                    MEMORY_BASIC_INFORMATION mbi;
                    memset(&mbi, 0, sizeof mbi);
                    VirtualQuery(p, &mbi, sizeof mbi);
                    guard_cleared = ((mbi.Protect & PAGE_GUARD) == 0);
                }
            }
            VirtualFree(r, 0, MEM_RELEASE);
        }
        g_exc = 0; g_ret = 1; g_err = 0;
        ROW("res=%d/%lu oldnull=%d/%lu noguard=%d/%lu g1=%d/%08lX g2=%08lX/%d/%d",
            vp_res != 0, (unsigned long)e_res, vp_null != 0, (unsigned long)e_null,
            vp_ng != 0, (unsigned long)e_ng, vp_g != 0, (unsigned long)exc1,
            (unsigned long)exc2, val == 0x1234, guard_cleared);
    }

    if (CASE("S122-CSN-15.virtualquery_null_hi_short_badh")) {
        MEMORY_BASIC_INFORMATION m0, mh, ms;
        SIZE_T q0, qh, qs, qx;
        DWORD eh = 0, es = 0, ex = 0;
        const void *hi = (sizeof(void *) == 8)
            ? (const void *)(ULONG_PTR)0xFFFF800000000000ULL
            : (const void *)(ULONG_PTR)0xFFFF0000u;
        memset(&m0, 0, sizeof m0);
        q0 = VirtualQuery(NULL, &m0, sizeof m0);
        SetLastError(0); qh = VirtualQuery(hi, &mh, sizeof mh); eh = GetLastError();
        SetLastError(0); qs = VirtualQuery(&m0, &ms, sizeof ms - 4); es = GetLastError();
        SetLastError(0); qx = VirtualQueryEx((HANDLE)(ULONG_PTR)0x12340, &m0, &ms, sizeof ms); ex = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("null=%d/%d/%08lX/%d hi=%lu/%lu short=%lu/%lu badh=%lu/%lu",
            q0 == sizeof m0, m0.BaseAddress == NULL, (unsigned long)m0.State, m0.RegionSize >= 65536,
            (unsigned long)qh, (unsigned long)eh, (unsigned long)qs, (unsigned long)es,
            (unsigned long)qx, (unsigned long)ex);
    }

    if (CASE("S122-CSN-16.heaprealloc_inplace_shrink_zero")) {
        HANDLE h = HeapCreate(0, 0, 0);
        void *p = h ? HeapAlloc(h, 0, 256) : NULL;
        void *p1 = NULL, *pf = NULL, *p2 = NULL;
        SIZE_T sz1 = 0;
        DWORD ef = 0;
        int intact = 0, head_ok = 0, tail_zero = 1;
        char eb[16];
        if (p) {
            SIZE_T i;
            memset(p, 0xAB, 256);
            p1 = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, 64);
            if (p1) sz1 = HeapSize(h, 0, p1);
            SetLastError(S122_SENTINEL);
            pf = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p1, 64 * 1024 * 1024);
            ef = GetLastError();
            if (p1) {
                intact = (HeapSize(h, 0, p1) == 64 && ((BYTE *)p1)[0] == 0xAB && ((BYTE *)p1)[63] == 0xAB);
                p2 = HeapReAlloc(h, HEAP_ZERO_MEMORY, p1, 512);
                if (p2) {
                    head_ok = 1;
                    for (i = 0; i < 64; i++) if (((BYTE *)p2)[i] != 0xAB) head_ok = 0;
                    for (i = 64; i < 512; i++) if (((BYTE *)p2)[i] != 0) tail_zero = 0;
                }
            }
        }
        if (h) HeapDestroy(h);
        g_ret = 1; g_err = 0;
        ROW("shrink=%d/%lu fail=%d/%s/%d grow_z=%d/%d/%d",
            p1 == p && p != NULL, (unsigned long)sz1, pf == NULL, fmt_err(ef, eb), intact,
            p2 != NULL, head_ok, tail_zero);
    }

    if (CASE("S122-CSN-17.heap_generate_exceptions_seh")) {
        HANDLE h = HeapCreate(HEAP_GENERATE_EXCEPTIONS, 4096, 8192);
        void *p = NULL;
        volatile void *p1 = NULL, *p2 = NULL, *p3 = NULL;
        DWORD exc1 = 0, exc2 = 0, exc3 = 0;
        if (h) {
            g_exc = 0;
            TRY p1 = HeapAlloc(h, 0, 32768); CATCH
            exc1 = g_exc;
            p = HeapAlloc(h, 0, 64);
            if (p) {
                g_exc = 0;
                TRY p2 = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, 32768); CATCH
                exc2 = g_exc;
            }
            HeapDestroy(h);
        }
        g_exc = 0;
        TRY p3 = HeapAlloc(GetProcessHeap(), HEAP_GENERATE_EXCEPTIONS, (SIZE_T)-16); CATCH
        exc3 = g_exc;
        (void)p1; (void)p2; (void)p3;
        g_exc = 0; g_ret = 1; g_err = 0;
        ROW("fix_ovf=%08lX ra_ip=%08lX huge=%08lX",
            (unsigned long)exc1, (unsigned long)exc2, (unsigned long)exc3);
    }

    if (CASE("S122-CSN-18.heap_validate_lock_walk_compact")) {
        HANDLE h1 = HeapCreate(0, 0, 0), h2 = HeapCreate(0, 0, 0);
        void *p1 = h1 ? HeapAlloc(h1, 0, 128) : NULL;
        void *p2 = h2 ? HeapAlloc(h2, 0, 128) : NULL;
        BOOL v_all = 0, v_ok = 0, v_other = 0, v_un = 0, lk = 0, ul = 0;
        int found_p1 = 0;
        DWORD e_end = 0;
        SIZE_T c = 0;
        if (h1 && h2 && p1 && p2) {
            PROCESS_HEAP_ENTRY e;
            v_all = HeapValidate(h1, 0, NULL);
            v_ok = HeapValidate(h1, 0, p1);
            v_other = HeapValidate(h1, 0, p2);
            v_un = HeapValidate(h1, 0, (BYTE *)p1 + 1);
            lk = HeapLock(h1);
            memset(&e, 0, sizeof e);
            SetLastError(0);
            while (HeapWalk(h1, &e)) {
                if (e.lpData == p1 && (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) && e.cbData == 128)
                    found_p1 = 1;
            }
            e_end = GetLastError();
            ul = HeapUnlock(h1);
            HeapFree(h1, 0, p1);
            c = HeapCompact(h1, 0);
        }
        if (h1) HeapDestroy(h1);
        if (h2) HeapDestroy(h2);
        g_ret = 1; g_err = 0;
        ROW("val=%d/%d/%d/%d lock=%d/%d walk=%d/%lu cmp=%d",
            v_all != 0, v_ok != 0, v_other != 0, v_un != 0,
            lk != 0, ul != 0, found_p1, (unsigned long)e_end, c > 0);
    }

    if (CASE("S122-CSN-19.heap_set_query_information")) {
        HANDLE h1 = HeapCreate(0, 0, 0);
        HANDLE h2 = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
        HANDLE h3 = HeapCreate(0, 4096, 8192);
        ULONG q0 = 99, q2 = 99, val;
        SIZE_T retlen = 0;
        BOOL s1 = 0, s2 = 0, sns = 0, sfix = 0, ro1 = 0, ro2 = 0;
        DWORD e1 = 0, ens = 0, efix = 0, eo2 = 0;
        struct { ULONG Version; ULONG Flags; } opt;
        if (h1) {
            HeapQueryInformation(h1, HeapCompatibilityInformation, &q0, sizeof q0, &retlen);
            val = 1; SetLastError(0); s1 = HeapSetInformation(h1, HeapCompatibilityInformation, &val, sizeof val); e1 = GetLastError();
            val = 2; s2 = HeapSetInformation(h1, HeapCompatibilityInformation, &val, sizeof val);
            HeapQueryInformation(h1, HeapCompatibilityInformation, &q2, sizeof q2, &retlen);
            opt.Version = 1; opt.Flags = 0;
            ro1 = HeapSetInformation(h1, (HEAP_INFORMATION_CLASS)3, &opt, sizeof opt);
            opt.Version = 2; opt.Flags = 0;
            SetLastError(0); ro2 = HeapSetInformation(h1, (HEAP_INFORMATION_CLASS)3, &opt, sizeof opt); eo2 = GetLastError();
            HeapDestroy(h1);
        }
        if (h2) {
            val = 2; SetLastError(0); sns = HeapSetInformation(h2, HeapCompatibilityInformation, &val, sizeof val); ens = GetLastError();
            HeapDestroy(h2);
        }
        if (h3) {
            val = 2; SetLastError(0); sfix = HeapSetInformation(h3, HeapCompatibilityInformation, &val, sizeof val); efix = GetLastError();
            HeapDestroy(h3);
        }
        g_ret = 1; g_err = 0;
        ROW("q0=%lu set1=%d/%lu set2=%d/%lu noser=%d/%lu fix=%d/%lu opt=%d/%d/%lu",
            (unsigned long)q0, s1 != 0, (unsigned long)e1, s2 != 0, (unsigned long)q2,
            sns != 0, (unsigned long)ens, sfix != 0, (unsigned long)efix,
            ro1 != 0, ro2 != 0, (unsigned long)eo2);
    }

    if (CASE("S122-CSN-20.virtuallock_flushview")) {
        WCHAR pf[MAX_PATH];
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_READWRITE);
        BOOL vl_res = 0, vu_not = 0, vl_ok = 0, vu_ok = 0, fv_priv = 0, fv_unm = 0, fv_ok = 0;
        DWORD e_vlr = 0, e_vun = 0, e_fvu = 0;
        HANDLE f, m;
        path_in(pf, L"csn20.dat");
        if (p) {
            SetLastError(0); vl_res = VirtualLock(p, 4096); e_vlr = GetLastError();
            VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE);
            SetLastError(0); vu_not = VirtualUnlock(p, 4096); e_vun = GetLastError();
            vl_ok = VirtualLock(p, 4096);
            vu_ok = VirtualUnlock(p, 4096);
            fv_priv = FlushViewOfFile(p, 4096);
            SetLastError(0); fv_unm = FlushViewOfFile(p + 4096, 4096); e_fvu = GetLastError();
            VirtualFree(p, 0, MEM_RELEASE);
        }
        f = CreateFileW(pf, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 4096, NULL);
            if (m) {
                BYTE *v = (BYTE *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
                if (v) { v[0] = 0x33; fv_ok = FlushViewOfFile(v, 0); UnmapViewOfFile(v); }
                CloseHandle(m);
            }
            CloseHandle(f);
        }
        DeleteFileW(pf);
        g_ret = 1; g_err = 0;
        ROW("vl_res=%d/%lu vu_not=%d/%lu vl_ok=%d/%d fv_priv=%d fv_unm=%d/%lu fv_file=%d",
            vl_res != 0, (unsigned long)e_vlr, vu_not != 0, (unsigned long)e_vun,
            vl_ok != 0, vu_ok != 0, fv_priv != 0, fv_unm != 0, (unsigned long)e_fvu, fv_ok != 0);
    }

    if (CASE("S122-CSN-21.write_watch_and_top_down")) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        void *q = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
        void *addrs[16];
        ULONG_PTR cnt1 = 16, cnt2 = 16, cnt3 = 16, cntb = 16;
        DWORD gran = 0, e_bad = 0;
        UINT r1 = (UINT)-1, r2 = (UINT)-1, r3 = (UINT)-1, r_bad = 0;
        int a0_eq = 0;
        if (p) {
            ResetWriteWatch(p, 65536);
            p[4096 + 17] = 0x42;
            r1 = GetWriteWatch(0, p, 65536, addrs, &cnt1, &gran);
            a0_eq = (cnt1 == 1 && addrs[0] == p + 4096);
            r2 = GetWriteWatch(WRITE_WATCH_FLAG_RESET, p, 65536, addrs, &cnt2, &gran);
            r3 = GetWriteWatch(0, p, 65536, addrs, &cnt3, &gran);
            VirtualFree(p, 0, MEM_RELEASE);
        }
        if (q) {
            SetLastError(0);
            r_bad = GetWriteWatch(0, q, 4096, addrs, &cntb, &gran);
            e_bad = GetLastError();
            VirtualFree(q, 0, MEM_RELEASE);
        }
        g_ret = 1; g_err = 0;
        ROW("ww1=%d/%lu/%d/%lu ww2=%d/%lu ww3=%d/%lu bad=%d/%lu td=%d",
            (int)r1, (unsigned long)cnt1, a0_eq, (unsigned long)gran,
            (int)r2, (unsigned long)cnt2, (int)r3, (unsigned long)cnt3,
            (int)r_bad, (unsigned long)e_bad, q != NULL);
    }
}

/* ============================================================================
 * Group 3: csn_proc (S122-CSN-22 .. S122-CSN-31)
 * ============================================================================ */
static int spawn_suspended_cmd(PROCESS_INFORMATION *pi)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(pi, 0, sizeof *pi);
    get_cmd_exe(exe);
    _snwprintf(cmd, sizeof cmd / sizeof *cmd, L"\"%ls\" /c exit 0", exe);
    return CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, pi) != 0;
}

static DWORD run_cmd_env(void *env, DWORD flags, const WCHAR *args)
{
    WCHAR exe[MAX_PATH], cmd[512];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD ec = 999;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    get_cmd_exe(exe);
    _snwprintf(cmd, sizeof cmd / sizeof *cmd, L"\"%ls\" %ls", exe, args);
    if (CreateProcessW(exe, cmd, NULL, NULL, FALSE, flags, env, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return ec;
}

typedef struct {
    void *f_main;
    void *f_sub;
    int sub_ok;
    int af0, af1, af2;
    BOOL cft0, cft1;
    DWORD e_cft0, e_bad, e_dup;
    int bad_null, dup_null, d_main_ok, cur_eq;
} S122_Fiber26;

static S122_Fiber26 g_f26;
static void WINAPI fiber26_sub(void *param)
{
    g_f26.sub_ok = (param == (void *)(ULONG_PTR)0xBB &&
                    GetFiberData() == (void *)(ULONG_PTR)0xBB &&
                    GetCurrentFiber() == g_f26.f_sub);
    SwitchToFiber(g_f26.f_main);
}

static DWORD WINAPI thread_csn26(void *arg)
{
    typedef BOOL (WINAPI *p_is_fib)(void);
    typedef void *(WINAPI *p_c2fex)(void *, DWORD);
    p_is_fib fn_isf = (p_is_fib)GET(g_k32, "IsThreadAFiber");
    p_c2fex fn_ex = (p_c2fex)GET(g_k32, "ConvertThreadToFiberEx");
    void *f_bad, *f_dup;
    (void)arg;
    memset(&g_f26, 0, sizeof g_f26);
    g_f26.af0 = fn_isf ? (fn_isf() != 0) : -1;
    SetLastError(0); g_f26.cft0 = ConvertFiberToThread(); g_f26.e_cft0 = GetLastError();
    SetLastError(0); f_bad = fn_ex ? fn_ex((void *)(ULONG_PTR)1, 2) : NULL; g_f26.e_bad = GetLastError();
    g_f26.bad_null = (f_bad == NULL);
    g_f26.f_main = fn_ex ? fn_ex((void *)(ULONG_PTR)0xAA, FIBER_FLAG_FLOAT_SWITCH)
                         : ConvertThreadToFiber((void *)(ULONG_PTR)0xAA);
    g_f26.af1 = fn_isf ? (fn_isf() != 0) : -1;
    if (g_f26.f_main) {
        g_f26.d_main_ok = (GetFiberData() == (void *)(ULONG_PTR)0xAA);
        g_f26.cur_eq = (GetCurrentFiber() == g_f26.f_main);
        SetLastError(0); f_dup = ConvertThreadToFiber(NULL); g_f26.e_dup = GetLastError();
        g_f26.dup_null = (f_dup == NULL);
        g_f26.f_sub = CreateFiber(0, fiber26_sub, (void *)(ULONG_PTR)0xBB);
        if (g_f26.f_sub) {
            SwitchToFiber(g_f26.f_sub);
            DeleteFiber(g_f26.f_sub);
        }
        g_f26.cft1 = ConvertFiberToThread();
    }
    g_f26.af2 = fn_isf ? (fn_isf() != 0) : -1;
    return 0;
}

typedef struct {
    DWORD slot;
    void *f_main;
    void *f_sub;
    volatile LONG cb_cnt;
    void *cb_last;
    int sub_init_null, main_kept, del_cb_ok, main_after_del;
} S122_Fls27;

static S122_Fls27 g_f27;
static void WINAPI fls27_cb(void *val)
{
    InterlockedIncrement(&g_f27.cb_cnt);
    g_f27.cb_last = val;
}
static void WINAPI fiber27_sub(void *param)
{
    (void)param;
    g_f27.sub_init_null = (FlsGetValue(g_f27.slot) == NULL);
    FlsSetValue(g_f27.slot, (void *)(ULONG_PTR)0x222);
    SwitchToFiber(g_f27.f_main);
}
static DWORD WINAPI thread_csn27(void *arg)
{
    (void)arg;
    memset(&g_f27, 0, sizeof g_f27);
    g_f27.slot = FlsAlloc(fls27_cb);
    if (g_f27.slot != FLS_OUT_OF_INDEXES) {
        g_f27.f_main = ConvertThreadToFiber(NULL);
        if (g_f27.f_main) {
            FlsSetValue(g_f27.slot, (void *)(ULONG_PTR)0x111);
            g_f27.f_sub = CreateFiber(0, fiber27_sub, NULL);
            if (g_f27.f_sub) {
                SwitchToFiber(g_f27.f_sub);
                g_f27.main_kept = (FlsGetValue(g_f27.slot) == (void *)(ULONG_PTR)0x111);
                DeleteFiber(g_f27.f_sub);
                g_f27.del_cb_ok = (g_f27.cb_cnt == 1 && g_f27.cb_last == (void *)(ULONG_PTR)0x222);
                g_f27.main_after_del = (FlsGetValue(g_f27.slot) == (void *)(ULONG_PTR)0x111);
            }
            ConvertFiberToThread();
        }
        FlsFree(g_f27.slot);
    }
    return 0;
}

typedef struct { HANDLE ev; volatile LONG ran; volatile LONG long_ok; } S122_Tp28;
static void CALLBACK tp28_simple(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    S122_Tp28 *s = (S122_Tp28 *)ctx;
    s->long_ok = CallbackMayRunLong(inst) != 0;
    s->ran = 1;
    SetEventWhenCallbackReturns(inst, s->ev);
}
static void CALLBACK tp28_work(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK wk)
{
    (void)inst; (void)wk;
    InterlockedIncrement((volatile LONG *)ctx);
}
static void CALLBACK tp28_cg_cancel(void *obj_ctx, void *cln_ctx)
{
    (void)obj_ctx;
    if (cln_ctx) InterlockedIncrement((volatile LONG *)cln_ctx);
}

typedef struct { HANDLE ev; volatile LONG res; } S122_Tp29;
static void CALLBACK tp29_timer(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_TIMER tm)
{
    (void)inst; (void)tm;
    SetEvent((HANDLE)ctx);
}
static void CALLBACK tp29_wait(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WAIT w, TP_WAIT_RESULT wr)
{
    S122_Tp29 *s = (S122_Tp29 *)ctx;
    (void)inst; (void)w;
    s->res = (LONG)wr;
    SetEvent(s->ev);
}

static BOOL CALLBACK io30_fn(PINIT_ONCE io, void *param, void **ctx)
{
    LONG *calls = (LONG *)param;
    (void)io;
    (*calls)++;
    if (*calls == 1) return FALSE;
    *ctx = (void *)(ULONG_PTR)0x1234;
    return TRUE;
}

typedef struct {
    CRITICAL_SECTION *cs;
    CONDITION_VARIABLE *cv;
    HANDLE ready;
    volatile LONG locked;
} S122_Cv30;

static DWORD WINAPI cv30_waker(void *arg)
{
    S122_Cv30 *s = (S122_Cv30 *)arg;
    WaitForSingleObject(s->ready, 2000);
    EnterCriticalSection(s->cs);
    s->locked = 1;
    LeaveCriticalSection(s->cs);
    WakeConditionVariable(s->cv);
    return 0;
}

static volatile LONG g_apc31;
static void CALLBACK apc31_fn(ULONG_PTR p)
{
    (void)p;
    InterlockedIncrement(&g_apc31);
}

static void grp_csn_proc(int arg)
{
    (void)arg;

    if (CASE("S122-CSN-22.job_basic_isprocessinjob_query")) {
        HANDLE j = CreateJobObjectW(NULL, NULL);
        PROCESS_INFORMATION pi;
        BOOL in0 = 0, as = 0, in1 = 0, qb_bad = 0, qa1 = 0;
        DWORD eb_bad = 0, ret = 0x77, ec = 0, act1 = 99, act2 = 99;
        JOBOBJECT_BASIC_LIMIT_INFORMATION bi;
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc;
        if (j && spawn_suspended_cmd(&pi)) {
            IsProcessInJob(pi.hProcess, j, &in0);
            as = AssignProcessToJobObject(j, pi.hProcess);
            IsProcessInJob(pi.hProcess, j, &in1);
            SetLastError(0);
            qb_bad = QueryInformationJobObject(j, JobObjectBasicLimitInformation, &bi, 8, &ret);
            eb_bad = GetLastError();
            memset(&acc, 0, sizeof acc);
            qa1 = QueryInformationJobObject(j, JobObjectBasicAccountingInformation, &acc, sizeof acc, NULL);
            act1 = acc.ActiveProcesses;
            TerminateJobObject(j, 77);
            WaitForSingleObject(pi.hProcess, 2000);
            GetExitCodeProcess(pi.hProcess, &ec);
            memset(&acc, 0, sizeof acc);
            if (QueryInformationJobObject(j, JobObjectBasicAccountingInformation, &acc, sizeof acc, NULL))
                act2 = acc.ActiveProcesses;
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (j) CloseHandle(j);
        g_ret = 1; g_err = 0;
        ROW("in=%d/%d/%d qbad=%d/%lu/%d act=%d/%lu/%lu term=%lu",
            in0 != 0, as != 0, in1 != 0, qb_bad != 0, (unsigned long)eb_bad, ret == 0x77,
            qa1 != 0, (unsigned long)act1, (unsigned long)act2, (unsigned long)ec);
    }

    if (CASE("S122-CSN-23.job_nested_kill_on_close_limit")) {
        HANDLE j1 = CreateJobObjectW(NULL, NULL);
        HANDLE j2 = CreateJobObjectW(NULL, NULL);
        HANDLE j3 = CreateJobObjectW(NULL, NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION ex;
        PROCESS_INFORMATION c1, c2, c3;
        BOOL a1 = 0, a2 = 0, in1 = 0, in2 = 0, a3 = 0, a4 = 0;
        DWORD w = WAIT_FAILED, e4 = 0;
        if (j1 && j2 && spawn_suspended_cmd(&c1)) {
            memset(&ex, 0, sizeof ex);
            ex.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(j1, JobObjectExtendedLimitInformation, &ex, sizeof ex);
            a1 = AssignProcessToJobObject(j1, c1.hProcess);
            a2 = AssignProcessToJobObject(j2, c1.hProcess);
            IsProcessInJob(c1.hProcess, j1, &in1);
            IsProcessInJob(c1.hProcess, j2, &in2);
            CloseHandle(j1); j1 = NULL;
            w = WaitForSingleObject(c1.hProcess, 2000);
            if (w != WAIT_OBJECT_0) TerminateProcess(c1.hProcess, 1);
            CloseHandle(c1.hThread); CloseHandle(c1.hProcess);
        }
        if (j1) CloseHandle(j1);
        if (j2) CloseHandle(j2);
        if (j3 && spawn_suspended_cmd(&c2)) {
            if (spawn_suspended_cmd(&c3)) {
                memset(&ex, 0, sizeof ex);
                ex.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                ex.BasicLimitInformation.ActiveProcessLimit = 1;
                SetInformationJobObject(j3, JobObjectExtendedLimitInformation, &ex, sizeof ex);
                a3 = AssignProcessToJobObject(j3, c2.hProcess);
                SetLastError(0);
                a4 = AssignProcessToJobObject(j3, c3.hProcess);
                e4 = GetLastError();
                TerminateProcess(c3.hProcess, 0);
                WaitForSingleObject(c3.hProcess, 2000);
                CloseHandle(c3.hThread); CloseHandle(c3.hProcess);
            }
            TerminateProcess(c2.hProcess, 0);
            WaitForSingleObject(c2.hProcess, 2000);
            CloseHandle(c2.hThread); CloseHandle(c2.hProcess);
        }
        if (j3) CloseHandle(j3);
        g_ret = 1; g_err = 0;
        ROW("nest=%d/%d/%d/%d kill_close=%d lim=%d/%d/%lu",
            a1 != 0, a2 != 0, in1 != 0, in2 != 0, w == WAIT_OBJECT_0,
            a3 != 0, a4 != 0, (unsigned long)e4);
    }

    if (CASE("S122-CSN-24.exitcode_259_and_processtimes")) {
        PROCESS_INFORMATION c1, c2;
        DWORD ec_run = 0, ec_259 = 0, ec_hex = 0, w1 = WAIT_FAILED;
        FILETIME ct1 = { 0, 0 }, et1 = { 0, 0 }, kt1 = { 0, 0 }, ut1 = { 0, 0 };
        FILETIME ct2 = { 0, 0 }, et2 = { 0, 0 }, kt2 = { 0, 0 }, ut2 = { 0, 0 };
        ULONGLONG uct1 = 0, uet1 = 0, uct2 = 0, uet2 = 0;
        if (spawn_suspended_cmd(&c1)) {
            GetExitCodeProcess(c1.hProcess, &ec_run);
            GetProcessTimes(c1.hProcess, &ct1, &et1, &kt1, &ut1);
            uct1 = ((ULONGLONG)ct1.dwHighDateTime << 32) | ct1.dwLowDateTime;
            uet1 = ((ULONGLONG)et1.dwHighDateTime << 32) | et1.dwLowDateTime;
            TerminateProcess(c1.hProcess, STILL_ACTIVE);
            WaitForSingleObject(c1.hProcess, 2000);
            GetExitCodeProcess(c1.hProcess, &ec_259);
            w1 = WaitForSingleObject(c1.hProcess, 0);
            GetProcessTimes(c1.hProcess, &ct2, &et2, &kt2, &ut2);
            uct2 = ((ULONGLONG)ct2.dwHighDateTime << 32) | ct2.dwLowDateTime;
            uet2 = ((ULONGLONG)et2.dwHighDateTime << 32) | et2.dwLowDateTime;
            CloseHandle(c1.hThread); CloseHandle(c1.hProcess);
        }
        if (spawn_suspended_cmd(&c2)) {
            TerminateProcess(c2.hProcess, 0x12345678u);
            WaitForSingleObject(c2.hProcess, 2000);
            GetExitCodeProcess(c2.hProcess, &ec_hex);
            CloseHandle(c2.hThread); CloseHandle(c2.hProcess);
        }
        g_ret = 1; g_err = 0;
        ROW("run=%lu/%d/%d term259=%lu/%lu/%d hex=%08lX",
            (unsigned long)ec_run, uct1 > 0, uet1 == 0,
            (unsigned long)ec_259, (unsigned long)w1, uet2 >= uct2 && uet2 > 0,
            (unsigned long)ec_hex);
    }

    if (CASE("S122-CSN-25.createprocess_env_blocks")) {
        static WCHAR emp_u[2] = { 0, 0 };
        static WCHAR cust_u[] = L"S122_ENV_C=OK\0";
        static char cust_a[] = "S122_ENV_A=OK\0";
        DWORD ec1, ec2, ec3, ec4, ec5;
        SetEnvironmentVariableW(L"S122_ENV_P", L"1");
        ec1 = run_cmd_env(NULL, 0, L"/c if defined S122_ENV_P (exit 11) else (exit 22)");
        ec2 = run_cmd_env(NULL, CREATE_UNICODE_ENVIRONMENT, L"/c if defined S122_ENV_P (exit 11) else (exit 22)");
        ec3 = run_cmd_env(emp_u, CREATE_UNICODE_ENVIRONMENT, L"/c if defined S122_ENV_P (exit 11) else (exit 22)");
        ec4 = run_cmd_env(cust_u, CREATE_UNICODE_ENVIRONMENT,
                          L"/c if not defined S122_ENV_P if \"%S122_ENV_C%\"==\"OK\" exit 33");
        ec5 = run_cmd_env(cust_a, 0,
                          L"/c if not defined S122_ENV_P if \"%S122_ENV_A%\"==\"OK\" exit 44");
        SetEnvironmentVariableW(L"S122_ENV_P", NULL);
        g_ret = 1; g_err = 0;
        ROW("null=%lu null_u=%lu emp_u=%lu cust_u=%lu cust_a=%lu",
            (unsigned long)ec1, (unsigned long)ec2, (unsigned long)ec3,
            (unsigned long)ec4, (unsigned long)ec5);
    }

    if (CASE("S122-CSN-26.fibers_lifecycle")) {
        HANDLE th = CreateThread(NULL, 0, thread_csn26, NULL, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("af=%d/%d/%d cft0=%d/%lu badf=%d/%lu dup=%d/%lu sw=%d/%d/%d/%d",
            g_f26.af0, g_f26.af1, g_f26.af2,
            g_f26.cft0 != 0, (unsigned long)g_f26.e_cft0,
            g_f26.bad_null, (unsigned long)g_f26.e_bad,
            g_f26.dup_null, (unsigned long)g_f26.e_dup,
            g_f26.d_main_ok, g_f26.sub_ok, g_f26.cur_eq, g_f26.cft1 != 0);
    }

    if (CASE("S122-CSN-27.fls_per_fiber_destructor")) {
        HANDLE th = CreateThread(NULL, 0, thread_csn27, NULL, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("iso=%d/%d del_cb=%d/%d free_cnt=%ld",
            g_f27.sub_init_null, g_f27.main_kept,
            g_f27.del_cb_ok, g_f27.main_after_del, (long)g_f27.cb_cnt);
    }

    if (CASE("S122-CSN-28.threadpool_work_cleanupgroup")) {
        BOOL r_null;
        DWORD e_null = 0, w_ev = WAIT_FAILED;
        S122_Tp28 s = { NULL, 0, 0 };
        PTP_CLEANUP_GROUP cg;
        TP_CALLBACK_ENVIRON env;
        PTP_WORK wk;
        volatile LONG wk_cnt = 0, cg_cnt = 0;
        SetLastError(0);
        r_null = TrySubmitThreadpoolCallback(NULL, NULL, NULL);
        e_null = GetLastError();
        s.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (s.ev && TrySubmitThreadpoolCallback(tp28_simple, &s, NULL))
            w_ev = WaitForSingleObject(s.ev, 2000);
        if (s.ev) CloseHandle(s.ev);
        cg = CreateThreadpoolCleanupGroup();
        InitializeThreadpoolEnvironment(&env);
        if (cg) {
            SetThreadpoolCallbackCleanupGroup(&env, cg, tp28_cg_cancel);
            wk = CreateThreadpoolWork(tp28_work, (void *)&wk_cnt, &env);
            if (wk) {
                SubmitThreadpoolWork(wk);
                WaitForThreadpoolWorkCallbacks(wk, FALSE);
            }
            CloseThreadpoolCleanupGroupMembers(cg, FALSE, (void *)&cg_cnt);
            CloseThreadpoolCleanupGroup(cg);
        }
        DestroyThreadpoolEnvironment(&env);
        g_ret = 1; g_err = 0;
        ROW("null=%d/%lu simple=%d/%ld/%ld work=%ld cg=%ld",
            r_null != 0, (unsigned long)e_null, w_ev == WAIT_OBJECT_0,
            (long)s.ran, (long)s.long_ok, (long)wk_cnt, (long)cg_cnt);
    }

    if (CASE("S122-CSN-29.threadpool_timer_ex_and_wait")) {
        typedef BOOL (WINAPI *p_sttex)(PTP_TIMER, PFILETIME, DWORD, DWORD);
        p_sttex fn_sttex = (p_sttex)GET(g_k32, "SetThreadpoolTimerEx");
        HANDLE tm_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        PTP_TIMER tm = CreateThreadpoolTimer(tp29_timer, tm_ev, NULL);
        BOOL s0 = 0, prev1 = 0, s1 = 0, prev2 = 0, s2 = 0;
        DWORD w_tm = WAIT_FAILED;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        S122_Tp29 wctx = { CreateEventW(NULL, TRUE, FALSE, NULL), -1 };
        PTP_WAIT w = CreateThreadpoolWait(tp29_wait, &wctx, NULL);
        LONG res_to = -1, res_sig = -1;
        LARGE_INTEGER li10s, li1ms;
        FILETIME ft10s, ft1ms, ft0 = { 0, 0 };
        li10s.QuadPart = -100000000LL;
        ft10s.dwLowDateTime = li10s.LowPart; ft10s.dwHighDateTime = (DWORD)li10s.HighPart;
        li1ms.QuadPart = -10000LL;
        ft1ms.dwLowDateTime = li1ms.LowPart; ft1ms.dwHighDateTime = (DWORD)li1ms.HighPart;
        if (tm) {
            s0 = IsThreadpoolTimerSet(tm);
            if (fn_sttex) prev1 = fn_sttex(tm, &ft10s, 0, 0);
            else SetThreadpoolTimer(tm, &ft10s, 0, 0);
            s1 = IsThreadpoolTimerSet(tm);
            if (fn_sttex) prev2 = fn_sttex(tm, &ft1ms, 0, 0);
            else SetThreadpoolTimer(tm, &ft1ms, 0, 0);
            w_tm = WaitForSingleObject(tm_ev, 2000);
            if (fn_sttex) fn_sttex(tm, NULL, 0, 0);
            else SetThreadpoolTimer(tm, NULL, 0, 0);
            s2 = IsThreadpoolTimerSet(tm);
            WaitForThreadpoolTimerCallbacks(tm, TRUE);
            CloseThreadpoolTimer(tm);
        }
        if (tm_ev) CloseHandle(tm_ev);
        if (w && ev && wctx.ev) {
            ResetEvent(wctx.ev);
            SetThreadpoolWait(w, ev, &ft0);
            WaitForSingleObject(wctx.ev, 2000);
            WaitForThreadpoolWaitCallbacks(w, FALSE);
            res_to = wctx.res;
            ResetEvent(wctx.ev);
            SetEvent(ev);
            SetThreadpoolWait(w, ev, NULL);
            WaitForSingleObject(wctx.ev, 2000);
            WaitForThreadpoolWaitCallbacks(w, FALSE);
            res_sig = wctx.res;
            SetThreadpoolWait(w, NULL, NULL);
            WaitForThreadpoolWaitCallbacks(w, TRUE);
            CloseThreadpoolWait(w);
        }
        if (wctx.ev) CloseHandle(wctx.ev);
        if (ev) CloseHandle(ev);
        g_ret = 1; g_err = 0;
        ROW("tm=%d/%d/%d/%d/%d/%d wt=%ld/%ld",
            s0 != 0, prev1 != 0, s1 != 0, prev2 != 0, w_tm == WAIT_OBJECT_0, s2 != 0,
            (long)res_to, (long)res_sig);
    }

    if (CASE("S122-CSN-30.initonce_retry_and_sleepcv_cs")) {
        INIT_ONCE io = INIT_ONCE_STATIC_INIT;
        LONG calls = 0;
        void *ctx = NULL;
        BOOL r1, r2, r3, rn, r_to, r_w;
        DWORD en = 0, e_to = 0, e_w = 0;
        CRITICAL_SECTION cs;
        CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
        LONG rec_to = 0, rec_w = 0;
        S122_Cv30 s;
        HANDLE th;
        char eb[16];
        r1 = InitOnceExecuteOnce(&io, io30_fn, &calls, &ctx);
        r2 = InitOnceExecuteOnce(&io, io30_fn, &calls, &ctx);
        r3 = InitOnceExecuteOnce(&io, io30_fn, &calls, &ctx);
        SetLastError(0); rn = InitOnceExecuteOnce(&io, NULL, NULL, NULL); en = GetLastError();

        InitializeCriticalSection(&cs);
        EnterCriticalSection(&cs);
        EnterCriticalSection(&cs);
        SetLastError(0);
        r_to = SleepConditionVariableCS(&cv, &cs, 0);
        e_to = GetLastError();
        rec_to = cs.RecursionCount;

        s.cs = &cs; s.cv = &cv;
        s.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        s.locked = 0;
        th = CreateThread(NULL, 0, cv30_waker, &s, 0, NULL);
        SetEvent(s.ready);
        SetLastError(S122_SENTINEL);
        r_w = SleepConditionVariableCS(&cv, &cs, 1000);
        e_w = GetLastError();
        rec_w = cs.RecursionCount;
        LeaveCriticalSection(&cs);
        LeaveCriticalSection(&cs);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        if (s.ready) CloseHandle(s.ready);
        DeleteCriticalSection(&cs);
        g_ret = 1; g_err = 0;
        ROW("io=%d/%d/%d/%ld/%d ion=%d/%lu to=%d/%lu/%ld wake=%d/%s/%ld/%ld",
            r1 != 0, r2 != 0, r3 != 0, (long)calls, ctx == (void *)(ULONG_PTR)0x1234,
            rn != 0, (unsigned long)en, r_to != 0, (unsigned long)e_to, (long)rec_to,
            r_w != 0, fmt_err(e_w, eb), (long)rec_w, (long)s.locked);
    }

    if (CASE("S122-CSN-31.signalobjectandwait_matrix")) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE ev2 = CreateEventW(NULL, TRUE, TRUE, NULL);
        HANDLE sem = CreateSemaphoreW(NULL, 0, 2, NULL);
        HANDLE mtx = CreateMutexW(NULL, FALSE, NULL);
        HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
        DWORD r_self, unsig, r_sem, sem_sig, r_mtx, e_mtx = 0, r_tm, e_tm = 0, r_apc;
        r_self = SignalObjectAndWait(ev, ev, 0, FALSE);
        unsig = (WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
        r_sem = SignalObjectAndWait(sem, ev2, 0, FALSE);
        sem_sig = (WaitForSingleObject(sem, 0) == WAIT_OBJECT_0);
        SetLastError(0); r_mtx = SignalObjectAndWait(mtx, ev2, 0, FALSE); e_mtx = GetLastError();
        SetLastError(0); r_tm = SignalObjectAndWait(tm, ev2, 0, FALSE); e_tm = GetLastError();
        g_apc31 = 0;
        QueueUserAPC(apc31_fn, GetCurrentThread(), 0);
        r_apc = SignalObjectAndWait(ev2, ev, 50, TRUE);
        CloseHandle(ev); CloseHandle(ev2); CloseHandle(sem); CloseHandle(mtx); CloseHandle(tm);
        g_ret = 1; g_err = 0;
        ROW("self=%lu/%lu sem=%lu/%lu mtx=%d/%lu tm=%d/%lu apc=%lu/%ld",
            (unsigned long)r_self, (unsigned long)unsig,
            (unsigned long)r_sem, (unsigned long)sem_sig,
            r_mtx == WAIT_FAILED, (unsigned long)e_mtx,
            r_tm == WAIT_FAILED, (unsigned long)e_tm,
            (unsigned long)r_apc, (long)g_apc31);
    }
}

/* ============================================================================
 * Group 4: csn_sec (S122-CSN-32 .. S122-CSN-42)
 * ============================================================================ */
static void grp_csn_sec(int arg)
{
    (void)arg;

    if (CASE("S122-CSN-32.bcrypt_pseudohandle_and_getproperty")) {
        typedef LONG (WINAPI *p_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef LONG (WINAPI *p_close)(void *, ULONG);
        typedef LONG (WINAPI *p_create)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *p_data)(void *, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *p_fin)(void *, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *p_dest)(void *);
        typedef LONG (WINAPI *p_gprop)(void *, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
        HMODULE bm = LoadLibraryW(L"bcrypt.dll");
        LONG st_p = -1, st_h = -1, st_q = -1, st_v = -1, st_o = -1;
        int sha_ok = 0, hm_ok = 0;
        ULONG cbq = 0, cbv = 0, cbo = 0, hlen = 0, olen = 0;
        if (bm) {
            p_open fn_o = (p_open)GET(bm, "BCryptOpenAlgorithmProvider");
            p_close fn_c = (p_close)GET(bm, "BCryptCloseAlgorithmProvider");
            p_create fn_cr = (p_create)GET(bm, "BCryptCreateHash");
            p_data fn_d = (p_data)GET(bm, "BCryptHashData");
            p_fin fn_f = (p_fin)GET(bm, "BCryptFinishHash");
            p_dest fn_de = (p_dest)GET(bm, "BCryptDestroyHash");
            p_gprop fn_gp = (p_gprop)GET(bm, "BCryptGetProperty");
            void *h1 = NULL, *h2 = NULL, *ha = NULL;
            BYTE dig[32];
            st_p = fn_cr((void *)(ULONG_PTR)0x41, &h1, NULL, 0, NULL, 0, 0);
            if (st_p == 0 && h1) {
                memset(dig, 0, sizeof dig);
                fn_d(h1, (PUCHAR)"abc", 3, 0);
                if (fn_f(h1, dig, 32, 0) == 0)
                    sha_ok = (dig[0] == 0xba && dig[1] == 0x78);
                fn_de(h1);
            }
            st_h = fn_cr((void *)(ULONG_PTR)0xB1, &h2, NULL, 0, (PUCHAR)"key", 3, 0);
            if (st_h == 0 && h2) {
                memset(dig, 0, sizeof dig);
                fn_d(h2, (PUCHAR)"abc", 3, 0);
                hm_ok = (fn_f(h2, dig, 32, 0) == 0);
                fn_de(h2);
            }
            if (fn_o(&ha, L"SHA256", NULL, 0) == 0 && ha) {
                st_q = fn_gp(ha, L"HashDigestLength", NULL, 0, &cbq, 0);
                st_v = fn_gp(ha, L"HashDigestLength", (PUCHAR)&hlen, 4, &cbv, 0);
                st_o = fn_gp(ha, L"ObjectLength", (PUCHAR)&olen, 4, &cbo, 0);
                fn_c(ha, 0);
            }
            FreeLibrary(bm);
        }
        g_ret = 1; g_err = 0;
        ROW("psha=%08lX/%d phmac=%08lX/%d prop=%08lX/%lu/%08lX/%lu/%08lX/%d",
            (unsigned long)st_p, sha_ok, (unsigned long)st_h, hm_ok,
            (unsigned long)st_q, (unsigned long)cbq, (unsigned long)st_v, (unsigned long)hlen,
            (unsigned long)st_o, olen > 0);
    }

    if (CASE("S122-CSN-33.bcrypt_reusable_duplicate_flags")) {
        typedef LONG (WINAPI *p_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef LONG (WINAPI *p_close)(void *, ULONG);
        typedef LONG (WINAPI *p_create)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *p_data)(void *, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *p_fin)(void *, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *p_dup)(void *, void **, PUCHAR, ULONG, ULONG);
        typedef LONG (WINAPI *p_dest)(void *);
        HMODULE bm = LoadLibraryW(L"bcrypt.dll");
        int re_ok = 0, fork_ok = 0;
        LONG st_df = -1, st_d = -1, st_ff = -1, st_dup_fin = -1, st_fin_fl = -1;
        if (bm) {
            p_open fn_o = (p_open)GET(bm, "BCryptOpenAlgorithmProvider");
            p_close fn_c = (p_close)GET(bm, "BCryptCloseAlgorithmProvider");
            p_create fn_cr = (p_create)GET(bm, "BCryptCreateHash");
            p_data fn_d = (p_data)GET(bm, "BCryptHashData");
            p_fin fn_f = (p_fin)GET(bm, "BCryptFinishHash");
            p_dup fn_dup = (p_dup)GET(bm, "BCryptDuplicateHash");
            p_dest fn_de = (p_dest)GET(bm, "BCryptDestroyHash");
            void *ha = NULL, *hr = NULL, *h1 = NULL, *h2 = NULL, *hd_bad = NULL, *h3 = NULL, *h4 = NULL;
            BYTE d1[32], d2[32], d_ab[32], d_ac[32], tmp[32];
            if (fn_o(&ha, L"SHA256", NULL, 0) == 0 && ha) {
                if (fn_cr(ha, &hr, NULL, 0, NULL, 0, 0x20 /* REUSABLE */) == 0 && hr) {
                    fn_d(hr, (PUCHAR)"abc", 3, 0); fn_f(hr, d1, 32, 0);
                    fn_d(hr, (PUCHAR)"abc", 3, 0); fn_f(hr, d2, 32, 0);
                    re_ok = (memcmp(d1, d2, 32) == 0 && d1[0] == 0xba);
                    fn_de(hr);
                }
                if (fn_cr(ha, &h1, NULL, 0, NULL, 0, 0) == 0 && h1) {
                    fn_d(h1, (PUCHAR)"a", 1, 0);
                    st_df = fn_dup(h1, &hd_bad, NULL, 0, 1);
                    if (hd_bad) fn_de(hd_bad);
                    st_d = fn_dup(h1, &h2, NULL, 0, 0);
                    fn_d(h1, (PUCHAR)"b", 1, 0); fn_f(h1, d_ab, 32, 0);
                    if (st_d == 0 && h2) {
                        fn_d(h2, (PUCHAR)"c", 1, 0); fn_f(h2, d_ac, 32, 0);
                        fork_ok = (memcmp(d_ab, d_ac, 32) != 0);
                        fn_de(h2);
                    }
                    st_ff = fn_f(h1, tmp, 32, 0);
                    st_dup_fin = fn_dup(h1, &h3, NULL, 0, 0);
                    if (h3) fn_de(h3);
                    fn_de(h1);
                }
                if (fn_cr(ha, &h4, NULL, 0, NULL, 0, 0) == 0 && h4) {
                    st_fin_fl = fn_f(h4, tmp, 32, 1);
                    fn_de(h4);
                }
                fn_c(ha, 0);
            }
            FreeLibrary(bm);
        }
        g_ret = 1; g_err = 0;
        ROW("reuse=%d dup_fl=%08lX fork=%08lX/%d fin2=%08lX dup_fin=%08lX fin_fl=%08lX",
            re_ok, (unsigned long)st_df, (unsigned long)st_d, fork_ok,
            (unsigned long)st_ff, (unsigned long)st_dup_fin, (unsigned long)st_fin_fl);
    }

    if (CASE("S122-CSN-34.bcrypt_genrandom_flags_unknown_alg")) {
        typedef LONG (WINAPI *p_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef LONG (WINAPI *p_close)(void *, ULONG);
        typedef LONG (WINAPI *p_rng)(void *, PUCHAR, ULONG, ULONG);
        HMODULE bm = LoadLibraryW(L"bcrypt.dll");
        LONG st_sys = -1, st_ent = -1, st_n0 = -1, st_nb = -1, st_both = -1, st_unk = -1;
        if (bm) {
            p_open fn_o = (p_open)GET(bm, "BCryptOpenAlgorithmProvider");
            p_close fn_c = (p_close)GET(bm, "BCryptCloseAlgorithmProvider");
            p_rng fn_r = (p_rng)GET(bm, "BCryptGenRandom");
            BYTE b[16] = { 0 };
            void *hrng = NULL, *hunk = NULL;
            st_sys = fn_r(NULL, b, 16, 2);
            st_ent = fn_r(NULL, b, 16, 2 | 1);
            st_n0 = fn_r(NULL, b, 16, 0);
            st_nb = fn_r(NULL, NULL, 0, 2);
            if (fn_o(&hrng, L"RNG", NULL, 0) == 0 && hrng) {
                st_both = fn_r(hrng, b, 16, 2);
                fn_c(hrng, 0);
            }
            st_unk = fn_o(&hunk, L"NO_SUCH_ALG_S122", NULL, 0);
            if (hunk) fn_c(hunk, 0);
            FreeLibrary(bm);
        }
        g_ret = 1; g_err = 0;
        ROW("sys=%08lX ent=%08lX n0=%08lX nbuf=%08lX both=%08lX unk=%08lX",
            (unsigned long)st_sys, (unsigned long)st_ent, (unsigned long)st_n0,
            (unsigned long)st_nb, (unsigned long)st_both, (unsigned long)st_unk);
    }

    if (CASE("S122-CSN-35.certstrtoname_nametostr")) {
        BYTE der[256], der2[64];
        DWORD cb = 0, cbw = 64, cba = 64, cbb = 64, ew = 0, ea = 0, eb = 0, n0 = 0;
        BOOL ok_q, ok_e = 0, ok_nw, ok_na, ok_b;
        WCHAR s1[128] = { 0 }, s2[128] = { 0 }, s3[128] = { 0 };
        int has_o = 0, has_test = 0, has_semi = 0, off = -1;
        const WCHAR *bad = L"CN=Ok, BADKEY=1";
        const WCHAR *ep = NULL;
        ok_q = CertStrToNameW(X509_ASN_ENCODING, L"CN=Test, O=\"A, B\"", CERT_X500_NAME_STR, NULL, NULL, &cb, NULL);
        if (ok_q && cb <= sizeof der) {
            ok_e = CertStrToNameW(X509_ASN_ENCODING, L"CN=Test, O=\"A, B\"", CERT_X500_NAME_STR, NULL, der, &cb, NULL);
            if (ok_e) {
                CERT_NAME_BLOB nb = { cb, der };
                n0 = CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, NULL, 0);
                CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, s1, 128);
                CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_SIMPLE_NAME_STR, s2, 128);
                CertNameToStrW(X509_ASN_ENCODING, &nb,
                               CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG | CERT_NAME_STR_SEMICOLON_FLAG,
                               s3, 128);
                has_o = (wcsstr(s1, L"O=") != NULL);
                has_test = (wcsstr(s2, L"Test") != NULL);
                has_semi = (wcschr(s3, L';') != NULL);
            }
        }
        SetLastError(0); ok_nw = CertStrToNameW(X509_ASN_ENCODING, NULL, CERT_X500_NAME_STR, NULL, der2, &cbw, NULL); ew = GetLastError();
        SetLastError(0); ok_na = CertStrToNameA(X509_ASN_ENCODING, NULL, CERT_X500_NAME_STR, NULL, der2, &cba, NULL); ea = GetLastError();
        SetLastError(0); ok_b = CertStrToNameW(X509_ASN_ENCODING, bad, CERT_X500_NAME_STR, NULL, der2, &cbb, &ep); eb = GetLastError();
        if (ep && ep >= bad) off = (int)(ep - bad);
        g_ret = 1; g_err = 0;
        ROW("enc=%d/%d/%lu str=%lu/%d/%d/%d nw=%d/%lu/%lu na=%d/%lu/%lu bad=%d/%08lX/%d",
            ok_q != 0, ok_e != 0, (unsigned long)cb, (unsigned long)n0, has_o, has_test, has_semi,
            ok_nw != 0, (unsigned long)cbw, (unsigned long)ew,
            ok_na != 0, (unsigned long)cba, (unsigned long)ea,
            ok_b != 0, (unsigned long)eb, off);
    }

    if (CASE("S122-CSN-36.cert_selfsign_timevalidity_find")) {
        BYTE der[128];
        DWORD cb = sizeof der, e_miss = 0, e_null = 0;
        CERT_NAME_BLOB subj;
        SYSTEMTIME st_nb = { 2025, 1, 0, 1, 0, 0, 0, 0 };
        SYSTEMTIME st_na = { 2027, 1, 0, 1, 0, 0, 0, 0 };
        SYSTEMTIME st_pre = { 2024, 1, 0, 1, 0, 0, 0, 0 };
        SYSTEMTIME st_post = { 2028, 1, 0, 1, 0, 0, 0, 0 };
        FILETIME ft_pre, ft_post;
        PCCERT_CONTEXT cc = NULL, f_any = NULL, f_sub = NULL, f_miss = NULL, f_null = NULL;
        LONG tv_pre = 99, tv_nb = 99, tv_na = 99, tv_post = 99;
        HCERTSTORE st;
        CertStrToNameW(X509_ASN_ENCODING, L"CN=S122SelfSign", CERT_X500_NAME_STR, NULL, der, &cb, NULL);
        subj.cbData = cb; subj.pbData = der;
        cc = CertCreateSelfSignCertificate(0, &subj, CERT_CREATE_SELFSIGN_NO_SIGN | CERT_CREATE_SELFSIGN_NO_KEY_INFO,
                                           NULL, NULL, &st_nb, &st_na, NULL);
        if (cc) {
            SystemTimeToFileTime(&st_pre, &ft_pre);
            SystemTimeToFileTime(&st_post, &ft_post);
            tv_pre = CertVerifyTimeValidity(&ft_pre, cc->pCertInfo);
            tv_nb = CertVerifyTimeValidity(&cc->pCertInfo->NotBefore, cc->pCertInfo);
            tv_na = CertVerifyTimeValidity(&cc->pCertInfo->NotAfter, cc->pCertInfo);
            tv_post = CertVerifyTimeValidity(&ft_post, cc->pCertInfo);
            st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
            if (st) {
                CertAddCertificateContextToStore(st, cc, CERT_STORE_ADD_ALWAYS, NULL);
                f_any = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_ANY, NULL, NULL);
                f_sub = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"s122self", NULL);
                SetLastError(0);
                f_miss = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"NOPE", NULL);
                e_miss = GetLastError();
                SetLastError(0);
                f_null = CertFindCertificateInStore(NULL, X509_ASN_ENCODING, 0, CERT_FIND_ANY, NULL, NULL);
                e_null = GetLastError();
                if (f_any) CertFreeCertificateContext(f_any);
                if (f_sub) CertFreeCertificateContext(f_sub);
                if (f_miss) CertFreeCertificateContext(f_miss);
                if (f_null) CertFreeCertificateContext(f_null);
                CertCloseStore(st, 0);
            }
            CertFreeCertificateContext(cc);
        }
        g_ret = 1; g_err = 0;
        ROW("cr=%d tv=%ld/%ld/%ld/%ld find=%d/%d/%d/%08lX/%d/%08lX",
            cc != NULL, (long)tv_pre, (long)tv_nb, (long)tv_na, (long)tv_post,
            f_any != NULL, f_sub != NULL, f_miss == NULL, (unsigned long)e_miss,
            f_null == NULL, (unsigned long)e_null);
    }

    if (CASE("S122-CSN-37.crypt_encode_decode_object_ex")) {
        CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, TRUE, 3 };
        DWORD cb = 0, cb_sm = 2, cbe = 0, cbd = 0, e_sm = 0, e_unk = 0;
        BYTE tmp[4], *enc = NULL;
        CERT_BASIC_CONSTRAINTS2_INFO *dec = NULL;
        BOOL r_q, r_sm, r_ae, r_ad = 0, r_unk;
        int dec_ok = 0;
        r_q = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, 0, NULL, NULL, &cb);
        SetLastError(0);
        r_sm = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, 0, NULL, tmp, &cb_sm);
        e_sm = GetLastError();
        r_ae = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, CRYPT_ENCODE_ALLOC_FLAG, NULL, &enc, &cbe);
        if (r_ae && enc) {
            r_ad = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, enc, cbe,
                                       CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &cbd);
            if (r_ad && dec)
                dec_ok = (dec->fCA == 1 && dec->fPathLenConstraint == 1 && dec->dwPathLenConstraint == 3);
        }
        SetLastError(0);
        {
            DWORD cb_unk = 0;
            r_unk = CryptEncodeObjectEx(X509_ASN_ENCODING, "1.2.3.4.5.6.9999", &bc, 0, NULL, NULL, &cb_unk);
        }
        e_unk = GetLastError();
        if (enc) LocalFree(enc);
        if (dec) LocalFree(dec);
        g_ret = 1; g_err = 0;
        ROW("q=%d/%lu sm=%d/%lu/%d ae=%d/%d ad=%d/%d unk=%d/%lu",
            r_q != 0, (unsigned long)cb, r_sm != 0, (unsigned long)e_sm, cb_sm == cb,
            r_ae != 0, cbe == cb, r_ad != 0, dec_ok, r_unk != 0, (unsigned long)e_unk);
    }

    if (CASE("S122-CSN-38.gettokeninformation_size_matrix")) {
        HANDLE tok = NULL;
        DWORD n = 0, e_u = 0, e_g = 0, e_il = 0, e_el = 0, e_et = 0, e_sid = 0, e_st = 0, e_bad = 0, e_badh = 0;
        int ok_el = 0, ok_u = 0, ok_il = 0;
        BYTE buf[512];
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            SetLastError(0); GetTokenInformation(tok, TokenUser, NULL, 0, &n); e_u = GetLastError();
            SetLastError(0); GetTokenInformation(tok, TokenGroups, NULL, 0, &n); e_g = GetLastError();
            SetLastError(0); GetTokenInformation(tok, TokenIntegrityLevel, NULL, 0, &n); e_il = GetLastError();
            SetLastError(0); GetTokenInformation(tok, TokenElevation, NULL, 0, &n); e_el = GetLastError();
            SetLastError(0); GetTokenInformation(tok, TokenElevationType, NULL, 0, &n); e_et = GetLastError();
            SetLastError(0); GetTokenInformation(tok, TokenSessionId, NULL, 0, &n); e_sid = GetLastError();
            SetLastError(0); GetTokenInformation(tok, TokenStatistics, NULL, 0, &n); e_st = GetLastError();
            {
                TOKEN_ELEVATION te;
                ok_el = GetTokenInformation(tok, TokenElevation, &te, sizeof te, &n) != 0;
            }
            if (GetTokenInformation(tok, TokenUser, buf, sizeof buf, &n))
                ok_u = IsValidSid(((TOKEN_USER *)buf)->User.Sid) != 0;
            if (GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof buf, &n))
                ok_il = IsValidSid(((TOKEN_MANDATORY_LABEL *)buf)->Label.Sid) != 0;
            SetLastError(0); GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)999, NULL, 0, &n); e_bad = GetLastError();
            CloseHandle(tok);
        }
        SetLastError(0);
        GetTokenInformation((HANDLE)(ULONG_PTR)0x12340, TokenElevation, NULL, 0, &n);
        e_badh = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("q=%lu/%lu/%lu/%lu/%lu/%lu/%lu rd=%d/%d/%d bad=%lu/%lu",
            (unsigned long)e_u, (unsigned long)e_g, (unsigned long)e_il, (unsigned long)e_el,
            (unsigned long)e_et, (unsigned long)e_sid, (unsigned long)e_st,
            ok_el, ok_u, ok_il, (unsigned long)e_bad, (unsigned long)e_badh);
    }

    if (CASE("S122-CSN-39.checktokenmembership_primary_imp_ex")) {
        typedef BOOL (WINAPI *p_ctmex)(HANDLE, PSID, DWORD, PBOOL);
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        HMODULE av = GetModuleHandleW(L"advapi32.dll");
        p_ctmex fn_ex = kb ? (p_ctmex)GET(kb, "CheckTokenMembershipEx") : NULL;
        PSID sw = NULL, sb = NULL;
        HANDLE ptok = NULL, itok = NULL;
        BOOL r1 = 0, m1 = 0, r2 = 0, m2 = 0, r_pri = 0, m3 = 0, r_imp = 0, m4 = 0, r_null = 0, r_ex = 0, m5 = 0;
        DWORD e_pri = 0, e_null = 0, e_ex = 0;
        if (!fn_ex && av) fn_ex = (p_ctmex)GET(av, "CheckTokenMembershipEx");
        ConvertStringSidToSidW(L"S-1-1-0", &sw);
        ConvertStringSidToSidW(L"S-1-5-21-1-2-3-99999", &sb);
        r1 = CheckTokenMembership(NULL, sw, &m1);
        r2 = CheckTokenMembership(NULL, sb, &m2);
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &ptok)) {
            SetLastError(0); r_pri = CheckTokenMembership(ptok, sw, &m3); e_pri = GetLastError();
            if (DuplicateToken(ptok, SecurityIdentification, &itok)) {
                r_imp = CheckTokenMembership(itok, sw, &m4);
                CloseHandle(itok);
            }
            CloseHandle(ptok);
        }
        SetLastError(0); r_null = CheckTokenMembership(NULL, sw, NULL); e_null = GetLastError();
        if (fn_ex) {
            SetLastError(0); r_ex = fn_ex(NULL, sw, 0x10, &m5); e_ex = GetLastError();
        }
        if (sw) LocalFree(sw);
        if (sb) LocalFree(sb);
        g_ret = 1; g_err = 0;
        ROW("null=%d/%d/%d/%d pri=%d/%lu imp=%d/%d isnull=%d/%lu exbad=%d/%lu",
            r1 != 0, m1 != 0, r2 != 0, m2 != 0,
            r_pri != 0, (unsigned long)e_pri, r_imp != 0, m4 != 0,
            r_null != 0, (unsigned long)e_null, r_ex != 0, (unsigned long)e_ex);
    }

    if (CASE("S122-CSN-40.sd_null_absent_empty_dacl")) {
        SECURITY_DESCRIPTOR sd;
        BYTE ab[64];
        PACL pa;
        BOOL pres, def, r_rev2, r_init, g0, s1, g1, s2, g2, s3, g3, s_null;
        DWORD e_rev2 = 0, e_null = 0;
        int pres0 = 0, def0 = 0, pa0_kept = 0, pres1 = 0, pa1_null = 0, def1 = 0, pa2_eq = 0;
        int pres3 = 0, def3 = 0, pa3_kept = 0;
        char eb[16];
        SetLastError(0); r_rev2 = InitializeSecurityDescriptor(&sd, 2); e_rev2 = GetLastError();
        r_init = InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        (void)r_init;
        pa = (PACL)(ULONG_PTR)0xDEAD; pres = 1; def = 1;
        g0 = GetSecurityDescriptorDacl(&sd, &pres, &pa, &def);
        pres0 = pres != 0; def0 = def != 0; pa0_kept = (pa == (PACL)(ULONG_PTR)0xDEAD);

        s1 = SetSecurityDescriptorDacl(&sd, TRUE, NULL, TRUE);
        pa = (PACL)(ULONG_PTR)0xDEAD; pres = 0; def = 0;
        g1 = GetSecurityDescriptorDacl(&sd, &pres, &pa, &def);
        pres1 = pres != 0; pa1_null = (pa == NULL); def1 = def != 0;

        InitializeAcl((PACL)ab, sizeof ab, ACL_REVISION);
        s2 = SetSecurityDescriptorDacl(&sd, TRUE, (PACL)ab, FALSE);
        pa = NULL; pres = 0; def = 1;
        g2 = GetSecurityDescriptorDacl(&sd, &pres, &pa, &def);
        pa2_eq = (g2 && pres && pa == (PACL)ab && !def);

        s3 = SetSecurityDescriptorDacl(&sd, FALSE, (PACL)ab, TRUE);
        pa = (PACL)(ULONG_PTR)0xBEEF; pres = 1; def = 1;
        g3 = GetSecurityDescriptorDacl(&sd, &pres, &pa, &def);
        pres3 = pres != 0; def3 = def != 0; pa3_kept = (pa == (PACL)(ULONG_PTR)0xBEEF);

        SetLastError(S122_SENTINEL);
        s_null = SetSecurityDescriptorDacl(NULL, TRUE, NULL, FALSE);
        e_null = GetLastError();
        (void)g1; (void)g3;
        g_ret = 1; g_err = 0;
        ROW("rev2=%d/%lu abs=%d/%d/%d/%d nulld=%d/%d/%d/%d emp=%d/%d clr=%d/%d/%d/%d sdnull=%d/%s",
            r_rev2 != 0, (unsigned long)e_rev2,
            g0 != 0, pres0, def0, pa0_kept,
            s1 != 0, pres1, pa1_null, def1,
            s2 != 0, pa2_eq,
            s3 != 0, pres3, def3, pa3_kept,
            s_null != 0, fmt_err(e_null, eb));
    }

    if (CASE("S122-CSN-41.sd_selfrelative_absolute_sddl")) {
        PSECURITY_DESCRIPTOR sd1 = NULL, sd_nac = NULL, sd_bad = NULL;
        ULONG sz1 = 0;
        BOOL ok1, valid = 0, len_eq = 0, s_rel = 0, m_rel = 0, m_abs = 0, m_sr = 0;
        DWORD e_srel = 0, e_mrel = 0, q_abs_e = 0, e_rev2 = 0;
        int nac_ok = 0;
        BYTE buf[512], b_sd[256], b_dacl[256], b_sacl[256], b_own[128], b_grp[128], b_sr[512];
        ok1 = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:SYG:BAD:P(A;;GA;;;SY)(A;;GR;;;WD)", SDDL_REVISION_1, &sd1, &sz1);
        if (ok1 && sd1) {
            DWORD rlen = sizeof buf, sds = 0, ds = 0, ss = 0, os = 0, gs = 0, srlen = sizeof b_sr;
            valid = IsValidSecurityDescriptor(sd1) != 0;
            len_eq = (GetSecurityDescriptorLength(sd1) == sz1);
            SetLastError(0); s_rel = SetSecurityDescriptorDacl(sd1, TRUE, NULL, FALSE); e_srel = GetLastError();
            SetLastError(0); m_rel = MakeSelfRelativeSD(sd1, buf, &rlen); e_mrel = GetLastError();
            SetLastError(0);
            MakeAbsoluteSD(sd1, NULL, &sds, NULL, &ds, NULL, &ss, NULL, &os, NULL, &gs);
            q_abs_e = GetLastError();
            sds = sizeof b_sd; ds = sizeof b_dacl; ss = sizeof b_sacl; os = sizeof b_own; gs = sizeof b_grp;
            m_abs = MakeAbsoluteSD(sd1, b_sd, &sds, (PACL)b_dacl, &ds, (PACL)b_sacl, &ss, (PSID)b_own, &os, (PSID)b_grp, &gs);
            if (m_abs) m_sr = MakeSelfRelativeSD(b_sd, b_sr, &srlen);
            LocalFree(sd1);
        }
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:NO_ACCESS_CONTROL", SDDL_REVISION_1, &sd_nac, NULL) && sd_nac) {
            BOOL pr = 0, df = 0; PACL pa = (PACL)(ULONG_PTR)1;
            if (GetSecurityDescriptorDacl(sd_nac, &pr, &pa, &df))
                nac_ok = (pr && pa == NULL);
            LocalFree(sd_nac);
        }
        SetLastError(0);
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:", 2, &sd_bad, NULL) && sd_bad)
            LocalFree(sd_bad);
        e_rev2 = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("sddl=%d/%d/%d rej=%d/%lu/%d/%lu rt=%lu/%d/%d nac=%d rev2=%lu",
            ok1 != 0, valid, len_eq, s_rel != 0, (unsigned long)e_srel, m_rel != 0, (unsigned long)e_mrel,
            (unsigned long)q_abs_e, m_abs != 0, m_sr != 0, nac_ok, (unsigned long)e_rev2);
    }

    if (CASE("S122-CSN-42.ncrypt_ephemeral_ecdsa_p256")) {
        typedef LONG (WINAPI *p_osp)(ULONG_PTR *, LPCWSTR, DWORD);
        typedef LONG (WINAPI *p_cpk)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
        typedef LONG (WINAPI *p_fin)(ULONG_PTR, DWORD);
        typedef LONG (WINAPI *p_gp)(ULONG_PTR, LPCWSTR, PBYTE, DWORD, DWORD *, DWORD);
        typedef LONG (WINAPI *p_sh)(ULONG_PTR, void *, PBYTE, DWORD, PBYTE, DWORD, DWORD *, DWORD);
        typedef LONG (WINAPI *p_vs)(ULONG_PTR, void *, PBYTE, DWORD, PBYTE, DWORD, DWORD);
        typedef LONG (WINAPI *p_fo)(ULONG_PTR);
        HMODULE nm = LoadLibraryW(L"ncrypt.dll");
        LONG s_op = -1, s_null = -1, s_badf = -1, s_cr = -1, s_fin = -1, s_sign = -1, s_ver = -1, s_badv = -1;
        int alg_ok = 0;
        DWORD siglen = 0;
        if (nm) {
            p_osp fn_op = (p_osp)GET(nm, "NCryptOpenStorageProvider");
            p_cpk fn_cr = (p_cpk)GET(nm, "NCryptCreatePersistedKey");
            p_fin fn_fin = (p_fin)GET(nm, "NCryptFinalizeKey");
            p_gp fn_gp = (p_gp)GET(nm, "NCryptGetProperty");
            p_sh fn_sh = (p_sh)GET(nm, "NCryptSignHash");
            p_vs fn_vs = (p_vs)GET(nm, "NCryptVerifySignature");
            p_fo fn_fo = (p_fo)GET(nm, "NCryptFreeObject");
            ULONG_PTR prov = 0, key = 0, kbad = 0;
            if (fn_op && fn_cr && fn_fin && fn_gp && fn_sh && fn_vs && fn_fo) {
                s_op = fn_op(&prov, L"Microsoft Software Key Storage Provider", 0);
                if (s_op == 0 && prov) {
                    s_null = fn_cr(prov, &kbad, NULL, NULL, 0, 0);
                    if (kbad) { fn_fo(kbad); kbad = 0; }
                    s_badf = fn_cr(prov, &kbad, L"ECDSA_P256", NULL, 0, 0x8000);
                    if (kbad) { fn_fo(kbad); kbad = 0; }
                    s_cr = fn_cr(prov, &key, L"ECDSA_P256", NULL, 0, 0);
                    if (s_cr == 0 && key) {
                        WCHAR aname[64] = { 0 };
                        DWORD cb = 0;
                        BYTE hash32[32], sig[128];
                        memset(hash32, 0x5A, sizeof hash32);
                        s_fin = fn_fin(key, 0);
                        if (fn_gp(key, L"Algorithm Name", (PBYTE)aname, sizeof aname, &cb, 0) == 0)
                            alg_ok = (wcscmp(aname, L"ECDSA_P256") == 0);
                        s_sign = fn_sh(key, NULL, hash32, 32, sig, sizeof sig, &siglen, 0);
                        if (s_sign == 0 && siglen > 0) {
                            s_ver = fn_vs(key, NULL, hash32, 32, sig, siglen, 0);
                            sig[0] ^= 1;
                            s_badv = fn_vs(key, NULL, hash32, 32, sig, siglen, 0);
                        }
                        fn_fo(key);
                    }
                    fn_fo(prov);
                }
            }
            FreeLibrary(nm);
        }
        g_ret = 1; g_err = 0;
        ROW("open=%08lX null=%08lX badf=%08lX key=%08lX/%08lX/%d sign=%08lX/%lu ver=%08lX/%08lX",
            (unsigned long)s_op, (unsigned long)s_null, (unsigned long)s_badf,
            (unsigned long)s_cr, (unsigned long)s_fin, alg_ok,
            (unsigned long)s_sign, (unsigned long)siglen, (unsigned long)s_ver, (unsigned long)s_badv);
    }
}

/* ============================================================================
 * Group 5: csn_nls (S122-CSN-43 .. S122-CSN-52)
 * ============================================================================ */
static void grp_csn_nls(int arg)
{
    (void)arg;

    if (CASE("S122-CSN-43.date_time_format_ex")) {
        typedef int (WINAPI *p_dfex)(LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int, LPCWSTR);
        typedef int (WINAPI *p_tfex)(LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
        p_dfex fn_df = (p_dfex)GET(g_k32, "GetDateFormatEx");
        p_tfex fn_tf = (p_tfex)GET(g_k32, "GetTimeFormatEx");
        SYSTEMTIME st = { 2026, 6, 1, 15, 14, 5, 9, 0 };
        SYSTEMTIME st60 = st;
        WCHAR b1[64] = { 0 }, b2[64] = { 0 }, b3[64] = { 0 }, b4[64] = { 0 }, b5[64] = { 0 };
        char t24_s[32];
        int d_inv = 0, d_def = 0, d_conf = 0, d_cal = 0, t_24 = 0, t_unk = 0, t_s60 = 0;
        DWORD e_dc = 0, e_cal = 0, e_tunk = 0, e_s60 = 0;
        st60.wSecond = 60;
        if (fn_df && fn_tf) {
            d_inv = fn_df(L"", DATE_SHORTDATE, &st, NULL, b1, 64, NULL);
            d_def = fn_df(NULL, DATE_LONGDATE, &st, NULL, b2, 64, NULL);
            SetLastError(0); d_conf = fn_df(L"en-US", DATE_LONGDATE, &st, L"yyyy", b3, 64, NULL); e_dc = GetLastError();
            SetLastError(0); d_cal = fn_df(L"en-US", 0, &st, L"yyyy", b3, 64, L"cal"); e_cal = GetLastError();
            t_24 = fn_tf(L"en-US", TIME_FORCE24HOURFORMAT | TIME_NOSECONDS, &st, NULL, b4, 64);
            SetLastError(0); t_unk = fn_tf(L"en-US", 0x100, &st, NULL, b5, 64); e_tunk = GetLastError();
            SetLastError(0); t_s60 = fn_tf(L"en-US", 0, &st60, L"HH:mm:ss", b5, 64); e_s60 = GetLastError();
        }
        w_to_ascii(b4, t24_s, sizeof t24_s);
        g_ret = 1; g_err = 0;
        ROW("dinv=%d/%d ddef=%d dconf=%d/%lu dcal=%d/%lu t24=%d/%s tunk=%d/%lu s60=%d/%lu",
            d_inv, wcscmp(b1, L"06/15/2026") == 0, d_def > 0,
            d_conf, (unsigned long)e_dc, d_cal, (unsigned long)e_cal,
            t_24, t24_s, t_unk, (unsigned long)e_tunk, t_s60, (unsigned long)e_s60);
    }

    if (CASE("S122-CSN-44.number_currency_format_ex")) {
        typedef int (WINAPI *p_nfex)(LPCWSTR, DWORD, LPCWSTR, const NUMBERFMTW *, LPWSTR, int);
        typedef int (WINAPI *p_cfex)(LPCWSTR, DWORD, LPCWSTR, const CURRENCYFMTW *, LPWSTR, int);
        p_nfex fn_nf = (p_nfex)GET(g_k32, "GetNumberFormatEx");
        p_cfex fn_cf = (p_cfex)GET(g_k32, "GetCurrencyFormatEx");
        WCHAR b1[64] = { 0 }, b2[64] = { 0 }, b3[64] = { 0 }, b4[64] = { 0 }, bc[64] = { 0 };
        WCHAR sep_dec[2] = L".", sep_th[2] = L",";
        NUMBERFMTW nf;
        char s1[64], s2[64], s4[64], sc[64];
        int n1 = 0, n2 = 0, n_zz = 0, nq = 0, nc = 0;
        DWORD e_zz = 0, e_plus = 0, e_dot = 0, e_sp = 0, e_emp = 0, e_fl = 0;
        nf.NumDigits = 2; nf.LeadingZero = 1; nf.Grouping = 32;
        nf.lpDecimalSep = sep_dec; nf.lpThousandSep = sep_th; nf.NegativeOrder = 0;
        if (fn_nf && fn_cf) {
            n1 = fn_nf(L"en-US", 0, L"-1234567.895", NULL, b1, 64);
            n2 = fn_nf(L"", 0, L"1234.5", NULL, b2, 64);
            SetLastError(0); n_zz = fn_nf(L"zz-ZZ", 0, L"123", NULL, b3, 64); e_zz = GetLastError();
            nq = fn_nf(L"en-US", 0, L"-1234567.5", &nf, NULL, 0);
            fn_nf(L"en-US", 0, L"-1234567.5", &nf, b4, 64);
            SetLastError(0); fn_nf(L"en-US", 0, L"+12", NULL, b3, 64); e_plus = GetLastError();
            SetLastError(0); fn_nf(L"en-US", 0, L"12.3.4", NULL, b3, 64); e_dot = GetLastError();
            SetLastError(0); fn_nf(L"en-US", 0, L" 12", NULL, b3, 64); e_sp = GetLastError();
            SetLastError(0); fn_nf(L"en-US", 0, L"", NULL, b3, 64); e_emp = GetLastError();
            SetLastError(0); fn_nf(L"en-US", LOCALE_NOUSEROVERRIDE, L"12", &nf, b3, 64); e_fl = GetLastError();
            nc = fn_cf(L"en-US", 0, L"-12.5", NULL, bc, 64);
        }
        w_to_ascii(b1, s1, sizeof s1); w_to_ascii(b2, s2, sizeof s2);
        w_to_ascii(b4, s4, sizeof s4); w_to_ascii(bc, sc, sizeof sc);
        g_ret = 1; g_err = 0;
        ROW("us=%d/%s inv=%d/%s zz=%d/%lu cust=%d/%s bad=%lu/%lu/%lu/%lu/%lu cur=%d/%s",
            n1, s1, n2, s2, n_zz, (unsigned long)e_zz, nq, s4,
            (unsigned long)e_plus, (unsigned long)e_dot, (unsigned long)e_sp,
            (unsigned long)e_emp, (unsigned long)e_fl, nc, sc);
    }

    if (CASE("S122-CSN-45.lcmapstringex_transforms")) {
        typedef int (WINAPI *p_lcm)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, void *, LPARAM);
        p_lcm fn = (p_lcm)GET(g_k32, "LCMapStringEx");
        static const WCHAR w_hira[3] = { 0x3042, 0x3044, 0 };
        WCHAR b1[32] = { 0 }, b2[32] = { 0 }, fw[8] = { 0 }, hw[8] = { 0 }, kat[8] = { 0 }, hir[8] = { 0 };
        WCHAR tr_u[4] = { 0 }, tr_l[4] = { 0 };
        int tc_en = 0, tc_inv = 0, fw_ok = 0, hw_ok = 0, kat_ok = 0, hir_ok = 0, sk_n = 0, r_bad = 0;
        DWORD e_bad = 0;
        if (fn) {
            fn(L"en-US", 0x300 /* TITLECASE */, L"hello world", -1, b1, 32, NULL, NULL, 0);
            tc_en = (wcscmp(b1, L"Hello World") == 0);
            fn(L"", 0x300, L"hello", -1, b2, 32, NULL, NULL, 0);
            tc_inv = (wcscmp(b2, L"hello") == 0);
            fn(L"tr-TR", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, L"i", 1, tr_u, 4, NULL, NULL, 0);
            fn(L"tr-TR", LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING, L"I", 1, tr_l, 4, NULL, NULL, 0);
            fn(L"en-US", LCMAP_FULLWIDTH, L"AB1", 3, fw, 8, NULL, NULL, 0);
            fw_ok = (fw[0] == 0xFF21 && fw[2] == 0xFF11);
            fn(L"en-US", LCMAP_HALFWIDTH, fw, 3, hw, 8, NULL, NULL, 0);
            hw_ok = (hw[0] == L'A' && hw[1] == L'B' && hw[2] == L'1');
            fn(L"ja-JP", LCMAP_KATAKANA, w_hira, 2, kat, 8, NULL, NULL, 0);
            kat_ok = (kat[0] == 0x30A2 && kat[1] == 0x30A4);
            fn(L"ja-JP", LCMAP_HIRAGANA, kat, 2, hir, 8, NULL, NULL, 0);
            hir_ok = (hir[0] == 0x3042 && hir[1] == 0x3044);
            sk_n = fn(L"en-US", LCMAP_SORTKEY, L"abc", -1, NULL, 0, NULL, NULL, 0);
            SetLastError(0);
            r_bad = fn(L"en-US", LCMAP_HALFWIDTH | LCMAP_FULLWIDTH, L"a", 1, b1, 8, NULL, NULL, 0);
            e_bad = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("tc=%d/%d tr=%04X/%04X wid=%d/%d kana=%d/%d sk=%d bad=%d/%lu",
            tc_en, tc_inv, (unsigned)tr_u[0], (unsigned)tr_l[0],
            fw_ok, hw_ok, kat_ok, hir_ok, sk_n > 0, r_bad, (unsigned long)e_bad);
    }

    if (CASE("S122-CSN-46.comparestringex_collation_flags")) {
        typedef int (WINAPI *p_cse)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, void *, void *, LPARAM);
        p_cse fn = (p_cse)GET(g_k32, "CompareStringEx");
        static const WCHAR w_eacute[2] = { 0x00E9, 0 };
        int c_ws = 0, c_ss = 0, c_d0 = 0, c_dn = 0, c_ns = 0, c_sym = 0, c_tr0 = 0, c_trl = 0, c_a = 0, c_lp = 0;
        DWORD ea = 0, elp = 0;
        if (fn) {
            c_ws = fn(L"en-US", 0, L"co-op", -1, L"coap", -1, NULL, NULL, 0);
            c_ss = fn(L"en-US", SORT_STRINGSORT, L"co-op", -1, L"coap", -1, NULL, NULL, 0);
            c_d0 = fn(L"en-US", 0, L"a2", -1, L"a10", -1, NULL, NULL, 0);
            c_dn = fn(L"en-US", 0x8 /* SORT_DIGITSASNUMBERS */, L"a2", -1, L"a10", -1, NULL, NULL, 0);
            c_ns = fn(L"en-US", NORM_IGNORENONSPACE, L"e", -1, w_eacute, -1, NULL, NULL, 0);
            c_sym = fn(L"en-US", NORM_IGNORESYMBOLS, L"a-b!", -1, L"ab", -1, NULL, NULL, 0);
            c_tr0 = fn(L"tr-TR", NORM_IGNORECASE, L"i", -1, L"I", -1, NULL, NULL, 0);
            c_trl = fn(L"tr-TR", 0x10 /* LINGUISTIC_IGNORECASE */, L"i", -1, L"I", -1, NULL, NULL, 0);
            SetLastError(0); c_lp = fn(L"en-US", 0, L"a", 1, L"a", 1, NULL, NULL, 1); elp = GetLastError();
        }
        SetLastError(0); c_a = CompareStringA(0x0409, 0x8, "a2", -1, "a10", -1); ea = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("hy=%d/%d dig=%d/%d ns=%d sym=%d tr=%d/%d cmpa=%d/%lu lp=%d/%lu",
            c_ws, c_ss, c_d0, c_dn, c_ns, c_sym, c_tr0, c_trl,
            c_a, (unsigned long)ea, c_lp, (unsigned long)elp);
    }

    if (CASE("S122-CSN-47.systemtime_filetime_boundaries")) {
        SYSTEMTIME st_ep = { 1601, 1, 0, 1, 0, 0, 0, 0 }, st_rt = { 0 };
        SYSTEMTIME st_1600 = { 1600, 12, 0, 31, 0, 0, 0, 0 };
        SYSTEMTIME st_25 = { 2025, 2, 0, 29, 0, 0, 0, 0 };
        SYSTEMTIME st_1900 = { 1900, 2, 0, 29, 0, 0, 0, 0 };
        SYSTEMTIME st_h24 = { 2026, 6, 0, 15, 24, 0, 0, 0 };
        SYSTEMTIME st_m60 = { 2026, 6, 0, 15, 0, 60, 0, 0 };
        SYSTEMTIME st_s60 = { 2026, 6, 0, 15, 0, 0, 60, 0 };
        SYSTEMTIME st_ms = { 2026, 6, 0, 15, 0, 0, 0, 1000 };
        SYSTEMTIME st_24 = { 2024, 2, 0, 29, 0, 0, 0, 0 };
        SYSTEMTIME st_2000 = { 2000, 2, 0, 29, 0, 0, 0, 0 };
        SYSTEMTIME st_dow = { 2026, 6, 99, 15, 0, 0, 0, 0 };
        FILETIME ft = { 0, 0 }, neg = { 0, 0x80000000u };
        BOOL ok_ep, r_1600, r_25, r_1900, r_h24, r_m60, r_s60, r_ms, r_24, r_2000, r_dow, r_neg;
        int ft0 = 0, dow1 = 0, dow_ok = 0;
        DWORD e_neg = 0;
        ok_ep = SystemTimeToFileTime(&st_ep, &ft);
        ft0 = (ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0);
        if (FileTimeToSystemTime(&ft, &st_rt)) dow1 = (st_rt.wDayOfWeek == 1);
        r_1600 = SystemTimeToFileTime(&st_1600, &ft);
        r_25 = SystemTimeToFileTime(&st_25, &ft);
        r_1900 = SystemTimeToFileTime(&st_1900, &ft);
        r_h24 = SystemTimeToFileTime(&st_h24, &ft);
        r_m60 = SystemTimeToFileTime(&st_m60, &ft);
        r_s60 = SystemTimeToFileTime(&st_s60, &ft);
        r_ms = SystemTimeToFileTime(&st_ms, &ft);
        r_24 = SystemTimeToFileTime(&st_24, &ft);
        r_2000 = SystemTimeToFileTime(&st_2000, &ft);
        r_dow = SystemTimeToFileTime(&st_dow, &ft);
        if (r_dow && FileTimeToSystemTime(&ft, &st_rt)) dow_ok = (st_rt.wDayOfWeek == 1);
        SetLastError(0); r_neg = FileTimeToSystemTime(&neg, &st_rt); e_neg = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("ep=%d/%d/%d rej=%d/%d/%d/%d/%d/%d/%d acc=%d/%d/%d neg=%d/%lu",
            ok_ep != 0, ft0, dow1,
            r_1600 != 0, r_25 != 0, r_1900 != 0, r_h24 != 0, r_m60 != 0, r_s60 != 0, r_ms != 0,
            r_24 != 0, r_2000 != 0, dow_ok, r_neg != 0, (unsigned long)e_neg);
    }

    if (CASE("S122-CSN-48.tz_dst_rules_and_localfiletime")) {
        typedef DWORD (WINAPI *p_gdtzi)(DYNAMIC_TIME_ZONE_INFORMATION *);
        p_gdtzi fn_dtzi = (p_gdtzi)GET(g_k32, "GetDynamicTimeZoneInformation");
        TIME_ZONE_INFORMATION tz_fix, tz_dst, tz_bad, tzi;
        DYNAMIC_TIME_ZONE_INFORMATION dtzi;
        SYSTEMTIME u1 = { 2026, 6, 1, 15, 10, 0, 0, 0 }, l1 = { 0 };
        SYSTEMTIME uw = { 2026, 1, 4, 15, 12, 0, 0, 0 }, lw = { 0 }, bw = { 0 };
        SYSTEMTIME us = { 2026, 7, 3, 15, 12, 0, 0, 0 }, ls = { 0 }, bs = { 0 };
        SYSTEMTIME upre = { 2026, 10, 0, 25, 0, 30, 0, 0 }, lpre = { 0 };
        SYSTEMTIME upst = { 2026, 10, 0, 25, 1, 30, 0, 0 }, lpst = { 0 };
        BOOL r_bad;
        DWORD e_bad = 0, g1, g2 = TIME_ZONE_ID_INVALID;
        FILETIME ft1 = { 0, 0 }, ftl = { 0, 0 }, ft2 = { 0, 0 };
        int rt_ok = 0;
        memset(&tz_fix, 0, sizeof tz_fix);
        tz_fix.Bias = -120; tz_fix.StandardBias = -30;
        SystemTimeToTzSpecificLocalTime(&tz_fix, &u1, &l1);

        memset(&tz_dst, 0, sizeof tz_dst);
        tz_dst.Bias = -60; tz_dst.StandardBias = 0; tz_dst.DaylightBias = -60;
        tz_dst.DaylightDate.wMonth = 3; tz_dst.DaylightDate.wDay = 5; tz_dst.DaylightDate.wDayOfWeek = 0; tz_dst.DaylightDate.wHour = 2;
        tz_dst.StandardDate.wMonth = 10; tz_dst.StandardDate.wDay = 5; tz_dst.StandardDate.wDayOfWeek = 0; tz_dst.StandardDate.wHour = 3;
        SystemTimeToTzSpecificLocalTime(&tz_dst, &uw, &lw);
        TzSpecificLocalTimeToSystemTime(&tz_dst, &lw, &bw);
        SystemTimeToTzSpecificLocalTime(&tz_dst, &us, &ls);
        TzSpecificLocalTimeToSystemTime(&tz_dst, &ls, &bs);
        SystemTimeToTzSpecificLocalTime(&tz_dst, &upre, &lpre);
        SystemTimeToTzSpecificLocalTime(&tz_dst, &upst, &lpst);

        tz_bad = tz_dst; tz_bad.DaylightDate.wMonth = 13;
        SetLastError(0); r_bad = SystemTimeToTzSpecificLocalTime(&tz_bad, &uw, &lw); e_bad = GetLastError();
        g1 = GetTimeZoneInformation(&tzi);
        if (fn_dtzi) g2 = fn_dtzi(&dtzi);
        if (SystemTimeToFileTime(&u1, &ft1) && FileTimeToLocalFileTime(&ft1, &ftl) && LocalFileTimeToFileTime(&ftl, &ft2))
            rt_ok = (ft1.dwLowDateTime == ft2.dwLowDateTime && ft1.dwHighDateTime == ft2.dwHighDateTime);
        g_ret = 1; g_err = 0;
        ROW("fix=%u dst=%u/%u/%u/%u/%u/%u bad=%d/%lu gtzi=%d/%d lft=%d",
            (unsigned)l1.wHour, (unsigned)lw.wHour, (unsigned)bw.wHour,
            (unsigned)ls.wHour, (unsigned)bs.wHour, (unsigned)lpre.wHour, (unsigned)lpst.wHour,
            r_bad != 0, (unsigned long)e_bad,
            g1 != TIME_ZONE_ID_INVALID, g2 != TIME_ZONE_ID_INVALID, rt_ok);
    }

    if (CASE("S122-CSN-49.getstringtype_ex_badlcid")) {
        static const WCHAR w_fw[3] = { L'A', 0xFF21, 0 };
        WORD c1[8] = { 0 }, c2[8] = { 0 }, c3[8] = { 0 };
        WCHAR same[4] = L"AB";
        BOOL r1, r2, r3, r_same, r_fl, r_lcid;
        DWORD e_same = 0, e_fl = 0, e_lcid = 0;
        int c1_ok = 0, c3_ok = 0;
        r1 = GetStringTypeW(CT_CTYPE1, L"A1 \t-", -1, c1);
        c1_ok = ((c1[0] & C1_UPPER) && (c1[1] & C1_DIGIT) && (c1[2] & C1_SPACE) &&
                 (c1[3] & C1_CNTRL) && (c1[4] & C1_PUNCT));
        r2 = GetStringTypeW(CT_CTYPE2, L"A1 ", 3, c2);
        r3 = GetStringTypeW(CT_CTYPE3, w_fw, 2, c3);
        c3_ok = ((c3[0] & C3_ALPHA) != 0 && (c3[1] & C3_FULLWIDTH) != 0);
        SetLastError(0); r_same = GetStringTypeW(CT_CTYPE1, same, 2, (LPWORD)same); e_same = GetLastError();
        SetLastError(0); r_fl = GetStringTypeW(8, L"A", 1, c1); e_fl = GetLastError();
        SetLastError(0); r_lcid = GetStringTypeExW(0xDEADu, CT_CTYPE1, L"A", 1, c1); e_lcid = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("c1=%d/%d/%X c2=%d/%u,%u,%u c3=%d/%d same=%d/%lu fl=%d/%lu badlcid=%d/%lu",
            r1 != 0, c1_ok, (unsigned)c1[5], r2 != 0, (unsigned)c2[0], (unsigned)c2[1], (unsigned)c2[2],
            r3 != 0, c3_ok, r_same != 0, (unsigned long)e_same,
            r_fl != 0, (unsigned long)e_fl, r_lcid != 0, (unsigned long)e_lcid);
    }

    if (CASE("S122-CSN-50.foldstringw_flags_and_errors")) {
        static const WCHAR w_e[2] = { 0x00E9, 0 };
        static const WCHAR w_fw[2] = { 0xFF21, 0 };
        static const WCHAR w_dig[4] = { 0x0661, 0x0662, 0x0663, 0 };
        static const WCHAR w_lig[4] = { 0x00DF, 0x00C6, 0xFB01, 0 };
        static const WCHAR w_sz[2] = { 0x00DF, 0 };
        WCHAR b1[8] = { 0 }, b2[8] = { 0 }, b3[8] = { 0 }, b4[8] = { 0 }, b5[16] = { 0 };
        int n_comp, n_pre, n_cz, n_dig, n_lig, nq, r_badf, r_same;
        DWORD e_badf = 0, e_same = 0;
        n_comp = FoldStringW(MAP_COMPOSITE, w_e, 1, b1, 8);
        n_pre = FoldStringW(MAP_PRECOMPOSED, b1, 2, b2, 8);
        n_cz = FoldStringW(MAP_FOLDCZONE, w_fw, 1, b3, 8);
        n_dig = FoldStringW(MAP_FOLDDIGITS, w_dig, -1, b4, 8);
        n_lig = FoldStringW(0x2000 /* MAP_EXPAND_LIGATURES */, w_lig, -1, b5, 16);
        nq = FoldStringW(0x2000, w_sz, -1, NULL, 0);
        SetLastError(0); r_badf = FoldStringW(MAP_PRECOMPOSED | MAP_COMPOSITE, L"a", 1, b1, 8); e_badf = GetLastError();
        SetLastError(0); r_same = FoldStringW(MAP_FOLDCZONE, b3, 1, b3, 1); e_same = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("comp=%d/%d pre=%d/%d cz=%d/%d dig=%d/%d lig=%d/%d/%d bad=%d/%lu/%d/%lu",
            n_comp, b1[0] == L'e' && b1[1] == 0x0301,
            n_pre, b2[0] == 0x00E9,
            n_cz, b3[0] == L'A',
            n_dig, wcscmp(b4, L"123") == 0,
            n_lig, wcscmp(b5, L"ssAEfi") == 0, nq,
            r_badf, (unsigned long)e_badf, r_same, (unsigned long)e_same);
    }

    if (CASE("S122-CSN-51.getcpinfoexw_utf8_flags_dbcs")) {
        CPINFOEXW c1, c2, c3;
        BOOL r_u8, r_u8f, r_1252, r_1252f, r_932, lb1, lb0, r_inv;
        DWORD e_1252f = 0, e_inv = 0;
        memset(&c1, 0, sizeof c1); memset(&c2, 0, sizeof c2); memset(&c3, 0, sizeof c3);
        r_u8 = GetCPInfoExW(CP_UTF8, 0, &c1);
        r_u8f = GetCPInfoExW(CP_UTF8, 1, &c1);
        r_1252 = GetCPInfoExW(1252, 0, &c2);
        SetLastError(0); r_1252f = GetCPInfoExW(1252, 1, &c2); e_1252f = GetLastError();
        r_932 = GetCPInfoExW(932, 0, &c3);
        lb1 = IsDBCSLeadByteEx(932, 0x81);
        lb0 = IsDBCSLeadByteEx(932, 0x41);
        SetLastError(0); r_inv = GetCPInfoExW(99999, 0, &c1); e_inv = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("u8=%d/%u/%d cp1252=%d/%u/%d/%lu cp932=%d/%u/%d/%d/%d inv=%d/%lu",
            r_u8 != 0, (unsigned)c1.MaxCharSize, r_u8f != 0,
            r_1252 != 0, (unsigned)c2.MaxCharSize, r_1252f != 0, (unsigned long)e_1252f,
            r_932 != 0, (unsigned)c3.MaxCharSize, c3.LeadByte[0] == 0x81, lb1 != 0, lb0 != 0,
            r_inv != 0, (unsigned long)e_inv);
    }

    if (CASE("S122-CSN-52.findnlsstringex_flags_miss_zz")) {
        typedef int (WINAPI *p_fns)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, LPINT, void *, void *, LPARAM);
        p_fns fn = (p_fns)GET(g_k32, "FindNLSStringEx");
        static const WCHAR w_eclair[7] = { 0x00E9, L'c', L'l', L'a', L'i', L'r', 0 };
        int f1 = -9, f2 = -9, f3 = -9, f_miss = -9, f_zz = -9, f_emp = -9;
        int len1 = -1, len2 = -1, len3 = -1, len4 = -1, len5 = -1;
        DWORD e_miss = 0, e_zz = 0, e_emp = 0;
        char eb[16];
        if (fn) {
            f1 = fn(L"en-US", 0x400000 | NORM_IGNORECASE, L"Hello World", -1, L"world", -1, &len1, NULL, NULL, 0);
            f2 = fn(L"en-US", 0x800000, L"ab_ab_ab", -1, L"ab", -1, &len2, NULL, NULL, 0);
            f3 = fn(L"en-US", 0x100000 | NORM_IGNORENONSPACE, w_eclair, -1, L"ec", -1, &len3, NULL, NULL, 0);
            SetLastError(S122_SENTINEL);
            f_miss = fn(L"en-US", 0x400000, L"abc", -1, L"xyz", -1, &len4, NULL, NULL, 0);
            e_miss = GetLastError();
            SetLastError(0);
            f_zz = fn(L"zz-ZZ", 0x400000, L"abc", -1, L"b", -1, NULL, NULL, NULL, 0);
            e_zz = GetLastError();
            SetLastError(0);
            f_emp = fn(L"en-US", 0x400000, L"abc", 3, L"", 0, &len5, NULL, NULL, 0);
            e_emp = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("st=%d/%d end=%d/%d ns=%d/%d miss=%d/%s zz=%d/%lu emp=%d/%d/%lu",
            f1, len1, f2, len2, f3, len3, f_miss, fmt_err(e_miss, eb),
            f_zz, (unsigned long)e_zz, f_emp, len5, (unsigned long)e_emp);
    }
}

/* ============================================================================
 * Group 6: csn_net (S122-CSN-53 .. S122-CSN-62)
 * ============================================================================ */
typedef struct {
    DWORD dwStructSize;
    LPWSTR lpszScheme;
    DWORD dwSchemeLength;
    int nScheme;
    LPWSTR lpszHostName;
    DWORD dwHostNameLength;
    WORD nPort;
    LPWSTR lpszUserName;
    DWORD dwUserNameLength;
    LPWSTR lpszPassword;
    DWORD dwPasswordLength;
    LPWSTR lpszUrlPath;
    DWORD dwUrlPathLength;
    LPWSTR lpszExtraInfo;
    DWORD dwExtraInfoLength;
} S122_URL_COMPONENTSW;

static void grp_csn_net(int arg)
{
    (void)arg;

    if (CASE("S122-CSN-53.winhttp_crack_url_edge_cases")) {
        typedef BOOL (WINAPI *p_crack)(LPCWSTR, DWORD, DWORD, S122_URL_COMPONENTSW *);
        HMODULE wm = LoadLibraryW(L"winhttp.dll");
        p_crack fn = wm ? (p_crack)GET(wm, "WinHttpCrackUrl") : NULL;
        BOOL ok1 = 0, ok2 = 0, ok_p0 = 0, ok_p65 = 0, ok_ftp = 0, ok_mrg = 0, ok_dec = 0, ok_en = 0;
        WORD nPort1 = 0, nPort2 = 0, port_p0 = 0;
        int h1_v6 = 0, p1_ok = 0, x1_ok = 0, u2 = 0, pw2 = 0, merge_ok = 0, dec_ok = 0;
        DWORD pl2 = 99, e_p65 = 0, e_ftp = 0, e_en = 0;
        if (fn) {
            S122_URL_COMPONENTSW uc;
            WCHAR pbuf[64];
            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.dwHostNameLength = 1; uc.dwUrlPathLength = 1; uc.dwExtraInfoLength = 1;
            ok1 = fn(L"http://[::1]:8080/a%20b?x=1", 0, 0, &uc);
            nPort1 = uc.nPort;
            h1_v6 = (ok1 && uc.nScheme == 1 && uc.dwHostNameLength == 5 && wcsncmp(uc.lpszHostName, L"[::1]", 5) == 0);
            p1_ok = (ok1 && uc.dwUrlPathLength == 6 && wcsncmp(uc.lpszUrlPath, L"/a%20b", 6) == 0);
            x1_ok = (ok1 && uc.dwExtraInfoLength == 4 && wcsncmp(uc.lpszExtraInfo, L"?x=1", 4) == 0);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.dwHostNameLength = 1; uc.dwUserNameLength = 1; uc.dwPasswordLength = 1; uc.dwUrlPathLength = 1;
            ok2 = fn(L"https://u:p@example.com", 0, 0, &uc);
            nPort2 = uc.nPort;
            u2 = (ok2 && uc.nScheme == 2 && uc.dwUserNameLength == 1 && uc.lpszUserName[0] == L'u');
            pw2 = (ok2 && uc.dwPasswordLength == 1 && uc.lpszPassword[0] == L'p');
            pl2 = uc.dwUrlPathLength;

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.dwHostNameLength = 1;
            ok_p0 = fn(L"http://example.com:0/x", 0, 0, &uc); port_p0 = uc.nPort;

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.dwHostNameLength = 1;
            SetLastError(0); ok_p65 = fn(L"http://example.com:65536/x", 0, 0, &uc); e_p65 = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.dwHostNameLength = 1;
            SetLastError(0); ok_ftp = fn(L"ftp://example.com/a", 0, 0, &uc); e_ftp = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.dwUrlPathLength = 1;
            ok_mrg = fn(L"http://example.com/a?q=1", 0, 0, &uc);
            merge_ok = (ok_mrg && uc.dwUrlPathLength == 6 && wcsncmp(uc.lpszUrlPath, L"/a?q=1", 6) == 0);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.lpszUrlPath = pbuf; uc.dwUrlPathLength = 64;
            ok_dec = fn(L"http://example.com/a%20b", 0, 0x10000000u /* ICU_DECODE */, &uc);
            dec_ok = (ok_dec && wcscmp(pbuf, L"/a b") == 0);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.dwUrlPathLength = 1;
            SetLastError(0); ok_en = fn(L"http://example.com/a b", 0, 0x80000000u /* ICU_ESCAPE */, &uc); e_en = GetLastError();
        }
        if (wm) FreeLibrary(wm);
        g_ret = 1; g_err = 0;
        ROW("v6=%d/%u/%d/%d/%d cred=%d/%u/%d/%d/%lu p0=%d/%u p65=%d/%lu ftp=%d/%lu mrg=%d dec=%d escn=%d/%lu",
            ok1 != 0, (unsigned)nPort1, h1_v6, p1_ok, x1_ok,
            ok2 != 0, (unsigned)nPort2, u2, pw2, (unsigned long)pl2,
            ok_p0 != 0, (unsigned)port_p0, ok_p65 != 0, (unsigned long)e_p65,
            ok_ftp != 0, (unsigned long)e_ftp, merge_ok, dec_ok, ok_en != 0, (unsigned long)e_en);
    }

    if (CASE("S122-CSN-54.winhttp_create_url_edge_cases")) {
        typedef BOOL (WINAPI *p_create)(S122_URL_COMPONENTSW *, DWORD, LPWSTR, LPDWORD);
        HMODULE wm = LoadLibraryW(L"winhttp.dll");
        p_create fn = wm ? (p_create)GET(wm, "WinHttpCreateUrl") : NULL;
        BOOL r1 = 0, r3 = 0, r_pw = 0, r_sm = 0;
        int v6_ok = 0, def_ok = 0, p0_ok = 0, drop_ok = 0;
        DWORD e_pw = 0, e_sm = 0, need_len = 0;
        if (fn) {
            S122_URL_COMPONENTSW uc;
            WCHAR out[128];
            DWORD len;
            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.nScheme = 1; uc.lpszHostName = L"::1"; uc.dwHostNameLength = 3;
            uc.nPort = 8080; uc.lpszUrlPath = L"/a b"; uc.dwUrlPathLength = 4;
            len = 128; r1 = fn(&uc, 0x80000000u /* ICU_ESCAPE */, out, &len);
            v6_ok = (r1 && wcscmp(out, L"http://[::1]:8080/a%20b") == 0);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.nScheme = 1; uc.lpszHostName = L"h"; uc.dwHostNameLength = 1; uc.nPort = 80;
            len = 128;
            if (fn(&uc, 0, out, &len)) def_ok = (wcscmp(out, L"http://h") == 0);

            uc.nPort = 0; uc.lpszUrlPath = L""; uc.dwUrlPathLength = 0;
            len = 128;
            if (fn(&uc, 0, out, &len)) p0_ok = (wcscmp(out, L"http://h:0/") == 0);

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.nScheme = 1; uc.lpszHostName = L"h"; uc.dwHostNameLength = 1;
            uc.lpszUserName = L"u"; uc.dwUserNameLength = 1;
            uc.lpszPassword = L"p"; uc.dwPasswordLength = 1;
            len = 128; r3 = fn(&uc, 0x00004000u /* ICU_REJECT_USERPWD */, out, &len);
            drop_ok = (r3 && wcscmp(out, L"http://h") == 0);

            uc.lpszUserName = NULL; uc.dwUserNameLength = 0;
            len = 128; SetLastError(0); r_pw = fn(&uc, 0, out, &len); e_pw = GetLastError();

            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
            uc.nScheme = 1; uc.lpszHostName = L"example.com"; uc.dwHostNameLength = 11;
            need_len = 4; SetLastError(0); r_sm = fn(&uc, 0, out, &need_len); e_sm = GetLastError();
        }
        if (wm) FreeLibrary(wm);
        g_ret = 1; g_err = 0;
        ROW("v6=%d/%d def=%d p0=%d rej_up=%d/%d pw_only=%d/%lu sm=%d/%lu/%lu",
            r1 != 0, v6_ok, def_ok, p0_ok, r3 != 0, drop_ok,
            r_pw != 0, (unsigned long)e_pw, r_sm != 0, (unsigned long)e_sm, (unsigned long)need_len);
    }

    if (CASE("S122-CSN-55.wininet_crack_canonicalize_combine")) {
        typedef BOOL (WINAPI *p_icrack)(LPCWSTR, DWORD, DWORD, S122_URL_COMPONENTSW *);
        typedef BOOL (WINAPI *p_ican)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
        typedef BOOL (WINAPI *p_icomb)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD, DWORD);
        HMODULE im = LoadLibraryW(L"wininet.dll");
        BOOL ok_ftp = 0, ok_ff = 0, r_l0 = 0, r_ln = 0, r_sm = 0, r_ok = 0;
        WORD p_ftp = 0;
        DWORD e_ff = 0, l0 = 0, e_l0 = 0, lnull = 0, e_ln = 0, lsm = 4, e_sm = 0;
        int can_ok = 0, dec_ok = 0, comb1 = 0, comb2 = 0, comb3 = 0;
        if (im) {
            p_icrack fn_cr = (p_icrack)GET(im, "InternetCrackUrlW");
            p_ican fn_can = (p_ican)GET(im, "InternetCanonicalizeUrlW");
            p_icomb fn_cmb = (p_icomb)GET(im, "InternetCombineUrlW");
            S122_URL_COMPONENTSW uc;
            WCHAR buf[128], c1[128];
            DWORD l;
            if (fn_cr) {
                memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.dwHostNameLength = 1;
                ok_ftp = fn_cr(L"ftp://host/f", 0, 0, &uc);
                if (ok_ftp && uc.nScheme == 1) p_ftp = uc.nPort;
                memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
                uc.lpszUrlPath = buf; uc.dwUrlPathLength = 128;
                SetLastError(0); ok_ff = fn_cr(L"http://h/%FF", 0, 0x10000000u, &uc); e_ff = GetLastError();
            }
            if (fn_can) {
                l0 = 0; SetLastError(0); r_l0 = fn_can(L"http://H:80/a/../b c", buf, &l0, 0); e_l0 = GetLastError();
                lnull = 0; SetLastError(0); r_ln = fn_can(L"http://H:80/a", NULL, &lnull, 0); e_ln = GetLastError();
                lsm = 4; SetLastError(0); r_sm = fn_can(L"http://H:80/a/../b c", buf, &lsm, 0); e_sm = GetLastError();
                l = 128; r_ok = fn_can(L"http://H:80/a/../b c", buf, &l, 0);
                can_ok = (r_ok && wcscmp(buf, L"http://H:80/b%20c") == 0) || (r_ok && wcscmp(buf, L"http://h/b%20c") == 0);
                /* pin exact canonicalized string check: */
                can_ok = (r_ok && (_wcsicmp(buf, L"http://h/b%20c") == 0 || _wcsicmp(buf, L"http://h:80/b%20c") == 0))
                    ? (wcsstr(buf, L":80") != NULL ? 2 : 1) : 0;
                l = 128;
                if (fn_can(L"http://h/a%20b", buf, &l, 0x10000000u | 0x20000000u))
                    dec_ok = (wcscmp(buf, L"http://h/a b") == 0);
            }
            if (fn_cmb) {
                l = 128; if (fn_cmb(L"http://h/d1/d2/f", L"../x", c1, &l, 0)) comb1 = (wcscmp(c1, L"http://h/d1/x") == 0);
                l = 128; if (fn_cmb(L"http://h/d1/d2/f", L"//cdn/y", c1, &l, 0)) comb2 = (wcscmp(c1, L"http://cdn/y") == 0);
                l = 128; if (fn_cmb(L"http://h/d1/d2/f", L"?q=2", c1, &l, 0)) comb3 = (wcscmp(c1, L"http://h/d1/d2/f?q=2") == 0);
            }
            FreeLibrary(im);
        }
        g_ret = 1; g_err = 0;
        ROW("ftp=%d/%u ff=%d/%lu l0=%d/%lu/%lu ln=%d/%lu/%lu sm=%d/%lu/%lu can=%d/%d/%d comb=%d/%d/%d",
            ok_ftp != 0, (unsigned)p_ftp, ok_ff != 0, (unsigned long)e_ff,
            r_l0 != 0, (unsigned long)e_l0, (unsigned long)l0,
            r_ln != 0, (unsigned long)e_ln, (unsigned long)lnull,
            r_sm != 0, (unsigned long)e_sm, (unsigned long)lsm,
            r_ok != 0, can_ok, dec_ok, comb1, comb2, comb3);
    }

    if (CASE("S122-CSN-56.winhttp_wininet_rfc1123_time")) {
        typedef BOOL (WINAPI *p_wh_from)(const SYSTEMTIME *, LPWSTR);
        typedef BOOL (WINAPI *p_wh_to)(LPCWSTR, SYSTEMTIME *);
        typedef BOOL (WINAPI *p_in_from)(const SYSTEMTIME *, DWORD, LPWSTR, DWORD);
        typedef BOOL (WINAPI *p_in_to)(LPCWSTR, SYSTEMTIME *, DWORD);
        HMODULE wm = LoadLibraryW(L"winhttp.dll");
        HMODULE im = LoadLibraryW(L"wininet.dll");
        SYSTEMTIME st = { 2026, 6, 1, 15, 14, 5, 9, 0 }, badst = st;
        SYSTEMTIME st2 = { 0 }, st3 = { 0 }, st4 = { 0 }, st5 = { 0 }, sti = { 0 };
        WCHAR wbuf[64] = { 0 }, ibuf[64] = { 0 };
        BOOL r1 = 0, r2 = 0, r_emp = 0, r_garb = 0, r_bad2 = 0, r_bm = 0, ri1 = 0, ri2 = 0;
        DWORD e1 = 0, e_bad2 = 0, e_bm = 0;
        int str_ok = 0, rt1 = 0, rt2 = 0;
        char eb[16];
        badst.wMonth = 13;
        if (wm) {
            p_wh_from fn_f = (p_wh_from)GET(wm, "WinHttpTimeFromSystemTime");
            p_wh_to fn_t = (p_wh_to)GET(wm, "WinHttpTimeToSystemTime");
            if (fn_f && fn_t) {
                SetLastError(S122_SENTINEL); r1 = fn_f(&st, wbuf); e1 = GetLastError();
                str_ok = (wcscmp(wbuf, L"Mon, 15 Jun 2026 14:05:09 GMT") == 0);
                r2 = fn_t(wbuf, &st2);
                rt1 = (r2 && st2.wYear == 2026 && st2.wMonth == 6 && st2.wDay == 15 &&
                       st2.wHour == 14 && st2.wMinute == 5 && st2.wSecond == 9);
                r_emp = fn_t(L"", &st3);
                r_garb = fn_t(L"garbage", &st4);
                SetLastError(0); r_bad2 = fn_t(L"not a valid date string", &st5); e_bad2 = GetLastError();
                SetLastError(0); r_bm = fn_f(&badst, wbuf); e_bm = GetLastError();
            }
            FreeLibrary(wm);
        }
        if (im) {
            p_in_from fn_if = (p_in_from)GET(im, "InternetTimeFromSystemTimeW");
            p_in_to fn_it = (p_in_to)GET(im, "InternetTimeToSystemTimeW");
            if (fn_if && fn_it) {
                ri1 = fn_if(&st, 0, ibuf, sizeof ibuf);
                ri2 = fn_it(ibuf, &sti, 0);
                rt2 = (ri2 && sti.wYear == 2026 && sti.wMonth == 6 && sti.wDay == 15 && sti.wHour == 14);
            }
            FreeLibrary(im);
        }
        g_ret = 1; g_err = 0;
        ROW("wh=%d/%s/%d/%d/%d leni=%d/%d/%d/%lu badm=%d/%lu inet=%d/%d/%d",
            r1 != 0, fmt_err(e1, eb), str_ok, r2 != 0, rt1,
            r_emp != 0, r_garb != 0, r_bad2 != 0, (unsigned long)e_bad2,
            r_bm != 0, (unsigned long)e_bm, ri1 != 0, ri2 != 0, rt2);
    }

    if (CASE("S122-CSN-57.wsa_string_address_conversion")) {
        WSADATA wd;
        struct sockaddr_in sa4, sa4b, sa4c;
        struct sockaddr_in6 sa6;
        int l4 = (int)sizeof sa4, l4b = (int)sizeof sa4b, l4c = (int)sizeof sa4c, l6 = (int)sizeof sa6;
        int r4, r_p0, r6, r_mis, r_sm, r_ok;
        DWORD e_p0 = 0, e_mis = 0, e_sm = 0, e_ok = 0, len_need = 4, slen = 64;
        WCHAR sbuf[64] = { 0 };
        char eb[16];
        WSAStartup(0x0202, &wd);
        memset(&sa4, 0, sizeof sa4); memset(&sa4b, 0, sizeof sa4b); memset(&sa4c, 0, sizeof sa4c); memset(&sa6, 0, sizeof sa6);
        r4 = WSAStringToAddressW(L"127.0.0.1:8080", AF_INET, NULL, (LPSOCKADDR)&sa4, &l4);
        WSASetLastError(0); r_p0 = WSAStringToAddressW(L"127.0.0.1:0", AF_INET, NULL, (LPSOCKADDR)&sa4b, &l4b); e_p0 = (DWORD)WSAGetLastError();
        r6 = WSAStringToAddressW(L"[fe80::1%5]:443", AF_INET6, NULL, (LPSOCKADDR)&sa6, &l6);
        WSASetLastError(0); r_mis = WSAStringToAddressW(L"::1", AF_INET, NULL, (LPSOCKADDR)&sa4c, &l4c); e_mis = (DWORD)WSAGetLastError();
        WSASetLastError(0); r_sm = WSAAddressToStringW((LPSOCKADDR)&sa6, sizeof sa6, NULL, sbuf, &len_need); e_sm = (DWORD)WSAGetLastError();
        WSASetLastError((int)S122_SENTINEL);
        r_ok = WSAAddressToStringW((LPSOCKADDR)&sa6, sizeof sa6, NULL, sbuf, &slen);
        e_ok = (DWORD)WSAGetLastError();
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("v4=%d/%u p0=%d/%lu v6=%d/%lu/%u mis=%d/%lu sm=%d/%lu/%lu a2s=%d/%s/%d/%lu",
            r4, (unsigned)ntohs(sa4.sin_port), r_p0, (unsigned long)e_p0,
            r6, (unsigned long)sa6.sin6_scope_id, (unsigned)ntohs(sa6.sin6_port),
            r_mis, (unsigned long)e_mis, r_sm, (unsigned long)e_sm, (unsigned long)len_need,
            r_ok, fmt_err(e_ok, eb), wcscmp(sbuf, L"[fe80::1%5]:443") == 0, (unsigned long)slen);
    }

    if (CASE("S122-CSN-58.inet_pton_ntop_strict_and_lasterror")) {
        typedef INT (WINAPI *p_ptona)(INT, PCSTR, PVOID);
        typedef INT (WINAPI *p_ptonw)(INT, PCWSTR, PVOID);
        typedef PCSTR (WINAPI *p_ntopa)(INT, const VOID *, PSTR, size_t);
        HMODULE ws = GetModuleHandleW(L"ws2_32.dll");
        p_ptona fn_pa = ws ? (p_ptona)GET(ws, "inet_pton") : NULL;
        p_ptonw fn_pw = ws ? (p_ptonw)GET(ws, "InetPtonW") : NULL;
        p_ntopa fn_na = ws ? (p_ntopa)GET(ws, "inet_ntop") : NULL;
        WSADATA wd;
        struct in_addr a4;
        struct in6_addr a6;
        int r4 = -9, r6 = -9, r_2p = -9, r_lz = -9, rw_bad = -9, r_af = -9, r_nl = -9;
        DWORD e_2p = 0, ew_bad = 0, e_af = 0, e_nl = 0, e_sm = 0;
        char out[64] = { 0 }, b1[16], b2[16];
        const char *p_ok = NULL, *p_sm = NULL;
        WSAStartup(0x0202, &wd);
        if (fn_pa && fn_pw && fn_na) {
            r4 = fn_pa(AF_INET, "127.0.0.1", &a4);
            r6 = fn_pa(AF_INET6, "::ffff:127.0.0.1", &a6);
            WSASetLastError((int)S122_SENTINEL); r_2p = fn_pa(AF_INET, "127.1", &a4); e_2p = (DWORD)WSAGetLastError();
            r_lz = fn_pa(AF_INET, "01.2.3.4", &a4);
            WSASetLastError((int)S122_SENTINEL); rw_bad = fn_pw(AF_INET, L"127.1", &a4); ew_bad = (DWORD)WSAGetLastError();
            WSASetLastError(0); r_af = fn_pa(99, "127.0.0.1", &a4); e_af = (DWORD)WSAGetLastError();
            WSASetLastError(0); r_nl = fn_pa(AF_INET, NULL, &a4); e_nl = (DWORD)WSAGetLastError();
            p_ok = fn_na(AF_INET6, &a6, out, sizeof out);
            WSASetLastError(0); p_sm = fn_na(AF_INET6, &a6, out, 4); e_sm = (DWORD)WSAGetLastError();
        }
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("ok=%d/%d p2=%d/%s lz=%d pw=%d/%s af=%d/%lu nl=%d/%lu ntop=%d/%d/%lu",
            r4, r6, r_2p, fmt_err(e_2p, b1), r_lz, rw_bad, fmt_err(ew_bad, b2),
            r_af, (unsigned long)e_af, r_nl, (unsigned long)e_nl,
            p_ok != NULL && strcmp(p_ok, "::ffff:127.0.0.1") == 0, p_sm == NULL, (unsigned long)e_sm);
    }

    if (CASE("S122-CSN-59.getsockopt_special_options")) {
        WSADATA wd;
        SOCKET st, su, c = INVALID_SOCKET, a = INVALID_SOCKET, l = INVALID_SOCKET, tmp, c2;
        int st_t = -1, su_t = -1, ac0 = -1, ac1 = -1, ct0 = -9, ct1 = -9, se1 = -1, se2 = -1;
        unsigned int st_m = 0, su_m = 0;
        int ol, pi_sm = -1, e_pism = 0, ol_kept = 0, pi_ok = 0;
        WSAPROTOCOL_INFOW pi;
        struct sockaddr_in sa;
        int slen = (int)sizeof sa;
        u_long nb = 1;
        WSAStartup(0x0202, &wd);
        st = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        su = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        ol = (int)sizeof st_t; getsockopt(st, SOL_SOCKET, SO_TYPE, (char *)&st_t, &ol);
        ol = (int)sizeof su_t; getsockopt(su, SOL_SOCKET, SO_TYPE, (char *)&su_t, &ol);
        ol = (int)sizeof st_m; getsockopt(st, SOL_SOCKET, 0x2003 /* SO_MAX_MSG_SIZE */, (char *)&st_m, &ol);
        ol = (int)sizeof su_m; getsockopt(su, SOL_SOCKET, 0x2003, (char *)&su_m, &ol);
        ol = (int)sizeof ct0; getsockopt(st, SOL_SOCKET, 0x700C /* SO_CONNECT_TIME */, (char *)&ct0, &ol);
        ol = (int)sizeof ac0; getsockopt(st, SOL_SOCKET, SO_ACCEPTCONN, (char *)&ac0, &ol);
        memset(&sa, 0, sizeof sa); sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(st, (struct sockaddr *)&sa, sizeof sa); listen(st, 2);
        ol = (int)sizeof ac1; getsockopt(st, SOL_SOCKET, SO_ACCEPTCONN, (char *)&ac1, &ol);
        ol = 8; WSASetLastError(0);
        pi_sm = getsockopt(st, SOL_SOCKET, 0x2005 /* SO_PROTOCOL_INFOW */, (char *)&pi, &ol);
        e_pism = WSAGetLastError(); ol_kept = (ol == 8);
        ol = (int)sizeof pi; memset(&pi, 0, sizeof pi);
        if (getsockopt(st, SOL_SOCKET, 0x2005, (char *)&pi, &ol) == 0)
            pi_ok = (pi.iSocketType == SOCK_STREAM && pi.iAddressFamily == AF_INET);
        closesocket(st); closesocket(su);

        make_tcp_pair(&c, &a, &l, NULL);
        if (c != INVALID_SOCKET) {
            ol = (int)sizeof ct1; getsockopt(c, SOL_SOCKET, 0x700C, (char *)&ct1, &ol);
        }
        if (c != INVALID_SOCKET) closesocket(c);
        if (a != INVALID_SOCKET) closesocket(a);
        if (l != INVALID_SOCKET) closesocket(l);

        memset(&sa, 0, sizeof sa); sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        tmp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        bind(tmp, (struct sockaddr *)&sa, sizeof sa);
        getsockname(tmp, (struct sockaddr *)&sa, &slen);
        closesocket(tmp);
        c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        ioctlsocket(c2, FIONBIO, &nb);
        connect(c2, (struct sockaddr *)&sa, sizeof sa);
        {
            fd_set wf, ef;
            struct timeval tv = { 0, 300000 };
            FD_ZERO(&wf); FD_ZERO(&ef); FD_SET(c2, &wf); FD_SET(c2, &ef);
            select(0, NULL, &wf, &ef, &tv);
        }
        ol = (int)sizeof se1; getsockopt(c2, SOL_SOCKET, SO_ERROR, (char *)&se1, &ol);
        ol = (int)sizeof se2; getsockopt(c2, SOL_SOCKET, SO_ERROR, (char *)&se2, &ol);
        closesocket(c2);
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("typ=%d/%d msg=%d/%u acc=%d/%d ct=%d/%d pi=%d/%d/%d/%d soerr=%d/%d",
            st_t, su_t, (int)st_m, su_m, ac0, ac1, ct0, ct1 >= 0,
            pi_sm, e_pism, ol_kept, pi_ok, se1, se2);
    }

    if (CASE("S122-CSN-60.shutdown_halfclose_and_errors")) {
        WSADATA wd;
        SOCKET t0, tl, u0, c = INVALID_SOCKET, a = INVALID_SOCKET, l = INVALID_SOCKET;
        struct sockaddr_in sa;
        int r_un, e_un, r_lis, e_lis, r_udp, e_udp, r_bad = -1, e_bad = 0;
        int r_sh = -1, r_s2 = -1, e_s2 = 0, r_eof = -1, r_hc = -1, ok_eq = 0;
        char buf[8] = { 0 };
        WSAStartup(0x0202, &wd);
        t0 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        WSASetLastError(0); r_un = shutdown(t0, 99); e_un = WSAGetLastError();
        closesocket(t0);

        tl = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        memset(&sa, 0, sizeof sa); sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(tl, (struct sockaddr *)&sa, sizeof sa); listen(tl, 2);
        WSASetLastError(0); r_lis = shutdown(tl, SD_SEND); e_lis = WSAGetLastError();
        closesocket(tl);

        u0 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        WSASetLastError(0); r_udp = shutdown(u0, SD_SEND); e_udp = WSAGetLastError();
        closesocket(u0);

        make_tcp_pair(&c, &a, &l, NULL);
        if (c != INVALID_SOCKET && a != INVALID_SOCKET) {
            WSASetLastError(0); r_bad = shutdown(c, 99); e_bad = WSAGetLastError();
            r_sh = shutdown(c, SD_SEND);
            WSASetLastError(0); r_s2 = send(c, "X", 1, 0); e_s2 = WSAGetLastError();
            r_eof = recv(a, buf, 4, 0);
            send(a, "OK", 2, 0);
            r_hc = recv(c, buf, 4, 0);
            ok_eq = (r_hc == 2 && memcmp(buf, "OK", 2) == 0);
        }
        if (c != INVALID_SOCKET) closesocket(c);
        if (a != INVALID_SOCKET) closesocket(a);
        if (l != INVALID_SOCKET) closesocket(l);
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("unconn=%d/%d lis=%d/%d udp=%d/%d badhow=%d/%d sh=%d snd=%d/%d half=%d/%d/%d",
            r_un, e_un, r_lis, e_lis, r_udp, e_udp, r_bad, e_bad, r_sh, r_s2, e_s2, r_eof, r_hc, ok_eq);
    }

    if (CASE("S122-CSN-61.wsasocket_inherit_and_wsaduplicatesocket")) {
        WSADATA wd;
        SOCKET s_def, s_ni, c = INVALID_SOCKET, a = INVALID_SOCKET, l = INVALID_SOCKET, c2 = INVALID_SOCKET;
        DWORD f_def = 0, f_ni = 0, e_pid0 = 0, e_dup = 0, e_s2 = 0;
        WSAPROTOCOL_INFOW pi;
        int r_pid0 = -1, r_dup = -1, data_ok = 0;
        char buf[8] = { 0 }, b1[16], b2[16];
        WSAStartup(0x0202, &wd);
        s_def = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (s_def != INVALID_SOCKET) { GetHandleInformation((HANDLE)s_def, &f_def); closesocket(s_def); }
        s_ni = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED | 0x80 /* NO_HANDLE_INHERIT */);
        if (s_ni != INVALID_SOCKET) { GetHandleInformation((HANDLE)s_ni, &f_ni); closesocket(s_ni); }

        make_tcp_pair(&c, &a, &l, NULL);
        if (c != INVALID_SOCKET && a != INVALID_SOCKET) {
            memset(&pi, 0, sizeof pi);
            WSASetLastError(0); r_pid0 = WSADuplicateSocketW(c, 0, &pi); e_pid0 = (DWORD)WSAGetLastError();
            WSASetLastError((int)S122_SENTINEL);
            r_dup = WSADuplicateSocketW(c, GetCurrentProcessId(), &pi);
            e_dup = (DWORD)WSAGetLastError();
            if (r_dup == 0) {
                WSASetLastError((int)S122_SENTINEL);
                c2 = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, WSA_FLAG_OVERLAPPED);
                e_s2 = (DWORD)WSAGetLastError();
                if (c2 != INVALID_SOCKET) {
                    send(a, "HI", 2, 0);
                    if (recv(c2, buf, 4, 0) == 2 && memcmp(buf, "HI", 2) == 0) data_ok = 1;
                    closesocket(c2);
                }
            }
        }
        if (c != INVALID_SOCKET) closesocket(c);
        if (a != INVALID_SOCKET) closesocket(a);
        if (l != INVALID_SOCKET) closesocket(l);
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("inh=%lu/%lu pid0=%d/%lu dup=%d/%s s2=%d/%s/%d",
            (unsigned long)(f_def & 1), (unsigned long)(f_ni & 1),
            r_pid0, (unsigned long)e_pid0, r_dup, fmt_err(e_dup, b1),
            c2 != INVALID_SOCKET, fmt_err(e_s2, b2), data_ok);
    }

    if (CASE("S122-CSN-62.iphlpapi_tcp_udp_luid_name")) {
        typedef DWORD (WINAPI *p_gtcp)(PVOID, PDWORD, BOOL, ULONG, int, ULONG);
        typedef DWORD (WINAPI *p_gudp)(PVOID, PDWORD, BOOL);
        typedef DWORD (WINAPI *p_gipa)(PVOID, PULONG, BOOL);
        typedef DWORD (WINAPI *p_i2l)(ULONG, ULONGLONG *);
        typedef DWORD (WINAPI *p_l2na)(const ULONGLONG *, PSTR, SIZE_T);
        typedef DWORD (WINAPI *p_l2nw)(const ULONGLONG *, PWSTR, SIZE_T);
        typedef DWORD (WINAPI *p_n2lw)(LPCWSTR, ULONGLONG *);
        typedef struct { DWORD st, la, lp, ra, rp, pid; } S122_TcpRow;
        typedef struct { DWORD addr, idx, mask, bcast, reasm; USHORT u1, wt; } S122_IpRow;
        HMODULE ipm = LoadLibraryW(L"iphlpapi.dll");
        WSADATA wd;
        SOCKET lis;
        struct sockaddr_in sa;
        int slen = (int)sizeof sa;
        USHORT port = 0;
        DWORD r_q = 999, r_t = 999, r_bad = 999, r_uq = 999, usz = 0;
        DWORD r_i2l = 999, r_na0 = 999, r_nw0 = 999, r_nw = 999, r_rt = 999, r_up = 999;
        int found_lis = 0, eq2 = 0, eq3 = 0;
        WSAStartup(0x0202, &wd);
        lis = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        memset(&sa, 0, sizeof sa); sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (lis != INVALID_SOCKET && bind(lis, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(lis, 2) == 0) {
            getsockname(lis, (struct sockaddr *)&sa, &slen);
            port = ntohs(sa.sin_port);
        }
        if (ipm) {
            p_gtcp fn_tcp = (p_gtcp)GET(ipm, "GetExtendedTcpTable");
            p_gudp fn_udp = (p_gudp)GET(ipm, "GetUdpTable");
            p_gipa fn_ipa = (p_gipa)GET(ipm, "GetIpAddrTable");
            p_i2l fn_i2l = (p_i2l)GET(ipm, "ConvertInterfaceIndexToLuid");
            p_l2na fn_l2na = (p_l2na)GET(ipm, "ConvertInterfaceLuidToNameA");
            p_l2nw fn_l2nw = (p_l2nw)GET(ipm, "ConvertInterfaceLuidToNameW");
            p_n2lw fn_n2lw = (p_n2lw)GET(ipm, "ConvertInterfaceNameToLuidW");
            if (fn_tcp) {
                DWORD sz = 0;
                r_q = fn_tcp(NULL, &sz, TRUE, AF_INET, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0);
                if (sz > 0) {
                    BYTE *buf = (BYTE *)malloc(sz + 4096);
                    if (buf) {
                        DWORD sz2 = sz + 4096;
                        r_t = fn_tcp(buf, &sz2, TRUE, AF_INET, 5, 0);
                        if (r_t == 0) {
                            DWORD i, cnt = 0;
                            S122_TcpRow *rows = (S122_TcpRow *)(buf + 4);
                            memcpy(&cnt, buf, 4);
                            for (i = 0; i < cnt; i++) {
                                if (ntohs((USHORT)rows[i].lp) == port && rows[i].pid == GetCurrentProcessId()) {
                                    found_lis = 1; break;
                                }
                            }
                        }
                        free(buf);
                    }
                }
                r_bad = fn_tcp(NULL, &sz, FALSE, 99, 5, 0);
            }
            if (fn_udp) r_uq = fn_udp(NULL, &usz, FALSE);
            if (fn_ipa && fn_i2l && fn_l2na && fn_l2nw && fn_n2lw) {
                ULONG isz = 0, lo_idx = 0;
                fn_ipa(NULL, &isz, FALSE);
                if (isz > 0) {
                    BYTE *ib = (BYTE *)malloc(isz + 256);
                    if (ib) {
                        ULONG isz2 = isz + 256;
                        if (fn_ipa(ib, &isz2, FALSE) == 0) {
                            DWORD i, cnt = 0;
                            S122_IpRow *rows = (S122_IpRow *)(ib + 4);
                            memcpy(&cnt, ib, 4);
                            for (i = 0; i < cnt; i++) {
                                if (rows[i].addr == htonl(INADDR_LOOPBACK)) { lo_idx = rows[i].idx; break; }
                            }
                        }
                        free(ib);
                    }
                }
                if (lo_idx) {
                    ULONGLONG luid = 0, luid2 = 0, luid3 = 0;
                    WCHAR wname[256] = { 0 }, wup[256] = { 0 };
                    r_i2l = fn_i2l(lo_idx, &luid);
                    r_na0 = fn_l2na(&luid, NULL, 0);
                    r_nw0 = fn_l2nw(&luid, NULL, 0);
                    r_nw = fn_l2nw(&luid, wname, 256);
                    if (r_nw == 0) {
                        size_t k;
                        r_rt = fn_n2lw(wname, &luid2);
                        eq2 = (luid2 == luid);
                        for (k = 0; wname[k] && k < 255; k++)
                            wup[k] = (wname[k] >= L'a' && wname[k] <= L'z') ? (WCHAR)(wname[k] - 32) : wname[k];
                        wup[k] = 0;
                        r_up = fn_n2lw(wup, &luid3);
                        eq3 = (luid3 == luid);
                    }
                }
            }
            FreeLibrary(ipm);
        }
        if (lis != INVALID_SOCKET) closesocket(lis);
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("tcp=%lu/%lu/%d/%lu udp=%lu/%d ifc=%lu/%lu/%lu/%lu/%lu/%d/%lu/%d",
            (unsigned long)r_q, (unsigned long)r_t, found_lis, (unsigned long)r_bad,
            (unsigned long)r_uq, usz > 0,
            (unsigned long)r_i2l, (unsigned long)r_na0, (unsigned long)r_nw0,
            (unsigned long)r_nw, (unsigned long)r_rt, eq2, (unsigned long)r_up, eq3);
    }
}

/* ============================================================================
 * Group 7: gmu_u32 (S122-GMU-01 .. S122-GMU-18)
 * ============================================================================ */
static LRESULT CALLBACK s122_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 20) return 0x1357;
    return DefWindowProcW(hw, msg, wp, lp);
}

static ATOM ensure_s122_class(void)
{
    static ATOM cls = 0;
    if (!cls) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = s122_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"S122_GMU_WND";
        cls = RegisterClassW(&wc);
    }
    return cls;
}

static int g_cbt_cr, g_cbt_ds, g_cwp_hit, g_gm_hit;

static LRESULT CALLBACK hk09_cbt(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) g_cbt_cr++;
    else if (code == HCBT_DESTROYWND) g_cbt_ds++;
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK hk09_cwp(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && lp && ((const CWPSTRUCT *)lp)->message == WM_APP + 11) g_cwp_hit++;
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK hk09_gm(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && lp && ((const MSG *)lp)->message == WM_APP + 12) g_gm_hit++;
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK hk10_dummy(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

static void grp_gmu_u32(int arg)
{
    (void)arg;
    ensure_s122_class();

    if (CASE("S122-GMU-01.menu_create_insert_validation")) {
        int cnt_null, cnt;
        DWORD e_null = 0, e_cb = 0, e_def2 = 0, e_mix = 0;
        HMENU hm;
        MENUITEMINFOW mii;
        BOOL r_cb, r1, r_def2, r_sep, r_mix, r3;
        UINT id0, id1, id2;
        char b0[16];
        SetLastError(S122_SENTINEL);
        cnt_null = GetMenuItemCount(NULL);
        e_null = GetLastError();

        hm = CreatePopupMenu();
        memset(&mii, 0, sizeof mii); mii.cbSize = 4;
        SetLastError(0); r_cb = InsertMenuItemW(NULL, 0, TRUE, &mii); e_cb = GetLastError();

        memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii;
        mii.fMask = MIIM_ID | MIIM_STATE | MIIM_STRING;
        mii.wID = 101; mii.fState = MFS_DEFAULT; mii.dwTypeData = L"Alpha";
        r1 = InsertMenuItemW(hm, (UINT)-1, TRUE, &mii);

        mii.wID = 102; mii.dwTypeData = L"Alpha2";
        SetLastError(0); r_def2 = InsertMenuItemW(hm, (UINT)-1, TRUE, &mii); e_def2 = GetLastError();

        memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii;
        mii.fMask = MIIM_FTYPE; mii.fType = MFT_SEPARATOR;
        r_sep = InsertMenuItemW(hm, (UINT)-1, TRUE, &mii);

        memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii;
        mii.fMask = MIIM_TYPE | MIIM_STRING; mii.fType = MFT_STRING; mii.dwTypeData = L"Bad";
        SetLastError(0); r_mix = InsertMenuItemW(hm, (UINT)-1, TRUE, &mii); e_mix = GetLastError();

        memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii;
        mii.fMask = MIIM_ID | MIIM_STRING; mii.wID = 103; mii.dwTypeData = L"Beta";
        r3 = InsertMenuItemW(hm, (UINT)-1, TRUE, &mii);

        cnt = GetMenuItemCount(hm);
        id0 = GetMenuItemID(hm, 0); id1 = GetMenuItemID(hm, 1); id2 = GetMenuItemID(hm, 2);
        DestroyMenu(hm);
        g_ret = 1; g_err = 0;
        ROW("null=%d/%s cb=%d/%lu r1=%d def2=%d/%lu sep=%d mix=%d/%lu cnt=%d ids=%u,%u,%u r3=%d",
            cnt_null, fmt_err(e_null, b0), r_cb != 0, (unsigned long)e_cb,
            r1 != 0, r_def2 != 0, (unsigned long)e_def2,
            r_sep != 0, r_mix != 0, (unsigned long)e_mix,
            cnt, id0, id1, id2, r3 != 0);
    }

    if (CASE("S122-GMU-02.getmenuiteminfo_getmenustring")) {
        HMENU hm = CreatePopupMenu();
        MENUITEMINFOW m;
        WCHAR buf[16];
        char gs_s[16];
        BOOL r_q, r_t1, r_old, r_sep;
        UINT cch_q, cch_t1, w_old, cch_sep;
        int t1_nul, sep_null, gs_q, gs_t, gs_miss, miss_nul;
        DWORD e_miss = 0;
        AppendMenuW(hm, MF_STRING, 101, L"Hello");
        AppendMenuW(hm, MF_SEPARATOR, 0, NULL);

        memset(&m, 0, sizeof m); m.cbSize = sizeof m; m.fMask = MIIM_STRING;
        r_q = GetMenuItemInfoW(hm, 0, TRUE, &m); cch_q = m.cch;

        buf[0] = L'X'; buf[1] = L'Y';
        memset(&m, 0, sizeof m); m.cbSize = sizeof m; m.fMask = MIIM_STRING;
        m.dwTypeData = buf; m.cch = 1;
        r_t1 = GetMenuItemInfoW(hm, 0, TRUE, &m); cch_t1 = m.cch; t1_nul = (buf[0] == 0);

        memset(&m, 0, sizeof m); m.cbSize = (UINT)offsetof(MENUITEMINFOW, hbmpItem); m.fMask = MIIM_ID;
        r_old = GetMenuItemInfoW(hm, 0, TRUE, &m); w_old = m.wID;

        memset(&m, 0, sizeof m); m.cbSize = sizeof m; m.fMask = MIIM_TYPE;
        m.dwTypeData = buf; m.cch = 8;
        r_sep = GetMenuItemInfoW(hm, 1, TRUE, &m); sep_null = (m.dwTypeData == NULL); cch_sep = m.cch;

        gs_q = GetMenuStringW(hm, 0, NULL, 0, MF_BYPOSITION);
        memset(buf, 0, sizeof buf);
        gs_t = GetMenuStringW(hm, 0, buf, 3, MF_BYPOSITION);
        w_to_ascii(buf, gs_s, sizeof gs_s);
        buf[0] = L'Z';
        SetLastError(0);
        gs_miss = GetMenuStringW(hm, 9, buf, 8, MF_BYPOSITION);
        e_miss = GetLastError();
        miss_nul = (buf[0] == 0);
        DestroyMenu(hm);
        g_ret = 1; g_err = 0;
        ROW("mq=%d/%u mt1=%d/%u/%d old=%d/%u sep=%d/%d/%u gs=%d/%d/%s/%d/%lu/%d",
            r_q != 0, cch_q, r_t1 != 0, cch_t1, t1_nul, r_old != 0, w_old,
            r_sep != 0, sep_null, cch_sep, gs_q, gs_t, gs_s, gs_miss, (unsigned long)e_miss, miss_nul);
    }

    if (CASE("S122-GMU-03.modifymenu_check_enable_radio")) {
        HMENU hm = CreatePopupMenu(), sub = CreatePopupMenu();
        BOOL rmod, sub_alive, rr, rset;
        UINT id0;
        DWORD c1, c2, cm, e_cm, e1, e2, em, e_em;
        MENUITEMINFOW m102, m101, m103;
        char b1[16], b2[16];
        AppendMenuW(hm, MF_POPUP, (UINT_PTR)sub, L"Sub");
        AppendMenuW(hm, MF_STRING, 101, L"A");
        AppendMenuW(hm, MF_STRING, 102, L"B");
        AppendMenuW(hm, MF_STRING, 103, L"C");

        rmod = ModifyMenuW(hm, 0, MF_BYPOSITION | MF_STRING, 200, L"Plain");
        sub_alive = IsMenu(sub);
        id0 = GetMenuItemID(hm, 0);

        c1 = CheckMenuItem(hm, 101, MF_BYCOMMAND | MF_CHECKED);
        c2 = CheckMenuItem(hm, 101, MF_BYCOMMAND | MF_UNCHECKED);
        SetLastError(S122_SENTINEL); cm = CheckMenuItem(hm, 999, MF_BYCOMMAND | MF_CHECKED); e_cm = GetLastError();

        e1 = EnableMenuItem(hm, 102, MF_BYCOMMAND | MF_GRAYED);
        e2 = EnableMenuItem(hm, 102, MF_BYCOMMAND | MF_ENABLED);
        SetLastError(S122_SENTINEL); em = EnableMenuItem(hm, 999, MF_BYCOMMAND | MF_GRAYED); e_em = GetLastError();

        rr = CheckMenuRadioItem(hm, 101, 103, 102, MF_BYCOMMAND);
        memset(&m102, 0, sizeof m102); m102.cbSize = sizeof m102; m102.fMask = MIIM_FTYPE | MIIM_STATE;
        GetMenuItemInfoW(hm, 102, FALSE, &m102);
        memset(&m101, 0, sizeof m101); m101.cbSize = sizeof m101; m101.fMask = MIIM_STATE;
        GetMenuItemInfoW(hm, 101, FALSE, &m101);

        memset(&m103, 0, sizeof m103); m103.cbSize = sizeof m103; m103.fMask = MIIM_DATA; m103.dwItemData = 0x1234;
        rset = SetMenuItemInfoW(hm, 103, FALSE, &m103);
        m103.dwItemData = 0;
        GetMenuItemInfoW(hm, 103, FALSE, &m103);
        DestroyMenu(hm);
        g_ret = 1; g_err = 0;
        ROW("mod=%d/%d/%u chk=%lu/%lu/%ld/%s en=%lu/%lu/%ld/%s rad=%d/%d/%d/%d data=%d/%lX",
            rmod != 0, sub_alive != 0, id0,
            (unsigned long)c1, (unsigned long)c2, (long)(INT)cm, fmt_err(e_cm, b1),
            (unsigned long)e1, (unsigned long)e2, (long)(INT)em, fmt_err(e_em, b2),
            rr != 0, (m102.fType & MFT_RADIOCHECK) != 0, (m102.fState & MFS_CHECKED) != 0,
            (m101.fState & MFS_CHECKED) != 0, rset != 0, (unsigned long)m103.dwItemData);
    }

    if (CASE("S122-GMU-04.accelerator_table_lifecycle")) {
        ACCEL a[2] = { { FVIRTKEY | FCONTROL, 'A', 1001 }, { FVIRTKEY | FALT, 'B', 1002 } };
        ACCEL out[4];
        HACCEL h0, hm, hn, h;
        DWORD e0, em, en, e_d2, e_dn, e_cb;
        int q = 0, z = 0, p1 = 0, neg = 0, cb = 0;
        BOOL d1 = 0, d2 = 0, dn = 0;
        char b0[16], bm[16], bn[16], bd2[16], bdn[16], bcb[16];
        SetLastError(S122_SENTINEL); h0 = CreateAcceleratorTableW(a, 0); e0 = GetLastError();
        SetLastError(S122_SENTINEL); hm = CreateAcceleratorTableW(a, -1); em = GetLastError();
        SetLastError(S122_SENTINEL); hn = CreateAcceleratorTableW(NULL, 1); en = GetLastError();
        h = CreateAcceleratorTableW(a, 2);
        memset(out, 0, sizeof out);
        if (h) {
            q = CopyAcceleratorTableW(h, NULL, 0);
            z = CopyAcceleratorTableW(h, out, 0);
            p1 = CopyAcceleratorTableW(h, out, 1);
            neg = CopyAcceleratorTableW(h, out, -1);
            d1 = DestroyAcceleratorTable(h);
            SetLastError(S122_SENTINEL); d2 = DestroyAcceleratorTable(h); e_d2 = GetLastError();
            SetLastError(S122_SENTINEL); cb = CopyAcceleratorTableW(h, NULL, 0); e_cb = GetLastError();
        } else { e_d2 = 0; e_cb = 0; }
        SetLastError(S122_SENTINEL); dn = DestroyAcceleratorTable(NULL); e_dn = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("c0=%d/%s cm=%d/%s cn=%d/%s cp=%d/%d/%d/%u/%d d=%d/%d/%s/%d/%s cbad=%d/%s",
            h0 != NULL, fmt_err(e0, b0), hm != NULL, fmt_err(em, bm), hn != NULL, fmt_err(en, bn),
            q, z, p1, (unsigned)out[0].cmd, neg,
            d1 != 0, d2 != 0, fmt_err(e_d2, bd2), dn != 0, fmt_err(e_dn, bdn),
            cb, fmt_err(e_cb, bcb));
    }

    if (CASE("S122-GMU-05.createiconindirect_geticoninfoex")) {
        typedef BOOL (WINAPI *p_giex)(HICON, PICONINFOEXW);
        p_giex fn_ex = (p_giex)GET(GetModuleHandleW(L"user32.dll"), "GetIconInfoExW");
        HBITMAP m16 = CreateBitmap(16, 16, 1, 1, NULL);
        HBITMAP m32 = CreateBitmap(16, 32, 1, 1, NULL);
        HBITMAP c16 = CreateBitmap(16, 16, 1, 32, NULL);
        ICONINFO ii, gi;
        ICONINFOEXW ex;
        HICON h_nm, h_bh, h_col, h_cur;
        DWORD e_nm, e_bh, e_cb = 0, e_di0, e_dc0;
        BITMAP bm;
        BOOL gcol = 0, r_badcb = 0, r_ex = 0, di0, dc0;
        char b1[16], b2[16], b3[16], b4[16];
        memset(&bm, 0, sizeof bm);
        ii.fIcon = TRUE; ii.xHotspot = 0; ii.yHotspot = 0; ii.hbmMask = NULL; ii.hbmColor = c16;
        SetLastError(S122_SENTINEL); h_nm = CreateIconIndirect(&ii); e_nm = GetLastError();
        ii.hbmMask = m32; ii.hbmColor = c16;
        SetLastError(S122_SENTINEL); h_bh = CreateIconIndirect(&ii); e_bh = GetLastError();
        ii.hbmMask = m16; ii.hbmColor = c16;
        h_col = CreateIconIndirect(&ii);
        memset(&gi, 0, sizeof gi);
        if (h_col) {
            gcol = GetIconInfo(h_col, &gi);
            if (gcol && gi.hbmColor) GetObjectW(gi.hbmColor, sizeof bm, &bm);
            if (gi.hbmMask) DeleteObject(gi.hbmMask);
            if (gi.hbmColor) DeleteObject(gi.hbmColor);
        }
        ii.fIcon = FALSE; ii.xHotspot = 3; ii.yHotspot = 5; ii.hbmMask = m32; ii.hbmColor = NULL;
        h_cur = CreateIconIndirect(&ii);
        memset(&ex, 0, sizeof ex);
        if (h_cur && fn_ex) {
            ex.cbSize = 4; SetLastError(0); r_badcb = fn_ex(h_cur, &ex); e_cb = GetLastError();
            memset(&ex, 0, sizeof ex); ex.cbSize = sizeof ex;
            r_ex = fn_ex(h_cur, &ex);
            if (ex.hbmMask) DeleteObject(ex.hbmMask);
            if (ex.hbmColor) DeleteObject(ex.hbmColor);
        }
        SetLastError(S122_SENTINEL); di0 = DestroyIcon(NULL); e_di0 = GetLastError();
        SetLastError(S122_SENTINEL); dc0 = DestroyCursor(NULL); e_dc0 = GetLastError();
        if (h_nm) DestroyIcon(h_nm);
        if (h_bh) DestroyIcon(h_bh);
        if (h_col) DestroyIcon(h_col);
        if (h_cur) DestroyCursor(h_cur);
        DeleteObject(m16); DeleteObject(m32); DeleteObject(c16);
        g_ret = 1; g_err = 0;
        ROW("nm=%d/%s bh=%d/%s col=%d/%d/%d/%ldx%ld/%d cur=%d/%d/%lu/%d/%d/%lu,%lu/%d d0=%d/%s/%d/%s",
            h_nm != NULL, fmt_err(e_nm, b1), h_bh != NULL, fmt_err(e_bh, b2),
            h_col != NULL, gcol && gi.fIcon == 1, gi.hbmColor != NULL && gi.hbmColor != c16,
            (long)bm.bmWidth, (long)bm.bmHeight, bm.bmBits != NULL,
            h_cur != NULL, r_badcb != 0, (unsigned long)e_cb, r_ex != 0, ex.fIcon != 0,
            (unsigned long)ex.xHotspot, (unsigned long)ex.yHotspot, ex.hbmColor == NULL,
            di0 != 0, fmt_err(e_di0, b3), dc0 != 0, fmt_err(e_dc0, b4));
    }

    if (CASE("S122-GMU-06.copyimage_bitmap_icon_flags")) {
        HDC hdc = GetDC(NULL);
        HBITMAP b1 = CreateCompatibleBitmap(hdc, 16, 16);
        HBITMAP b2 = CreateCompatibleBitmap(hdc, 16, 16);
        HANDLE b_ret, b_mono, b_dib, b_del, ic_ret, ic_del;
        BITMAP bm_m, bm_d;
        HBITMAP m32 = CreateBitmap(16, 32, 1, 1, NULL);
        ICONINFO ii = { TRUE, 0, 0, m32, NULL };
        HICON ic1 = CreateIconIndirect(&ii);
        int same_bmp = 0, b2_gone = 0, b_del_ok = 0, same_ic = 0, ic1_dead = 0, ic_del_ok = 0;
        DWORD alive_b1 = 0;
        ReleaseDC(NULL, hdc);
        memset(&bm_m, 0, sizeof bm_m); memset(&bm_d, 0, sizeof bm_d);
        b_ret = CopyImage(b1, IMAGE_BITMAP, 0, 0, LR_COPYRETURNORG | LR_COPYDELETEORG);
        same_bmp = (b_ret == b1);
        alive_b1 = GetObjectType(b1);
        if (b_ret && b_ret != b1) DeleteObject(b_ret);
        if (alive_b1) DeleteObject(b1);
        b_mono = CopyImage(b2, IMAGE_BITMAP, 8, 8, LR_MONOCHROME);
        if (b_mono) { GetObjectW(b_mono, sizeof bm_m, &bm_m); DeleteObject(b_mono); }
        b_dib = CopyImage(b2, IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION | LR_MONOCHROME);
        if (b_dib) { GetObjectW(b_dib, sizeof bm_d, &bm_d); DeleteObject(b_dib); }
        b_del = CopyImage(b2, IMAGE_BITMAP, 12, 12, LR_COPYDELETEORG);
        b2_gone = (GetObjectType(b2) == 0);
        b_del_ok = (GetObjectType(b_del) == OBJ_BITMAP);
        if (!b2_gone) DeleteObject(b2);
        if (b_del) DeleteObject(b_del);

        ic_ret = CopyImage(ic1, IMAGE_ICON, 0, 0, LR_COPYRETURNORG | LR_COPYDELETEORG);
        same_ic = (ic_ret == ic1);
        if (ic_ret && ic_ret != ic1) DestroyIcon((HICON)ic_ret);
        ic_del = CopyImage(ic1, IMAGE_ICON, 32, 32, LR_COPYDELETEORG);
        ic1_dead = (DestroyIcon(ic1) == FALSE);
        ic_del_ok = (ic_del != NULL);
        if (ic_del) DestroyIcon((HICON)ic_del);
        DeleteObject(m32);
        g_ret = 1; g_err = 0;
        ROW("ret=%d/%lu mono=%ldx%ld/%u dib=%d/%d del=%d/%d icret=%d icdel=%d/%d",
            same_bmp, (unsigned long)alive_b1,
            (long)bm_m.bmWidth, (long)bm_m.bmHeight, (unsigned)bm_m.bmBitsPixel,
            bm_d.bmBits != NULL, bm_d.bmBitsPixel > 1,
            b2_gone, b_del_ok, same_ic, ic1_dead, ic_del_ok);
    }

    if (CASE("S122-GMU-07.setwindowrgn_ownership_and_types")) {
        HWND hw = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        HRGN dst = CreateRectRgn(1, 1, 2, 2);
        HBRUSH hb = CreateSolidBrush(RGB(1, 2, 3));
        HRGN r_emp, r_sim, r_a, r_b;
        int r_none, r_clr0, r_br, k_emp, r_s1, k_sim, k_cmp, r_clr1, k_after;
        DWORD e_br, ot_after;
        char eb[16];
        r_none = GetWindowRgn(hw, dst);
        r_clr0 = SetWindowRgn(hw, NULL, FALSE);
        SetLastError(S122_SENTINEL); r_br = SetWindowRgn(hw, (HRGN)hb, FALSE); e_br = GetLastError();
        DeleteObject(hb);
        r_emp = CreateRectRgn(0, 0, 0, 0);
        SetWindowRgn(hw, r_emp, FALSE);
        k_emp = GetWindowRgn(hw, dst);
        r_sim = CreateRectRgn(0, 0, 40, 40);
        r_s1 = SetWindowRgn(hw, r_sim, FALSE);
        ot_after = GetObjectType(r_sim);
        k_sim = GetWindowRgn(hw, dst);
        r_a = CreateRectRgn(0, 0, 20, 40);
        r_b = CreateRectRgn(0, 20, 40, 40);
        CombineRgn(r_a, r_a, r_b, RGN_OR);
        DeleteObject(r_b);
        SetWindowRgn(hw, r_a, FALSE);
        k_cmp = GetWindowRgn(hw, dst);
        r_clr1 = SetWindowRgn(hw, NULL, FALSE);
        k_after = GetWindowRgn(hw, dst);
        DeleteObject(dst);
        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("none=%d clr0=%d br=%d/%s emp=%d sim=%d/%lu/%d cmp=%d clr1=%d/%d",
            r_none, r_clr0, r_br, fmt_err(e_br, eb), k_emp, r_s1, (unsigned long)ot_after,
            k_sim, k_cmp, r_clr1, k_after);
    }

    if (CASE("S122-GMU-08.caret_show_hide_pos_destroy")) {
        HWND hw = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        BOOL c1, s1, s2, h1, h2, s3, s4, sp, gp1, dc, gp2, dc2, bt0;
        DWORD e_s2, e_dc2, e_bt0;
        POINT pt1 = { 0, 0 }, pt2 = { 0, 0 };
        char b1[16], b2[16], b3[16];
        c1 = CreateCaret(hw, NULL, 2, 16);
        s1 = ShowCaret(hw);
        SetLastError(S122_SENTINEL); s2 = ShowCaret(hw); e_s2 = GetLastError();
        h1 = HideCaret(NULL); h2 = HideCaret(hw);
        s3 = ShowCaret(NULL); s4 = ShowCaret(hw);
        sp = SetCaretPos(17, 29);
        gp1 = GetCaretPos(&pt1);
        dc = DestroyCaret();
        gp2 = GetCaretPos(&pt2);
        SetLastError(S122_SENTINEL); dc2 = DestroyCaret(); e_dc2 = GetLastError();
        SetLastError(S122_SENTINEL); bt0 = SetCaretBlinkTime(0); e_bt0 = GetLastError();
        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("cr=%d s1=%d s2=%d/%s nh=%d/%d/%d/%d pos=%d/%ld,%ld/%d/%d/%ld,%ld dc2=%d/%s bt0=%d/%s",
            c1 != 0, s1 != 0, s2 != 0, fmt_err(e_s2, b1),
            h1 != 0, h2 != 0, s3 != 0, s4 != 0,
            sp != 0, (long)pt1.x, (long)pt1.y, dc != 0, gp2 != 0, (long)pt2.x, (long)pt2.y,
            dc2 != 0, fmt_err(e_dc2, b2), bt0 != 0, fmt_err(e_bt0, b3));
        (void)gp1;
    }

    if (CASE("S122-GMU-09.thread_hooks_live_delivery")) {
        DWORD tid = GetCurrentThreadId(), e_cwp;
        HHOOK hcwp, hgm, hcbt;
        HWND hw;
        MSG msg;
        BOOL u1 = 0, u2 = 0, u3 = 0;
        char eb[16];
        g_cbt_cr = 0; g_cbt_ds = 0; g_cwp_hit = 0; g_gm_hit = 0;
        SetLastError(S122_SENTINEL);
        hcwp = SetWindowsHookExW(WH_CALLWNDPROC, hk09_cwp, NULL, tid);
        e_cwp = GetLastError();
        hgm = SetWindowsHookExW(WH_GETMESSAGE, hk09_gm, NULL, tid);
        hcbt = SetWindowsHookExW(WH_CBT, hk09_cbt, NULL, tid);
        hw = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
        if (hw) {
            SendMessageW(hw, WM_APP + 11, 0x42, 0);
            PostMessageW(hw, WM_APP + 12, 0x43, 0);
            PeekMessageW(&msg, hw, WM_APP + 12, WM_APP + 12, PM_REMOVE);
            DestroyWindow(hw);
        }
        if (hcbt) u1 = UnhookWindowsHookEx(hcbt);
        if (hgm) u2 = UnhookWindowsHookEx(hgm);
        if (hcwp) u3 = UnhookWindowsHookEx(hcwp);
        g_ret = 1; g_err = 0;
        ROW("inst=%d/%s/%d/%d cbt=%d/%d cwp=%d gm=%d unh=%d/%d/%d",
            hcwp != NULL, fmt_err(e_cwp, eb), hgm != NULL, hcbt != NULL,
            g_cbt_cr >= 1, g_cbt_ds >= 1, g_cwp_hit, g_gm_hit,
            u1 != 0, u2 != 0, u3 != 0);
    }

    if (CASE("S122-GMU-10.hooks_validation_and_double_unhook")) {
        DWORD tid = GetCurrentThreadId(), e1, e2, e3, e4, e_u2 = 0, e_u0;
        HHOOK h1, h2, h3, h4, h5;
        BOOL u1 = 0, u2 = 0, u0;
        char b1[16], b2[16];
        SetLastError(0); h1 = SetWindowsHookExW(99, hk10_dummy, NULL, tid); e1 = GetLastError();
        SetLastError(0); h2 = SetWindowsHookExW(WH_CBT, NULL, NULL, tid); e2 = GetLastError();
        SetLastError(0); h3 = SetWindowsHookExW(WH_CBT, hk10_dummy, NULL, 0); e3 = GetLastError();
        SetLastError(0); h4 = SetWindowsHookExW(WH_KEYBOARD_LL, hk10_dummy, NULL, tid); e4 = GetLastError();
        h5 = SetWindowsHookExW(WH_CBT, hk10_dummy, NULL, tid);
        if (h5) {
            u1 = UnhookWindowsHookEx(h5);
            SetLastError(S122_SENTINEL); u2 = UnhookWindowsHookEx(h5); e_u2 = GetLastError();
        }
        SetLastError(S122_SENTINEL); u0 = UnhookWindowsHookEx(NULL); e_u0 = GetLastError();
        if (h1) UnhookWindowsHookEx(h1);
        if (h2) UnhookWindowsHookEx(h2);
        if (h3) UnhookWindowsHookEx(h3);
        if (h4) UnhookWindowsHookEx(h4);
        g_ret = 1; g_err = 0;
        ROW("badid=%d/%lu badfn=%d/%lu nomod=%d/%lu glob=%d/%lu unh=%d/%d/%s/%d/%s",
            h1 != NULL, (unsigned long)e1, h2 != NULL, (unsigned long)e2,
            h3 != NULL, (unsigned long)e3, h4 != NULL, (unsigned long)e4,
            u1 != 0, u2 != 0, fmt_err(e_u2, b1), u0 != 0, fmt_err(e_u0, b2));
    }

    if (CASE("S122-GMU-11.global_atom_limits_and_refcount")) {
        ATOM a_emp, a255, a256, aa256, r1, r2, f2, d3;
        DWORD e_emp, e256, ea256, e_f2, e_d3;
        WCHAR s255[260], s256[260], u[64];
        char sa256[260];
        int i, f1 = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16];
        SetLastError(S122_SENTINEL); a_emp = GlobalAddAtomW(L""); e_emp = GetLastError();
        for (i = 0; i < 255; i++) { s255[i] = L'A'; s256[i] = L'A'; sa256[i] = 'A'; }
        s255[0] = L'S'; s255[1] = L'1'; s255[2] = L'2'; s255[3] = L'2'; s255[255] = 0;
        s256[0] = L'S'; s256[1] = L'1'; s256[2] = L'2'; s256[3] = L'2'; s256[255] = L'X'; s256[256] = 0;
        sa256[0] = 'S'; sa256[1] = '1'; sa256[2] = '2'; sa256[3] = '2'; sa256[255] = 'X'; sa256[256] = 0;
        a255 = GlobalAddAtomW(s255);
        SetLastError(S122_SENTINEL); a256 = GlobalAddAtomW(s256); e256 = GetLastError();
        SetLastError(S122_SENTINEL); aa256 = GlobalAddAtomA(sa256); ea256 = GetLastError();
        if (a255) GlobalDeleteAtom(a255);
        if (a256) GlobalDeleteAtom(a256);
        if (aa256) GlobalDeleteAtom(aa256);

        _snwprintf(u, 64, L"S122_RefAtom_%lu", (unsigned long)GetCurrentProcessId());
        r1 = GlobalAddAtomW(u); r2 = GlobalAddAtomW(u);
        GlobalDeleteAtom(r1);
        f1 = (GlobalFindAtomW(u) == r1 && r1 != 0);
        GlobalDeleteAtom(r1);
        SetLastError(S122_SENTINEL); f2 = GlobalFindAtomW(u); e_f2 = GetLastError();
        SetLastError(S122_SENTINEL); d3 = GlobalDeleteAtom(r1); e_d3 = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("emp=%d/%s l255=%d l256=%d/%s/%d/%s ref=%d/%d/%d/%s/%d/%s",
            a_emp != 0, fmt_err(e_emp, b1), a255 != 0,
            a256 != 0, fmt_err(e256, b2), aa256 != 0, fmt_err(ea256, b3),
            r1 == r2 && r1 != 0, f1, f2 != 0, fmt_err(e_f2, b4), d3 != 0, fmt_err(e_d3, b5));
    }

    if (CASE("S122-GMU-12.globalgetatomname_w_vs_a_truncation")) {
        ATOM a = GlobalAddAtomW(L"S122_Trunc");
        WCHAR wb[16];
        char ab[16];
        UINT w5, w10, w11, a5, a10, a11, w0, bad;
        DWORD ew5, ew10, ea5, ea10, ew0, ebad;
        int w5_nul, w10_nul, a5_nul, a10_nul;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];
        int i;
        for (i = 0; i < 16; i++) wb[i] = L'Z';
        SetLastError(S122_SENTINEL); w5 = GlobalGetAtomNameW(a, wb, 5); ew5 = GetLastError(); w5_nul = (wb[4] == 0);
        for (i = 0; i < 16; i++) wb[i] = L'Z';
        SetLastError(S122_SENTINEL); w10 = GlobalGetAtomNameW(a, wb, 10); ew10 = GetLastError(); w10_nul = (wb[9] == 0);
        w11 = GlobalGetAtomNameW(a, wb, 11);

        memset(ab, 'Z', sizeof ab);
        SetLastError(S122_SENTINEL); a5 = GlobalGetAtomNameA(a, ab, 5); ea5 = GetLastError(); a5_nul = (ab[4] == 0);
        memset(ab, 'Z', sizeof ab);
        SetLastError(S122_SENTINEL); a10 = GlobalGetAtomNameA(a, ab, 10); ea10 = GetLastError(); a10_nul = (ab[9] == 0);
        a11 = GlobalGetAtomNameA(a, ab, 11);

        SetLastError(S122_SENTINEL); w0 = GlobalGetAtomNameW(a, wb, 0); ew0 = GetLastError();
        SetLastError(S122_SENTINEL); bad = GlobalGetAtomNameW(0xCFFE, wb, 16); ebad = GetLastError();
        if (a) GlobalDeleteAtom(a);
        g_ret = 1; g_err = 0;
        ROW("w5=%u/%s/%d w10=%u/%s/%d w11=%u a5=%u/%s/%d a10=%u/%s/%d a11=%u z=%u/%s bad=%u/%s",
            w5, fmt_err(ew5, b1), w5_nul, w10, fmt_err(ew10, b2), w10_nul, w11,
            a5, fmt_err(ea5, b3), a5_nul, a10, fmt_err(ea10, b4), a10_nul, a11,
            w0, fmt_err(ew0, b5), bad, fmt_err(ebad, b6));
    }

    if (CASE("S122-GMU-13.registerwindowmessage_limits_hash")) {
        UINT m_emp, m1, m2, m255, m256, m_hash;
        DWORD e_emp, e256;
        WCHAR s255[260], s256[260];
        int i, in_global;
        char b1[16], b2[16];
        SetLastError(S122_SENTINEL); m_emp = RegisterWindowMessageW(L""); e_emp = GetLastError();
        m1 = RegisterWindowMessageW(L"S122_WinMsg_Case");
        m2 = RegisterWindowMessageW(L"s122_winmsg_case");
        in_global = (GlobalFindAtomW(L"S122_WinMsg_Case") != 0);
        for (i = 0; i < 255; i++) { s255[i] = L'M'; s256[i] = L'M'; }
        s255[0] = L'S'; s255[255] = 0;
        s256[0] = L'S'; s256[255] = L'X'; s256[256] = 0;
        m255 = RegisterWindowMessageW(s255);
        SetLastError(S122_SENTINEL); m256 = RegisterWindowMessageW(s256); e256 = GetLastError();
        m_hash = RegisterWindowMessageW(L"#1234");
        g_ret = 1; g_err = 0;
        ROW("emp=%u/%s ci=%d/%d l255=%d l256=%u/%s hash=%d",
            m_emp, fmt_err(e_emp, b1), m1 >= 0xC000 && m1 == m2, in_global,
            m255 >= 0xC000, m256, fmt_err(e256, b2),
            m_hash == 1234 ? 1234 : (m_hash >= 0xC000 ? 1 : (int)m_hash));
    }

    if (CASE("S122-GMU-14.sendmessagetimeout_flags_hwnd_msg")) {
        HWND hw = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
        DWORD_PTR res = 0, res3 = 0, res4 = 0x777, res5 = 0x777;
        LRESULT r1, r2, r3, r4, r5, r6;
        DWORD e4, e5, e6;
        char b4[16], b5[16], b6[16];
        r1 = SendMessageTimeoutW(hw, WM_APP + 20, 0, 0, SMTO_NORMAL, 100, NULL);
        r2 = SendMessageTimeoutW(hw, WM_APP + 20, 0, 0, SMTO_ABORTIFHUNG, 0, &res);
        r3 = SendMessageTimeoutW(hw, WM_APP + 20, 0, 0, SMTO_NORMAL, 0xFFFFFFFFu, &res3);
        SetLastError(S122_SENTINEL); r4 = SendMessageTimeoutW(hw, WM_APP + 20, 0, 0, 0x100, 10, &res4); e4 = GetLastError();
        SetLastError(S122_SENTINEL); r5 = SendMessageTimeoutW((HWND)(INT_PTR)0x123456, WM_NULL, 0, 0, SMTO_NORMAL, 10, &res5); e5 = GetLastError();
        SetLastError(S122_SENTINEL); r6 = SendMessageTimeoutW(hw, 0x10000, 0, 0, SMTO_NORMAL, 10, &res); e6 = GetLastError();
        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("nl=%d ok=%d/%lX negt=%d/%lX badf=%d/%s/%lX badh=%d/%s/%lX bigm=%d/%s",
            r1 != 0, r2 != 0, (unsigned long)res, r3 != 0, (unsigned long)res3,
            r4 != 0, fmt_err(e4, b4), (unsigned long)res4,
            r5 != 0, fmt_err(e5, b5), (unsigned long)res5,
            r6 != 0, fmt_err(e6, b6));
    }

    if (CASE("S122-GMU-15.clienttoscreen_mapwindowpoints_rtl")) {
        HWND hw = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_POPUP, 50, 60, 200, 100, NULL, NULL, NULL, NULL);
        HWND hrtl = CreateWindowExW(WS_EX_LAYOUTRTL, L"S122_GMU_WND", L"", WS_POPUP, 50, 60, 200, 100, NULL, NULL, NULL, NULL);
        POINT p = { 10, 20 }, ps, pc;
        RECT r = { 10, 5, 30, 25 };
        BOOL c_nl, c_dk, c_hw, s_hw;
        int m0, mbad, msame;
        DWORD e_cnl, emb, esame;
        char b1[16], b2[16], b3[16];
        SetLastError(S122_SENTINEL); c_nl = ClientToScreen(NULL, &p); e_cnl = GetLastError();
        c_dk = ClientToScreen(GetDesktopWindow(), &p);
        p.x = 10; p.y = 20; c_hw = ClientToScreen(hw, &p); ps = p;
        s_hw = ScreenToClient(hw, &p); pc = p;
        m0 = MapWindowPoints(hw, NULL, NULL, 0);
        SetLastError(S122_SENTINEL); mbad = MapWindowPoints((HWND)(INT_PTR)0x123456, NULL, NULL, 0); emb = GetLastError();
        SetLastError(S122_SENTINEL); msame = MapWindowPoints(hw, hw, &p, 1); esame = GetLastError();
        MapWindowPoints(hrtl, NULL, (LPPOINT)&r, 2);
        DestroyWindow(hw); DestroyWindow(hrtl);
        (void)c_hw; (void)s_hw;
        g_ret = 1; g_err = 0;
        ROW("cnl=%d/%s cdk=%d rt=%ld,%ld/%ld,%ld m0=%d,%d mbad=%d/%s same=%d/%s rtl=%d/%ld,%ld",
            c_nl != 0, fmt_err(e_cnl, b1), c_dk != 0,
            (long)ps.x, (long)ps.y, (long)pc.x, (long)pc.y,
            (int)(short)LOWORD(m0), (int)(short)HIWORD(m0),
            mbad, fmt_err(emb, b2), msame, fmt_err(esame, b3),
            r.left <= r.right, (long)r.left, (long)r.right);
    }

    if (CASE("S122-GMU-16.menustate_submenu_defaultitem")) {
        HMENU hm = CreatePopupMenu(), sub = CreatePopupMenu();
        UINT st_sub, id_sub, id_sep, id_ok, d0, d1, d2;
        BOOL gs0, gs1, sd, sd_clr;
        AppendMenuW(sub, MF_STRING, 301, L"S1");
        AppendMenuW(sub, MF_STRING, 302, L"S2");
        AppendMenuW(hm, MF_POPUP, (UINT_PTR)sub, L"Sub");
        AppendMenuW(hm, MF_SEPARATOR, 0, NULL);
        AppendMenuW(hm, MF_STRING | MF_CHECKED, 101, L"Item");
        st_sub = GetMenuState(hm, 0, MF_BYPOSITION);
        id_sub = GetMenuItemID(hm, 0);
        id_sep = GetMenuItemID(hm, 1);
        id_ok = GetMenuItemID(hm, 2);
        gs0 = (GetSubMenu(hm, 0) == sub);
        gs1 = (GetSubMenu(hm, 1) == NULL);
        d0 = GetMenuDefaultItem(hm, FALSE, 0);
        sd = SetMenuDefaultItem(hm, 101, FALSE);
        d1 = GetMenuDefaultItem(hm, FALSE, 0);
        sd_clr = SetMenuDefaultItem(hm, (UINT)-1, FALSE);
        d2 = GetMenuDefaultItem(hm, FALSE, 0);
        DestroyMenu(hm);
        g_ret = 1; g_err = 0;
        ROW("sub=%u/%d ids=%d,%u,%u gsm=%d/%d def=%d/%d/%u/%d/%d",
            (st_sub >> 8) & 0xFF, (st_sub & MF_POPUP) != 0,
            (int)id_sub, id_sep, id_ok, gs0, gs1,
            (int)d0, sd != 0, d1, sd_clr != 0, (int)d2);
    }

    if (CASE("S122-GMU-17.local_atom_table_isolation")) {
        BOOL it = InitAtomTable(37);
        ATOM ai = AddAtomW(L"#42"), a1, a2, f2;
        WCHAR wb[32] = { 0 };
        char sa[32];
        UINT li = GetAtomNameW(ai, wb, 32);
        int in_glob, f1;
        DWORD e_f2;
        char eb[16];
        w_to_ascii(wb, sa, sizeof sa);
        a1 = AddAtomW(L"S122_LocalOnly");
        a2 = AddAtomW(L"s122_localonly");
        in_glob = (GlobalFindAtomW(L"S122_LocalOnly") != 0);
        DeleteAtom(a1);
        f1 = (FindAtomW(L"S122_LocalOnly") == a1);
        DeleteAtom(a1);
        SetLastError(S122_SENTINEL); f2 = FindAtomW(L"S122_LocalOnly"); e_f2 = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("init=%d int=%u/%u/%s iso=%d/%d ref=%d/%u/%s",
            it != 0, (unsigned)ai, li, sa,
            a1 >= 0xC000 && a1 == a2, in_glob, f1, (unsigned)f2, fmt_err(e_f2, eb));
    }

    if (CASE("S122-GMU-18.stock_cursor_icon_copy_destroy")) {
        HCURSOR hc = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
        HICON hi = LoadIconW(NULL, MAKEINTRESOURCEW(32512)), cp;
        ICONINFO ii, ii2, ii3;
        BOOL dc, gc, gi, dcp1 = 0, gcp = 0;
        DWORD e_gcp = 0;
        char eb[16];
        dc = DestroyCursor(hc);
        memset(&ii, 0, sizeof ii);
        gc = GetIconInfo(hc, &ii);
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        if (ii.hbmColor) DeleteObject(ii.hbmColor);

        memset(&ii2, 0, sizeof ii2);
        gi = GetIconInfo(hi, &ii2);
        if (ii2.hbmMask) DeleteObject(ii2.hbmMask);
        if (ii2.hbmColor) DeleteObject(ii2.hbmColor);

        cp = CopyIcon(hi);
        if (cp) {
            dcp1 = DestroyIcon(cp);
            memset(&ii3, 0, sizeof ii3);
            SetLastError(S122_SENTINEL); gcp = GetIconInfo(cp, &ii3); e_gcp = GetLastError();
            if (ii3.hbmMask) DeleteObject(ii3.hbmMask);
            if (ii3.hbmColor) DeleteObject(ii3.hbmColor);
        }
        g_ret = 1; g_err = 0;
        ROW("dc=%d gc=%d gi=%d/%d cp=%d/%d/%d/%s",
            dc != 0, gc != 0, gi != 0, ii2.fIcon != 0,
            cp != NULL && cp != hi, dcp1 != 0, gcp != 0, fmt_err(e_gcp, eb));
    }
}

/* ============================================================================
 * Group 8: gmu_ctl (S122-GMU-19 .. S122-GMU-26)
 * ============================================================================ */
static int CALLBACK cmp20_lparam_asc(LPARAM a, LPARAM b, LPARAM ctx)
{
    (void)ctx;
    return (a < b) ? -1 : (a > b ? 1 : 0);
}

static int CALLBACK cmp20_idx_desc(LPARAM idx1, LPARAM idx2, LPARAM ctx)
{
    HWND lv = (HWND)ctx;
    LVITEMW it1, it2;
    memset(&it1, 0, sizeof it1); it1.mask = LVIF_PARAM; it1.iItem = (int)idx1;
    memset(&it2, 0, sizeof it2); it2.mask = LVIF_PARAM; it2.iItem = (int)idx2;
    SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&it1);
    SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&it2);
    return (it1.lParam > it2.lParam) ? -1 : (it1.lParam < it2.lParam ? 1 : 0);
}

typedef struct { const BYTE *data; DWORD len; DWORD pos; } S122_StreamIn;
static DWORD CALLBACK es26_in_cb(DWORD_PTR cookie, LPBYTE pb, LONG cb, LONG *pcb)
{
    S122_StreamIn *s = (S122_StreamIn *)cookie;
    DWORD rem = (s->pos < s->len) ? (s->len - s->pos) : 0;
    DWORD take = ((DWORD)cb < rem) ? (DWORD)cb : rem;
    if (take) { memcpy(pb, s->data + s->pos, take); s->pos += take; }
    *pcb = (LONG)take;
    return 0;
}

typedef struct { BYTE buf[256]; DWORD pos; DWORD abort_code; } S122_StreamOut;
static DWORD CALLBACK es26_out_cb(DWORD_PTR cookie, LPBYTE pb, LONG cb, LONG *pcb)
{
    S122_StreamOut *s = (S122_StreamOut *)cookie;
    if (s->abort_code) { *pcb = 0; return s->abort_code; }
    if (cb > 0 && s->pos + (DWORD)cb <= sizeof s->buf) {
        memcpy(s->buf + s->pos, pb, (size_t)cb);
        s->pos += (DWORD)cb;
    }
    *pcb = cb;
    return 0;
}

static void grp_gmu_ctl(int arg)
{
    INITCOMMONCONTROLSEX icc;
    (void)arg;
    ensure_s122_class();
    icc.dwSize = sizeof icc;
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_TAB_CLASSES | ICC_PROGRESS_CLASS | ICC_BAR_CLASSES;
    InitCommonControlsEx(&icc);

    if (CASE("S122-GMU-19.listview_items_subitems_nocol")) {
        HWND par = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
        HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT, 0, 0, 180, 180, par, NULL, NULL, NULL);
        LVITEMW it;
        LVCOLUMNW col;
        WCHAR buf[32] = { 0 };
        char sb[32];
        int idx0, idx_sub, idx_neg, set_nc, get_nc, c0, c1, idx99, set_c, get_c, cnt1, del, cnt2;
        memset(&it, 0, sizeof it); it.mask = LVIF_TEXT; it.iItem = 0; it.pszText = L"R0";
        idx0 = (int)SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        it.iSubItem = 1; it.pszText = L"Bad";
        idx_sub = (int)SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        it.iItem = -1; it.iSubItem = 0; it.pszText = L"Neg";
        idx_neg = (int)SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        memset(&it, 0, sizeof it); it.iSubItem = 1; it.pszText = L"S1";
        set_nc = (int)SendMessageW(lv, LVM_SETITEMTEXTW, 0, (LPARAM)&it);
        it.pszText = buf; it.cchTextMax = 32;
        get_nc = (int)SendMessageW(lv, LVM_GETITEMTEXTW, 0, (LPARAM)&it);

        memset(&col, 0, sizeof col); col.mask = LVCF_TEXT | LVCF_WIDTH; col.cx = 80; col.pszText = L"Col0";
        c0 = (int)SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
        col.pszText = L"Col1";
        c1 = (int)SendMessageW(lv, LVM_INSERTCOLUMNW, 1, (LPARAM)&col);

        memset(&it, 0, sizeof it); it.mask = LVIF_TEXT; it.iItem = 9999; it.pszText = L"R1";
        idx99 = (int)SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        memset(&it, 0, sizeof it); it.iSubItem = 1; it.pszText = L"SubA";
        set_c = (int)SendMessageW(lv, LVM_SETITEMTEXTW, 0, (LPARAM)&it);
        memset(buf, 0, sizeof buf); it.pszText = buf; it.cchTextMax = 32;
        get_c = (int)SendMessageW(lv, LVM_GETITEMTEXTW, 0, (LPARAM)&it);
        w_to_ascii(buf, sb, sizeof sb);

        cnt1 = (int)SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0);
        del = (int)SendMessageW(lv, LVM_DELETEALLITEMS, 0, 0);
        cnt2 = (int)SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0);
        DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("i0=%d isub=%d ineg=%d nocol=%d/%d col=%d/%d i99=%d sub=%d/%d/%s del=%d/%d/%d",
            idx0, idx_sub, idx_neg, set_nc, get_nc, c0, c1, idx99, set_c, get_c, sb, cnt1, del, cnt2);
    }

    if (CASE("S122-GMU-20.listview_find_and_sort")) {
        HWND par = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
        HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT, 0, 0, 180, 180, par, NULL, NULL, NULL);
        LVITEMW it;
        LVFINDINFOW fi;
        int f_ci, f_part, f_nowr, f_wr, f_par, s_null, s_ok, s_ex;
        LPARAM p0 = 0, p1 = 0, p2 = 0, px = 0;
        memset(&it, 0, sizeof it); it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = 0; it.pszText = L"Cherry"; it.lParam = 30; SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        it.iItem = 1; it.pszText = L"Apple";  it.lParam = 10; SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        it.iItem = 2; it.pszText = L"Banana"; it.lParam = 20; SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);

        memset(&fi, 0, sizeof fi); fi.flags = LVFI_STRING; fi.psz = L"banana";
        f_ci = (int)SendMessageW(lv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);
        fi.flags = LVFI_PARTIAL; fi.psz = L"app";
        f_part = (int)SendMessageW(lv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);
        fi.flags = LVFI_STRING; fi.psz = L"Apple";
        f_nowr = (int)SendMessageW(lv, LVM_FINDITEMW, 2, (LPARAM)&fi);
        fi.flags = LVFI_STRING | LVFI_WRAP;
        f_wr = (int)SendMessageW(lv, LVM_FINDITEMW, 2, (LPARAM)&fi);
        memset(&fi, 0, sizeof fi); fi.flags = LVFI_PARAM; fi.lParam = 30;
        f_par = (int)SendMessageW(lv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);

        s_null = (int)SendMessageW(lv, LVM_SORTITEMS, 0, 0);
        s_ok = (int)SendMessageW(lv, LVM_SORTITEMS, 0, (LPARAM)cmp20_lparam_asc);
        memset(&it, 0, sizeof it); it.mask = LVIF_PARAM;
        it.iItem = 0; SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&it); p0 = it.lParam;
        it.iItem = 1; SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&it); p1 = it.lParam;
        it.iItem = 2; SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&it); p2 = it.lParam;

        s_ex = (int)SendMessageW(lv, LVM_SORTITEMSEX, (WPARAM)lv, (LPARAM)cmp20_idx_desc);
        it.iItem = 0; SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&it); px = it.lParam;
        DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("find=%d/%d/%d/%d/%d snull=%d sort=%d/%ld,%ld,%ld sex=%d/%ld",
            f_ci, f_part, f_nowr, f_wr, f_par, s_null, s_ok,
            (long)p0, (long)p1, (long)p2, s_ex, (long)px);
    }

    if (CASE("S122-GMU-21.treeview_sort_expand_delete")) {
        HWND par = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
        HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD, 0, 0, 180, 180, par, NULL, NULL, NULL);
        TVINSERTSTRUCTW ins;
        HTREEITEM hP, hB, hA, r0, ch_root, ch_null, c1, c2, hp;
        int ex_leaf, ex_par, is_exp, cnt1, del, cnt2, del_null;
        memset(&ins, 0, sizeof ins);
        ins.hParent = TVI_ROOT; ins.hInsertAfter = TVI_LAST;
        ins.item.mask = TVIF_TEXT; ins.item.pszText = L"Parent";
        hP = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        ins.hParent = hP; ins.hInsertAfter = TVI_SORT; ins.item.pszText = L"Beta";
        hB = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        ins.item.pszText = L"Alpha";
        hA = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);

        r0 = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_ROOT, 0);
        ch_root = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_CHILD, (LPARAM)TVI_ROOT);
        ch_null = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_CHILD, 0);
        c1 = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_CHILD, (LPARAM)hP);
        c2 = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_NEXT, (LPARAM)c1);
        hp = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_PARENT, (LPARAM)c1);

        ex_leaf = (int)SendMessageW(tv, TVM_EXPAND, TVE_EXPAND, (LPARAM)hA);
        ex_par = (int)SendMessageW(tv, TVM_EXPAND, TVE_EXPAND, (LPARAM)hP);
        is_exp = ((SendMessageW(tv, TVM_GETITEMSTATE, (WPARAM)hP, TVIS_EXPANDED) & TVIS_EXPANDED) != 0);
        cnt1 = (int)SendMessageW(tv, TVM_GETCOUNT, 0, 0);
        del = (int)SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT);
        cnt2 = (int)SendMessageW(tv, TVM_GETCOUNT, 0, 0);
        del_null = (int)SendMessageW(tv, TVM_DELETEITEM, 0, 0);
        DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("nav=%d/%d/%d/%d/%d/%d ex=%d/%d/%d del=%d/%d/%d/%d",
            r0 == hP, ch_root == hP, ch_null == hP, c1 == hA, c2 == hB, hp == hP,
            ex_leaf != 0, ex_par != 0, is_exp, cnt1, del != 0, cnt2, del_null != 0);
    }

    if (CASE("S122-GMU-22.tabcontrol_sel_delete_extra")) {
        HWND par = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 220, 120, NULL, NULL, NULL, NULL);
        HWND tc = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD, 0, 0, 200, 100, par, NULL, NULL, NULL);
        TCITEMW ti;
        int s0, ex0, s1, ex1, prev1, oob, cur_oob, d0, cur_d0, d1, cur_d1, prev_neg, cur_neg;
        s0 = (int)SendMessageW(tc, TCM_GETCURSEL, 0, 0);
        ex0 = (int)SendMessageW(tc, TCM_SETITEMEXTRA, 8, 0);
        memset(&ti, 0, sizeof ti); ti.mask = TCIF_TEXT;
        ti.pszText = L"T0"; SendMessageW(tc, TCM_INSERTITEMW, 0, (LPARAM)&ti);
        s1 = (int)SendMessageW(tc, TCM_GETCURSEL, 0, 0);
        ex1 = (int)SendMessageW(tc, TCM_SETITEMEXTRA, 4, 0);
        ti.pszText = L"T1"; SendMessageW(tc, TCM_INSERTITEMW, 1, (LPARAM)&ti);
        ti.pszText = L"T2"; SendMessageW(tc, TCM_INSERTITEMW, 2, (LPARAM)&ti);
        prev1 = (int)SendMessageW(tc, TCM_SETCURSEL, 2, 0);
        oob = (int)SendMessageW(tc, TCM_SETCURSEL, 99, 0);
        cur_oob = (int)SendMessageW(tc, TCM_GETCURSEL, 0, 0);
        d0 = (int)SendMessageW(tc, TCM_DELETEITEM, 0, 0);
        cur_d0 = (int)SendMessageW(tc, TCM_GETCURSEL, 0, 0);
        d1 = (int)SendMessageW(tc, TCM_DELETEITEM, 1, 0);
        cur_d1 = (int)SendMessageW(tc, TCM_GETCURSEL, 0, 0);
        SendMessageW(tc, TCM_SETCURSEL, 0, 0);
        prev_neg = (int)SendMessageW(tc, TCM_SETCURSEL, (WPARAM)-1, 0);
        cur_neg = (int)SendMessageW(tc, TCM_GETCURSEL, 0, 0);
        DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("init=%d/%d ins=%d/%d sel=%d/%d/%d del=%d/%d/%d/%d neg=%d/%d",
            s0, ex0 != 0, s1, ex1 != 0, prev1, oob, cur_oob,
            d0 != 0, cur_d0, d1 != 0, cur_d1, prev_neg, cur_neg);
    }

    if (CASE("S122-GMU-23.progressbar_range32_neg_inverted")) {
        HWND par = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 80, NULL, NULL, NULL, NULL);
        HWND pb = CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_CHILD, 0, 0, 180, 24, par, NULL, NULL, NULL);
        int p_neg, p_cl, p_wrap, p_inv, st_bad;
        LRESULT old_neg;
        PBRANGE rg = { 0, 0 };
        SendMessageW(pb, PBM_SETRANGE32, (WPARAM)-50, (LPARAM)50);
        SendMessageW(pb, PBM_SETPOS, (WPARAM)-20, 0);
        p_neg = (int)SendMessageW(pb, PBM_GETPOS, 0, 0);
        old_neg = SendMessageW(pb, PBM_SETPOS, 10, 0);
        SendMessageW(pb, PBM_DELTAPOS, (WPARAM)-100, 0);
        p_cl = (int)SendMessageW(pb, PBM_GETPOS, 0, 0);
        SendMessageW(pb, PBM_SETRANGE32, 0, 10);
        SendMessageW(pb, PBM_SETPOS, 8, 0);
        SendMessageW(pb, PBM_SETSTEP, 5, 0);
        SendMessageW(pb, PBM_STEPIT, 0, 0);
        p_wrap = (int)SendMessageW(pb, PBM_GETPOS, 0, 0);
        SendMessageW(pb, PBM_SETRANGE32, 100, 50);
        SendMessageW(pb, PBM_GETRANGE, TRUE, (LPARAM)&rg);
        p_inv = (int)SendMessageW(pb, PBM_GETPOS, 0, 0);
        st_bad = (int)SendMessageW(pb, WM_USER + 16 /* PBM_SETSTATE */, 99, 0);
        DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("neg=%d/%d/%d cl=%d wrap=%d inv=%d,%d/%d stbad=%d",
            p_neg, old_neg == (LRESULT)(INT_PTR)-20, (int)old_neg,
            p_cl, p_wrap, rg.iLow, rg.iHigh, p_inv, st_bad);
    }

    if (CASE("S122-GMU-24.trackbar_tics_sel_pagesize")) {
        HWND par = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 80, NULL, NULL, NULL, NULL);
        HWND tb = CreateWindowExW(0, TRACKBAR_CLASSW, L"", WS_CHILD, 0, 0, 180, 32, par, NULL, NULL, NULL);
        int p1, t_oob, t1, t2, nt, g0, g1, sl0, sh0, pg1, pg2;
        SendMessageW(tb, TBM_SETRANGE, FALSE, MAKELONG((WORD)(SHORT)-10, (WORD)10));
        SendMessageW(tb, TBM_SETPOS, FALSE, 99);
        p1 = (int)SendMessageW(tb, TBM_GETPOS, 0, 0);
        t_oob = (int)SendMessageW(tb, TBM_SETTIC, 0, 50);
        t1 = (int)SendMessageW(tb, TBM_SETTIC, 0, 5);
        t2 = (int)SendMessageW(tb, TBM_SETTIC, 0, (LPARAM)-5);
        nt = (int)SendMessageW(tb, TBM_GETNUMTICS, 0, 0);
        g0 = (int)SendMessageW(tb, TBM_GETTIC, 0, 0);
        g1 = (int)SendMessageW(tb, TBM_GETTIC, 1, 0);
        SendMessageW(tb, TBM_SETSEL, FALSE, MAKELONG((WORD)(SHORT)-5, (WORD)5));
        sl0 = (int)SendMessageW(tb, TBM_GETSELSTART, 0, 0);
        sh0 = (int)SendMessageW(tb, TBM_GETSELEND, 0, 0);
        SendMessageW(tb, TBM_SETPAGESIZE, 0, 7);
        pg1 = (int)SendMessageW(tb, TBM_GETPAGESIZE, 0, 0);
        SendMessageW(tb, TBM_SETPAGESIZE, 0, (LPARAM)-1);
        pg2 = (int)SendMessageW(tb, TBM_GETPAGESIZE, 0, 0);
        DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("p1=%d tic=%d/%d/%d/%d/%d,%d sel0=%d,%d pg=%d/%d",
            p1, t_oob != 0, t1 != 0, t2 != 0, nt, g0, g1, sl0, sh0, pg1, pg2);
    }

    if (CASE("S122-GMU-25.richedit_settextex_gettextrange")) {
        HMODULE rm = LoadLibraryW(L"msftedit.dll");
        HWND par = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 120, NULL, NULL, NULL, NULL);
        HWND re = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 180, 100, par, NULL, NULL, NULL);
        SETTEXTEX st = { ST_DEFAULT, 1200 };
        GETTEXTEX gt;
        WCHAR buf[32] = { 0 }, buf2[32] = { 0 }, buf3[32] = { 0 };
        CHARRANGE cr = { 4, 1 }, cr2 = { -9, -9 };
        TEXTRANGEW tr;
        LRESULT r_st = 0, n_def = 0, n_crlf = 0, n_tr = 0, r_sel = 0;
        if (re) {
            r_st = SendMessageW(re, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)L"ab\r\ncd");
            memset(&gt, 0, sizeof gt); gt.cb = sizeof buf; gt.flags = GT_DEFAULT; gt.codepage = 1200;
            n_def = SendMessageW(re, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)buf);
            gt.cb = sizeof buf2; gt.flags = GT_USECRLF;
            n_crlf = SendMessageW(re, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)buf2);
            SendMessageW(re, EM_EXSETSEL, 0, (LPARAM)&cr);
            SendMessageW(re, EM_EXGETSEL, 0, (LPARAM)&cr2);
            tr.chrg.cpMin = 2; tr.chrg.cpMax = -1; tr.lpstrText = buf3;
            n_tr = SendMessageW(re, EM_GETTEXTRANGE, 0, (LPARAM)&tr);
            st.flags = ST_SELECTION;
            r_sel = SendMessageW(re, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)L"XY");
        }
        DestroyWindow(par);
        if (rm) FreeLibrary(rm);
        g_ret = 1; g_err = 0;
        ROW("st=%ld gt=%ld/%ld sel=%ld..%ld tr=%ld rep=%ld",
            (long)r_st, (long)n_def, (long)n_crlf, (long)cr2.cpMin, (long)cr2.cpMax,
            (long)n_tr, (long)r_sel);
    }

    if (CASE("S122-GMU-26.richedit_streamin_streamout")) {
        HMODULE rm = LoadLibraryW(L"msftedit.dll");
        HWND par = CreateWindowExW(0, L"S122_GMU_WND", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 120, NULL, NULL, NULL, NULL);
        HWND re = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 180, 100, par, NULL, NULL, NULL);
        LRESULT r_in = 0, mod = 0, r_out = 0, r_rtf = 0, r_bad = 0;
        DWORD err_in = 99, err_rtf = 99, err_bad = 0, err_ab = 0;
        int out_ok = 0, len_after = -1;
        char rtf_txt[32] = { 0 };
        if (re) {
            static const WCHAR w_hi[] = L"Hello";
            static const char a_rtf[] = "{\\rtf1\\ansi Hi}";
            static const char a_bad[] = "NOT_RTF";
            S122_StreamIn si;
            S122_StreamOut so;
            EDITSTREAM es;
            WCHAR tbuf[32] = { 0 };

            si.data = (const BYTE *)w_hi; si.len = 10; si.pos = 0;
            es.dwCookie = (DWORD_PTR)&si; es.dwError = 0; es.pfnCallback = es26_in_cb;
            r_in = SendMessageW(re, EM_STREAMIN, SF_TEXT | SF_UNICODE, (LPARAM)&es);
            err_in = es.dwError;
            mod = SendMessageW(re, EM_GETMODIFY, 0, 0);

            memset(&so, 0, sizeof so);
            es.dwCookie = (DWORD_PTR)&so; es.dwError = 0; es.pfnCallback = es26_out_cb;
            r_out = SendMessageW(re, EM_STREAMOUT, SF_TEXT | SF_UNICODE, (LPARAM)&es);
            out_ok = (so.pos >= 10 && memcmp(so.buf, w_hi, 10) == 0);

            si.data = (const BYTE *)a_rtf; si.len = (DWORD)strlen(a_rtf); si.pos = 0;
            es.dwCookie = (DWORD_PTR)&si; es.dwError = 0; es.pfnCallback = es26_in_cb;
            r_rtf = SendMessageW(re, EM_STREAMIN, SF_RTF, (LPARAM)&es);
            err_rtf = es.dwError;
            GetWindowTextW(re, tbuf, 32);
            w_to_ascii(tbuf, rtf_txt, sizeof rtf_txt);

            si.data = (const BYTE *)a_bad; si.len = (DWORD)strlen(a_bad); si.pos = 0;
            es.dwCookie = (DWORD_PTR)&si; es.dwError = 0; es.pfnCallback = es26_in_cb;
            r_bad = SendMessageW(re, EM_STREAMIN, SF_RTF, (LPARAM)&es);
            err_bad = es.dwError;
            len_after = GetWindowTextLengthW(re);

            si.data = (const BYTE *)w_hi; si.len = 10; si.pos = 0;
            es.dwCookie = (DWORD_PTR)&si; es.dwError = 0; es.pfnCallback = es26_in_cb;
            SendMessageW(re, EM_STREAMIN, SF_TEXT | SF_UNICODE, (LPARAM)&es);
            memset(&so, 0, sizeof so); so.abort_code = 0x555;
            es.dwCookie = (DWORD_PTR)&so; es.dwError = 0; es.pfnCallback = es26_out_cb;
            SendMessageW(re, EM_STREAMOUT, SF_TEXT | SF_UNICODE, (LPARAM)&es);
            err_ab = es.dwError;
        }
        DestroyWindow(par);
        if (rm) FreeLibrary(rm);
        g_ret = 1; g_err = 0;
        ROW("in=%ld/%lu/%ld out=%ld/%d rtf=%d/%lu/%s bad=%ld/%d/%d abort=%lX",
            (long)r_in, (unsigned long)err_in, (long)mod,
            (long)r_out, out_ok, r_rtf > 0, (unsigned long)err_rtf, rtf_txt,
            (long)r_bad, err_bad != 0, len_after, (unsigned long)err_ab);
    }
}

/* ============================================================================
 * Group 9: gmu_gdip (S122-GMU-27 .. S122-GMU-33)
 * ============================================================================ */
typedef struct { UINT32 ver; void *dbg; BOOL sup_bg; BOOL sup_ext; } S122_GpStartIn;
typedef struct { INT X, Y, Width, Height; } S122_GpRect;
typedef struct { float X, Y, Width, Height; } S122_GpRectF;
typedef struct { float X, Y; } S122_GpPtF;
typedef struct { UINT Width, Height; INT Stride, PixelFormat; void *Scan0; UINT_PTR Reserved; } S122_GpBmpData;
typedef struct { INT Count; S122_GpPtF *Points; BYTE *Types; } S122_GpPathData;

static int round_f(float v) { return (int)(v >= 0.0f ? v + 0.5f : v - 0.5f); }

static void grp_gmu_gdip(int arg)
{
    typedef int (WINAPI *p_start)(ULONG_PTR *, const S122_GpStartIn *, void *);
    typedef void (WINAPI *p_shut)(ULONG_PTR);
    HMODULE gm = LoadLibraryW(L"gdiplus.dll");
    p_start fn_start = gm ? (p_start)GET(gm, "GdiplusStartup") : NULL;
    p_shut fn_shut = gm ? (p_shut)GET(gm, "GdiplusShutdown") : NULL;
    ULONG_PTR tok = 0;
    S122_GpStartIn si = { 1, NULL, FALSE, FALSE };
    int started = (fn_start && fn_shut && fn_start(&tok, &si, NULL) == 0);
    (void)arg;

    if (CASE("S122-GMU-27.gdip_bitmap_pixel_formats_bounds")) {
        typedef int (WINAPI *p_cbmp)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *p_disp)(void *);
        typedef int (WINAPI *p_spix)(void *, INT, INT, DWORD);
        typedef int (WINAPI *p_gpix)(void *, INT, INT, DWORD *);
        int s_set32 = -1, s_get32 = -1, s_set24 = -1, s_get24 = -1, s_neg = -1, s_oob = -1, s_g8 = -1, s_s8 = -1;
        DWORD c32 = 0, c24 = 0, c = 0, c8 = 0;
        if (started) {
            p_cbmp fn_cb = (p_cbmp)GET(gm, "GdipCreateBitmapFromScan0");
            p_disp fn_di = (p_disp)GET(gm, "GdipDisposeImage");
            p_spix fn_sp = (p_spix)GET(gm, "GdipBitmapSetPixel");
            p_gpix fn_gp = (p_gpix)GET(gm, "GdipBitmapGetPixel");
            void *b32 = NULL, *b24 = NULL, *b8 = NULL;
            if (fn_cb && fn_di && fn_sp && fn_gp) {
                if (fn_cb(4, 4, 0, 0x26200A, NULL, &b32) == 0 && b32) {
                    s_set32 = fn_sp(b32, 1, 2, 0x80112233u);
                    s_get32 = fn_gp(b32, 1, 2, &c32);
                    s_neg = fn_gp(b32, -1, 0, &c);
                    s_oob = fn_sp(b32, 4, 0, 0xFF000000u);
                    fn_di(b32);
                }
                if (fn_cb(4, 4, 0, 0x21808, NULL, &b24) == 0 && b24) {
                    s_set24 = fn_sp(b24, 0, 0, 0xFF445566u);
                    s_get24 = fn_gp(b24, 0, 0, &c24);
                    fn_di(b24);
                }
                if (fn_cb(4, 4, 0, 0x30803, NULL, &b8) == 0 && b8) {
                    s_g8 = fn_gp(b8, 0, 0, &c8);
                    s_s8 = fn_sp(b8, 0, 0, 0xFFFF0000u);
                    fn_di(b8);
                }
            }
        }
        g_ret = 1; g_err = 0;
        ROW("p32=%d/%d/%08lX p24=%d/%d/%08lX oob=%d/%d idx8=%d/%d",
            s_set32, s_get32, (unsigned long)c32, s_set24, s_get24, (unsigned long)c24,
            s_neg, s_oob, s_g8, s_s8);
    }

    if (CASE("S122-GMU-28.gdip_bitmap_lockbits_modes")) {
        typedef int (WINAPI *p_cbmp)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *p_disp)(void *);
        typedef int (WINAPI *p_spix)(void *, INT, INT, DWORD);
        typedef int (WINAPI *p_gpix)(void *, INT, INT, DWORD *);
        typedef int (WINAPI *p_lock)(void *, const S122_GpRect *, UINT, INT, S122_GpBmpData *);
        typedef int (WINAPI *p_unlock)(void *, S122_GpBmpData *);
        int s_u0 = -1, s_oob1 = -1, s_oob2 = -1, s_oob3 = -1, s_l1 = -1, s_l2 = -1, s_u1 = -1;
        int s_usm = -1, s_uok = -1, u_eq = 0, s_conv = -1, bgr_ok = 0;
        DWORD c_after = 0;
        if (started) {
            p_cbmp fn_cb = (p_cbmp)GET(gm, "GdipCreateBitmapFromScan0");
            p_disp fn_di = (p_disp)GET(gm, "GdipDisposeImage");
            p_spix fn_sp = (p_spix)GET(gm, "GdipBitmapSetPixel");
            p_gpix fn_gp = (p_gpix)GET(gm, "GdipBitmapGetPixel");
            p_lock fn_lk = (p_lock)GET(gm, "GdipBitmapLockBits");
            p_unlock fn_ul = (p_unlock)GET(gm, "GdipBitmapUnlockBits");
            void *b = NULL;
            if (fn_cb && fn_di && fn_sp && fn_gp && fn_lk && fn_ul &&
                fn_cb(4, 4, 0, 0x26200A, NULL, &b) == 0 && b) {
                S122_GpBmpData bd;
                S122_GpRect r_all = { 0, 0, 4, 4 };
                S122_GpRect r1 = { -1, 0, 2, 2 }, r2 = { 2, 0, 3, 2 }, r3 = { 0, 0, 0, 2 };
                BYTE ubuf[64];
                fn_sp(b, 0, 0, 0xFF102030u);
                memset(&bd, 0, sizeof bd);
                s_u0 = fn_ul(b, &bd);
                s_oob1 = fn_lk(b, &r1, 1, 0x26200A, &bd);
                s_oob2 = fn_lk(b, &r2, 1, 0x26200A, &bd);
                s_oob3 = fn_lk(b, &r3, 1, 0x26200A, &bd);
                s_l1 = fn_lk(b, &r_all, 1, 0x26200A, &bd);
                s_l2 = fn_lk(b, &r_all, 1, 0x26200A, &bd);
                s_u1 = fn_ul(b, &bd);

                memset(ubuf, 0, sizeof ubuf);
                memset(&bd, 0, sizeof bd); bd.Scan0 = ubuf; bd.Stride = 4;
                s_usm = fn_lk(b, &r_all, 1 | 4, 0x26200A, &bd);
                if (s_usm == 0) fn_ul(b, &bd);

                memset(&bd, 0, sizeof bd); bd.Scan0 = ubuf; bd.Stride = 16;
                s_uok = fn_lk(b, &r_all, 1 | 4, 0x26200A, &bd);
                if (s_uok == 0) {
                    DWORD px = 0; memcpy(&px, ubuf, 4);
                    u_eq = (px == 0xFF102030u);
                    fn_ul(b, &bd);
                }

                memset(&bd, 0, sizeof bd);
                s_conv = fn_lk(b, &r_all, 1 | 2, 0x21808, &bd);
                if (s_conv == 0 && bd.Scan0) {
                    BYTE *p = (BYTE *)bd.Scan0;
                    bgr_ok = (p[0] == 0x30 && p[1] == 0x20 && p[2] == 0x10);
                    p[0] = 0x99; p[1] = 0x88; p[2] = 0x77;
                    fn_ul(b, &bd);
                    fn_gp(b, 0, 0, &c_after);
                }
                fn_di(b);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("u0=%d oob=%d/%d/%d dbl=%d/%d/%d user=%d/%d/%d conv=%d/%d/%08lX",
            s_u0, s_oob1, s_oob2, s_oob3, s_l1, s_l2, s_u1,
            s_usm, s_uok, u_eq, s_conv, bgr_ok, (unsigned long)c_after);
    }

    if (CASE("S122-GMU-29.gdip_solidfill_and_pen")) {
        typedef int (WINAPI *p_csf)(DWORD, void **);
        typedef int (WINAPI *p_gsf)(void *, DWORD *);
        typedef int (WINAPI *p_ssf)(void *, DWORD);
        typedef int (WINAPI *p_gbt)(void *, INT *);
        typedef int (WINAPI *p_db)(void *);
        typedef int (WINAPI *p_cp1)(DWORD, float, INT, void **);
        typedef int (WINAPI *p_cp2)(void *, float, INT, void **);
        typedef int (WINAPI *p_gpw)(void *, float *);
        typedef int (WINAPI *p_gpc)(void *, DWORD *);
        typedef int (WINAPI *p_dp)(void *);
        DWORD c1 = 0, c2 = 0, pc = 0, pc2 = 0;
        INT bt = -1;
        int s_disp = -1, s_u99 = -1, s_neg = -1, s_p2 = -1;
        float pw = 0.0f;
        if (started) {
            p_csf fn_csf = (p_csf)GET(gm, "GdipCreateSolidFill");
            p_gsf fn_gsf = (p_gsf)GET(gm, "GdipGetSolidFillColor");
            p_ssf fn_ssf = (p_ssf)GET(gm, "GdipSetSolidFillColor");
            p_gbt fn_gbt = (p_gbt)GET(gm, "GdipGetBrushType");
            p_db fn_db = (p_db)GET(gm, "GdipDeleteBrush");
            p_cp1 fn_cp1 = (p_cp1)GET(gm, "GdipCreatePen1");
            p_cp2 fn_cp2 = (p_cp2)GET(gm, "GdipCreatePen2");
            p_gpw fn_gpw = (p_gpw)GET(gm, "GdipGetPenWidth");
            p_gpc fn_gpc = (p_gpc)GET(gm, "GdipGetPenColor");
            p_dp fn_dp = (p_dp)GET(gm, "GdipDeletePen");
            void *br = NULL, *p_bad = NULL, *p1 = NULL, *p2 = NULL;
            if (fn_csf && fn_gsf && fn_ssf && fn_gbt && fn_db && fn_cp1 && fn_cp2 && fn_gpw && fn_gpc && fn_dp) {
                if (fn_csf(0xAABBCCDDu, &br) == 0 && br) {
                    fn_gsf(br, &c1); fn_ssf(br, 0x11223344u); fn_gsf(br, &c2); fn_gbt(br, &bt);
                    s_disp = fn_cp1(0xFF000000u, 1.0f, 1 /* Display */, &p_bad);
                    if (p_bad) { fn_dp(p_bad); p_bad = NULL; }
                    s_u99 = fn_cp1(0xFF000000u, 1.0f, 99, &p_bad);
                    if (p_bad) { fn_dp(p_bad); p_bad = NULL; }
                    s_neg = fn_cp1(0xFF123456u, -3.0f, 0 /* World */, &p1);
                    if (p1) { fn_gpw(p1, &pw); fn_gpc(p1, &pc); fn_dp(p1); }
                    s_p2 = fn_cp2(br, 2.5f, 2 /* Pixel */, &p2);
                    if (p2) { fn_gpc(p2, &pc2); fn_dp(p2); }
                    fn_db(br);
                }
            }
        }
        g_ret = 1; g_err = 0;
        ROW("br=%08lX/%08lX/%d badu=%d/%d neg=%d/%d/%08lX p2=%d/%08lX",
            (unsigned long)c1, (unsigned long)c2, bt, s_disp, s_u99,
            s_neg, round_f(pw), (unsigned long)pc, s_p2, (unsigned long)pc2);
    }

    if (CASE("S122-GMU-30.gdip_matrix_multiply_invert")) {
        typedef int (WINAPI *p_cm)(void **);
        typedef int (WINAPI *p_cm2)(float, float, float, float, float, float, void **);
        typedef int (WINAPI *p_clm)(void *, void **);
        typedef int (WINAPI *p_dm)(void *);
        typedef int (WINAPI *p_idi)(void *, BOOL *);
        typedef int (WINAPI *p_mul)(void *, void *, INT);
        typedef int (WINAPI *p_inv)(void *);
        typedef int (WINAPI *p_ge)(void *, float *);
        typedef int (WINAPI *p_tp)(void *, S122_GpPtF *, INT);
        BOOL id1 = 0;
        int s_self = -1, s_ord = -1, s_sing = -1, s_inv = -1, s_pt0 = -1;
        float e_pre[6] = { 0 }, e_app[6] = { 0 }, es[6] = { 0 }, ei[6] = { 0 };
        if (started) {
            p_cm fn_cm = (p_cm)GET(gm, "GdipCreateMatrix");
            p_cm2 fn_cm2 = (p_cm2)GET(gm, "GdipCreateMatrix2");
            p_clm fn_cl = (p_clm)GET(gm, "GdipCloneMatrix");
            p_dm fn_dm = (p_dm)GET(gm, "GdipDeleteMatrix");
            p_idi fn_id = (p_idi)GET(gm, "GdipIsMatrixIdentity");
            p_mul fn_mul = (p_mul)GET(gm, "GdipMultiplyMatrix");
            p_inv fn_inv = (p_inv)GET(gm, "GdipInvertMatrix");
            p_ge fn_ge = (p_ge)GET(gm, "GdipGetMatrixElements");
            p_tp fn_tp = (p_tp)GET(gm, "GdipTransformMatrixPoints");
            void *m1 = NULL, *ms = NULL, *mt = NULL, *ma = NULL, *mb = NULL, *msing = NULL, *minv = NULL;
            S122_GpPtF pt = { 1.0f, 2.0f };
            if (fn_cm && fn_cm2 && fn_cl && fn_dm && fn_id && fn_mul && fn_inv && fn_ge && fn_tp) {
                fn_cm(&m1); if (m1) { fn_id(m1, &id1); s_pt0 = fn_tp(m1, &pt, 0); fn_dm(m1); }
                fn_cm2(2, 0, 0, 2, 0, 0, &ms);
                fn_cm2(1, 0, 0, 1, 10, 0, &mt);
                if (ms && mt) {
                    s_self = fn_mul(ms, ms, 0);
                    s_ord = fn_mul(ms, mt, 2);
                    if (fn_cl(ms, &ma) == 0 && ma) { fn_mul(ma, mt, 0); fn_ge(ma, e_pre); fn_dm(ma); }
                    if (fn_cl(ms, &mb) == 0 && mb) { fn_mul(mb, mt, 1); fn_ge(mb, e_app); fn_dm(mb); }
                }
                if (ms) fn_dm(ms);
                if (mt) fn_dm(mt);
                if (fn_cm2(1, 2, 2, 4, 5, 6, &msing) == 0 && msing) {
                    s_sing = fn_inv(msing); fn_ge(msing, es); fn_dm(msing);
                }
                if (fn_cm2(2, 0, 0, 4, 10, 20, &minv) == 0 && minv) {
                    s_inv = fn_inv(minv); fn_ge(minv, ei); fn_dm(minv);
                }
            }
        }
        g_ret = 1; g_err = 0;
        ROW("id=%d self=%d ord=%d mul=%d/%d sing=%d/%d,%d inv=%d/%d,%d pt0=%d",
            id1 != 0, s_self, s_ord, round_f(e_pre[4]), round_f(e_app[4]),
            s_sing, round_f(es[0]), round_f(es[4]), s_inv, round_f(ei[4]), round_f(ei[5]), s_pt0);
    }

    if (CASE("S122-GMU-31.gdip_path_data_and_worldbounds")) {
        typedef int (WINAPI *p_cp)(INT, void **);
        typedef int (WINAPI *p_dp)(void *);
        typedef int (WINAPI *p_apl)(void *, float, float, float, float);
        typedef int (WINAPI *p_gpd)(void *, S122_GpPathData *);
        typedef int (WINAPI *p_gwb)(void *, S122_GpRectF *, void *, void *);
        typedef int (WINAPI *p_cpen)(DWORD, float, INT, void **);
        typedef int (WINAPI *p_dpen)(void *);
        int s_emp_nl = -1, s_emp_ok = -1, emp_cnt = -1, s_short = -1, s_full = -1, full_cnt = -1;
        S122_GpRectF rb0 = { 0 }, rb_np = { 0 }, rb_p = { 0 };
        if (started) {
            p_cp fn_cp = (p_cp)GET(gm, "GdipCreatePath");
            p_dp fn_dp = (p_dp)GET(gm, "GdipDeletePath");
            p_apl fn_apl = (p_apl)GET(gm, "GdipAddPathLine");
            p_gpd fn_gpd = (p_gpd)GET(gm, "GdipGetPathData");
            p_gwb fn_gwb = (p_gwb)GET(gm, "GdipGetPathWorldBounds");
            p_cpen fn_cpen = (p_cpen)GET(gm, "GdipCreatePen1");
            p_dpen fn_dpen = (p_dpen)GET(gm, "GdipDeletePen");
            void *p = NULL, *pen = NULL;
            S122_GpPtF pts[4];
            BYTE types[4];
            if (fn_cp && fn_dp && fn_apl && fn_gpd && fn_gwb && fn_cpen && fn_dpen && fn_cp(0, &p) == 0 && p) {
                S122_GpPathData pd0 = { 0, NULL, NULL };
                S122_GpPathData pd1 = { 4, pts, types };
                s_emp_nl = fn_gpd(p, &pd0);
                s_emp_ok = fn_gpd(p, &pd1);
                emp_cnt = pd1.Count;
                fn_gwb(p, &rb0, NULL, NULL);
                fn_apl(p, 10.0f, 20.0f, 50.0f, 20.0f);
                pd1.Count = 1; s_short = fn_gpd(p, &pd1);
                pd1.Count = 4; s_full = fn_gpd(p, &pd1); full_cnt = pd1.Count;
                fn_gwb(p, &rb_np, NULL, NULL);
                if (fn_cpen(0xFF000000u, 10.0f, 0, &pen) == 0 && pen) {
                    fn_gwb(p, &rb_p, NULL, pen);
                    fn_dpen(pen);
                }
                fn_dp(p);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("emp=%d/%d/%d/%d,%d short=%d full=%d/%d wb=%d,%d,%d,%d wbp=%d,%d,%d,%d",
            s_emp_nl, s_emp_ok, emp_cnt, round_f(rb0.Width), round_f(rb0.Height),
            s_short, s_full, full_cnt,
            round_f(rb_np.X), round_f(rb_np.Y), round_f(rb_np.Width), round_f(rb_np.Height),
            round_f(rb_p.X), round_f(rb_p.Y), round_f(rb_p.Width), round_f(rb_p.Height));
    }

    if (CASE("S122-GMU-32.gdip_region_combine_visible")) {
        typedef int (WINAPI *p_cbmp)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *p_disp)(void *);
        typedef int (WINAPI *p_gg)(void *, void **);
        typedef int (WINAPI *p_dg)(void *);
        typedef int (WINAPI *p_cr)(void **);
        typedef int (WINAPI *p_crr)(const S122_GpRectF *, void **);
        typedef int (WINAPI *p_dr)(void *);
        typedef int (WINAPI *p_comb)(void *, const S122_GpRectF *, INT);
        typedef int (WINAPI *p_inf)(void *, void *, BOOL *);
        typedef int (WINAPI *p_emp)(void *, void *, BOOL *);
        typedef int (WINAPI *p_vis)(void *, float, float, void *, BOOL *);
        BOOL is_inf = 0, v_in = 0, v_hole = 0, v_out = 0, is_emp = 0;
        if (started) {
            p_cbmp fn_cb = (p_cbmp)GET(gm, "GdipCreateBitmapFromScan0");
            p_disp fn_di = (p_disp)GET(gm, "GdipDisposeImage");
            p_gg fn_gg = (p_gg)GET(gm, "GdipGetImageGraphicsContext");
            p_dg fn_dg = (p_dg)GET(gm, "GdipDeleteGraphics");
            p_cr fn_cr = (p_cr)GET(gm, "GdipCreateRegion");
            p_crr fn_crr = (p_crr)GET(gm, "GdipCreateRegionRect");
            p_dr fn_dr = (p_dr)GET(gm, "GdipDeleteRegion");
            p_comb fn_cbm = (p_comb)GET(gm, "GdipCombineRegionRect");
            p_inf fn_inf = (p_inf)GET(gm, "GdipIsInfiniteRegion");
            p_emp fn_emp = (p_emp)GET(gm, "GdipIsEmptyRegion");
            p_vis fn_vis = (p_vis)GET(gm, "GdipIsVisibleRegionPoint");
            void *b = NULL, *g = NULL, *rinf = NULL, *r = NULL;
            if (fn_cb && fn_di && fn_gg && fn_dg && fn_cr && fn_crr && fn_dr && fn_cbm && fn_inf && fn_emp && fn_vis &&
                fn_cb(4, 4, 0, 0x26200A, NULL, &b) == 0 && b && fn_gg(b, &g) == 0 && g) {
                S122_GpRectF rf = { 0, 0, 20, 20 };
                S122_GpRectF hole = { 15, 15, -10, -10 };
                S122_GpRectF disj = { 100, 100, 10, 10 };
                if (fn_cr(&rinf) == 0 && rinf) { fn_inf(rinf, g, &is_inf); fn_dr(rinf); }
                if (fn_crr(&rf, &r) == 0 && r) {
                    fn_cbm(r, &hole, 4 /* Exclude */);
                    fn_vis(r, 2.0f, 2.0f, NULL, &v_in);
                    fn_vis(r, 10.0f, 10.0f, NULL, &v_hole);
                    fn_vis(r, 25.0f, 25.0f, NULL, &v_out);
                    fn_cbm(r, &disj, 1 /* Intersect */);
                    fn_emp(r, g, &is_emp);
                    fn_dr(r);
                }
                fn_dg(g); fn_di(b);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("inf=%d vis=%d/%d/%d emp=%d", is_inf != 0, v_in != 0, v_hole != 0, v_out != 0, is_emp != 0);
    }

    if (CASE("S122-GMU-33.gdip_measurestring_empty_null")) {
        typedef int (WINAPI *p_cbmp)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *p_disp)(void *);
        typedef int (WINAPI *p_gg)(void *, void **);
        typedef int (WINAPI *p_dg)(void *);
        typedef int (WINAPI *p_gff)(void **);
        typedef int (WINAPI *p_dff)(void *);
        typedef int (WINAPI *p_cf)(void *, float, INT, INT, void **);
        typedef int (WINAPI *p_df)(void *);
        typedef int (WINAPI *p_ms)(void *, LPCWSTR, INT, void *, const S122_GpRectF *, void *, S122_GpRectF *, INT *, INT *);
        int s_e0 = -1, s_em1 = -1, s_nl0 = -1, s_m2 = -1, s_hi = -1;
        INT f0 = -1, l0 = -1, fm1 = -1, lm1 = -1, fn0 = -1, ln0 = -1, fhi = -1, lhi = -1;
        S122_GpRectF b0 = { 0 }, bm1 = { 0 }, bn = { 0 }, bm2 = { 0 }, bhi = { 0 };
        if (started) {
            p_cbmp fn_cb = (p_cbmp)GET(gm, "GdipCreateBitmapFromScan0");
            p_disp fn_di = (p_disp)GET(gm, "GdipDisposeImage");
            p_gg fn_gg = (p_gg)GET(gm, "GdipGetImageGraphicsContext");
            p_dg fn_dg = (p_dg)GET(gm, "GdipDeleteGraphics");
            p_gff fn_gff = (p_gff)GET(gm, "GdipGetGenericFontFamilySansSerif");
            p_dff fn_dff = (p_dff)GET(gm, "GdipDeleteFontFamily");
            p_cf fn_cf = (p_cf)GET(gm, "GdipCreateFont");
            p_df fn_df = (p_df)GET(gm, "GdipDeleteFont");
            p_ms fn_ms = (p_ms)GET(gm, "GdipMeasureString");
            void *b = NULL, *g = NULL, *ff = NULL, *fn = NULL;
            if (fn_cb && fn_di && fn_gg && fn_dg && fn_gff && fn_dff && fn_cf && fn_df && fn_ms &&
                fn_cb(64, 64, 0, 0x26200A, NULL, &b) == 0 && b &&
                fn_gg(b, &g) == 0 && g &&
                fn_gff(&ff) == 0 && ff &&
                fn_cf(ff, 12.0f, 0, 2 /* Pixel */, &fn) == 0 && fn) {
                S122_GpRectF lr = { 10.0f, 20.0f, 200.0f, 100.0f };
                s_e0 = fn_ms(g, L"", 0, fn, &lr, NULL, &b0, &f0, &l0);
                s_em1 = fn_ms(g, L"", -1, fn, &lr, NULL, &bm1, &fm1, &lm1);
                s_nl0 = fn_ms(g, NULL, 0, fn, &lr, NULL, &bn, &fn0, &ln0);
                s_m2 = fn_ms(g, L"Hi", -2, fn, &lr, NULL, &bm2, NULL, NULL);
                s_hi = fn_ms(g, L"Hi", 2, fn, &lr, NULL, &bhi, &fhi, &lhi);
            }
            if (fn && fn_df) fn_df(fn);
            if (ff && fn_dff) fn_dff(ff);
            if (g && fn_dg) fn_dg(g);
            if (b && fn_di) fn_di(b);
        }
        g_ret = 1; g_err = 0;
        ROW("e0=%d/%d/%d/%d/%d/%d em1=%d/%d/%d nl0=%d m2=%d hi=%d/%d/%d/%d/%d",
            s_e0, round_f(b0.X) == 10, b0.Width == 0.0f, b0.Height == 0.0f, f0, l0,
            s_em1, fm1, lm1, s_nl0, s_m2,
            s_hi, bhi.Width > 0.0f, bhi.Height > 0.0f, fhi, lhi);
    }

    if (started) fn_shut(tok);
    if (gm) FreeLibrary(gm);
}

/* ============================================================================
 * Group 10: gmu_gfx (S122-GMU-34 .. S122-GMU-42: WIC, DirectWrite, Direct2D)
 * ============================================================================ */
static const GUID G_CLSID_WICFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID G_IID_WICFactory   = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID G_WIC_32BGRA       = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };
static const GUID G_WIC_32PBGRA      = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
static const GUID G_WIC_24BGR        = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0c } };
static const GUID G_WIC_32RGBA       = { 0xf5c7ad2d, 0x6a8d, 0x43dd, { 0xa7, 0xa8, 0xa2, 0x99, 0x35, 0x26, 0x1a, 0xe9 } };
static const GUID G_WIC_8Gray        = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x08 } };
static const GUID G_WIC_8Indexed     = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x04 } };
static const GUID G_GUID_ZERO        = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
static const GUID G_IID_IUnknown     = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IID_DWFactory    = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID G_IID_DWLdr        = { 0xcca920e4, 0x52f0, 0x492b, { 0xbf, 0xa8, 0x29, 0xc7, 0x2e, 0xe0, 0xa4, 0x68 } };
static const GUID G_IID_DWEnum       = { 0x72755049, 0x5ff7, 0x435d, { 0x83, 0x48, 0x4b, 0xe9, 0x7c, 0xfa, 0x6c, 0x7c } };
static const GUID G_IID_D2D1Factory  = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };

typedef struct { INT X, Y, Width, Height; } S122_WicRect;
typedef struct { UINT32 length, trailingWhitespaceLength, newlineLength; float height, baseline; BOOL isTrimmed; } S122_DwLineM;
typedef struct { float left, top, width, widthWithWs, height, layoutWidth, layoutHeight; UINT32 maxBidi, lineCount; } S122_DwTextM;
typedef struct { UINT32 textPosition, length; float left, top, width, height; UINT32 bidiLevel; BOOL isText, isTrimmed; } S122_DwHitM;
typedef struct { float x, y; } S122_D2dPt;
typedef struct { float left, top, right, bottom; } S122_D2dRect;
typedef struct { float m11, m12, m21, m22, dx, dy; } S122_D2dMat;

/* Minimal empty IDWriteFontFileEnumerator + IDWriteFontCollectionLoader for S122-GMU-40 */
typedef struct { void **lpVtbl; } S122_DwEmptyEnum;
typedef struct { void **lpVtbl; } S122_DwEmptyLdr;

static HRESULT STDMETHODCALLTYPE dw_enum_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &G_IID_IUnknown, 16) == 0 || memcmp(riid, &G_IID_DWEnum, 16) == 0) {
        *ppv = self; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dw_noop_ref(void *self) { (void)self; return 1; }
static HRESULT STDMETHODCALLTYPE dw_enum_next(void *self, BOOL *has) { (void)self; if (has) *has = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE dw_enum_cur(void *self, void **ff) { (void)self; if (ff) *ff = NULL; return E_FAIL; }
static void *g_dw_enum_vtbl[5] = {
    (void *)dw_enum_qi, (void *)dw_noop_ref, (void *)dw_noop_ref,
    (void *)dw_enum_next, (void *)dw_enum_cur
};
static S122_DwEmptyEnum g_dw_enum_obj = { g_dw_enum_vtbl };

static HRESULT STDMETHODCALLTYPE dw_ldr_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &G_IID_IUnknown, 16) == 0 || memcmp(riid, &G_IID_DWLdr, 16) == 0) {
        *ppv = self; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE dw_ldr_create(void *self, void *fac, const void *key, UINT32 ksz, void **out)
{
    (void)self; (void)fac; (void)key; (void)ksz;
    if (!out) return E_POINTER;
    *out = &g_dw_enum_obj;
    return S_OK;
}
static void *g_dw_ldr_vtbl[4] = {
    (void *)dw_ldr_qi, (void *)dw_noop_ref, (void *)dw_noop_ref, (void *)dw_ldr_create
};
static S122_DwEmptyLdr g_dw_ldr_obj = { g_dw_ldr_vtbl };

static void grp_gmu_gfx(int arg)
{
    (void)arg;

    if (CASE("S122-GMU-34.wic_createbitmap_cache_options")) {
        typedef HRESULT (STDMETHODCALLTYPE *p_cb)(void *, UINT, UINT, const GUID *, DWORD, void **);
        void *f = NULL, *b = NULL;
        HRESULT hr_z = E_FAIL, hr_nc = E_FAIL, hr_od = E_FAIL, hr_ol = E_FAIL, hr_o3 = E_FAIL, hr_bf = E_FAIL;
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(CoCreateInstance(&G_CLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER, &G_IID_WICFactory, &f)) && f) {
            p_cb fn_cb = (p_cb)vtbl_of(f)[17];
            hr_z = fn_cb(f, 0, 4, &G_WIC_32BGRA, 2, &b); if (b) { com_rel(b); b = NULL; }
            hr_nc = fn_cb(f, 4, 4, &G_WIC_32BGRA, 0, &b); if (b) { com_rel(b); b = NULL; }
            hr_od = fn_cb(f, 4, 4, &G_WIC_32BGRA, 1, &b); if (b) { com_rel(b); b = NULL; }
            hr_ol = fn_cb(f, 4, 4, &G_WIC_32BGRA, 2, &b); if (b) { com_rel(b); b = NULL; }
            hr_o3 = fn_cb(f, 4, 4, &G_WIC_32BGRA, 3, &b); if (b) { com_rel(b); b = NULL; }
            hr_bf = fn_cb(f, 4, 4, &G_GUID_ZERO, 2, &b); if (b) { com_rel(b); b = NULL; }
            com_rel(f);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("z=%08lX nc=%08lX od=%08lX ol=%08lX o3=%08lX bf=%08lX",
            (unsigned long)hr_z, (unsigned long)hr_nc, (unsigned long)hr_od,
            (unsigned long)hr_ol, (unsigned long)hr_o3, (unsigned long)hr_bf);
    }

    if (CASE("S122-GMU-35.wic_createbitmapfrommemory_stride")) {
        typedef HRESULT (STDMETHODCALLTYPE *p_cbm)(void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_cp)(void *, const S122_WicRect *, UINT, UINT, BYTE *);
        void *f = NULL, *b = NULL;
        HRESULT hr_st = E_FAIL, hr_sz = E_FAIL, hr_ex = E_FAIL, hr_w0 = E_FAIL;
        int r0_ok = 0, r1_ok = 0;
        BYTE buf[40], out[32];
        DWORD p0 = 0x11223344u, p1 = 0x55667788u;
        memset(buf, 0, sizeof buf);
        memcpy(buf, &p0, 4); memcpy(buf + 20, &p1, 4);
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(CoCreateInstance(&G_CLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER, &G_IID_WICFactory, &f)) && f) {
            p_cbm fn_cbm = (p_cbm)vtbl_of(f)[20];
            hr_st = fn_cbm(f, 4, 2, &G_WIC_32BGRA, 12, 40, buf, &b); if (b) { com_rel(b); b = NULL; }
            hr_sz = fn_cbm(f, 4, 2, &G_WIC_32BGRA, 20, 35, buf, &b); if (b) { com_rel(b); b = NULL; }
            hr_ex = fn_cbm(f, 4, 2, &G_WIC_32BGRA, 20, 36, buf, &b);
            if (SUCCEEDED(hr_ex) && b) {
                DWORD o0 = 0, o1 = 0;
                memset(buf, 0xAA, sizeof buf);
                memset(out, 0, sizeof out);
                if (SUCCEEDED(((p_cp)vtbl_of(b)[7])(b, NULL, 16, 32, out))) {
                    memcpy(&o0, out, 4); memcpy(&o1, out + 16, 4);
                    r0_ok = (o0 == 0x11223344u); r1_ok = (o1 == 0x55667788u);
                }
                com_rel(b); b = NULL;
            }
            hr_w0 = fn_cbm(f, 0, 2, &G_WIC_32BGRA, 16, 32, buf, &b); if (b) { com_rel(b); b = NULL; }
            com_rel(f);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("st=%08lX sz=%08lX ex=%08lX/%d/%d w0=%08lX",
            (unsigned long)hr_st, (unsigned long)hr_sz, (unsigned long)hr_ex, r0_ok, r1_ok, (unsigned long)hr_w0);
    }

    if (CASE("S122-GMU-36.wic_formatconverter_canconvert_premul")) {
        typedef HRESULT (STDMETHODCALLTYPE *p_cfc)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_cbm)(void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_cc)(void *, const GUID *, const GUID *, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *p_init)(void *, void *, const GUID *, DWORD, void *, double, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *p_cp)(void *, const S122_WicRect *, UINT, UINT, BYTE *);
        void *f = NULL, *fc = NULL, *bm = NULL;
        BOOL c1 = 0, c2 = 0, c3 = 0, c4 = 0, c_unk = 0;
        HRESULT hr_unk = E_FAIL, hr_i1 = E_FAIL, hr_i2 = E_FAIL;
        int pm_ok = 0;
        BYTE src[4] = { 0x40, 0x80, 0xC0, 0x80 }, px[4] = { 0 };
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(CoCreateInstance(&G_CLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER, &G_IID_WICFactory, &f)) && f) {
            if (SUCCEEDED(((p_cfc)vtbl_of(f)[10])(f, &fc)) && fc) {
                p_cc fn_cc = (p_cc)vtbl_of(fc)[9];
                p_init fn_in = (p_init)vtbl_of(fc)[8];
                fn_cc(fc, &G_WIC_32BGRA, &G_WIC_32PBGRA, &c1);
                fn_cc(fc, &G_WIC_24BGR, &G_WIC_32RGBA, &c2);
                fn_cc(fc, &G_WIC_32BGRA, &G_WIC_8Gray, &c3);
                fn_cc(fc, &G_WIC_32BGRA, &G_WIC_8Indexed, &c4);
                hr_unk = fn_cc(fc, &G_WIC_32BGRA, &G_GUID_ZERO, &c_unk);
                if (SUCCEEDED(((p_cbm)vtbl_of(f)[20])(f, 1, 1, &G_WIC_32BGRA, 4, 4, src, &bm)) && bm) {
                    hr_i1 = fn_in(fc, bm, &G_WIC_32PBGRA, 0, NULL, 0.0, 0);
                    if (SUCCEEDED(hr_i1) && SUCCEEDED(((p_cp)vtbl_of(fc)[7])(fc, NULL, 4, 4, px)))
                        pm_ok = (px[3] == 0x80 && px[0] >= 0x1F && px[0] <= 0x21 && px[2] >= 0x5F && px[2] <= 0x61);
                    hr_i2 = fn_in(fc, bm, &G_WIC_32PBGRA, 0, NULL, 0.0, 0);
                    com_rel(bm);
                }
                com_rel(fc);
            }
            com_rel(f);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("can=%d/%d/%d/%d unk=%08lX/%d i1=%08lX/%d i2=%08lX",
            c1 != 0, c2 != 0, c3 != 0, c4 != 0, (unsigned long)hr_unk, c_unk != 0,
            (unsigned long)hr_i1, pm_ok, (unsigned long)hr_i2);
    }

    if (CASE("S122-GMU-37.wic_clipper_scaler_fliprotator")) {
        typedef HRESULT (STDMETHODCALLTYPE *p_mk)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_cbm)(void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_gs)(void *, UINT *, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *p_cp)(void *, const S122_WicRect *, UINT, UINT, BYTE *);
        typedef HRESULT (STDMETHODCALLTYPE *p_iclp)(void *, void *, const S122_WicRect *);
        typedef HRESULT (STDMETHODCALLTYPE *p_iscl)(void *, void *, UINT, UINT, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *p_iflp)(void *, void *, DWORD);
        void *f = NULL, *bm = NULL, *clp = NULL, *scl = NULL, *flp = NULL;
        HRESULT hr_cg = E_FAIL, hr_sg = E_FAIL, hr_fg = E_FAIL, hr_cc = E_FAIL, hr_sc = E_FAIL, hr_fc = E_FAIL;
        HRESULT hr_c0 = E_FAIL, hr_coob = E_FAIL, hr_cok = E_FAIL, hr_c2 = E_FAIL;
        HRESULT hr_s0 = E_FAIL, hr_sm = E_FAIL, hr_sok = E_FAIL;
        int clp_px = 0, x0 = -1, y0 = -1;
        UINT sw = 0, sh = 0, rw = 0, rh = 0;
        DWORD src[8] = { 0xFF112233u, 0, 0, 0, 0, 0, 0, 0xFF445566u };
        BYTE tmp[32];
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(CoCreateInstance(&G_CLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER, &G_IID_WICFactory, &f)) && f) {
            ((p_cbm)vtbl_of(f)[20])(f, 4, 2, &G_WIC_32BGRA, 16, 32, (BYTE *)src, &bm);
            ((p_mk)vtbl_of(f)[12])(f, &clp);
            ((p_mk)vtbl_of(f)[11])(f, &scl);
            ((p_mk)vtbl_of(f)[13])(f, &flp);
            if (bm && clp && scl && flp) {
                UINT w = 0, h = 0;
                S122_WicRect r0 = { 0, 0, 0, 1 }, roob = { 3, 0, 2, 1 }, rok = { 3, 1, 1, 1 };
                hr_cg = ((p_gs)vtbl_of(clp)[3])(clp, &w, &h);
                hr_sg = ((p_gs)vtbl_of(scl)[3])(scl, &w, &h);
                hr_fg = ((p_gs)vtbl_of(flp)[3])(flp, &w, &h);
                hr_cc = ((p_cp)vtbl_of(clp)[7])(clp, NULL, 16, 32, tmp);
                hr_sc = ((p_cp)vtbl_of(scl)[7])(scl, NULL, 16, 32, tmp);
                hr_fc = ((p_cp)vtbl_of(flp)[7])(flp, NULL, 16, 32, tmp);

                hr_c0 = ((p_iclp)vtbl_of(clp)[8])(clp, bm, &r0);
                hr_coob = ((p_iclp)vtbl_of(clp)[8])(clp, bm, &roob);
                hr_cok = ((p_iclp)vtbl_of(clp)[8])(clp, bm, &rok);
                if (SUCCEEDED(hr_cok)) {
                    DWORD px = 0;
                    if (SUCCEEDED(((p_cp)vtbl_of(clp)[7])(clp, NULL, 4, 4, (BYTE *)&px)))
                        clp_px = (px == 0xFF445566u);
                    hr_c2 = ((p_iclp)vtbl_of(clp)[8])(clp, bm, &rok);
                }
                hr_s0 = ((p_iscl)vtbl_of(scl)[8])(scl, bm, 0, 2, 0);
                hr_sm = ((p_iscl)vtbl_of(scl)[8])(scl, bm, 2, 2, 99);
                hr_sok = ((p_iscl)vtbl_of(scl)[8])(scl, bm, 2, 1, 0);
                if (SUCCEEDED(hr_sok)) ((p_gs)vtbl_of(scl)[3])(scl, &sw, &sh);

                if (SUCCEEDED(((p_iflp)vtbl_of(flp)[8])(flp, bm, 1 /* Rotate90 */))) {
                    DWORD out[8] = { 0 };
                    UINT xx, yy;
                    ((p_gs)vtbl_of(flp)[3])(flp, &rw, &rh);
                    if (rw == 2 && rh == 4 && SUCCEEDED(((p_cp)vtbl_of(flp)[7])(flp, NULL, 8, 32, (BYTE *)out))) {
                        for (yy = 0; yy < 4; yy++)
                            for (xx = 0; xx < 2; xx++)
                                if (out[yy * 2 + xx] == 0xFF112233u) { x0 = (int)xx; y0 = (int)yy; }
                    }
                }
            }
            if (flp) com_rel(flp);
            if (scl) com_rel(scl);
            if (clp) com_rel(clp);
            if (bm) com_rel(bm);
            com_rel(f);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("uninit=%08lX/%08lX/%08lX/%08lX/%08lX/%08lX clp=%08lX/%08lX/%08lX/%d/%08lX scl=%08lX/%08lX/%08lX/%ux%u rot=%ux%u/%d,%d",
            (unsigned long)hr_cg, (unsigned long)hr_sg, (unsigned long)hr_fg,
            (unsigned long)hr_cc, (unsigned long)hr_sc, (unsigned long)hr_fc,
            (unsigned long)hr_c0, (unsigned long)hr_coob, (unsigned long)hr_cok, clp_px, (unsigned long)hr_c2,
            (unsigned long)hr_s0, (unsigned long)hr_sm, (unsigned long)hr_sok, sw, sh, rw, rh, x0, y0);
    }

    if (CASE("S122-GMU-38.dwrite_textlayout_metrics_linemetrics")) {
        typedef HRESULT (WINAPI *p_dwcf)(DWORD, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_ctf)(void *, LPCWSTR, void *, DWORD, DWORD, DWORD, float, LPCWSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_ctl)(void *, LPCWSTR, UINT32, void *, float, float, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_glm)(void *, S122_DwLineM *, UINT32, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *p_gm)(void *, S122_DwTextM *);
        HMODULE dm = LoadLibraryW(L"dwrite.dll");
        p_dwcf fn_cf = dm ? (p_dwcf)GET(dm, "DWriteCreateFactory") : NULL;
        void *f = NULL, *tf = NULL, *l0 = NULL, *l2 = NULL, *l3 = NULL;
        S122_DwTextM tm0 = { 0 }, tm3 = { 0 };
        S122_DwLineM lm0 = { 0 }, lms[4] = { { 0 } }, lms3[4] = { { 0 } };
        HRESULT hr_q = E_FAIL;
        UINT32 c0 = 0, cq = 0, c2 = 0, c3 = 0;
        if (fn_cf && SUCCEEDED(fn_cf(0, &G_IID_DWFactory, &f)) && f) {
            if (SUCCEEDED(((p_ctf)vtbl_of(f)[15])(f, L"Segoe UI", NULL, 400, 0, 5, 16.0f, L"en-us", &tf)) && tf) {
                p_ctl fn_tl = (p_ctl)vtbl_of(f)[18];
                if (SUCCEEDED(fn_tl(f, L"", 0, tf, 200.0f, 200.0f, &l0)) && l0) {
                    ((p_gm)vtbl_of(l0)[60])(l0, &tm0);
                    ((p_glm)vtbl_of(l0)[59])(l0, &lm0, 1, &c0);
                    com_rel(l0);
                }
                if (SUCCEEDED(fn_tl(f, L"A\r\nB", 4, tf, 200.0f, 200.0f, &l2)) && l2) {
                    hr_q = ((p_glm)vtbl_of(l2)[59])(l2, NULL, 0, &cq);
                    ((p_glm)vtbl_of(l2)[59])(l2, lms, 4, &c2);
                    com_rel(l2);
                }
                if (SUCCEEDED(fn_tl(f, L"A\r\n", 3, tf, 200.0f, 200.0f, &l3)) && l3) {
                    ((p_gm)vtbl_of(l3)[60])(l3, &tm3);
                    ((p_glm)vtbl_of(l3)[59])(l3, lms3, 4, &c3);
                    com_rel(l3);
                }
                com_rel(tf);
            }
            com_rel(f);
        }
        if (dm) FreeLibrary(dm);
        g_ret = 1; g_err = 0;
        ROW("emp=%u/%d/%d/%u,%u q=%08lX/%u ml=%u,%u/%u,%u tr=%u/%u,%u",
            tm0.lineCount, tm0.width == 0.0f, tm0.height > 0.0f, lm0.length, lm0.newlineLength,
            (unsigned long)hr_q, cq,
            lms[0].length, lms[0].newlineLength, lms[1].length, lms[1].newlineLength,
            tm3.lineCount, lms3[1].length, lms3[1].newlineLength);
    }

    if (CASE("S122-GMU-39.dwrite_hittest_point_and_position")) {
        typedef HRESULT (WINAPI *p_dwcf)(DWORD, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_ctf)(void *, LPCWSTR, void *, DWORD, DWORD, DWORD, float, LPCWSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_ctl)(void *, LPCWSTR, UINT32, void *, float, float, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_htp)(void *, float, float, BOOL *, BOOL *, S122_DwHitM *);
        typedef HRESULT (STDMETHODCALLTYPE *p_htpos)(void *, UINT32, BOOL, float *, float *, S122_DwHitM *);
        HMODULE dm = LoadLibraryW(L"dwrite.dll");
        p_dwcf fn_cf = dm ? (p_dwcf)GET(dm, "DWriteCreateFactory") : NULL;
        void *f = NULL, *tf = NULL, *l0 = NULL, *lm = NULL;
        BOOL tr0 = 0, in0 = 0, tr1 = 0, in1 = 0, tr_l = 0, in_l = 0, tr_r = 0, in_r = 0;
        S122_DwHitM hm0 = { 0 }, hm1 = { 0 }, hml = { 0 }, hmr = { 0 }, hp0 = { 0 }, hp4 = { 0 }, hp99 = { 0 };
        float x0 = 0, y0 = 0, x4 = 0, y4 = 0, x99 = 0, y99 = 0;
        if (fn_cf && SUCCEEDED(fn_cf(0, &G_IID_DWFactory, &f)) && f) {
            if (SUCCEEDED(((p_ctf)vtbl_of(f)[15])(f, L"Segoe UI", NULL, 400, 0, 5, 16.0f, L"en-us", &tf)) && tf) {
                p_ctl fn_tl = (p_ctl)vtbl_of(f)[18];
                if (SUCCEEDED(fn_tl(f, L"", 0, tf, 200.0f, 200.0f, &l0)) && l0) {
                    ((p_htp)vtbl_of(l0)[64])(l0, 0.0f, 0.0f, &tr0, &in0, &hm0);
                    ((p_htp)vtbl_of(l0)[64])(l0, 5.0f, 0.0f, &tr1, &in1, &hm1);
                    com_rel(l0);
                }
                if (SUCCEEDED(fn_tl(f, L"AB\r\nCD", 6, tf, 200.0f, 200.0f, &lm)) && lm) {
                    p_htp fn_htp = (p_htp)vtbl_of(lm)[64];
                    p_htpos fn_pos = (p_htpos)vtbl_of(lm)[65];
                    fn_htp(lm, -5.0f, 2.0f, &tr_l, &in_l, &hml);
                    fn_htp(lm, 9999.0f, 2.0f, &tr_r, &in_r, &hmr);
                    fn_pos(lm, 0, FALSE, &x0, &y0, &hp0);
                    fn_pos(lm, 4, FALSE, &x4, &y4, &hp4);
                    fn_pos(lm, 99, FALSE, &x99, &y99, &hp99);
                    com_rel(lm);
                }
                com_rel(tf);
            }
            com_rel(f);
        }
        if (dm) FreeLibrary(dm);
        g_ret = 1; g_err = 0;
        ROW("emp=%d/%d/%u/%u/%d,%d/%d neg=%d/%d/%u past=%d/%d/%u pos=%d/%u/%u/%d",
            tr0 != 0, in0 != 0, hm0.textPosition, hm0.length, hm0.isText != 0, tr1 != 0, in1 != 0,
            tr_l != 0, in_l != 0, hml.textPosition,
            tr_r != 0, in_r != 0, hmr.textPosition,
            y4 > y0, hp99.textPosition, hp99.length, y99 == y4);
    }

    if (CASE("S122-GMU-40.dwrite_fontcollection_loader")) {
        typedef HRESULT (WINAPI *p_dwcf)(DWORD, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_gsfc)(void *, void **, BOOL);
        typedef HRESULT (STDMETHODCALLTYPE *p_ccfc)(void *, void *, const void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_reg)(void *, void *);
        typedef UINT32 (STDMETHODCALLTYPE *p_gfc)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *p_ffn)(void *, LPCWSTR, UINT32 *, BOOL *);
        HMODULE dm = LoadLibraryW(L"dwrite.dll");
        p_dwcf fn_cf = dm ? (p_dwcf)GET(dm, "DWriteCreateFactory") : NULL;
        void *f = NULL, *sc = NULL, *cc = NULL;
        UINT32 sc_cnt = 0, i1 = 0, i2 = 0, cc_cnt = 99;
        BOOL e1 = 0, e2 = 1;
        HRESULT hr_unreg = E_FAIL, hr_r1 = E_FAIL, hr_r2 = E_FAIL, hr_cc = E_FAIL, hr_u1 = E_FAIL, hr_u2 = E_FAIL;
        if (fn_cf && SUCCEEDED(fn_cf(0, &G_IID_DWFactory, &f)) && f) {
            if (SUCCEEDED(((p_gsfc)vtbl_of(f)[3])(f, &sc, FALSE)) && sc) {
                sc_cnt = ((p_gfc)vtbl_of(sc)[3])(sc);
                ((p_ffn)vtbl_of(sc)[5])(sc, L"arial", &i1, &e1);
                if (!e1) ((p_ffn)vtbl_of(sc)[5])(sc, L"segoe ui", &i1, &e1);
                ((p_ffn)vtbl_of(sc)[5])(sc, L"NoSuchFont_S122", &i2, &e2);
                com_rel(sc);
            }
            hr_unreg = ((p_ccfc)vtbl_of(f)[4])(f, &g_dw_ldr_obj, "k", 1, &cc);
            if (cc) { com_rel(cc); cc = NULL; }
            hr_r1 = ((p_reg)vtbl_of(f)[5])(f, &g_dw_ldr_obj);
            hr_r2 = ((p_reg)vtbl_of(f)[5])(f, &g_dw_ldr_obj);
            hr_cc = ((p_ccfc)vtbl_of(f)[4])(f, &g_dw_ldr_obj, NULL, 0, &cc);
            if (SUCCEEDED(hr_cc) && cc) {
                cc_cnt = ((p_gfc)vtbl_of(cc)[3])(cc);
                com_rel(cc); cc = NULL;
            }
            hr_u1 = ((p_reg)vtbl_of(f)[6])(f, &g_dw_ldr_obj);
            hr_u2 = ((p_reg)vtbl_of(f)[6])(f, &g_dw_ldr_obj);
            com_rel(f);
        }
        if (dm) FreeLibrary(dm);
        g_ret = 1; g_err = 0;
        ROW("sys=%d/%d/%d/%08X unreg=%08lX reg=%08lX/%08lX cc=%08lX/%u u=%08lX/%08lX",
            sc_cnt > 0, e1 != 0, e2 != 0, i2,
            (unsigned long)hr_unreg, (unsigned long)hr_r1, (unsigned long)hr_r2,
            (unsigned long)hr_cc, cc_cnt, (unsigned long)hr_u1, (unsigned long)hr_u2);
    }

    if (CASE("S122-GMU-41.d2d1_path_hollow_filled_rot")) {
        typedef HRESULT (WINAPI *p_d2cf)(DWORD, const GUID *, void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_crg)(void *, const S122_D2dRect *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_cpg)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_gb)(void *, const S122_D2dMat *, S122_D2dRect *);
        typedef HRESULT (STDMETHODCALLTYPE *p_fcp)(void *, S122_D2dPt, const S122_D2dMat *, float, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *p_open)(void *, void **);
        typedef void (STDMETHODCALLTYPE *p_bf)(void *, S122_D2dPt, UINT32);
        typedef void (STDMETHODCALLTYPE *p_al)(void *, const S122_D2dPt *, UINT32);
        typedef void (STDMETHODCALLTYPE *p_ef)(void *, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *p_cl)(void *);
        HMODULE dm = LoadLibraryW(L"d2d1.dll");
        p_d2cf fn_cf = dm ? (p_d2cf)GET(dm, "D2D1CreateFactory") : NULL;
        void *f = NULL, *pg1 = NULL, *pg2 = NULL, *rg = NULL, *sk = NULL;
        HRESULT hr_pre = E_FAIL, hr_open = E_FAIL;
        BOOL in_hol = 0, in_fil = 0, out_fil = 0, in_rot = 0;
        S122_D2dRect b = { 0 }, br = { 0 };
        if (fn_cf && SUCCEEDED(fn_cf(0, &G_IID_D2D1Factory, NULL, &f)) && f) {
            S122_D2dPt sq[3] = { { 10, 0 }, { 10, 10 }, { 0, 10 } };
            S122_D2dPt p0 = { 0, 0 }, p5 = { 5, 5 }, p15 = { 15, 5 }, pr = { -10, 5 };
            if (SUCCEEDED(((p_cpg)vtbl_of(f)[10])(f, &pg1)) && pg1) {
                hr_pre = ((p_gb)vtbl_of(pg1)[4])(pg1, NULL, &b);
                if (SUCCEEDED(((p_open)vtbl_of(pg1)[17])(pg1, &sk)) && sk) {
                    hr_open = ((p_gb)vtbl_of(pg1)[4])(pg1, NULL, &b);
                    ((p_bf)vtbl_of(sk)[5])(sk, p0, 1 /* HOLLOW */);
                    ((p_al)vtbl_of(sk)[6])(sk, sq, 3);
                    ((p_ef)vtbl_of(sk)[8])(sk, 1 /* CLOSED */);
                    ((p_cl)vtbl_of(sk)[9])(sk);
                    com_rel(sk); sk = NULL;
                }
                ((p_fcp)vtbl_of(pg1)[7])(pg1, p5, NULL, 0.25f, &in_hol);
                com_rel(pg1);
            }
            if (SUCCEEDED(((p_cpg)vtbl_of(f)[10])(f, &pg2)) && pg2) {
                if (SUCCEEDED(((p_open)vtbl_of(pg2)[17])(pg2, &sk)) && sk) {
                    ((p_bf)vtbl_of(sk)[5])(sk, p0, 0 /* FILLED */);
                    ((p_al)vtbl_of(sk)[6])(sk, sq, 3);
                    ((p_ef)vtbl_of(sk)[8])(sk, 1);
                    ((p_cl)vtbl_of(sk)[9])(sk);
                    com_rel(sk); sk = NULL;
                }
                ((p_fcp)vtbl_of(pg2)[7])(pg2, p5, NULL, 0.25f, &in_fil);
                ((p_fcp)vtbl_of(pg2)[7])(pg2, p15, NULL, 0.25f, &out_fil);
                com_rel(pg2);
            }
            {
                S122_D2dRect rr = { 0, 0, 10, 20 };
                S122_D2dMat rot = { 0, 1, -1, 0, 0, 0 };
                if (SUCCEEDED(((p_crg)vtbl_of(f)[5])(f, &rr, &rg)) && rg) {
                    ((p_gb)vtbl_of(rg)[4])(rg, &rot, &br);
                    ((p_fcp)vtbl_of(rg)[7])(rg, pr, &rot, 0.25f, &in_rot);
                    com_rel(rg);
                }
            }
            com_rel(f);
        }
        if (dm) FreeLibrary(dm);
        g_ret = 1; g_err = 0;
        ROW("state=%08lX/%08lX hol=%d fil=%d/%d rot=%d,%d,%d,%d/%d",
            (unsigned long)hr_pre, (unsigned long)hr_open,
            in_hol != 0, in_fil != 0, out_fil != 0,
            round_f(br.left), round_f(br.top), round_f(br.right), round_f(br.bottom), in_rot != 0);
    }

    if (CASE("S122-GMU-42.d2d1_combine_compare_stroke")) {
        typedef HRESULT (WINAPI *p_d2cf)(DWORD, const GUID *, void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_crg)(void *, const S122_D2dRect *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_cpg)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_gb)(void *, const S122_D2dMat *, S122_D2dRect *);
        typedef HRESULT (STDMETHODCALLTYPE *p_scp)(void *, S122_D2dPt, float, void *, const S122_D2dMat *, float, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *p_cmp)(void *, void *, const S122_D2dMat *, float, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *p_cmb)(void *, void *, DWORD, const S122_D2dMat *, float, void *);
        typedef HRESULT (STDMETHODCALLTYPE *p_open)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_cl)(void *);
        HMODULE dm = LoadLibraryW(L"d2d1.dll");
        p_d2cf fn_cf = dm ? (p_d2cf)GET(dm, "D2D1CreateFactory") : NULL;
        void *f = NULL, *rA = NULL, *rIn = NULL, *rOv = NULL, *rDj = NULL, *pg = NULL, *sk = NULL;
        DWORD c_dj = 0, c_in = 0, c_cn = 0, c_ov = 0;
        S122_D2dRect bi = { 0 };
        HRESULT hr_badm = E_FAIL;
        BOOL st_on = 0, st_mid = 0, st_out = 0;
        if (fn_cf && SUCCEEDED(fn_cf(0, &G_IID_D2D1Factory, NULL, &f)) && f) {
            S122_D2dRect a = { 0, 0, 20, 20 }, in = { 5, 5, 15, 15 }, ov = { 10, 10, 30, 30 }, dj = { 50, 50, 60, 60 };
            p_crg fn_cr = (p_crg)vtbl_of(f)[5];
            fn_cr(f, &a, &rA); fn_cr(f, &in, &rIn); fn_cr(f, &ov, &rOv); fn_cr(f, &dj, &rDj);
            if (rA && rIn && rOv && rDj) {
                p_cmp fn_cmp = (p_cmp)vtbl_of(rA)[8];
                fn_cmp(rA, rDj, NULL, 0.25f, &c_dj);
                ((p_cmp)vtbl_of(rIn)[8])(rIn, rA, NULL, 0.25f, &c_in);
                fn_cmp(rA, rIn, NULL, 0.25f, &c_cn);
                fn_cmp(rA, rOv, NULL, 0.25f, &c_ov);
                if (SUCCEEDED(((p_cpg)vtbl_of(f)[10])(f, &pg)) && pg) {
                    if (SUCCEEDED(((p_open)vtbl_of(pg)[17])(pg, &sk)) && sk) {
                        ((p_cmb)vtbl_of(rA)[11])(rA, rOv, 1 /* INTERSECT */, NULL, 0.25f, sk);
                        hr_badm = ((p_cmb)vtbl_of(rA)[11])(rA, rOv, 99, NULL, 0.25f, sk);
                        ((p_cl)vtbl_of(sk)[9])(sk);
                        com_rel(sk);
                    }
                    ((p_gb)vtbl_of(pg)[4])(pg, NULL, &bi);
                    com_rel(pg);
                }
                {
                    p_scp fn_scp = (p_scp)vtbl_of(rA)[6];
                    S122_D2dPt p_on = { 0, 10 }, p_mid = { 10, 10 }, p_out = { 25, 10 };
                    fn_scp(rA, p_on, 4.0f, NULL, NULL, 0.25f, &st_on);
                    fn_scp(rA, p_mid, 4.0f, NULL, NULL, 0.25f, &st_mid);
                    fn_scp(rA, p_out, 4.0f, NULL, NULL, 0.25f, &st_out);
                }
            }
            if (rA) com_rel(rA);
            if (rIn) com_rel(rIn);
            if (rOv) com_rel(rOv);
            if (rDj) com_rel(rDj);
            com_rel(f);
        }
        if (dm) FreeLibrary(dm);
        g_ret = 1; g_err = 0;
        ROW("cmp=%lu/%lu/%lu/%lu isect=%d,%d,%d,%d badm=%08lX stk=%d/%d/%d",
            (unsigned long)c_dj, (unsigned long)c_in, (unsigned long)c_cn, (unsigned long)c_ov,
            round_f(bi.left), round_f(bi.top), round_f(bi.right), round_f(bi.bottom),
            (unsigned long)hr_badm, st_on != 0, st_mid != 0, st_out != 0);
    }
}

/* ============================================================================
 * Group 11: gmu_msi (S122-GMU-43 .. S122-GMU-50: MSI & SetupAPI)
 * ============================================================================ */
typedef struct { void *Inf; void *CurrentInf; UINT Section; UINT Line; } S122_InfCtx;

static void grp_gmu_msi(int arg)
{
    (void)arg;

    if (CASE("S122-GMU-43.msi_record_create_int_null")) {
        typedef DWORD (WINAPI *p_cr)(UINT);
        typedef UINT (WINAPI *p_gfc)(DWORD);
        typedef UINT (WINAPI *p_ss)(DWORD, UINT, LPCWSTR);
        typedef int (WINAPI *p_gi)(DWORD, UINT);
        typedef BOOL (WINAPI *p_in)(DWORD, UINT);
        typedef UINT (WINAPI *p_cl)(DWORD);
        HMODULE mm = LoadLibraryW(L"msi.dll");
        DWORD h0 = 0, hbig = 0, h = 0;
        UINT cnt0 = 99, s0 = 99, s1 = 99;
        BOOL is_null = 0;
        int inull = 0, i1 = 0, i2 = 0, i3 = 0, ibad = 0;
        if (mm) {
            p_cr fn_cr = (p_cr)GET(mm, "MsiCreateRecord");
            p_gfc fn_gfc = (p_gfc)GET(mm, "MsiRecordGetFieldCount");
            p_ss fn_ss = (p_ss)GET(mm, "MsiRecordSetStringW");
            p_gi fn_gi = (p_gi)GET(mm, "MsiRecordGetInteger");
            p_in fn_in = (p_in)GET(mm, "MsiRecordIsNull");
            p_cl fn_cl = (p_cl)GET(mm, "MsiCloseHandle");
            if (fn_cr && fn_gfc && fn_ss && fn_gi && fn_in && fn_cl) {
                h0 = fn_cr(0);
                if (h0) {
                    cnt0 = fn_gfc(h0);
                    s0 = fn_ss(h0, 0, L"tpl");
                    s1 = fn_ss(h0, 1, L"x");
                    fn_cl(h0);
                }
                hbig = fn_cr(65536);
                if (hbig) fn_cl(hbig);
                h = fn_cr(4);
                if (h) {
                    is_null = fn_in(h, 1);
                    inull = fn_gi(h, 1);
                    fn_ss(h, 1, L"42");
                    fn_ss(h, 2, L"-7");
                    fn_ss(h, 3, L"abc");
                    i1 = fn_gi(h, 1);
                    i2 = fn_gi(h, 2);
                    i3 = fn_gi(h, 3);
                    ibad = fn_gi(0, 1);
                    fn_cl(h);
                }
            }
            FreeLibrary(mm);
        }
        g_ret = 1; g_err = 0;
        ROW("r0=%d/%u/%u/%u big=%d null=%d/%08X ints=%d,%d,%08X,%08X",
            h0 != 0, cnt0, s0, s1, hbig != 0, is_null != 0, (unsigned)inull,
            i1, i2, (unsigned)i3, (unsigned)ibad);
    }

    if (CASE("S122-GMU-44.msi_record_getstring_sizes")) {
        typedef DWORD (WINAPI *p_cr)(UINT);
        typedef UINT (WINAPI *p_ss)(DWORD, UINT, LPCWSTR);
        typedef UINT (WINAPI *p_si)(DWORD, UINT, int);
        typedef UINT (WINAPI *p_gs)(DWORD, UINT, LPWSTR, LPDWORD);
        typedef UINT (WINAPI *p_cl)(DWORD);
        HMODULE mm = LoadLibraryW(L"msi.dll");
        UINT r_q = 999, r_ex = 999, r_ok = 999, r_nl = 999, r_int = 999, r_nul = 999;
        DWORD nq = 0, nex = 5, nok = 6, nnl = 0, nint = 16, nnul = 16;
        char s_ok[32] = { 0 }, s_int[32] = { 0 };
        int nul_emp = 0;
        if (mm) {
            p_cr fn_cr = (p_cr)GET(mm, "MsiCreateRecord");
            p_ss fn_ss = (p_ss)GET(mm, "MsiRecordSetStringW");
            p_si fn_si = (p_si)GET(mm, "MsiRecordSetInteger");
            p_gs fn_gs = (p_gs)GET(mm, "MsiRecordGetStringW");
            p_cl fn_cl = (p_cl)GET(mm, "MsiCloseHandle");
            DWORD h = (fn_cr && fn_ss && fn_si && fn_gs && fn_cl) ? fn_cr(3) : 0;
            if (h) {
                WCHAR b[16];
                fn_ss(h, 1, L"Hello");
                fn_si(h, 2, 42);
                b[0] = 0; r_q = fn_gs(h, 1, b, &nq);
                b[0] = 0; r_ex = fn_gs(h, 1, b, &nex);
                b[0] = 0; r_ok = fn_gs(h, 1, b, &nok); w_to_ascii(b, s_ok, sizeof s_ok);
                r_nl = fn_gs(h, 1, NULL, &nnl);
                b[0] = 0; r_int = fn_gs(h, 2, b, &nint); w_to_ascii(b, s_int, sizeof s_int);
                b[0] = L'X'; r_nul = fn_gs(h, 3, b, &nnul); nul_emp = (b[0] == 0);
                fn_cl(h);
            }
            FreeLibrary(mm);
        }
        g_ret = 1; g_err = 0;
        ROW("q=%u/%lu ex=%u/%lu ok=%u/%lu/%s nl=%u/%lu int=%u/%lu/%s nul=%u/%lu/%d",
            r_q, (unsigned long)nq, r_ex, (unsigned long)nex, r_ok, (unsigned long)nok, s_ok,
            r_nl, (unsigned long)nnl, r_int, (unsigned long)nint, s_int,
            r_nul, (unsigned long)nnul, nul_emp);
    }

    if (CASE("S122-GMU-45.msi_formatrecord_templates")) {
        typedef DWORD (WINAPI *p_cr)(UINT);
        typedef UINT (WINAPI *p_ss)(DWORD, UINT, LPCWSTR);
        typedef UINT (WINAPI *p_fmt)(DWORD, DWORD, LPWSTR, LPDWORD);
        typedef UINT (WINAPI *p_cl)(DWORD);
        HMODULE mm = LoadLibraryW(L"msi.dll");
        UINT r_q = 999, r_ok = 999, r_nul = 999;
        DWORD nq = 0, n2 = 64, n3 = 64;
        int ok_eq = 0, nul_ok = 0;
        if (mm) {
            p_cr fn_cr = (p_cr)GET(mm, "MsiCreateRecord");
            p_ss fn_ss = (p_ss)GET(mm, "MsiRecordSetStringW");
            p_fmt fn_fmt = (p_fmt)GET(mm, "MsiFormatRecordW");
            p_cl fn_cl = (p_cl)GET(mm, "MsiCloseHandle");
            DWORD h = (fn_cr && fn_ss && fn_fmt && fn_cl) ? fn_cr(3) : 0;
            if (h) {
                WCHAR b[64] = { 0 };
                fn_ss(h, 0, L"A=[1],E=[\\[],[9],{Y=[1]},{N=[2]}");
                fn_ss(h, 1, L"ok");
                r_q = fn_fmt(0, h, NULL, &nq);
                r_ok = fn_fmt(0, h, b, &n2);
                ok_eq = (wcscmp(b, L"A=ok,E=[,,Y=ok,") == 0);
                fn_ss(h, 0, L"X[~]Y");
                memset(b, 0, sizeof b);
                r_nul = fn_fmt(0, h, b, &n3);
                nul_ok = (n3 == 3 && b[0] == L'X' && b[1] == 0 && b[2] == L'Y');
                fn_cl(h);
            }
            FreeLibrary(mm);
        }
        g_ret = 1; g_err = 0;
        ROW("q=%u/%lu ok=%u/%lu/%d nul=%u/%lu/%d",
            r_q, (unsigned long)nq, r_ok, (unsigned long)n2, ok_eq, r_nul, (unsigned long)n3, nul_ok);
    }

    if (CASE("S122-GMU-46.msi_database_sql_commit_reopen")) {
        typedef UINT (WINAPI *p_open)(LPCWSTR, LPCWSTR, DWORD *);
        typedef int (WINAPI *p_st)(DWORD);
        typedef UINT (WINAPI *p_ov)(DWORD, LPCWSTR, DWORD *);
        typedef UINT (WINAPI *p_ex)(DWORD, DWORD);
        typedef UINT (WINAPI *p_fe)(DWORD, DWORD *);
        typedef UINT (WINAPI *p_cm)(DWORD);
        typedef DWORD (WINAPI *p_cr)(UINT);
        typedef UINT (WINAPI *p_ss)(DWORD, UINT, LPCWSTR);
        typedef UINT (WINAPI *p_si)(DWORD, UINT, int);
        typedef UINT (WINAPI *p_gs)(DWORD, UINT, LPWSTR, LPDWORD);
        typedef int (WINAPI *p_gi)(DWORD, UINT);
        typedef UINT (WINAPI *p_cl)(DWORD);
        HMODULE mm = LoadLibraryW(L"msi.dll");
        WCHAR p[MAX_PATH];
        UINT r_cr = 999, r_ct = 999, r_i1 = 999, r_i2 = 999, r_cm = 999, r_ro = 999, r_eof = 999, c0 = 999;
        int st_w = -1, st_r = -1, v1 = -1, v2 = -1;
        char k1[16] = { 0 }, k2[16] = { 0 };
        path_in(p, L"gmu46.msi");
        DeleteFileW(p);
        if (mm) {
            p_open fn_open = (p_open)GET(mm, "MsiOpenDatabaseW");
            p_st fn_st = (p_st)GET(mm, "MsiGetDatabaseState");
            p_ov fn_ov = (p_ov)GET(mm, "MsiDatabaseOpenViewW");
            p_ex fn_ex = (p_ex)GET(mm, "MsiViewExecute");
            p_fe fn_fe = (p_fe)GET(mm, "MsiViewFetch");
            p_cm fn_cm = (p_cm)GET(mm, "MsiDatabaseCommit");
            p_cr fn_cr = (p_cr)GET(mm, "MsiCreateRecord");
            p_ss fn_ss = (p_ss)GET(mm, "MsiRecordSetStringW");
            p_si fn_si = (p_si)GET(mm, "MsiRecordSetInteger");
            p_gs fn_gs = (p_gs)GET(mm, "MsiRecordGetStringW");
            p_gi fn_gi = (p_gi)GET(mm, "MsiRecordGetInteger");
            p_cl fn_cl = (p_cl)GET(mm, "MsiCloseHandle");
            if (fn_open && fn_st && fn_ov && fn_ex && fn_fe && fn_cm && fn_cr && fn_ss && fn_si && fn_gs && fn_gi && fn_cl) {
                DWORD db = 0, db2 = 0, vw = 0, pr = 0, rec = 0;
                r_cr = fn_open(p, (LPCWSTR)3 /* MSIDBOPEN_CREATE */, &db);
                if (r_cr == 0 && db) {
                    st_w = fn_st(db);
                    if (fn_ov(db, L"CREATE TABLE `T` (`K` CHAR(32) NOT NULL, `V` SHORT PRIMARY KEY `K`)", &vw) == 0) {
                        r_ct = fn_ex(vw, 0); fn_cl(vw); vw = 0;
                    }
                    if (fn_ov(db, L"INSERT INTO `T` (`K`, `V`) VALUES ('b', 20)", &vw) == 0) {
                        r_i1 = fn_ex(vw, 0); fn_cl(vw); vw = 0;
                    }
                    if (fn_ov(db, L"INSERT INTO `T` (`K`, `V`) VALUES (?, ?)", &vw) == 0) {
                        pr = fn_cr(2); fn_ss(pr, 1, L"a"); fn_si(pr, 2, 10);
                        r_i2 = fn_ex(vw, pr);
                        fn_cl(pr); fn_cl(vw); vw = 0;
                    }
                    r_cm = fn_cm(db);
                    fn_cl(db);
                }
                r_ro = fn_open(p, (LPCWSTR)0 /* MSIDBOPEN_READONLY */, &db2);
                if (r_ro == 0 && db2) {
                    st_r = fn_st(db2);
                    if (fn_ov(db2, L"SELECT `K`, `V` FROM `T` ORDER BY `K`", &vw) == 0) {
                        if (fn_ex(vw, 0) == 0) {
                            WCHAR wb[16]; DWORD nl;
                            if (fn_fe(vw, &rec) == 0 && rec) {
                                nl = 16; fn_gs(rec, 1, wb, &nl); w_to_ascii(wb, k1, sizeof k1);
                                v1 = fn_gi(rec, 2); fn_cl(rec); rec = 0;
                            }
                            if (fn_fe(vw, &rec) == 0 && rec) {
                                nl = 16; fn_gs(rec, 1, wb, &nl); w_to_ascii(wb, k2, sizeof k2);
                                v2 = fn_gi(rec, 2); fn_cl(rec); rec = 0;
                            }
                            r_eof = fn_fe(vw, &rec);
                            if (rec) fn_cl(rec);
                        }
                        fn_cl(vw);
                    }
                    fn_cl(db2);
                }
                c0 = fn_cl(0);
            }
            FreeLibrary(mm);
        }
        DeleteFileW(p);
        g_ret = 1; g_err = 0;
        ROW("cr=%u/%d ddl=%u/%u/%u cm=%u ro=%u/%d rows=%s:%d,%s:%d eof=%u c0=%u",
            r_cr, st_w, r_ct, r_i1, r_i2, r_cm, r_ro, st_r, k1, v1, k2, v2, r_eof, c0);
    }

    if (CASE("S122-GMU-47.msi_errors_and_cleardata")) {
        typedef UINT (WINAPI *p_open)(LPCWSTR, LPCWSTR, DWORD *);
        typedef UINT (WINAPI *p_ov)(DWORD, LPCWSTR, DWORD *);
        typedef UINT (WINAPI *p_ex)(DWORD, DWORD);
        typedef UINT (WINAPI *p_fe)(DWORD, DWORD *);
        typedef DWORD (WINAPI *p_cr)(UINT);
        typedef UINT (WINAPI *p_si)(DWORD, UINT, int);
        typedef UINT (WINAPI *p_clr)(DWORD);
        typedef BOOL (WINAPI *p_in)(DWORD, UINT);
        typedef UINT (WINAPI *p_gfc)(DWORD);
        typedef UINT (WINAPI *p_cl)(DWORD);
        HMODULE mm = LoadLibraryW(L"msi.dll");
        WCHAR p_miss[MAX_PATH], p_db[MAX_PATH];
        UINT r_miss = 999, r_syn = 999, r_pre = 999, clr_cnt = 99, bad_cnt = 0;
        BOOL clr_n = 0;
        path_in(p_miss, L"no_such_s122_gmu47.msi");
        path_in(p_db, L"gmu47.msi");
        DeleteFileW(p_miss); DeleteFileW(p_db);
        if (mm) {
            p_open fn_open = (p_open)GET(mm, "MsiOpenDatabaseW");
            p_ov fn_ov = (p_ov)GET(mm, "MsiDatabaseOpenViewW");
            p_ex fn_ex = (p_ex)GET(mm, "MsiViewExecute");
            p_fe fn_fe = (p_fe)GET(mm, "MsiViewFetch");
            p_cr fn_cr = (p_cr)GET(mm, "MsiCreateRecord");
            p_si fn_si = (p_si)GET(mm, "MsiRecordSetInteger");
            p_clr fn_clr = (p_clr)GET(mm, "MsiRecordClearData");
            p_in fn_in = (p_in)GET(mm, "MsiRecordIsNull");
            p_gfc fn_gfc = (p_gfc)GET(mm, "MsiRecordGetFieldCount");
            p_cl fn_cl = (p_cl)GET(mm, "MsiCloseHandle");
            if (fn_open && fn_ov && fn_ex && fn_fe && fn_cr && fn_si && fn_clr && fn_in && fn_gfc && fn_cl) {
                DWORD db0 = 0, db = 0, v0 = 0, v1 = 0, rec = 0, hr = 0;
                r_miss = fn_open(p_miss, (LPCWSTR)0, &db0);
                if (db0) fn_cl(db0);
                if (fn_open(p_db, (LPCWSTR)3, &db) == 0 && db) {
                    r_syn = fn_ov(db, L"SELECT FROM BAD", &v0);
                    if (v0) fn_cl(v0);
                    if (fn_ov(db, L"CREATE TABLE `T` (`K` CHAR(16) NOT NULL PRIMARY KEY `K`)", &v1) == 0) {
                        fn_ex(v1, 0); fn_cl(v1); v1 = 0;
                    }
                    if (fn_ov(db, L"SELECT `K` FROM `T`", &v1) == 0) {
                        r_pre = fn_fe(v1, &rec);
                        if (rec) fn_cl(rec);
                        fn_cl(v1);
                    }
                    fn_cl(db);
                }
                hr = fn_cr(2);
                if (hr) {
                    fn_si(hr, 1, 7);
                    fn_clr(hr);
                    clr_n = fn_in(hr, 1);
                    clr_cnt = fn_gfc(hr);
                    fn_cl(hr);
                }
                bad_cnt = fn_gfc(0);
            }
            FreeLibrary(mm);
        }
        DeleteFileW(p_db);
        g_ret = 1; g_err = 0;
        ROW("miss=%u syn=%u pre=%u clr=%d/%u/%d",
            r_miss, r_syn, r_pre, clr_n != 0, clr_cnt, (int)bad_cnt);
    }

    if (CASE("S122-GMU-48.setupapi_openinf_styles_class")) {
        typedef HANDLE (WINAPI *p_oi)(LPCWSTR, LPCWSTR, DWORD, UINT *);
        typedef void (WINAPI *p_ci)(HANDLE);
        HMODULE sm = LoadLibraryW(L"setupapi.dll");
        WCHAR p4[MAX_PATH], pn[MAX_PATH];
        static const char s_v4[] = "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=Sample\r\n[S]\r\nk=1\r\n";
        static const char s_no[] = "[S]\r\nk=1\r\n";
        HANDLE h1 = INVALID_HANDLE_VALUE, h2 = INVALID_HANDLE_VALUE, h3 = INVALID_HANDLE_VALUE;
        HANDLE h4 = INVALID_HANDLE_VALUE, h5 = INVALID_HANDLE_VALUE;
        DWORD e1 = 0, e3 = 0, e5 = 0;
        UINT el = 99;
        path_in(p4, L"gmu48_v4.inf");
        path_in(pn, L"gmu48_no.inf");
        write_all_file(p4, s_v4, (DWORD)strlen(s_v4));
        write_all_file(pn, s_no, (DWORD)strlen(s_no));
        if (sm) {
            p_oi fn_oi = (p_oi)GET(sm, "SetupOpenInfFileW");
            p_ci fn_ci = (p_ci)GET(sm, "SetupCloseInfFile");
            if (fn_oi && fn_ci) {
                SetLastError(0); h1 = fn_oi(pn, NULL, 2 /* WIN4 */, &el); e1 = GetLastError();
                if (h1 != INVALID_HANDLE_VALUE) fn_ci(h1);
                h2 = fn_oi(pn, NULL, 1 /* OLDNT */, NULL);
                if (h2 != INVALID_HANDLE_VALUE) fn_ci(h2);
                SetLastError(0); h3 = fn_oi(p4, NULL, 1 /* OLDNT */, NULL); e3 = GetLastError();
                if (h3 != INVALID_HANDLE_VALUE) fn_ci(h3);
                h4 = fn_oi(p4, L"sample", 3 /* BOTH */, NULL);
                if (h4 != INVALID_HANDLE_VALUE) fn_ci(h4);
                SetLastError(0); h5 = fn_oi(p4, L"Wrong", 3, NULL); e5 = GetLastError();
                if (h5 != INVALID_HANDLE_VALUE) fn_ci(h5);
            }
            FreeLibrary(sm);
        }
        DeleteFileW(p4); DeleteFileW(pn);
        g_ret = 1; g_err = 0;
        ROW("nov4=%d/%08lX/%u noold=%d v4old=%d/%08lX v4ci=%d badcls=%d/%08lX",
            h1 != INVALID_HANDLE_VALUE, (unsigned long)e1, el,
            h2 != INVALID_HANDLE_VALUE, h3 != INVALID_HANDLE_VALUE, (unsigned long)e3,
            h4 != INVALID_HANDLE_VALUE, h5 != INVALID_HANDLE_VALUE, (unsigned long)e5);
    }

    if (CASE("S122-GMU-49.setupapi_inf_fields_keyed_keyless")) {
        typedef HANDLE (WINAPI *p_oi)(LPCWSTR, LPCWSTR, DWORD, UINT *);
        typedef void (WINAPI *p_ci)(HANDLE);
        typedef BOOL (WINAPI *p_fl)(HANDLE, LPCWSTR, LPCWSTR, S122_InfCtx *);
        typedef BOOL (WINAPI *p_nl)(S122_InfCtx *, S122_InfCtx *);
        typedef DWORD (WINAPI *p_fc)(const S122_InfCtx *);
        typedef BOOL (WINAPI *p_gsf)(const S122_InfCtx *, DWORD, LPWSTR, DWORD, PDWORD);
        typedef BOOL (WINAPI *p_gif)(const S122_InfCtx *, DWORD, PINT);
        HMODULE sm = LoadLibraryW(L"setupapi.dll");
        WCHAR p[MAX_PATH];
        static const char inf_txt[] =
            "[Version]\r\nSignature=\"$Windows NT$\"\r\n[Data]\r\nMyKey=%Tok%,val2,42\r\nsolo1,solo2\r\n[Strings]\r\nTok=\"Expanded\"\r\n";
        DWORD fc1 = 0, fc2 = 0, req_q = 0, req_sm = 0, req0 = 0, e_sm = 0, e_oob = 0, e_k0 = 0;
        BOOL r_q = 0, r_sm = 0, r_int = 0, r_oob = 0, r_k0 = 0;
        int iv = 0;
        char s_f0[32] = { 0 }, s_f1[32] = { 0 }, s_k1[32] = { 0 }, eb[16];
        path_in(p, L"gmu49.inf");
        write_all_file(p, inf_txt, (DWORD)strlen(inf_txt));
        if (sm) {
            p_oi fn_oi = (p_oi)GET(sm, "SetupOpenInfFileW");
            p_ci fn_ci = (p_ci)GET(sm, "SetupCloseInfFile");
            p_fl fn_fl = (p_fl)GET(sm, "SetupFindFirstLineW");
            p_nl fn_nl = (p_nl)GET(sm, "SetupFindNextLine");
            p_fc fn_fc = (p_fc)GET(sm, "SetupGetFieldCount");
            p_gsf fn_gsf = (p_gsf)GET(sm, "SetupGetStringFieldW");
            p_gif fn_gif = (p_gif)GET(sm, "SetupGetIntField");
            if (fn_oi && fn_ci && fn_fl && fn_nl && fn_fc && fn_gsf && fn_gif) {
                HANDLE h = fn_oi(p, NULL, 2, NULL);
                if (h != INVALID_HANDLE_VALUE) {
                    S122_InfCtx c = { 0 }, c2 = { 0 };
                    WCHAR wb[64];
                    if (fn_fl(h, L"Data", L"MyKey", &c)) {
                        fc1 = fn_fc(&c);
                        wb[0] = 0; fn_gsf(&c, 0, wb, 64, NULL); w_to_ascii(wb, s_f0, sizeof s_f0);
                        r_q = fn_gsf(&c, 1, NULL, 0, &req_q);
                        SetLastError(0); r_sm = fn_gsf(&c, 1, wb, 4, &req_sm); e_sm = GetLastError();
                        wb[0] = 0; fn_gsf(&c, 1, wb, 64, NULL); w_to_ascii(wb, s_f1, sizeof s_f1);
                        r_int = fn_gif(&c, 3, &iv);
                        SetLastError(0); r_oob = fn_gsf(&c, 99, wb, 64, NULL); e_oob = GetLastError();
                        if (fn_nl(&c, &c2)) {
                            fc2 = fn_fc(&c2);
                            wb[0] = 0; SetLastError(S122_SENTINEL);
                            r_k0 = fn_gsf(&c2, 0, wb, 32, &req0); e_k0 = GetLastError();
                            wb[0] = 0; fn_gsf(&c2, 1, wb, 32, NULL); w_to_ascii(wb, s_k1, sizeof s_k1);
                        }
                    }
                    fn_ci(h);
                }
            }
            FreeLibrary(sm);
        }
        DeleteFileW(p);
        g_ret = 1; g_err = 0;
        ROW("keyed=%lu/%s/%d,%lu/%d,%lu,%lu/%s/%d,%d/%d,%lu keyless=%lu/%d/%s/%s",
            (unsigned long)fc1, s_f0, r_q != 0, (unsigned long)req_q,
            r_sm != 0, (unsigned long)e_sm, (unsigned long)req_sm, s_f1,
            r_int != 0, iv, r_oob != 0, (unsigned long)e_oob,
            (unsigned long)fc2, r_k0 != 0, fmt_err(e_k0, eb), s_k1);
    }

    if (CASE("S122-GMU-50.setupdi_devinfolist_class_destroy")) {
        typedef HANDLE (WINAPI *p_cd)(const GUID *, HWND);
        typedef BOOL (WINAPI *p_gc)(HANDLE, GUID *);
        typedef BOOL (WINAPI *p_dd)(HANDLE);
        HMODULE sm = LoadLibraryW(L"setupapi.dll");
        BOOL gc1 = 0, d1 = 0, d1b = 0, gc2 = 0, eq = 0, di_inv = 0, di_nl = 0;
        DWORD e_gc1 = 0, e_d1b = 0, e_inv = 0, e_nl = 0;
        if (sm) {
            p_cd fn_cd = (p_cd)GET(sm, "SetupDiCreateDeviceInfoList");
            p_gc fn_gc = (p_gc)GET(sm, "SetupDiGetDeviceInfoListClass");
            p_dd fn_dd = (p_dd)GET(sm, "SetupDiDestroyDeviceInfoList");
            if (fn_cd && fn_gc && fn_dd) {
                GUID g0 = { 0x4d36e968, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
                GUID gout;
                HANDLE h1 = fn_cd(NULL, NULL);
                if (h1 != INVALID_HANDLE_VALUE) {
                    SetLastError(0); gc1 = fn_gc(h1, &gout); e_gc1 = GetLastError();
                    d1 = fn_dd(h1);
                    SetLastError(0); d1b = fn_dd(h1); e_d1b = GetLastError();
                }
                {
                    HANDLE h2 = fn_cd(&g0, NULL);
                    if (h2 != INVALID_HANDLE_VALUE) {
                        memset(&gout, 0, sizeof gout);
                        gc2 = fn_gc(h2, &gout);
                        eq = (memcmp(&g0, &gout, 16) == 0);
                        fn_dd(h2);
                    }
                }
                SetLastError(0); di_inv = fn_dd(INVALID_HANDLE_VALUE); e_inv = GetLastError();
                SetLastError(0); di_nl = fn_dd(NULL); e_nl = GetLastError();
            }
            FreeLibrary(sm);
        }
        g_ret = 1; g_err = 0;
        ROW("nocls=%d/%08lX dbl=%d/%d/%lu cls=%d/%d bad=%d/%lu/%d/%lu",
            gc1 != 0, (unsigned long)e_gc1, d1 != 0, d1b != 0, (unsigned long)e_d1b,
            gc2 != 0, eq, di_inv != 0, (unsigned long)e_inv, di_nl != 0, (unsigned long)e_nl);
    }
}

/* ============================================================================
 * Group 12: gmu_com (S122-GMU-51 .. S122-GMU-60: Storage, XML, OleAut32)
 * ============================================================================ */
static const GUID G_FMTID_SumInfo = { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } };
static const GUID G_IID_PropSet   = { 0x0000013A, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_CLSID_DOM60   = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID G_IID_DOMDoc2   = { 0x2933bf95, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID G_IID_XmlReader = { 0x7279fc81, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
static const GUID G_IID_XmlWriter = { 0x7279fc88, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };

static void grp_gmu_com(int arg)
{
    (void)arg;

    if (CASE("S122-GMU-51.stg_docfile_stream_names_and_isstorage")) {
        WCHAR p_stg[MAX_PATH], p_txt[MAX_PATH], p_miss[MAX_PATH];
        IStorage *stg = NULL;
        IStream *s1 = NULL, *s2 = NULL;
        HRESULT hr_open2 = E_FAIL, hr_ci = E_FAIL, hr_dup = E_FAIL;
        HRESULT hr_31 = E_FAIL, hr_32 = E_FAIL, hr_bad = E_FAIL, hr_emp = E_FAIL;
        HRESULT is1, is2, is3;
        path_in(p_stg, L"gmu51.stg");
        path_in(p_txt, L"gmu51.txt");
        path_in(p_miss, L"gmu51_no_such.stg");
        DeleteFileW(p_stg); DeleteFileW(p_miss);
        write_all_file(p_txt, "plain text", 10);
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(StgCreateDocfile(p_stg, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
            if (SUCCEEDED(stg->lpVtbl->CreateStream(stg, L"StreamOne", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s1)) && s1) {
                ULONG nw = 0;
                s1->lpVtbl->Write(s1, "hi", 2, &nw);
                hr_open2 = stg->lpVtbl->OpenStream(stg, L"streamone", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s2);
                if (s2) { s2->lpVtbl->Release(s2); s2 = NULL; }
                s1->lpVtbl->Release(s1); s1 = NULL;
            }
            hr_ci = stg->lpVtbl->OpenStream(stg, L"streamone", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s2);
            if (s2) { s2->lpVtbl->Release(s2); s2 = NULL; }
            hr_dup = stg->lpVtbl->CreateStream(stg, L"STREAMONE", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2);
            if (s2) { s2->lpVtbl->Release(s2); s2 = NULL; }
            hr_31 = stg->lpVtbl->CreateStream(stg, L"1234567890123456789012345678901",
                                              STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2);
            if (s2) { s2->lpVtbl->Release(s2); s2 = NULL; }
            hr_32 = stg->lpVtbl->CreateStream(stg, L"12345678901234567890123456789012",
                                              STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2);
            if (s2) { s2->lpVtbl->Release(s2); s2 = NULL; }
            hr_bad = stg->lpVtbl->CreateStream(stg, L"bad:name",
                                               STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2);
            if (s2) { s2->lpVtbl->Release(s2); s2 = NULL; }
            hr_emp = stg->lpVtbl->CreateStream(stg, L"",
                                               STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2);
            if (s2) { s2->lpVtbl->Release(s2); s2 = NULL; }
            stg->lpVtbl->Release(stg);
        }
        is1 = StgIsStorageFile(p_stg);
        is2 = StgIsStorageFile(p_txt);
        is3 = StgIsStorageFile(p_miss);
        CoUninitialize();
        DeleteFileW(p_stg); DeleteFileW(p_txt);
        g_ret = 1; g_err = 0;
        ROW("open2=%08lX ci=%08lX dup=%08lX l31=%08lX l32=%08lX bad=%08lX emp=%08lX is=%08lX/%08lX/%08lX",
            (unsigned long)hr_open2, (unsigned long)hr_ci, (unsigned long)hr_dup,
            (unsigned long)hr_31, (unsigned long)hr_32, (unsigned long)hr_bad, (unsigned long)hr_emp,
            (unsigned long)is1, (unsigned long)is2, (unsigned long)is3);
    }

    if (CASE("S122-GMU-52.stg_transacted_revert_commit")) {
        WCHAR p[MAX_PATH];
        IStorage *stg = NULL, *stg2 = NULL;
        IStream *s = NULL;
        HRESULT hr_ghost = E_FAIL, hr_cm = E_FAIL, hr_op = E_FAIL, hr_g2 = E_FAIL;
        int data_ok = 0;
        path_in(p, L"gmu52.stg");
        DeleteFileW(p);
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(StgCreateDocfile(p, STGM_CREATE | STGM_TRANSACTED | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
            ULONG nw = 0;
            if (SUCCEEDED(stg->lpVtbl->CreateStream(stg, L"Ghost", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s)) && s) {
                s->lpVtbl->Write(s, "nope", 4, &nw);
                s->lpVtbl->Release(s); s = NULL;
            }
            stg->lpVtbl->Revert(stg);
            hr_ghost = stg->lpVtbl->OpenStream(stg, L"Ghost", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s);
            if (s) { s->lpVtbl->Release(s); s = NULL; }
            if (SUCCEEDED(stg->lpVtbl->CreateStream(stg, L"Kept", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s)) && s) {
                s->lpVtbl->Write(s, "DATA99", 6, &nw);
                s->lpVtbl->Release(s); s = NULL;
            }
            hr_cm = stg->lpVtbl->Commit(stg, STGC_DEFAULT);
            stg->lpVtbl->Release(stg);
        }
        hr_op = StgOpenStorage(p, NULL, STGM_DIRECT | STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg2);
        if (SUCCEEDED(hr_op) && stg2) {
            if (SUCCEEDED(stg2->lpVtbl->OpenStream(stg2, L"Kept", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s)) && s) {
                char buf[8] = { 0 }; ULONG nr = 0;
                s->lpVtbl->Read(s, buf, 6, &nr);
                data_ok = (nr == 6 && memcmp(buf, "DATA99", 6) == 0);
                s->lpVtbl->Release(s); s = NULL;
            }
            hr_g2 = stg2->lpVtbl->OpenStream(stg2, L"Ghost", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s);
            if (s) s->lpVtbl->Release(s);
            stg2->lpVtbl->Release(stg2);
        }
        CoUninitialize();
        DeleteFileW(p);
        g_ret = 1; g_err = 0;
        ROW("rev=%08lX cm=%08lX reopen=%08lX/%d/%08lX",
            (unsigned long)hr_ghost, (unsigned long)hr_cm, (unsigned long)hr_op, data_ok, (unsigned long)hr_g2);
    }

    if (CASE("S122-GMU-53.stg_ilockbytes_enum_copyto")) {
        ILockBytes *lb1 = NULL, *lb2 = NULL;
        IStorage *s1 = NULL, *s2 = NULL, *s1r = NULL, *sub = NULL;
        IStream *st = NULL;
        IEnumSTATSTG *en = NULL, *en2 = NULL;
        HRESULT hr_noc = E_FAIL, hr_cp = E_FAIL, hr_re = E_FAIL;
        int n1 = 0, n2 = 0, cp_ok = 0, re_ok = 0;
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb1)) && lb1) {
            hr_noc = StgCreateDocfileOnILockBytes(lb1, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s1);
            if (s1) { s1->lpVtbl->Release(s1); s1 = NULL; }
            if (SUCCEEDED(StgCreateDocfileOnILockBytes(lb1, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s1)) && s1) {
                ULONG nw = 0;
                if (SUCCEEDED(s1->lpVtbl->CreateStream(s1, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &st)) && st) {
                    st->lpVtbl->Write(st, "abc", 3, &nw); st->lpVtbl->Release(st); st = NULL;
                }
                if (SUCCEEDED(s1->lpVtbl->CreateStorage(s1, L"Sub", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &sub)) && sub) {
                    if (SUCCEEDED(sub->lpVtbl->CreateStream(sub, L"Inner", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &st)) && st) {
                        st->lpVtbl->Write(st, "xyz", 3, &nw); st->lpVtbl->Release(st); st = NULL;
                    }
                    sub->lpVtbl->Release(sub); sub = NULL;
                }
                if (SUCCEEDED(s1->lpVtbl->EnumElements(s1, 0, NULL, 0, &en)) && en) {
                    STATSTG ss; ULONG got = 0;
                    while (en->lpVtbl->Next(en, 1, &ss, &got) == S_OK && got == 1) {
                        n1++; if (ss.pwcsName) CoTaskMemFree(ss.pwcsName);
                    }
                    en->lpVtbl->Reset(en);
                    if (SUCCEEDED(en->lpVtbl->Clone(en, &en2)) && en2) {
                        while (en2->lpVtbl->Next(en2, 1, &ss, &got) == S_OK && got == 1) {
                            n2++; if (ss.pwcsName) CoTaskMemFree(ss.pwcsName);
                        }
                        en2->lpVtbl->Release(en2);
                    }
                    en->lpVtbl->Release(en);
                }
                if (SUCCEEDED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb2)) && lb2) {
                    if (SUCCEEDED(StgCreateDocfileOnILockBytes(lb2, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s2)) && s2) {
                        hr_cp = s1->lpVtbl->CopyTo(s1, 0, NULL, NULL, s2);
                        if (SUCCEEDED(s2->lpVtbl->OpenStorage(s2, L"Sub", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub)) && sub) {
                            if (SUCCEEDED(sub->lpVtbl->OpenStream(sub, L"Inner", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &st)) && st) {
                                char b[8] = { 0 }; ULONG nr = 0;
                                st->lpVtbl->Read(st, b, 3, &nr);
                                cp_ok = (nr == 3 && memcmp(b, "xyz", 3) == 0);
                                st->lpVtbl->Release(st); st = NULL;
                            }
                            sub->lpVtbl->Release(sub); sub = NULL;
                        }
                        s2->lpVtbl->Release(s2);
                    }
                    lb2->lpVtbl->Release(lb2);
                }
                s1->lpVtbl->Release(s1); s1 = NULL;
            }
            hr_re = StgOpenStorageOnILockBytes(lb1, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &s1r);
            if (SUCCEEDED(hr_re) && s1r) {
                if (SUCCEEDED(s1r->lpVtbl->OpenStream(s1r, L"S1", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &st)) && st) {
                    char b[8] = { 0 }; ULONG nr = 0;
                    st->lpVtbl->Read(st, b, 3, &nr);
                    re_ok = (nr == 3 && memcmp(b, "abc", 3) == 0);
                    st->lpVtbl->Release(st);
                }
                s1r->lpVtbl->Release(s1r);
            }
            lb1->lpVtbl->Release(lb1);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("noc=%08lX enum=%d/%d cp=%08lX/%d reopen=%08lX/%d",
            (unsigned long)hr_noc, n1, n2, (unsigned long)hr_cp, cp_ok, (unsigned long)hr_re, re_ok);
    }

    if (CASE("S122-GMU-54.stg_propertysets_summaryinfo")) {
        WCHAR p[MAX_PATH];
        IPropertySetStorage *pss = NULL, *pss2 = NULL;
        IPropertyStorage *ps = NULL, *ps2 = NULL;
        HRESULT hr_wr = E_FAIL, hr_rd = E_FAIL, hr_del = E_FAIL, hr_after = E_FAIL;
        int title_ok = 0;
        LONG pages = -1;
        path_in(p, L"gmu54.stg");
        DeleteFileW(p);
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(StgCreateStorageEx(p, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                         STGFMT_DOCFILE, 0, NULL, NULL, &G_IID_PropSet, (void **)&pss)) && pss) {
            if (SUCCEEDED(pss->lpVtbl->Create(pss, &G_FMTID_SumInfo, NULL, PROPSETFLAG_DEFAULT,
                                              STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps)) && ps) {
                PROPSPEC sp[2];
                PROPVARIANT pv[2];
                char title_s[] = "DocTitle";
                memset(sp, 0, sizeof sp); memset(pv, 0, sizeof pv);
                sp[0].ulKind = PRSPEC_PROPID; sp[0].propid = 2 /* PIDSI_TITLE */;
                sp[1].ulKind = PRSPEC_PROPID; sp[1].propid = 14 /* PIDSI_PAGECOUNT */;
                pv[0].vt = VT_LPSTR; pv[0].pszVal = title_s;
                pv[1].vt = VT_I4; pv[1].lVal = 7;
                hr_wr = ps->lpVtbl->WriteMultiple(ps, 2, sp, pv, 2);
                ps->lpVtbl->Commit(ps, STGC_DEFAULT);
                ps->lpVtbl->Release(ps);
            }
            pss->lpVtbl->Release(pss);
        }
        if (SUCCEEDED(StgOpenStorageEx(p, STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                       STGFMT_DOCFILE, 0, NULL, NULL, &G_IID_PropSet, (void **)&pss2)) && pss2) {
            hr_rd = pss2->lpVtbl->Open(pss2, &G_FMTID_SumInfo, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps2);
            if (SUCCEEDED(hr_rd) && ps2) {
                PROPSPEC sp[2];
                PROPVARIANT rv[2];
                memset(sp, 0, sizeof sp); memset(rv, 0, sizeof rv);
                sp[0].ulKind = PRSPEC_PROPID; sp[0].propid = 2;
                sp[1].ulKind = PRSPEC_PROPID; sp[1].propid = 14;
                if (SUCCEEDED(ps2->lpVtbl->ReadMultiple(ps2, 2, sp, rv))) {
                    if (rv[0].vt == VT_LPSTR && rv[0].pszVal && strcmp(rv[0].pszVal, "DocTitle") == 0) title_ok = 1;
                    if (rv[1].vt == VT_I4) pages = rv[1].lVal;
                    PropVariantClear(&rv[0]); PropVariantClear(&rv[1]);
                }
                ps2->lpVtbl->Release(ps2); ps2 = NULL;
            }
            hr_del = pss2->lpVtbl->Delete(pss2, &G_FMTID_SumInfo);
            hr_after = pss2->lpVtbl->Open(pss2, &G_FMTID_SumInfo, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps2);
            if (ps2) ps2->lpVtbl->Release(ps2);
            pss2->lpVtbl->Release(pss2);
        }
        CoUninitialize();
        DeleteFileW(p);
        g_ret = 1; g_err = 0;
        ROW("wr=%08lX rd=%08lX/%d/%ld del=%08lX/%08lX",
            (unsigned long)hr_wr, (unsigned long)hr_rd, title_ok, (long)pages,
            (unsigned long)hr_del, (unsigned long)hr_after);
    }

    if (CASE("S122-GMU-55.msxml6_loadxml_xpath_parseerror")) {
        typedef HRESULT (STDMETHODCALLTYPE *p_load)(void *, BSTR, VARIANT_BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *p_ssn)(void *, BSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_sn)(void *, BSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_gpe)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_gtxt)(void *, BSTR *);
        typedef HRESULT (STDMETHODCALLTYPE *p_glen)(void *, LONG *);
        typedef HRESULT (STDMETHODCALLTYPE *p_gec)(void *, LONG *);
        void *doc = NULL, *n1 = NULL, *n0 = NULL, *nl = NULL, *pe = NULL;
        HRESULT hr1 = E_FAIL, hr_s1 = E_FAIL, hr_sm = E_FAIL, hr_bad = E_FAIL, hr_emp = E_FAIL;
        VARIANT_BOOL ok1 = 0, ok_bad = 1, ok_emp = 1;
        LONG nl_len = -1, pe_ec = 0, pe_ln = 0;
        char txt[16] = { 0 };
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(CoCreateInstance(&G_CLSID_DOM60, NULL, CLSCTX_INPROC_SERVER, &G_IID_DOMDoc2, &doc)) && doc) {
            BSTR b_v = SysAllocString(L"<root><item id='1'>A</item><item id='2'>B</item></root>");
            BSTR b_x1 = SysAllocString(L"/root/item[@id='2']");
            BSTR b_xm = SysAllocString(L"/root/none");
            BSTR b_xa = SysAllocString(L"//item");
            BSTR b_bad = SysAllocString(L"<root><unclosed>");
            BSTR b_emp = SysAllocString(L"");
            hr1 = ((p_load)vtbl_of(doc)[65])(doc, b_v, &ok1);
            hr_s1 = ((p_ssn)vtbl_of(doc)[37])(doc, b_x1, &n1);
            if (n1) {
                BSTR bt = NULL;
                if (SUCCEEDED(((p_gtxt)vtbl_of(n1)[26])(n1, &bt)) && bt) {
                    w_to_ascii(bt, txt, sizeof txt);
                    SysFreeString(bt);
                }
                com_rel(n1);
            }
            hr_sm = ((p_ssn)vtbl_of(doc)[37])(doc, b_xm, &n0);
            if (n0) com_rel(n0);
            if (SUCCEEDED(((p_sn)vtbl_of(doc)[36])(doc, b_xa, &nl)) && nl) {
                ((p_glen)vtbl_of(nl)[8])(nl, &nl_len);
                com_rel(nl);
            }
            hr_bad = ((p_load)vtbl_of(doc)[65])(doc, b_bad, &ok_bad);
            if (SUCCEEDED(((p_gpe)vtbl_of(doc)[60])(doc, &pe)) && pe) {
                ((p_gec)vtbl_of(pe)[7])(pe, &pe_ec);
                ((p_gec)vtbl_of(pe)[11])(pe, &pe_ln);
                com_rel(pe);
            }
            hr_emp = ((p_load)vtbl_of(doc)[65])(doc, b_emp, &ok_emp);
            SysFreeString(b_v); SysFreeString(b_x1); SysFreeString(b_xm);
            SysFreeString(b_xa); SysFreeString(b_bad); SysFreeString(b_emp);
            com_rel(doc);
        }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("ok=%08lX/%d xp=%08lX/%s/%08lX/%ld bad=%08lX/%d/%d/%d emp=%08lX/%d",
            (unsigned long)hr1, (int)ok1, (unsigned long)hr_s1, txt, (unsigned long)hr_sm, (long)nl_len,
            (unsigned long)hr_bad, (int)ok_bad, pe_ec != 0, pe_ln >= 1, (unsigned long)hr_emp, (int)ok_emp);
    }

    if (CASE("S122-GMU-56.xmllite_writer_reader_roundtrip")) {
        typedef HRESULT (WINAPI *p_cxw)(const GUID *, void **, void *);
        typedef HRESULT (WINAPI *p_cxr)(const GUID *, void **, void *);
        typedef HRESULT (STDMETHODCALLTYPE *p_setio)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *p_wsd)(void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *p_wse)(void *, LPCWSTR, LPCWSTR, LPCWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *p_was)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *p_ws)(void *, LPCWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *p_w0)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *p_rd)(void *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *p_gn)(void *, LPCWSTR *, UINT *);
        HMODULE xm = LoadLibraryW(L"xmllite.dll");
        IStream *stm = NULL;
        void *wr = NULL, *rd = NULL;
        HRESULT hr_wr = E_FAIL, hr_eof = E_FAIL;
        char elem[16] = { 0 }, ak[16] = { 0 }, av[16] = { 0 }, txt[16] = { 0 };
        int attr1 = 0, attr2_sf = 0, end_cnt = 0;
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (xm && SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
            p_cxw fn_w = (p_cxw)GET(xm, "CreateXmlWriter");
            p_cxr fn_r = (p_cxr)GET(xm, "CreateXmlReader");
            if (fn_w && fn_r && SUCCEEDED(fn_w(&G_IID_XmlWriter, &wr, NULL)) && wr) {
                hr_wr = ((p_setio)vtbl_of(wr)[3])(wr, stm);
                if (SUCCEEDED(hr_wr)) hr_wr = ((p_wsd)vtbl_of(wr)[26])(wr, 0);
                if (SUCCEEDED(hr_wr)) hr_wr = ((p_wse)vtbl_of(wr)[27])(wr, NULL, L"doc", NULL);
                if (SUCCEEDED(hr_wr)) hr_wr = ((p_was)vtbl_of(wr)[7])(wr, NULL, L"k", NULL, L"v");
                if (SUCCEEDED(hr_wr)) hr_wr = ((p_ws)vtbl_of(wr)[28])(wr, L"hi");
                if (SUCCEEDED(hr_wr)) hr_wr = ((p_w0)vtbl_of(wr)[14])(wr);
                if (SUCCEEDED(hr_wr)) hr_wr = ((p_w0)vtbl_of(wr)[31])(wr);
                com_rel(wr);
                {
                    LARGE_INTEGER z; z.QuadPart = 0;
                    stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                }
                if (SUCCEEDED(fn_r(&G_IID_XmlReader, &rd, NULL)) && rd) {
                    if (SUCCEEDED(((p_setio)vtbl_of(rd)[3])(rd, stm))) {
                        DWORD nt = 0;
                        HRESULT hr;
                        while ((hr = ((p_rd)vtbl_of(rd)[6])(rd, &nt)) == S_OK) {
                            LPCWSTR p = NULL; UINT l = 0;
                            if (nt == 1 /* Element */) {
                                ((p_gn)vtbl_of(rd)[14])(rd, &p, &l);
                                w_to_ascii(p, elem, sizeof elem);
                                if (((p_w0)vtbl_of(rd)[9])(rd) == S_OK) {
                                    attr1 = 1;
                                    ((p_gn)vtbl_of(rd)[14])(rd, &p, &l); w_to_ascii(p, ak, sizeof ak);
                                    ((p_gn)vtbl_of(rd)[16])(rd, &p, &l); w_to_ascii(p, av, sizeof av);
                                    attr2_sf = (((p_w0)vtbl_of(rd)[9])(rd) == S_FALSE);
                                }
                            } else if (nt == 3 /* Text */) {
                                ((p_gn)vtbl_of(rd)[16])(rd, &p, &l);
                                w_to_ascii(p, txt, sizeof txt);
                            } else if (nt == 15 /* EndElement */) {
                                end_cnt++;
                            }
                        }
                        hr_eof = hr;
                    }
                    com_rel(rd);
                }
            }
            stm->lpVtbl->Release(stm);
        }
        if (xm) FreeLibrary(xm);
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("wr=%08lX elem=%s attr=%d/%s=%s/%d txt=%s end=%d eof=%08lX",
            (unsigned long)hr_wr, elem, attr1, ak, av, attr2_sf, txt, end_cnt, (unsigned long)hr_eof);
    }

    if (CASE("S122-GMU-57.oleaut_varadd_varsub_varmul")) {
        VARIANT ve, vn, vi5, vi10, vs10, vs5, vsabc, vi2a, vi2b, r;
        int vt_ee, val_ee, vt_ei, val_ei, vt_ni, vt_ss, vt_si, val_si, vt_sub, val_sub, vt_mul, val_mul;
        char s_ss[16] = { 0 };
        HRESULT hr_bad;
        VariantInit(&ve); VariantInit(&vn); V_VT(&vn) = VT_NULL;
        VariantInit(&vi5); V_VT(&vi5) = VT_I4; V_I4(&vi5) = 5;
        VariantInit(&vi10); V_VT(&vi10) = VT_I4; V_I4(&vi10) = 10;
        VariantInit(&vs10); V_VT(&vs10) = VT_BSTR; V_BSTR(&vs10) = SysAllocString(L"10");
        VariantInit(&vs5); V_VT(&vs5) = VT_BSTR; V_BSTR(&vs5) = SysAllocString(L"5");
        VariantInit(&vsabc); V_VT(&vsabc) = VT_BSTR; V_BSTR(&vsabc) = SysAllocString(L"abc");
        VariantInit(&vi2a); V_VT(&vi2a) = VT_I2; V_I2(&vi2a) = 30000;
        VariantInit(&vi2b); V_VT(&vi2b) = VT_I2; V_I2(&vi2b) = 2;

        VariantInit(&r); VarAdd(&ve, &ve, &r); vt_ee = V_VT(&r); val_ee = (vt_ee == VT_I2 ? V_I2(&r) : -1); VariantClear(&r);
        VariantInit(&r); VarAdd(&ve, &vi5, &r); vt_ei = V_VT(&r); val_ei = (vt_ei == VT_I4 ? V_I4(&r) : -1); VariantClear(&r);
        VariantInit(&r); VarAdd(&vn, &vi5, &r); vt_ni = V_VT(&r); VariantClear(&r);
        VariantInit(&r); VarAdd(&vs10, &vs5, &r); vt_ss = V_VT(&r);
        if (vt_ss == VT_BSTR && V_BSTR(&r)) w_to_ascii(V_BSTR(&r), s_ss, sizeof s_ss);
        VariantClear(&r);
        VariantInit(&r); VarAdd(&vs10, &vi5, &r); vt_si = V_VT(&r); val_si = (vt_si == VT_R8 ? (int)V_R8(&r) : -1); VariantClear(&r);
        VariantInit(&r); hr_bad = VarAdd(&vsabc, &vi5, &r); VariantClear(&r);
        VariantInit(&r); VarSub(&vi10, &ve, &r); vt_sub = V_VT(&r); val_sub = (vt_sub == VT_I4 ? V_I4(&r) : -1); VariantClear(&r);
        VariantInit(&r); VarMul(&vi2a, &vi2b, &r); vt_mul = V_VT(&r); val_mul = (vt_mul == VT_I4 ? V_I4(&r) : -1); VariantClear(&r);

        VariantClear(&vs10); VariantClear(&vs5); VariantClear(&vsabc);
        g_ret = 1; g_err = 0;
        ROW("ee=%d/%d ei=%d/%d ni=%d ss=%d/%s si=%d/%d bad=%08lX sub=%d/%d mul=%d/%d",
            vt_ee, val_ee, vt_ei, val_ei, vt_ni, vt_ss, s_ss, vt_si, val_si,
            (unsigned long)hr_bad, vt_sub, val_sub, vt_mul, val_mul);
    }

    if (CASE("S122-GMU-58.oleaut_vardiv_edge_cases")) {
        VARIANT v5, v2, v10, v0, vn, vs, vu10, vu2, r;
        int vt_ok, d_ok, vt_n0;
        HRESULT hr_d0, hr_00, hr_n0, hr_nb, hr_u4;
        VariantInit(&v5); V_VT(&v5) = VT_I4; V_I4(&v5) = 5;
        VariantInit(&v2); V_VT(&v2) = VT_I4; V_I4(&v2) = 2;
        VariantInit(&v10); V_VT(&v10) = VT_I4; V_I4(&v10) = 10;
        VariantInit(&v0); V_VT(&v0) = VT_I4; V_I4(&v0) = 0;
        VariantInit(&vn); V_VT(&vn) = VT_NULL;
        VariantInit(&vs); V_VT(&vs) = VT_BSTR; V_BSTR(&vs) = SysAllocString(L"abc");
        VariantInit(&vu10); V_VT(&vu10) = VT_UI4; V_UI4(&vu10) = 10;
        VariantInit(&vu2); V_VT(&vu2) = VT_UI4; V_UI4(&vu2) = 2;

        VariantInit(&r); VarDiv(&v5, &v2, &r); vt_ok = V_VT(&r); d_ok = (vt_ok == VT_R8 && V_R8(&r) == 2.5); VariantClear(&r);
        VariantInit(&r); hr_d0 = VarDiv(&v10, &v0, &r); VariantClear(&r);
        VariantInit(&r); hr_00 = VarDiv(&v0, &v0, &r); VariantClear(&r);
        VariantInit(&r); hr_n0 = VarDiv(&vn, &v0, &r); vt_n0 = V_VT(&r); VariantClear(&r);
        VariantInit(&r); hr_nb = VarDiv(&vn, &vs, &r); VariantClear(&r);
        VariantInit(&r); hr_u4 = VarDiv(&vu10, &vu2, &r); VariantClear(&r);
        VariantClear(&vs);
        g_ret = 1; g_err = 0;
        ROW("ok=%d/%d d0=%08lX z0=%08lX n0=%08lX/%d nb=%08lX u4=%08lX",
            vt_ok, d_ok, (unsigned long)hr_d0, (unsigned long)hr_00,
            (unsigned long)hr_n0, vt_n0, (unsigned long)hr_nb, (unsigned long)hr_u4);
    }

    if (CASE("S122-GMU-59.oleaut_varcmp_coercion_precedence")) {
        VARIANT ve, vb_e, vb_a, vb_A, vb_10, vb_abc, vi20, vi1, vu1, verr;
        HRESULT r1, r2, r3, r4, r5, r6, r7;
        VariantInit(&ve);
        VariantInit(&vb_e); V_VT(&vb_e) = VT_BSTR; V_BSTR(&vb_e) = SysAllocString(L"");
        VariantInit(&vb_a); V_VT(&vb_a) = VT_BSTR; V_BSTR(&vb_a) = SysAllocString(L"a");
        VariantInit(&vb_A); V_VT(&vb_A) = VT_BSTR; V_BSTR(&vb_A) = SysAllocString(L"A");
        VariantInit(&vb_10); V_VT(&vb_10) = VT_BSTR; V_BSTR(&vb_10) = SysAllocString(L"10");
        VariantInit(&vb_abc); V_VT(&vb_abc) = VT_BSTR; V_BSTR(&vb_abc) = SysAllocString(L"abc");
        VariantInit(&vi20); V_VT(&vi20) = VT_I4; V_I4(&vi20) = 20;
        VariantInit(&vi1); V_VT(&vi1) = VT_I4; V_I4(&vi1) = 1;
        VariantInit(&vu1); V_VT(&vu1) = VT_UI4; V_UI4(&vu1) = 1;
        VariantInit(&verr); V_VT(&verr) = VT_ERROR; V_ERROR(&verr) = 1;

        r1 = VarCmp(&ve, &vb_e, 0x0409, 0);
        r2 = VarCmp(&ve, &vb_a, 0x0409, 0);
        r3 = VarCmp(&vb_10, &vi20, 0x0409, 0);
        r4 = VarCmp(&vb_abc, &vi20, 0x0409, 0);
        r5 = VarCmp(&vu1, &vu1, 0x0409, 0);
        r6 = VarCmp(&verr, &vi1, 0x0409, 0);
        r7 = VarCmp(&vb_a, &vb_A, 0x0409, NORM_IGNORECASE);

        VariantClear(&vb_e); VariantClear(&vb_a); VariantClear(&vb_A);
        VariantClear(&vb_10); VariantClear(&vb_abc);
        g_ret = 1; g_err = 0;
        ROW("eb=%ld ea=%ld s10=%ld sabc=%ld u4=%08lX err=%08lX ci=%ld",
            (long)r1, (long)r2, (long)r3, (long)r4, (unsigned long)r5, (unsigned long)r6, (long)r7);
    }

    if (CASE("S122-GMU-60.oleaut_varformatnumber_and_varianttime")) {
        VARIANT ve, vn, v25, vn5;
        BSTR b = NULL;
        HRESULT hr_e, hr_n, hr_bad;
        int e_nl = 0, n_nl = 0;
        char e_s[16] = { 0 }, n_s[16] = { 0 }, b25[16] = { 0 }, bn5[16] = { 0 };
        SYSTEMTIME st, rt;
        double dt = 0.0;
        INT r_feb30, r_m0, r_hi;
        WORD y0 = 0, y49 = 0, y50 = 0, ym0 = 0, mm0 = 0;
        SYSTEMTIME st_neg = { 0 };
        VariantInit(&ve);
        VariantInit(&vn); V_VT(&vn) = VT_NULL;
        VariantInit(&v25); V_VT(&v25) = VT_R8; V_R8(&v25) = 2.5;
        VariantInit(&vn5); V_VT(&vn5) = VT_R8; V_R8(&vn5) = -0.5;

        hr_e = VarFormatNumber(&ve, 2, -1, 0, 0, 0, &b);
        e_nl = (b == NULL); if (b) { w_to_ascii(b, e_s, sizeof e_s); SysFreeString(b); b = NULL; }
        hr_n = VarFormatNumber(&vn, 2, -1, 0, 0, 0, &b);
        n_nl = (b == NULL); if (b) { w_to_ascii(b, n_s, sizeof n_s); SysFreeString(b); b = NULL; }
        if (SUCCEEDED(VarFormatNumber(&v25, 0, -1, 0, 0, 0, &b)) && b) {
            w_to_ascii(b, b25, sizeof b25); SysFreeString(b); b = NULL;
        }
        if (SUCCEEDED(VarFormatNumber(&vn5, 2, 0, -1, 0, 0, &b)) && b) {
            w_to_ascii(b, bn5, sizeof bn5); SysFreeString(b); b = NULL;
        }
        hr_bad = VarFormatNumber(&v25, -2, -1, 0, 0, 0, &b);
        if (b) SysFreeString(b);

        memset(&st, 0, sizeof st); st.wYear = 2024; st.wMonth = 2; st.wDay = 30;
        r_feb30 = SystemTimeToVariantTime(&st, &dt);
        st.wYear = 0; st.wMonth = 1; st.wDay = 1;
        if (SystemTimeToVariantTime(&st, &dt) && VariantTimeToSystemTime(dt, &rt)) y0 = rt.wYear;
        st.wYear = 49;
        if (SystemTimeToVariantTime(&st, &dt) && VariantTimeToSystemTime(dt, &rt)) y49 = rt.wYear;
        st.wYear = 50;
        if (SystemTimeToVariantTime(&st, &dt) && VariantTimeToSystemTime(dt, &rt)) y50 = rt.wYear;
        st.wYear = 2024; st.wMonth = 0; st.wDay = 15;
        r_m0 = SystemTimeToVariantTime(&st, &dt);
        if (r_m0 && VariantTimeToSystemTime(dt, &rt)) { ym0 = rt.wYear; mm0 = rt.wMonth; }
        VariantTimeToSystemTime(-1.25, &st_neg);
        r_hi = VariantTimeToSystemTime(2958466.0, &rt);
        g_ret = 1; g_err = 0;
        ROW("vfn_e=%08lX/%d/%s vfn_n=%08lX/%d/%s vfn=%s/%s/%08lX feb30=%d yrs=%u/%u/%u m0=%d/%u-%u negd=%04u-%02u-%02uT%02u:%02u hi=%d",
            (unsigned long)hr_e, e_nl, e_s[0] ? e_s : "-",
            (unsigned long)hr_n, n_nl, n_s[0] ? n_s : "-",
            b25[0] ? b25 : "-", bn5[0] ? bn5 : "-", (unsigned long)hr_bad,
            r_feb30 != 0, (unsigned)y0, (unsigned)y49, (unsigned)y50,
            r_m0 != 0, (unsigned)ym0, (unsigned)mm0,
            (unsigned)st_neg.wYear, (unsigned)st_neg.wMonth, (unsigned)st_neg.wDay,
            (unsigned)st_neg.wHour, (unsigned)st_neg.wMinute, r_hi != 0);
    }
}

static const Group groups[] = {
    { "csn_reprobe", grp_csn_reprobe, 0, 0, 15000 },
    { "csn_mem",     grp_csn_mem,     0, 0, 15000 },
    { "csn_proc",    grp_csn_proc,    0, 0, 20000 },
    { "csn_sec",     grp_csn_sec,     0, 0, 15000 },
    { "csn_nls",     grp_csn_nls,     0, 0, 15000 },
    { "csn_net",     grp_csn_net,     0, 0, 15000 },
    { "gmu_u32",     grp_gmu_u32,     0, 0, 15000 },
    { "gmu_ctl",     grp_gmu_ctl,     0, 0, 15000 },
    { "gmu_gdip",    grp_gmu_gdip,    0, 0, 15000 },
    { "gmu_gfx",     grp_gmu_gfx,     0, 0, 15000 },
    { "gmu_msi",     grp_gmu_msi,     0, 0, 15000 },
    { "gmu_com",     grp_gmu_com,     0, 0, 15000 },
};

int main(int argc, char **argv)
{
    (void)ROWST;
    (void)SKIPROW;
    (void)INFO;
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "s122");
}

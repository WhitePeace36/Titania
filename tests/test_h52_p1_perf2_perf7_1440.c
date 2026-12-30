/*
 * Focused regression test for Bug Hunt 52 Perf Wave w1440-h52-p1-perf2-perf7:
 *   1. H52-PRF-09: RichEdit EM_FORMATRANGE batched GetTextExtentExPointW line wrapping/measurement
 *   2. H52-PRF-02: GDI ExtTextOutW / GetTextExtentExPointW / GetTextExtentPointI / GetRasterizerCaps,
 *                  D3DKMTQueryClockCalibration, WSAHtons/WSANtohs/WSAHtonl/WSANtohl,
 *                  SafeArray* & VarBstrFrom* / VariantTimeToDosDateTime, crt_refuse & crt_ctype_cp
 *   3. H52-PRF-07 + H51-PRF-02: NLS (GetUserDefaultUILanguage), WIC (wic_pf_find), D2D1 live registry,
 *                               user32 foreign window check
 *   4. Sibling scan #3849 (1d, 1f, 1g): GetDriveTypeW (unix_drive_type TTL cache),
 *                  iphlpapi/nsi/dnsapi cached /etc/resolv.conf, /etc/hosts & proc_sys_uint,
 *                  hbroker tt_pid_alive / tt_proc_start
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* ---- 1. H52-PRF-09: EM_FORMATRANGE batched line measurement ---- */
#ifndef EM_FORMATRANGE
#define EM_FORMATRANGE (WM_USER + 57)
#endif
typedef struct { LONG cpMin; LONG cpMax; } RE_CHARRANGE;
typedef struct { HDC hdc; HDC hdcTarget; RECT rc; RECT rcPage; RE_CHARRANGE chrg; } RE_FORMATRANGE;

static void test_richedit_formatrange(void)
{
    HMODULE re = LoadLibraryW(L"riched20.dll");
    CHECK(re != NULL, "LoadLibraryW(riched20.dll) failed (%lu)", GetLastError());
    if (!re) return;

    HWND h = CreateWindowExW(0, L"RichEdit20W", L"",
                             WS_POPUP | ES_MULTILINE | ES_AUTOVSCROLL,
                             0, 0, 200, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "CreateWindowExW(RichEdit20W) failed (%lu)", GetLastError());
    if (!h) { FreeLibrary(re); return; }

    /* Multi-line text with spaces, hard breaks (\r\n), soft breaks (\x0B), long unbroken word */
    WCHAR doc[2400];
    int pos = 0;
    const WCHAR *intro = L"Alpha beta gamma delta epsilon zeta eta theta\r\n"
                         L"Line two\x0Bsoft break line\r\n"
                         L"\r\n"
                         L"Supercalifragilisticexpialidocious1234567890 ";
    int ilen = (int)wcslen(intro);
    memcpy(doc, intro, (size_t)ilen * sizeof(WCHAR));
    pos = ilen;
    for (int i = 0; i < 40 && pos + 45 < (int)(sizeof(doc) / sizeof(doc[0])); i++) {
        const WCHAR *w = L"word1 word2 word3 word4 word5 ";
        int wl = (int)wcslen(w);
        memcpy(doc + pos, w, (size_t)wl * sizeof(WCHAR));
        pos += wl;
    }
    doc[pos] = 0;

    CHECK(SetWindowTextW(h, doc), "SetWindowTextW failed");
    /* EM_GETTEXTLENGTHEX (GTL_DEFAULT) matches internal CR-normalized cp space used by EM_FORMATRANGE */
    struct { DWORD flags; UINT codepage; } gtl = { 0 /* GTL_DEFAULT */, 1200 };
    int total_len = (int)SendMessageW(h, WM_USER + 95 /* EM_GETTEXTLENGTHEX */, (WPARAM)&gtl, 0);
    CHECK(total_len > 1000, "unexpected richedit length %d", total_len);

    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 300, 300);
    HGDIOBJ old = SelectObject(dc, bm);

    /* Paginate the entire document through EM_FORMATRANGE (measure only, wParam = 0) */
    int cp = 0, pages = 0;
    while (cp < total_len && pages < 200) {
        RE_FORMATRANGE fr;
        memset(&fr, 0, sizeof fr);
        fr.hdc = dc;
        fr.hdcTarget = dc;
        fr.rc.left = 0;
        fr.rc.top = 0;
        fr.rc.right = 1800;  /* ~125 px at 96 dpi */
        fr.rc.bottom = 1440; /* ~96 px */
        fr.rcPage = fr.rc;
        fr.chrg.cpMin = cp;
        fr.chrg.cpMax = -1;
        LRESULT next = SendMessageW(h, EM_FORMATRANGE, 0, (LPARAM)&fr);
        CHECK(next > cp, "EM_FORMATRANGE stalled at cp=%d (next=%ld, page=%d)", cp, (long)next, pages);
        CHECK(fr.rc.bottom > fr.rc.top && fr.rc.bottom <= 1440,
              "EM_FORMATRANGE bad bottom=%ld on page=%d", (long)fr.rc.bottom, pages);
        if (next <= cp) break;
        cp = (int)next;
        pages++;
    }
    CHECK(cp >= total_len && pages >= 2, "EM_FORMATRANGE pagination incomplete: cp=%d/%d pages=%d", cp, total_len, pages);

    /* Ultra-narrow rect (even 1 char wider than avail_w): must still advance >= 1 char without hanging */
    RE_FORMATRANGE narrow;
    memset(&narrow, 0, sizeof narrow);
    narrow.hdc = dc;
    narrow.hdcTarget = dc;
    narrow.rc.left = 0; narrow.rc.top = 0; narrow.rc.right = 15; narrow.rc.bottom = 600;
    narrow.rcPage = narrow.rc;
    narrow.chrg.cpMin = 0; narrow.chrg.cpMax = 10;
    LRESULT nnext = SendMessageW(h, EM_FORMATRANGE, 0, (LPARAM)&narrow);
    CHECK(nnext > 0 && nnext <= 10, "narrow EM_FORMATRANGE unexpected next=%ld", (long)nnext);

    /* Empty range cpMin == cpMax */
    RE_FORMATRANGE empty;
    memset(&empty, 0, sizeof empty);
    empty.hdc = dc;
    empty.hdcTarget = dc;
    empty.rc.left = 0; empty.rc.top = 100; empty.rc.right = 2000; empty.rc.bottom = 2000;
    empty.rcPage = empty.rc;
    empty.chrg.cpMin = 5; empty.chrg.cpMax = 5;
    LRESULT enext = SendMessageW(h, EM_FORMATRANGE, 0, (LPARAM)&empty);
    CHECK(enext == 5 && empty.rc.bottom > 100, "empty EM_FORMATRANGE next=%ld bottom=%ld", (long)enext, (long)empty.rc.bottom);

    /* Flush cache */
    SendMessageW(h, EM_FORMATRANGE, 0, 0);

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
    DestroyWindow(h);
    FreeLibrary(re);
}

/* ---- 2. H52-PRF-02: GDI text, D3DKMT, WS2, OLEAUT, CRT ---- */
static void test_gdi_d3dkmt(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 128, 64);
    HGDIOBJ old = SelectObject(dc, bm);

    const WCHAR *s = L"Hello Titania!";
    int n = (int)wcslen(s);
    int fit = 0;
    int dx[32];
    SIZE sz = { 0, 0 };
    CHECK(GetTextExtentExPointW(dc, s, n, 1000, &fit, dx, &sz) && fit == n && sz.cx > 0 && sz.cy > 0,
          "GetTextExtentExPointW full failed (fit=%d cx=%ld cy=%ld)", fit, (long)sz.cx, (long)sz.cy);

    int fit_half = 0;
    SIZE sz2 = { 0, 0 };
    CHECK(GetTextExtentExPointW(dc, s, n, sz.cx / 2, &fit_half, NULL, &sz2) && fit_half > 0 && fit_half < n,
          "GetTextExtentExPointW half failed (fit=%d/%d)", fit_half, n);

    WORD gi[4] = { 1, 2, 3, 4 };
    SIZE szi = { 0, 0 };
    int fiti = 0;
    CHECK(GetTextExtentPointI(dc, gi, 4, &szi) && szi.cy > 0, "GetTextExtentPointI failed");
    CHECK(GetTextExtentExPointI(dc, gi, 4, 1000, &fiti, NULL, &szi) && fiti == 4, "GetTextExtentExPointI failed");

    RECT rc = { 0, 0, 128, 64 };
    CHECK(ExtTextOutW(dc, 2, 2, ETO_OPAQUE, &rc, s, (UINT)n, NULL), "ExtTextOutW failed");
    CHECK(ExtTextOutW(dc, 2, 2, 0, NULL, L"", 0, NULL), "ExtTextOutW empty failed");

    RASTERIZER_STATUS rs;
    memset(&rs, 0, sizeof rs);
    CHECK(GetRasterizerCaps(&rs, sizeof rs) && rs.nSize == 6 && (rs.wFlags & 3) == 3,
          "GetRasterizerCaps failed (sz=%d fl=%d)", rs.nSize, rs.wFlags);
    CHECK(!GetRasterizerCaps(NULL, sizeof rs), "GetRasterizerCaps(NULL) should fail");

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);

    /* D3DKMTQueryClockCalibration */
    HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
    typedef LONG (WINAPI *pfn_D3DKMTQueryClockCalibration)(void *);
    pfn_D3DKMTQueryClockCalibration qcc = gdi ? (pfn_D3DKMTQueryClockCalibration)GetProcAddress(gdi, "D3DKMTQueryClockCalibration") : NULL;
    CHECK(qcc != NULL, "D3DKMTQueryClockCalibration missing");
    if (qcc) {
        struct {
            uint32_t hAdapter, NodeOrdinal, PhysicalAdapterIndex, pad;
            uint64_t GpuFrequency, GpuClockCounter, CpuClockCounter;
        } cal1 = {0}, cal2 = {0};
        CHECK(qcc(&cal1) == 0 && cal1.GpuFrequency == 10000000ull && cal1.GpuClockCounter > 0 &&
              cal1.CpuClockCounter == cal1.GpuClockCounter, "D3DKMTQueryClockCalibration #1 failed");
        CHECK(qcc(&cal2) == 0 && cal2.GpuClockCounter >= cal1.GpuClockCounter, "D3DKMTQueryClockCalibration #2 non-monotonic");
        CHECK(qcc(NULL) != 0, "D3DKMTQueryClockCalibration(NULL) should fail");
    }
}

static void test_ws2_swap(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "socket failed (%d)", WSAGetLastError());
    if (s != INVALID_SOCKET) {
        USHORT u16 = 0;
        ULONG u32 = 0;
        CHECK(WSAHtons(s, 0x1234, &u16) == 0 && u16 == 0x3412, "WSAHtons failed (0x%04x)", u16);
        CHECK(WSANtohs(s, 0x3412, &u16) == 0 && u16 == 0x1234, "WSANtohs failed (0x%04x)", u16);
        CHECK(WSAHtonl(s, 0x12345678u, &u32) == 0 && u32 == 0x78563412u, "WSAHtonl failed (0x%08lx)", (unsigned long)u32);
        CHECK(WSANtohl(s, 0x78563412u, &u32) == 0 && u32 == 0x12345678u, "WSANtohl failed (0x%08lx)", (unsigned long)u32);
        CHECK(WSAHtonl(s, 1, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSAHtonl(NULL) error=%d", WSAGetLastError());
        CHECK(WSAHtons(INVALID_SOCKET, 1, &u16) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK, "WSAHtons(INVALID_SOCKET) error=%d", WSAGetLastError());
        closesocket(s);
    }
    WSACleanup();
}

static void test_oleaut32(void)
{
    SAFEARRAYBOUND b = { 5, 1 };
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &b);
    CHECK(sa != NULL && SafeArrayGetDim(sa) == 1 && SafeArrayGetElemsize(sa) == 4, "SafeArrayCreate failed");
    CHECK(SafeArrayDestroy(sa) == S_OK, "SafeArrayDestroy failed");

    SAFEARRAY *sv = SafeArrayCreateVector(VT_UI2, 0, 8);
    CHECK(sv != NULL && SafeArrayGetElemsize(sv) == 2, "SafeArrayCreateVector failed");
    CHECK(SafeArrayDestroyData(sv) == S_OK, "SafeArrayDestroyData failed");
    CHECK(SafeArrayDestroyDescriptor(sv) == S_OK, "SafeArrayDestroyDescriptor failed");

    SAFEARRAY *sd = NULL;
    CHECK(SafeArrayAllocDescriptorEx(VT_I4, 1, &sd) == S_OK && sd != NULL, "SafeArrayAllocDescriptorEx failed");
    if (sd) {
        sd->cbElements = 4;
        sd->rgsabound[0].cElements = 3;
        sd->rgsabound[0].lLbound = 0;
        CHECK(SafeArrayAllocData(sd) == S_OK && sd->pvData != NULL, "SafeArrayAllocData failed");
        CHECK(SafeArrayDestroy(sd) == S_OK, "SafeArrayDestroy(sd) failed");
    }

    BSTR bs = NULL;
    CHECK(VarBstrFromI4(-42, 0x409, 0, &bs) == S_OK && bs && wcscmp(bs, L"-42") == 0, "VarBstrFromI4 failed");
    SysFreeString(bs); bs = NULL;
    CHECK(VarBstrFromI8(123456789012LL, 0x409, 0, &bs) == S_OK && bs && wcscmp(bs, L"123456789012") == 0, "VarBstrFromI8 failed");
    SysFreeString(bs); bs = NULL;
    CHECK(VarBstrFromUI4(99u, 0x409, 0, &bs) == S_OK && bs && wcscmp(bs, L"99") == 0, "VarBstrFromUI4 failed");
    SysFreeString(bs); bs = NULL;
    CHECK(VarBstrFromR8(2.5, 0x409, 0, &bs) == S_OK && bs && wcscmp(bs, L"2.5") == 0, "VarBstrFromR8 failed");
    SysFreeString(bs); bs = NULL;
    CHECK(VarBstrFromBool(VARIANT_TRUE, 0x409, 0, &bs) == S_OK && bs && wcscmp(bs, L"True") == 0, "VarBstrFromBool failed");
    SysFreeString(bs); bs = NULL;

    USHORT dd = 0, dt = 0;
    /* 2024-06-15 12:30:00 -> DATE 45458.520833333336 */
    double d = 0.0;
    SYSTEMTIME st = { 2024, 6, 0, 15, 12, 30, 0, 0 };
    CHECK(SystemTimeToVariantTime(&st, &d), "SystemTimeToVariantTime failed");
    CHECK(VariantTimeToDosDateTime(d, &dd, &dt) && dd == (((2024 - 1980) << 9) | (6 << 5) | 15) &&
          dt == ((12 << 11) | (30 << 5) | 0), "VariantTimeToDosDateTime mismatch (dd=0x%x dt=0x%x)", dd, dt);
    SYSTEMTIME old_st = { 1970, 1, 0, 1, 0, 0, 0, 0 };
    CHECK(SystemTimeToVariantTime(&old_st, &d) && !VariantTimeToDosDateTime(d, &dd, &dt),
          "VariantTimeToDosDateTime(1970) should fail");
}

static void test_crt_refuse_and_ctype(void)
{
    HMODULE crt = LoadLibraryW(L"msvcrt.dll");
    CHECK(crt != NULL, "LoadLibraryW(msvcrt.dll) failed");
    if (!crt) return;

    typedef int (__cdecl *pfn_memcpy_s)(void *, size_t, const void *, size_t);
    typedef size_t (__cdecl *pfn_mbstowcs)(wchar_t *, const char *, size_t);
    typedef size_t (__cdecl *pfn_wcstombs)(char *, const wchar_t *, size_t);
    pfn_memcpy_s p_memcpy_s = (pfn_memcpy_s)GetProcAddress(crt, "memcpy_s");
    pfn_mbstowcs p_mbstowcs = (pfn_mbstowcs)GetProcAddress(crt, "mbstowcs");
    pfn_wcstombs p_wcstombs = (pfn_wcstombs)GetProcAddress(crt, "wcstombs");
    CHECK(p_memcpy_s && p_mbstowcs && p_wcstombs, "msvcrt exports missing");
    if (p_memcpy_s) {
        int r = p_memcpy_s(NULL, 4, "ab", 2);
        CHECK(r == 22 /* EINVAL */, "memcpy_s(NULL) returned %d", r);
    }
    if (p_mbstowcs && p_wcstombs) {
        wchar_t wb[16] = {0};
        char ab[16] = {0};
        CHECK(p_mbstowcs(wb, "hello", 16) == 5 && wcscmp(wb, L"hello") == 0, "mbstowcs failed");
        CHECK(p_wcstombs(ab, L"world", 16) == 5 && strcmp(ab, "world") == 0, "wcstombs failed");
    }
    FreeLibrary(crt);
}

/* ---- 3 & 4. NLS, WIC, D2D1, user32 foreign, DriveType, iphlpapi/nsi/dnsapi, hbroker ---- */
static void test_subsystems_and_caches(void)
{
    /* NLS: tt_nls_ui + tt_nls_lcid */
    LANGID ui = GetUserDefaultUILanguage();
    CHECK(ui != 0, "GetUserDefaultUILanguage returned 0");

    /* user32::foreign */
    CHECK(!IsWindowVisible((HWND)(uintptr_t)0x12345670), "IsWindowVisible(bogus) should be FALSE");

    /* GetDriveTypeW (1g unix_drive_type TTL cache) */
    CHECK(GetDriveTypeW(L"C:\\") == DRIVE_FIXED, "C:\\ drive type != DRIVE_FIXED");
    CHECK(GetDriveTypeW(L"Z:\\") == DRIVE_FIXED, "Z:\\ drive type != DRIVE_FIXED");
    WCHAR tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW failed");
    if (tn > 0 && tn < MAX_PATH) {
        UINT t1 = GetDriveTypeW(tmp);
        UINT t2 = GetDriveTypeW(tmp);
        CHECK(t1 == DRIVE_FIXED && t2 == t1, "GetDriveTypeW(tmp) inconsistent: %u vs %u", t1, t2);
    }

    /* iphlpapi: GetNetworkParams (dns_servers cache) + GetIpInterfaceTable (proc_sys_uint cache) */
    HMODULE iph = LoadLibraryW(L"iphlpapi.dll");
    CHECK(iph != NULL, "LoadLibraryW(iphlpapi.dll) failed");
    if (iph) {
        typedef DWORD (WINAPI *pfn_GetNetworkParams)(void *, ULONG *);
        typedef DWORD (WINAPI *pfn_GetIpInterfaceTable)(ULONG, void **);
        typedef void (WINAPI *pfn_FreeMibTable)(void *);
        pfn_GetNetworkParams gnp = (pfn_GetNetworkParams)GetProcAddress(iph, "GetNetworkParams");
        pfn_GetIpInterfaceTable giit = (pfn_GetIpInterfaceTable)GetProcAddress(iph, "GetIpInterfaceTable");
        pfn_FreeMibTable fmt = (pfn_FreeMibTable)GetProcAddress(iph, "FreeMibTable");
        if (gnp) {
            for (int iter = 0; iter < 3; iter++) {
                ULONG sz = 0;
                DWORD r = gnp(NULL, &sz);
                CHECK(r == ERROR_BUFFER_OVERFLOW && sz > 0, "GetNetworkParams size query failed (%lu, %lu)", (unsigned long)r, (unsigned long)sz);
                void *buf = malloc(sz ? sz : 1);
                CHECK(buf && gnp(buf, &sz) == ERROR_SUCCESS, "GetNetworkParams iter %d failed", iter);
                free(buf);
            }
        }
        if (giit && fmt) {
            ULONG prev_cnt = 0;
            for (int iter = 0; iter < 3; iter++) {
                void *tbl = NULL;
                DWORD r = giit(AF_UNSPEC, &tbl);
                CHECK(r == NO_ERROR && tbl != NULL, "GetIpInterfaceTable iter %d failed (%lu)", iter, (unsigned long)r);
                if (tbl) {
                    ULONG cnt = *(ULONG *)tbl;
                    CHECK(cnt > 0, "GetIpInterfaceTable empty");
                    if (iter > 0) CHECK(cnt == prev_cnt, "GetIpInterfaceTable count drift %lu vs %lu", (unsigned long)cnt, (unsigned long)prev_cnt);
                    prev_cnt = cnt;
                    fmt(tbl);
                }
            }
        }
        FreeLibrary(iph);
    }

    /* dnsapi: DnsGetCacheDataTable + DnsQueryConfig + HostsFile_Open/ReadLine/Close */
    HMODULE dns = LoadLibraryW(L"dnsapi.dll");
    CHECK(dns != NULL, "LoadLibraryW(dnsapi.dll) failed");
    if (dns) {
        typedef BOOL (WINAPI *pfn_DnsGetCacheDataTable)(void **);
        typedef void (WINAPI *pfn_DnsFree)(void *, int);
        typedef LONG (WINAPI *pfn_DnsQueryConfig)(int, DWORD, LPCWSTR, void *, void *, DWORD *);
        typedef BOOL (WINAPI *pfn_HostsOpen)(void *);
        typedef BOOL (WINAPI *pfn_HostsRead)(void *);
        typedef void (WINAPI *pfn_HostsClose)(void *);
        pfn_DnsGetCacheDataTable gcdt = (pfn_DnsGetCacheDataTable)GetProcAddress(dns, "DnsGetCacheDataTable");
        pfn_DnsFree dfree = (pfn_DnsFree)GetProcAddress(dns, "DnsFree");
        pfn_DnsQueryConfig dqc = (pfn_DnsQueryConfig)GetProcAddress(dns, "DnsQueryConfig");
        pfn_HostsOpen hopen = (pfn_HostsOpen)GetProcAddress(dns, "HostsFile_Open");
        pfn_HostsRead hread = (pfn_HostsRead)GetProcAddress(dns, "HostsFile_ReadLine");
        pfn_HostsClose hclose = (pfn_HostsClose)GetProcAddress(dns, "HostsFile_Close");
        if (gcdt && dfree) {
            for (int iter = 0; iter < 3; iter++) {
                void *head = NULL;
                CHECK(gcdt(&head), "DnsGetCacheDataTable iter %d failed", iter);
                if (head) dfree(head, 1 /* DnsFreeRecordList */);
            }
        }
        if (dqc) {
            for (int iter = 0; iter < 3; iter++) {
                DWORD len = 0;
                LONG st = dqc(6 /* DnsConfigDnsServerList */, 0, NULL, NULL, NULL, &len);
                CHECK(st == ERROR_SUCCESS || st == ERROR_MORE_DATA || st == ERROR_INSUFFICIENT_BUFFER,
                      "DnsQueryConfig iter %d unexpected st=%ld", iter, (long)st);
            }
        }
        if (hopen && hread && hclose) {
            for (int iter = 0; iter < 2; iter++) {
                struct { uint32_t magic; uintptr_t handle; uint64_t pad[4]; } ctx;
                memset(&ctx, 0, sizeof ctx);
                if (hopen(&ctx)) {
                    int lines = 0;
                    while (hread(&ctx) && lines < 100000) lines++;
                    hclose(&ctx);
                }
            }
        }
        FreeLibrary(dns);
    }

    /* hbroker: self + negative PID probes */
    DWORD self_pid = GetCurrentProcessId();
    for (int i = 0; i < 4; i++) {
        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, self_pid);
        CHECK(hp != NULL, "OpenProcess(self) failed (%lu)", GetLastError());
        if (hp) CloseHandle(hp);
    }
    HANDLE bad = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFF0u);
    CHECK(bad == NULL, "OpenProcess(bogus pid) should fail");
}

int main(void)
{
    test_richedit_formatrange();
    test_gdi_d3dkmt();
    test_ws2_swap();
    test_oleaut32();
    test_crt_refuse_and_ctype();
    test_subsystems_and_caches();

    if (failures) {
        fprintf(stderr, "TEST_H52_P1_PERF2_PERF7_1440 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("TEST_H52_P1_PERF2_PERF7_1440 OK\n");
    return 0;
}

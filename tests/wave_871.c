/*
 * Wave 871: Win11 26100 errcode_oracle parity (DPI AdjustWindowRectExForDpi,
 * iphlpapi GLE, WMI GLE, bad SD revision STATUS_UNKNOWN_REVISION) & wsock32 #1001.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

#define SENTINEL 0x13572468u

/* 1. AdjustWindowRectExForDpi always uses padded border (4px at 96 DPI) even when subsystem < 6 */
static void test_dpi_adjust(void)
{
    HMODULE u32 = LoadLibraryA("user32.dll");
    BOOL (WINAPI *pAdj)(LPRECT, DWORD, BOOL, DWORD, UINT) =
        (void *)GetProcAddress(u32, "AdjustWindowRectExForDpi");
    CHECK(pAdj != NULL, "AdjustWindowRectExForDpi export");
    if (!pAdj) return;

    static const struct { DWORD st, ex; UINT dpi; LONG w, h; const char *tag; } cases[] = {
        { WS_OVERLAPPEDWINDOW, 0,  96, 216, 139, "ovl_96" },
        { WS_OVERLAPPEDWINDOW, 0, 120, 218, 147, "ovl_120" },
        { WS_OVERLAPPEDWINDOW, 0, 144, 222, 156, "ovl_144" },
        { WS_OVERLAPPEDWINDOW, 0, 192, 226, 171, "ovl_192" },
        { WS_CAPTION | WS_SYSMENU, 0,  96, 216, 139, "cap_96" },
        { WS_CAPTION | WS_SYSMENU, 0, 144, 222, 156, "cap_144" },
        { WS_CAPTION | WS_SYSMENU, 0, 192, 226, 171, "cap_192" },
        { WS_THICKFRAME, 0,  96, 214, 114, "thick_96" },
        { WS_THICKFRAME, 0, 120, 216, 116, "thick_120" },
        { WS_THICKFRAME, 0, 144, 220, 120, "thick_144" },
        { WS_THICKFRAME, 0, 192, 224, 124, "thick_192" },
        { WS_OVERLAPPEDWINDOW, WS_EX_TOOLWINDOW,  96, 216, 139, "tool_96" },
        { WS_OVERLAPPEDWINDOW, WS_EX_TOOLWINDOW, 192, 226, 171, "tool_192" },
        { WS_POPUP | WS_BORDER, 0, 192, 202, 102, "popb_192" },
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        RECT r = { 0, 0, 200, 100 };
        SetLastError(SENTINEL);
        BOOL ok = pAdj(&r, cases[i].st, FALSE, cases[i].ex, cases[i].dpi);
        CHECK(ok && (r.right - r.left) == cases[i].w && (r.bottom - r.top) == cases[i].h &&
              GetLastError() == SENTINEL,
              "%s got w=%ld h=%ld gle=%#lx", cases[i].tag,
              (long)(r.right - r.left), (long)(r.bottom - r.top), GetLastError());
    }
    RECT r0 = { 0, 0, 200, 100 };
    SetLastError(SENTINEL);
    CHECK(!pAdj(&r0, WS_OVERLAPPEDWINDOW, FALSE, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "dpi=0 gle=%lu", GetLastError());
    SetLastError(SENTINEL);
    CHECK(!pAdj(NULL, WS_OVERLAPPEDWINDOW, FALSE, 0, 96) && GetLastError() == ERROR_INVALID_PARAMETER,
          "null rect safe failure");
}

/* 2. iphlpapi GLE parity on route, stats, forward table, and notify APIs */
static void WINAPI dummy_if_cb(void *ctx, void *row, DWORD type)
{
    (void)row; (void)type;
    if (ctx) (*(int *)ctx)++;
}

static void test_iphlpapi_gle(void)
{
    HMODULE m = LoadLibraryA("iphlpapi.dll");
    CHECK(m != NULL, "load iphlpapi");
    if (!m) return;

    DWORD (WINAPI *pBestIfEx)(void *, DWORD *) = (void *)GetProcAddress(m, "GetBestInterfaceEx");
    DWORD (WINAPI *pBestRt2)(void *, DWORD, void *, void *, ULONG, void *, void *) =
        (void *)GetProcAddress(m, "GetBestRoute2");
    DWORD (WINAPI *pFwdTbl2)(USHORT, void **) = (void *)GetProcAddress(m, "GetIpForwardTable2");
    void  (WINAPI *pFreeMib)(void *) = (void *)GetProcAddress(m, "FreeMibTable");
    ULONG (WINAPI *pTcpStEx)(void *, ULONG) = (void *)GetProcAddress(m, "GetTcpStatisticsEx");
    ULONG (WINAPI *pUdpStEx)(void *, ULONG) = (void *)GetProcAddress(m, "GetUdpStatisticsEx");
    DWORD (WINAPI *pNotifyIf)(USHORT, void *, void *, BOOLEAN, HANDLE *) =
        (void *)GetProcAddress(m, "NotifyIpInterfaceChange");
    DWORD (WINAPI *pCancelN2)(HANDLE) = (void *)GetProcAddress(m, "CancelMibChangeNotify2");

    if (pBestIfEx) {
        struct { USHORT fam, port; DWORD addr; char zero[8]; } sa4;
        memset(&sa4, 0, sizeof sa4);
        sa4.fam = 2; sa4.addr = 0x0100007Fu; /* 127.0.0.1 */
        DWORD idx = 0;
        SetLastError(SENTINEL);
        DWORD r = pBestIfEx(&sa4, &idx);
        CHECK(r == 0 && idx > 0 && GetLastError() == 0, "GetBestInterfaceEx(v4) r=%lu gle=%#lx", r, GetLastError());
        SetLastError(SENTINEL);
        r = pBestIfEx(NULL, &idx);
        CHECK(r == ERROR_INVALID_PARAMETER && GetLastError() == SENTINEL,
              "GetBestInterfaceEx(NULL) r=%lu gle=%#lx", r, GetLastError());
    }
    if (pBestRt2) {
        BYTE dst[28], src[28], row[128];
        memset(dst, 0, sizeof dst); memset(src, 0, sizeof src); memset(row, 0, sizeof row);
        *(USHORT *)dst = 2; *(DWORD *)(dst + 4) = 0x0100007Fu;
        SetLastError(SENTINEL);
        DWORD r = pBestRt2(NULL, 0, NULL, dst, 0, row, src);
        CHECK(r == 0 && GetLastError() == 0, "GetBestRoute2(v4) r=%lu gle=%#lx", r, GetLastError());
    }
    if (pFwdTbl2 && pFreeMib) {
        void *ft = NULL;
        SetLastError(SENTINEL);
        DWORD r = pFwdTbl2(2, &ft);
        CHECK(r == 0 && ft != NULL && GetLastError() == 0, "GetIpForwardTable2(v4) r=%lu gle=%#lx", r, GetLastError());
        if (ft) pFreeMib(ft);
    }
    if (pTcpStEx && pUdpStEx) {
        DWORD buf[32];
        memset(buf, 0, sizeof buf);
        SetLastError(SENTINEL);
        ULONG r = pTcpStEx(buf, 2);
        CHECK(r == 0 && GetLastError() == 0, "GetTcpStatisticsEx(v4) r=%lu gle=%#lx", r, GetLastError());
        SetLastError(SENTINEL);
        r = pTcpStEx(buf, 999);
        CHECK(r == ERROR_NOT_SUPPORTED && GetLastError() == SENTINEL,
              "GetTcpStatisticsEx(bad_af) r=%lu gle=%#lx", r, GetLastError());
        SetLastError(SENTINEL);
        r = pUdpStEx(buf, 2);
        CHECK(r == 0 && GetLastError() == 0, "GetUdpStatisticsEx(v4) r=%lu gle=%#lx", r, GetLastError());
    }
    if (pNotifyIf && pCancelN2) {
        int cb_cnt = 0;
        HANDLE hn = NULL;
        SetLastError(SENTINEL);
        DWORD r1 = pNotifyIf(0, (void *)dummy_if_cb, &cb_cnt, TRUE, &hn);
        CHECK(r1 == 0 && hn != NULL && cb_cnt > 0 && GetLastError() == 0,
              "NotifyIpInterfaceChange r=%lu gle=%#lx", r1, GetLastError());
        SetLastError(SENTINEL);
        DWORD r2 = pCancelN2(hn);
        CHECK(r2 == 0 && GetLastError() == 0, "CancelMibChangeNotify2 r=%lu gle=%#lx", r2, GetLastError());
        SetLastError(SENTINEL);
        DWORD r3 = pCancelN2(NULL);
        CHECK(r3 == ERROR_INVALID_HANDLE && GetLastError() == SENTINEL,
              "CancelMibChangeNotify2(NULL) r=%lu gle=%#lx", r3, GetLastError());
    }
}

/* 3. WMI ConnectServer / ExecQuery / GetObject / ClassObject::Get GLE parity */
static const GUID CLSID_WbemLocator_ = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
static const GUID IID_IWbemLocator_  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };

#define VT(p) (*(void ***)(p))
#define REL(p) do { if (p) { ((ULONG (WINAPI *)(void *))VT(p)[2])(p); (p) = NULL; } } while (0)

static void test_wmi_gle(void)
{
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *loc = NULL, *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_, &loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance WbemLocator hr=%#lx", hr);
    if (!loc) { if (SUCCEEDED(co)) CoUninitialize(); return; }

    typedef HRESULT (WINAPI *fn_Connect)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **);
    typedef HRESULT (WINAPI *fn_GetObj)(void *, BSTR, LONG, void *, void **, void **);
    typedef HRESULT (WINAPI *fn_ExecQ)(void *, BSTR, BSTR, LONG, void *, void **);
    typedef HRESULT (WINAPI *fn_Next)(void *, LONG, ULONG, void **, ULONG *);
    typedef HRESULT (WINAPI *fn_ObjGet)(void *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *);

    BSTR ns_bad = SysAllocString(L"ROOT\\__NoSuchW871__");
    void *s_bad = NULL;
    SetLastError(SENTINEL);
    hr = ((fn_Connect)VT(loc)[3])(loc, ns_bad, NULL, NULL, NULL, 0, NULL, NULL, &s_bad);
    CHECK(hr == (HRESULT)0x8004100Eu && GetLastError() == 0, "ConnectServer(bad) hr=%#lx gle=%#lx", hr, GetLastError());
    SysFreeString(ns_bad); REL(s_bad);

    BSTR ns_ok = SysAllocString(L"ROOT\\CIMV2");
    SetLastError(SENTINEL);
    hr = ((fn_Connect)VT(loc)[3])(loc, ns_ok, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    CHECK(SUCCEEDED(hr) && svc != NULL && GetLastError() == 0, "ConnectServer(cimv2) hr=%#lx gle=%#lx", hr, GetLastError());
    SysFreeString(ns_ok);

    if (svc) {
        BSTR bWql = SysAllocString(L"WQL"), bBad = SysAllocString(L"NOT_WQL");
        BSTR bQ = SysAllocString(L"SELECT DeviceID FROM Win32_LogicalDisk WHERE DeviceID = 'C:'");
        void *en = NULL, *ob = NULL; ULONG got = 0;

        SetLastError(SENTINEL);
        hr = ((fn_ExecQ)VT(svc)[20])(svc, bBad, bQ, 0, NULL, &en);
        CHECK(hr == (HRESULT)0x80041018u && GetLastError() == 0, "ExecQuery(bad_lang) hr=%#lx gle=%#lx", hr, GetLastError());
        REL(en);

        SetLastError(SENTINEL);
        hr = ((fn_ExecQ)VT(svc)[20])(svc, bWql, bQ, 0, NULL, &en);
        CHECK(SUCCEEDED(hr) && en != NULL && GetLastError() == 0, "ExecQuery(disk) hr=%#lx gle=%#lx", hr, GetLastError());
        if (en) {
            hr = ((fn_Next)VT(en)[4])(en, 2000, 1, &ob, &got);
            CHECK(SUCCEEDED(hr) && got == 1 && ob != NULL, "EnumNext disk hr=%#lx got=%lu", hr, got);
            if (ob) {
                VARIANT v; VariantInit(&v);
                SetLastError(SENTINEL);
                hr = ((fn_ObjGet)VT(ob)[4])(ob, L"DeviceID", 0, &v, NULL, NULL);
                CHECK(hr == S_OK && GetLastError() == 0, "ObjGet(DeviceID) hr=%#lx gle=%#lx", hr, GetLastError());
                VariantClear(&v);

                SetLastError(SENTINEL);
                hr = ((fn_ObjGet)VT(ob)[4])(ob, L"__NoSuchProp871__", 0, &v, NULL, NULL);
                CHECK(hr == (HRESULT)0x80041002u && GetLastError() == SENTINEL,
                      "ObjGet(missing) hr=%#lx gle=%#lx", hr, GetLastError());
                REL(ob);
            }
            REL(en);
        }

        BSTR bUnk = SysAllocString(L"Win32___NoSuchClass871__");
        SetLastError(SENTINEL);
        hr = ((fn_GetObj)VT(svc)[6])(svc, bUnk, 0, NULL, &ob, NULL);
        CHECK(hr == (HRESULT)0x80041002u && GetLastError() == 0, "GetObject(unknown) hr=%#lx gle=%#lx", hr, GetLastError());
        REL(ob);
        SysFreeString(bUnk); SysFreeString(bQ); SysFreeString(bBad); SysFreeString(bWql);
        REL(svc);
    }
    REL(loc);
    if (SUCCEEDED(co)) CoUninitialize();
}

/* 4. Bad SD Revision=7 returns ERROR_UNKNOWN_REVISION (1305) / STATUS_UNKNOWN_REVISION (0xC0000058) */
static void test_bad_sd_revision(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ULONG (WINAPI *pGetLsv)(void) = (void *)GetProcAddress(nt, "RtlGetLastNtStatus");
    typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
    typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;
    typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
    LONG (WINAPI *pNtCreateEvent)(HANDLE *, ACCESS_MASK, OA_ *, ULONG, BOOLEAN) =
        (void *)GetProcAddress(nt, "NtCreateEvent");
    LONG (WINAPI *pNtCreateKey)(HANDLE *, ACCESS_MASK, OA_ *, ULONG, USTR_ *, ULONG, ULONG *) =
        (void *)GetProcAddress(nt, "NtCreateKey");
    LONG (WINAPI *pNtCreateFile)(HANDLE *, ACCESS_MASK, OA_ *, IOSB_ *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG) =
        (void *)GetProcAddress(nt, "NtCreateFile");
    LONG (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, OA_ *, LARGE_INTEGER *, ULONG, ULONG, HANDLE) =
        (void *)GetProcAddress(nt, "NtCreateSection");

    SECURITY_DESCRIPTOR sd;
    memset(&sd, 0, sizeof sd);
    sd.Revision = 7;
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };

    SetLastError(SENTINEL);
    HANDLE h = CreateEventA(&sa, FALSE, FALSE, NULL);
    CHECK(h == NULL && GetLastError() == ERROR_UNKNOWN_REVISION &&
          (!pGetLsv || pGetLsv() == 0xC0000058u),
          "CreateEventA(rev=7) gle=%lu lsv=%#lx", GetLastError(), pGetLsv ? pGetLsv() : 0);

    SetLastError(SENTINEL);
    h = CreateMutexA(&sa, FALSE, NULL);
    CHECK(h == NULL && GetLastError() == ERROR_UNKNOWN_REVISION &&
          (!pGetLsv || pGetLsv() == 0xC0000058u),
          "CreateMutexA(rev=7) gle=%lu lsv=%#lx", GetLastError(), pGetLsv ? pGetLsv() : 0);

    SetLastError(SENTINEL);
    h = CreateWaitableTimerA(&sa, FALSE, NULL);
    CHECK(h == NULL && GetLastError() == ERROR_UNKNOWN_REVISION &&
          (!pGetLsv || pGetLsv() == 0xC0000058u),
          "CreateWaitableTimerA(rev=7) gle=%lu lsv=%#lx", GetLastError(), pGetLsv ? pGetLsv() : 0);

    if (pNtCreateEvent) {
        OA_ oa = { sizeof oa, NULL, NULL, 0, &sd, NULL };
        HANDLE he = NULL;
        LONG st = pNtCreateEvent(&he, EVENT_ALL_ACCESS, &oa, 1, FALSE);
        CHECK((ULONG)st == 0xC0000058u && he == NULL, "NtCreateEvent(rev=7) st=%#lx", (ULONG)st);
    }
    if (pNtCreateKey) {
        HKEY hk_sw = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_ALL_ACCESS, &hk_sw) == ERROR_SUCCESS) {
            WCHAR kn[] = L"TitaniaW871BadSd";
            USTR_ us = { (USHORT)(sizeof(kn) - 2), (USHORT)sizeof(kn), kn };
            OA_ oa = { sizeof oa, hk_sw, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, &sd, NULL };
            HANDLE hk = NULL; ULONG disp = 0;
            LONG st = pNtCreateKey(&hk, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp);
            CHECK((ULONG)st == 0xC0000058u && hk == NULL, "NtCreateKey(rev=7) st=%#lx", (ULONG)st);
            if (hk) CloseHandle(hk);
            RegCloseKey(hk_sw);
        }
    }
    if (pNtCreateFile) {
        WCHAR fn[] = L"\\??\\C:\\titania_w871_badsd.tmp";
        USTR_ us = { (USHORT)(sizeof(fn) - 2), (USHORT)sizeof(fn), fn };
        OA_ oa = { sizeof oa, NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, &sd, NULL };
        IOSB_ iosb; memset(&iosb, 0, sizeof iosb);
        HANDLE hf = NULL;
        LONG st = pNtCreateFile(&hf, GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL,
                                FILE_ATTRIBUTE_NORMAL, 0, 2 /* FILE_CREATE */, 0x60 /* NON_DIR|SYNC */, NULL, 0);
        CHECK((ULONG)st == 0xC0000058u && hf == NULL, "NtCreateFile(rev=7) st=%#lx", (ULONG)st);
        if (hf) CloseHandle(hf);
    }
    if (pNtCreateSection) {
        OA_ oa = { sizeof oa, NULL, NULL, 0, &sd, NULL };
        LARGE_INTEGER maxsz; maxsz.QuadPart = 4096;
        HANDLE hs = NULL;
        LONG st = pNtCreateSection(&hs, SECTION_ALL_ACCESS, &oa, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL);
        CHECK((ULONG)st == 0xC0000058u && hs == NULL, "NtCreateSection(rev=7) st=%#lx", (ULONG)st);
        if (hs) CloseHandle(hs);
    }
}

/* 5. wsock32.dll ordinal #1001 absent on Win11 26100 */
static void test_wsock32_ordinal(void)
{
    HMODULE w = LoadLibraryA("wsock32.dll");
    CHECK(w != NULL, "load wsock32");
    if (!w) return;
    CHECK(GetProcAddress(w, MAKEINTRESOURCEA(1000)) != NULL, "wsock32 #1000 present");
    CHECK(GetProcAddress(w, MAKEINTRESOURCEA(1001)) == NULL, "wsock32 #1001 absent (Win26100)");
    CHECK(GetProcAddress(w, MAKEINTRESOURCEA(1100)) != NULL, "wsock32 #1100 present");
}

int main(void)
{
    test_dpi_adjust();
    test_iphlpapi_gle();
    test_wmi_gle();
    test_bad_sd_revision();
    test_wsock32_ordinal();
    if (g_fail) {
        printf("WAVE_871 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("WAVE_871 OK (%d passed)\n", g_pass);
    return 0;
}

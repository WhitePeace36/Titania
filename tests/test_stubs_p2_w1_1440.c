/*
 * Regression tests for Sweep 142 Fresh Bugs (S142-OPEN-1,14,15,16,17,19) + P2 Stubs Wave 1 (#33-#35):
 *  1. crypt32: CryptStringToBinaryW/A BASE64/BASE64_ANY short buf -> ERROR_INVALID_DATA (13), HEX -> ERROR_MORE_DATA (234)
 *  2. ieframe: IWebBrowser2::Stop() unattached -> E_UNEXPECTED (0x8000FFFF), after Navigate -> S_OK
 *  3. ntdll: RtlFindClearBits / RtlFindSetBits (count=0, hint!=0) -> 0
 *  4. user32: ReleaseDC(NULL, bad_hdc) -> 0 + ERROR_DC_NOT_FOUND (1425), keeping NULL/freed semantics
 *  5. gdi32: SetPixel / GetPixel / SetPixelV on fresh CreateCompatibleDC(NULL) stock 1x1 mono -> CLR_INVALID
 *  6. advapi32: RegCreateKeyExW/A(hKey, NULL, ...) -> ERROR_BADKEY (1010)
 *  7. kernel32: cross-process PssDuplicateSnapshot / PssFreeSnapshot, remote WerGetFlags + access check, NUMA sysfs
 *  8. profapi: #104 GetBasicProfileFolderPath for folders 1..9, service SID, short buffer & invalid args
 *  9. ntdll: PEB NLS DBCS sub-tables (CP932 Shift-JIS) + RtlpConvertCultureNamesToLCIDs / RtlpConvertLCIDsToCultureNames
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <ole2.h>
#include <exdisp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fails++; } \
} while (0)

/* ---- 1. crypt32 CryptStringToBinaryW/A short buffers ---- */
static void test_crypt_short_buf(void)
{
    BYTE out[16];
    DWORD cb;

    /* BASE64 & BASE64_ANY: all short buffers 0..7 -> ERROR_INVALID_DATA (13), *pcb unchanged */
    for (DWORD cap = 0; cap < 8; cap++) {
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryW(L"AQIDBAUGBwg=", 0, CRYPT_STRING_BASE64, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_INVALID_DATA && cb == cap,
              "W BASE64 cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryA("AQIDBAUGBwg=", 0, CRYPT_STRING_BASE64, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_INVALID_DATA && cb == cap,
              "A BASE64 cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryW(L"AQIDBAUGBwg=", 0, CRYPT_STRING_BASE64_ANY, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_INVALID_DATA && cb == cap,
              "W BASE64_ANY cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryA("AQIDBAUGBwg=", 0, CRYPT_STRING_BASE64_ANY, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_INVALID_DATA && cb == cap,
              "A BASE64_ANY cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
    }
    cb = 8; SetLastError(0x13572468);
    CHECK(CryptStringToBinaryW(L"AQIDBAUGBwg=", 0, CRYPT_STRING_BASE64, out, &cb, NULL, NULL) &&
          cb == 8 && out[0] == 1 && out[7] == 8 && GetLastError() == 0x13572468,
          "W BASE64 exact cb=%lu gle=%lu", (unsigned long)cb, (unsigned long)GetLastError());

    /* Unpadded BASE64 ("QUJD" -> 3B, "AQIDBAUG" -> 6B): short buffers -> ERROR_MORE_DATA (234) (Win11 26100 S132-RP-01) */
    for (DWORD cap = 0; cap < 3; cap++) {
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryA("QUJD", 0, CRYPT_STRING_BASE64, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_MORE_DATA && cb == cap,
              "A unpadded BASE64 cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryW(L"QUJD", 0, CRYPT_STRING_BASE64, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_MORE_DATA && cb == cap,
              "W unpadded BASE64 cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryA("QUJD", 0, CRYPT_STRING_BASE64_ANY, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_MORE_DATA && cb == cap,
              "A unpadded BASE64_ANY cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryW(L"QUJD", 0, CRYPT_STRING_BASE64_ANY, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_MORE_DATA && cb == cap,
              "W unpadded BASE64_ANY cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
    }
    cb = 5; SetLastError(0x13572468);
    CHECK(!CryptStringToBinaryW(L"AQIDBAUG", 0, CRYPT_STRING_BASE64, out, &cb, NULL, NULL) &&
          GetLastError() == ERROR_MORE_DATA && cb == 5,
          "W unpadded 6B BASE64 cap=5 gle=%lu cb=%lu", (unsigned long)GetLastError(), (unsigned long)cb);

    /* HEX, HEX_ANY, HEXRAW: all short buffers 0..4 -> ERROR_MORE_DATA (234), *pcb unchanged */
    for (DWORD cap = 0; cap < 5; cap++) {
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryW(L"48 65 6c 6c 6f", 0, CRYPT_STRING_HEX, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_MORE_DATA && cb == cap,
              "W HEX cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryW(L"48 65 6c 6c 6f", 0, CRYPT_STRING_HEX_ANY, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_MORE_DATA && cb == cap,
              "W HEX_ANY cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
        cb = cap; SetLastError(0x13572468);
        CHECK(!CryptStringToBinaryW(L"48656c6c6f", 0, CRYPT_STRING_HEXRAW, out, &cb, NULL, NULL) &&
              GetLastError() == ERROR_MORE_DATA && cb == cap,
              "W HEXRAW cap=%lu gle=%lu cb=%lu", (unsigned long)cap, (unsigned long)GetLastError(), (unsigned long)cb);
    }
    cb = 5;
    CHECK(CryptStringToBinaryW(L"48656c6c6f", 0, CRYPT_STRING_HEXRAW, out, &cb, NULL, NULL) &&
          cb == 5 && memcmp(out, "Hello", 5) == 0, "W HEXRAW exact");
}

/* ---- 2. ieframe IWebBrowser2::Stop() unattached -> E_UNEXPECTED ---- */
static void test_ieframe_stop(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    IWebBrowser2 *wb = NULL;
    hr = CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb);
    CHECK(hr == S_OK && wb != NULL, "CoCreateInstance CLSID_WebBrowser hr=0x%08lx", (unsigned long)hr);
    if (wb) {
        hr = wb->lpVtbl->Stop(wb);
        CHECK(hr == E_UNEXPECTED, "unattached IWebBrowser2::Stop hr=0x%08lx want E_UNEXPECTED", (unsigned long)hr);

        VARIANT ve; VariantInit(&ve);
        BSTR url = SysAllocString(L"about:blank");
        hr = wb->lpVtbl->Navigate(wb, url, &ve, &ve, &ve, &ve);
        SysFreeString(url);
        CHECK(SUCCEEDED(hr), "Navigate hr=0x%08lx", (unsigned long)hr);
        hr = wb->lpVtbl->Stop(wb);
        CHECK(hr == S_OK, "attached/navigated IWebBrowser2::Stop hr=0x%08lx want S_OK", (unsigned long)hr);
        wb->lpVtbl->Release(wb);
    }
    CoUninitialize();
}

/* ---- 3. ntdll RtlFindClearBits / RtlFindSetBits (count=0, hint!=0) -> 0 ---- */
typedef struct { ULONG SizeOfBitMap; ULONG *Buffer; } RTL_BITMAP_;
typedef void (WINAPI *pfn_RtlInitBM)(RTL_BITMAP_ *, ULONG *, ULONG);
typedef ULONG (WINAPI *pfn_RtlFindBM)(const RTL_BITMAP_ *, ULONG, ULONG);
typedef ULONG (WINAPI *pfn_RtlFindMutBM)(RTL_BITMAP_ *, ULONG, ULONG);

static void test_rtl_bitmap_zero(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlInitBM pInit = (pfn_RtlInitBM)GetProcAddress(nt, "RtlInitializeBitMap");
    pfn_RtlFindBM pClr = (pfn_RtlFindBM)GetProcAddress(nt, "RtlFindClearBits");
    pfn_RtlFindBM pSet = (pfn_RtlFindBM)GetProcAddress(nt, "RtlFindSetBits");
    pfn_RtlFindMutBM pClrSet = (pfn_RtlFindMutBM)GetProcAddress(nt, "RtlFindClearBitsAndSet");
    pfn_RtlFindMutBM pSetClr = (pfn_RtlFindMutBM)GetProcAddress(nt, "RtlFindSetBitsAndClear");
    CHECK(pInit && pClr && pSet && pClrSet && pSetClr, "bitmap exports present");
    if (!pInit || !pClr || !pSet || !pClrSet || !pSetClr) return;

    ULONG buf[2] = { 0xAAAAAAAAu, 0x55555555u };
    RTL_BITMAP_ bm;
    pInit(&bm, buf, 64);
    CHECK(pClr(&bm, 0, 5) == 0, "RtlFindClearBits(0, 5) = %lu", (unsigned long)pClr(&bm, 0, 5));
    CHECK(pSet(&bm, 0, 17) == 0, "RtlFindSetBits(0, 17) = %lu", (unsigned long)pSet(&bm, 0, 17));
    CHECK(pClrSet(&bm, 0, 9) == 0 && buf[0] == 0xAAAAAAAAu, "RtlFindClearBitsAndSet(0, 9)");
    CHECK(pSetClr(&bm, 0, 9) == 0 && buf[0] == 0xAAAAAAAAu, "RtlFindSetBitsAndClear(0, 9)");
    CHECK(pClr(&bm, 65, 0) == 0xFFFFFFFFu, "RtlFindClearBits(65, 0) = ~0");
}

/* ---- 4. user32 ReleaseDC(NULL, bad_hdc) -> 0 + ERROR_DC_NOT_FOUND (1425) ---- */
static void test_release_dc_invalid(void)
{
    HDC dc0 = GetDC(NULL);
    CHECK(dc0 != NULL, "GetDC(NULL)");
    SetLastError(0x13572468);
    CHECK(ReleaseDC(NULL, dc0) == 1 && GetLastError() == 0x13572468, "ReleaseDC(NULL, dc0)");

    /* Released DC with bogus HWND keeps LastError (Win11 S142-WO-26 rdb=0/kept) */
    SetLastError(0x13572468);
    CHECK(ReleaseDC((HWND)(uintptr_t)0x1234, dc0) == 0 && GetLastError() == 0x13572468,
          "ReleaseDC(bad_hwnd, released_dc) gle=%lu", (unsigned long)GetLastError());

    /* NULL DC keeps LastError (Win11 S142-WO-26 rdn=0/kept) */
    SetLastError(0x13572468);
    CHECK(ReleaseDC(NULL, NULL) == 0 && GetLastError() == 0x13572468,
          "ReleaseDC(NULL, NULL) gle=%lu", (unsigned long)GetLastError());

    /* NULL HWND + invalid non-NULL HDC -> 0 + ERROR_DC_NOT_FOUND (1425) */
    SetLastError(0x13572468);
    CHECK(ReleaseDC(NULL, (HDC)(uintptr_t)0x1234) == 0 && GetLastError() == 1425 /* ERROR_DC_NOT_FOUND */,
          "ReleaseDC(NULL, 0x1234) gle=%lu want 1425", (unsigned long)GetLastError());
}

/* ---- 5. gdi32 SetPixel/GetPixel on fresh CreateCompatibleDC(NULL) stock 1x1 mono ---- */
static void test_gdi_stock_mono_pixel(void)
{
    HDC mdc = CreateCompatibleDC(NULL);
    CHECK(mdc != NULL, "CreateCompatibleDC(NULL)");
    if (!mdc) return;

    COLORREF s0 = SetPixel(mdc, 0, 0, RGB(255, 255, 255));
    COLORREF g0 = GetPixel(mdc, 0, 0);
    COLORREF ob = SetPixel(mdc, 1, 0, RGB(255, 255, 255));
    BOOL pv = SetPixelV(mdc, 0, 0, RGB(255, 255, 255));
    CHECK(s0 == CLR_INVALID, "stock 1x1 SetPixel(0,0)=0x%08lx want CLR_INVALID", (unsigned long)s0);
    CHECK(g0 == CLR_INVALID, "stock 1x1 GetPixel(0,0)=0x%08lx want CLR_INVALID", (unsigned long)g0);
    CHECK(ob == CLR_INVALID, "stock 1x1 SetPixel(1,0)=0x%08lx want CLR_INVALID", (unsigned long)ob);
    CHECK(!pv, "stock 1x1 SetPixelV(0,0)=%d want 0", pv);

    /* Real 1x1 monochrome bitmap selected into DC MUST still work */
    HBITMAP hmono = CreateBitmap(1, 1, 1, 1, NULL);
    HGDIOBJ old = SelectObject(mdc, hmono);
    CHECK(SetPixel(mdc, 0, 0, RGB(255, 255, 255)) == RGB(255, 255, 255), "real 1x1 mono SetPixel(0,0)");
    CHECK(GetPixel(mdc, 0, 0) == RGB(255, 255, 255), "real 1x1 mono GetPixel(0,0)");
    CHECK(SetPixel(mdc, 1, 0, RGB(255, 255, 255)) == CLR_INVALID, "real 1x1 mono OOB");
    SelectObject(mdc, old);
    DeleteObject(hmono);

    /* After restoring stock 1x1 bitmap, SetPixel/GetPixel return CLR_INVALID again */
    CHECK(SetPixel(mdc, 0, 0, RGB(255, 255, 255)) == CLR_INVALID, "restored stock 1x1 SetPixel");
    CHECK(GetPixel(mdc, 0, 0) == CLR_INVALID, "restored stock 1x1 GetPixel");

    /* Real 8x8 DIB section works */
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 8;
    bmi.bmiHeader.biHeight = -8;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP hdib = CreateDIBSection(mdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    old = SelectObject(mdc, hdib);
    CHECK(SetPixel(mdc, 2, 3, 0x00563412) == 0x00563412, "DIB SetPixel");
    CHECK(GetPixel(mdc, 2, 3) == 0x00563412, "DIB GetPixel");
    CHECK(SetPixel(mdc, -1, 0, 0x00010203) == CLR_INVALID, "DIB OOB -1");
    CHECK(GetPixel(mdc, 8, 8) == CLR_INVALID, "DIB OOB 8,8");
    SelectObject(mdc, old);
    DeleteObject(hdib);
    DeleteDC(mdc);
}

/* ---- 6. advapi32 RegCreateKeyExW/A(hKey, NULL, ...) -> ERROR_BADKEY (1010) ---- */
static void test_reg_create_null(void)
{
    HKEY hout = (HKEY)(uintptr_t)0xdead;
    LONG rW = RegCreateKeyExW(HKEY_CURRENT_USER, NULL, 0, NULL, 0, KEY_READ, NULL, &hout, NULL);
    LONG rA = RegCreateKeyExA(HKEY_CURRENT_USER, NULL, 0, NULL, 0, KEY_READ, NULL, &hout, NULL);
    CHECK(rW == ERROR_BADKEY, "RegCreateKeyExW(NULL sub) = %ld want 1010", rW);
    CHECK(rA == ERROR_BADKEY, "RegCreateKeyExA(NULL sub) = %ld want 1010", rA);

    hout = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"", 0, NULL, 0, KEY_READ, NULL, &hout, NULL) == ERROR_SUCCESS && hout != NULL,
          "RegCreateKeyExW(L\"\")");
    if (hout) RegCloseKey(hout);
}

/* ---- 7. kernel32 cross-process PSS + remote WerGetFlags + NUMA ---- */
typedef struct {
    DWORD ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    DWORD ProcessId, ParentProcessId, Flags;
    FILETIME CreateTime, ExitTime, KernelTime, UserTime;
    DWORD PriorityClass;
    ULONG_PTR PeakVirtualSize, VirtualSize;
    DWORD PageFaultCount;
    ULONG_PTR PeakWorkingSetSize, WorkingSetSize;
    ULONG_PTR QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
    ULONG_PTR QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage;
    ULONG_PTR PagefileUsage, PeakPagefileUsage, PrivateUsage;
    DWORD ExecuteFlags;
    WCHAR ImageFileName[260];
} PSS_PROCESS_INFO_;

typedef DWORD (WINAPI *pfn_PssCap)(HANDLE, DWORD, DWORD, HANDLE *);
typedef DWORD (WINAPI *pfn_PssQry)(HANDLE, DWORD, void *, DWORD);
typedef DWORD (WINAPI *pfn_PssWalk)(HANDLE, DWORD, void *, void *, DWORD);
typedef DWORD (WINAPI *pfn_PssWalkCreate)(const void *, void **);
typedef DWORD (WINAPI *pfn_PssWalkFree)(void *);
typedef DWORD (WINAPI *pfn_PssDup)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD);
typedef DWORD (WINAPI *pfn_PssFree)(HANDLE, HANDLE);
typedef HRESULT (WINAPI *pfn_WerSet)(DWORD);
typedef HRESULT (WINAPI *pfn_WerGet)(HANDLE, DWORD *);
typedef BOOL (WINAPI *pfn_GetNumaProxEx)(ULONG, USHORT *);
typedef BOOL (WINAPI *pfn_GetNumaHandle)(HANDLE, USHORT *);

static void test_k32_pss_wer_numa(const WCHAR *self_exe)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_PssCap pCap = (pfn_PssCap)GetProcAddress(k32, "PssCaptureSnapshot");
    pfn_PssQry pQry = (pfn_PssQry)GetProcAddress(k32, "PssQuerySnapshot");
    pfn_PssDup pDup = (pfn_PssDup)GetProcAddress(k32, "PssDuplicateSnapshot");
    pfn_PssFree pFree = (pfn_PssFree)GetProcAddress(k32, "PssFreeSnapshot");
    pfn_WerGet pWerGet = (pfn_WerGet)GetProcAddress(k32, "WerGetFlags");
    pfn_GetNumaProxEx pNumaProx = (pfn_GetNumaProxEx)GetProcAddress(k32, "GetNumaProximityNodeEx");
    pfn_GetNumaHandle pNumaH = (pfn_GetNumaHandle)GetProcAddress(k32, "GetNumaNodeNumberFromHandle");
    CHECK(pCap && pQry && pDup && pFree && pWerGet && pNumaProx && pNumaH, "k32 exports present");
    if (!pCap || !pQry || !pDup || !pFree || !pWerGet || !pNumaProx || !pNumaH) return;

    /* NUMA: proximity + file + socket */
    USHORT node = 0xFFFF;
    ULONG highest = 0;
    GetNumaHighestNodeNumber(&highest);
    CHECK(pNumaProx(0, &node) && node == 0, "GetNumaProximityNodeEx(0)");
    CHECK(pNumaProx(highest, &node) && node == (USHORT)highest, "GetNumaProximityNodeEx(highest=%lu)", (unsigned long)highest);
    SetLastError(0);
    CHECK(!pNumaProx(highest + 1, &node) && GetLastError() == ERROR_INVALID_PARAMETER, "GetNumaProximityNodeEx(highest+1)");

    WCHAR tpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tpath);
    wcscat(tpath, L"tt_numa_p2_w1.tmp");
    HANDLE hf = CreateFileW(tpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    node = 0xFFFF;
    CHECK(hf != INVALID_HANDLE_VALUE && pNumaH(hf, &node) && node <= highest, "GetNumaNodeNumberFromHandle(file)=%u", node);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
        SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            CHECK(bind(sock, (struct sockaddr *)&sa, sizeof sa) == 0, "bind loopback socket");
            node = 0xFFFF;
            CHECK(pNumaH((HANDLE)sock, &node) && node <= highest, "GetNumaNodeNumberFromHandle(bound socket)=%u", node);
            closesocket(sock);
        }
        WSACleanup();
    }

    /* Spawn child process for cross-process WER & PSS tests */
    WCHAR ev_ready_name[64], ev_go_name[64], ev_done_name[64], map_name[64];
    DWORD pid = GetCurrentProcessId();
    swprintf(ev_ready_name, 64, L"Local\\tt_p2w1_rdy_%lu", (unsigned long)pid);
    swprintf(ev_go_name, 64, L"Local\\tt_p2w1_go_%lu", (unsigned long)pid);
    swprintf(ev_done_name, 64, L"Local\\tt_p2w1_dn_%lu", (unsigned long)pid);
    swprintf(map_name, 64, L"Local\\tt_p2w1_map_%lu", (unsigned long)pid);

    HANDLE ev_ready = CreateEventW(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_go = CreateEventW(NULL, TRUE, FALSE, ev_go_name);
    HANDLE ev_done = CreateEventW(NULL, TRUE, FALSE, ev_done_name);
    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, map_name);
    volatile UINT64 *shm = hmap ? (volatile UINT64 *)MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
    CHECK(ev_ready && ev_go && ev_done && shm, "ipc setup");
    if (!ev_ready || !ev_go || !ev_done || !shm) return;
    shm[0] = 0; shm[1] = 0; shm[2] = 0; shm[3] = 0;

    WCHAR cmd[MAX_PATH + 128];
    swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --child %lu", self_exe, (unsigned long)pid);
    STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn child gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(ev_ready, 4000) == WAIT_OBJECT_0, "wait child ready");

        /* Review #2 & #3: remote PssDuplicateSnapshot(CLOSE_SOURCE) and PssFreeSnapshot must reject non-PSS handles without closing them */
        HANDLE child_ev = (HANDLE)(uintptr_t)shm[2];
        CHECK(child_ev != NULL, "child published non-PSS event handle");
        if (child_ev) {
            HANDLE bogus_out = (HANDLE)(uintptr_t)0x1234;
            DWORD rdup = pDup(pi.hProcess, child_ev, GetCurrentProcess(), &bogus_out, 1 /* PSS_DUPLICATE_CLOSE_SOURCE */);
            CHECK(rdup == ERROR_INVALID_HANDLE && bogus_out == NULL, "remote PssDup(non-PSS, CLOSE_SOURCE) err=%lu", (unsigned long)rdup);
            DWORD rfree = pFree(pi.hProcess, child_ev);
            CHECK(rfree == ERROR_INVALID_HANDLE, "remote PssFree(non-PSS) err=%lu", (unsigned long)rfree);
        }

        /* Remote WerGetFlags: denied without PROCESS_VM_READ, succeeds with PROCESS_VM_READ */
        HANDLE hNoVm = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        DWORD wf = 0xdead;
        if (hNoVm) {
            HRESULT hr = pWerGet(hNoVm, &wf);
            CHECK(hr == E_ACCESSDENIED, "remote WerGetFlags(no VM_READ) hr=0x%08lx want E_ACCESSDENIED", (unsigned long)hr);
            CloseHandle(hNoVm);
        }
        HANDLE hVm = OpenProcess(PROCESS_VM_READ, FALSE, pi.dwProcessId);
        wf = 0;
        CHECK(hVm != NULL, "OpenProcess(PROCESS_VM_READ)");
        if (hVm) {
            HRESULT hr = pWerGet(hVm, &wf);
            CHECK(hr == S_OK && wf == 5, "remote WerGetFlags(VM_READ) hr=0x%08lx wf=%lu want 5", (unsigned long)hr, (unsigned long)wf);
            CloseHandle(hVm);
        }

        /* Cross-process PssDuplicateSnapshot & PssFreeSnapshot */
        HANDLE snap = NULL;
        DWORD err = pCap(GetCurrentProcess(), 0x15 /* HANDLES | THREADS | VA_SPACE */, 0, &snap);
        CHECK(err == ERROR_SUCCESS && snap != NULL, "PssCaptureSnapshot err=%lu", (unsigned long)err);
        if (snap) {
            /* Insufficient access on target -> ERROR_ACCESS_DENIED */
            HANDLE hNoDup = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
            if (hNoDup) {
                HANDLE bad = NULL;
                err = pDup(GetCurrentProcess(), snap, hNoDup, &bad, 0);
                CHECK(err == ERROR_ACCESS_DENIED && bad == NULL, "PssDup no DUP_HANDLE err=%lu", (unsigned long)err);
                CloseHandle(hNoDup);
            }

            /* Duplicate self -> child */
            HANDLE child_snap = NULL;
            err = pDup(GetCurrentProcess(), snap, pi.hProcess, &child_snap, 0);
            CHECK(err == ERROR_SUCCESS && child_snap != NULL, "PssDup self->child err=%lu h=%p", (unsigned long)err, child_snap);

            /* Duplicate child -> self (round-trip!) */
            if (child_snap) {
                HANDLE back_snap = NULL;
                err = pDup(pi.hProcess, child_snap, GetCurrentProcess(), &back_snap, 0);
                CHECK(err == ERROR_SUCCESS && back_snap != NULL, "PssDup child->self err=%lu", (unsigned long)err);
                if (back_snap) {
                    PSS_PROCESS_INFO_ qinfo; memset(&qinfo, 0, sizeof qinfo);
                    err = pQry(back_snap, 0, &qinfo, sizeof qinfo);
                    CHECK(err == ERROR_SUCCESS && qinfo.ProcessId == pid,
                          "PssQuery(back_snap) err=%lu pid=%lu want=%lu", (unsigned long)err, (unsigned long)qinfo.ProcessId, (unsigned long)pid);
                    /* Free back_snap */
                    CHECK(pFree(GetCurrentProcess(), back_snap) == ERROR_SUCCESS, "PssFree(back_snap)");
                }
                /* Hand child_snap to child so child queries & walks it, then parent frees another dup remotely */
                HANDLE child_snap2 = NULL;
                err = pDup(GetCurrentProcess(), snap, pi.hProcess, &child_snap2, 0);
                CHECK(err == ERROR_SUCCESS && child_snap2 != NULL, "PssDup2 self->child err=%lu", (unsigned long)err);
                if (child_snap2) {
                    CHECK(pFree(pi.hProcess, child_snap2) == ERROR_SUCCESS, "remote PssFreeSnapshot err");
                    CHECK(pFree(pi.hProcess, child_snap2) == ERROR_INVALID_HANDLE, "remote PssFreeSnapshot twice -> INVALID_HANDLE");
                }
                /* Hand two distinct imported snapshot handles to child (Review #4: double-import walk + free-one must not UAF) */
                HANDLE child_snap3 = NULL;
                err = pDup(GetCurrentProcess(), snap, pi.hProcess, &child_snap3, 0);
                CHECK(err == ERROR_SUCCESS && child_snap3 != NULL, "PssDup3 self->child err=%lu", (unsigned long)err);
                shm[0] = (UINT64)(uintptr_t)child_snap;
                shm[3] = (UINT64)(uintptr_t)child_snap3;
            }
            CHECK(pFree(GetCurrentProcess(), snap) == ERROR_SUCCESS, "PssFree(local snap)");
        }

        SetEvent(ev_go);
        CHECK(WaitForSingleObject(ev_done, 4000) == WAIT_OBJECT_0, "wait child done");
        CHECK(shm[1] == 1, "child PSS query/walk/free ok=%llu", (unsigned long long)shm[1]);
        WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "child exit code=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    UnmapViewOfFile((const void *)shm);
    CloseHandle(hmap);
    CloseHandle(ev_ready);
    CloseHandle(ev_go);
    CloseHandle(ev_done);
}

static int run_child_pss_wer(DWORD parent_pid)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_WerSet pWerSet = (pfn_WerSet)GetProcAddress(k32, "WerSetFlags");
    pfn_PssQry pQry = (pfn_PssQry)GetProcAddress(k32, "PssQuerySnapshot");
    pfn_PssWalk pWalk = (pfn_PssWalk)GetProcAddress(k32, "PssWalkSnapshot");
    pfn_PssWalkCreate pWCreate = (pfn_PssWalkCreate)GetProcAddress(k32, "PssWalkMarkerCreate");
    pfn_PssWalkFree pWFree = (pfn_PssWalkFree)GetProcAddress(k32, "PssWalkMarkerFree");
    pfn_PssFree pFree = (pfn_PssFree)GetProcAddress(k32, "PssFreeSnapshot");
    if (pWerSet) pWerSet(5);

    WCHAR ev_ready_name[64], ev_go_name[64], ev_done_name[64], map_name[64];
    swprintf(ev_ready_name, 64, L"Local\\tt_p2w1_rdy_%lu", (unsigned long)parent_pid);
    swprintf(ev_go_name, 64, L"Local\\tt_p2w1_go_%lu", (unsigned long)parent_pid);
    swprintf(ev_done_name, 64, L"Local\\tt_p2w1_dn_%lu", (unsigned long)parent_pid);
    swprintf(map_name, 64, L"Local\\tt_p2w1_map_%lu", (unsigned long)parent_pid);

    HANDLE ev_ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    HANDLE ev_go = OpenEventW(SYNCHRONIZE, FALSE, ev_go_name);
    HANDLE ev_done = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_done_name);
    HANDLE hmap = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, map_name);
    volatile UINT64 *shm = hmap ? (volatile UINT64 *)MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
    if (!ev_ready || !ev_go || !ev_done || !shm) return 2;

    /* Create a non-PSS event handle and expose it to parent to verify remote PSS ops don't close it */
    HANDLE local_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    shm[2] = (UINT64)(uintptr_t)local_ev;

    SetEvent(ev_ready);
    if (WaitForSingleObject(ev_go, 4000) == WAIT_OBJECT_0 && shm[0] != 0 && shm[3] != 0) {
        /* Verify local_ev survived parent's rejected PssDuplicateSnapshot(CLOSE_SOURCE) & PssFreeSnapshot */
        BOOL ev_alive = local_ev && SetEvent(local_ev) && WaitForSingleObject(local_ev, 0) == WAIT_OBJECT_0;
        HANDLE h1 = (HANDLE)(uintptr_t)shm[0];
        HANDLE h2 = (HANDLE)(uintptr_t)shm[3];
        PSS_PROCESS_INFO_ q1; memset(&q1, 0, sizeof q1);
        PSS_PROCESS_INFO_ q2; memset(&q2, 0, sizeof q2);
        DWORD err1 = pQry ? pQry(h1, 0, &q1, sizeof q1) : 1;
        /* Walk h2 to obtain an arena pointer (TypeName), free h1, then verify h2's arena pointer & query remain valid */
        void *mk = NULL;
        BOOL walk_ok = FALSE;
        if (pWCreate && pWalk && pWFree && pWCreate(NULL, &mk) == ERROR_SUCCESS && mk) {
            BYTE hent[256]; memset(hent, 0, sizeof hent);
            DWORD hsz = sizeof(void *) == 8 ? 136 : 104;
            if (pWalk(h2, 2 /* PSS_WALK_HANDLES */, mk, hent, hsz) == ERROR_SUCCESS) {
                /* TypeName pointer is right after TypeNameLength(WORD)+pad: verify non-empty readable WCHAR string before & after freeing h1 */
                const WCHAR *tname = NULL;
                memcpy(&tname, hent + (sizeof(void *) == 8 ? 64 : 56), sizeof tname);
                if (tname && tname[0] != 0) {
                    WCHAR first_ch = tname[0];
                    DWORD f1 = pFree ? pFree(GetCurrentProcess(), h1) : 1;
                    DWORD q2e = pQry ? pQry(h2, 0, &q2, sizeof q2) : 1;
                    if (f1 == ERROR_SUCCESS && q2e == ERROR_SUCCESS && q2.ProcessId == parent_pid && tname[0] == first_ch)
                        walk_ok = TRUE;
                }
            }
            pWFree(mk);
        }
        DWORD f2 = pFree ? pFree(GetCurrentProcess(), h2) : 1;
        if (ev_alive && err1 == ERROR_SUCCESS && q1.ProcessId == parent_pid && walk_ok && f2 == ERROR_SUCCESS)
            shm[1] = 1;
    }
    if (local_ev) CloseHandle(local_ev);
    SetEvent(ev_done);
    UnmapViewOfFile((const void *)shm);
    CloseHandle(hmap);
    CloseHandle(ev_ready);
    CloseHandle(ev_go);
    CloseHandle(ev_done);
    return 0;
}

/* ---- 8. profapi #104 GetBasicProfileFolderPath ---- */
typedef HRESULT (WINAPI *pfn_GetBasicProfileFolderPath)(ULONG, LPCWSTR, LPWSTR, size_t);

static void test_profapi_104(void)
{
    HMODULE prof = LoadLibraryA("profapi.dll");
    CHECK(prof != NULL, "LoadLibrary(profapi.dll)");
    if (!prof) return;
    pfn_GetBasicProfileFolderPath pGet = (pfn_GetBasicProfileFolderPath)(void *)GetProcAddress(prof, MAKEINTRESOURCEA(104));
    CHECK(pGet != NULL, "profapi #104 present");
    if (pGet) {
        WCHAR buf[MAX_PATH];
        for (ULONG id = 1; id <= 9; id++) {
            buf[0] = 0;
            HRESULT hr = pGet(id, NULL, buf, MAX_PATH);
            CHECK(hr == S_OK && buf[0] != 0 && buf[1] == L':', "profapi #104(%lu) hr=0x%08lx path='%ls'",
                  (unsigned long)id, (unsigned long)hr, buf);
        }
        /* Service SID S-1-5-18 -> systemprofile */
        buf[0] = 0;
        HRESULT hr = pGet(5, L"S-1-5-18", buf, MAX_PATH);
        CHECK(hr == S_OK && wcsstr(buf, L"systemprofile") != NULL, "profapi #104(5, S-1-5-18) hr=0x%08lx path='%ls'",
              (unsigned long)hr, buf);
        /* Review #8: trailing backslash in USERPROFILE must not produce double backslash */
        WCHAR orig_up[MAX_PATH] = { 0 };
        DWORD has_up = GetEnvironmentVariableW(L"USERPROFILE", orig_up, MAX_PATH);
        SetEnvironmentVariableW(L"USERPROFILE", L"C:\\Users\\testtrail\\");
        buf[0] = 0;
        hr = pGet(6, NULL, buf, MAX_PATH);
        SetEnvironmentVariableW(L"USERPROFILE", has_up ? orig_up : NULL);
        CHECK(hr == S_OK && wcscmp(buf, L"C:\\Users\\testtrail\\AppData\\Roaming") == 0,
              "profapi #104 trailing-slash USERPROFILE hr=0x%08lx path='%ls'", (unsigned long)hr, buf);
        /* Short buffer -> HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
        hr = pGet(1, NULL, buf, 2);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER), "profapi #104 short buf hr=0x%08lx", (unsigned long)hr);
        /* Invalid args */
        CHECK(pGet(1, NULL, NULL, MAX_PATH) == E_INVALIDARG, "profapi #104 NULL buf");
        CHECK(pGet(1, NULL, buf, 0) == E_INVALIDARG, "profapi #104 cch=0");
        CHECK(pGet(99, NULL, buf, MAX_PATH) == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), "profapi #104 bad id=99");
    }
    FreeLibrary(prof);
}

/* ---- 9. ntdll PEB NLS DBCS sub-tables + RtlpConvertCultureNamesToLCIDs / RtlpConvertLCIDsToCultureNames ---- */
typedef struct {
    USHORT CodePage, MaximumCharacterSize, DefaultChar, UniDefaultChar, TransDefaultChar, TransUniDefaultChar, DBCSCodePage;
    UCHAR LeadByte[12];
    USHORT *MultiByteTable;
    void *WideCharTable;
    USHORT *DBCSRanges;
    USHORT *DBCSOffsets;
} CPTABLEINFO_;

typedef void (WINAPI *pfn_RtlInitCP)(USHORT *, CPTABLEINFO_ *);
typedef LONG (WINAPI *pfn_RtlCustomToUni)(CPTABLEINFO_ *, WCHAR *, ULONG, ULONG *, const char *, ULONG);
typedef LONG (WINAPI *pfn_RtlUniToCustom)(CPTABLEINFO_ *, char *, ULONG, ULONG *, const WCHAR *, ULONG);
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_NLS_;
typedef LONG (WINAPI *pfn_NamesToLcids)(const US_NLS_ *, US_NLS_ *);
typedef LONG (WINAPI *pfn_LcidsToNames)(const US_NLS_ *, US_NLS_ *);

static int run_child_dbcs(USHORT want_cp, unsigned char lb, unsigned char tb, WCHAR want_wc)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlInitCP pInitCP = (pfn_RtlInitCP)GetProcAddress(nt, "RtlInitCodePageTable");
    pfn_RtlCustomToUni pToUni = (pfn_RtlCustomToUni)GetProcAddress(nt, "RtlCustomCPToUnicodeN");
    pfn_RtlUniToCustom pFromUni = (pfn_RtlUniToCustom)GetProcAddress(nt, "RtlUnicodeToCustomCPN");
    if (!pInitCP || !pToUni || !pFromUni) return 10;

    /* Read PEB->AnsiCodePageData (offset 0xA0 on x64, 0x58 on x86) */
    BYTE *peb = NULL;
#ifdef _WIN64
    __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    USHORT *acp_data = *(USHORT **)(peb + 0xA0);
#else
    __asm__("movl %%fs:0x30, %0" : "=r"(peb));
    USHORT *acp_data = *(USHORT **)(peb + 0x58);
#endif
    if (!acp_data) return 11;

    CPTABLEINFO_ info;
    memset(&info, 0, sizeof info);
    pInitCP(acp_data, &info);
    if (info.CodePage != want_cp) { printf("DBCS child: cp=%u want %u\n", info.CodePage, want_cp); return 12; }
    if (info.MaximumCharacterSize != 2) { printf("DBCS child: maxchar=%u want 2\n", info.MaximumCharacterSize); return 13; }
    if (info.DBCSCodePage != 1 || !info.DBCSOffsets) {
        printf("DBCS child: DBCSCodePage=%u DBCSOffsets=%p\n", info.DBCSCodePage, (void *)info.DBCSOffsets);
        return 14;
    }
    USHORT off = info.DBCSOffsets[lb];
    if (!off || info.DBCSOffsets[off + tb] != want_wc) {
        printf("DBCS child: off=%u wc=0x%04x want 0x%04x\n", off, off ? info.DBCSOffsets[off + tb] : 0, want_wc);
        return 15;
    }
    const char mb[2] = { (char)lb, (char)tb };
    WCHAR wout[4] = { 0 };
    ULONG wbytes = 0;
    if (pToUni(&info, wout, sizeof wout, &wbytes, mb, 2) != 0 || wbytes != 2 || wout[0] != want_wc) {
        printf("DBCS child: ToUni wbytes=%lu w0=0x%04x\n", (unsigned long)wbytes, wout[0]);
        return 16;
    }
    char mbout[4] = { 0 };
    ULONG mbbytes = 0;
    if (pFromUni(&info, mbout, sizeof mbout, &mbbytes, wout, 2) != 0 || mbbytes != 2 ||
        (unsigned char)mbout[0] != lb || (unsigned char)mbout[1] != tb) {
        printf("DBCS child: FromUni mbbytes=%lu %02x %02x\n", (unsigned long)mbbytes, (unsigned char)mbout[0], (unsigned char)mbout[1]);
        return 17;
    }
    return 0;
}

static void test_ntdll_nls_convert(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NamesToLcids pN2L = (pfn_NamesToLcids)GetProcAddress(nt, "RtlpConvertCultureNamesToLCIDs");
    pfn_LcidsToNames pL2N = (pfn_LcidsToNames)GetProcAddress(nt, "RtlpConvertLCIDsToCultureNames");
    CHECK(pN2L && pL2N, "RtlpConvert* exports present");
    /* Win11 26100 (S148-RP-04): both take (PCUNICODE_STRING, PUNICODE_STRING) */
    if (pN2L && pL2N) {
        static const WCHAR names[] = L"en-US\0de-DE\0ja-JP\0";
        US_NLS_ in_n = { (USHORT)sizeof(names), (USHORT)sizeof(names), (WCHAR *)names };
        WCHAR lcid_buf[64];
        memset(lcid_buf, 0xCC, sizeof lcid_buf);
        US_NLS_ out_l = { 0, (USHORT)sizeof(lcid_buf), lcid_buf };
        LONG st = pN2L(&in_n, &out_l);
        CHECK(st == 0 && out_l.Length == 16 * sizeof(WCHAR) &&
              wcscmp(lcid_buf, L"0409") == 0 &&
              wcscmp(lcid_buf + 5, L"0407") == 0 &&
              wcscmp(lcid_buf + 10, L"0411") == 0 &&
              lcid_buf[15] == 0,
              "NamesToLCIDs st=0x%08lx len=%u first='%ls'", (unsigned long)st, out_l.Length, lcid_buf);

        WCHAR out_names[128];
        memset(out_names, 0xCC, sizeof out_names);
        US_NLS_ out_n = { 0, (USHORT)sizeof(out_names), out_names };
        st = pL2N(&out_l, &out_n);
        CHECK(st == 0 && wcscmp(out_names, L"en-US") == 0 &&
              wcscmp(out_names + 6, L"de-DE") == 0 &&
              wcscmp(out_names + 12, L"ja-JP") == 0 &&
              out_names[18] == 0,
              "LCIDsToNames st=0x%08lx first='%ls'", (unsigned long)st, out_names);

        /* Empty multi-SZ UNICODE_STRING */
        static const WCHAR empty_w[2] = { 0, 0 };
        US_NLS_ in_em = { (USHORT)sizeof(empty_w), (USHORT)sizeof(empty_w), (WCHAR *)empty_w };
        lcid_buf[0] = L'X'; lcid_buf[1] = L'Y';
        out_l.Length = 0;
        CHECK(pN2L(&in_em, &out_l) == 0 && lcid_buf[0] == 0 && lcid_buf[1] == 0, "NamesToLCIDs empty");
        out_names[0] = L'X'; out_names[1] = L'Y';
        out_n.Length = 0;
        CHECK(pL2N(&out_l, &out_n) == 0 && out_names[0] == 0 && out_names[1] == 0, "LCIDsToNames empty");

        /* NULL / invalid / raw-pointer inputs must fail */
        CHECK((ULONG)pN2L(NULL, &out_l) == 0xC000000Du, "NamesToLCIDs(NULL, ...) fails 0xC000000D");
        CHECK((ULONG)pN2L(&in_n, NULL) == 0xC000000Du, "NamesToLCIDs(..., NULL) fails 0xC000000D");
        CHECK((ULONG)pL2N(NULL, &out_n) == 0xC000000Du, "LCIDsToNames(NULL, ...) fails 0xC000000D");
        CHECK((ULONG)pL2N(&out_l, NULL) == 0xC000000Du, "LCIDsToNames(..., NULL) fails 0xC000000D");
        static const WCHAR bad_names[] = L"zz-INVALID-999\0";
        US_NLS_ in_bad = { (USHORT)sizeof(bad_names), (USHORT)sizeof(bad_names), (WCHAR *)bad_names };
        CHECK(pN2L(&in_bad, &out_l) != 0, "NamesToLCIDs(invalid) fails");
        WCHAR long_name[304];
        for (int i = 0; i < 300; i++) long_name[i] = L'a';
        long_name[300] = 0; long_name[301] = 0;
        US_NLS_ in_long = { (USHORT)(302 * sizeof(WCHAR)), (USHORT)(302 * sizeof(WCHAR)), long_name };
        CHECK((ULONG)pN2L(&in_long, &out_l) == 0xC000000Du, "NamesToLCIDs(300-char) fails 0xC000000D");
        static const WCHAR bad_lcid[] = L"9999\0";
        US_NLS_ in_bl = { (USHORT)sizeof(bad_lcid), (USHORT)sizeof(bad_lcid), (WCHAR *)bad_lcid };
        CHECK(pL2N(&in_bl, &out_n) != 0, "LCIDsToNames(invalid) fails");
    }
}

int main(void)
{
    WCHAR self_exe[MAX_PATH];
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);
    const WCHAR *cl = GetCommandLineW();
    if (wcsstr(cl, L"--child ")) {
        const WCHAR *p = wcsstr(cl, L"--child ") + 8;
        return run_child_pss_wer((DWORD)wcstoul(p, NULL, 10));
    }
    if (wcsstr(cl, L"--dbcs932")) {
        /* Shift-JIS 0x82 0xA0 -> U+3042 (Hiragana 'a') */
        return run_child_dbcs(932, 0x82, 0xA0, 0x3042);
    }
    if (wcsstr(cl, L"--dbcs936")) {
        /* GBK 0xD6 0xD0 -> U+4E2D ('中') */
        return run_child_dbcs(936, 0xD6, 0xD0, 0x4E2D);
    }

    test_crypt_short_buf();
    test_ieframe_stop();
    test_rtl_bitmap_zero();
    test_release_dc_invalid();
    test_gdi_stock_mono_pixel();
    test_reg_create_null();
    test_k32_pss_wer_numa(self_exe);
    test_profapi_104();
    test_ntdll_nls_convert();

    if (fails) {
        printf("TEST_STUBS_P2_W1_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_STUBS_P2_W1_1440 OK\n");
    return 0;
}

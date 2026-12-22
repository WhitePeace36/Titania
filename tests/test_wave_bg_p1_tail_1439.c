/*
 * Wave BG Phase 1 tail regression test:
 * 1. Session 1 explorer.exe host: present in Win32_Process (matching WQL LIKE queries),
 *    openable via OpenProcess with QueryFullProcessImageNameW ending in \explorer.exe,
 *    and spoofed TITANIA_SERVICE_LOCKFD=3 does not hijack explorer.exe.
 * 2. kernel32 NLS collation (CompareStringEx & LCMapStringEx(LCMAP_SORTKEY) agreement):
 *    - small-kana extra-weight priority below case weight and above kana-type/width
 *    - Halfwidth Forms (U+FFE8..U+FFEE) width ordering and NORM_IGNOREWIDTH equality
 *    - NKo tone apostrophes (U+07F4/U+07F5) word-sort special weight ordering
 *    - Kana < Hebrew script ordering (while keeping Coptic < Kana)
 *    - Romansh (rm-CH) E\x0300 > F tailoring (while en-US keeps E\x0300 < F)
 * 3. dinput8 BuildActionMap dwCRC: non-zero deterministic CRC across A/W, sensitive to
 *    dwGenre/dwSemantic/uAppData/tszActionMap, and E_POINTER on read-only DIACTIONFORMAT.
 * 4. wmvcore ASF FileProps.max_bitrate fallback when Stream Bitrate Properties is absent:
 *    stream bitrate and compressed VIDEOINFOHEADER::dwBitRate reflect remaining bitrate,
 *    while decoded RGB24 output dwBitRate stays 0.
 */
#define COBJMACROS
#define INITGUID
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <tlhelp32.h>
#include <wbemidl.h>
#include <dinput.h>
#include <wmsdk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fails++; \
        printf("FAIL line %d (%s): ", __LINE__, #cond); \
        printf("" __VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* ---- 1. WMI Win32_Process explorer.exe + LIKE parity ---- */
static void test_explorer_early_ppid(void)
{
    /* Run at start of main() before CoInitializeEx on a fresh prefix while explorer.exe may still be on its .ptmp entry. */
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot err=%lu", GetLastError());
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof pe;
    int found = 0;
    DWORD me = GetCurrentProcessId();
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        if (!_wcsicmp(pe.szExeFile, L"explorer.exe")) {
            found++;
            CHECK(pe.th32ParentProcessID == 0 && pe.th32ParentProcessID != me,
                  "early Toolhelp explorer.exe ppid=%lu (me=%lu) want 0",
                  (unsigned long)pe.th32ParentProcessID, (unsigned long)me);
        }
    }
    CloseHandle(snap);
    CHECK(found >= 1, "early Toolhelp did not list explorer.exe");
}

static void test_wmi_explorer(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc, "CoCreateInstance(WbemLocator) hr=0x%lx", (unsigned long)hr);
    if (!loc) { CoUninitialize(); return; }

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc, "ConnectServer hr=0x%lx", (unsigned long)hr);
    if (!svc) { IWbemLocator_Release(loc); CoUninitialize(); return; }

    BSTR wql = SysAllocString(L"WQL");
    static const struct { const WCHAR *pat; int expect_hit; } cases[] = {
        { L"explorer%", 1 },
        { L"%plorer.e_e", 1 },
        { L"__plorer.exe", 1 },
        { L"xplorer.exe", 0 },
        { L"explorer.ex", 0 },
    };
    DWORD explorer_pid = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WCHAR qbuf[256];
        _snwprintf(qbuf, 256, L"SELECT Caption, ProcessId, ParentProcessId, SessionId FROM Win32_Process WHERE Caption LIKE '%ls'", cases[i].pat);
        BSTR q = SysAllocString(qbuf);
        IEnumWbemClassObject *en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_RETURN_IMMEDIATELY | WBEM_FLAG_FORWARD_ONLY, NULL, &en);
        SysFreeString(q);
        CHECK(hr == S_OK && en, "ExecQuery[%u] hr=0x%lx", (unsigned)i, (unsigned long)hr);
        if (!en) continue;
        IWbemClassObject *obj = NULL;
        ULONG cnt = 0;
        IEnumWbemClassObject_Next(en, 5000, 1, &obj, &cnt);
        if (cases[i].expect_hit) {
            CHECK(cnt == 1 && obj, "LIKE '%ls' expected 1 hit, got %lu", cases[i].pat, (unsigned long)cnt);
            if (obj) {
                VARIANT v;
                VariantInit(&v);
                hr = IWbemClassObject_Get(obj, L"Caption", 0, &v, NULL, NULL);
                CHECK(hr == S_OK && V_VT(&v) == VT_BSTR && !wcscmp(V_BSTR(&v), L"explorer.exe"),
                      "Caption mismatch");
                VariantClear(&v);
                hr = IWbemClassObject_Get(obj, L"SessionId", 0, &v, NULL, NULL);
                CHECK(hr == S_OK && (V_VT(&v) == VT_I4 || V_VT(&v) == VT_UI4) && V_I4(&v) == 1,
                      "SessionId=%ld want 1", (long)V_I4(&v));
                VariantClear(&v);
                hr = IWbemClassObject_Get(obj, L"ProcessId", 0, &v, NULL, NULL);
                if (hr == S_OK && (V_VT(&v) == VT_I4 || V_VT(&v) == VT_UI4))
                    explorer_pid = (DWORD)V_UI4(&v);
                VariantClear(&v);
                hr = IWbemClassObject_Get(obj, L"ParentProcessId", 0, &v, NULL, NULL);
                CHECK(hr == S_OK && (V_VT(&v) == VT_I4 || V_VT(&v) == VT_UI4) &&
                      V_UI4(&v) == 0 && V_UI4(&v) != GetCurrentProcessId(),
                      "Win32_Process explorer.exe ParentProcessId=%lu want 0", (unsigned long)V_UI4(&v));
                VariantClear(&v);
                IWbemClassObject_Release(obj);
            }
        } else {
            CHECK(cnt == 0, "LIKE '%ls' expected 0 hits, got %lu", cases[i].pat, (unsigned long)cnt);
            if (obj) IWbemClassObject_Release(obj);
        }
        IEnumWbemClassObject_Release(en);
    }
    SysFreeString(wql);
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
    CoUninitialize();

    CHECK(explorer_pid != 0, "explorer_pid should be non-zero");
    if (explorer_pid) {
        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, explorer_pid);
        CHECK(hp != NULL, "OpenProcess(explorer.exe pid=%lu) err=%lu", (unsigned long)explorer_pid, GetLastError());
        if (hp) {
            WCHAR img[MAX_PATH] = { 0 };
            DWORD len = MAX_PATH;
            BOOL ok = QueryFullProcessImageNameW(hp, 0, img, &len);
            const WCHAR *tail = ok && len >= 13 ? img + len - 13 : L"";
            CHECK(ok && !_wcsicmp(tail, L"\\explorer.exe"), "explorer image='%ls'", img);
            CloseHandle(hp);
        }
    }

    /* Spoofed TITANIA_SERVICE_LOCKFD=3 without matching lock file must exit immediately (not hang as host). */
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    WCHAR cmd[] = L"C:\\windows\\explorer.exe";
    WCHAR env[] = L"TITANIA_SERVICE_LOCKFD=3\0";
    BOOL started = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, env, NULL, &si, &pi);
    CHECK(started, "CreateProcessW(explorer.exe spoofed) err=%lu", GetLastError());
    if (started) {
        DWORD w = WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 1, "spoofed explorer wait=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
        if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ---- 2. NLS collation (CompareStringEx + LCMAP_SORTKEY) ---- */
static void check_sort_pair(const WCHAR *loc, DWORD flags, const WCHAR *a, const WCHAR *b, int want_cmp, const char *label)
{
    int c = CompareStringEx(loc, flags, a, -1, b, -1, NULL, NULL, 0);
    CHECK(c == want_cmp, "%s: CompareStringEx=%d want %d", label, c, want_cmp);

    BYTE ka[512], kb[512];
    int la = LCMapStringEx(loc, LCMAP_SORTKEY | flags, a, -1, (WCHAR *)ka, sizeof ka, NULL, NULL, 0);
    int lb = LCMapStringEx(loc, LCMAP_SORTKEY | flags, b, -1, (WCHAR *)kb, sizeof kb, NULL, NULL, 0);
    CHECK(la > 0 && lb > 0, "%s: sortkey len la=%d lb=%d", label, la, lb);
    if (la > 0 && lb > 0) {
        int m = memcmp(ka, kb, (size_t)(la < lb ? la : lb));
        int sk = m < 0 ? CSTR_LESS_THAN : m > 0 ? CSTR_GREATER_THAN :
                 la < lb ? CSTR_LESS_THAN : la > lb ? CSTR_GREATER_THAN : CSTR_EQUAL;
        CHECK(sk == want_cmp, "%s: sortkey=%d want %d", label, sk, want_cmp);
    }
}

static void test_nls_collation(void)
{
    /* Small kana extra-weight priority: case > small > kana-type > width */
    check_sort_pair(L"en-US", 0, L"\xff8b x", L"\x31f6 X", CSTR_LESS_THAN, "case_over_small_kana");
    check_sort_pair(L"en-US", 0, L"\xff8b", L"\x31f6", CSTR_GREATER_THAN, "full_over_small_kana");
    check_sort_pair(L"en-US", 0, L"\x30b1\x30f6", L"\xff79\x30b1", CSTR_LESS_THAN, "small_over_width");
    check_sort_pair(L"en-US", 0, L"\x3046\x30a9", L"\x30a6\x30aa", CSTR_LESS_THAN, "small_over_kanatype");
    check_sort_pair(L"en-US", NORM_IGNORENONSPACE, L"\x31fb", L"\x30e9", CSTR_EQUAL, "small_ignored_nonspace");

    /* Halfwidth forms U+FFE8..U+FFEE */
    check_sort_pair(L"en-US", 0, L"\x2502", L"\xffe8", CSTR_GREATER_THAN, "hw_form_vertical");
    check_sort_pair(L"en-US", 0, L"\x2190", L"\xffe9", CSTR_GREATER_THAN, "hw_form_arrow");
    check_sort_pair(L"en-US", NORM_IGNOREWIDTH, L"\x2502", L"\xffe8", CSTR_EQUAL, "hw_form_ignorewidth");

    /* NKo tone apostrophes as word-sort special weights */
    check_sort_pair(L"en-US", 0, L"\x07f4", L"\x07f5", CSTR_LESS_THAN, "nko_apostrophe_order");
    check_sort_pair(L"en-US", 0, L"\x07f5\x30f3", L"\x07f4\x3093", CSTR_LESS_THAN, "kana_over_nko_special");

    /* Kana < Hebrew script reorder while keeping Coptic < Kana */
    check_sort_pair(L"en-US", NORM_IGNORECASE, L"\x05d3", L"\x30ba", CSTR_GREATER_THAN, "hebrew_gt_kana");
    check_sort_pair(L"en-US", NORM_IGNORECASE, L"\x05e3", L"\x32de", CSTR_GREATER_THAN, "hebrew_gt_circled_kana");
    check_sort_pair(L"en-US", NORM_IGNORECASE, L"\x2cff", L"\x30ba", CSTR_LESS_THAN, "coptic_lt_kana");

    /* Romansh E\x0300 > F vs en-US E\x0300 < F */
    check_sort_pair(L"rm-CH", 0, L"E\x0300", L"F", CSTR_GREATER_THAN, "romansh_egrave_gt_f");
    check_sort_pair(L"en-US", 0, L"E\x0300", L"F", CSTR_LESS_THAN, "enus_egrave_lt_f");
}

/* ---- 3. DirectInput8 BuildActionMap dwCRC ---- */
static const GUID GUID_test_map = { 0x00000001, 0x0002, 0x0003, { 4, 5, 6, 7, 8, 9, 10, 11 } };

static void test_dinput_crc(void)
{
    IDirectInput8A *diA = NULL;
    IDirectInputDevice8A *devA = NULL;
    HRESULT hr = DirectInput8Create(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&diA, NULL);
    CHECK(hr == DI_OK && diA, "DirectInput8Create(A) hr=0x%lx", (unsigned long)hr);
    if (!diA) return;
    hr = IDirectInput8_CreateDevice(diA, &GUID_SysKeyboard, &devA, NULL);
    IDirectInput8_Release(diA);
    CHECK(hr == DI_OK && devA, "CreateDevice(SysKeyboard A) hr=0x%lx", (unsigned long)hr);
    if (!devA) return;

    DIACTIONA actsA[2];
    memset(actsA, 0, sizeof actsA);
    actsA[0].uAppData = 1; actsA[0].dwSemantic = 0x810004c8; actsA[0].dwFlags = DIA_APPNOMAP;
    actsA[1].uAppData = 1; actsA[1].dwSemantic = 0x81000448;

    DIACTIONFORMATA afA;
    memset(&afA, 0, sizeof afA);
    afA.dwSize = sizeof afA;
    afA.dwActionSize = sizeof(DIACTIONA);
    afA.dwNumActions = 2;
    afA.dwDataSize = 8;
    afA.rgoAction = actsA;
    afA.dwGenre = 0x01000000;
    afA.guidActionMap = GUID_test_map;
    strcpy(afA.tszActionMap, "TestMap");

    hr = IDirectInputDevice8_BuildActionMap(devA, &afA, NULL, DIDBAM_INITIALIZE);
    CHECK(hr == DI_OK && afA.dwCRC != 0, "BuildActionMap(A) hr=0x%lx crc=0x%lx", (unsigned long)hr, (unsigned long)afA.dwCRC);
    DWORD crc1 = afA.dwCRC;

    /* Deterministic repeat */
    afA.dwCRC = 0;
    hr = IDirectInputDevice8_BuildActionMap(devA, &afA, NULL, DIDBAM_INITIALIZE);
    CHECK(hr == DI_OK && afA.dwCRC == crc1, "BuildActionMap repeat crc=0x%lx want 0x%lx", (unsigned long)afA.dwCRC, (unsigned long)crc1);

    /* Changing tszActionMap updates dwCRC */
    strcpy(afA.tszActionMap, "OtherMap");
    hr = IDirectInputDevice8_BuildActionMap(devA, &afA, NULL, DIDBAM_INITIALIZE);
    CHECK(hr == DI_OK && afA.dwCRC != 0 && afA.dwCRC != crc1, "BuildActionMap map rename crc=0x%lx", (unsigned long)afA.dwCRC);

    /* Read-only DIACTIONFORMAT must fail cleanly with E_POINTER */
    DIACTIONFORMATA *ro = (DIACTIONFORMATA *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc");
    if (ro) {
        *ro = afA;
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        hr = IDirectInputDevice8_BuildActionMap(devA, ro, NULL, DIDBAM_INITIALIZE);
        CHECK(hr == E_POINTER, "BuildActionMap(read-only) hr=0x%lx want E_POINTER", (unsigned long)hr);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    IDirectInputDevice8_Release(devA);

    /* A/W parity for matching ASCII map name */
    IDirectInput8W *diW = NULL;
    IDirectInputDevice8W *devW = NULL;
    hr = DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&diW, NULL);
    CHECK(hr == DI_OK && diW, "DirectInput8Create(W) hr=0x%lx", (unsigned long)hr);
    if (diW) {
        hr = IDirectInput8_CreateDevice(diW, &GUID_SysKeyboard, &devW, NULL);
        IDirectInput8_Release(diW);
        if (devW) {
            DIACTIONW actsW[2];
            memset(actsW, 0, sizeof actsW);
            actsW[0].uAppData = 1; actsW[0].dwSemantic = 0x810004c8; actsW[0].dwFlags = DIA_APPNOMAP;
            actsW[1].uAppData = 1; actsW[1].dwSemantic = 0x81000448;
            DIACTIONFORMATW afW;
            memset(&afW, 0, sizeof afW);
            afW.dwSize = sizeof afW;
            afW.dwActionSize = sizeof(DIACTIONW);
            afW.dwNumActions = 2;
            afW.dwDataSize = 8;
            afW.rgoAction = actsW;
            afW.dwGenre = 0x01000000;
            afW.guidActionMap = GUID_test_map;
            wcscpy(afW.tszActionMap, L"TestMap");
            hr = IDirectInputDevice8_BuildActionMap(devW, &afW, NULL, DIDBAM_INITIALIZE);
            CHECK(hr == DI_OK && afW.dwCRC == crc1, "BuildActionMap(W) hr=0x%lx crc=0x%lx want 0x%lx",
                  (unsigned long)hr, (unsigned long)afW.dwCRC, (unsigned long)crc1);
            IDirectInputDevice8_Release(devW);
        }
    }
}

/* ---- 4. wmvcore ASF FileProps.max_bitrate fallback ---- */
static void put_u16(BYTE *p, uint16_t v) { memcpy(p, &v, 2); }
static void put_u32(BYTE *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_u64(BYTE *p, uint64_t v) { memcpy(p, &v, 8); }

static void test_wmvcore_asf_bitrate_fallback(void)
{
    HMODULE mod = LoadLibraryA("wmvcore.dll");
    CHECK(mod != NULL, "LoadLibrary(wmvcore.dll) err=%lu", GetLastError());
    if (!mod) return;
    HRESULT (WINAPI *pWMCreateSyncReader)(IUnknown *, DWORD, IWMSyncReader **) =
        (HRESULT (WINAPI *)(IUnknown *, DWORD, IWMSyncReader **))(void *)GetProcAddress(mod, "WMCreateSyncReader");
    CHECK(pWMCreateSyncReader != NULL, "GetProcAddress(WMCreateSyncReader)");
    if (!pWMCreateSyncReader) { FreeLibrary(mod); return; }

    /* Minimal valid ASF with File Properties (max_bitrate=328000), WMV1 stream 1 (no Stream Bitrate Properties),
     * WMAV1 stream 2 (nAvgBytesPerSec=16000 -> 128000 bps), and empty Data Object. */
    static const GUID kAsfHeader    = { 0x75b22630, 0x668e, 0x11cf, { 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c } };
    static const GUID kAsfFileProps = { 0x8cabdca1, 0xa947, 0x11cf, { 0x8e, 0xe4, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
    static const GUID kAsfStream    = { 0xb7dc0791, 0xa9b7, 0x11cf, { 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
    static const GUID kAsfVideoType = { 0xbc19efc0, 0x5b4d, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
    static const GUID kAsfAudioType = { 0xf8699e40, 0x5b4d, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
    static const GUID kAsfNoEc      = { 0x20fb5700, 0x5b55, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
    static const GUID kAsfData      = { 0x75b22636, 0x668e, 0x11cf, { 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c } };

    BYTE asf[1024];
    memset(asf, 0, sizeof asf);
    size_t fp_sz = 104, vs_sz = 78 + 51, as_sz = 78 + 22;
    size_t hdr_sz = 30 + fp_sz + vs_sz + as_sz;
    size_t data_sz = 50;
    size_t total_sz = hdr_sz + data_sz;

    /* Header Object */
    memcpy(asf + 0, &kAsfHeader, 16);
    put_u64(asf + 16, hdr_sz);
    put_u32(asf + 24, 3); /* 3 child objects */
    asf[28] = 1; asf[29] = 2;

    /* File Properties Object */
    size_t p = 30;
    memcpy(asf + p, &kAsfFileProps, 16);
    put_u64(asf + p + 16, fp_sz);
    put_u64(asf + p + 40, total_sz);     /* file size */
    put_u64(asf + p + 56, 0);            /* data packets */
    put_u64(asf + p + 64, 51460000ULL);  /* play duration */
    put_u64(asf + p + 72, 20460000ULL);  /* send duration */
    put_u64(asf + p + 80, 3100ULL);      /* preroll ms */
    put_u32(asf + p + 88, 2);            /* flags: seekable */
    put_u32(asf + p + 92, 3200);         /* min packet */
    put_u32(asf + p + 96, 3200);         /* max packet */
    put_u32(asf + p + 100, 328000);      /* max bitrate */
    p += fp_sz;

    /* Stream 1: WMV1 Video */
    memcpy(asf + p, &kAsfStream, 16);
    put_u64(asf + p + 16, vs_sz);
    memcpy(asf + p + 24, &kAsfVideoType, 16);
    memcpy(asf + p + 40, &kAsfNoEc, 16);
    put_u32(asf + p + 64, 51);
    put_u16(asf + p + 72, 1); /* stream 1 */
    put_u32(asf + p + 78, 64); put_u32(asf + p + 82, 48);
    asf[p + 86] = 2;
    put_u16(asf + p + 87, 40);
    put_u32(asf + p + 89, 40); /* biSize */
    put_u32(asf + p + 93, 64); /* biWidth */
    put_u32(asf + p + 97, 48); /* biHeight */
    put_u16(asf + p + 101, 1); /* biPlanes */
    put_u16(asf + p + 103, 24); /* biBitCount */
    memcpy(asf + p + 105, "WMV1", 4);
    put_u32(asf + p + 109, 64 * 48 * 3);
    p += vs_sz;

    /* Stream 2: WMAV1 Audio (16000 B/s = 128000 bps) */
    memcpy(asf + p, &kAsfStream, 16);
    put_u64(asf + p + 16, as_sz);
    memcpy(asf + p + 24, &kAsfAudioType, 16);
    memcpy(asf + p + 40, &kAsfNoEc, 16);
    put_u32(asf + p + 64, 22);
    put_u16(asf + p + 72, 2); /* stream 2 */
    put_u16(asf + p + 78, 0x0160); /* MSAUDIO1 */
    put_u16(asf + p + 80, 1);      /* channels */
    put_u32(asf + p + 82, 44100);  /* sample rate */
    put_u32(asf + p + 86, 16000);  /* nAvgBytesPerSec -> 128000 bps */
    put_u16(asf + p + 90, 743);    /* nBlockAlign */
    put_u16(asf + p + 92, 16);     /* bits */
    put_u16(asf + p + 94, 4);      /* cbSize */
    put_u16(asf + p + 98, 1);      /* wEncodeOptions */
    p += as_sz;

    /* Data Object */
    memcpy(asf + p, &kAsfData, 16);
    put_u64(asf + p + 16, data_sz);
    asf[p + 48] = 1; asf[p + 49] = 1;

    WCHAR tdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    _snwprintf(path, MAX_PATH, L"%ls\\wave_bg_test.wmv", tdir);
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(temp wmv) err=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, asf, (DWORD)total_sz, &wr, NULL);
        CloseHandle(hf);
    }

    IWMSyncReader *reader = NULL;
    HRESULT hr = pWMCreateSyncReader(NULL, 0, &reader);
    CHECK(hr == S_OK && reader, "WMCreateSyncReader hr=0x%lx", (unsigned long)hr);
    if (reader) {
        hr = IWMSyncReader_Open(reader, path);
        CHECK(hr == S_OK, "IWMSyncReader::Open hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            IWMProfile *prof = NULL;
            hr = IWMSyncReader_QueryInterface(reader, &IID_IWMProfile, (void **)&prof);
            CHECK(hr == S_OK && prof, "QI(IWMProfile) hr=0x%lx", (unsigned long)hr);
            if (prof) {
                IWMStreamConfig *sc = NULL;
                hr = IWMProfile_GetStreamByNumber(prof, 1, &sc);
                CHECK(hr == S_OK && sc, "GetStreamByNumber(1) hr=0x%lx", (unsigned long)hr);
                if (sc) {
                    DWORD br = 0;
                    hr = IWMStreamConfig_GetBitrate(sc, &br);
                    CHECK(hr == S_OK && br == 0x0002e418u, "stream1 GetBitrate hr=0x%lx br=%lu want 189464 (0x2e418)",
                          (unsigned long)hr, (unsigned long)br);
                    IWMMediaProps *mp = NULL;
                    hr = IWMStreamConfig_QueryInterface(sc, &IID_IWMMediaProps, (void **)&mp);
                    if (hr == S_OK && mp) {
                        BYTE mtbuf[512];
                        DWORD mts = sizeof mtbuf;
                        hr = IWMMediaProps_GetMediaType(mp, (WM_MEDIA_TYPE *)mtbuf, &mts);
                        if (hr == S_OK) {
                            WM_MEDIA_TYPE *mt = (WM_MEDIA_TYPE *)mtbuf;
                            typedef struct { RECT rcSource, rcTarget; DWORD dwBitRate, dwBitErrorRate; LONGLONG AvgTimePerFrame; BITMAPINFOHEADER bmiHeader; } VIH_;
                            VIH_ *v = (VIH_ *)mt->pbFormat;
                            CHECK(v && v->dwBitRate == 0x0002e418u, "stream1 native dwBitRate=%lu want 189464 (0x2e418)",
                                  v ? (unsigned long)v->dwBitRate : 0UL);
                        }
                        IWMMediaProps_Release(mp);
                    }
                    IWMStreamConfig_Release(sc);
                }
                IWMProfile_Release(prof);
            }
            /* Decoded RGB24 output dwBitRate must remain 0 */
            DWORD out_num = 0;
            if (IWMSyncReader_GetOutputNumberForStream(reader, 1, &out_num) == S_OK) {
                IWMOutputMediaProps *op = NULL;
                if (IWMSyncReader_GetOutputProps(reader, out_num, &op) == S_OK && op) {
                    BYTE mtbuf[512];
                    DWORD mts = sizeof mtbuf;
                    if (IWMOutputMediaProps_GetMediaType(op, (WM_MEDIA_TYPE *)mtbuf, &mts) == S_OK) {
                        WM_MEDIA_TYPE *mt = (WM_MEDIA_TYPE *)mtbuf;
                        typedef struct { RECT rcSource, rcTarget; DWORD dwBitRate, dwBitErrorRate; LONGLONG AvgTimePerFrame; BITMAPINFOHEADER bmiHeader; } VIH_;
                        VIH_ *v = (VIH_ *)mt->pbFormat;
                        CHECK(v && v->dwBitRate == 0, "decoded output dwBitRate=%lu want 0",
                              v ? (unsigned long)v->dwBitRate : 99UL);
                    }
                    IWMOutputMediaProps_Release(op);
                }
            }
            IWMSyncReader_Close(reader);
        }
        IWMSyncReader_Release(reader);
    }
    DeleteFileW(path);
    FreeLibrary(mod);
}

int main(void)
{
    test_explorer_early_ppid();
    test_wmi_explorer();
    test_nls_collation();
    test_dinput_crc();
    test_wmvcore_asf_bitrate_fallback();
    if (fails) {
        printf("TEST_WAVE_BG_P1_TAIL_1439 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_WAVE_BG_P1_TAIL_1439 OK\n");
    return 0;
}

/* wave_1068_audit39_oom_siblings: Deep Audit #39, unchecked allocations. Every API whose allocation result is now
 * checked keeps its success and error contract (out of memory itself cannot be forced from a program):
 *   - IMFAttributes GetItem / GetItemByIndex / CopyAllItems / GetAllocatedString / GetAllocatedBlob (src/mf_attr.h)
 *   - SetThreadDescription, CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD), DsRoleGetPrimaryDomainInformation
 *   - ProgIDFromCLSID, _wfullpath(NULL), _wstat64, CopyFileW, getaddrinfo / GetAddrInfoW / GetAddrInfoExW
 *   - SHCreateMemStream Stat, WIC 32bppPBGRA -> 32bppBGRA (the unpremultiply table), GetLocaleInfoW / localeconv */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <wincodec.h>
#include <shlwapi.h>
#include <locale.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

DEFINE_GUID(K_STR, 0x1068a001, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x01);
DEFINE_GUID(K_BLOB, 0x1068a001, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x02);
DEFINE_GUID(K_EMPTY, 0x1068a001, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x03);
DEFINE_GUID(K_GUID, 0x1068a001, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x04);
DEFINE_GUID(K_U32, 0x1068a001, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x05);
DEFINE_GUID(K_NONE, 0x1068a001, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x06);

static void test_mf_attributes(void)
{
    IMFAttributes *a = NULL, *b = NULL;
    HRESULT hr = MFCreateAttributes(&a, 4);
    ok(hr == S_OK && a, "MFCreateAttributes %#lx", hr);
    if (!a) return;
    static const BYTE blob[3] = { 1, 2, 3 };
    IMFAttributes_SetString(a, &K_STR, L"titania");
    IMFAttributes_SetBlob(a, &K_BLOB, blob, sizeof blob);
    IMFAttributes_SetBlob(a, &K_EMPTY, blob, 0);
    IMFAttributes_SetGUID(a, &K_GUID, &K_NONE);
    IMFAttributes_SetUINT32(a, &K_U32, 7);

    PROPVARIANT pv;
    PropVariantInit(&pv);
    hr = IMFAttributes_GetItem(a, &K_STR, &pv);
    ok(hr == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal && !wcscmp(pv.pwszVal, L"titania"), "GetItem string %#lx vt %u", hr, pv.vt);
    PropVariantClear(&pv);
    hr = IMFAttributes_GetItem(a, &K_GUID, &pv);
    ok(hr == S_OK && pv.vt == VT_CLSID && pv.puuid && IsEqualGUID(pv.puuid, &K_NONE), "GetItem guid %#lx vt %u", hr, pv.vt);
    PropVariantClear(&pv);
    hr = IMFAttributes_GetItem(a, &K_BLOB, &pv);
    ok(hr == S_OK && pv.vt == (VT_VECTOR | VT_UI1) && pv.caub.cElems == 3 && pv.caub.pElems && !memcmp(pv.caub.pElems, blob, 3), "GetItem blob %#lx vt %u", hr, pv.vt);
    PropVariantClear(&pv);
    hr = IMFAttributes_GetItem(a, &K_U32, NULL);
    ok(hr == S_OK, "GetItem(NULL value) %#lx", hr);
    pv.vt = VT_I4;
    hr = IMFAttributes_GetItem(a, &K_NONE, &pv);
    ok(hr == MF_E_ATTRIBUTENOTFOUND, "GetItem missing %#lx", hr);

    GUID key;
    hr = IMFAttributes_GetItemByIndex(a, 0, &key, &pv);
    ok(hr == S_OK && IsEqualGUID(&key, &K_STR) && pv.vt == VT_LPWSTR && !wcscmp(pv.pwszVal, L"titania"), "GetItemByIndex %#lx", hr);
    PropVariantClear(&pv);
    hr = IMFAttributes_GetItemByIndex(a, 99, &key, &pv);
    ok(hr == E_INVALIDARG, "GetItemByIndex past the end %#lx", hr);

    WCHAR *s = (WCHAR *)1;
    UINT32 len = 99;
    hr = IMFAttributes_GetAllocatedString(a, &K_STR, &s, &len);
    ok(hr == S_OK && s && len == 7 && !wcscmp(s, L"titania"), "GetAllocatedString %#lx len %u", hr, len);
    CoTaskMemFree(s);
    s = (WCHAR *)1;
    hr = IMFAttributes_GetAllocatedString(a, &K_NONE, &s, &len);
    ok(hr == MF_E_ATTRIBUTENOTFOUND && !s, "GetAllocatedString missing %#lx %p", hr, s);
    s = (WCHAR *)1;
    hr = IMFAttributes_GetAllocatedString(a, &K_U32, &s, &len);
    ok(hr == MF_E_INVALIDTYPE && !s, "GetAllocatedString wrong type %#lx %p", hr, s);
    hr = IMFAttributes_GetAllocatedString(a, &K_STR, NULL, &len);
    ok(hr == E_POINTER, "GetAllocatedString(NULL) %#lx", hr);

    BYTE *p = (BYTE *)1;
    UINT32 size = 99;
    hr = IMFAttributes_GetAllocatedBlob(a, &K_BLOB, &p, &size);
    ok(hr == S_OK && p && size == 3 && !memcmp(p, blob, 3), "GetAllocatedBlob %#lx size %u", hr, size);
    CoTaskMemFree(p);
    size = 99;
    hr = IMFAttributes_GetAllocatedBlob(a, &K_EMPTY, &p, &size);
    ok(hr == S_OK && size == 0, "GetAllocatedBlob empty %#lx size %u", hr, size);
    CoTaskMemFree(p);
    p = (BYTE *)1; size = 99;
    hr = IMFAttributes_GetAllocatedBlob(a, &K_NONE, &p, &size);
    ok(hr == MF_E_ATTRIBUTENOTFOUND && !p && !size, "GetAllocatedBlob missing %#lx %p %u", hr, p, size);
    hr = IMFAttributes_GetAllocatedBlob(a, &K_BLOB, &p, NULL);
    ok(hr == E_POINTER, "GetAllocatedBlob(NULL size) %#lx", hr);

    MFCreateAttributes(&b, 1);
    hr = b ? IMFAttributes_CopyAllItems(a, b) : E_FAIL;
    UINT32 n = 0;
    if (b) IMFAttributes_GetCount(b, &n);
    ok(hr == S_OK && n == 5, "CopyAllItems %#lx count %u", hr, n);
    s = NULL;
    if (b) hr = IMFAttributes_GetAllocatedString(b, &K_STR, &s, &len);
    ok(hr == S_OK && s && !wcscmp(s, L"titania"), "copied string %#lx", hr);
    CoTaskMemFree(s);
    size = 0; p = NULL;
    if (b) hr = IMFAttributes_GetAllocatedBlob(b, &K_BLOB, &p, &size);
    ok(hr == S_OK && size == 3 && p && !memcmp(p, blob, 3), "copied blob %#lx", hr);
    CoTaskMemFree(p);
    if (b) IMFAttributes_Release(b);
    IMFAttributes_Release(a);
}

static void test_threads(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HRESULT (WINAPI *set)(HANDLE, const WCHAR *) = (void *)GetProcAddress(k32, "SetThreadDescription");
    HRESULT (WINAPI *get)(HANDLE, WCHAR **) = (void *)GetProcAddress(k32, "GetThreadDescription");
    ok(set && get, "SetThreadDescription/GetThreadDescription exported");
    if (set && get) {
        HRESULT hr = set(GetCurrentThread(), L"audit39 worker");
        WCHAR *d = NULL;
        HRESULT hr2 = get(GetCurrentThread(), &d);
        ok(SUCCEEDED(hr) && SUCCEEDED(hr2) && d && !wcscmp(d, L"audit39 worker"), "thread description %#lx %#lx", hr, hr2);
        LocalFree(d);
        hr = set(GetCurrentThread(), L"");
        d = NULL;
        get(GetCurrentThread(), &d);
        ok(SUCCEEDED(hr) && d && !*d, "empty thread description %#lx", hr);
        LocalFree(d);
        hr = set(NULL, L"x");
        ok(FAILED(hr), "SetThreadDescription(NULL handle) %#lx", hr);
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    ok(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot %lu", GetLastError());
    if (snap != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te = { sizeof te };
        BOOL found = FALSE;
        for (BOOL more = Thread32First(snap, &te); more; more = Thread32Next(snap, &te))
            if (te.th32ThreadID == GetCurrentThreadId() && te.th32OwnerProcessID == GetCurrentProcessId()) found = TRUE;
        ok(found, "the current thread in the snapshot");
        CloseHandle(snap);
    }

    HMODULE net = LoadLibraryA("netapi32.dll");
    DWORD (WINAPI *dsrole)(const WCHAR *, int, BYTE **) = net ? (void *)GetProcAddress(net, "DsRoleGetPrimaryDomainInformation") : NULL;
    void (WINAPI *dsfree)(void *) = net ? (void *)GetProcAddress(net, "DsRoleFreeMemory") : NULL;
    ok(dsrole && dsfree, "DsRoleGetPrimaryDomainInformation exported");
    if (dsrole && dsfree) {
        BYTE *buf = NULL;
        DWORD r = dsrole(NULL, 1 /* DsRolePrimaryDomainInfoBasic */, &buf);
        ok(r == 0 && buf && *(WCHAR **)(buf + 8) && **(WCHAR **)(buf + 8), "DsRole basic %lu", r);
        dsfree(buf);
    }
}

static void test_com_crt_file(void)
{
    CLSID c;
    WCHAR *pid = (WCHAR *)1;
    HRESULT hr = ProgIDFromCLSID(&K_NONE, &pid);
    ok(hr == REGDB_E_CLASSNOTREG && !pid, "ProgIDFromCLSID(unregistered) %#lx %p", hr, pid);
    if (CLSIDFromProgID(L"HNetCfg.FwPolicy2", &c) == S_OK) {
        pid = NULL;
        hr = ProgIDFromCLSID(&c, &pid);
        ok(hr == S_OK && pid && !_wcsicmp(pid, L"HNetCfg.FwPolicy2"), "ProgIDFromCLSID round trip %#lx", hr);
        CoTaskMemFree(pid);
    }

    WCHAR *full = _wfullpath(NULL, L"audit39.txt", 0);
    ok(full && wcslen(full) > 12 && !wcscmp(full + wcslen(full) - 11, L"audit39.txt"), "_wfullpath(NULL)");
    free(full);

    WCHAR dir[MAX_PATH], src[MAX_PATH], dst[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    _snwprintf(src, MAX_PATH, L"%ls\\audit39_%lu_a.txt", dir, GetCurrentProcessId());
    _snwprintf(dst, MAX_PATH, L"%ls\\audit39_%lu_b.txt", dir, GetCurrentProcessId());
    HANDLE h = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    ok(h != INVALID_HANDLE_VALUE && WriteFile(h, "copy me", 7, &w, NULL) && w == 7, "write source");
    CloseHandle(h);
    ok(CopyFileW(src, dst, FALSE), "CopyFileW %lu", GetLastError());
    char got[16] = { 0 };
    h = CreateFileW(dst, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    ok(h != INVALID_HANDLE_VALUE && ReadFile(h, got, sizeof got, &w, NULL) && w == 7 && !memcmp(got, "copy me", 7), "copied content");
    CloseHandle(h);
    SetLastError(0xdead);
    ok(!CopyFileW(src, dst, TRUE) && GetLastError() == ERROR_FILE_EXISTS, "CopyFileW fail-if-exists %lu", GetLastError());

    WIN32_FIND_DATAW fd;
    HANDLE fh = FindFirstFileW(dst, &fd);
    ok(fh != INVALID_HANDLE_VALUE && fd.nFileSizeLow == 7, "FindFirstFileW %lu", GetLastError());
    if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
    WCHAR cwd[MAX_PATH];
    DWORD cl = GetCurrentDirectoryW(MAX_PATH, cwd);
    ok(cl > 2 && cl < MAX_PATH && cwd[cl - 1] && !cwd[cl], "GetCurrentDirectoryW %lu", cl);
    ok(GetCurrentDirectoryW(0, NULL) == cl + 1, "GetCurrentDirectoryW size");
    UINT wl = GetWindowsDirectoryW(cwd, MAX_PATH);
    char wa[MAX_PATH];
    ok(wl > 2 && GetWindowsDirectoryW(NULL, 0) == wl + 1 && GetWindowsDirectoryA(wa, MAX_PATH) == wl, "GetWindowsDirectory %u", wl);
    struct _stat64 st;
    ok(_wstat64(dst, &st) == 0 && st.st_size == 7, "_wstat64");
    errno = 0;
    ok(_wstat64(L"C:\\audit39-no-such-dir\\x", &st) == -1 && errno == ENOENT, "_wstat64 missing errno %d", errno);
    DeleteFileW(src);
    DeleteFileW(dst);

    WCHAR dec[8] = { 0 };
    ok(GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, dec, 8) > 1 && dec[0], "GetLocaleInfoW(LOCALE_SDECIMAL)");
    ok(setlocale(LC_ALL, "C") && localeconv() && localeconv()->decimal_point && !strcmp(localeconv()->decimal_point, "."), "C localeconv");
    setlocale(LC_ALL, "");
    ok(localeconv() && localeconv()->decimal_point && localeconv()->thousands_sep, "user locale localeconv");
    setlocale(LC_ALL, "C");
}

static void test_dns(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    struct addrinfo hints = { 0 }, *res = NULL;
    hints.ai_family = AF_INET;
    int r = getaddrinfo("127.0.0.1", "80", &hints, &res);
    ok(r == 0 && res && res->ai_family == AF_INET && ((struct sockaddr_in *)res->ai_addr)->sin_port == htons(80), "getaddrinfo %d", r);
    if (res) freeaddrinfo(res);
    ADDRINFOW hw = { 0 }, *rw = NULL;
    hw.ai_family = AF_INET;
    r = GetAddrInfoW(L"127.0.0.1", L"80", &hw, &rw);
    ok(r == 0 && rw && rw->ai_family == AF_INET && rw->ai_addrlen == sizeof(struct sockaddr_in), "GetAddrInfoW %d", r);
    if (rw) FreeAddrInfoW(rw);
    ADDRINFOEXW hx = { 0 }, *rx = NULL;
    hx.ai_family = AF_INET;
    r = GetAddrInfoExW(L"127.0.0.1", L"80", NS_DNS, NULL, &hx, &rx, NULL, NULL, NULL, NULL);
    ok(r == 0 && rx && rx->ai_family == AF_INET && ((struct sockaddr_in *)rx->ai_addr)->sin_port == htons(80), "GetAddrInfoExW %d", r);
    if (rx) FreeAddrInfoExW(rx);
    WSACleanup();
}

static void test_stream_wic(void)
{
    static const BYTE data[5] = { 1, 2, 3, 4, 5 };
    IStream *st = SHCreateMemStream(data, sizeof data);
    ok(st != NULL, "SHCreateMemStream");
    if (st) {
        STATSTG s;
        memset(&s, 0xcc, sizeof s);
        HRESULT hr = IStream_Stat(st, &s, STATFLAG_DEFAULT);
        ok(hr == S_OK && s.cbSize.QuadPart == 5 && s.type == STGTY_STREAM, "Stat %#lx", hr);
        if (hr == S_OK) CoTaskMemFree(s.pwcsName);
        IStream_Release(st);
    }

    IWICImagingFactory *f = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&f);
    ok(hr == S_OK && f, "WIC factory %#lx", hr);
    if (!f) return;
    /* premultiplied b=10 g=51 r=0 a=51: straight 50, 255, 0 under any rounding */
    BYTE px[4] = { 10, 51, 0, 51 }, out[4] = { 0 };
    IWICBitmap *bmp = NULL;
    IWICFormatConverter *cv = NULL;
    hr = IWICImagingFactory_CreateBitmapFromMemory(f, 1, 1, &GUID_WICPixelFormat32bppPBGRA, 4, 4, px, &bmp);
    if (hr == S_OK) hr = IWICImagingFactory_CreateFormatConverter(f, &cv);
    if (hr == S_OK) hr = IWICFormatConverter_Initialize(cv, (IWICBitmapSource *)bmp, &GUID_WICPixelFormat32bppBGRA, WICBitmapDitherTypeNone, NULL, 0, WICBitmapPaletteTypeCustom);
    WICRect rc = { 0, 0, 1, 1 };
    if (hr == S_OK) hr = IWICFormatConverter_CopyPixels(cv, &rc, 4, 4, out);
    ok(hr == S_OK && out[0] == 50 && out[1] == 255 && out[2] == 0 && out[3] == 51, "PBGRA -> BGRA %#lx %u %u %u %u", hr, out[0], out[1], out[2], out[3]);
    if (cv) IWICFormatConverter_Release(cv);
    if (bmp) IWICBitmap_Release(bmp);
    IWICImagingFactory_Release(f);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_mf_attributes();
    test_threads();
    test_com_crt_file();
    test_dns();
    test_stream_wic();
    CoUninitialize();
    printf("%d checks, %d failures\n", checks, failures);
    if (!failures) printf("WAVE_1068 OK\n");
    return failures != 0;
}

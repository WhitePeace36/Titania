/* Wave 1129: regression tests for CI -Werror fixes in iphlpapi (ParseNetworkString
 * uninitialized prefix p on non-IPV4_NETWORK / IPv6 sibling branches) and actctx
 * (FindActCtxSectionStringW non-address-taken length n across actctx_keyed_data_ok). */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

#define NS_IPV4_ADDRESS          0x001
#define NS_IPV4_SERVICE          0x002
#define NS_IPV4_NETWORK          0x004
#define NS_IPV6_ADDRESS          0x008
#define NS_IPV6_SERVICE          0x020
#define NS_IPV6_NETWORK          0x080
#define NS_NAMED_ADDRESS         0x100
#define NS_NAMED_SERVICE         0x200

typedef struct {
    int Format;
    union {
        struct { WCHAR Address[256]; WCHAR Port[6]; } Named;
        SOCKADDR_IN v4;
        SOCKADDR_IN6 v6;
        BYTE raw[524];
    } u;
} MY_NET_ADDRESS_INFO;

typedef DWORD (WINAPI *pfn_ParseNetworkString)(const WCHAR *, DWORD, MY_NET_ADDRESS_INFO *, USHORT *, BYTE *);

static void test_parse_network_string(void)
{
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    CHECK(h != NULL, "LoadLibraryA(iphlpapi.dll) gle=%lu", GetLastError());
    if (!h) return;

    pfn_ParseNetworkString fn = (pfn_ParseNetworkString)(void *)GetProcAddress(h, "ParseNetworkString");
    CHECK(fn != NULL, "GetProcAddress(ParseNetworkString) gle=%lu", GetLastError());
    if (!fn) { FreeLibrary(h); return; }

    MY_NET_ADDRESS_INFO info;
    USHORT port;
    BYTE prefix;
    DWORD r;

    /* Valid IPv4 CIDR network */
    memset(&info, 0xCC, sizeof(info));
    port = 0x5555; prefix = 0xAA;
    r = fn(L"10.20.30.40/24", NS_IPV4_NETWORK, &info, &port, &prefix);
    CHECK(r == NO_ERROR && info.Format == 2 && port == 0 && prefix == 24,
          "IPv4 CIDR: r=%lu fmt=%d port=%u prefix=%u", r, info.Format, port, prefix);

    /* IPv4 CIDR string with non-IPV4_NETWORK mask: must fail cleanly without clobbering prefix */
    memset(&info, 0xCC, sizeof(info));
    port = 0x5555; prefix = 0xAA;
    r = fn(L"10.20.30.40/24", NS_NAMED_ADDRESS, &info, &port, &prefix);
    CHECK(r == ERROR_INVALID_PARAMETER && info.Format == 0 && port == 0x5555 && prefix == 0xAA,
          "IPv4 CIDR non-net: r=%lu fmt=%d port=0x%x prefix=0x%x", r, info.Format, port, prefix);

    /* Out-of-range IPv4 prefix length: must fail cleanly without clobbering prefix */
    memset(&info, 0xCC, sizeof(info));
    port = 0x5555; prefix = 0xAA;
    r = fn(L"10.20.30.40/99", NS_IPV4_NETWORK, &info, &port, &prefix);
    CHECK(r == ERROR_INVALID_PARAMETER && info.Format == 0 && prefix == 0xAA,
          "IPv4 CIDR >32: r=%lu fmt=%d prefix=0x%x", r, info.Format, prefix);

    /* Dotted-quad IPv4 parsed as DNS name / service (Win11 26100): prefix must be 0xFF */
    memset(&info, 0xCC, sizeof(info));
    port = 0x5555; prefix = 0xAA;
    r = fn(L"10.20.30.40", NS_NAMED_ADDRESS, &info, &port, &prefix);
    CHECK(r == NO_ERROR && info.Format == 1 && port == 0 && prefix == 0xFF,
          "IPv4 as DNS name: r=%lu fmt=%d port=%u prefix=0x%x", r, info.Format, port, prefix);

    memset(&info, 0xCC, sizeof(info));
    port = 0x5555; prefix = 0xAA;
    r = fn(L"10.20.30.40:8080", NS_NAMED_SERVICE, &info, &port, &prefix);
    CHECK(r == NO_ERROR && info.Format == 1 && port == 8080 && prefix == 0xFF,
          "IPv4:port as DNS service: r=%lu fmt=%d port=%u prefix=0x%x", r, info.Format, port, prefix);

    /* IPv6 CIDR network & service sibling branches */
    memset(&info, 0xCC, sizeof(info));
    port = 0x5555; prefix = 0xAA;
    r = fn(L"2001:db8::/32", NS_IPV6_NETWORK, &info, &port, &prefix);
    CHECK(r == NO_ERROR && info.Format == 3 && port == 0 && prefix == 32,
          "IPv6 CIDR: r=%lu fmt=%d port=%u prefix=%u", r, info.Format, port, prefix);

    memset(&info, 0xCC, sizeof(info));
    port = 0x5555; prefix = 0xAA;
    r = fn(L"[2001:db8::1]:443", NS_IPV6_SERVICE, &info, &port, &prefix);
    CHECK(r == NO_ERROR && info.Format == 3 && port == 443 && prefix == 0xFF,
          "IPv6 service: r=%lu fmt=%d port=%u prefix=0x%x", r, info.Format, port, prefix);

    memset(&info, 0xCC, sizeof(info));
    port = 0x5555; prefix = 0xAA;
    r = fn(L"2001:db8::/32", NS_IPV6_ADDRESS, &info, &port, &prefix);
    CHECK(r == ERROR_INVALID_PARAMETER && info.Format == 0 && prefix == 0xAA,
          "IPv6 CIDR non-net: r=%lu fmt=%d prefix=0x%x", r, info.Format, prefix);

    FreeLibrary(h);
}

static void test_find_actctx_section_string(void)
{
    ACTCTX_SECTION_KEYED_DATA kd;
    BOOL ok;

    /* NULL string -> ERROR_INVALID_PARAMETER */
    memset(&kd, 0, sizeof(kd));
    kd.cbSize = sizeof(kd);
    SetLastError(0xdeadbeef);
    ok = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, NULL, &kd);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "NULL str: ok=%d gle=%lu", ok, GetLastError());

    /* Empty string (n == 0 path) -> ERROR_SXS_KEY_NOT_FOUND */
    memset(&kd, 0, sizeof(kd));
    kd.cbSize = sizeof(kd);
    SetLastError(0xdeadbeef);
    ok = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"", &kd);
    CHECK(!ok && GetLastError() == ERROR_SXS_KEY_NOT_FOUND,
          "empty str: ok=%d gle=%lu", ok, GetLastError());

    /* Long string (1024 WCHARs) -> ERROR_SXS_KEY_NOT_FOUND */
    WCHAR long_name[1025];
    for (int i = 0; i < 1024; i++) long_name[i] = L'a';
    long_name[1024] = 0;
    memset(&kd, 0, sizeof(kd));
    kd.cbSize = sizeof(kd);
    SetLastError(0xdeadbeef);
    ok = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, long_name, &kd);
    CHECK(!ok && GetLastError() == ERROR_SXS_KEY_NOT_FOUND,
          "long str: ok=%d gle=%lu", ok, GetLastError());

    /* Invalid section ID -> ERROR_SXS_SECTION_NOT_FOUND */
    memset(&kd, 0, sizeof(kd));
    kd.cbSize = sizeof(kd);
    SetLastError(0xdeadbeef);
    ok = FindActCtxSectionStringW(0, NULL, 99, L"foo.dll", &kd);
    CHECK(!ok && GetLastError() == ERROR_SXS_SECTION_NOT_FOUND,
          "bad section: ok=%d gle=%lu", ok, GetLastError());

    /* Active manifest with DLL redirection -> FindActCtxSectionStringW succeeds */
    WCHAR tmp_dir[MAX_PATH], manifest_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW n=%lu", n);
    if (n > 0 && n < MAX_PATH) {
        wsprintfW(manifest_path, L"%swave_1129_%lu.manifest", tmp_dir, GetCurrentProcessId());
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <assemblyIdentity type=\"win32\" name=\"Wave1129.Test\" version=\"1.0.0.0\"/>\r\n"
            "  <file name=\"foo1129.dll\"/>\r\n"
            "</assembly>\r\n";
        HANDLE hf = CreateFileW(manifest_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW manifest gle=%lu", GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &written, NULL);
            CloseHandle(hf);

            ACTCTXW act;
            memset(&act, 0, sizeof(act));
            act.cbSize = sizeof(act);
            act.lpSource = manifest_path;
            HANDLE hact = CreateActCtxW(&act);
            CHECK(hact != INVALID_HANDLE_VALUE, "CreateActCtxW gle=%lu", GetLastError());
            if (hact != INVALID_HANDLE_VALUE) {
                ULONG_PTR cookie = 0;
                BOOL activated = ActivateActCtx(hact, &cookie);
                CHECK(activated, "ActivateActCtx gle=%lu", GetLastError());
                if (activated) {
                    memset(&kd, 0, sizeof(kd));
                    kd.cbSize = sizeof(kd);
                    ok = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"FOO1129.DLL", &kd);
                    CHECK(ok && kd.lpData != NULL, "FindActCtxSectionStringW(FOO1129.DLL) ok=%d gle=%lu", ok, GetLastError());
                    DeactivateActCtx(0, cookie);
                }
                ReleaseActCtx(hact);
            }
            DeleteFileW(manifest_path);
        }
    }
}

int main(void)
{
    test_parse_network_string();
    test_find_actctx_section_string();
    if (failures) {
        printf("WAVE_1129 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_1129 OK\n");
    return 0;
}

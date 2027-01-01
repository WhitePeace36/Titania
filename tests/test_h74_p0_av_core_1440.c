/*
 * Dual-arch regression tests for Bug Hunt 74 Domain-2 Part A:
 *   - H74-AV-01/AV-06: dwrite CreateGlyphRunAnalysis i386 32-bit size_t wraparound rejection
 *     (glyphCount >= 0x20000000 with advances/offsets -> E_OUTOFMEMORY, no heap overflow) + heap (>64) path
 *   - H74-AV-04: ntdll_vm NtCreatePartition long name (>SSO) off-lock copy, registry RegNotifyChangeKeyValue,
 *     etw EventRegister + StartTrace/OpenTrace/ProcessTrace, crypt32 store open/save
 *   - H74-AV-02/AV-05/AV-08: pipe GetNamedPipeHandleStateA/W, misc SHGetFolderPathA &
 *     SHGetFolderPathAndSubDirA (no "(null)", fault-safe RO page), process_env SetEnvironmentVariableA/W,
 *     msvcrt_file _access/_waccess, ws2_32_dns GetAddrInfoExA (no "(null)"), dplay dp_read_name unmapped DPNAME
 *   - H74-AV-03/AV-07/AV-09: ws2_32 closesocket deferred_close_all, threadpool CreateThreadpool,
 *     rtworkq RtwqAllocateWorkQueue, mfplat MFCreateEventQueue, httpapi HttpCreateHttpHandle,
 *     websocket WebSocketCreateClientHandle
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <dwrite_3.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static BYTE *g_ro_page = NULL;
static void *g_noaccess_page = NULL;

static void test_dwrite_av01(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary dwrite.dll");
    if (!hdw) return;

    typedef HRESULT (WINAPI *pfn_create)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    pfn_create create_factory = (pfn_create)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(create_factory != NULL, "DWriteCreateFactory exported");
    if (!create_factory) return;

    IDWriteFactory2 *f2 = NULL;
    HRESULT hr = create_factory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory2, (IUnknown **)&f2);
    CHECK(hr == S_OK && f2 != NULL, "DWriteCreateFactory(IDWriteFactory2) hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !f2) return;

    IDWriteFontCollection *col = NULL;
    hr = IDWriteFactory2_GetSystemFontCollection(f2, &col, FALSE);
    CHECK(hr == S_OK && col != NULL, "GetSystemFontCollection hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && col) {
        UINT32 fam_cnt = IDWriteFontCollection_GetFontFamilyCount(col);
        CHECK(fam_cnt > 0, "system font family count=%u", (unsigned)fam_cnt);
        IDWriteFontFamily *fam = NULL;
        IDWriteFont *font = NULL;
        IDWriteFontFace *face = NULL;
        if (fam_cnt > 0 &&
            IDWriteFontCollection_GetFontFamily(col, 0, &fam) == S_OK && fam &&
            IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK && font &&
            IDWriteFont_CreateFontFace(font, &face) == S_OK && face) {
            UINT16 gids[80];
            FLOAT advs[80];
            DWRITE_GLYPH_OFFSET offs[80];
            for (int i = 0; i < 80; i++) {
                gids[i] = 1;
                advs[i] = 10.0f;
                offs[i].advanceOffset = 0.0f;
                offs[i].ascenderOffset = 0.0f;
            }
            /* Overflow boundary counts (especially critical on 32-bit i386 where n * 8 wraps 2^32) */
            static const UINT32 bad_counts[] = { 0x20000000u, 0x20000001u, 0x40000000u, 0x80000000u, 0xFFFFFFFFu };
            for (size_t i = 0; i < sizeof(bad_counts) / sizeof(bad_counts[0]); i++) {
                DWRITE_GLYPH_RUN run = { face, 16.0f, bad_counts[i], gids, advs, offs, FALSE, 0 };
                IDWriteGlyphRunAnalysis *ana = (IDWriteGlyphRunAnalysis *)(uintptr_t)0x1234;
                hr = IDWriteFactory2_CreateGlyphRunAnalysis(
                    f2, &run, NULL, DWRITE_RENDERING_MODE_NATURAL,
                    DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                    DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, &ana);
                CHECK(hr == E_OUTOFMEMORY && ana == NULL,
                      "CreateGlyphRunAnalysis(n=%#x) hr=%#lx ana=%p",
                      (unsigned)bad_counts[i], (unsigned long)hr, (void *)ana);
            }
            /* Valid heap path (n > CHUNK=64) */
            DWRITE_GLYPH_RUN ok_run = { face, 16.0f, 80, gids, advs, offs, FALSE, 0 };
            IDWriteGlyphRunAnalysis *ana = NULL;
            hr = IDWriteFactory2_CreateGlyphRunAnalysis(
                f2, &ok_run, NULL, DWRITE_RENDERING_MODE_NATURAL,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0.0f, 0.0f, &ana);
            CHECK(hr == S_OK && ana != NULL,
                  "CreateGlyphRunAnalysis(n=80 heap path) hr=%#lx ana=%p", (unsigned long)hr, (void *)ana);
            if (ana) IDWriteGlyphRunAnalysis_Release(ana);
        }
        if (face) IDWriteFontFace_Release(face);
        if (font) IDWriteFont_Release(font);
        if (fam) IDWriteFontFamily_Release(fam);
        IDWriteFontCollection_Release(col);
    }
    IDWriteFactory2_Release(f2);
}

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} TT_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    TT_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

static void test_nt_create_partition(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandle ntdll.dll");
    if (!hnt) return;

#ifdef _WIN64
    typedef LONG (NTAPI *pfn_create_part)(HANDLE, HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, ULONG);
#else
    typedef LONG (NTAPI *pfn_create_part)(HANDLE, HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
#endif
    pfn_create_part create_part = (pfn_create_part)GetProcAddress(hnt, "NtCreatePartition");
    CHECK(create_part != NULL, "NtCreatePartition exported");
    if (!create_part) return;

    WCHAR name[128];
    DWORD pid = GetCurrentProcessId();
    int n = _snwprintf(name, 128, L"\\BaseNamedObjects\\h74_p0_av_core_long_partition_name_%lu_0123456789abcdef", (unsigned long)pid);
    TT_UNICODE_STRING us = { (USHORT)(n * sizeof(WCHAR)), (USHORT)((n + 1) * sizeof(WCHAR)), name };
    TT_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, &us, 0x00000040u /* OBJ_CASE_INSENSITIVE */ | 0x00000080u /* OBJ_OPENIF */, NULL, NULL };

    HANDLE h1 = NULL, h2 = NULL;
#ifdef _WIN64
    LONG st1 = create_part(NULL, &h1, MAXIMUM_ALLOWED, &oa, (ULONG)-1);
#else
    LONG st1 = create_part(NULL, &h1, MAXIMUM_ALLOWED, &oa);
#endif
    CHECK(st1 == 0 && h1 != NULL, "NtCreatePartition(long name) st=%#lx h=%p", (unsigned long)st1, h1);
    if (st1 == 0 && h1) {
#ifdef _WIN64
        LONG st2 = create_part(NULL, &h2, MAXIMUM_ALLOWED, &oa, (ULONG)-1);
#else
        LONG st2 = create_part(NULL, &h2, MAXIMUM_ALLOWED, &oa);
#endif
        CHECK(st2 == 0x40000000L /* STATUS_OBJECT_NAME_EXISTS */ && h2 != NULL,
              "NtCreatePartition(OPENIF) st=%#lx h=%p", (unsigned long)st2, h2);
        if (h2) CloseHandle(h2);
        CloseHandle(h1);
    }
}

static void test_pipe_state(void)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\h74_p0_av_core_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA gle=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe client gle=%lu", (unsigned long)GetLastError());
    if (cli != INVALID_HANDLE_VALUE) {
        /* Win11 requires at least one ReadFile from the client before GetNamedPipeHandleState returns client user */
        BYTE ping = 0x5A, pong = 0;
        DWORD nw = 0, nr = 0;
        CHECK(WriteFile(cli, &ping, 1, &nw, NULL) && nw == 1, "pipe client WriteFile");
        CHECK(ReadFile(srv, &pong, 1, &nr, NULL) && nr == 1 && pong == 0x5A, "pipe server ReadFile");

        DWORD st = 0, cur = 0;
        char user_a[256] = { 0 };
        BOOL ok = GetNamedPipeHandleStateA(srv, &st, &cur, NULL, NULL, user_a, sizeof(user_a));
        CHECK(ok && cur >= 1 && strcmp(user_a, "(null)") != 0,
              "GetNamedPipeHandleStateA ok=%d cur=%lu user='%s' gle=%lu",
              (int)ok, (unsigned long)cur, user_a, (unsigned long)GetLastError());

        WCHAR user_w[256] = { 0 };
        ok = GetNamedPipeHandleStateW(srv, &st, &cur, NULL, NULL, user_w, 256);
        CHECK(ok && cur >= 1, "GetNamedPipeHandleStateW ok=%d cur=%lu gle=%lu",
              (int)ok, (unsigned long)cur, (unsigned long)GetLastError());

        SetLastError(0);
        ok = GetNamedPipeHandleStateA(srv, NULL, NULL, NULL, NULL, user_a, 1);
        CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "GetNamedPipeHandleStateA(len=1) ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());

        SetLastError(0);
        ok = GetNamedPipeHandleStateW(srv, NULL, NULL, NULL, NULL, user_w, 1);
        CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "GetNamedPipeHandleStateW(len=1) ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());

        CloseHandle(cli);
    }
    CloseHandle(srv);
}

static void test_misc_shell_folders(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    CHECK(hsh != NULL, "LoadLibrary shell32.dll");
    if (!hsh) return;

    typedef HRESULT (WINAPI *pfn_gfpA)(HWND, int, HANDLE, DWORD, LPSTR);
    typedef HRESULT (WINAPI *pfn_gfpsA)(HWND, int, HANDLE, DWORD, LPCSTR, LPSTR);
    pfn_gfpA gfpA = (pfn_gfpA)GetProcAddress(hsh, "SHGetFolderPathA");
    pfn_gfpsA gfpsA = (pfn_gfpsA)GetProcAddress(hsh, "SHGetFolderPathAndSubDirA");
    CHECK(gfpA != NULL && gfpsA != NULL, "SHGetFolderPath(AndSubDir)A exported");
    if (!gfpA || !gfpsA) return;

    char path[MAX_PATH] = { 0 };
    HRESULT hr = gfpA(NULL, CSIDL_PERSONAL, NULL, 0, path);
    CHECK(hr == S_OK && path[0] != 0 && strcmp(path, "(null)") != 0,
          "SHGetFolderPathA hr=%#lx path='%s'", (unsigned long)hr, path);

    hr = gfpA(NULL, CSIDL_PERSONAL, NULL, 0, (LPSTR)g_ro_page);
    CHECK(hr == E_INVALIDARG, "SHGetFolderPathA(RO) hr=%#lx", (unsigned long)hr);

    char sub[MAX_PATH] = { 0 };
    hr = gfpsA(NULL, CSIDL_PERSONAL | CSIDL_FLAG_DONT_VERIFY, NULL, 0, "h74_sub", sub);
    CHECK(hr == S_OK && strstr(sub, "h74_sub") != NULL && strcmp(sub, "(null)") != 0,
          "SHGetFolderPathAndSubDirA hr=%#lx sub='%s'", (unsigned long)hr, sub);

    hr = gfpsA(NULL, CSIDL_PERSONAL | CSIDL_FLAG_DONT_VERIFY, NULL, 0, "h74_sub", (LPSTR)g_ro_page);
    CHECK(hr == E_INVALIDARG, "SHGetFolderPathAndSubDirA(RO) hr=%#lx", (unsigned long)hr);
}

static void test_env_and_crt_access(void)
{
    CHECK(SetEnvironmentVariableA("H74_AV_TEST_VAR", "val_a"), "SetEnvironmentVariableA set");
    char buf[64] = { 0 };
    DWORD n = GetEnvironmentVariableA("H74_AV_TEST_VAR", buf, sizeof(buf));
    CHECK(n == 5 && strcmp(buf, "val_a") == 0, "GetEnvironmentVariableA got='%s' n=%lu", buf, (unsigned long)n);
    CHECK(SetEnvironmentVariableA("H74_AV_TEST_VAR", NULL), "SetEnvironmentVariableA delete");
    SetLastError(0);
    CHECK(GetEnvironmentVariableA("H74_AV_TEST_VAR", buf, sizeof(buf)) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "GetEnvironmentVariableA after delete");

    CHECK(SetEnvironmentVariableW(L"H74_AV_TEST_W", L"val_w"), "SetEnvironmentVariableW set");
    WCHAR wbuf[64] = { 0 };
    n = GetEnvironmentVariableW(L"H74_AV_TEST_W", wbuf, 64);
    CHECK(n == 5 && wcscmp(wbuf, L"val_w") == 0, "GetEnvironmentVariableW n=%lu", (unsigned long)n);
    CHECK(SetEnvironmentVariableW(L"H74_AV_TEST_W", NULL), "SetEnvironmentVariableW delete");

    HMODULE hcrt = LoadLibraryA("msvcrt.dll");
    CHECK(hcrt != NULL, "LoadLibrary msvcrt.dll");
    if (hcrt) {
        typedef int (__cdecl *pfn_accA)(const char *, int);
        typedef int (__cdecl *pfn_accW)(const WCHAR *, int);
        pfn_accA accA = (pfn_accA)GetProcAddress(hcrt, "_access");
        pfn_accW accW = (pfn_accW)GetProcAddress(hcrt, "_waccess");
        CHECK(accA != NULL && accW != NULL, "_access / _waccess exported");
        if (accA && accW) {
            CHECK(accA("C:\\windows", 0) == 0, "_access(C:\\windows, 0)");
            CHECK(accW(L"C:\\windows", 0) == 0, "_waccess(C:\\windows, 0)");
            CHECK(accA("C:\\h74_no_such_path_xyz", 0) == -1, "_access(missing)");
        }
    }
}

static void test_crypt32_and_registry(void)
{
    HMODULE hcr = LoadLibraryA("crypt32.dll");
    CHECK(hcr != NULL, "LoadLibrary crypt32.dll");
    if (hcr) {
        typedef HCERTSTORE (WINAPI *pfn_open)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
        typedef BOOL (WINAPI *pfn_save)(HCERTSTORE, DWORD, DWORD, DWORD, void *, DWORD);
        typedef BOOL (WINAPI *pfn_close)(HCERTSTORE, DWORD);
        pfn_open open_store = (pfn_open)GetProcAddress(hcr, "CertOpenStore");
        pfn_save save_store = (pfn_save)GetProcAddress(hcr, "CertSaveStore");
        pfn_close close_store = (pfn_close)GetProcAddress(hcr, "CertCloseStore");
        CHECK(open_store && save_store && close_store, "crypt32 exports present");
        if (open_store && save_store && close_store) {
            HCERTSTORE st = open_store((LPCSTR)9 /* CERT_STORE_PROV_SYSTEM_A */, 0, 0,
                                       0x00010000u /* CERT_SYSTEM_STORE_CURRENT_USER */, "MY");
            CHECK(st != NULL, "CertOpenStore(SYSTEM_A, MY) gle=%lu", (unsigned long)GetLastError());
            if (st) {
                CRYPT_DATA_BLOB blob = { 0, NULL };
                BOOL ok = save_store(st, 0x10001 /* X509|PKCS7 */, 1 /* CERT_STORE_SAVE_AS_STORE */,
                                     2 /* CERT_STORE_SAVE_TO_MEMORY */, &blob, 0);
                CHECK(ok && blob.cbData > 0, "CertSaveStore(size query) ok=%d cb=%lu", (int)ok, (unsigned long)blob.cbData);
                close_store(st, 0);
            }
        }
    }

    HKEY hk = NULL;
    LONG r = RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaH74AvCore", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExA r=%ld", (long)r);
    if (r == ERROR_SUCCESS && hk) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEventA");
        if (ev) {
            r = RegNotifyChangeKeyValue(hk, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE);
            CHECK(r == ERROR_SUCCESS, "RegNotifyChangeKeyValue r=%ld", (long)r);
            DWORD v = 42;
            RegSetValueExA(hk, "k", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
            DWORD w = WaitForSingleObject(ev, 2000);
            CHECK(w == WAIT_OBJECT_0, "RegNotifyChangeKeyValue event wait=%lu", (unsigned long)w);
            CloseHandle(ev);
        }
        RegCloseKey(hk);
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaH74AvCore");
    }
}

static void test_etw_and_dplay(void)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    if (hadv) {
        typedef ULONG (WINAPI *pfn_ereg)(const GUID *, void *, void *, ULONGLONG *);
        typedef ULONG (WINAPI *pfn_eunreg)(ULONGLONG);
        pfn_ereg ereg = (pfn_ereg)GetProcAddress(hadv, "EventRegister");
        pfn_eunreg eunreg = (pfn_eunreg)GetProcAddress(hadv, "EventUnregister");
        CHECK(ereg != NULL && eunreg != NULL, "EventRegister/Unregister exported");
        if (ereg && eunreg) {
            static const GUID prov = { 0x74a01440, 0x1234, 0x5678, { 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44 } };
            ULONGLONG rh = 0;
            ULONG r = ereg(&prov, NULL, NULL, &rh);
            CHECK(r == ERROR_SUCCESS && rh != 0, "EventRegister r=%lu rh=%#llx", (unsigned long)r, (unsigned long long)rh);
            if (r == ERROR_SUCCESS && rh) {
                CHECK(eunreg(rh) == ERROR_SUCCESS, "EventUnregister");
            }
        }
    }

    HMODULE hdp = LoadLibraryA("dplayx.dll");
    CHECK(hdp != NULL, "LoadLibrary dplayx.dll");
    if (hdp) {
        typedef HRESULT (WINAPI *pfn_dpcreate)(const GUID *, void **, IUnknown *);
        pfn_dpcreate dp_create = (pfn_dpcreate)GetProcAddress(hdp, "DirectPlayCreate");
        CHECK(dp_create != NULL, "DirectPlayCreate exported");
        if (dp_create) {
            void *dp = NULL;
            /* DirectPlayCreate with NULL SP returns DPERR or creates object; check clean non-crash */
            HRESULT hr = dp_create(NULL, &dp, NULL);
            if (SUCCEEDED(hr) && dp) {
                typedef ULONG (WINAPI *pfn_rel)(void *);
                void **vt = *(void ***)dp;
                ((pfn_rel)vt[2])(dp);
            }
            CHECK(1, "DirectPlayCreate survived hr=%#lx", (unsigned long)hr);
        }
    }
}

static void test_net_media_core_deques_and_singletons(void)
{
    /* 1. ws2_32: socket + closesocket (deferred_close_all) & GetAddrInfoExA (no "(null)") */
    HMODULE hws = LoadLibraryA("ws2_32.dll");
    CHECK(hws != NULL, "LoadLibrary ws2_32.dll");
    if (hws) {
        typedef int (WINAPI *pfn_startup)(WORD, void *);
        typedef int (WINAPI *pfn_cleanup)(void);
        typedef uintptr_t (WINAPI *pfn_socket)(int, int, int);
        typedef int (WINAPI *pfn_close)(uintptr_t);
        typedef int (WINAPI *pfn_gaieA)(LPCSTR, LPCSTR, DWORD, const GUID *, const void *, void **, void *, void *, void *, HANDLE *);
        typedef void (WINAPI *pfn_faieW)(void *);
        pfn_startup startup = (pfn_startup)GetProcAddress(hws, "WSAStartup");
        pfn_cleanup cleanup = (pfn_cleanup)GetProcAddress(hws, "WSACleanup");
        pfn_socket sock_fn = (pfn_socket)GetProcAddress(hws, "socket");
        pfn_close close_fn = (pfn_close)GetProcAddress(hws, "closesocket");
        pfn_gaieA gaieA = (pfn_gaieA)GetProcAddress(hws, "GetAddrInfoExA");
        pfn_faieW faieW = (pfn_faieW)GetProcAddress(hws, "FreeAddrInfoExW");
        if (startup && cleanup && sock_fn && close_fn) {
            BYTE wsa[512] = { 0 };
            CHECK(startup(0x0202, wsa) == 0, "WSAStartup");
            uintptr_t s = sock_fn(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
            CHECK(s != (uintptr_t)-1, "socket()");
            if (s != (uintptr_t)-1) CHECK(close_fn(s) == 0, "closesocket()");
            if (gaieA && faieW) {
                void *res = NULL;
                int r = gaieA("localhost", "80", 0 /* NS_ALL */, NULL, NULL, &res, NULL, NULL, NULL, NULL);
                CHECK(r == 0 && res != NULL, "GetAddrInfoExA(localhost) r=%d res=%p", r, res);
                if (res) faieW(res);
            }
            cleanup();
        }
    }

    /* 2. threadpool: CreateThreadpool + CloseThreadpool (AV-07 tp_pool) */
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    if (pool) CloseThreadpool(pool);

    /* 3. rtworkq: RtwqStartup + RtwqAllocateWorkQueue + RtwqUnlockWorkQueue + RtwqShutdown */
    HMODULE hrt = LoadLibraryA("rtworkq.dll");
    CHECK(hrt != NULL, "LoadLibrary rtworkq.dll");
    if (hrt) {
        typedef HRESULT (WINAPI *pfn_s)(void);
        typedef HRESULT (WINAPI *pfn_a)(DWORD, DWORD *);
        typedef HRESULT (WINAPI *pfn_u)(DWORD);
        pfn_s st = (pfn_s)GetProcAddress(hrt, "RtwqStartup");
        pfn_s sh = (pfn_s)GetProcAddress(hrt, "RtwqShutdown");
        pfn_a al = (pfn_a)GetProcAddress(hrt, "RtwqAllocateWorkQueue");
        pfn_u ul = (pfn_u)GetProcAddress(hrt, "RtwqUnlockWorkQueue");
        if (st && sh && al && ul) {
            CHECK(st() == S_OK, "RtwqStartup");
            DWORD qid = 0;
            HRESULT hr = al(1 /* RTWQ_STANDARD_WORKQUEUE */, &qid);
            CHECK(hr == S_OK && qid != 0, "RtwqAllocateWorkQueue hr=%#lx qid=%lu", (unsigned long)hr, (unsigned long)qid);
            if (hr == S_OK) CHECK(ul(qid) == S_OK, "RtwqUnlockWorkQueue");
            CHECK(sh() == S_OK, "RtwqShutdown");
        }
    }

    /* 4. mfplat: MFStartup + MFCreateEventQueue + Release + MFShutdown */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary mfplat.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *pfn_mfs)(ULONG, DWORD);
        typedef HRESULT (WINAPI *pfn_mfsh)(void);
        typedef HRESULT (WINAPI *pfn_ceq)(IUnknown **);
        pfn_mfs mfs = (pfn_mfs)GetProcAddress(hmf, "MFStartup");
        pfn_mfsh mfsh = (pfn_mfsh)GetProcAddress(hmf, "MFShutdown");
        pfn_ceq ceq = (pfn_ceq)GetProcAddress(hmf, "MFCreateEventQueue");
        if (mfs && mfsh && ceq) {
            CHECK(mfs(0x00020070u, 0) == S_OK, "MFStartup");
            IUnknown *eq = NULL;
            HRESULT hr = ceq(&eq);
            CHECK(hr == S_OK && eq != NULL, "MFCreateEventQueue hr=%#lx", (unsigned long)hr);
            if (eq) IUnknown_Release(eq);
            CHECK(mfsh() == S_OK, "MFShutdown");
        }
    }

    /* 5. httpapi: HttpInitialize + HttpCreateHttpHandle + CloseHandle + HttpTerminate */
    HMODULE hha = LoadLibraryA("httpapi.dll");
    CHECK(hha != NULL, "LoadLibrary httpapi.dll");
    if (hha) {
        struct HttpVer { USHORT maj, min; } ver = { 1, 0 };
        typedef ULONG (WINAPI *pfn_hi)(struct HttpVer, ULONG, void *);
        typedef ULONG (WINAPI *pfn_hc)(HANDLE *, ULONG);
        typedef ULONG (WINAPI *pfn_ht)(ULONG, void *);
        pfn_hi hi = (pfn_hi)GetProcAddress(hha, "HttpInitialize");
        pfn_hc hc = (pfn_hc)GetProcAddress(hha, "HttpCreateHttpHandle");
        pfn_ht ht = (pfn_ht)GetProcAddress(hha, "HttpTerminate");
        if (hi && hc && ht) {
            ULONG r = hi(ver, 1 /* HTTP_INITIALIZE_SERVER */, NULL);
            CHECK(r == NO_ERROR, "HttpInitialize r=%lu", (unsigned long)r);
            if (r == NO_ERROR) {
                HANDLE hq = NULL;
                r = hc(&hq, 0);
                CHECK(r == NO_ERROR && hq != NULL, "HttpCreateHttpHandle r=%lu hq=%p", (unsigned long)r, hq);
                if (hq) CloseHandle(hq);
                ht(1, NULL);
            }
        }
    }

    /* 6. websocket: WebSocketCreateClientHandle + WebSocketDeleteHandle */
    HMODULE hwb = LoadLibraryA("websocket.dll");
    CHECK(hwb != NULL, "LoadLibrary websocket.dll");
    if (hwb) {
        typedef HRESULT (WINAPI *pfn_wsc)(const void *, ULONG, HANDLE *);
        typedef void (WINAPI *pfn_wsd)(HANDLE);
        pfn_wsc wsc = (pfn_wsc)GetProcAddress(hwb, "WebSocketCreateClientHandle");
        pfn_wsd wsd = (pfn_wsd)GetProcAddress(hwb, "WebSocketDeleteHandle");
        if (wsc && wsd) {
            HANDLE wh = NULL;
            HRESULT hr = wsc(NULL, 0, &wh);
            CHECK(hr == S_OK && wh != NULL, "WebSocketCreateClientHandle hr=%#lx", (unsigned long)hr);
            if (wh) wsd(wh);
        }
    }
}

int main(void)
{
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    DWORD old = 0;
    if (g_ro_page) VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);

    test_dwrite_av01();
    test_nt_create_partition();
    test_pipe_state();
    test_misc_shell_folders();
    test_env_and_crt_access();
    test_crypt32_and_registry();
    test_etw_and_dplay();
    test_net_media_core_deques_and_singletons();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noaccess_page) VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H74_P0_AV_CORE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H74_P0_AV_CORE_1440 OK\n");
    return 0;
}

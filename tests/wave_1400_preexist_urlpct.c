/*
 * Wave 1400: Pre-Existing Regression Fixes (dshow:3093, rtl:772, wave_1032:440,
 * process.c:1969, proton:189) + Hunt-3D P1-8 url_pct.h + Hunt-3D P1-5 dib.h adoption.
 */
#include <windows.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. process.cpp lowered SetThreadContext SP + 48 KiB DLL_THREAD_ATTACH ---- */
static unsigned char *volatile g_stk_buf;
static DWORD WINAPI dummy_thr(void *p) { return (DWORD)(ULONG_PTR)p; }
static void WINAPI check_lowered_sp_entry(void)
{
    for (unsigned i = 0; i < 8192; i++) {
        if (g_stk_buf[i] != (unsigned char)(i * 11 + 3)) ExitThread(77);
    }
    ExitThread(88);
}

static void test_lowered_sp_attach(void)
{
    SetEnvironmentVariableA("TT_UNLOAD_STACK", "1");
    HMODULE m = LoadLibraryA("unload_dll.dll");
    HANDLE t = CreateThread(NULL, 65536, dummy_thr, (void *)1, CREATE_SUSPENDED, NULL);
    CHECK(t != NULL, "CreateThread suspended failed gle=%lu", GetLastError());
    if (t) {
        CONTEXT c;
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(t, &c), "GetThreadContext failed");
#ifdef _WIN64
        c.Rsp = ((c.Rsp - 8192u - 128u) & ~(ULONG_PTR)15u) - sizeof(void *);
        g_stk_buf = (unsigned char *)(ULONG_PTR)c.Rsp + 64;
        c.Rip = (ULONG_PTR)check_lowered_sp_entry;
#else
        c.Esp = ((c.Esp - 8192u - 128u) & ~(ULONG_PTR)15u) - sizeof(void *);
        g_stk_buf = (unsigned char *)(ULONG_PTR)c.Esp + 64;
        c.Eip = (ULONG_PTR)check_lowered_sp_entry;
#endif
        for (unsigned i = 0; i < 8192; i++) g_stk_buf[i] = (unsigned char)(i * 11 + 3);
        CHECK(SetThreadContext(t, &c), "SetThreadContext failed");
        CHECK(ResumeThread(t) == 1, "ResumeThread failed");
        DWORD code = 0;
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 88,
              "lowered-SP data clobbered code=%lu", code);
        CloseHandle(t);
    }
    SetEnvironmentVariableA("TT_UNLOAD_STACK", NULL);
    if (m) FreeLibrary(m);
}

/* ---- 2. Pre-existing Win11 26100 parity checks ---- */
typedef struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SD, *SQOS; } MY_OA;
typedef struct { HANDLE UniqueProcess, UniqueThread; } MY_CID;

static void test_preexist_win11_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    /* rtl:772 — LdrLockLoaderLock unique non-zero opaque cookie */
    NTSTATUS (WINAPI *pLock)(ULONG, ULONG *, ULONG_PTR *) = (void *)GetProcAddress(nt, "LdrLockLoaderLock");
    NTSTATUS (WINAPI *pUnlock)(ULONG, ULONG_PTR) = (void *)GetProcAddress(nt, "LdrUnlockLoaderLock");
    CHECK(pLock && pUnlock, "LdrLock/Unlock exports missing");
    if (pLock && pUnlock) {
        ULONG d1 = 0, d2 = 0;
        ULONG_PTR c1 = 0, c2 = 0;
        CHECK(pLock(0, &d1, &c1) == 0 && d1 == 1 && c1 != 0, "first lock c1=%#Ix", (size_t)c1);
        CHECK(pLock(0, &d2, &c2) == 0 && d2 == 1 && c2 != 0 && c2 != c1, "nested lock distinct cookies c1=%#Ix c2=%#Ix", (size_t)c1, (size_t)c2);
        CHECK(pUnlock(0, c1) == (NTSTATUS)0xC00000F0, "out-of-order unlock must fail");
        CHECK(pUnlock(0, c2) == 0 && pUnlock(0, c1) == 0, "LIFO unlock");
    }

    /* proton:189 — NtOpenProcess leaves *ProcessHandle untouched on STATUS_INVALID_CID; WoW64 writes a zero (Win11 26100,
     * q1440.openid.NtOpenProcess.wrong_pid_own_tid) */
    NTSTATUS (WINAPI *pOpenProc)(HANDLE *, DWORD, const MY_OA *, const MY_CID *) = (void *)GetProcAddress(nt, "NtOpenProcess");
    CHECK(pOpenProc != NULL, "NtOpenProcess export missing");
    if (pOpenProc) {
        HANDLE hp = (HANDLE)(ULONG_PTR)0x1234;
        MY_OA oa = { sizeof oa };
        MY_CID cid = { (HANDLE)(ULONG_PTR)0x7ffffff0, NULL };
        CHECK(pOpenProc(&hp, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == (NTSTATUS)0xC000000B &&
              hp == (HANDLE)(ULONG_PTR)(sizeof(void *) == 8 ? 0x1234 : 0),
              "NtOpenProcess *out on failure: hp=%p", hp);
    }

    /* wave_1032:440 — FSCTL_GET_REPARSE_POINT 27B -> INSUFFICIENT_BUFFER, 28B -> MORE_DATA */
    WCHAR tmp[MAX_PATH], tgt[MAX_PATH], lnk[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(tgt, MAX_PATH, L"%sw1400_tgt_%lu.tmp", tmp, GetCurrentProcessId());
    _snwprintf(lnk, MAX_PATH, L"%sw1400_lnk_%lu.tmp", tmp, GetCurrentProcessId());
    HANDLE hf = CreateFileW(tgt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    if (CreateSymbolicLinkW(lnk, tgt, 0)) {
        HANDLE lh = CreateFileW(lnk, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        CHECK(lh != INVALID_HANDLE_VALUE, "open symlink failed gle=%lu", GetLastError());
        if (lh != INVALID_HANDLE_VALUE) {
            BYTE buf[32];
            DWORD got = 0;
            SetLastError(0);
            CHECK(!DeviceIoControl(lh, 0x900A8, NULL, 0, buf, 27, &got, NULL) &&
                  GetLastError() == ERROR_INSUFFICIENT_BUFFER,
                  "FSCTL_GET 27B gle=%lu", GetLastError());
            SetLastError(0);
            CHECK(!DeviceIoControl(lh, 0x900A8, NULL, 0, buf, 28, &got, NULL) &&
                  GetLastError() == ERROR_MORE_DATA && got == 28,
                  "FSCTL_GET 28B gle=%lu got=%lu", GetLastError(), got);
            CloseHandle(lh);
        }
        DeleteFileW(lnk);
    }
    DeleteFileW(tgt);
}

/* ---- 3. Hunt-3D P1-8 url_pct.h callers ---- */
typedef struct { ULONG length; WCHAR *chars; } MY_WS_STRING;
typedef struct { ULONG scheme; } MY_WS_URL;
typedef struct { MY_WS_URL url; MY_WS_STRING host; USHORT port; MY_WS_STRING portAsString; MY_WS_STRING path; MY_WS_STRING query; MY_WS_STRING fragment; } MY_WS_HTTP_URL;

static void test_url_pct_callers(void)
{
    /* shlwapi: UrlCreateFromPathW / PathCreateFromUrlW / UrlEscapeW / UrlUnescapeW */
    WCHAR out[256];
    DWORD len = 256;
    CHECK(UrlCreateFromPathW(L"C:\\dir name\\a#b?c%d.txt", out, &len, 0) == S_OK &&
          wcscmp(out, L"file:///C:/dir%20name/a%23b%3Fc%25d.txt") == 0,
          "UrlCreateFromPathW=%ls", out);
    WCHAR path_out[256];
    DWORD plen = 256;
    CHECK(PathCreateFromUrlW(out, path_out, &plen, 0) == S_OK &&
          wcscmp(path_out, L"C:\\dir name\\a#b?c%d.txt") == 0,
          "PathCreateFromUrlW=%ls", path_out);

    /* UrlEscapeW with URL_ESCAPE_AS_UTF8 (0x40000): BMP + surrogate pair + lone surrogate -> U+FFFD */
    static const WCHAR u_in[] = { 'h','t','t','p',':','/','/','x','/', 0x00E4, 0xD83D, 0xDE00, 0xD800, 0 };
    len = 256;
    CHECK(UrlEscapeW(u_in, out, &len, 0x40000 /* URL_ESCAPE_AS_UTF8 */) == S_OK &&
          wcscmp(out, L"http://x/%C3%A4%F0%9F%98%80%EF%BF%BD") == 0,
          "UrlEscapeW UTF8=%ls", out);
    WCHAR dec[256];
    DWORD dlen = 256;
    CHECK(UrlUnescapeW(out, dec, &dlen, 0x40000 /* URL_UNESCAPE_AS_UTF8 */) == S_OK &&
          dec[9] == 0x00E4 && dec[10] == 0xD83D && dec[11] == 0xDE00 && dec[12] == 0xFFFD,
          "UrlUnescapeW UTF8 mismatch");

    /* UrlUnescapeW stops at ? with URL_DONT_UNESCAPE_EXTRA_INFO (0x2000000) */
    dlen = 256;
    CHECK(UrlUnescapeW(L"http://x/a%20b?q=%20", dec, &dlen, 0x2000000) == S_OK &&
          wcscmp(dec, L"http://x/a b?q=%20") == 0,
          "UrlUnescapeW extra=%ls", dec);

    /* urlmon: CoInternetParseUrl (PARSE_ENCODE=7, PARSE_UNESCAPE=8) + IntlPercentEncodeNormalize */
    HMODULE um = LoadLibraryA("urlmon.dll");
    CHECK(um != NULL, "load urlmon.dll");
    if (um) {
        HRESULT (WINAPI *pParse)(const WCHAR *, DWORD, DWORD, WCHAR *, DWORD, DWORD *, DWORD) =
            (void *)GetProcAddress(um, "CoInternetParseUrl");
        HRESULT (WINAPI *pIntl)(const WCHAR *, DWORD, WCHAR *, DWORD *) =
            (void *)GetProcAddress(um, "IntlPercentEncodeNormalize");
        if (pParse) {
            DWORD got = 0;
            CHECK(pParse(L"http://x/a b?q=c d", 8 /* PARSE_ENCODE */, 0x2000000 /* DONT_ESCAPE_EXTRA */, out, 256, &got, 0) == S_OK &&
                  wcscmp(out, L"http://x/a%20b?q=c d") == 0,
                  "CoInternetParseUrl ENCODE=%ls", out);
            CHECK(pParse(L"http://x/a%20b?q=%20", 7 /* PARSE_UNESCAPE */, 0x2000000, out, 256, &got, 0) == S_OK &&
                  wcscmp(out, L"http://x/a b?q=%20") == 0,
                  "CoInternetParseUrl UNESCAPE=%ls", out);
        }
        if (pIntl) {
            DWORD cap = 256;
            const WCHAR *s = L"a b<c>";
            CHECK(pIntl(s, 6, out, &cap) == S_OK && wcscmp(out, L"a%20b%3Cc%3E") == 0,
                  "IntlPercentEncodeNormalize=%ls", out);
        }
        FreeLibrary(um);
    }

    /* webservices: WsDecodeUrl / WsEncodeUrl UTF-8 percent round-trip */
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "load webservices.dll");
    if (ws) {
        HRESULT (WINAPI *pCreateHeap)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *) =
            (void *)GetProcAddress(ws, "WsCreateHeap");
        void (WINAPI *pFreeHeap)(void *) = (void *)GetProcAddress(ws, "WsFreeHeap");
        HRESULT (WINAPI *pDec)(const MY_WS_STRING *, ULONG, void *, MY_WS_URL **, void *) =
            (void *)GetProcAddress(ws, "WsDecodeUrl");
        HRESULT (WINAPI *pEnc)(const MY_WS_URL *, ULONG, void *, MY_WS_STRING *, void *) =
            (void *)GetProcAddress(ws, "WsEncodeUrl");
        void *heap = NULL;
        if (pCreateHeap && pFreeHeap && pDec && pEnc && pCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK) {
            static const WCHAR wurl[] = L"http://example.com/a%20%C3%A4?k=1#f";
            MY_WS_STRING in_s = { (ULONG)wcslen(wurl), (WCHAR *)wurl };
            MY_WS_URL *du = NULL;
            CHECK(pDec(&in_s, 0, heap, &du, NULL) == S_OK && du != NULL, "WsDecodeUrl failed");
            if (du) {
                MY_WS_HTTP_URL *hu = (MY_WS_HTTP_URL *)du;
                CHECK(hu->path.length == 4 && hu->path.chars[0] == '/' && hu->path.chars[1] == 'a' &&
                      hu->path.chars[2] == ' ' && hu->path.chars[3] == 0x00E4,
                      "WsDecodeUrl UTF-8 path mismatch len=%lu", hu->path.length);
                MY_WS_STRING enc = { 0, NULL };
                CHECK(pEnc(du, 1 /* ZERO_TERMINATE */, heap, &enc, NULL) == S_OK &&
                      enc.chars && wcsstr(enc.chars, L"/a%20%C3%A4") != NULL,
                      "WsEncodeUrl UTF-8 round-trip mismatch");
            }
            pFreeHeap(heap);
        }
        FreeLibrary(ws);
    }

    /* cryptnet: file: URL percent-encoded NUL/control byte rejection */
    HMODULE cn = LoadLibraryA("cryptnet.dll");
    CHECK(cn != NULL, "load cryptnet.dll");
    if (cn) {
        BOOL (WINAPI *pRetr)(const char *, const char *, DWORD, DWORD, void **, void *, void *, void *, void *) =
            (void *)GetProcAddress(cn, "CryptRetrieveObjectByUrlA");
        if (pRetr) {
            void *obj = NULL;
            SetLastError(0);
            CHECK(!pRetr("file:///C:/a%00b.cer", (const char *)1, 0, 1000, &obj, NULL, NULL, NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "cryptnet %%00 rejection gle=%lu", GetLastError());
            SetLastError(0);
            CHECK(!pRetr("file:///C:/a%0Ab.cer", (const char *)1, 0, 1000, &obj, NULL, NULL, NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "cryptnet %%0A rejection gle=%lu", GetLastError());
        }
        FreeLibrary(cn);
    }

    /* winsqlite3: file: URI with percent-encoded space round-trip */
    HMODULE sq = LoadLibraryA("winsqlite3.dll");
    CHECK(sq != NULL, "load winsqlite3.dll");
    if (sq) {
        int (WINAPI *pOpenV2)(const char *, void **, int, const char *) = (void *)GetProcAddress(sq, "sqlite3_open_v2");
        int (WINAPI *pClose)(void *) = (void *)GetProcAddress(sq, "sqlite3_close");
        if (pOpenV2 && pClose) {
            char tmpa[MAX_PATH], dbf[MAX_PATH], uri[MAX_PATH + 32];
            GetTempPathA(MAX_PATH, tmpa);
            snprintf(dbf, sizeof dbf, "%sw1400 db %lu.sqlite", tmpa, GetCurrentProcessId());
            /* convert C:\...\w1400 db ... -> file:///C:/.../w1400%20db%20... */
            strcpy(uri, "file:///");
            size_t u = strlen(uri);
            for (const char *p = dbf; *p && u + 4 < sizeof uri; p++) {
                if (*p == '\\') uri[u++] = '/';
                else if (*p == ' ') { memcpy(uri + u, "%20", 3); u += 3; }
                else uri[u++] = *p;
            }
            uri[u] = 0;
            void *db = NULL;
            int rc = pOpenV2(uri, &db, 6 /* READWRITE|CREATE */ | 0x40 /* URI */, NULL);
            CHECK(rc == 0 && db != NULL, "winsqlite3 URI open rc=%d", rc);
            if (db) pClose(db);
            DeleteFileA(dbf);
        }
        FreeLibrary(sq);
    }
}

/* ---- 4. Hunt-3D P1-5 dib.h callers (msvfw32 + cursoricon) ---- */
static void test_dib_adoption(void)
{
    /* msvfw32: cvid accepts 8bpp query, rejects 4bpp after BEGIN, rejects overflow width */
    HMODULE vfw = LoadLibraryA("msvfw32.dll");
    CHECK(vfw != NULL, "load msvfw32.dll");
    if (vfw) {
        HANDLE (WINAPI *pOpen)(DWORD, DWORD, UINT) = (void *)GetProcAddress(vfw, "ICOpen");
        LRESULT (WINAPI *pClose)(HANDLE) = (void *)GetProcAddress(vfw, "ICClose");
        LRESULT (WINAPI *pSend)(HANDLE, UINT, DWORD_PTR, DWORD_PTR) = (void *)GetProcAddress(vfw, "ICSendMessage");
        DWORD (__cdecl *pDecomp)(HANDLE, DWORD, BITMAPINFOHEADER *, void *, BITMAPINFOHEADER *, void *) =
            (void *)GetProcAddress(vfw, "ICDecompress");
        if (pOpen && pClose && pSend && pDecomp) {
            DWORD fcc_vidc = mmioFOURCC('v','i','d','c');
            DWORD fcc_cvid = mmioFOURCC('c','v','i','d');
            HANDLE h = pOpen(fcc_vidc, fcc_cvid, 2 /* ICMODE_DECOMPRESS */);
            if (h) {
                BITMAPINFOHEADER in = { sizeof in, 8, 8, 1, 24, fcc_cvid, 16, 0, 0, 0, 0 };
                BITMAPINFOHEADER out8 = { sizeof out8, 8, 8, 1, 8, BI_RGB, 64, 0, 0, 0, 0 };
                BITMAPINFOHEADER out24 = { sizeof out24, 8, 8, 1, 24, BI_RGB, 192, 0, 0, 0, 0 };
                BITMAPINFOHEADER out4 = { sizeof out4, 8, 8, 1, 4, BI_RGB, 32, 0, 0, 0, 0 };
                BITMAPINFOHEADER huge = { sizeof huge, 0x20000, 0x20000, 1, 24, fcc_cvid, 16, 0, 0, 0, 0 };
                BYTE pkt[16] = { 0 }, dst[64] = { 0 };
                /* ICM_DECOMPRESS_QUERY = 0x4000 + 11, BEGIN = 0x4000 + 12, END = 0x4000 + 14 */
                CHECK(pSend(h, 0x400B, (DWORD_PTR)&in, (DWORD_PTR)&out8) == 0 /* ICERR_OK */,
                      "cvid 8bpp query must return ICERR_OK");
                CHECK(pSend(h, 0x400B, (DWORD_PTR)&huge, 0) == -2 /* ICERR_BADFORMAT */,
                      "cvid huge dims must return ICERR_BADFORMAT");
                CHECK(pSend(h, 0x400C, (DWORD_PTR)&in, (DWORD_PTR)&out24) == 0, "cvid BEGIN 24bpp");
                CHECK(pDecomp(h, 0, &in, pkt, &out4, dst) == (DWORD)-2 /* ICERR_BADFORMAT */,
                      "cvid 4bpp after BEGIN must return ICERR_BADFORMAT");
                pSend(h, 0x400E, 0, 0);
                pClose(h);
            }
        }
        FreeLibrary(vfw);
    }

    /* cursoricon: CreateIconFromResourceEx valid 4x4 32bpp DIB + truncated/overflow rejected */
    {
        struct { BITMAPINFOHEADER h; DWORD xor_px[16]; DWORD and_rows[4]; } ico;
        memset(&ico, 0, sizeof ico);
        ico.h.biSize = sizeof(BITMAPINFOHEADER);
        ico.h.biWidth = 4;
        ico.h.biHeight = 8; /* 2 * 4 */
        ico.h.biPlanes = 1;
        ico.h.biBitCount = 32;
        ico.xor_px[0] = 0xFF112233u;
        HICON hi = CreateIconFromResourceEx((PBYTE)&ico, sizeof ico, TRUE, 0x00030000, 4, 4, 0);
        CHECK(hi != NULL, "CreateIconFromResourceEx valid 4x4 32bpp failed gle=%lu", GetLastError());
        if (hi) DestroyIcon(hi);

        /* Truncated XOR buffer rejected cleanly */
        HICON bad1 = CreateIconFromResourceEx((PBYTE)&ico, sizeof(BITMAPINFOHEADER) + 8, TRUE, 0x00030000, 4, 4, 0);
        CHECK(bad1 == NULL, "truncated DIB icon should fail");
    }
}

int main(void)
{
    test_lowered_sp_attach();
    test_preexist_win11_parity();
    test_url_pct_callers();
    test_dib_adoption();
    if (g_fail) {
        printf("WAVE_1400_PREEXIST_URLPCT FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1400_PREEXIST_URLPCT OK\n");
    return 0;
}

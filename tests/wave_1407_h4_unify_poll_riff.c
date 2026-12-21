/*
 * Wave 1407 regression tests (Hunt-4D P0/P1 Unification & Active Bug Fixes +
 * Hunt-4E/4B Slot Allocators & FIFOs):
 *   1. winmm_wave: RIFF/WAVE parsing with odd-aligned preceding JUNK chunk (2-mod-4 fmt payload),
 *      16-byte PCM, 18-byte + cbSize WAVEFORMATEXTENSIBLE, truncated cbSize fallback
 *   2. signed-char >=0x80 bytes & locale-independent ASCII: security_sd, security_aclapi,
 *      richedit (Roman numbering), setupapi_inf (Unicode/ASCII INF fold), websocket (Base64 + header iequals)
 *   3. pipe: concurrent named-pipe Create/Connect/Wait/Read/Write exercising ns_lock rwlock + poll_eintr
 *   4. url_pct: winhttp WinHttpCreateUrl(ICU_ESCAPE) + WinHttpOpenRequest percent-escaping, shell32_fs
 *   5. dib: WIC CreateBitmap/Scaler + GDI+ GdipCreateBitmapFromGdiDib/RotateFlip + overflow rejection
 *   6. O(1) slot allocators: msi_api record handle churn, cfb IStorage stream churn, user32_ext accel ABA churn
 *   7. RtlNtStatusToDosError callers: BaseSetLastNTError, K32GetMappedFileNameW, GetProcessMitigationPolicy
 *      preserving RtlGetLastNtStatus() parity; LsaNtStatusToWinError not clobbering GetLastError()
 *   8. fd_io: version.dll GetFileVersionInfo + imagehlp.dll MapAndLoad/UnMapAndLoad
 *   9. ntdll_obj: concurrent NtCreateDirectoryObject/NtOpenDirectoryObject/NtQueryDirectoryObject rwlock stress
 *  10. seh/seh32: Add/RemoveVectoredExceptionHandler + exception dispatch via ScopedRdLock/ScopedWrLock
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <shellapi.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static WCHAR g_tmp[MAX_PATH];

static void init_tmp_dir(void)
{
    WCHAR base[MAX_PATH];
    GetTempPathW(MAX_PATH, base);
    wsprintfW(g_tmp, L"%swave1407_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmp, NULL);
}

static void delete_tree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH * 2];
    WIN32_FIND_DATAW fd;
    wsprintfW(pat, L"%s\\*", dir);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            WCHAR sub[MAX_PATH * 2];
            wsprintfW(sub, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) delete_tree_w(sub);
            else { SetFileAttributesW(sub, FILE_ATTRIBUTE_NORMAL); DeleteFileW(sub); }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

static void wr16(BYTE *p, WORD v) { p[0] = (BYTE)(v & 0xFF); p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

/* ================================================================== 1. winmm_wave RIFF/WAVE */
static void test_winmm_wav_parsing(void)
{
    /* Case A: preceding odd-sized JUNK chunk (size=1 -> padded to 2 => fmt payload at offset 30, 2 mod 4!)
     * with 18-byte PCM WAVEFORMATEX (cbSize=0) + 16 bytes of silence. */
    {
        BYTE wav[128];
        memset(wav, 0, sizeof wav);
        size_t o = 0;
        memcpy(wav + o, "RIFF", 4); o += 8;
        memcpy(wav + o, "WAVE", 4); o += 4;
        /* JUNK chunk of size 1 (+ 1 pad byte = 10 bytes total; next chunk at off=22, payload at off=30) */
        memcpy(wav + o, "JUNK", 4); wr32(wav + o + 4, 1); wav[o + 8] = 0x5A; wav[o + 9] = 0; o += 10;
        /* fmt  chunk (18 bytes: PCM 1ch 8000Hz 16-bit, cbSize=0) */
        memcpy(wav + o, "fmt ", 4); wr32(wav + o + 4, 18); o += 8;
        wr16(wav + o + 0, 1);       /* WAVE_FORMAT_PCM */
        wr16(wav + o + 2, 1);       /* nChannels */
        wr32(wav + o + 4, 8000);    /* nSamplesPerSec */
        wr32(wav + o + 8, 16000);   /* nAvgBytesPerSec */
        wr16(wav + o + 12, 2);      /* nBlockAlign */
        wr16(wav + o + 14, 16);     /* wBitsPerSample */
        wr16(wav + o + 16, 0);      /* cbSize */
        o += 18;
        /* data chunk (16 bytes = 1ms of silence) */
        memcpy(wav + o, "data", 4); wr32(wav + o + 4, 16); o += 8 + 16;
        wr32(wav + 4, (DWORD)(o - 8));

        BOOL ok = PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_NODEFAULT);
        CHECK(ok, "PlaySoundW odd-JUNK 2-mod-4 aligned 18B PCM WAV failed");
    }

    /* Case B: odd-aligned JUNK + 40-byte WAVEFORMATEXTENSIBLE (cbSize=22, KSDATAFORMAT_SUBTYPE_PCM) */
    {
        BYTE wav[160];
        memset(wav, 0, sizeof wav);
        size_t o = 0;
        memcpy(wav + o, "RIFF", 4); o += 8;
        memcpy(wav + o, "WAVE", 4); o += 4;
        memcpy(wav + o, "JUNK", 4); wr32(wav + o + 4, 1); wav[o + 8] = 0xAA; o += 10;
        memcpy(wav + o, "fmt ", 4); wr32(wav + o + 4, 40); o += 8;
        wr16(wav + o + 0, 0xFFFE);  /* WAVE_FORMAT_EXTENSIBLE */
        wr16(wav + o + 2, 2);       /* stereo */
        wr32(wav + o + 4, 44100);
        wr32(wav + o + 8, 44100 * 4);
        wr16(wav + o + 12, 4);
        wr16(wav + o + 14, 16);
        wr16(wav + o + 16, 22);     /* cbSize */
        wr16(wav + o + 18, 16);     /* wValidBitsPerSample */
        wr32(wav + o + 20, 3);      /* SPEAKER_FRONT_LEFT | RIGHT */
        /* KSDATAFORMAT_SUBTYPE_PCM = {00000001-0000-0010-8000-00aa00389b71} */
        static const BYTE pcm_sub[16] = {
            0x01,0x00,0x00,0x00, 0x00,0x00, 0x10,0x00,
            0x80,0x00, 0x00,0xaa,0x00,0x38,0x9b,0x71
        };
        memcpy(wav + o + 24, pcm_sub, 16);
        o += 40;
        memcpy(wav + o, "data", 4); wr32(wav + o + 4, 32); o += 8 + 32;
        wr32(wav + 4, (DWORD)(o - 8));

        BOOL ok = PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_NODEFAULT);
        CHECK(ok, "PlaySoundW odd-JUNK 2-mod-4 WAVEFORMATEXTENSIBLE failed");
    }

    /* Case C: 18-byte PCM chunk whose cbSize claims 100 (exceeds chunk -> safe 16-byte fallback) */
    {
        BYTE wav[128];
        memset(wav, 0, sizeof wav);
        size_t o = 0;
        memcpy(wav + o, "RIFF", 4); o += 8;
        memcpy(wav + o, "WAVE", 4); o += 4;
        memcpy(wav + o, "fmt ", 4); wr32(wav + o + 4, 18); o += 8;
        wr16(wav + o + 0, 1); wr16(wav + o + 2, 1); wr32(wav + o + 4, 8000);
        wr32(wav + o + 8, 16000); wr16(wav + o + 12, 2); wr16(wav + o + 14, 16);
        wr16(wav + o + 16, 100);    /* bogus cbSize > chunk size */
        o += 18;
        memcpy(wav + o, "data", 4); wr32(wav + o + 4, 16); o += 8 + 16;
        wr32(wav + 4, (DWORD)(o - 8));

        BOOL ok = PlaySoundW((LPCWSTR)wav, NULL, SND_MEMORY | SND_NODEFAULT);
        CHECK(ok, "PlaySoundW oversized cbSize fallback failed");
    }

    /* Case D: invalid RIFF returns FALSE cleanly */
    {
        BYTE bad[32] = "NOT_A_RIFF_FILE_012345678901234";
        BOOL ok = PlaySoundW((LPCWSTR)bad, NULL, SND_MEMORY | SND_NODEFAULT);
        CHECK(!ok, "PlaySoundW invalid RIFF should fail");
    }
    PlaySoundW(NULL, NULL, 0);
}

/* ================================================================== 2. Signed-char >=0x80 & ctype */
typedef BOOL (WINAPI *pfn_ConvertStringSDToSDA)(LPCSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);

static void test_security_sddl_high_bytes(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    pfn_ConvertStringSDToSDA pConv = adv ? (pfn_ConvertStringSDToSDA)GetProcAddress(adv, "ConvertStringSecurityDescriptorToSecurityDescriptorA") : NULL;
    CHECK(pConv != NULL, "ConvertStringSecurityDescriptorToSecurityDescriptorA missing");
    if (!pConv) return;

    PSECURITY_DESCRIPTOR sd = NULL;
    ULONG sz = 0;
    /* Valid hex rights in SDDL (security_sd.cpp sddl_num) */
    BOOL ok = pConv("D:(A;;0x1f01ff;;;WD)", 1, &sd, &sz);
    CHECK(ok && sd != NULL && sz >= 20, "SDDL valid hex rights failed: ok=%d gle=%lu", ok, (unsigned long)GetLastError());
    if (sd) { LocalFree(sd); sd = NULL; }

    /* High byte >=0x80 after hex digits in SDDL rights (must fail cleanly, zero signed-char UB) */
    ok = pConv("D:(A;;0x1\x80;;;WD)", 1, &sd, &sz);
    CHECK(!ok && sd == NULL, "SDDL high-byte in hex rights should fail cleanly");
    if (sd) { LocalFree(sd); sd = NULL; }

    /* Valid conditional ACE with hex literal (security_aclapi.cpp) */
    ok = pConv("D:(XA;;FA;;;WD;(@User.level == 0x1a))", 1, &sd, &sz);
    CHECK(ok && sd != NULL, "SDDL conditional ACE hex literal failed: ok=%d gle=%lu", ok, (unsigned long)GetLastError());
    if (sd) { LocalFree(sd); sd = NULL; }

    /* High byte >=0x80 inside conditional ACE hex literal (must fail cleanly) */
    ok = pConv("D:(XA;;FA;;;WD;(@User.level == 0x1\xfe))", 1, &sd, &sz);
    CHECK(!ok && sd == NULL, "SDDL conditional ACE high-byte hex literal should fail cleanly");
    if (sd) { LocalFree(sd); sd = NULL; }
}

static void test_richedit_roman(void)
{
    HMODULE re = LoadLibraryA("msftedit.dll");
    CHECK(re != NULL, "LoadLibrary(msftedit.dll) failed");
    if (!re) return;
    HWND hwnd = CreateWindowExW(0, L"RICHEDIT50W", L"One\r\nTwo\r\nThree\r\nFour",
                                WS_OVERLAPPEDWINDOW | ES_MULTILINE,
                                0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExW(RICHEDIT50W) failed");
    if (!hwnd) return;

    /* PARAFORMAT2 minimal layout (cbSize = 188) */
    struct {
        UINT cbSize;
        DWORD dwMask;
        WORD wNumbering;
        WORD wEffects;
        LONG dxStartIndent;
        LONG dxRightIndent;
        LONG dxOffset;
        WORD wAlignment;
        SHORT cTabCount;
        LONG rgxTabs[32];
        LONG dySpaceBefore;
        LONG dySpaceAfter;
        LONG dyLineSpacing;
        SHORT sStyle;
        BYTE bLineSpacingRule;
        BYTE bOutlineLevel;
        WORD wShadingWeight;
        WORD wShadingStyle;
        WORD wNumberingStart;
        WORD wNumberingStyle;
        WORD wNumberingTab;
        WORD wBorderSpace;
        WORD wBorderWidth;
        WORD wBorders;
    } pf2;
    memset(&pf2, 0, sizeof pf2);
    pf2.cbSize = sizeof pf2;
    pf2.dwMask = 0x00000020 /* PFM_NUMBERING */ | 0x00008000 /* PFM_NUMBERINGSTART */ | 0x00002000 /* PFM_NUMBERINGSTYLE */;
    pf2.wNumbering = 6; /* PFN_UCROMAN */
    pf2.wNumberingStart = 1;
    pf2.wNumberingStyle = 0x200; /* PFNS_PERIOD */
    SendMessageW(hwnd, WM_USER + 71 /* EM_SETPARAFORMAT */, 0, (LPARAM)&pf2);

    /* Force layout so para_label -> to_roman(n, true) runs */
    POINTL pt = { 0, 0 };
    SendMessageW(hwnd, WM_USER + 214 /* EM_POSFROMCHAR */, (WPARAM)&pt, 0);

    pf2.wNumbering = 5; /* PFN_LCROMAN */
    SendMessageW(hwnd, WM_USER + 71, 0, (LPARAM)&pf2);
    SendMessageW(hwnd, WM_USER + 214, (WPARAM)&pt, 0);

    memset(&pf2, 0, sizeof pf2);
    pf2.cbSize = sizeof pf2;
    SendMessageW(hwnd, WM_USER + 61 /* EM_GETPARAFORMAT */, 0, (LPARAM)&pf2);
    CHECK(pf2.wNumbering == 5, "RichEdit PFN_LCROMAN roundtrip got %u", (unsigned)pf2.wNumbering);
    DestroyWindow(hwnd);
}

typedef HANDLE (WINAPI *pfn_SetupOpenInfFileW)(LPCWSTR, LPCWSTR, DWORD, PUINT);
typedef void (WINAPI *pfn_SetupCloseInfFile)(HANDLE);
typedef struct { HANDLE Inf; HANDLE CurrentInf; UINT Section; UINT Line; } INFCONTEXT_T;
typedef BOOL (WINAPI *pfn_SetupFindFirstLineW)(HANDLE, LPCWSTR, LPCWSTR, INFCONTEXT_T *);
typedef BOOL (WINAPI *pfn_SetupGetStringFieldW)(INFCONTEXT_T *, DWORD, LPWSTR, DWORD, LPDWORD);

static void test_setupapi_inf_high_chars(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    pfn_SetupOpenInfFileW pOpen = sa ? (pfn_SetupOpenInfFileW)GetProcAddress(sa, "SetupOpenInfFileW") : NULL;
    pfn_SetupCloseInfFile pClose = sa ? (pfn_SetupCloseInfFile)GetProcAddress(sa, "SetupCloseInfFile") : NULL;
    pfn_SetupFindFirstLineW pFind = sa ? (pfn_SetupFindFirstLineW)GetProcAddress(sa, "SetupFindFirstLineW") : NULL;
    pfn_SetupGetStringFieldW pField = sa ? (pfn_SetupGetStringFieldW)GetProcAddress(sa, "SetupGetStringFieldW") : NULL;
    CHECK(pOpen && pClose && pFind && pField, "setupapi.dll INF exports missing");
    if (!pOpen || !pClose || !pFind || !pField) return;

    WCHAR path[MAX_PATH];
    wsprintfW(path, L"%s\\test_u16.inf", g_tmp);
    /* Write UTF-16LE BOM INF containing ASCII mixed case + non-ASCII >=0x80 code units */
    const WCHAR content[] =
        L"\xFEFF[Version]\r\n"
        L"Signature=\"$Windows NT$\"\r\n"
        L"[MySection_\x00C4]\r\n"
        L"KeyName_\x00DF = Value_1407\r\n";
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW INF failed");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, content, (DWORD)(wcslen(content) * sizeof(WCHAR)), &wr, NULL);
    CloseHandle(hf);

    UINT err_line = 0;
    HANDLE hinf = pOpen(path, NULL, 2 /* INF_STYLE_WIN4 */, &err_line);
    CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW failed gle=%lu err_line=%u", (unsigned long)GetLastError(), err_line);
    if (hinf != INVALID_HANDLE_VALUE) {
        INFCONTEXT_T ctx;
        memset(&ctx, 0, sizeof ctx);
        BOOL found = pFind(hinf, L"mysection_\x00C4", L"KEYNAME_\x00DF", &ctx);
        CHECK(found, "SetupFindFirstLineW case-folded ASCII + high-bit failed");
        if (found) {
            WCHAR val[64] = { 0 };
            BOOL got = pField(&ctx, 1, val, 64, NULL);
            CHECK(got && wcscmp(val, L"Value_1407") == 0, "SetupGetStringFieldW got '%ls'", val);
        }
        pClose(hinf);
    }
    DeleteFileW(path);
}

typedef struct { PCHAR pcName; ULONG ulNameLength; PCHAR pcValue; ULONG ulValueLength; } WS_HTTP_HEADER_T;
typedef HRESULT (WINAPI *pfn_WSCreateClient)(const void *, ULONG, HANDLE *);
typedef HRESULT (WINAPI *pfn_WSCreateServer)(const void *, ULONG, HANDLE *);
typedef HRESULT (WINAPI *pfn_WSBeginClientHS)(HANDLE, const char **, ULONG, const char **, ULONG, const WS_HTTP_HEADER_T *, ULONG, WS_HTTP_HEADER_T **, ULONG *);
typedef HRESULT (WINAPI *pfn_WSEndClientHS)(HANDLE, const WS_HTTP_HEADER_T *, ULONG, ULONG *, ULONG *, ULONG *);
typedef HRESULT (WINAPI *pfn_WSBeginServerHS)(HANDLE, const char *, const char **, ULONG, const WS_HTTP_HEADER_T *, ULONG, WS_HTTP_HEADER_T **, ULONG *);
typedef HRESULT (WINAPI *pfn_WSEndServerHS)(HANDLE);
typedef void (WINAPI *pfn_WSDeleteHandle)(HANDLE);

static void test_websocket_base64_and_iequals(void)
{
    HMODULE ws = LoadLibraryA("websocket.dll");
    pfn_WSCreateClient pCli = ws ? (pfn_WSCreateClient)GetProcAddress(ws, "WebSocketCreateClientHandle") : NULL;
    pfn_WSCreateServer pSrv = ws ? (pfn_WSCreateServer)GetProcAddress(ws, "WebSocketCreateServerHandle") : NULL;
    pfn_WSBeginClientHS pBCli = ws ? (pfn_WSBeginClientHS)GetProcAddress(ws, "WebSocketBeginClientHandshake") : NULL;
    pfn_WSEndClientHS pECli = ws ? (pfn_WSEndClientHS)GetProcAddress(ws, "WebSocketEndClientHandshake") : NULL;
    pfn_WSBeginServerHS pBSrv = ws ? (pfn_WSBeginServerHS)GetProcAddress(ws, "WebSocketBeginServerHandshake") : NULL;
    pfn_WSEndServerHS pESrv = ws ? (pfn_WSEndServerHS)GetProcAddress(ws, "WebSocketEndServerHandshake") : NULL;
    pfn_WSDeleteHandle pDel = ws ? (pfn_WSDeleteHandle)GetProcAddress(ws, "WebSocketDeleteHandle") : NULL;
    CHECK(pCli && pSrv && pBCli && pECli && pBSrv && pESrv && pDel, "websocket.dll exports missing");
    if (!pCli || !pSrv || !pBCli || !pECli || !pBSrv || !pESrv || !pDel) return;

    HANDLE hc = NULL, hs = NULL;
    CHECK(pCli(NULL, 0, &hc) == S_OK && hc != NULL, "WebSocketCreateClientHandle failed");
    CHECK(pSrv(NULL, 0, &hs) == S_OK && hs != NULL, "WebSocketCreateServerHandle failed");
    if (!hc || !hs) { if (hc) pDel(hc); if (hs) pDel(hs); return; }

    WS_HTTP_HEADER_T *cli_hdrs = NULL;
    ULONG cli_cnt = 0;
    HRESULT hr = pBCli(hc, NULL, 0, NULL, 0, NULL, 0, &cli_hdrs, &cli_cnt);
    CHECK(hr == S_OK && cli_cnt >= 3, "WebSocketBeginClientHandshake hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cli_cnt);

    /* Add Host header (required by RFC 6455 server handshake) + header with >=0x80 bytes to exercise iequals() */
    WS_HTTP_HEADER_T req_hdrs[16];
    ULONG nreq = cli_cnt < 14 ? cli_cnt : 14;
    for (ULONG i = 0; i < nreq; i++) req_hdrs[i] = cli_hdrs[i];
    char host_name[] = "Host";
    char host_val[] = "localhost";
    req_hdrs[nreq].pcName = host_name;
    req_hdrs[nreq].ulNameLength = (ULONG)strlen(host_name);
    req_hdrs[nreq].pcValue = host_val;
    req_hdrs[nreq].ulValueLength = (ULONG)strlen(host_val);
    nreq++;
    char hi_name[] = "X-High-\xC3\xA9";
    char hi_val[] = "Val-\xFF";
    req_hdrs[nreq].pcName = hi_name;
    req_hdrs[nreq].ulNameLength = (ULONG)strlen(hi_name);
    req_hdrs[nreq].pcValue = hi_val;
    req_hdrs[nreq].ulValueLength = (ULONG)strlen(hi_val);
    nreq++;

    WS_HTTP_HEADER_T *srv_hdrs = NULL;
    ULONG srv_cnt = 0;
    hr = pBSrv(hs, NULL, NULL, 0, req_hdrs, nreq, &srv_hdrs, &srv_cnt);
    CHECK(hr == S_OK && srv_cnt >= 3, "WebSocketBeginServerHandshake hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)srv_cnt);
    if (hr == S_OK) {
        hr = pECli(hc, srv_hdrs, srv_cnt, NULL, NULL, NULL);
        CHECK(hr == S_OK, "WebSocketEndClientHandshake failed hr=0x%08lx", (unsigned long)hr);
        CHECK(pESrv(hs) == S_OK, "WebSocketEndServerHandshake failed");
    }
    pDel(hs);
    pDel(hc);
}

/* ================================================================== 3. pipe concurrent ns_lock + poll_eintr */
typedef struct { WCHAR name[128]; int id; volatile LONG ok; } pipe_ctx_t;

static DWORD WINAPI pipe_client_thread(void *arg)
{
    pipe_ctx_t *c = (pipe_ctx_t *)arg;
    for (int iter = 0; iter < 8; iter++) {
        if (!WaitNamedPipeW(c->name, 5000)) return 1;
        HANDLE h = CreateFileW(c->name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_PIPE_BUSY) { iter--; Sleep(1); continue; }
            return 2;
        }
        DWORD msg = (DWORD)(0x14070000u + (c->id << 8) + iter), reply = 0, n = 0;
        if (!WriteFile(h, &msg, sizeof msg, &n, NULL) || n != sizeof msg) { CloseHandle(h); return 3; }
        if (!ReadFile(h, &reply, sizeof reply, &n, NULL) || n != sizeof reply || reply != (msg ^ 0x5A5A5A5Au)) {
            CloseHandle(h); return 4;
        }
        CloseHandle(h);
        InterlockedIncrement(&c->ok);
    }
    return 0;
}

static DWORD WINAPI pipe_server_thread(void *arg)
{
    pipe_ctx_t *c = (pipe_ctx_t *)arg;
    HANDLE h = CreateNamedPipeW(c->name, PIPE_ACCESS_DUPLEX,
                                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                4, 4096, 4096, 1000, NULL);
    if (h == INVALID_HANDLE_VALUE) return 10;
    for (int iter = 0; iter < 8; iter++) {
        BOOL conn = ConnectNamedPipe(h, NULL) || GetLastError() == ERROR_PIPE_CONNECTED;
        if (!conn) { CloseHandle(h); return 11; }
        DWORD msg = 0, n = 0;
        if (!ReadFile(h, &msg, sizeof msg, &n, NULL) || n != sizeof msg) { DisconnectNamedPipe(h); CloseHandle(h); return 12; }
        DWORD reply = msg ^ 0x5A5A5A5Au;
        if (!WriteFile(h, &reply, sizeof reply, &n, NULL) || n != sizeof reply) { DisconnectNamedPipe(h); CloseHandle(h); return 13; }
        FlushFileBuffers(h);
        DisconnectNamedPipe(h);
    }
    CloseHandle(h);
    return 0;
}

static void test_pipe_concurrent(void)
{
    pipe_ctx_t ctx[4];
    HANDLE srvs[4], clis[4];
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 4; i++) {
        memset(&ctx[i], 0, sizeof ctx[i]);
        wsprintfW(ctx[i].name, L"\\\\.\\pipe\\wave1407_pipe_%lu_%d", (unsigned long)pid, i);
        ctx[i].id = i;
        srvs[i] = CreateThread(NULL, 0, pipe_server_thread, &ctx[i], 0, NULL);
    }
    Sleep(20);
    for (int i = 0; i < 4; i++)
        clis[i] = CreateThread(NULL, 0, pipe_client_thread, &ctx[i], 0, NULL);
    WaitForMultipleObjects(4, clis, TRUE, 15000);
    WaitForMultipleObjects(4, srvs, TRUE, 15000);
    for (int i = 0; i < 4; i++) {
        DWORD se = 99, ce = 99;
        GetExitCodeThread(srvs[i], &se);
        GetExitCodeThread(clis[i], &ce);
        CHECK(se == 0 && ce == 0 && ctx[i].ok == 8,
              "pipe[%d] se=%lu ce=%lu ok=%ld", i, (unsigned long)se, (unsigned long)ce, (long)ctx[i].ok);
        CloseHandle(srvs[i]);
        CloseHandle(clis[i]);
    }
}

/* ================================================================== 4. url_pct (winhttp + shell32_fs) */
static void test_url_pct(void)
{
    URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.nScheme = INTERNET_SCHEME_HTTPS;
    uc.lpszHostName = (LPWSTR)L"example.invalid";
    uc.dwHostNameLength = (DWORD)wcslen(uc.lpszHostName);
    uc.nPort = 443;
    uc.lpszUrlPath = (LPWSTR)L"/a b/c%d#e<f>";
    uc.dwUrlPathLength = (DWORD)wcslen(uc.lpszUrlPath);

    WCHAR out[256] = { 0 };
    DWORD len = 256;
    BOOL ok = WinHttpCreateUrl(&uc, ICU_ESCAPE, out, &len);
    CHECK(ok && wcsstr(out, L"/a%20b/c%25d%23e%3Cf%3E") != NULL,
          "WinHttpCreateUrl(ICU_ESCAPE) got '%ls' ok=%d gle=%lu", out, ok, (unsigned long)GetLastError());

    /* WinHttpOpenRequest with WINHTTP_FLAG_ESCAPE_PERCENT and space */
    HINTERNET hs = WinHttpOpen(L"wave1407", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(hs != NULL, "WinHttpOpen failed");
    if (hs) {
        HINTERNET hc = WinHttpConnect(hs, L"127.0.0.1", 8080, 0);
        CHECK(hc != NULL, "WinHttpConnect failed");
        if (hc) {
            HINTERNET hr = WinHttpOpenRequest(hc, L"GET", L"/x y%z?q=1 2", NULL, NULL, NULL, 0x00000004u /* WINHTTP_FLAG_ESCAPE_PERCENT */);
            CHECK(hr != NULL, "WinHttpOpenRequest(ESCAPE_PERCENT) failed");
            if (hr) WinHttpCloseHandle(hr);
            WinHttpCloseHandle(hc);
        }
        WinHttpCloseHandle(hs);
    }

    /* shell32_fs: SHQueryRecycleBinW sanity */
    SHQUERYRBINFO rb;
    memset(&rb, 0, sizeof rb);
    rb.cbSize = sizeof rb;
    HRESULT shr = SHQueryRecycleBinW(L"C:\\", &rb);
    CHECK(shr == S_OK, "SHQueryRecycleBinW failed hr=0x%08lx", (unsigned long)shr);
}

/* ================================================================== 5. dib (WIC + GDI+) */
static const GUID CLSID_WICImagingFactory_T = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID IID_IWICImagingFactory_T  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID GUID_WICPixelFormat24bppBGR_T = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0c } };
static const GUID GUID_WICPixelFormat32bppBGRA_T = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };

typedef struct IWICBitmap_T IWICBitmap_T;
typedef struct IWICBitmapScaler_T IWICBitmapScaler_T;
typedef struct IWICImagingFactory_T IWICImagingFactory_T;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetSize)(void *, UINT *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetPixelFormat)(void *, GUID *);
    HRESULT (STDMETHODCALLTYPE *GetResolution)(void *, double *, double *);
    HRESULT (STDMETHODCALLTYPE *CopyPalette)(void *, void *);
    HRESULT (STDMETHODCALLTYPE *CopyPixels)(void *, const void *, UINT, UINT, BYTE *);
} IWICBitmapSource_Vtbl_T;

typedef struct {
    IWICBitmapSource_Vtbl_T base;
    HRESULT (STDMETHODCALLTYPE *Initialize)(void *, void *, UINT, UINT, UINT);
} IWICBitmapScaler_Vtbl_T;

struct IWICBitmap_T { IWICBitmapSource_Vtbl_T *lpVtbl; };
struct IWICBitmapScaler_T { IWICBitmapScaler_Vtbl_T *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG (STDMETHODCALLTYPE *Release)(void *);
    void *pad[8]; /* CreateDecoderFromFilename..CreateComponentEnumerator */
    HRESULT (STDMETHODCALLTYPE *CreateBitmapScaler)(void *, IWICBitmapScaler_T **);
    void *pad2[5]; /* Clipper..ColorContext */
    HRESULT (STDMETHODCALLTYPE *CreateBitmap)(void *, UINT, UINT, const GUID *, UINT, IWICBitmap_T **);
} IWICImagingFactory_Vtbl_T;

struct IWICImagingFactory_T { IWICImagingFactory_Vtbl_T *lpVtbl; };

typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_T;
typedef int (WINAPI *pfn_GdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput_T *, void *);
typedef void (WINAPI *pfn_GdiplusShutdown)(ULONG_PTR);
typedef int (WINAPI *pfn_GdipCreateBitmapFromGdiDib)(const BITMAPINFO *, void *, void **);
typedef int (WINAPI *pfn_GdipImageRotateFlip)(void *, int);
typedef int (WINAPI *pfn_GdipGetImageWidth)(void *, UINT *);
typedef int (WINAPI *pfn_GdipGetImageHeight)(void *, UINT *);
typedef int (WINAPI *pfn_GdipDisposeImage)(void *);

static void test_dib_wic_and_gdiplus(void)
{
    /* WIC CreateBitmap + odd-width stride + Scaler + overflow check */
    IWICImagingFactory_T *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory_T, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory_T, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(WICImagingFactory) hr=0x%08lx", (unsigned long)hr);
    if (fac) {
        IWICBitmap_T *bmp = NULL;
        hr = fac->lpVtbl->CreateBitmap(fac, 17, 13, &GUID_WICPixelFormat24bppBGR_T, 2 /* WICBitmapCacheOnLoad */, &bmp);
        CHECK(hr == S_OK && bmp != NULL, "WIC CreateBitmap(17x13x24bpp) hr=0x%08lx", (unsigned long)hr);
        if (bmp) {
            /* 17*24 bits = 408 -> DWORD-aligned stride = 52 */
            BYTE px[52 * 13];
            memset(px, 0xCC, sizeof px);
            hr = bmp->lpVtbl->CopyPixels(bmp, NULL, 52, sizeof px, px);
            CHECK(hr == S_OK && px[0] == 0, "WIC CopyPixels(17x13) hr=0x%08lx", (unsigned long)hr);

            IWICBitmapScaler_T *sc = NULL;
            hr = fac->lpVtbl->CreateBitmapScaler(fac, &sc);
            CHECK(hr == S_OK && sc != NULL, "WIC CreateBitmapScaler hr=0x%08lx", (unsigned long)hr);
            if (sc) {
                hr = sc->lpVtbl->Initialize(sc, bmp, 31, 19, 0 /* NearestNeighbor */);
                CHECK(hr == S_OK, "WIC Scaler Initialize(31x19) hr=0x%08lx", (unsigned long)hr);
                /* 31*3=93 -> stride 96 */
                BYTE spx[96 * 19];
                hr = sc->lpVtbl->base.CopyPixels(sc, NULL, 96, sizeof spx, spx);
                CHECK(hr == S_OK, "WIC Scaler CopyPixels(31x19) hr=0x%08lx", (unsigned long)hr);
                sc->lpVtbl->base.Release(sc);
            }
            bmp->lpVtbl->Release(bmp);
        }
        /* Overflow width must fail cleanly */
        IWICBitmap_T *ovf = NULL;
        hr = fac->lpVtbl->CreateBitmap(fac, 0x40000000u, 4, &GUID_WICPixelFormat32bppBGRA_T, 2, &ovf);
        CHECK(FAILED(hr) && ovf == NULL, "WIC CreateBitmap overflow should fail: hr=0x%08lx", (unsigned long)hr);
        fac->lpVtbl->Release(fac);
    }

    /* GDI+ GdipCreateBitmapFromGdiDib + RotateFlip + overflow rejection */
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    pfn_GdiplusStartup pStart = gp ? (pfn_GdiplusStartup)GetProcAddress(gp, "GdiplusStartup") : NULL;
    pfn_GdiplusShutdown pStop = gp ? (pfn_GdiplusShutdown)GetProcAddress(gp, "GdiplusShutdown") : NULL;
    pfn_GdipCreateBitmapFromGdiDib pDib = gp ? (pfn_GdipCreateBitmapFromGdiDib)GetProcAddress(gp, "GdipCreateBitmapFromGdiDib") : NULL;
    pfn_GdipImageRotateFlip pRot = gp ? (pfn_GdipImageRotateFlip)GetProcAddress(gp, "GdipImageRotateFlip") : NULL;
    pfn_GdipGetImageWidth pW = gp ? (pfn_GdipGetImageWidth)GetProcAddress(gp, "GdipGetImageWidth") : NULL;
    pfn_GdipGetImageHeight pH = gp ? (pfn_GdipGetImageHeight)GetProcAddress(gp, "GdipGetImageHeight") : NULL;
    pfn_GdipDisposeImage pDisp = gp ? (pfn_GdipDisposeImage)GetProcAddress(gp, "GdipDisposeImage") : NULL;
    CHECK(pStart && pStop && pDib && pRot && pW && pH && pDisp, "gdiplus.dll exports missing");
    if (pStart && pStop && pDib && pRot && pW && pH && pDisp) {
        ULONG_PTR tok = 0;
        GdiplusStartupInput_T in = { 1, NULL, FALSE, FALSE };
        if (pStart(&tok, &in, NULL) == 0) {
            BITMAPINFO bi;
            memset(&bi, 0, sizeof bi);
            bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bi.bmiHeader.biWidth = 7;
            bi.bmiHeader.biHeight = 5;
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 24;
            /* stride = ((7*24+31)/32)*4 = 24; 24*5 = 120 bytes */
            BYTE bits[120];
            memset(bits, 0x33, sizeof bits);
            void *img = NULL;
            int st = pDib(&bi, bits, &img);
            CHECK(st == 0 && img != NULL, "GdipCreateBitmapFromGdiDib(7x5x24) st=%d", st);
            if (img) {
                CHECK(pRot(img, 1 /* Rotate90FlipNone */) == 0, "GdipImageRotateFlip failed");
                UINT rw = 0, rh = 0;
                pW(img, &rw); pH(img, &rh);
                CHECK(rw == 5 && rh == 7, "GdipImageRotateFlip dims got %ux%u expected 5x7", rw, rh);
                pDisp(img);
            }
            /* Overflow DIB dimensions must fail cleanly */
            bi.bmiHeader.biWidth = 0x40000000;
            bi.bmiHeader.biHeight = 16;
            bi.bmiHeader.biBitCount = 32;
            img = NULL;
            st = pDib(&bi, bits, &img);
            CHECK(st != 0 && img == NULL, "GdipCreateBitmapFromGdiDib overflow should fail: st=%d", st);
            pStop(tok);
        }
    }
}

/* ================================================================== 6. O(1) slot allocators */
typedef ULONG (WINAPI *pfn_MsiCreateRecord)(UINT);
typedef UINT (WINAPI *pfn_MsiRecordSetInteger)(ULONG, UINT, int);
typedef int (WINAPI *pfn_MsiRecordGetInteger)(ULONG, UINT);
typedef UINT (WINAPI *pfn_MsiCloseHandle)(ULONG);
typedef UINT (WINAPI *pfn_MsiCloseAllHandles)(void);

static void test_slot_allocators_churn(void)
{
    /* 6a. msi_api free-list churn */
    HMODULE msi = LoadLibraryA("msi.dll");
    pfn_MsiCreateRecord pNew = msi ? (pfn_MsiCreateRecord)GetProcAddress(msi, "MsiCreateRecord") : NULL;
    pfn_MsiRecordSetInteger pSet = msi ? (pfn_MsiRecordSetInteger)GetProcAddress(msi, "MsiRecordSetInteger") : NULL;
    pfn_MsiRecordGetInteger pGet = msi ? (pfn_MsiRecordGetInteger)GetProcAddress(msi, "MsiRecordGetInteger") : NULL;
    pfn_MsiCloseHandle pClose = msi ? (pfn_MsiCloseHandle)GetProcAddress(msi, "MsiCloseHandle") : NULL;
    pfn_MsiCloseAllHandles pCloseAll = msi ? (pfn_MsiCloseAllHandles)GetProcAddress(msi, "MsiCloseAllHandles") : NULL;
    CHECK(pNew && pSet && pGet && pClose && pCloseAll, "msi.dll exports missing");
    if (pNew && pSet && pGet && pClose && pCloseAll) {
        ULONG hs[128];
        for (int i = 0; i < 128; i++) {
            hs[i] = pNew(2);
            pSet(hs[i], 1, 1000 + i);
        }
        /* Close even handles, reallocate 64 (reusing freed slots), verify values */
        for (int i = 0; i < 128; i += 2) CHECK(pClose(hs[i]) == 0, "MsiCloseHandle(%d) failed", i);
        for (int i = 0; i < 128; i += 2) {
            hs[i] = pNew(2);
            pSet(hs[i], 1, 2000 + i);
        }
        int bad = 0;
        for (int i = 0; i < 128; i++) {
            int want = (i & 1) ? (1000 + i) : (2000 + i);
            if (pGet(hs[i], 1) != want) bad++;
        }
        CHECK(bad == 0, "msi_api handle churn mismatch count=%d", bad);
        UINT left = pCloseAll();
        CHECK(left == 128, "MsiCloseAllHandles expected 128 got %u", left);
        /* Allocate again after CloseAllHandles to verify clean reset */
        ULONG h1 = pNew(1);
        CHECK(h1 != 0 && pClose(h1) == 0, "msi_api alloc after CloseAllHandles failed");
    }

    /* 6b. cfb IStorage directory entry free-list churn */
    {
        WCHAR stg_path[MAX_PATH];
        wsprintfW(stg_path, L"%s\\churn.stg", g_tmp);
        IStorage *stg = NULL;
        HRESULT hr = StgCreateDocfile(stg_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
        if (stg) {
            WCHAR sname[32];
            int ok_cnt = 0;
            for (int i = 0; i < 80; i++) {
                wsprintfW(sname, L"s_%03d", i);
                IStream *stm = NULL;
                if (stg->lpVtbl->CreateStream(stg, sname, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK) {
                    DWORD v = (DWORD)(0xA000 + i), wr = 0;
                    stm->lpVtbl->Write(stm, &v, sizeof v, &wr);
                    stm->lpVtbl->Release(stm);
                    ok_cnt++;
                }
            }
            CHECK(ok_cnt == 80, "cfb created %d/80 streams", ok_cnt);
            /* Destroy 40 even streams -> populates free_entries */
            for (int i = 0; i < 80; i += 2) {
                wsprintfW(sname, L"s_%03d", i);
                hr = stg->lpVtbl->DestroyElement(stg, sname);
                if (hr != S_OK) ok_cnt--;
            }
            CHECK(ok_cnt == 80, "cfb DestroyElement failed");
            /* Create 60 new streams -> reuses all 40 freed slots + grows directory */
            int ok2 = 0;
            for (int i = 100; i < 160; i++) {
                wsprintfW(sname, L"n_%03d", i);
                IStream *stm = NULL;
                if (stg->lpVtbl->CreateStream(stg, sname, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK) {
                    DWORD v = (DWORD)(0xB000 + i), wr = 0;
                    stm->lpVtbl->Write(stm, &v, sizeof v, &wr);
                    stm->lpVtbl->Release(stm);
                    ok2++;
                }
            }
            CHECK(ok2 == 60, "cfb re-created %d/60 streams", ok2);
            stg->lpVtbl->Commit(stg, STGC_DEFAULT);
            stg->lpVtbl->Release(stg);

            /* Reopen and verify all 40 surviving odd streams + 60 new streams */
            IStorage *stg2 = NULL;
            hr = StgOpenStorage(stg_path, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg2);
            CHECK(hr == S_OK && stg2 != NULL, "StgOpenStorage hr=0x%08lx", (unsigned long)hr);
            if (stg2) {
                int bad = 0;
                for (int i = 1; i < 80; i += 2) {
                    wsprintfW(sname, L"s_%03d", i);
                    IStream *stm = NULL;
                    DWORD v = 0, rd = 0;
                    if (stg2->lpVtbl->OpenStream(stg2, sname, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm) != S_OK ||
                        stm->lpVtbl->Read(stm, &v, sizeof v, &rd) != S_OK || v != (DWORD)(0xA000 + i)) bad++;
                    if (stm) stm->lpVtbl->Release(stm);
                }
                for (int i = 100; i < 160; i++) {
                    wsprintfW(sname, L"n_%03d", i);
                    IStream *stm = NULL;
                    DWORD v = 0, rd = 0;
                    if (stg2->lpVtbl->OpenStream(stg2, sname, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm) != S_OK ||
                        stm->lpVtbl->Read(stm, &v, sizeof v, &rd) != S_OK || v != (DWORD)(0xB000 + i)) bad++;
                    if (stm) stm->lpVtbl->Release(stm);
                }
                CHECK(bad == 0, "cfb reopen verification bad=%d", bad);
                stg2->lpVtbl->Release(stg2);
            }
        }
        DeleteFileW(stg_path);
    }

    /* 6c. user32_ext CreateAcceleratorTableW / DestroyAcceleratorTable free-list + ABA check */
    {
        HACCEL hs[200], stale[100];
        for (int i = 0; i < 200; i++) {
            ACCEL a = { FVIRTKEY, (WORD)('A' + (i % 26)), (WORD)(100 + i) };
            hs[i] = CreateAcceleratorTableW(&a, 1);
            CHECK(hs[i] != NULL, "CreateAcceleratorTableW[%d] failed", i);
        }
        for (int i = 0; i < 100; i++) {
            stale[i] = hs[i * 2];
            CHECK(DestroyAcceleratorTable(stale[i]), "DestroyAcceleratorTable[%d] failed", i);
        }
        /* Reallocate 150 (reusing all 100 freed slots with bumped generation + 50 new) */
        HACCEL hs2[150];
        for (int i = 0; i < 150; i++) {
            ACCEL a = { FVIRTKEY | FCONTROL, (WORD)('0' + (i % 10)), (WORD)(500 + i) };
            hs2[i] = CreateAcceleratorTableW(&a, 1);
        }
        int aba_fail = 0, live_fail = 0;
        for (int i = 0; i < 100; i++) {
            ACCEL tmp;
            if (CopyAcceleratorTableW(stale[i], &tmp, 1) != 0) aba_fail++;
        }
        for (int i = 0; i < 150; i++) {
            ACCEL tmp = { 0, 0, 0 };
            if (CopyAcceleratorTableW(hs2[i], &tmp, 1) != 1 || tmp.cmd != (WORD)(500 + i)) live_fail++;
            DestroyAcceleratorTable(hs2[i]);
        }
        for (int i = 1; i < 200; i += 2) DestroyAcceleratorTable(hs[i]);
        CHECK(aba_fail == 0, "user32_ext accel ABA stale handles accepted: %d", aba_fail);
        CHECK(live_fail == 0, "user32_ext accel live handle mismatch: %d", live_fail);
    }
}

/* ================================================================== 7. RtlNtStatusToDosError callers */
typedef LONG (WINAPI *pfn_RtlGetLastNtStatus)(void);
typedef DWORD (WINAPI *pfn_BaseSetLastNTError)(LONG);
typedef ULONG (WINAPI *pfn_LsaNtStatusToWinError)(LONG);
typedef DWORD (WINAPI *pfn_K32GetMappedFileNameW)(HANDLE, LPVOID, LPWSTR, DWORD);
typedef BOOL (WINAPI *pfn_GetProcessPreferredUILanguages)(DWORD, PULONG, PZZWSTR, PULONG);

static void test_ntstatus_last_status_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    pfn_RtlGetLastNtStatus pLastNt = nt ? (pfn_RtlGetLastNtStatus)GetProcAddress(nt, "RtlGetLastNtStatus") : NULL;
    pfn_BaseSetLastNTError pBaseSet = k32 ? (pfn_BaseSetLastNTError)GetProcAddress(k32, "BaseSetLastNTError") : NULL;
    pfn_LsaNtStatusToWinError pLsaConv = adv ? (pfn_LsaNtStatusToWinError)GetProcAddress(adv, "LsaNtStatusToWinError") : NULL;
    pfn_K32GetMappedFileNameW pMapName = k32 ? (pfn_K32GetMappedFileNameW)GetProcAddress(k32, "K32GetMappedFileNameW") : NULL;
    pfn_GetProcessPreferredUILanguages pUiLang = k32 ? (pfn_GetProcessPreferredUILanguages)GetProcAddress(k32, "GetProcessPreferredUILanguages") : NULL;

    CHECK(pLastNt && pBaseSet && pLsaConv && pMapName && pUiLang, "NTSTATUS parity exports missing");
    if (!pLastNt || !pBaseSet || !pLsaConv || !pMapName || !pUiLang) return;

    /* BaseSetLastNTError must set BOTH GetLastError and RtlGetLastNtStatus */
    DWORD dos = pBaseSet((LONG)0xC0000022u /* STATUS_ACCESS_DENIED */);
    CHECK(dos == ERROR_ACCESS_DENIED && GetLastError() == ERROR_ACCESS_DENIED &&
          (ULONG)pLastNt() == 0xC0000022u,
          "BaseSetLastNTError dos=%lu gle=%lu nt=0x%08lx",
          (unsigned long)dos, (unsigned long)GetLastError(), (unsigned long)pLastNt());

    /* LsaNtStatusToWinError must convert WITHOUT clobbering GetLastError */
    SetLastError(12345u);
    ULONG lsa_dos = pLsaConv((LONG)0xC0000034u /* STATUS_OBJECT_NAME_NOT_FOUND */);
    CHECK(lsa_dos == ERROR_FILE_NOT_FOUND && GetLastError() == 12345u,
          "LsaNtStatusToWinError dos=%lu gle=%lu", (unsigned long)lsa_dos, (unsigned long)GetLastError());

    /* K32GetMappedFileNameW with invalid handle must set both GetLastError and RtlGetLastNtStatus */
    pBaseSet(0);
    WCHAR buf[64];
    DWORD n = pMapName((HANDLE)(ULONG_PTR)0xDEAD, buf, buf, 64);
    CHECK(n == 0 && GetLastError() == ERROR_INVALID_HANDLE && (ULONG)pLastNt() == 0xC0000008u,
          "K32GetMappedFileNameW n=%lu gle=%lu nt=0x%08lx",
          (unsigned long)n, (unsigned long)GetLastError(), (unsigned long)pLastNt());

    /* GetProcessPreferredUILanguages with invalid flags must set both GetLastError and RtlGetLastNtStatus */
    pBaseSet(0);
    ULONG num = 0, cch = 0;
    BOOL ok = pUiLang(0xFFFFu, &num, NULL, &cch);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && (ULONG)pLastNt() == 0xC000000Du,
          "GetProcessPreferredUILanguages ok=%d gle=%lu nt=0x%08lx",
          ok, (unsigned long)GetLastError(), (unsigned long)pLastNt());
}

/* ================================================================== 8. version + imagehlp fd_io */
typedef struct {
    PSTR ModuleName;
    HANDLE hFile;
    PUCHAR MappedAddress;
    void *FileHeader;
    void *LastRvaSection;
    ULONG NumberOfSections;
    void *Sections;
    ULONG Characteristics;
    BOOLEAN fSystemImage;
    BOOLEAN fDOSImage;
    BOOLEAN fReadOnly;
    UCHAR Version;
    LIST_ENTRY Links;
    ULONG SizeOfImage;
} LOADED_IMAGE_T;
typedef BOOL (WINAPI *pfn_MapAndLoad)(PCSTR, PCSTR, LOADED_IMAGE_T *, BOOL, BOOL);
typedef BOOL (WINAPI *pfn_UnMapAndLoad)(LOADED_IMAGE_T *);

static void test_version_and_imagehlp(void)
{
    DWORD dummy = 0;
    DWORD vsz = GetFileVersionInfoSizeW(L"kernel32.dll", &dummy);
    CHECK(vsz > 0, "GetFileVersionInfoSizeW(kernel32.dll) failed gle=%lu", (unsigned long)GetLastError());
    if (vsz > 0) {
        void *vbuf = malloc(vsz);
        CHECK(vbuf && GetFileVersionInfoW(L"kernel32.dll", 0, vsz, vbuf), "GetFileVersionInfoW failed");
        VS_FIXEDFILEINFO *ffi = NULL;
        UINT flen = 0;
        CHECK(vbuf && VerQueryValueW(vbuf, L"\\", (void **)&ffi, &flen) && ffi && ffi->dwSignature == 0xFEEF04BDu,
              "VerQueryValueW kernel32.dll failed");
        free(vbuf);
    }

    HMODULE ih = LoadLibraryA("imagehlp.dll");
    pfn_MapAndLoad pMap = ih ? (pfn_MapAndLoad)GetProcAddress(ih, "MapAndLoad") : NULL;
    pfn_UnMapAndLoad pUnmap = ih ? (pfn_UnMapAndLoad)GetProcAddress(ih, "UnMapAndLoad") : NULL;
    CHECK(pMap && pUnmap, "imagehlp.dll MapAndLoad/UnMapAndLoad missing");
    if (pMap && pUnmap) {
        char self[MAX_PATH] = { 0 };
        DWORD n = GetModuleFileNameA(NULL, self, MAX_PATH);
        CHECK(n > 0, "GetModuleFileNameA failed");
        if (n > 0) {
            LOADED_IMAGE_T li;
            memset(&li, 0, sizeof li);
            BOOL ok = pMap(self, NULL, &li, FALSE, TRUE);
            CHECK(ok && li.MappedAddress != NULL && li.SizeOfImage > 0,
                  "MapAndLoad(%s) failed gle=%lu", self, (unsigned long)GetLastError());
            if (ok) CHECK(pUnmap(&li), "UnMapAndLoad failed");
        }
    }
}

/* ================================================================== 9. ntdll_obj concurrent rwlock */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_T;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_T *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OA_T;
typedef LONG (WINAPI *pfn_NtCreateDirectoryObject)(HANDLE *, ACCESS_MASK, OA_T *);
typedef LONG (WINAPI *pfn_NtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, OA_T *);
typedef LONG (WINAPI *pfn_NtQueryDirectoryObject)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
typedef LONG (WINAPI *pfn_NtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, OA_T *, USTR_T *);
typedef LONG (WINAPI *pfn_NtClose)(HANDLE);

typedef struct {
    WCHAR root_dir[128];
    int tid;
    volatile LONG ok;
} obj_ctx_t;

static DWORD WINAPI ntdll_obj_worker(void *arg)
{
    obj_ctx_t *c = (obj_ctx_t *)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateDirectoryObject pCreateDir = (pfn_NtCreateDirectoryObject)GetProcAddress(nt, "NtCreateDirectoryObject");
    pfn_NtOpenDirectoryObject pOpenDir = (pfn_NtOpenDirectoryObject)GetProcAddress(nt, "NtOpenDirectoryObject");
    pfn_NtQueryDirectoryObject pQueryDir = (pfn_NtQueryDirectoryObject)GetProcAddress(nt, "NtQueryDirectoryObject");
    pfn_NtCreateSymbolicLinkObject pCreateLink = (pfn_NtCreateSymbolicLinkObject)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    pfn_NtClose pClose = (pfn_NtClose)GetProcAddress(nt, "NtClose");

    USTR_T rus;
    rus.Buffer = c->root_dir;
    rus.Length = (USHORT)(wcslen(c->root_dir) * sizeof(WCHAR));
    rus.MaximumLength = rus.Length + sizeof(WCHAR);
    OA_T roa = { sizeof(OA_T), NULL, &rus, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };

    for (int i = 0; i < 40; i++) {
        HANDLE hr = NULL;
        if (pOpenDir(&hr, 0x000F /* DIRECTORY_ALL_ACCESS */, &roa) != 0 || !hr) return 1;

        WCHAR sub[64];
        wsprintfW(sub, L"sub_%d_%d", c->tid, i);
        USTR_T sus = { (USHORT)(wcslen(sub) * 2), (USHORT)(wcslen(sub) * 2 + 2), sub };
        OA_T soa = { sizeof(OA_T), hr, &sus, 0x40, NULL, NULL };
        HANDLE hs = NULL;
        if (pCreateDir(&hs, 0x000F, &soa) != 0 || !hs) { pClose(hr); return 2; }

        WCHAR lname[64];
        wsprintfW(lname, L"lnk_%d_%d", c->tid, i);
        USTR_T lus = { (USHORT)(wcslen(lname) * 2), (USHORT)(wcslen(lname) * 2 + 2), lname };
        WCHAR tgt[] = L"\\BaseNamedObjects";
        USTR_T tus = { (USHORT)(wcslen(tgt) * 2), (USHORT)(wcslen(tgt) * 2 + 2), tgt };
        OA_T loa = { sizeof(OA_T), hs, &lus, 0x40, NULL, NULL };
        HANDLE hl = NULL;
        if (pCreateLink(&hl, 0xF0001, &loa, &tus) != 0 || !hl) { pClose(hs); pClose(hr); return 3; }

        BYTE qbuf[512];
        ULONG ctx = 0, retlen = 0;
        LONG qst = pQueryDir(hr, qbuf, sizeof qbuf, FALSE, TRUE, &ctx, &retlen);
        if (qst < 0 && (ULONG)qst != 0x8000001Au /* STATUS_NO_MORE_ENTRIES */ && (ULONG)qst != 0x00000105u /* STATUS_MORE_ENTRIES */) {
            pClose(hl); pClose(hs); pClose(hr); return 4;
        }
        pClose(hl);
        pClose(hs);
        pClose(hr);
        InterlockedIncrement(&c->ok);
    }
    return 0;
}

static void test_ntdll_obj_concurrent(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateDirectoryObject pCreateDir = (pfn_NtCreateDirectoryObject)GetProcAddress(nt, "NtCreateDirectoryObject");
    pfn_NtClose pClose = (pfn_NtClose)GetProcAddress(nt, "NtClose");
    CHECK(pCreateDir && pClose, "NtCreateDirectoryObject missing");
    if (!pCreateDir || !pClose) return;

    WCHAR root_name[128];
    wsprintfW(root_name, L"\\BaseNamedObjects\\wave1407_root_%lu", (unsigned long)GetCurrentProcessId());
    USTR_T us = { (USHORT)(wcslen(root_name) * 2), (USHORT)(wcslen(root_name) * 2 + 2), root_name };
    OA_T oa = { sizeof(OA_T), NULL, &us, 0x40, NULL, NULL };
    HANDLE hroot = NULL;
    LONG st = pCreateDir(&hroot, 0x000F, &oa);
    CHECK(st == 0 && hroot != NULL, "NtCreateDirectoryObject(root) st=0x%08lx", (unsigned long)st);
    if (st != 0 || !hroot) return;

    obj_ctx_t ctx[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        memset(&ctx[i], 0, sizeof ctx[i]);
        wcscpy(ctx[i].root_dir, root_name);
        ctx[i].tid = i;
        th[i] = CreateThread(NULL, 0, ntdll_obj_worker, &ctx[i], 0, NULL);
    }
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0 && ctx[i].ok == 40, "ntdll_obj worker[%d] ec=%lu ok=%ld", i, (unsigned long)ec, (long)ctx[i].ok);
        CloseHandle(th[i]);
    }
    pClose(hroot);
}

/* ================================================================== 10. SEH VEH rwlock */
static volatile LONG g_veh_hits = 0;
static LONG CALLBACK test_veh_handler(PEXCEPTION_POINTERS ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE1407001u) {
        InterlockedIncrement(&g_veh_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_veh_rwlock(void)
{
    PVOID h = AddVectoredExceptionHandler(1, test_veh_handler);
    CHECK(h != NULL, "AddVectoredExceptionHandler failed");
    if (!h) return;
    RaiseException(0xE1407001u, 0, 0, NULL);
    CHECK(g_veh_hits == 1, "VEH handler hits expected 1 got %ld", (long)g_veh_hits);
    CHECK(RemoveVectoredExceptionHandler(h) != 0, "RemoveVectoredExceptionHandler failed");
    CHECK(RemoveVectoredExceptionHandler(h) == 0, "double RemoveVectoredExceptionHandler should return 0");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_tmp_dir();

    test_winmm_wav_parsing();
    test_security_sddl_high_bytes();
    test_richedit_roman();
    test_setupapi_inf_high_chars();
    test_websocket_base64_and_iequals();
    test_pipe_concurrent();
    test_url_pct();
    test_dib_wic_and_gdiplus();
    test_slot_allocators_churn();
    test_ntstatus_last_status_parity();
    test_version_and_imagehlp();
    test_ntdll_obj_concurrent();
    test_veh_rwlock();

    delete_tree_w(g_tmp);
    CoUninitialize();

    printf("wave_1407_h4_unify_poll_riff: %ld passed, %ld failed\n", (long)g_pass, (long)g_fail);
    if (g_fail == 0) {
        printf("WAVE_1407_H4_UNIFY_POLL_RIFF OK\n");
        return 0;
    }
    return 1;
}

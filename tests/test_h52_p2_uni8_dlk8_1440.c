/*
 * Focused regression test for Bug Hunt 52 Wave w-h52-p2-uni8-dlk8:
 *   1. H52-UNI-08 deep directory trees (>150 levels): attrib.exe /S + advpack!DelNodeW
 *   2. H52-UNI-08 deep window trees (>150 levels): UpdateWindow/RedrawWindow + layered child at depth 160
 *   3. H52-UNI-08 deep ASN.1 BER indefinite-length & constructed OCTET STRING (>150 levels)
 *   4. H52-UNI-08 deep SDDL conditional ACE parens & composites (>150 levels)
 *   5. H52-UNI-08 deep ICU MessageFormat nesting (>150 levels)
 *   6. H52-UNI-08 deep CMD.exe nested blocks & pipe (>150 levels)
 *   7. H52-UNI-08 deep MSI formatted string (>150 levels)
 *   8. H52-UNI-08 deep NDR pointer chain (>150 levels) + cyclic FC_RP rejection
 *   9. H52-DLK-08 TerminateThread waiter cleanup: shlwapi_misc (SetProcessReference),
 *      iocp (tt_sio_wait_out on sync pipe CloseHandle), pipe (CancelIoEx)
 *  10. Aion 2 trace fast-path siblings: WSASend past 200-line budget under TITANIA_DEBUG=2
 *      and SetWindowTextW past 500-call trace cap.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <rpcndr.h>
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

/* ---- 1. Deep directory tree (>150 levels): attrib.exe /S + advpack!DelNodeW ---- */

static void test_deep_dir_tree(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp);
    CHECK(tlen > 0 && tlen < MAX_PATH, "GetTempPathW");
    if (!tlen) return;

    WCHAR root[MAX_PATH + 64];
    swprintf(root, MAX_PATH + 64, L"%sh52_deep_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(root, NULL);

    /* Build 160 nested directories using extended-length \\?\ path. */
    enum { DEPTH = 160 };
    size_t cap = 4096;
    WCHAR *path = (WCHAR *)malloc(cap * sizeof(WCHAR));
    CHECK(path != NULL, "malloc deep path");
    if (!path) return;

    swprintf(path, cap, L"\\\\?\\%ls", root);
    size_t len = wcslen(path);
    int created = 0;
    for (int i = 0; i < DEPTH; i++) {
        if (len + 16 >= cap) {
            cap *= 2;
            path = (WCHAR *)realloc(path, cap * sizeof(WCHAR));
            if (!path) return;
        }
        wcscat(path, L"\\d");
        len += 2;
        if (CreateDirectoryW(path, NULL) || GetLastError() == ERROR_ALREADY_EXISTS)
            created++;
    }
    CHECK(created == DEPTH, "created %d/%d nested dirs", created, DEPTH);

    WCHAR *leaf = (WCHAR *)malloc((len + 32) * sizeof(WCHAR));
    if (leaf) {
        swprintf(leaf, len + 32, L"%ls\\leaf.txt", path);
        HANDLE hf = CreateFileW(leaf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create leaf at depth %d (gle=%lu)", DEPTH, (unsigned long)GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "ok", 2, &wr, NULL);
            CloseHandle(hf);
        }

        /* Run attrib.exe /S on root looking for leaf.txt (previously stopped at depth 64). */
        WCHAR cmdline[MAX_PATH + 128];
        swprintf(cmdline, MAX_PATH + 128, L"attrib.exe /S \"%ls\\leaf.txt\"", root);
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        HANDLE rd = NULL, wr = NULL;
        CHECK(CreatePipe(&rd, &wr, &sa, 0), "CreatePipe for attrib");
        if (rd && wr) {
            SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
            STARTUPINFOW si;
            memset(&si, 0, sizeof(si));
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdOutput = wr;
            si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
            PROCESS_INFORMATION pi;
            memset(&pi, 0, sizeof(pi));
            BOOL ok = CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
            CloseHandle(wr);
            CHECK(ok, "CreateProcessW attrib.exe /S (gle=%lu)", (unsigned long)GetLastError());
            char out[8192];
            DWORD total = 0, got = 0;
            while (total + 1 < sizeof(out) && ReadFile(rd, out + total, (DWORD)(sizeof(out) - 1 - total), &got, NULL) && got > 0)
                total += got;
            out[total] = '\0';
            CloseHandle(rd);
            if (ok) {
                WaitForSingleObject(pi.hProcess, 15000);
                DWORD ec = 99;
                GetExitCodeProcess(pi.hProcess, &ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                CHECK(ec == 0 && strstr(out, "leaf.txt") != NULL,
                      "attrib.exe /S at depth %d ec=%lu out=%.120s", DEPTH, (unsigned long)ec, out);
            }
        }
        free(leaf);
    }
    free(path);

    /* Delete entire 160-deep tree via advpack!DelNodeW (previously failed at depth 32). */
    HMODULE hAdv = LoadLibraryA("advpack.dll");
    CHECK(hAdv != NULL, "LoadLibrary advpack.dll");
    if (hAdv) {
        typedef HRESULT (WINAPI *pDelNodeW)(const WCHAR *, DWORD);
        pDelNodeW fnDel = (pDelNodeW)(void *)GetProcAddress(hAdv, "DelNodeW");
        CHECK(fnDel != NULL, "GetProcAddress DelNodeW");
        if (fnDel) {
            HRESULT hr = fnDel(root, 0);
            CHECK(hr == S_OK, "DelNodeW(depth=%d) hr=0x%08lx", DEPTH, (unsigned long)hr);
            DWORD attr = GetFileAttributesW(root);
            CHECK(attr == INVALID_FILE_ATTRIBUTES, "root still exists after DelNodeW (attr=0x%lx)", (unsigned long)attr);
        }
        FreeLibrary(hAdv);
    }
}

/* ---- 2. Deep window tree (>150 levels): UpdateWindow + SetWindowTextW trace cap ---- */

static int g_leaf_paints = 0;
static HWND g_leaf_hwnd = NULL;

static LRESULT CALLBACK deep_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        if (h == g_leaf_hwnd) g_leaf_paints++;
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_deep_window_tree(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = deep_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H52DeepWinCls";
    RegisterClassW(&wc);

    HWND root = CreateWindowExW(0, wc.lpszClassName, L"root",
                                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE,
                                10, 10, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(root != NULL, "CreateWindowExW root");
    if (!root) return;

    enum { DEPTH = 160 };
    HWND cur = root;
    for (int i = 0; i < DEPTH; i++) {
        HWND child = CreateWindowExW(0, wc.lpszClassName, L"c",
                                     WS_CHILD | WS_CLIPCHILDREN | WS_VISIBLE,
                                     0, 0, 100, 100, cur, NULL, wc.hInstance, NULL);
        if (!child) {
            CHECK(0, "CreateWindowExW child at depth %d failed (gle=%lu)", i, (unsigned long)GetLastError());
            break;
        }
        cur = child;
    }
    g_leaf_hwnd = cur;
    g_leaf_paints = 0;

    /* Validate root, then invalidate only leaf at depth 160 and call RedrawWindow/UpdateWindow. */
    ValidateRect(root, NULL);
    InvalidateRect(g_leaf_hwnd, NULL, TRUE);
    RedrawWindow(root, NULL, NULL, RDW_UPDATENOW | RDW_ALLCHILDREN);
    CHECK(g_leaf_paints >= 1, "deep child at depth %d painted (%d)", DEPTH, g_leaf_paints);

    /* Also exercise GetDC/ReleaseDC on a depth-160 child (walks tt_window_draws_nowhere). */
    HDC dc = GetDC(g_leaf_hwnd);
    CHECK(dc != NULL, "GetDC on depth-%d child", DEPTH);
    if (dc) ReleaseDC(g_leaf_hwnd, dc);

    /* Exercise SetWindowTextW past 500-call trace cap (user32_geom.cpp swt_n fast-check). */
    for (int i = 0; i < 600; i++)
        SetWindowTextW(root, L"h52_swt_cap_test");

    DestroyWindow(root);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ---- 3. Deep ASN.1 BER indefinite-length & constructed OCTET STRING (>150 levels) ---- */

static void test_deep_asn1(void)
{
    HMODULE hCr = LoadLibraryA("crypt32.dll");
    CHECK(hCr != NULL, "LoadLibrary crypt32.dll");
    if (!hCr) return;
    typedef BOOL (WINAPI *pDec)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);
    pDec fnDec = (pDec)(void *)GetProcAddress(hCr, "CryptDecodeObjectEx");
    CHECK(fnDec != NULL, "GetProcAddress CryptDecodeObjectEx");
    if (!fnDec) { FreeLibrary(hCr); return; }

    enum { DEPTH = 160 };
    /* 160 nested constructed indefinite-length OCTET STRINGs wrapping primitive OCTET STRING "TEST". */
    size_t sz = DEPTH * 2 + 6 + DEPTH * 2;
    BYTE *ber = (BYTE *)malloc(sz);
    CHECK(ber != NULL, "malloc ber");
    if (ber) {
        size_t o = 0;
        for (int i = 0; i < DEPTH; i++) { ber[o++] = 0x24; ber[o++] = 0x80; }
        ber[o++] = 0x04; ber[o++] = 0x04;
        ber[o++] = 'T'; ber[o++] = 'E'; ber[o++] = 'S'; ber[o++] = 'T';
        for (int i = 0; i < DEPTH; i++) { ber[o++] = 0x00; ber[o++] = 0x00; }

        BYTE out[256];
        DWORD out_sz = sizeof(out);
        BOOL ok = fnDec(1 /* X509_ASN_ENCODING */, (LPCSTR)(uintptr_t)25 /* X509_OCTET_STRING */,
                        ber, (DWORD)o, 0, NULL, out, &out_sz);
        CHECK(ok, "CryptDecodeObjectEx depth=%d failed (gle=0x%lx)", DEPTH, (unsigned long)GetLastError());
        if (ok) {
            struct { DWORD cbData; BYTE *pbData; } *blob = (void *)out;
            CHECK(blob->cbData == 4 && memcmp(blob->pbData, "TEST", 4) == 0,
                  "decoded ASN.1 octet payload mismatch (len=%lu)", (unsigned long)blob->cbData);
        }
        free(ber);
    }
    FreeLibrary(hCr);
}

/* ---- 4. Deep SDDL conditional ACE parens & composites (>150 levels) ---- */

static void test_deep_sddl(void)
{
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL, "LoadLibrary advapi32.dll");
    if (!hAdv) return;
    typedef BOOL (WINAPI *pStrToSd)(LPCSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);
    typedef BOOL (WINAPI *pSdToStr)(PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, LPSTR *, PULONG);
    pStrToSd fnToSd = (pStrToSd)(void *)GetProcAddress(hAdv, "ConvertStringSecurityDescriptorToSecurityDescriptorA");
    pSdToStr fnToStr = (pSdToStr)(void *)GetProcAddress(hAdv, "ConvertSecurityDescriptorToStringSecurityDescriptorA");
    CHECK(fnToSd && fnToStr, "GetProcAddress SDDL functions");
    if (fnToSd && fnToStr) {
        enum { DEPTH = 160 };
        size_t cap = DEPTH * 4 + 256;
        char *sddl = (char *)malloc(cap);
        if (sddl) {
            /* Deep parentheses AND deep nested composite literals. */
            size_t o = 0;
            o += (size_t)sprintf(sddl + o, "D:(XA;;FA;;;WD;");
            for (int i = 0; i < DEPTH; i++) sddl[o++] = '(';
            o += (size_t)sprintf(sddl + o, "@User.x == ");
            for (int i = 0; i < DEPTH; i++) sddl[o++] = '{';
            sddl[o++] = '1';
            for (int i = 0; i < DEPTH; i++) sddl[o++] = '}';
            for (int i = 0; i < DEPTH; i++) sddl[o++] = ')';
            sddl[o++] = ')';
            sddl[o] = '\0';

            PSECURITY_DESCRIPTOR sd = NULL;
            ULONG sd_len = 0;
            BOOL ok1 = fnToSd(sddl, 1 /* SDDL_REVISION_1 */, &sd, &sd_len);
            CHECK(ok1 && sd != NULL, "ConvertStringSecurityDescriptorToSecurityDescriptorA depth=%d (gle=%lu)",
                  DEPTH, (unsigned long)GetLastError());
            if (ok1 && sd) {
                LPSTR back = NULL;
                ULONG blen = 0;
                BOOL ok2 = fnToStr(sd, 1, DACL_SECURITY_INFORMATION, &back, &blen);
                CHECK(ok2 && back != NULL && strstr(back, "@User.x") != NULL,
                      "ConvertSecurityDescriptorToStringSecurityDescriptorA depth=%d (gle=%lu)",
                      DEPTH, (unsigned long)GetLastError());
                if (back) LocalFree(back);
                LocalFree(sd);
            }
            free(sddl);
        }
    }
    FreeLibrary(hAdv);
}

/* ---- 5. Deep ICU MessageFormat nesting (>150 levels) ---- */

static void test_deep_icu(void)
{
    HMODULE hIcu = LoadLibraryA("icu.dll");
    if (!hIcu) return;
    typedef int32_t (__cdecl *pFmtMsg)(const char *, const WCHAR *, int32_t, WCHAR *, int32_t, int32_t *, ...);
    pFmtMsg fnFmt = (pFmtMsg)(void *)GetProcAddress(hIcu, "u_formatMessage");
    CHECK(fnFmt != NULL, "GetProcAddress icu!u_formatMessage");
    if (fnFmt) {
        enum { DEPTH = 160 };
        size_t cap = DEPTH * 20 + 64;
        WCHAR *pat = (WCHAR *)malloc(cap * sizeof(WCHAR));
        if (pat) {
            pat[0] = 0;
            for (int i = 0; i < DEPTH; i++) wcscat(pat, L"{0,select,a{");
            wcscat(pat, L"v={1,number,integer}");
            for (int i = 0; i < DEPTH; i++) wcscat(pat, L"}other{x}}");
            WCHAR out[128] = {0};
            int32_t err = 0;
            int32_t r = fnFmt("en_US", pat, -1, out, 128, &err, L"a", 42);
            CHECK(err <= 0 && r > 0 && wcscmp(out, L"v=42") == 0,
                  "icu u_formatMessage depth=%d err=%d r=%d out=%ls", DEPTH, (int)err, (int)r, out);
            free(pat);
        }
    }
    FreeLibrary(hIcu);
}

/* ---- 6. Deep CMD.exe nested blocks (>150 levels) ---- */

static void test_deep_cmd(void)
{
    enum { DEPTH = 160 };
    size_t cap = DEPTH * 2 + 128;
    WCHAR *cmd = (WCHAR *)malloc(cap * sizeof(WCHAR));
    if (!cmd) return;
    wcscpy(cmd, L"cmd.exe /c \"");
    for (int i = 0; i < DEPTH; i++) wcscat(cmd, L"(");
    wcscat(cmd, L"echo CMD_DEEP_160");
    for (int i = 0; i < DEPTH; i++) wcscat(cmd, L")");
    wcscat(cmd, L" | findstr CMD_DEEP_160\"");

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    CHECK(CreatePipe(&rd, &wr, &sa, 0), "CreatePipe for cmd");
    if (rd && wr) {
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = wr;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CloseHandle(wr);
        CHECK(ok, "CreateProcessW cmd.exe depth=%d (gle=%lu)", DEPTH, (unsigned long)GetLastError());
        char out[1024];
        DWORD total = 0, got = 0;
        while (total + 1 < sizeof(out) && ReadFile(rd, out + total, (DWORD)(sizeof(out) - 1 - total), &got, NULL) && got > 0)
            total += got;
        out[total] = '\0';
        CloseHandle(rd);
        if (ok) {
            WaitForSingleObject(pi.hProcess, 15000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CHECK(ec == 0 && strstr(out, "CMD_DEEP_160") != NULL,
                  "cmd.exe nested blocks depth=%d ec=%lu out=%.120s", DEPTH, (unsigned long)ec, out);
        }
    }
    free(cmd);
}

/* ---- 7. Deep MSI formatted string (>150 levels) ---- */

static void test_deep_msi(void)
{
    HMODULE hMsi = LoadLibraryA("msi.dll");
    CHECK(hMsi != NULL, "LoadLibrary msi.dll");
    if (!hMsi) return;
    typedef UINT (WINAPI *pCreateRec)(UINT);
    typedef UINT (WINAPI *pSetStrW)(DWORD, UINT, LPCWSTR);
    typedef UINT (WINAPI *pFormatW)(DWORD, DWORD, LPWSTR, DWORD *);
    typedef UINT (WINAPI *pCloseH)(DWORD);
    pCreateRec fnRec = (pCreateRec)(void *)GetProcAddress(hMsi, "MsiCreateRecord");
    pSetStrW fnSet = (pSetStrW)(void *)GetProcAddress(hMsi, "MsiRecordSetStringW");
    pFormatW fnFmt = (pFormatW)(void *)GetProcAddress(hMsi, "MsiFormatRecordW");
    pCloseH fnCls = (pCloseH)(void *)GetProcAddress(hMsi, "MsiCloseHandle");
    CHECK(fnRec && fnSet && fnFmt && fnCls, "GetProcAddress MSI functions");
    if (fnRec && fnSet && fnFmt && fnCls) {
        DWORD rec = fnRec(2);
        CHECK(rec != 0, "MsiCreateRecord");
        if (rec) {
            enum { DEPTH = 160 };
            /* Build nested [[...[[1]]...]] where field 1 = "1" resolves at every level to "1"! */
            size_t cap = DEPTH * 2 + 16;
            WCHAR *tpl = (WCHAR *)malloc(cap * sizeof(WCHAR));
            if (tpl) {
                size_t o = 0;
                for (int i = 0; i < DEPTH; i++) tpl[o++] = L'[';
                tpl[o++] = L'1';
                for (int i = 0; i < DEPTH; i++) tpl[o++] = L']';
                tpl[o] = 0;
                fnSet(rec, 0, tpl);
                fnSet(rec, 1, L"1");
                WCHAR out[64] = {0};
                DWORD olen = 64;
                UINT rc = fnFmt(0, rec, out, &olen);
                CHECK(rc == ERROR_SUCCESS && wcscmp(out, L"1") == 0,
                      "MsiFormatRecordW depth=%d rc=%u out=%ls", DEPTH, rc, out);
                free(tpl);
            }
            fnCls(rec);
        }
    }
    FreeLibrary(hMsi);
}

/* ---- 8. Deep NDR pointer chain (>150 levels) + cyclic FC_RP safety ---- */

static void *WINAPI ndr_alloc(size_t n) { return calloc(1, n ? n : 1); }
static void WINAPI ndr_free(void *p) { free(p); }

static volatile LONG g_ndr_veh_active = 0;
static volatile DWORD g_ndr_exc_code = 0;
static void *g_ndr_resume_ip = NULL;
static void *g_ndr_resume_sp = NULL;

static LONG CALLBACK ndr_veh(PEXCEPTION_POINTERS ep)
{
    if (!g_ndr_veh_active) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 1783 /* RPC_X_BAD_STUB_DATA */ || code == 87 /* RPC_S_INVALID_ARG */) {
        g_ndr_exc_code = code;
        g_ndr_veh_active = 0;
        /* Unwind cleanly via RtlUnwind / longjmp is complex in plain C; test cyclic FC_RP in worker thread instead! */
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

struct NdrCycleArg {
    unsigned char *(WINAPI *fn_unm)(PMIDL_STUB_MESSAGE, unsigned char **, PFORMAT_STRING, unsigned char);
    ULONG (WINAPI *fn_msz)(PMIDL_STUB_MESSAGE, PFORMAT_STRING);
    int mode;
    DWORD exc_code;
};

static LONG WINAPI ndr_ufilter(PEXCEPTION_POINTERS ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK ndr_thread_veh(PEXCEPTION_POINTERS ep)
{
    if (g_ndr_veh_active && GetCurrentThreadId() == (DWORD)g_ndr_veh_active) {
        g_ndr_exc_code = ep->ExceptionRecord->ExceptionCode;
        g_ndr_veh_active = 0;
        ExitThread(ep->ExceptionRecord->ExceptionCode);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI ndr_cycle_worker(LPVOID arg)
{
    struct NdrCycleArg *a = (struct NdrCycleArg *)arg;
    /* Cyclic FC_RP pointing to itself: offset -2 from (f+2) -> f. */
    static const unsigned char cyc_rp[4] = { 0x11 /* FC_RP */, 0x00, 0xFE, 0xFF };
    unsigned char wire[16] = { 0x11, 0x22, 0x33, 0x44 };
    MIDL_STUB_MESSAGE sm;
    memset(&sm, 0, sizeof(sm));
    sm.Buffer = wire;
    sm.BufferStart = wire;
    sm.BufferEnd = wire + sizeof(wire);
    sm.IsClient = 1;
    sm.pfnAllocate = ndr_alloc;
    sm.pfnFree = ndr_free;
    unsigned char *mem = NULL;
    g_ndr_exc_code = 0;
    g_ndr_veh_active = (LONG)GetCurrentThreadId();
    if (a->mode == 0) a->fn_unm(&sm, &mem, cyc_rp, 0);
    else a->fn_msz(&sm, cyc_rp);
    g_ndr_veh_active = 0;
    return 0;
}

static void test_deep_ndr(void)
{
    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hRpc != NULL, "LoadLibrary rpcrt4.dll");
    if (!hRpc) return;
    typedef unsigned char *(WINAPI *pUnm)(PMIDL_STUB_MESSAGE, unsigned char **, PFORMAT_STRING, unsigned char);
    typedef ULONG (WINAPI *pMsz)(PMIDL_STUB_MESSAGE, PFORMAT_STRING);
    typedef void (WINAPI *pFree)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
    pUnm fnUnm = (pUnm)(void *)GetProcAddress(hRpc, "NdrPointerUnmarshall");
    pMsz fnMsz = (pMsz)(void *)GetProcAddress(hRpc, "NdrPointerMemorySize");
    pFree fnFree = (pFree)(void *)GetProcAddress(hRpc, "NdrPointerFree");
    CHECK(fnUnm && fnMsz && fnFree, "GetProcAddress NDR pointer APIs");
    if (!fnUnm || !fnMsz || !fnFree) { FreeLibrary(hRpc); return; }

    /* Build 160-deep FC_RP chain terminating in FC_SIMPLE_POINTER FC_LONG (0x08). */
    enum { DEPTH = 160 };
    unsigned char fmt[(DEPTH + 1) * 4];
    for (int i = 0; i < DEPTH; i++) {
        fmt[i * 4 + 0] = 0x11; /* FC_RP */
        fmt[i * 4 + 1] = 0x00;
        fmt[i * 4 + 2] = 0x02; /* +2 from f+2 -> next 4-byte entry */
        fmt[i * 4 + 3] = 0x00;
    }
    fmt[DEPTH * 4 + 0] = 0x11; /* FC_RP */
    fmt[DEPTH * 4 + 1] = 0x08; /* FC_SIMPLE_POINTER */
    fmt[DEPTH * 4 + 2] = 0x08; /* FC_LONG */
    fmt[DEPTH * 4 + 3] = 0x5C; /* FC_PAD */

    unsigned char wire[16];
    DWORD val = 0x12345678u;
    memcpy(wire, &val, 4);

    MIDL_STUB_MESSAGE sm;
    memset(&sm, 0, sizeof(sm));
    sm.Buffer = wire;
    sm.BufferStart = wire;
    sm.BufferEnd = wire + 4;
    sm.IsClient = 1;
    sm.pfnAllocate = ndr_alloc;
    sm.pfnFree = ndr_free;

    ULONG msz = fnMsz(&sm, fmt);
    CHECK(msz >= 4, "NdrPointerMemorySize depth=%d -> %lu", DEPTH, (unsigned long)msz);

    sm.Buffer = wire;
    sm.MemorySize = 0;
    unsigned char *out = NULL;
    fnUnm(&sm, &out, fmt, 0);
    CHECK(out != NULL && *(DWORD *)out == 0x12345678u,
          "NdrPointerUnmarshall depth=%d out=%p val=0x%lx", DEPTH, (void *)out, out ? (unsigned long)*(DWORD *)out : 0UL);
    if (out) fnFree(&sm, out, fmt);

    /* Cyclic FC_RP must raise RPC_X_BAD_STUB_DATA immediately (not hang/overflow). */
    (void)ndr_veh;
    (void)ndr_ufilter;
    (void)g_ndr_resume_ip;
    (void)g_ndr_resume_sp;
    PVOID hVeh = AddVectoredExceptionHandler(1, ndr_thread_veh);
    for (int mode = 0; mode < 2; mode++) {
        struct NdrCycleArg arg = { fnUnm, fnMsz, mode, 0 };
        HANDLE ht = CreateThread(NULL, 0, ndr_cycle_worker, &arg, 0, NULL);
        CHECK(ht != NULL, "CreateThread ndr_cycle_worker");
        if (ht) {
            DWORD w = WaitForSingleObject(ht, 5000);
            DWORD ec = 0;
            GetExitCodeThread(ht, &ec);
            CloseHandle(ht);
            CHECK(w == WAIT_OBJECT_0 && ec == 1783 /* RPC_X_BAD_STUB_DATA */,
                  "cyclic FC_RP mode=%d w=%lu ec=%lu", mode, (unsigned long)w, (unsigned long)ec);
        }
    }
    if (hVeh) RemoveVectoredExceptionHandler(hVeh);
    FreeLibrary(hRpc);
}

/* ---- 9. H52-DLK-08: TerminateThread waiter cleanup (shlwapi_misc, iocp, pipe) ---- */

static HANDLE g_pref_in_addref = NULL;
static HANDLE g_pref_release_addref = NULL;

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} BlockUnk;

static HRESULT STDMETHODCALLTYPE block_qi(IUnknown *self, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE block_addref(IUnknown *self)
{
    BlockUnk *b = (BlockUnk *)self;
    if (g_pref_in_addref) SetEvent(g_pref_in_addref);
    if (g_pref_release_addref) WaitForSingleObject(g_pref_release_addref, 5000);
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG STDMETHODCALLTYPE block_release(IUnknown *self)
{
    BlockUnk *b = (BlockUnk *)self;
    return (ULONG)InterlockedDecrement(&b->refs);
}
static const IUnknownVtbl g_block_vtbl = { block_qi, block_addref, block_release };

typedef void (WINAPI *pSetPref)(IUnknown *);
typedef HRESULT (WINAPI *pGetPref)(IUnknown **);

static DWORD WINAPI pref_reader_thread(LPVOID arg)
{
    pGetPref fnGet = (pGetPref)arg;
    IUnknown *u = NULL;
    fnGet(&u);
    if (u) u->lpVtbl->Release(u);
    return 0;
}

static DWORD WINAPI pref_setter_thread(LPVOID arg)
{
    pSetPref fnSet = (pSetPref)arg;
    fnSet(NULL);
    return 0;
}

struct PipeCloseArg { HANDLE h; };
static DWORD WINAPI sync_pipe_reader(LPVOID arg)
{
    struct PipeCloseArg *a = (struct PipeCloseArg *)arg;
    char buf[16];
    DWORD got = 0;
    ReadFile(a->h, buf, sizeof(buf), &got, NULL);
    return 0;
}
static DWORD WINAPI sync_pipe_closer(LPVOID arg)
{
    struct PipeCloseArg *a = (struct PipeCloseArg *)arg;
    CloseHandle(a->h);
    return 0;
}

static void test_dlk08_waiter_cleanup(void)
{
    /* 9a. shlwapi_misc: SetProcessReference blocked on g_pref_waiters -> TerminateThread */
    HMODULE hSh = LoadLibraryA("shlwapi.dll");
    if (hSh) {
        pSetPref fnSet = (pSetPref)(void *)GetProcAddress(hSh, "SHSetInstanceExplorer");
        pGetPref fnGet = (pGetPref)(void *)GetProcAddress(hSh, "SHGetInstanceExplorer");
        if (!fnSet || !fnGet) {
            HMODULE hSc = LoadLibraryA("shcore.dll");
            if (hSc) {
                if (!fnSet) fnSet = (pSetPref)(void *)GetProcAddress(hSc, "SetProcessReference");
                if (!fnGet) fnGet = (pGetPref)(void *)GetProcAddress(hSc, "GetProcessReference");
            }
        }
        if (fnSet && fnGet) {
            BlockUnk obj = { &g_block_vtbl, 1 };
            g_pref_in_addref = CreateEventW(NULL, TRUE, FALSE, NULL);
            g_pref_release_addref = CreateEventW(NULL, TRUE, FALSE, NULL);
            fnSet((IUnknown *)&obj);
            HANDLE tReader = CreateThread(NULL, 0, pref_reader_thread, (LPVOID)fnGet, 0, NULL);
            CHECK(WaitForSingleObject(g_pref_in_addref, 5000) == WAIT_OBJECT_0, "pref reader entered AddRef");
            HANDLE tSetter = CreateThread(NULL, 0, pref_setter_thread, (LPVOID)fnSet, 0, NULL);
            Sleep(50);
            CHECK(TerminateThread(tSetter, 0), "TerminateThread SetProcessReference waiter");
            WaitForSingleObject(tSetter, 5000);
            CloseHandle(tSetter);
            SetEvent(g_pref_release_addref);
            CHECK(WaitForSingleObject(tReader, 5000) == WAIT_OBJECT_0, "pref reader exited cleanly");
            CloseHandle(tReader);
            CloseHandle(g_pref_in_addref);
            CloseHandle(g_pref_release_addref);
            g_pref_in_addref = g_pref_release_addref = NULL;
            /* Verify subsequent SetProcessReference does not deadlock. */
            fnSet(NULL);
        }
        FreeLibrary(hSh);
    }

    /* 9b. iocp: tt_sio_wait_out blocked on sio_out_waiters -> TerminateThread */
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\h52_dlk08_sio_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT,
                                   2, 4096, 4096, 0, NULL);
    CHECK(hSrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW sio");
    if (hSrv != INVALID_HANDLE_VALUE) {
        HANDLE hCli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hCli != INVALID_HANDLE_VALUE, "CreateFileW sio client");
        if (hCli != INVALID_HANDLE_VALUE) {
            struct PipeCloseArg a = { hSrv };
            HANDLE tRead = CreateThread(NULL, 0, sync_pipe_reader, &a, 0, NULL);
            Sleep(50);
            HANDLE tClose = CreateThread(NULL, 0, sync_pipe_closer, &a, 0, NULL);
            Sleep(50);
            CHECK(TerminateThread(tClose, 0), "TerminateThread CloseHandle sio waiter");
            WaitForSingleObject(tClose, 5000);
            CloseHandle(tClose);
            DWORD wr = 0;
            WriteFile(hCli, "x", 1, &wr, NULL);
            CHECK(WaitForSingleObject(tRead, 5000) == WAIT_OBJECT_0, "sync pipe reader exited");
            CloseHandle(tRead);
            CloseHandle(hCli);
        }
        CloseHandle(hSrv);
    }

    /* 9c. pipe: overlapped named pipe CancelIoEx smoke */
    swprintf(pname, 128, L"\\\\.\\pipe\\h52_dlk08_ov_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hOvSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                     PIPE_TYPE_BYTE | PIPE_WAIT, 2, 4096, 4096, 0, NULL);
    if (hOvSrv != INVALID_HANDLE_VALUE) {
        HANDLE hOvCli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (hOvCli != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            char buf[16];
            ReadFile(hOvSrv, buf, sizeof(buf), NULL, &ov);
            CancelIoEx(hOvSrv, &ov);
            WaitForSingleObject(ov.hEvent, 5000);
            CloseHandle(ov.hEvent);
            CloseHandle(hOvCli);
        }
        CloseHandle(hOvSrv);
    }
}

/* ---- 10. WSASend under TITANIA_DEBUG=2 past 200-line trace budget ---- */

static void test_wsasend_debug_fastpath(void)
{
    HMODULE hWs = LoadLibraryA("ws2_32.dll");
    CHECK(hWs != NULL, "LoadLibrary ws2_32.dll");
    if (!hWs) return;
    typedef int (WINAPI *pStartup)(WORD, WSADATA *);
    typedef int (WINAPI *pCleanup)(void);
    typedef SOCKET (WINAPI *pSock)(int, int, int);
    typedef int (WINAPI *pBind)(SOCKET, const struct sockaddr *, int);
    typedef int (WINAPI *pListen)(SOCKET, int);
    typedef int (WINAPI *pGetSockName)(SOCKET, struct sockaddr *, int *);
    typedef int (WINAPI *pConnect)(SOCKET, const struct sockaddr *, int);
    typedef SOCKET (WINAPI *pAccept)(SOCKET, struct sockaddr *, int *);
    typedef int (WINAPI *pWSASend)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    typedef int (WINAPI *pRecv)(SOCKET, char *, int, int);
    typedef int (WINAPI *pClose)(SOCKET);

    pStartup fnStart = (pStartup)(void *)GetProcAddress(hWs, "WSAStartup");
    pCleanup fnClean = (pCleanup)(void *)GetProcAddress(hWs, "WSACleanup");
    pSock fnSock = (pSock)(void *)GetProcAddress(hWs, "socket");
    pBind fnBind = (pBind)(void *)GetProcAddress(hWs, "bind");
    pListen fnListen = (pListen)(void *)GetProcAddress(hWs, "listen");
    pGetSockName fnGsn = (pGetSockName)(void *)GetProcAddress(hWs, "getsockname");
    pConnect fnConn = (pConnect)(void *)GetProcAddress(hWs, "connect");
    pAccept fnAcc = (pAccept)(void *)GetProcAddress(hWs, "accept");
    pWSASend fnSend = (pWSASend)(void *)GetProcAddress(hWs, "WSASend");
    pRecv fnRecv = (pRecv)(void *)GetProcAddress(hWs, "recv");
    pClose fnCls = (pClose)(void *)GetProcAddress(hWs, "closesocket");

    WSADATA wd;
    CHECK(fnStart && fnStart(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    SOCKET ls = fnSock(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int slen = sizeof(sa);
    CHECK(ls != INVALID_SOCKET && fnBind(ls, (struct sockaddr *)&sa, slen) == 0 &&
          fnListen(ls, 2) == 0 && fnGsn(ls, (struct sockaddr *)&sa, &slen) == 0, "listen loopback");

    SOCKET c = fnSock(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(c != INVALID_SOCKET && fnConn(c, (struct sockaddr *)&sa, slen) == 0, "connect loopback");
    SOCKET s = fnAcc(ls, NULL, NULL);
    CHECK(s != INVALID_SOCKET, "accept loopback");

    if (c != INVALID_SOCKET && s != INVALID_SOCKET) {
        /* 350 sends > 200-line trace budget: exercises both traced path and post-budget sref_fast path. */
        char msg[8] = "ABCDEFG";
        char rbuf[8];
        int ok_sends = 0;
        for (int i = 0; i < 350; i++) {
            WSABUF wb = { 8, msg };
            DWORD sent = 0;
            if (fnSend(c, &wb, 1, &sent, 0, NULL, NULL) == 0 && sent == 8) {
                int got = 0;
                while (got < 8) {
                    int r = fnRecv(s, rbuf + got, 8 - got, 0);
                    if (r <= 0) break;
                    got += r;
                }
                if (got == 8 && memcmp(rbuf, msg, 8) == 0) ok_sends++;
            }
        }
        CHECK(ok_sends == 350, "WSASend post-budget fast path: %d/350 ok", ok_sends);
    }
    if (s != INVALID_SOCKET) fnCls(s);
    if (c != INVALID_SOCKET) fnCls(c);
    if (ls != INVALID_SOCKET) fnCls(ls);
    if (fnClean) fnClean();
    FreeLibrary(hWs);
}

int main(void)
{
    test_deep_dir_tree();
    test_deep_window_tree();
    test_deep_asn1();
    test_deep_sddl();
    test_deep_icu();
    test_deep_cmd();
    test_deep_msi();
    test_deep_ndr();
    test_dlk08_waiter_cleanup();
    test_wsasend_debug_fastpath();

    if (failures == 0) {
        printf("TEST_H52_P2_UNI8_DLK8_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H52_P2_UNI8_DLK8_1440 FAILED (%d failures)\n", failures);
    return 1;
}

/*
 * Hunt 67 Perf Wave 2 regression test (H67-PRF-05 + H67-PRF-06 minus user32_misc):
 *   1. H67-PRF-05a: GetModuleFileNameW/A SBO fast path + edge cases (NULL PEB, kernel32,
 *                   truncation, size==0, buf==NULL, invalid HMODULE, repeated calls).
 *   2. H67-PRF-05b: UnwindNtPins bounded pool on CancelIoEx / NtCancelIoFileEx while an
 *                   async NT file/pipe op is live (0-match Win32 OVERLAPPED cancels +
 *                   live NT cancel + error parity).
 *   3. H67-PRF-06 #1: tt_sec::token_of (pseudo handles -4/-5/-6, real token, denied, invalid).
 *   4. H67-PRF-06 #2: GetKeyboardLayout, VkKeyScanW/ExW/A/ExA.
 *   5. H67-PRF-06 #4: UnmapViewOfFile/Ex, FlushViewOfFile (valid + error paths).
 *   6. H67-PRF-06 #5: GetWindow (GW_HWNDFIRST/LAST/NEXT/PREV/OWNER/CHILD/ENABLEDPOPUP + errors).
 *   7. H67-PRF-06 #6: gdi_text dc_font exports (GetCharWidth32W/A, GetGlyphOutlineW,
 *                     GetFontData, GetTextCharsetInfo/GetTextCharset, GetFontUnicodeRanges,
 *                     GetKerningPairsW, GetOutlineTextMetricsW).
 *   All hot calls verify x86_64 XMM6-15 callee-saved register preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ---------------- 1. H67-PRF-05a: GetModuleFileNameW / A ---------------- */
typedef struct ModNameCtx {
    HMODULE mod;
    WCHAR wbuf[512];
    char abuf[512];
    DWORD wlen;
    DWORD alen;
    DWORD err;
} ModNameCtx;

static void call_gmfn_w(void *p)
{
    ModNameCtx *c = (ModNameCtx *)p;
    for (int i = 0; i < 64; i++)
        c->wlen = GetModuleFileNameW(c->mod, c->wbuf, 512);
    c->err = GetLastError();
}

static void call_gmfn_a(void *p)
{
    ModNameCtx *c = (ModNameCtx *)p;
    for (int i = 0; i < 16; i++)
        c->alen = GetModuleFileNameA(c->mod, c->abuf, 512);
    c->err = GetLastError();
}

static void test_module_file_name(void)
{
    ModNameCtx c;
    memset(&c, 0, sizeof c);

    c.mod = NULL;
    CHECK(run_check_xmm(call_gmfn_w, &c, 0x1101ULL), "GetModuleFileNameW(NULL) clobbered XMM6-15");
    CHECK(c.wlen > 0 && c.wlen < 512 && c.err == 0, "GetModuleFileNameW(NULL) len=%lu err=%lu", (unsigned long)c.wlen, (unsigned long)c.err);
    CHECK(wcslen(c.wbuf) == c.wlen, "GetModuleFileNameW(NULL) NUL len mismatch");

    CHECK(run_check_xmm(call_gmfn_a, &c, 0x1102ULL), "GetModuleFileNameA(NULL) clobbered XMM6-15");
    CHECK(c.alen > 0 && c.alen < 512 && c.err == 0, "GetModuleFileNameA(NULL) len=%lu err=%lu", (unsigned long)c.alen, (unsigned long)c.err);

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandleW(kernel32) NULL");
    c.mod = k32;
    CHECK(run_check_xmm(call_gmfn_w, &c, 0x1103ULL), "GetModuleFileNameW(k32) clobbered XMM6-15");
    CHECK(c.wlen > 0 && c.err == 0, "GetModuleFileNameW(k32) len=%lu err=%lu", (unsigned long)c.wlen, (unsigned long)c.err);

    /* Truncation */
    WCHAR tiny[8];
    memset(tiny, 0x55, sizeof tiny);
    SetLastError(0);
    DWORD tn = GetModuleFileNameW(NULL, tiny, 8);
    DWORD terr = GetLastError();
    CHECK(tn == 8 && tiny[7] == 0 && terr == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleFileNameW trunc tn=%lu err=%lu", (unsigned long)tn, (unsigned long)terr);

    /* size == 0 */
    SetLastError(0);
    CHECK(GetModuleFileNameW(NULL, tiny, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleFileNameW size=0 err=%lu", (unsigned long)GetLastError());

    /* buf == NULL with non-zero size */
    SetLastError(0);
    CHECK(GetModuleFileNameW(NULL, NULL, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetModuleFileNameW buf=NULL err=%lu", (unsigned long)GetLastError());

    /* Invalid HMODULE before size == 0 (S121-LC-43) */
    SetLastError(0);
    CHECK(GetModuleFileNameW((HMODULE)(uintptr_t)0x12340000u, tiny, 0) == 0 && GetLastError() == ERROR_MOD_NOT_FOUND,
          "GetModuleFileNameW bad hmod err=%lu", (unsigned long)GetLastError());
}

/* ---------------- 2. H67-PRF-05b: CancelIoEx / NtCancelIoFileEx UnwindNtPins ---------------- */
typedef struct IO_STATUS_BLOCK_ {
    union { LONG Status; void *Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef LONG (WINAPI *pfn_NtReadFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef LONG (WINAPI *pfn_NtCancelIoFileEx)(HANDLE, IO_STATUS_BLOCK_ *, IO_STATUS_BLOCK_ *);

typedef struct CancelCtx {
    HANDLE srv;
    pfn_NtCancelIoFileEx pNtCancelIoFileEx;
    IO_STATUS_BLOCK_ *req_iosb;
    int ok;
} CancelCtx;

static void call_cancel_io_ex_miss(void *p)
{
    CancelCtx *c = (CancelCtx *)p;
    OVERLAPPED dummy;
    memset(&dummy, 0, sizeof dummy);
    c->ok = 1;
    for (int i = 0; i < 64; i++) {
        SetLastError(0);
        if (CancelIoEx(c->srv, &dummy) || GetLastError() != ERROR_NOT_FOUND) {
            c->ok = 0;
            break;
        }
    }
}

static void call_nt_cancel_ex(void *p)
{
    CancelCtx *c = (CancelCtx *)p;
    IO_STATUS_BLOCK_ out = { { 0 }, 0 };
    LONG st = c->pNtCancelIoFileEx(c->srv, c->req_iosb, &out);
    c->ok = (st == 0);
}

static void test_cancel_io_pool(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtReadFile pNtReadFile = (pfn_NtReadFile)GetProcAddress(nt, "NtReadFile");
    pfn_NtCancelIoFileEx pNtCancelIoFileEx = (pfn_NtCancelIoFileEx)GetProcAddress(nt, "NtCancelIoFileEx");
    CHECK(pNtReadFile && pNtCancelIoFileEx, "NtReadFile/NtCancelIoFileEx missing");
    if (!pNtReadFile || !pNtCancelIoFileEx) return;

    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_h67_perf2_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe err=%lu", (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    /* Issue async NtReadFile so tt_nt_req_live > 0 while we spam CancelIoEx misses */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
    char rbuf[64];
    LONG rst = pNtReadFile(srv, ev, NULL, NULL, &iosb, rbuf, sizeof rbuf, NULL, NULL);
    CHECK(rst == 0x00000103 /* STATUS_PENDING */, "NtReadFile st=0x%08lx", (unsigned long)rst);

    CancelCtx cc = { srv, pNtCancelIoFileEx, &iosb, 0 };
    CHECK(run_check_xmm(call_cancel_io_ex_miss, &cc, 0x2201ULL), "CancelIoEx miss clobbered XMM6-15");
    CHECK(cc.ok, "CancelIoEx 0-match pool loop failed");

    /* Now cancel the live NT read via NtCancelIoFileEx (hits NtPinsBox pin/unpin + pool return) */
    cc.ok = 0;
    CHECK(run_check_xmm(call_nt_cancel_ex, &cc, 0x2202ULL), "NtCancelIoFileEx clobbered XMM6-15");
    CHECK(cc.ok, "NtCancelIoFileEx live cancel failed");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "cancelled NtReadFile event not signaled");

    /* Also exercise CancelIoEx hitting a live NtReadFile across multiple cycles (pool reuse) */
    for (int round = 0; round < 8; round++) {
        ResetEvent(ev);
        iosb.Status = 0;
        iosb.Information = 0;
        rst = pNtReadFile(srv, ev, NULL, NULL, &iosb, rbuf, sizeof rbuf, NULL, NULL);
        CHECK(rst == 0x00000103, "NtReadFile round %d st=0x%08lx", round, (unsigned long)rst);
        CHECK(CancelIoEx(srv, (LPOVERLAPPED)&iosb), "CancelIoEx live NT round %d err=%lu", round, (unsigned long)GetLastError());
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "CancelIoEx round %d wait failed", round);
    }

    CloseHandle(ev);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* ---------------- 3. H67-PRF-06 #1: tt_sec::token_of ---------------- */
typedef struct SecCtx {
    HANDLE tok;
    int ok;
} SecCtx;

static void call_token_queries(void *p)
{
    SecCtx *c = (SecCtx *)p;
    DWORD typ = 0, ret = 0;
    c->ok = 1;
    for (int i = 0; i < 32; i++) {
        if (!GetTokenInformation((HANDLE)(LONG_PTR)-4, TokenType, &typ, sizeof typ, &ret) || typ != TokenPrimary) {
            c->ok = 0; break;
        }
        if (!GetTokenInformation((HANDLE)(LONG_PTR)-6, TokenType, &typ, sizeof typ, &ret)) {
            c->ok = 0; break;
        }
        if (!GetTokenInformation(c->tok, TokenType, &typ, sizeof typ, &ret) || typ != TokenPrimary) {
            c->ok = 0; break;
        }
    }
}

static void test_security_token_of(void)
{
    HANDLE htok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &htok) && htok != NULL,
          "OpenProcessToken err=%lu", (unsigned long)GetLastError());
    if (!htok) return;

    SecCtx sc = { htok, 0 };
    CHECK(run_check_xmm(call_token_queries, &sc, 0x3301ULL), "GetTokenInformation(token_of) clobbered XMM6-15");
    CHECK(sc.ok, "GetTokenInformation pseudo/real token queries failed");

    /* -5 without impersonation -> ERROR_NO_TOKEN */
    DWORD typ = 0, ret = 0;
    SetLastError(0);
    CHECK(!GetTokenInformation((HANDLE)(LONG_PTR)-5, TokenType, &typ, sizeof typ, &ret) && GetLastError() == ERROR_NO_TOKEN,
          "token_of(-5) no imp err=%lu", (unsigned long)GetLastError());

    /* -5 with impersonation -> succeeds */
    CHECK(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf err=%lu", (unsigned long)GetLastError());
    CHECK(GetTokenInformation((HANDLE)(LONG_PTR)-5, TokenType, &typ, sizeof typ, &ret) && typ == TokenImpersonation,
          "token_of(-5) imp err=%lu typ=%lu", (unsigned long)GetLastError(), (unsigned long)typ);
    CHECK(RevertToSelf(), "RevertToSelf err=%lu", (unsigned long)GetLastError());

    /* Real token with insufficient rights -> ERROR_ACCESS_DENIED */
    HANDLE hdup = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &hdup) && hdup != NULL,
          "OpenProcessToken(TOKEN_DUPLICATE) err=%lu", (unsigned long)GetLastError());
    if (hdup) {
        SetLastError(0);
        CHECK(!GetTokenInformation(hdup, TokenType, &typ, sizeof typ, &ret) && GetLastError() == ERROR_ACCESS_DENIED,
              "token_of denied err=%lu", (unsigned long)GetLastError());
        CloseHandle(hdup);
    }

    /* Invalid handle -> ERROR_INVALID_HANDLE */
    SetLastError(0);
    CHECK(!GetTokenInformation((HANDLE)(uintptr_t)0xBAD0u, TokenType, &typ, sizeof typ, &ret) && GetLastError() == ERROR_INVALID_HANDLE,
          "token_of bad handle err=%lu", (unsigned long)GetLastError());

    CloseHandle(htok);
}

/* ---------------- 4. H67-PRF-06 #2: GetKeyboardLayout / VkKeyScan* ---------------- */
typedef struct KbdCtx {
    HKL hkl0;
    HKL hkl_tid;
    HKL hkl_bad;
    SHORT vk_w, vk_exw, vk_a, vk_exa;
} KbdCtx;

static void call_kbd_hot(void *p)
{
    KbdCtx *c = (KbdCtx *)p;
    DWORD tid = GetCurrentThreadId();
    for (int i = 0; i < 32; i++) {
        c->hkl0 = GetKeyboardLayout(0);
        c->hkl_tid = GetKeyboardLayout(tid);
        c->hkl_bad = GetKeyboardLayout(0x7FFFFFFEu);
        c->vk_w = VkKeyScanW(L'A');
        c->vk_exw = VkKeyScanExW(L'a', c->hkl0);
        c->vk_a = VkKeyScanA('A');
        c->vk_exa = VkKeyScanExA('z', c->hkl0);
    }
}

static void test_keyboard_layout(void)
{
    KbdCtx kc;
    memset(&kc, 0, sizeof kc);
    CHECK(run_check_xmm(call_kbd_hot, &kc, 0x4401ULL), "GetKeyboardLayout/VkKeyScan* clobbered XMM6-15");
    CHECK(kc.hkl0 != NULL && kc.hkl0 == kc.hkl_tid, "GetKeyboardLayout(0)=%p tid=%p", kc.hkl0, kc.hkl_tid);
    CHECK(kc.hkl_bad == NULL, "GetKeyboardLayout(bad) expected NULL got %p", kc.hkl_bad);
    CHECK((kc.vk_w & 0xFF) == 'A' && ((kc.vk_w >> 8) & 1) == 1, "VkKeyScanW('A')=0x%04x", (unsigned)(USHORT)kc.vk_w);
    CHECK((kc.vk_exw & 0xFF) == 'A' && (kc.vk_exw >> 8) == 0, "VkKeyScanExW('a')=0x%04x", (unsigned)(USHORT)kc.vk_exw);
    CHECK((kc.vk_a & 0xFF) == 'A' && ((kc.vk_a >> 8) & 1) == 1, "VkKeyScanA('A')=0x%04x", (unsigned)(USHORT)kc.vk_a);
    CHECK((kc.vk_exa & 0xFF) == 'Z' && (kc.vk_exa >> 8) == 0, "VkKeyScanExA('z')=0x%04x", (unsigned)(USHORT)kc.vk_exa);
}

/* ---------------- 5. H67-PRF-06 #4: UnmapViewOfFile / Ex / FlushViewOfFile ---------------- */
typedef BOOL (WINAPI *pfn_UnmapViewOfFileEx)(PVOID, ULONG);

typedef struct MapCtx {
    HANDLE map;
    pfn_UnmapViewOfFileEx pUnmapEx;
    int ok;
} MapCtx;

static void call_map_flush_unmap(void *p)
{
    MapCtx *c = (MapCtx *)p;
    c->ok = 1;
    for (int i = 0; i < 16; i++) {
        BYTE *v = (BYTE *)MapViewOfFile(c->map, FILE_MAP_ALL_ACCESS, 0, 0, 65536);
        if (!v) { c->ok = 0; return; }
        v[0] = (BYTE)(i + 1);
        v[4096] = (BYTE)(i + 2);
        if (!FlushViewOfFile(v, 4096) || !FlushViewOfFile(v, 0)) { c->ok = 0; UnmapViewOfFile(v); return; }
        if (i & 1) {
            if (c->pUnmapEx && !c->pUnmapEx(v, 0)) { c->ok = 0; return; }
            if (!c->pUnmapEx && !UnmapViewOfFile(v)) { c->ok = 0; return; }
        } else {
            if (!UnmapViewOfFile(v)) { c->ok = 0; return; }
        }
    }
}

static void test_file_map(void)
{
    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL);
    CHECK(hmap != NULL, "CreateFileMappingW err=%lu", (unsigned long)GetLastError());
    if (!hmap) return;

    pfn_UnmapViewOfFileEx pUnmapEx = (pfn_UnmapViewOfFileEx)GetProcAddress(GetModuleHandleA("kernel32.dll"), "UnmapViewOfFileEx");
    MapCtx mc = { hmap, pUnmapEx, 0 };
    CHECK(run_check_xmm(call_map_flush_unmap, &mc, 0x5501ULL), "FlushViewOfFile/UnmapViewOfFile clobbered XMM6-15");
    CHECK(mc.ok, "FlushViewOfFile/UnmapViewOfFile loop failed");

    /* Error paths */
    SetLastError(0);
    CHECK(!UnmapViewOfFile(NULL) && GetLastError() == ERROR_INVALID_ADDRESS,
          "UnmapViewOfFile(NULL) err=%lu", (unsigned long)GetLastError());
    if (pUnmapEx) {
        SetLastError(0);
        CHECK(!pUnmapEx(NULL, 0x10) && GetLastError() == ERROR_INVALID_PARAMETER,
              "UnmapViewOfFileEx(bad flags) err=%lu", (unsigned long)GetLastError());
    }
    CloseHandle(hmap);
}

/* ---------------- 6. H67-PRF-06 #5: GetWindow ---------------- */
typedef struct WinCtx {
    HWND parent;
    HWND c1, c2, c3;
    int ok;
} WinCtx;

static void call_get_window(void *p)
{
    WinCtx *c = (WinCtx *)p;
    c->ok = 1;
    for (int i = 0; i < 64; i++) {
        HWND ch = GetWindow(c->parent, GW_CHILD);
        HWND first = GetWindow(c->c2, GW_HWNDFIRST);
        HWND last = GetWindow(c->c2, GW_HWNDLAST);
        HWND next = GetWindow(first, GW_HWNDNEXT);
        HWND prev = GetWindow(last, GW_HWNDPREV);
        HWND own = GetWindow(c->parent, GW_OWNER);
        HWND pop = GetWindow(c->parent, GW_ENABLEDPOPUP);
        if (!ch || !first || !last || !next || !prev || ch != first || own != NULL || pop != NULL) {
            c->ok = 0;
            break;
        }
        /* Walk all 3 siblings via GW_HWNDNEXT */
        HWND n2 = GetWindow(next, GW_HWNDNEXT);
        HWND n3 = GetWindow(n2, GW_HWNDNEXT);
        if (n2 != last || n3 != NULL) {
            c->ok = 0;
            break;
        }
    }
}

static void test_get_window(void)
{
    HWND parent = CreateWindowExW(0, L"STATIC", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "CreateWindowExW parent err=%lu", (unsigned long)GetLastError());
    if (!parent) return;

    HWND c1 = CreateWindowExW(0, L"STATIC", L"c1", WS_CHILD, 0, 0, 20, 20, parent, NULL, NULL, NULL);
    HWND c2 = CreateWindowExW(0, L"STATIC", L"c2", WS_CHILD, 0, 0, 20, 20, parent, NULL, NULL, NULL);
    HWND c3 = CreateWindowExW(0, L"STATIC", L"c3", WS_CHILD, 0, 0, 20, 20, parent, NULL, NULL, NULL);
    CHECK(c1 && c2 && c3, "CreateWindowExW children failed");

    WinCtx wc = { parent, c1, c2, c3, 0 };
    CHECK(run_check_xmm(call_get_window, &wc, 0x6601ULL), "GetWindow clobbered XMM6-15");
    CHECK(wc.ok, "GetWindow sibling/child queries failed");

    SetLastError(0);
    CHECK(GetWindow(parent, 99) == NULL && GetLastError() == 1443 /* ERROR_INVALID_GW_COMMAND */,
          "GetWindow(bad cmd) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetWindow((HWND)(uintptr_t)0xDEADu, GW_HWNDNEXT) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetWindow(bad hwnd) err=%lu", (unsigned long)GetLastError());

    DestroyWindow(parent);
}

/* ---------------- 7. H67-PRF-06 #6: gdi_text dc_font exports ---------------- */
typedef struct GdiCtx {
    HDC hdc;
    int ok;
} GdiCtx;

static void call_gdi_text_hot(void *p)
{
    GdiCtx *c = (GdiCtx *)p;
    c->ok = 1;

    int cw[26];
    if (!GetCharWidth32W(c->hdc, L'A', L'Z', cw) || cw[0] <= 0) { c->ok = 0; return; }
    if (!GetCharWidth32A(c->hdc, 'A', 'Z', cw) || cw[0] <= 0) { c->ok = 0; return; }

    /* Large range (>256) exercises get_char_width32_w_large heap path */
    int cw_big[300];
    if (!GetCharWidth32W(c->hdc, 32, 331, cw_big) || cw_big['A' - 32] != cw[0]) { c->ok = 0; return; }

    MAT2 id = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };
    GLYPHMETRICS gm;
    memset(&gm, 0, sizeof gm);
    DWORD g1 = GetGlyphOutlineW(c->hdc, L'A', GGO_METRICS, &gm, 0, NULL, &id);
    DWORD g2 = GetGlyphOutlineW(c->hdc, L'A', GGO_METRICS, &gm, 0, NULL, &id); /* cached fast path */
    if (g1 == GDI_ERROR || g2 != g1 || gm.gmCellIncX <= 0) { c->ok = 0; return; }

    BYTE head_hdr[16];
    DWORD fd_sz = GetFontData(c->hdc, 0x64616568u /* 'head' LE */, 0, NULL, 0);
    DWORD fd_got = GetFontData(c->hdc, 0x64616568u, 0, head_hdr, sizeof head_hdr);
    if (fd_sz == GDI_ERROR || fd_sz < sizeof head_hdr || fd_got != sizeof head_hdr) { c->ok = 0; return; }

    FONTSIGNATURE fs;
    memset(&fs, 0, sizeof fs);
    int cs1 = GetTextCharsetInfo(c->hdc, &fs, 0);
    int cs2 = GetTextCharset(c->hdc);
    if (cs1 < 0 || cs1 != cs2) { c->ok = 0; return; }

    DWORD gs_sz = GetFontUnicodeRanges(c->hdc, NULL);
    DWORD gs_sz2 = GetFontUnicodeRanges(c->hdc, NULL); /* cached fast path */
    if (gs_sz < sizeof(GLYPHSET) || gs_sz2 != gs_sz) { c->ok = 0; return; }
    GLYPHSET *gs = (GLYPHSET *)malloc(gs_sz);
    if (!gs) { c->ok = 0; return; }
    DWORD gs_got = GetFontUnicodeRanges(c->hdc, gs);
    int gs_ok = (gs_got == gs_sz && gs->cbThis == gs_sz && gs->cGlyphsSupported > 0 && gs->cRanges > 0);
    free(gs);
    if (!gs_ok) { c->ok = 0; return; }

    DWORD kp_cnt = GetKerningPairsW(c->hdc, 0, NULL);
    DWORD kp_cnt2 = GetKerningPairsW(c->hdc, 0, NULL); /* cached atomic fast path */
    if (kp_cnt != kp_cnt2) { c->ok = 0; return; }
    if (kp_cnt > 0) {
        KERNINGPAIR kp_buf[4];
        DWORD ask = kp_cnt < 4 ? kp_cnt : 4;
        if (GetKerningPairsW(c->hdc, ask, kp_buf) != ask) { c->ok = 0; return; }
    }

    UINT otm_sz = GetOutlineTextMetricsW(c->hdc, 0, NULL);
    if (otm_sz < sizeof(OUTLINETEXTMETRICW)) { c->ok = 0; return; }
    OUTLINETEXTMETRICW *otm = (OUTLINETEXTMETRICW *)malloc(otm_sz);
    if (!otm) { c->ok = 0; return; }
    UINT otm_got = GetOutlineTextMetricsW(c->hdc, otm_sz, otm);
    int otm_ok = (otm_got == otm_sz && otm->otmSize == otm_sz && otm->otmTextMetrics.tmHeight > 0);
    free(otm);
    if (!otm_ok) { c->ok = 0; return; }
}

static void test_gdi_text(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC failed");
    if (!hdc) return;

    HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           ANSI_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                           DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Arial");
    CHECK(hf != NULL, "CreateFontW failed");
    HGDIOBJ old = SelectObject(hdc, hf);

    /* Warm up font realization & caches, then run twice under XMM6-15 check */
    GdiCtx gc = { hdc, 0 };
    call_gdi_text_hot(&gc);
    CHECK(gc.ok, "gdi_text warmup failed");

    gc.ok = 0;
    CHECK(run_check_xmm(call_gdi_text_hot, &gc, 0x7701ULL), "gdi_text hot queries clobbered XMM6-15");
    CHECK(gc.ok, "gdi_text hot queries failed");

    SelectObject(hdc, old);
    DeleteObject(hf);
    DeleteDC(hdc);
}

int main(void)
{
    test_module_file_name();
    test_cancel_io_pool();
    test_security_token_of();
    test_keyboard_layout();
    test_file_map();
    test_get_window();
    test_gdi_text();

    if (g_fails) {
        printf("TEST_H67_P1_PERF2_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H67_P1_PERF2_1440 OK\n");
    return 0;
}

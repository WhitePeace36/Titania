/*
 * Regression test for Hunt-14 shell_ext, shell_fileop, and listview fixes:
 *   - H14K-2  (src/shell_ext.cpp): BeginBufferedAnimation probes/snapshots & paint_span bottom-up DIB bounds
 *   - H14K-28 (src/shell_fileop.cpp): trash_item EINTR retry, single-pass pFrom/pTo copy, SHFileOperationA unwind
 *   - H14K-29 (src/shell_ext.cpp): run_dde_command ACP encoding, NX IAT WaitForInputIdle guard, DDE unwind cleanup
 *   - H14K-30 (src/shell_ext.cpp): SEH unwind cleanup in SHChangeNotify, DrawThemeParentBackground (+ r probe),
 *             LresultFromObject/ObjectFromLresult, AccessibleObjectFromPoint, WindowFromAccessibleObject,
 *             AssocGetDetailsOfPropKey
 *   - H14K-59 (src/shell_ext.cpp): unprobed ptrs in SHGetPropertyStoreForWindow, SetWindowTheme, GetTheme*, StdAccessible
 *   - SIB-H14B-1 (src/shell_ext.cpp): open_folder_thread GuestScratch<MSG> for non-LAA i386 DispatchMessageW
 *   - H14K-44 (src/listview.cpp): unprobed HDITEM/LVITEM/LVCOLUMN/etc., V1 LVITEM sizing, ending_edit/hdr_quiet
 *             SEH unwind, v->dead after hittest()/bounds()
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <uxtheme.h>
#include <oleacc.h>
#include <ddeml.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static const char *volatile g_step = "init";
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d (%s): ", __FILE__, __LINE__, g_step); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH __try/__except helper ---- */
struct seh_node {
    volatile DWORD code;
    volatile LONG caught;
};
#ifdef __x86_64__
int shext_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char shext_seh_land[];
__asm__(
    ".text\n.globl shext_seh_call\n.def shext_seh_call; .scl 2; .type 32; .endef\n.seh_proc shext_seh_call\nshext_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler shext_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl shext_seh_land\nshext_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION shext_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->caught = 1;
    RtlUnwindEx(frame, shext_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct shext_seh_frame {
    struct shext_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl shext_seh_handler(
    EXCEPTION_RECORD *r, struct shext_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->caught = 1;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int shext_seh_call(void (*fn)(void *), void *arg, struct shext_seh_frame *dummy)
{
    (void)dummy;
    return 0;
}
static __attribute__((noinline)) int shext_seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    (void)shext_seh_call;
    volatile int caught = 0;
    volatile struct shext_seh_frame f;
    f.prev = (struct shext_seh_frame *)__readfsdword(0);
    f.handler = (void *)shext_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#define shext_seh_call shext_seh_run
#endif

static int run_seh(void (*fn)(void *), void *arg, DWORD *out_code)
{
    struct seh_node n = { 0, 0 };
    shext_seh_call(fn, arg, &n);
    if (out_code) *out_code = n.code;
    return n.caught != 0;
}

static DWORD WINAPI watchdog_proc(void *ev)
{
    if (WaitForSingleObject((HANDLE)ev, 4500) == WAIT_OBJECT_0) return 0;
    printf("FAIL: timeout/hang in step \"%s\"\n", g_step);
    fflush(stdout);
    ExitProcess(3);
}

static void *g_noacc; /* PAGE_NOACCESS page */
static BYTE *g_guard_rw; /* 2 pages: RW followed by PAGE_NOACCESS */

/* =========================================================================
 * 1. H14K-2: BeginBufferedAnimation probes + BufferedPaintClear/SetAlpha bounds
 * ========================================================================= */
typedef HANDLE (WINAPI *pfn_BeginBufferedPaint)(HDC, const RECT *, BP_BUFFERFORMAT, const BP_PAINTPARAMS *, HDC *);
typedef HRESULT (WINAPI *pfn_EndBufferedPaint)(HANDLE, BOOL);
typedef HRESULT (WINAPI *pfn_BufferedPaintClear)(HANDLE, const RECT *);
typedef HRESULT (WINAPI *pfn_BufferedPaintSetAlpha)(HANDLE, const RECT *, BYTE);
typedef HANDLE (WINAPI *pfn_BeginBufferedAnimation)(HWND, HDC, const RECT *, BP_BUFFERFORMAT, const BP_PAINTPARAMS *, const BP_ANIMATIONPARAMS *, HDC *, HDC *);
typedef HRESULT (WINAPI *pfn_EndBufferedAnimation)(HANDLE, BOOL);
typedef HRESULT (WINAPI *pfn_DrawThemeParentBackground)(HWND, HDC, const RECT *);
typedef HRESULT (WINAPI *pfn_SetWindowTheme)(HWND, LPCWSTR, LPCWSTR);
typedef HRESULT (WINAPI *pfn_GetThemePartSize)(HTHEME, HDC, int, int, const RECT *, enum THEMESIZE, SIZE *);
typedef HRESULT (WINAPI *pfn_GetThemeBackgroundContentRect)(HTHEME, HDC, int, int, const RECT *, RECT *);
typedef HRESULT (WINAPI *pfn_GetThemeTextExtent)(HTHEME, HDC, int, int, LPCWSTR, int, DWORD, const RECT *, RECT *);
typedef HRESULT (WINAPI *pfn_GetThemeColor)(HTHEME, int, int, int, COLORREF *);
typedef HTHEME (WINAPI *pfn_OpenThemeData)(HWND, LPCWSTR);
typedef HRESULT (WINAPI *pfn_CloseThemeData)(HTHEME);

struct bba_arg {
    pfn_BeginBufferedAnimation fn;
    HWND hwnd; HDC dc; const RECT *rc; const BP_PAINTPARAMS *pp; const BP_ANIMATIONPARAMS *ap; HDC *from; HDC *to;
    HANDLE res;
};
static void bba_call(void *p)
{
    struct bba_arg *a = (struct bba_arg *)p;
    a->res = a->fn(a->hwnd, a->dc, a->rc, BPBF_TOPDOWNDIB, a->pp, a->ap, a->from, a->to);
}

static void test_h14k2_buffered_paint(HWND hwnd)
{
    g_step = "H14K-2";
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL, "LoadLibrary(uxtheme)");
    if (!ux) return;
    pfn_BeginBufferedPaint pBBP = (pfn_BeginBufferedPaint)GetProcAddress(ux, "BeginBufferedPaint");
    pfn_EndBufferedPaint pEBP = (pfn_EndBufferedPaint)GetProcAddress(ux, "EndBufferedPaint");
    pfn_BufferedPaintClear pBPC = (pfn_BufferedPaintClear)GetProcAddress(ux, "BufferedPaintClear");
    pfn_BufferedPaintSetAlpha pBPSA = (pfn_BufferedPaintSetAlpha)GetProcAddress(ux, "BufferedPaintSetAlpha");
    pfn_BeginBufferedAnimation pBBA = (pfn_BeginBufferedAnimation)GetProcAddress(ux, "BeginBufferedAnimation");
    pfn_EndBufferedAnimation pEBA = (pfn_EndBufferedAnimation)GetProcAddress(ux, "EndBufferedAnimation");
    CHECK(pBBP && pEBP && pBPC && pBPSA && pBBA && pEBA, "uxtheme buffered paint exports");
    if (!pBBP || !pEBP || !pBPC || !pBPSA || !pBBA || !pEBA) return;

    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 32, 32);
    HGDIOBJ old = SelectObject(dc, bmp);

    RECT rc = { 0, 0, 16, 16 };
    BP_ANIMATIONPARAMS ap = { sizeof(ap), 0, BPAS_LINEAR, 50 };
    BP_PAINTPARAMS pp_bad_exc = { sizeof(pp_bad_exc), 0, (const RECT *)g_noacc, NULL };
    BP_PAINTPARAMS pp_bad_bf = { sizeof(pp_bad_bf), 0, NULL, (const BLENDFUNCTION *)g_noacc };
    HDC fdc = NULL, tdc = NULL;
    DWORD code = 0;

    /* Unprobed from, to, rc, ap, bpp, prcExclude, pBlendFunction must not AV */
    struct bba_arg cases[7] = {
        { pBBA, hwnd, dc, &rc, NULL, &ap, (HDC *)g_noacc, &tdc, (HANDLE)1 },
        { pBBA, hwnd, dc, &rc, NULL, &ap, &fdc, (HDC *)g_noacc, (HANDLE)1 },
        { pBBA, hwnd, dc, (const RECT *)g_noacc, NULL, &ap, &fdc, &tdc, (HANDLE)1 },
        { pBBA, hwnd, dc, &rc, NULL, (const BP_ANIMATIONPARAMS *)g_noacc, &fdc, &tdc, (HANDLE)1 },
        { pBBA, hwnd, dc, &rc, (const BP_PAINTPARAMS *)g_noacc, &ap, &fdc, &tdc, (HANDLE)1 },
        { pBBA, hwnd, dc, &rc, &pp_bad_exc, &ap, &fdc, &tdc, (HANDLE)1 },
        { pBBA, hwnd, dc, &rc, &pp_bad_bf, &ap, &fdc, &tdc, (HANDLE)1 },
    };
    for (int i = 0; i < 7; i++) {
        int caught = run_seh(bba_call, &cases[i], &code);
        CHECK(!caught && cases[i].res == NULL, "BBA bad ptr case %d: caught=%d code=0x%lx res=%p",
              i, caught, (unsigned long)code, cases[i].res);
        if (cases[i].res && cases[i].res != (HANDLE)1) pEBA(cases[i].res, FALSE);
    }

    /* Normal BeginBufferedAnimation + EndBufferedAnimation */
    fdc = tdc = NULL;
    HANDLE anim = pBBA(hwnd, dc, &rc, BPBF_DIB, NULL, &ap, &fdc, &tdc);
    CHECK(anim != NULL && fdc != NULL && tdc != NULL, "BBA normal failed");
    if (anim) CHECK(pEBA(anim, FALSE) == S_OK, "EBA normal failed");

    /* Bottom-up BPBF_DIB: BufferedPaintClear / SetAlpha with bad RECT and out-of-bounds RECT */
    HDC bdc = NULL;
    HANDLE bp = pBBP(dc, &rc, BPBF_DIB, NULL, &bdc);
    CHECK(bp != NULL && bdc != NULL, "BBP BPBF_DIB failed");
    if (bp) {
        RECT oob = { -100, -100, 1000, 1000 };
        CHECK(pBPC(bp, (const RECT *)g_noacc) == S_OK, "BPC bad rect");
        CHECK(pBPC(bp, &oob) == S_OK, "BPC oob rect");
        CHECK(pBPSA(bp, &oob, 0x80) == S_OK, "BPSA oob rect");
        pEBP(bp, FALSE);
    }

    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
}

/* =========================================================================
 * 2. H14K-29: run_dde_command ACP encoding, SEH unwind cleanup, NX IAT guard
 * ========================================================================= */
static DWORD g_dde_srv_inst;
static HSZ g_dde_srv_svc;
static HSZ g_dde_srv_top;
static volatile int g_dde_connected;
static volatile int g_dde_disconnected;
static volatile int g_dde_exec_calls;
static volatile int g_dde_raise_in_exec;
static BYTE g_dde_exec_bytes[128];
static DWORD g_dde_exec_len;

static HDDEDATA CALLBACK dde_srv_cb(UINT uType, UINT uFmt, HCONV hconv, HSZ hsz1, HSZ hsz2,
                                    HDDEDATA hdata, ULONG_PTR dwData1, ULONG_PTR dwData2)
{
    (void)uFmt; (void)hconv; (void)hsz1; (void)hsz2; (void)dwData1; (void)dwData2;
    if (uType == XTYP_CONNECT) {
        g_dde_connected++;
        return (HDDEDATA)TRUE;
    }
    if (uType == XTYP_DISCONNECT) {
        g_dde_disconnected++;
        return (HDDEDATA)0;
    }
    if (uType == XTYP_EXECUTE) {
        g_dde_exec_calls++;
        g_dde_exec_len = DdeGetData(hdata, g_dde_exec_bytes, sizeof(g_dde_exec_bytes) - 1, 0);
        if (g_dde_exec_len < sizeof(g_dde_exec_bytes)) g_dde_exec_bytes[g_dde_exec_len] = 0;
        if (g_dde_raise_in_exec) {
            RaiseException(0xE0001440u, 0, 0, NULL);
        }
        return (HDDEDATA)DDE_FACK;
    }
    return (HDDEDATA)0;
}

struct shlexec_arg {
    SHELLEXECUTEINFOW sei;
    BOOL ok;
};
static void shlexec_call(void *p)
{
    struct shlexec_arg *a = (struct shlexec_arg *)p;
    a->ok = ShellExecuteExW(&a->sei);
}

static void reg_set_w(HKEY root, const WCHAR *sub, const WCHAR *val)
{
    HKEY k = NULL;
    if (RegCreateKeyExW(root, sub, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
        RegCloseKey(k);
    }
}

/* Locate shell32.dll's IAT slot for user32!WaitForInputIdle if materialized */
static void **find_shell32_wfii_iat(void)
{
    BYTE *base = (BYTE *)GetModuleHandleA("shell32.dll");
    if (!base) return NULL;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    DWORD imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!imp_rva) return NULL;
    IMAGE_IMPORT_DESCRIPTOR *desc = (IMAGE_IMPORT_DESCRIPTOR *)(base + imp_rva);
    for (; desc->Name && desc->OriginalFirstThunk && desc->FirstThunk; desc++) {
        const char *dll = (const char *)(base + desc->Name);
        if (_stricmp(dll, "user32.dll") != 0 && _stricmp(dll, "user32") != 0) continue;
        ULONG_PTR *ilt = (ULONG_PTR *)(base + desc->OriginalFirstThunk);
        void **iat = (void **)(base + desc->FirstThunk);
        for (int i = 0; ilt[i]; i++) {
            if (ilt[i] & IMAGE_ORDINAL_FLAG) continue;
            IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME *)(base + ilt[i]);
            if (strcmp((const char *)ibn->Name, "WaitForInputIdle") == 0) return &iat[i];
        }
    }
    return NULL;
}

static void test_h14k29_dde(void)
{
    g_step = "H14K-29";
    /* Use non-ASCII character U+00E9 (e-acute) only if current ACP encodes it as single non-UTF-8 byte (e.g. CP1252 = 0xE9). */
    WCHAR eacute = 0x00E9;
    char acp_ch[8] = {};
    BOOL used_def = FALSE;
    int acp_n = WideCharToMultiByte(CP_ACP, 0, &eacute, 1, acp_ch, sizeof(acp_ch), NULL, &used_def);
    int use_nonascii = (acp_n == 1 && !used_def && (unsigned char)acp_ch[0] != 0xC3u);

    const WCHAR *app_w = use_nonascii ? L"T1440Caf\x00E9" : L"T1440Cafe";
    const WCHAR *top_w = use_nonascii ? L"Top\x00E9" : L"TopE";
    const WCHAR *cmd_w = use_nonascii ? L"[open(\"Caf\x00E9\")]" : L"[open(\"Cafe\")]";

    /* Register temporary file association under HKCU\Software\Classes */
    reg_set_w(HKEY_CURRENT_USER, L"Software\\Classes\\.t1440dde", L"T1440DdeProg");
    reg_set_w(HKEY_CURRENT_USER, L"Software\\Classes\\T1440DdeProg\\shell\\open\\command", L"cmd.exe /c exit 0");
    reg_set_w(HKEY_CURRENT_USER, L"Software\\Classes\\T1440DdeProg\\shell\\open\\ddeexec", cmd_w);
    reg_set_w(HKEY_CURRENT_USER, L"Software\\Classes\\T1440DdeProg\\shell\\open\\ddeexec\\application", app_w);
    reg_set_w(HKEY_CURRENT_USER, L"Software\\Classes\\T1440DdeProg\\shell\\open\\ddeexec\\topic", top_w);

    /* Create dummy target file */
    WCHAR tmp_dir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(fpath, L"%st1440_test.t1440dde", tmp_dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    /* Start Unicode DDE server registering app_w */
    g_dde_srv_inst = 0;
    UINT ir = DdeInitializeW(&g_dde_srv_inst, dde_srv_cb, APPCLASS_STANDARD, 0);
    CHECK(ir == DMLERR_NO_ERROR, "DdeInitializeW failed: %u", ir);
    if (ir == DMLERR_NO_ERROR) {
        g_dde_srv_svc = DdeCreateStringHandleW(g_dde_srv_inst, app_w, CP_WINUNICODE);
        g_dde_srv_top = DdeCreateStringHandleW(g_dde_srv_inst, top_w, CP_WINUNICODE);
        DdeNameService(g_dde_srv_inst, g_dde_srv_svc, 0, DNS_REGISTER);

        /* 2a: Normal ShellExecuteExW -> must connect with ACP service/topic and send ACP execute command */
        g_dde_connected = g_dde_disconnected = g_dde_exec_calls = g_dde_raise_in_exec = 0;
        memset(g_dde_exec_bytes, 0, sizeof(g_dde_exec_bytes));
        g_dde_exec_len = 0;

        SHELLEXECUTEINFOW sei = {};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_FLAG_NO_UI;
        sei.lpVerb = L"open";
        sei.lpFile = fpath;
        sei.nShow = SW_HIDE;
        BOOL ok = ShellExecuteExW(&sei);
        CHECK(ok && g_dde_connected >= 1 && g_dde_exec_calls == 1,
              "DDE ACP connect/exec failed: ok=%d conn=%d exec=%d", ok, g_dde_connected, g_dde_exec_calls);
        if (use_nonascii && g_dde_exec_calls == 1) {
            char expected[64] = {};
            WideCharToMultiByte(CP_ACP, 0, cmd_w, -1, expected, sizeof(expected), NULL, NULL);
            CHECK(strcmp((const char *)g_dde_exec_bytes, expected) == 0,
                  "DDE exec bytes mismatch (UTF-8 vs ACP): got='%s' want='%s'",
                  (const char *)g_dde_exec_bytes, expected);
        }

        /* 2b: SEH unwind from XTYP_EXECUTE must disconnect conversation (no leak) */
        g_dde_disconnected = 0;
        g_dde_raise_in_exec = 1;
        struct shlexec_arg sa = {};
        sa.sei.cbSize = sizeof(sa.sei);
        sa.sei.fMask = SEE_MASK_FLAG_NO_UI;
        sa.sei.lpVerb = L"open";
        sa.sei.lpFile = fpath;
        sa.sei.nShow = SW_HIDE;
        DWORD code = 0;
        int caught = run_seh(shlexec_call, &sa, &code);
        CHECK(caught && code == 0xE0001440u, "DDE SEH unwind not caught: caught=%d code=0x%lx", caught, (unsigned long)code);
        CHECK(g_dde_disconnected >= 1, "DDE SEH unwind leaked conversation (XTYP_DISCONNECT count=%d)", g_dde_disconnected);
        g_dde_raise_in_exec = 0;

        DdeNameService(g_dde_srv_inst, g_dde_srv_svc, 0, DNS_UNREGISTER);
        DdeFreeStringHandle(g_dde_srv_inst, g_dde_srv_svc);
        DdeFreeStringHandle(g_dde_srv_inst, g_dde_srv_top);
        DdeUninitialize(g_dde_srv_inst);
    }

    /* 2c: NX IAT WaitForInputIdle must NOT jump to non-executable memory */
    void **iat_slot = find_shell32_wfii_iat();
    if (iat_slot) {
        DWORD old_prot = 0;
        void *orig = *iat_slot;
        BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (nx && VirtualProtect(iat_slot, sizeof(void *), PAGE_READWRITE, &old_prot)) {
            nx[0] = 0xC3; /* RET on NX page */
            *iat_slot = nx;
            /* No DDE server registered -> launches command, calls resolve_wfii(), must NOT crash on NX! */
            struct shlexec_arg sa = {};
            sa.sei.cbSize = sizeof(sa.sei);
            sa.sei.fMask = SEE_MASK_FLAG_NO_UI;
            sa.sei.lpVerb = L"open";
            sa.sei.lpFile = fpath;
            sa.sei.nShow = SW_HIDE;
            DWORD code = 0;
            int caught = run_seh(shlexec_call, &sa, &code);
            *iat_slot = orig;
            VirtualProtect(iat_slot, sizeof(void *), old_prot, &old_prot);
            CHECK(!caught, "NX IAT WaitForInputIdle crashed: code=0x%lx", (unsigned long)code);
        }
        if (nx) VirtualFree(nx, 0, MEM_RELEASE);
    }

    DeleteFileW(fpath);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\.t1440dde");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\T1440DdeProg");
}

/* =========================================================================
 * 3. H14K-30: SEH unwind leaks in shell_ext.cpp
 * ========================================================================= */
static volatile int g_dtpb_raise;
static volatile int g_dtpb_erase_seen;
static volatile int g_dtpb_nested_mode; /* 1=outer calls inner; 2=inner __builtin_longjmp back to outer */
static pfn_DrawThemeParentBackground g_dtpb_fn;
static HWND g_dtpb_child2;
static void *g_dtpb_jb[5];
static LRESULT CALLBACK dtpb_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_ERASEBKGND) {
        g_dtpb_erase_seen++;
        if (g_dtpb_raise) RaiseException(0xE0001441u, 0, 0, NULL);
        if (g_dtpb_nested_mode == 1) {
            g_dtpb_nested_mode = 2;
            if (__builtin_setjmp(g_dtpb_jb) == 0) {
                RECT r2 = { 1, 1, 9, 9 };
                g_dtpb_fn(g_dtpb_child2, (HDC)w, &r2);
            }
            g_dtpb_nested_mode = 0;
            return 1;
        }
        if (g_dtpb_nested_mode == 2) {
            __builtin_longjmp(g_dtpb_jb, 1);
        }
        return 1;
    }
    return DefWindowProcW(h, m, w, l);
}

struct dtpb_arg {
    pfn_DrawThemeParentBackground fn;
    HWND child; HDC dc; const RECT *rc; HRESULT hr;
};
static void dtpb_call(void *p)
{
    struct dtpb_arg *a = (struct dtpb_arg *)p;
    a->hr = a->fn(a->child, a->dc, a->rc);
}

/* Custom guest IShellFolder2 for AssocGetDetailsOfPropKey unwind test */
static volatile LONG g_sf2_refs = 1;
typedef HRESULT (WINAPI *pfn_AssocGetDetailsOfPropKey)(void *, const void *, const void *, void *, BOOL *);
static const GUID kIID_IShellFolder2 = { 0x93f2f68c, 0x1d1b, 0x11d3, { 0xa3, 0x0e, 0x00, 0xc0, 0x4f, 0x79, 0xab, 0xd1 } };

struct fake_sf2;
struct fake_sf2_vtbl {
    HRESULT (WINAPI *QI)(struct fake_sf2 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct fake_sf2 *);
    ULONG (WINAPI *Release)(struct fake_sf2 *);
    void *pad[14];
    HRESULT (WINAPI *GetDetailsEx)(struct fake_sf2 *, const void *, const void *, void *);
};
struct fake_sf2 { const struct fake_sf2_vtbl *vt; };

static HRESULT WINAPI sf2_qi(struct fake_sf2 *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IShellFolder2) || IsEqualGUID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&g_sf2_refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sf2_addref(struct fake_sf2 *s) { (void)s; return (ULONG)InterlockedIncrement(&g_sf2_refs); }
static ULONG WINAPI sf2_release(struct fake_sf2 *s) { (void)s; return (ULONG)InterlockedDecrement(&g_sf2_refs); }
static HRESULT WINAPI sf2_get_details(struct fake_sf2 *s, const void *p, const void *k, void *v)
{
    (void)s; (void)p; (void)k; (void)v;
    RaiseException(0xE0001442u, 0, 0, NULL);
    return E_FAIL;
}
static const struct fake_sf2_vtbl g_sf2_vtbl = {
    sf2_qi, sf2_addref, sf2_release,
    { (void *)sf2_addref, (void *)sf2_addref, (void *)sf2_addref, (void *)sf2_addref,
      (void *)sf2_addref, (void *)sf2_addref, (void *)sf2_addref, (void *)sf2_addref,
      (void *)sf2_addref, (void *)sf2_addref, (void *)sf2_addref, (void *)sf2_addref,
      (void *)sf2_addref, (void *)sf2_addref },
    sf2_get_details
};
struct assoc_arg { pfn_AssocGetDetailsOfPropKey fn; void *sf; };
static void assoc_call(void *p)
{
    struct assoc_arg *a = (struct assoc_arg *)p;
    BYTE pidl[4] = {};
    BYTE pkey[20] = {};
    BYTE pv[32] = {};
    BOOL found = FALSE;
    a->fn(a->sf, pidl, pkey, pv, &found);
}

/* Custom guest IAccessible for WindowFromAccessibleObject unwind test:
 * child->get_accParent returns parent (refs=1); then child->Release raises SEH.
 * parent MUST still be released (refs drops to 0) on SEH unwind! */
static volatile LONG g_acc_parent_refs;
static volatile LONG g_acc_child_refs;
struct fake_acc;
struct fake_acc_vtbl {
    HRESULT (WINAPI *QI)(struct fake_acc *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct fake_acc *);
    ULONG (WINAPI *Release)(struct fake_acc *);
    void *disp[4]; /* slots 3..6 */
    HRESULT (WINAPI *get_accParent)(struct fake_acc *, IDispatch **); /* slot 7 */
    void *more[15]; /* slots 8..22 */
    HRESULT (WINAPI *accNavigate)(struct fake_acc *, long, VARIANT, VARIANT *); /* slot 23 */
};
struct fake_acc { const struct fake_acc_vtbl *vt; int is_child; struct fake_acc *parent; };

static HRESULT WINAPI facc_qi(struct fake_acc *s, REFIID iid, void **out)
{
    (void)s; (void)iid;
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI facc_addref(struct fake_acc *s)
{
    return (ULONG)InterlockedIncrement(s->is_child ? &g_acc_child_refs : &g_acc_parent_refs);
}
static ULONG WINAPI facc_release(struct fake_acc *s)
{
    LONG r = InterlockedDecrement(s->is_child ? &g_acc_child_refs : &g_acc_parent_refs);
    if (s->is_child && r == 1) {
        /* Raising during refs.undo(cur) after get_accParent returned parent! */
        RaiseException(0xE0001443u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI facc_get_parent(struct fake_acc *s, IDispatch **pp)
{
    if (s->is_child && s->parent) {
        InterlockedIncrement(&g_acc_parent_refs);
        *pp = (IDispatch *)s->parent;
        return S_OK;
    }
    *pp = NULL;
    return S_FALSE;
}
static HRESULT WINAPI facc_nav(struct fake_acc *s, long d, VARIANT st, VARIANT *end)
{
    (void)s; (void)d; (void)st; (void)end;
    return S_FALSE;
}
static const struct fake_acc_vtbl g_facc_vtbl = {
    facc_qi, facc_addref, facc_release,
    { (void *)facc_addref, (void *)facc_addref, (void *)facc_addref, (void *)facc_addref },
    facc_get_parent,
    { (void *)facc_addref, (void *)facc_addref, (void *)facc_addref, (void *)facc_addref,
      (void *)facc_addref, (void *)facc_addref, (void *)facc_addref, (void *)facc_addref,
      (void *)facc_addref, (void *)facc_addref, (void *)facc_addref, (void *)facc_addref,
      (void *)facc_addref, (void *)facc_addref, (void *)facc_addref },
    facc_nav
};

typedef HRESULT (WINAPI *pfn_WindowFromAccessibleObject)(IAccessible *, HWND *);
struct wfao_arg { pfn_WindowFromAccessibleObject fn; IAccessible *acc; };
static void wfao_call(void *p)
{
    struct wfao_arg *a = (struct wfao_arg *)p;
    HWND hw = NULL;
    a->fn(a->acc, &hw);
}

/* SHChangeNotify NewDelivery SEH unwind test */
static volatile HANDLE g_shcn_hnd;
static volatile DWORD g_shcn_pid;
static LRESULT CALLBACK shcn_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 77) {
        g_shcn_hnd = (HANDLE)w;
        g_shcn_pid = (DWORD)l;
        RaiseException(0xE0001444u, 0, 0, NULL);
    }
    return DefWindowProcW(h, m, w, l);
}
struct shcn_arg { int dummy; };
static void shcn_call(void *p)
{
    (void)p;
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST | SHCNF_FLUSH, NULL, NULL);
}

static void test_h14k30_unwind(void)
{
    g_step = "H14K-30";
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    pfn_DrawThemeParentBackground pDTPB = ux ? (pfn_DrawThemeParentBackground)GetProcAddress(ux, "DrawThemeParentBackground") : NULL;
    CHECK(pDTPB != NULL, "DrawThemeParentBackground export");
    if (pDTPB) {
        WNDCLASSW wc = {};
        wc.lpfnWndProc = dtpb_parent_proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"T1440DtpbParent";
        RegisterClassW(&wc);
        HWND par = CreateWindowExW(0, wc.lpszClassName, L"P", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
        HWND ch = CreateWindowExW(0, L"STATIC", L"C", WS_CHILD | WS_VISIBLE, 20, 30, 60, 40, par, NULL, wc.hInstance, NULL);
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(dc, 200, 200);
        HGDIOBJ old = SelectObject(dc, bmp);

        /* 3a: Unprobed r must return E_POINTER without AV */
        struct dtpb_arg a1 = { pDTPB, ch, dc, (const RECT *)g_noacc, S_OK };
        DWORD code = 0;
        int caught = run_seh(dtpb_call, &a1, &code);
        CHECK(!caught && a1.hr == E_POINTER, "DTPB bad r: caught=%d hr=0x%lx", caught, (unsigned long)a1.hr);

        /* 3b: SEH unwind from WM_ERASEBKGND must restore viewport origin, clip rgn, and dtpb_depth */
        SetViewportOrgEx(dc, 7, 11, NULL);
        HRGN init_clip = CreateRectRgn(0, 0, 150, 150);
        SelectClipRgn(dc, init_clip);
        DeleteObject(init_clip);

        RECT sub = { 5, 5, 25, 25 };
        g_dtpb_raise = 1;
        g_dtpb_erase_seen = 0;
        struct dtpb_arg a2 = { pDTPB, ch, dc, &sub, S_OK };
        caught = run_seh(dtpb_call, &a2, &code);
        CHECK(caught && code == 0xE0001441u, "DTPB SEH not caught: caught=%d code=0x%lx", caught, (unsigned long)code);

        POINT org = { -1, -1 };
        GetViewportOrgEx(dc, &org);
        CHECK(org.x == 7 && org.y == 11, "DTPB unwind corrupted viewport org: (%ld,%ld) want (7,11)", org.x, org.y);

        RECT cbox = {};
        GetClipBox(dc, &cbox);
        CHECK(cbox.right >= 100 && cbox.bottom >= 100,
              "DTPB unwind corrupted clip box: (%ld,%ld,%ld,%ld)", cbox.left, cbox.top, cbox.right, cbox.bottom);

        /* Verify dtpb_depth restored so a subsequent call actually draws */
        g_dtpb_raise = 0;
        g_dtpb_erase_seen = 0;
        CHECK(pDTPB(ch, dc, &sub) == S_OK && g_dtpb_erase_seen == 1,
              "DTPB subsequent call blocked (dtpb_depth stuck?): seen=%d", g_dtpb_erase_seen);

        /* 3b2 (R1 #2): Nested DrawThemeParentBackground with inner __builtin_longjmp back to outer
         * must drain inner dtpb_restore BEFORE outer dtpb_restore (on_unwind.back() ordering). */
        HWND ch2 = CreateWindowExW(0, L"STATIC", L"C2", WS_CHILD | WS_VISIBLE, 50, 60, 40, 30, par, NULL, wc.hInstance, NULL);
        SetViewportOrgEx(dc, 13, 17, NULL);
        HRGN c2 = CreateRectRgn(0, 0, 140, 140);
        SelectClipRgn(dc, c2);
        DeleteObject(c2);
        g_dtpb_fn = pDTPB;
        g_dtpb_child2 = ch2;
        g_dtpb_nested_mode = 1;
        CHECK(pDTPB(ch, dc, &sub) == S_OK, "DTPB nested longjmp failed");
        g_dtpb_nested_mode = 0;
        org.x = org.y = -1;
        GetViewportOrgEx(dc, &org);
        CHECK(org.x == 13 && org.y == 17, "DTPB nested longjmp clobbered org: (%ld,%ld) want (13,17)", org.x, org.y);
        GetClipBox(dc, &cbox);
        CHECK(cbox.right >= 100 && cbox.bottom >= 100,
              "DTPB nested longjmp clobbered clip box: (%ld,%ld,%ld,%ld)", cbox.left, cbox.top, cbox.right, cbox.bottom);
        DestroyWindow(ch2);

        SelectObject(dc, old);
        DeleteObject(bmp);
        DeleteDC(dc);
        DestroyWindow(par);
    }

    /* 3c: AssocGetDetailsOfPropKey SEH unwind must release sf2 */
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    pfn_AssocGetDetailsOfPropKey pAGD = sh32 ? (pfn_AssocGetDetailsOfPropKey)GetProcAddress(sh32, "AssocGetDetailsOfPropKey") : NULL;
    CHECK(pAGD != NULL, "AssocGetDetailsOfPropKey export");
    if (pAGD) {
        struct fake_sf2 sf = { &g_sf2_vtbl };
        g_sf2_refs = 1;
        struct assoc_arg aa = { pAGD, &sf };
        DWORD code = 0;
        int caught = run_seh(assoc_call, &aa, &code);
        CHECK(caught && code == 0xE0001442u, "AssocGetDetailsOfPropKey SEH not caught");
        CHECK(g_sf2_refs == 1, "AssocGetDetailsOfPropKey leaked sf2 refcount: %ld (want 1)", g_sf2_refs);
    }

    /* 3d: WindowFromAccessibleObject SEH unwind during cur->Release must release parent_disp */
    HMODULE oa = LoadLibraryA("oleacc.dll");
    pfn_WindowFromAccessibleObject pWFAO = oa ? (pfn_WindowFromAccessibleObject)GetProcAddress(oa, "WindowFromAccessibleObject") : NULL;
    CHECK(pWFAO != NULL, "WindowFromAccessibleObject export");
    if (pWFAO) {
        g_acc_parent_refs = 0;
        g_acc_child_refs = 1;
        struct fake_acc par = { &g_facc_vtbl, 0, NULL };
        struct fake_acc ch = { &g_facc_vtbl, 1, &par };
        struct wfao_arg wa = { pWFAO, (IAccessible *)&ch };
        DWORD code = 0;
        int caught = run_seh(wfao_call, &wa, &code);
        CHECK(caught && code == 0xE0001443u, "WFAO SEH not caught");
        CHECK(g_acc_parent_refs == 0, "WindowFromAccessibleObject leaked parent_disp refcount: %ld (want 0)", g_acc_parent_refs);
    }

    /* 3e: SHChangeNotify sync NewDelivery SEH unwind must free SHAllocShared handle */
    typedef ULONG (WINAPI *pfn_SHCNReg)(HWND, int, LONG, UINT, int, const SHChangeNotifyEntry *);
    typedef BOOL (WINAPI *pfn_SHCNDereg)(ULONG);
    typedef void *(WINAPI *pfn_SHLockShared)(HANDLE, DWORD);
    typedef BOOL (WINAPI *pfn_SHUnlockShared)(void *);
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    pfn_SHCNReg pReg = sh32 ? (pfn_SHCNReg)GetProcAddress(sh32, "SHChangeNotifyRegister") : NULL;
    pfn_SHCNDereg pDereg = sh32 ? (pfn_SHCNDereg)GetProcAddress(sh32, "SHChangeNotifyDeregister") : NULL;
    pfn_SHLockShared pLock = shlw ? (pfn_SHLockShared)GetProcAddress(shlw, "SHLockShared") : NULL;
    pfn_SHUnlockShared pUnlock = shlw ? (pfn_SHUnlockShared)GetProcAddress(shlw, "SHUnlockShared") : NULL;
    if (pReg && pDereg && pLock && pUnlock) {
        WNDCLASSW wc = {};
        wc.lpfnWndProc = shcn_wnd_proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"T1440ShcnWnd";
        RegisterClassW(&wc);
        HWND hw = CreateWindowExW(0, wc.lpszClassName, L"S", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
        SHChangeNotifyEntry ent = { NULL, TRUE };
        ULONG reg_id = pReg(hw, SHCNRF_ShellLevel | SHCNRF_NewDelivery, SHCNE_ASSOCCHANGED, WM_USER + 77, 1, &ent);
        CHECK(reg_id != 0, "SHChangeNotifyRegister failed");
        if (reg_id) {
            g_shcn_hnd = NULL;
            g_shcn_pid = 0;
            struct shcn_arg sa = { 0 };
            DWORD code = 0;
            int caught = run_seh(shcn_call, &sa, &code);
            CHECK(caught && code == 0xE0001444u, "SHChangeNotify SEH not caught");
            CHECK(g_shcn_hnd != NULL, "SHChangeNotify did not deliver handle");
            if (g_shcn_hnd) {
                void *lk = pLock(g_shcn_hnd, g_shcn_pid);
                CHECK(lk == NULL, "SHChangeNotify leaked SHAllocShared handle on SEH unwind");
                if (lk) pUnlock(lk);
            }
            pDereg(reg_id);
        }
        DestroyWindow(hw);
    }
}

/* =========================================================================
 * 4. H14K-59: Unprobed guest pointers in shell_ext.cpp
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_SHGetPropertyStoreForWindow)(HWND, REFIID, void **);
typedef HRESULT (WINAPI *pfn_AccessibleObjectFromWindow)(HWND, DWORD, REFIID, void **);
struct probe_fn_arg {
    int kind;
    HWND hwnd;
    HTHEME theme;
    HDC dc;
    IAccessible *acc;
    IOleWindow *ow;
    pfn_SHGetPropertyStoreForWindow pGPSW;
    pfn_SetWindowTheme pSWT;
    pfn_GetThemePartSize pGTPS;
    pfn_GetThemeBackgroundContentRect pGTBCR;
    pfn_GetThemeTextExtent pGTTE;
    pfn_GetThemeColor pGTC;
    HRESULT hr;
};
static void probe_fn_call(void *p)
{
    struct probe_fn_arg *a = (struct probe_fn_arg *)p;
    RECT r = { 0, 0, 40, 20 };
    SIZE sz = {};
    VARIANT self = {}; self.vt = VT_I4; self.lVal = CHILDID_SELF;
    void *out = NULL;
    LONG lx = 0;
    switch (a->kind) {
    case 0: a->hr = a->pGPSW(a->hwnd, &IID_IUnknown, (void **)g_noacc); break;
    case 1: a->hr = a->pGPSW(a->hwnd, (REFIID)g_noacc, &out); break;
    case 2: a->hr = a->pSWT(a->hwnd, (LPCWSTR)g_noacc, L""); break;
    case 3: a->hr = a->pSWT(a->hwnd, L"", (LPCWSTR)g_noacc); break;
    case 4: a->hr = a->pGTPS(a->theme, a->dc, 1, 1, &r, TS_DRAW, (SIZE *)g_noacc); break;
    case 5: a->hr = a->pGTPS(a->theme, a->dc, 1, 1, (const RECT *)g_noacc, TS_DRAW, &sz); break;
    case 6: a->hr = a->pGTBCR(a->theme, a->dc, 1, 1, (const RECT *)g_noacc, &r); break;
    case 7: a->hr = a->pGTBCR(a->theme, a->dc, 1, 1, &r, (RECT *)g_noacc); break;
    case 8: a->hr = a->pGTTE(a->theme, a->dc, 1, 1, L"hi", 2, 0, (const RECT *)g_noacc, &r); break;
    case 9: a->hr = a->pGTTE(a->theme, a->dc, 1, 1, L"hi", 2, 0, &r, (RECT *)g_noacc); break;
    case 10: a->hr = a->pGTC(a->theme, 1, 1, 3803, (COLORREF *)g_noacc); break;
    case 11: a->hr = IAccessible_get_accParent(a->acc, (IDispatch **)g_noacc); break;
    case 12: a->hr = IAccessible_get_accValue(a->acc, self, (BSTR *)g_noacc); break;
    case 13: a->hr = IAccessible_get_accDescription(a->acc, self, (BSTR *)g_noacc); break;
    case 14: a->hr = IAccessible_get_accRole(a->acc, self, (VARIANT *)g_noacc); break;
    case 15: a->hr = IAccessible_get_accState(a->acc, self, (VARIANT *)g_noacc); break;
    case 16: a->hr = IAccessible_get_accHelp(a->acc, self, (BSTR *)g_noacc); break;
    case 17: a->hr = IAccessible_get_accHelpTopic(a->acc, (BSTR *)g_noacc, self, &lx); break;
    case 18: a->hr = IAccessible_get_accSelection(a->acc, (VARIANT *)g_noacc); break;
    case 19: a->hr = IAccessible_get_accDefaultAction(a->acc, self, (BSTR *)g_noacc); break;
    case 20: a->hr = IAccessible_accLocation(a->acc, (long *)g_noacc, &lx, &lx, &lx, self); break;
    case 21: a->hr = IAccessible_accNavigate(a->acc, 1, self, (VARIANT *)g_noacc); break;
    case 22: a->hr = IAccessible_accHitTest(a->acc, 1, 1, (VARIANT *)g_noacc); break;
    case 23: a->hr = IOleWindow_GetWindow(a->ow, (HWND *)g_noacc); break;
    }
}

static void test_h14k59_probes(HWND hwnd)
{
    g_step = "H14K-59";
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    HMODULE oa = LoadLibraryA("oleacc.dll");
    pfn_SHGetPropertyStoreForWindow pGPSW = sh32 ? (pfn_SHGetPropertyStoreForWindow)GetProcAddress(sh32, "SHGetPropertyStoreForWindow") : NULL;
    pfn_SetWindowTheme pSWT = ux ? (pfn_SetWindowTheme)GetProcAddress(ux, "SetWindowTheme") : NULL;
    pfn_OpenThemeData pOTD = ux ? (pfn_OpenThemeData)GetProcAddress(ux, "OpenThemeData") : NULL;
    pfn_CloseThemeData pCTD = ux ? (pfn_CloseThemeData)GetProcAddress(ux, "CloseThemeData") : NULL;
    pfn_GetThemePartSize pGTPS = ux ? (pfn_GetThemePartSize)GetProcAddress(ux, "GetThemePartSize") : NULL;
    pfn_GetThemeBackgroundContentRect pGTBCR = ux ? (pfn_GetThemeBackgroundContentRect)GetProcAddress(ux, "GetThemeBackgroundContentRect") : NULL;
    pfn_GetThemeTextExtent pGTTE = ux ? (pfn_GetThemeTextExtent)GetProcAddress(ux, "GetThemeTextExtent") : NULL;
    pfn_GetThemeColor pGTC = ux ? (pfn_GetThemeColor)GetProcAddress(ux, "GetThemeColor") : NULL;
    pfn_AccessibleObjectFromWindow pAOFW = oa ? (pfn_AccessibleObjectFromWindow)GetProcAddress(oa, "AccessibleObjectFromWindow") : NULL;
    CHECK(pGPSW && pSWT && pOTD && pCTD && pGTPS && pGTBCR && pGTTE && pGTC && pAOFW, "H14K-59 exports");
    if (!pGPSW || !pSWT || !pOTD || !pCTD || !pGTPS || !pGTBCR || !pGTTE || !pGTC || !pAOFW) return;

    HTHEME theme = pOTD(hwnd, L"BUTTON");
    HDC dc = CreateCompatibleDC(NULL);
    IAccessible *acc = NULL;
    IOleWindow *ow = NULL;
    pAOFW(hwnd, OBJID_WINDOW, &IID_IAccessible, (void **)&acc);
    if (acc) IAccessible_QueryInterface(acc, &IID_IOleWindow, (void **)&ow);
    CHECK(theme != NULL && acc != NULL && ow != NULL, "theme/acc/ow setup");
    if (theme && acc && ow) {
        struct probe_fn_arg a = { 0, hwnd, theme, dc, acc, ow, pGPSW, pSWT, pGTPS, pGTBCR, pGTTE, pGTC, S_OK };
        for (int k = 0; k < 24; k++) {
            a.kind = k;
            a.hr = S_OK;
            DWORD code = 0;
            int caught = run_seh(probe_fn_call, &a, &code);
            CHECK(!caught && FAILED(a.hr), "H14K-59 probe case %d: caught=%d code=0x%lx hr=0x%lx",
                  k, caught, (unsigned long)code, (unsigned long)a.hr);
        }
    }
    if (ow) IOleWindow_Release(ow);
    if (acc) IAccessible_Release(acc);
    if (theme) pCTD(theme);
    DeleteDC(dc);
}

/* =========================================================================
 * 5. SIB-H14B-1: SHOpenFolderAndSelectItems CabinetWClass DispatchMessageW
 * ========================================================================= */
static void test_sib_h14b1_open_folder(void)
{
    g_step = "SIB-H14B-1";
    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    LPITEMIDLIST pidl = NULL;
    if (SHParseDisplayName(tmp_dir, NULL, &pidl, 0, NULL) == S_OK && pidl) {
        HRESULT hr = SHOpenFolderAndSelectItems(pidl, 0, NULL, 0);
        CHECK(hr == S_OK, "SHOpenFolderAndSelectItems hr=0x%lx", (unsigned long)hr);
        HWND cab = FindWindowW(L"CabinetWClass", NULL);
        CHECK(cab != NULL, "CabinetWClass window not created");
        if (cab) {
            /* PostMessageW(WM_CLOSE) relies on open_folder_thread's GetMessageW/DispatchMessageW loop.
             * On non-LAA i386 before fix, DispatchMessageW(&host_stack_msg) silently dropped WM_CLOSE! */
            PostMessageW(cab, WM_CLOSE, 0, 0);
            int closed = 0;
            for (int i = 0; i < 40; i++) {
                if (!IsWindow(cab)) { closed = 1; break; }
                Sleep(15);
            }
            CHECK(closed, "CabinetWClass did not process posted WM_CLOSE (DispatchMessageW dropped msg)");
            if (!closed) SendMessageW(cab, WM_CLOSE, 0, 0);
        }
        CoTaskMemFree(pidl);
    }
}

/* =========================================================================
 * 6. H14K-28: shell_fileop.cpp SHFileOperationA/W probes + trash
 * ========================================================================= */
struct fop_arg { int ansi; SHFILEOPSTRUCTW w; SHFILEOPSTRUCTA a; int ret; };
static void fop_call(void *p)
{
    struct fop_arg *x = (struct fop_arg *)p;
    x->ret = x->ansi ? SHFileOperationA(&x->a) : SHFileOperationW(&x->w);
}

static void test_h14k28_fileop(void)
{
    g_step = "H14K-28";
    /* Truncated double-NUL string right at page boundary (missing second NUL -> hits PAGE_NOACCESS) */
    char *a_edge = (char *)(g_guard_rw + 4096 - 4);
    a_edge[0] = 'C'; a_edge[1] = ':'; a_edge[2] = 'a'; a_edge[3] = 0; /* 2nd NUL is on NOACCESS page */
    struct fop_arg fa = {};
    fa.ansi = 1;
    fa.a.wFunc = FO_DELETE;
    fa.a.pFrom = a_edge;
    fa.a.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
    DWORD code = 0;
    int caught = run_seh(fop_call, &fa, &code);
    CHECK(!caught && fa.ret == ERROR_INVALID_PARAMETER,
          "SHFileOperationA truncated list: caught=%d ret=%d", caught, fa.ret);

    WCHAR *w_edge = (WCHAR *)(g_guard_rw + 4096 - 6);
    w_edge[0] = 'C'; w_edge[1] = ':'; w_edge[2] = 0;
    struct fop_arg fw = {};
    fw.ansi = 0;
    fw.w.wFunc = FO_DELETE;
    fw.w.pFrom = w_edge;
    fw.w.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
    caught = run_seh(fop_call, &fw, &code);
    CHECK(!caught && fw.ret == ERROR_INVALID_PARAMETER,
          "SHFileOperationW truncated list: caught=%d ret=%d", caught, fw.ret);

    /* Functional trash delete test */
    WCHAR tmp_dir[MAX_PATH], fpath[MAX_PATH + 4];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(fpath, L"%st1440_trash_del.txt", tmp_dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0; WriteFile(hf, "hi", 2, &wr, NULL); CloseHandle(hf);
        size_t len = wcslen(fpath);
        fpath[len + 1] = 0;
        SHFILEOPSTRUCTW del = {};
        del.wFunc = FO_DELETE;
        del.pFrom = fpath;
        del.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
        int dr = SHFileOperationW(&del);
        CHECK(dr == 0 && GetFileAttributesW(fpath) == INVALID_FILE_ATTRIBUTES,
              "SHFileOperationW FO_DELETE failed: dr=%d", dr);
    }
}

/* =========================================================================
 * 7. H14K-44: listview.cpp probes, V1 LVITEM, ending_edit/hdr_quiet SEH, v->dead
 * ========================================================================= */
static volatile int g_lv_raise_end_edit;
static volatile int g_lv_longjmp_end_edit;
static void *g_lv_edit_jb[5];
static volatile int g_lv_end_edit_seen;
static volatile int g_lv_hdr_changed_seen;
static volatile int g_lv_destroy_in_disp;
static HWND g_lv_target;
static WNDPROC g_orig_hdr_proc;
static volatile int g_hdr_raise_setitem;
static volatile int g_hdr_longjmp_setitem;
static void *g_hdr_jb[5];

static LRESULT CALLBACK hdr_sub_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == HDM_SETITEMW && g_hdr_raise_setitem) {
        g_hdr_raise_setitem = 0;
        RaiseException(0xE0001446u, 0, 0, NULL);
    }
    if (m == HDM_SETITEMW && g_hdr_longjmp_setitem) {
        g_hdr_longjmp_setitem = 0;
        __builtin_longjmp(g_hdr_jb, 1);
    }
    return CallWindowProcW(g_orig_hdr_proc, h, m, w, l);
}

static LRESULT CALLBACK lv_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFY) {
        NMHDR *nh = (NMHDR *)l;
        if (nh->code == LVN_ENDLABELEDITW) {
            g_lv_end_edit_seen++;
            if (g_lv_raise_end_edit) {
                g_lv_raise_end_edit = 0;
                RaiseException(0xE0001445u, 0, 0, NULL);
            }
            if (g_lv_longjmp_end_edit) {
                g_lv_longjmp_end_edit = 0;
                __builtin_longjmp(g_lv_edit_jb, 1);
            }
            return TRUE;
        }
        if (nh->code == HDN_ITEMCHANGEDW || nh->code == HDN_ITEMCHANGEDA) {
            g_lv_hdr_changed_seen++;
        }
        if (nh->code == LVN_GETDISPINFOW && g_lv_destroy_in_disp && g_lv_target) {
            g_lv_destroy_in_disp = 0;
            DestroyWindow(g_lv_target);
            g_lv_target = NULL;
        }
    }
    return DefWindowProcW(h, m, w, l);
}

struct send_arg { HWND h; UINT m; WPARAM w; LPARAM l; LRESULT r; };
static void send_call(void *p)
{
    struct send_arg *a = (struct send_arg *)p;
    a->r = SendMessageW(a->h, a->m, a->w, a->l);
}

struct mask_flip_ctx {
    volatile UINT *mask_ptr;
    UINT hi_mask;
    volatile LONG stop;
};
static DWORD WINAPI mask_flip_thread(void *arg)
{
    struct mask_flip_ctx *c = (struct mask_flip_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->mask_ptr = 0;
        *c->mask_ptr = c->hi_mask;
    }
    return 0;
}

static void test_h14k44_listview(void)
{
    g_step = "H14K-44";
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc = {};
    wc.lpfnWndProc = lv_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"T1440LvParent";
    RegisterClassW(&wc);
    HWND par = CreateWindowExW(0, wc.lpszClassName, L"LVP", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_EDITLABELS,
                              0, 0, 280, 180, par, (HMENU)101, wc.hInstance, NULL);
    CHECK(lv != NULL, "CreateWindow SysListView32 failed");
    if (!lv) { DestroyWindow(par); return; }

    /* Insert valid column & item so header exists */
    LVCOLUMNW col = {};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.cx = 80;
    col.pszText = L"Col0";
    CHECK(SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col) == 0, "LVM_INSERTCOLUMNW failed");
    HWND hdr = (HWND)SendMessageW(lv, LVM_GETHEADER, 0, 0);
    CHECK(hdr != NULL, "LVM_GETHEADER failed");

    /* V1-sized LVITEMW placed right before PAGE_NOACCESS guard page (must NOT read past lParam!) */
    size_t v1_sz = offsetof(LVITEMW, iIndent);
    LVITEMW *v1 = (LVITEMW *)(g_guard_rw + 4096 - v1_sz);
    memset(v1, 0, v1_sz);
    v1->mask = LVIF_TEXT;
    v1->iItem = 0;
    v1->pszText = L"Item0";
    struct send_arg sa = { lv, LVM_INSERTITEMW, 0, (LPARAM)v1, -1 };
    DWORD code = 0;
    int caught = run_seh(send_call, &sa, &code);
    CHECK(!caught && sa.r == 0, "V1 LVITEMW insert at page edge: caught=%d r=%ld", caught, (long)sa.r);

    /* Unprobed pointer tests across Header & ListView messages */
    struct { HWND h; UINT m; WPARAM w; LPARAM l; } bad_msgs[] = {
        { hdr, HDM_INSERTITEMW, 0, (LPARAM)g_noacc },
        { hdr, HDM_GETITEMW, 0, (LPARAM)g_noacc },
        { hdr, HDM_SETITEMW, 0, (LPARAM)g_noacc },
        { hdr, HDM_HITTEST, 0, (LPARAM)g_noacc },
        { lv, LVM_INSERTITEMW, 0, (LPARAM)g_noacc },
        { lv, LVM_GETITEMW, 0, (LPARAM)g_noacc },
        { lv, LVM_SETITEMW, 0, (LPARAM)g_noacc },
        { lv, LVM_SETITEMSTATE, 0, (LPARAM)g_noacc },
        { lv, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)g_noacc },
        { lv, LVM_GETITEMTEXTW, 0, (LPARAM)g_noacc },
        { lv, LVM_SETITEMTEXTW, 0, (LPARAM)g_noacc },
        { lv, LVM_INSERTCOLUMNW, 0, (LPARAM)g_noacc },
        { lv, LVM_GETCOLUMNW, 0, (LPARAM)g_noacc },
        { lv, LVM_SETCOLUMNW, 0, (LPARAM)g_noacc },
        { lv, LVM_GETSTRINGWIDTHW, 0, (LPARAM)g_noacc },
        { lv, LVM_HITTEST, 0, (LPARAM)g_noacc },
        { lv, LVM_SUBITEMHITTEST, 0, (LPARAM)g_noacc },
        { lv, LVM_SETINSERTMARK, 0, (LPARAM)g_noacc },
        { lv, LVM_GETINSERTMARK, 0, (LPARAM)g_noacc },
        { lv, LVM_INSERTMARKHITTEST, (WPARAM)g_noacc, (LPARAM)g_noacc },
    };
    for (int i = 0; i < (int)(sizeof(bad_msgs) / sizeof(bad_msgs[0])); i++) {
        struct send_arg ba = { bad_msgs[i].h, bad_msgs[i].m, bad_msgs[i].w, bad_msgs[i].l, 0 };
        caught = run_seh(send_call, &ba, &code);
        CHECK(!caught, "listview/header bad ptr msg %d (0x%x) crashed: code=0x%lx",
              i, bad_msgs[i].m, (unsigned long)code);
    }

    /* SEH unwind in end_edit: ending_edit MUST NOT stay stuck true! */
    SetFocus(lv);
    HWND ed = (HWND)SendMessageW(lv, LVM_EDITLABELW, 0, 0);
    CHECK(ed != NULL, "LVM_EDITLABELW failed");
    if (ed) {
        g_lv_raise_end_edit = 1;
        g_lv_end_edit_seen = 0;
        struct send_arg ea = { lv, LVM_EDITLABELW, (WPARAM)-1, 0, 0 };
        caught = run_seh(send_call, &ea, &code);
        CHECK(caught && code == 0xE0001445u, "end_edit SEH not caught");
        /* Because LVN_ENDLABELEDITW unwound before clearing v->edit, v->edit is still non-null;
         * calling LVM_EDITLABELW(-1) again MUST invoke end_edit (not silently return due to stuck ending_edit==true)! */
        g_lv_end_edit_seen = 0;
        SendMessageW(lv, LVM_EDITLABELW, (WPARAM)-1, 0);
        CHECK(g_lv_end_edit_seen == 1, "ending_edit stuck true after SEH unwind (seen=%d)", g_lv_end_edit_seen);
    }

    /* SEH unwind in set_column: hdr_quiet MUST NOT stay stuck true! */
    if (hdr) {
        g_orig_hdr_proc = (WNDPROC)SetWindowLongPtrW(hdr, GWLP_WNDPROC, (LONG_PTR)hdr_sub_proc);
        g_hdr_raise_setitem = 1;
        LVCOLUMNW sc = {};
        sc.mask = LVCF_WIDTH;
        sc.cx = 120;
        struct send_arg ca = { lv, LVM_SETCOLUMNW, 0, (LPARAM)&sc, 0 };
        caught = run_seh(send_call, &ca, &code);
        CHECK(caught && code == 0xE0001446u, "set_column SEH not caught");
        SetWindowLongPtrW(hdr, GWLP_WNDPROC, (LONG_PTR)g_orig_hdr_proc);

        /* Now send HDM_SETITEMW directly to header: HDN_ITEMCHANGED MUST be forwarded to parent (hdr_quiet == false)! */
        g_lv_hdr_changed_seen = 0;
        HDITEMW hi = {};
        hi.mask = HDI_WIDTH;
        hi.cxy = 110;
        SendMessageW(hdr, HDM_SETITEMW, 0, (LPARAM)&hi);
        CHECK(g_lv_hdr_changed_seen >= 1, "hdr_quiet stuck true after SEH unwind (HDN_ITEMCHANGED seen=%d)", g_lv_hdr_changed_seen);

        /* R1 #2: __builtin_longjmp out of HDM_SETITEMW during LVM_SETCOLUMNW leaves stale hdr_quiet=true;
         * next LVM_SETCOLUMNW must drain it BEFORE reading prev (via getter lambda) so hdr_quiet returns false! */
        g_orig_hdr_proc = (WNDPROC)SetWindowLongPtrW(hdr, GWLP_WNDPROC, (LONG_PTR)hdr_sub_proc);
        g_hdr_longjmp_setitem = 1;
        if (__builtin_setjmp(g_hdr_jb) == 0) {
            SendMessageW(lv, LVM_SETCOLUMNW, 0, (LPARAM)&sc);
        }
        SetWindowLongPtrW(hdr, GWLP_WNDPROC, (LONG_PTR)g_orig_hdr_proc);
        sc.cx = 115;
        SendMessageW(lv, LVM_SETCOLUMNW, 0, (LPARAM)&sc);
        g_lv_hdr_changed_seen = 0;
        hi.cxy = 105;
        SendMessageW(hdr, HDM_SETITEMW, 0, (LPARAM)&hi);
        CHECK(g_lv_hdr_changed_seen >= 1, "hdr_quiet stuck true after __builtin_longjmp (seen=%d)", g_lv_hdr_changed_seen);
    }

    /* R1 #2: __builtin_longjmp out of LVN_ENDLABELEDITW leaves stale ending_edit=true;
     * subsequent end_edit must call tt_undo_left() BEFORE checking ending_edit! */
    SetFocus(lv);
    HWND ed2 = (HWND)SendMessageW(lv, LVM_EDITLABELW, 0, 0);
    CHECK(ed2 != NULL, "LVM_EDITLABELW (longjmp test) failed");
    if (ed2) {
        g_lv_longjmp_end_edit = 1;
        g_lv_end_edit_seen = 0;
        if (__builtin_setjmp(g_lv_edit_jb) == 0) {
            SendMessageW(lv, LVM_EDITLABELW, (WPARAM)-1, 0);
        }
        g_lv_end_edit_seen = 0;
        SendMessageW(lv, LVM_EDITLABELW, (WPARAM)-1, 0);
        CHECK(g_lv_end_edit_seen == 1, "ending_edit stuck true after __builtin_longjmp (seen=%d)", g_lv_end_edit_seen);
    }

    /* R1 #1: mask TOCTOU on short LVITEMW/LVCOLUMNW at PAGE_NOACCESS boundary must NOT OOB-write */
    {
        /* 12-byte LVITEMW (mask, iItem, iSubItem) at page edge; mutator flips mask 0 <-> LVIF_PARAM|LVIF_INDENT */
        LVITEMW *edge_li = (LVITEMW *)(g_guard_rw + 4096 - 12);
        edge_li->mask = 0;
        edge_li->iItem = 0;
        edge_li->iSubItem = 0;
        struct mask_flip_ctx fc = { &edge_li->mask, LVIF_PARAM | LVIF_INDENT | LVIF_STATE, 0 };
        HANDLE th = CreateThread(NULL, 0, mask_flip_thread, &fc, 0, NULL);
        int toctou_fault = 0;
        for (int iter = 0; iter < 3000; iter++) {
            struct send_arg ga = { lv, LVM_GETITEMW, 0, (LPARAM)edge_li, 0 };
            if (run_seh(send_call, &ga, &code)) { toctou_fault = 1; break; }
        }
        InterlockedExchange(&fc.stop, 1);
        if (th) { WaitForSingleObject(th, 1000); CloseHandle(th); }
        CHECK(!toctou_fault, "LVM_GETITEMW mask TOCTOU caused OOB fault code=0x%lx", (unsigned long)code);

        /* 4-byte LVCOLUMNW (mask only) at page edge; mutator flips mask 0 <-> LVCF_WIDTH|LVCF_IMAGE|LVCF_SUBITEM */
        LVCOLUMNW *edge_lc = (LVCOLUMNW *)(g_guard_rw + 4096 - 4);
        edge_lc->mask = 0;
        struct mask_flip_ctx fc2 = { &edge_lc->mask, LVCF_WIDTH | LVCF_IMAGE | LVCF_SUBITEM, 0 };
        th = CreateThread(NULL, 0, mask_flip_thread, &fc2, 0, NULL);
        toctou_fault = 0;
        for (int iter = 0; iter < 3000; iter++) {
            struct send_arg ga = { lv, LVM_GETCOLUMNW, 0, (LPARAM)edge_lc, 0 };
            if (run_seh(send_call, &ga, &code)) { toctou_fault = 1; break; }
        }
        InterlockedExchange(&fc2.stop, 1);
        if (th) { WaitForSingleObject(th, 1000); CloseHandle(th); }
        CHECK(!toctou_fault, "LVM_GETCOLUMNW mask TOCTOU caused OOB fault code=0x%lx", (unsigned long)code);
    }

    /* v->dead after bounds() via LVN_GETDISPINFO destroying window during LVM_GETITEMPOSITION */
    HWND lv2 = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_LIST | LVS_OWNERDATA,
                               0, 0, 200, 150, par, (HMENU)102, wc.hInstance, NULL);
    if (lv2) {
        SendMessageW(lv2, LVM_SETITEMCOUNT, 2, 0);
        SendMessageW(lv2, LVM_REDRAWITEMS, 0, 1); /* invalidates cached_list_cx so bounds() queries LVN_GETDISPINFO */
        g_lv_target = lv2;
        g_lv_destroy_in_disp = 1;
        POINT pt = { 99, 99 };
        BOOL r = (BOOL)SendMessageW(lv2, LVM_GETITEMPOSITION, 0, (LPARAM)&pt);
        CHECK(!r && !IsWindow(lv2), "LVM_GETITEMPOSITION post-destroy check: r=%d alive=%d", r, IsWindow(lv2));
    }

    DestroyWindow(lv);
    DestroyWindow(par);
}

int main(void)
{
    HANDLE done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_proc, done_ev, 0, NULL);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    g_noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_guard_rw = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (g_guard_rw) VirtualProtect(g_guard_rw + 4096, 4096, PAGE_NOACCESS, &oldp);
    CHECK(g_noacc != NULL && g_guard_rw != NULL, "VirtualAlloc guard pages");

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"T1440", WS_OVERLAPPEDWINDOW, 0, 0, 120, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "base test window");

    if (hwnd && g_noacc && g_guard_rw) {
        test_h14k2_buffered_paint(hwnd);
        test_h14k29_dde();
        test_h14k30_unwind();
        test_h14k59_probes(hwnd);
        test_sib_h14b1_open_folder();
        test_h14k28_fileop();
        test_h14k44_listview();
    }

    if (hwnd) DestroyWindow(hwnd);
    if (g_noacc) VirtualFree(g_noacc, 0, MEM_RELEASE);
    if (g_guard_rw) VirtualFree(g_guard_rw, 0, MEM_RELEASE);
    CoUninitialize();

    SetEvent(done_ev);
    if (wd) { WaitForSingleObject(wd, 1000); CloseHandle(wd); }
    CloseHandle(done_ev);

    if (g_fails == 0) {
        printf("TEST_H14K_SHEXT_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H14K_SHEXT_1440 FAILED (%d failures)\n", g_fails);
    fflush(stdout);
    return 1;
}

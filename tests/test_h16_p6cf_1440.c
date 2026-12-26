/*
 * Regression tests for Hunt-16 P6C/P5A free-file fixes:
 *   H16P-14 (src/rtl.cpp): LdrLoadDll TLS explicit_path UnwindUndo + post-DllMain *out tt_poke
 *   H16P-17 (src/menu.cpp): GetMenuItemRect probe & post-WM_MEASUREITEM poke; GetMenuBarInfo post-MN_GETHMENU poke
 *   H16P-18 (src/mssign32.cpp): pvk_save_to_memory_impl post-WH_CBT poke/peek + password UnwindUndo on SEH
 *   H16P-19 (src/kernelbase_win10_sec.cpp): ResolveDelayLoadsFromDll post-AppCall slot_p tt_peek_copy + no STL SEH leak
 *   H16P-20 (src/ntdll_nls_ext.cpp): RtlCultureNameToLCID probe name and name->Buffer
 *   H16P-23 (src/upnp.cpp): UPnP AsyncFindJob safe cb probe/release after delete this + SEH unwind safety
 *   H16K-16 (src/dwrite_analysis.cpp): TextAnalyzer post-CallOut tt_peek/tt_poke & SEH unwind safety
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <wincrypt.h>
#include <objbase.h>
#include <oleauto.h>
#include <dwrite_3.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ---- Portable __try/__except wrapper (x64 & i386 MinGW) ---- */
struct seh_node {
    int (*filter)(struct seh_node *, EXCEPTION_RECORD *);
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (!n->filter || !n->filter(n, r)) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (!f->n->filter || !f->n->filter(f->n, r)) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0); f.handler = seh_call_handler; f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif
static int seh_take_custom(struct seh_node *n, EXCEPTION_RECORD *r)
{
    (void)n;
    return r->ExceptionCode == 0xE0001440u;
}

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } MY_UNICODE_STRING;
typedef LONG (WINAPI *fn_LdrLoadDll)(const WCHAR *, ULONG *, const MY_UNICODE_STRING *, HMODULE *);
typedef LONG (WINAPI *fn_LdrRegisterDllNotification)(ULONG, void (WINAPI *)(ULONG, const void *, void *), void *, void **);
typedef LONG (WINAPI *fn_LdrUnregisterDllNotification)(void *);
typedef BOOLEAN (WINAPI *fn_RtlCultureNameToLCID)(const MY_UNICODE_STRING *, ULONG *);
typedef LONG (WINAPI *fn_ResolveDelayLoadsFromDll)(void *, const char *, ULONG);

/* ---- Minimal valid PE DLL writer (trampolines DllMain to a C function, or returns TRUE) ---- */
static int write_mini_dll(const WCHAR *path, void *dllmain_fn)
{
    BYTE img[0x400];
    memset(img, 0, sizeof img);
    img[0] = 'M'; img[1] = 'Z';
    *(DWORD *)(img + 0x3C) = 0x40;
    img[0x40] = 'P'; img[0x41] = 'E';
#ifdef __x86_64__
    *(WORD *)(img + 0x44) = 0x8664;        /* Machine: AMD64 */
    *(WORD *)(img + 0x46) = 1;             /* NumberOfSections */
    *(WORD *)(img + 0x54) = 0xF0;          /* SizeOfOptionalHeader */
    *(WORD *)(img + 0x56) = 0x2022;        /* EXECUTABLE_IMAGE | LAA | DLL */
    *(WORD *)(img + 0x58) = 0x020B;        /* PE32+ */
    *(DWORD *)(img + 0x68) = 0x1000;       /* AddressOfEntryPoint */
    *(DWORD *)(img + 0x6C) = 0x1000;       /* BaseOfCode */
    *(UINT64 *)(img + 0x70) = 0x180000000ULL;
    *(DWORD *)(img + 0x78) = 0x1000;       /* SectionAlignment */
    *(DWORD *)(img + 0x7C) = 0x200;        /* FileAlignment */
    *(WORD *)(img + 0x80) = 6;             /* MajorOSVersion */
    *(WORD *)(img + 0x88) = 6;             /* MajorSubsystemVersion */
    *(DWORD *)(img + 0x90) = 0x2000;       /* SizeOfImage */
    *(DWORD *)(img + 0x94) = 0x200;        /* SizeOfHeaders */
    *(WORD *)(img + 0x9C) = 3;             /* Subsystem CUI */
    *(WORD *)(img + 0x9E) = 0x0040;        /* DYNAMIC_BASE */
    *(DWORD *)(img + 0xC4) = 16;           /* NumberOfRvaAndSizes */
    BYTE *sec = img + 0x58 + 0xF0;
#else
    *(WORD *)(img + 0x44) = 0x014C;        /* Machine: I386 */
    *(WORD *)(img + 0x46) = 1;             /* NumberOfSections */
    *(WORD *)(img + 0x54) = 0xE0;          /* SizeOfOptionalHeader */
    *(WORD *)(img + 0x56) = 0x2102;        /* EXECUTABLE_IMAGE | 32BIT | DLL */
    *(WORD *)(img + 0x58) = 0x010B;        /* PE32 */
    *(DWORD *)(img + 0x68) = 0x1000;       /* AddressOfEntryPoint */
    *(DWORD *)(img + 0x6C) = 0x1000;       /* BaseOfCode */
    *(DWORD *)(img + 0x74) = 0x10000000U;  /* ImageBase */
    *(DWORD *)(img + 0x78) = 0x1000;       /* SectionAlignment */
    *(DWORD *)(img + 0x7C) = 0x200;        /* FileAlignment */
    *(WORD *)(img + 0x80) = 6;             /* MajorOSVersion */
    *(WORD *)(img + 0x88) = 6;             /* MajorSubsystemVersion */
    *(DWORD *)(img + 0x90) = 0x2000;       /* SizeOfImage */
    *(DWORD *)(img + 0x94) = 0x200;        /* SizeOfHeaders */
    *(WORD *)(img + 0x9C) = 3;             /* Subsystem CUI */
    *(WORD *)(img + 0x9E) = 0x0040;        /* DYNAMIC_BASE */
    *(DWORD *)(img + 0xB4) = 16;           /* NumberOfRvaAndSizes */
    BYTE *sec = img + 0x58 + 0xE0;
#endif
    memcpy(sec, ".text", 5);
    *(DWORD *)(sec + 8) = 0x200;           /* VirtualSize */
    *(DWORD *)(sec + 12) = 0x1000;         /* VirtualAddress */
    *(DWORD *)(sec + 16) = 0x200;          /* SizeOfRawData */
    *(DWORD *)(sec + 20) = 0x200;          /* PointerToRawData */
    *(DWORD *)(sec + 36) = 0x60000020;     /* CODE | EXECUTE | READ */

    BYTE *code = img + 0x200;
    if (dllmain_fn) {
#ifdef __x86_64__
        code[0] = 0x48; code[1] = 0xB8;    /* movabs rax, imm64 */
        uintptr_t addr = (uintptr_t)dllmain_fn;
        memcpy(code + 2, &addr, 8);
        code[10] = 0xFF; code[11] = 0xE0;  /* jmp rax */
#else
        code[0] = 0xB8;                    /* mov eax, imm32 */
        uintptr_t addr = (uintptr_t)dllmain_fn;
        memcpy(code + 1, &addr, 4);
        code[5] = 0xFF; code[6] = 0xE0;    /* jmp eax */
#endif
    } else {
#ifdef __x86_64__
        code[0] = 0xB8; code[1] = 1; code[5] = 0xC3;               /* mov eax, 1; ret */
#else
        code[0] = 0xB8; code[1] = 1; code[5] = 0xC2; code[6] = 12; /* mov eax, 1; ret 12 */
#endif
    }
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, img, sizeof img, &wr, NULL) && wr == sizeof img;
    CloseHandle(h);
    return ok ? 1 : 0;
}

/* ================================================================== 1. H16P-14 (rtl.cpp) */
static volatile int g_ldr_notif_mode = 0;
static void *g_ldr_unmap_page = NULL;

static void WINAPI ldr_notif_cb(ULONG reason, const void *data, void *ctx)
{
    (void)data; (void)ctx;
    if (reason != 1) return;
    if (g_ldr_notif_mode == 1) {
        g_ldr_notif_mode = 0;
        SetLastError(0xDEAD1440u);
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
}

static BOOL WINAPI dllmain_unmap_out(HINSTANCE h, DWORD reason, LPVOID res)
{
    (void)h; (void)res;
    if (reason == DLL_PROCESS_ATTACH && g_ldr_unmap_page) {
        DWORD old = 0;
        VirtualProtect(g_ldr_unmap_page, 4096, PAGE_NOACCESS, &old);
    }
    return TRUE;
}

struct ldr_seh_arg {
    fn_LdrLoadDll fn;
    const WCHAR *path;
    MY_UNICODE_STRING *name;
    HMODULE mod;
};
static void call_ldr_load(void *p)
{
    struct ldr_seh_arg *a = (struct ldr_seh_arg *)p;
    a->fn(a->path, NULL, a->name, &a->mod);
}

static void test_h16p_14_rtl(const WCHAR *dirA)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    fn_LdrLoadDll pLdrLoadDll = (fn_LdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    fn_LdrRegisterDllNotification pReg = (fn_LdrRegisterDllNotification)GetProcAddress(ntdll, "LdrRegisterDllNotification");
    fn_LdrUnregisterDllNotification pUnreg = (fn_LdrUnregisterDllNotification)GetProcAddress(ntdll, "LdrUnregisterDllNotification");
    CHECK(pLdrLoadDll && pReg && pUnreg, "H16P-14: ntdll Ldr exports");
    if (!pLdrLoadDll || !pReg || !pUnreg) return;

    WCHAR p_probe[MAX_PATH], p_seh[MAX_PATH], p_unmap[MAX_PATH];
    swprintf(p_probe, MAX_PATH, L"%s\\h16p14_probe.dll", dirA);
    swprintf(p_seh, MAX_PATH, L"%s\\h16p14_seh.dll", dirA);
    swprintf(p_unmap, MAX_PATH, L"%s\\h16p14_unmap.dll", dirA);
    CHECK(write_mini_dll(p_probe, NULL), "H16P-14: write probe dll");
    CHECK(write_mini_dll(p_seh, NULL), "H16P-14: write seh dll");
    CHECK(write_mini_dll(p_unmap, (void *)dllmain_unmap_out), "H16P-14: write unmap dll");

    /* 1a: SEH unwind during LdrLoadDll with explicit_path must restore TLS explicit_path and LastError */
    void *cookie = NULL;
    CHECK(pReg(0, ldr_notif_cb, NULL, &cookie) == 0 && cookie != NULL, "H16P-14: LdrRegisterDllNotification");
    WCHAR seh_name[] = L"h16p14_seh.dll";
    MY_UNICODE_STRING us_seh = { (USHORT)(wcslen(seh_name) * 2), (USHORT)((wcslen(seh_name) + 1) * 2), seh_name };
    struct ldr_seh_arg arg = { pLdrLoadDll, dirA, &us_seh, NULL };
    struct seh_node sn = { seh_take_custom, 0 };
    g_ldr_notif_mode = 1;
    SetLastError(0x1440CAFEu);
    int caught = seh_call(call_ldr_load, &arg, &sn);
    DWORD le_after = GetLastError();
    pUnreg(cookie);
    CHECK(caught == 1 && sn.code == 0xE0001440u, "H16P-14: caught SEH during LdrLoadDll (caught=%d code=%08lx)", caught, (unsigned long)sn.code);
    CHECK(le_after == 0x1440CAFEu, "H16P-14: LastError restored on SEH unwind (got=%08lx)", (unsigned long)le_after);
    HMODULE leaked = LoadLibraryW(L"h16p14_probe.dll");
    CHECK(leaked == NULL, "H16P-14: TLS explicit_path restored after SEH unwind (leaked=%p)", (void *)leaked);
    if (leaked) FreeLibrary(leaked);

    /* 1b: post-DllMain *out unmap must return STATUS_ACCESS_VIOLATION without crashing */
    HMODULE *out_page = (HMODULE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_page != NULL, "H16P-14: alloc out_page");
    if (out_page) {
        *out_page = NULL;
        g_ldr_unmap_page = out_page;
        WCHAR unmap_name[] = L"h16p14_unmap.dll";
        MY_UNICODE_STRING us_unmap = { (USHORT)(wcslen(unmap_name) * 2), (USHORT)((wcslen(unmap_name) + 1) * 2), unmap_name };
        LONG st = pLdrLoadDll(dirA, NULL, &us_unmap, out_page);
        g_ldr_unmap_page = NULL;
        CHECK(st == (LONG)0xC0000005, "H16P-14: post-DllMain *out unmap -> STATUS_ACCESS_VIOLATION (got=%08lx)", (unsigned long)st);
        VirtualFree(out_page, 0, MEM_RELEASE);
    }

    DeleteFileW(p_probe);
    DeleteFileW(p_seh);
    DeleteFileW(p_unmap);
}

/* ================================================================== 2. H16P-17 (menu.cpp) */
static void *g_menu_protect_ptr = NULL;
static HMENU g_menu_client_hm = NULL;

static LRESULT CALLBACK menu_test_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mis = (MEASUREITEMSTRUCT *)lp;
        if (mis) { mis->itemWidth = 40; mis->itemHeight = 20; }
        if (g_menu_protect_ptr) {
            DWORD old = 0;
            VirtualProtect(g_menu_protect_ptr, 4096, PAGE_NOACCESS, &old);
            g_menu_protect_ptr = NULL;
        }
        return TRUE;
    }
    if (msg == 0x01E1 /* MN_GETHMENU */) {
        if (g_menu_protect_ptr) {
            DWORD old = 0;
            VirtualProtect(g_menu_protect_ptr, 4096, PAGE_NOACCESS, &old);
            g_menu_protect_ptr = NULL;
        }
        return (LRESULT)g_menu_client_hm;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void test_h16p_17_menu(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = menu_test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H16P17MenuTestClass";
    RegisterClassW(&wc);

    HMENU hBar = CreateMenu();
    AppendMenuW(hBar, MF_OWNERDRAW, 101, L"OD");
    HMENU hPopup = CreatePopupMenu();
    AppendMenuW(hPopup, MF_STRING, 201, L"Item");
    g_menu_client_hm = hPopup;

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"t", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, hBar, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H16P-17: CreateWindowExW");
    if (hwnd) {
        /* 2a: unprobed invalid RECT *r */
        SetLastError(0);
        BOOL ok_bad = GetMenuItemRect(hwnd, hBar, 0, (RECT *)(uintptr_t)0x1234);
        CHECK(!ok_bad && GetLastError() == ERROR_INVALID_PARAMETER,
              "H16P-17: GetMenuItemRect bad ptr -> FALSE/ERROR_INVALID_PARAMETER (ok=%d err=%lu)", ok_bad, (unsigned long)GetLastError());

        /* 2b: valid RECT *r protected PAGE_NOACCESS during WM_MEASUREITEM */
        RECT *r_page = (RECT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(r_page != NULL, "H16P-17: alloc r_page");
        if (r_page) {
            g_menu_protect_ptr = r_page;
            SetLastError(0);
            BOOL ok_unmap = GetMenuItemRect(hwnd, hBar, 0, r_page);
            CHECK(!ok_unmap && GetLastError() == ERROR_NOACCESS,
                  "H16P-17: GetMenuItemRect post-WM_MEASUREITEM unmap -> FALSE/ERROR_NOACCESS (ok=%d err=%lu)", ok_unmap, (unsigned long)GetLastError());
            VirtualFree(r_page, 0, MEM_RELEASE);
        }

        /* 2c: GetMenuBarInfo OBJID_CLIENT with mbi protected PAGE_NOACCESS during MN_GETHMENU */
        MENUBARINFO *mbi_page = (MENUBARINFO *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(mbi_page != NULL, "H16P-17: alloc mbi_page");
        if (mbi_page) {
            memset(mbi_page, 0, sizeof *mbi_page);
            mbi_page->cbSize = sizeof *mbi_page;
            g_menu_protect_ptr = mbi_page;
            SetLastError(0);
            BOOL ok_mbi = GetMenuBarInfo(hwnd, OBJID_CLIENT, 0, mbi_page);
            CHECK(!ok_mbi && GetLastError() == ERROR_NOACCESS,
                  "H16P-17: GetMenuBarInfo post-MN_GETHMENU unmap -> FALSE/ERROR_NOACCESS (ok=%d err=%lu)", ok_mbi, (unsigned long)GetLastError());
            VirtualFree(mbi_page, 0, MEM_RELEASE);
        }

        /* 2d: normal GetMenuItemRect and GetMenuBarInfo still succeed */
        RECT r_ok; memset(&r_ok, 0, sizeof r_ok);
        CHECK(GetMenuItemRect(hwnd, hBar, 0, &r_ok), "H16P-17: normal GetMenuItemRect ok");
        MENUBARINFO mbi_ok; memset(&mbi_ok, 0, sizeof mbi_ok); mbi_ok.cbSize = sizeof mbi_ok;
        CHECK(GetMenuBarInfo(hwnd, OBJID_CLIENT, 0, &mbi_ok) && mbi_ok.hMenu == hPopup, "H16P-17: normal GetMenuBarInfo ok");

        DestroyWindow(hwnd);
    }
    DestroyMenu(hPopup);
    DestroyMenu(hBar);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ================================================================== 3. H16P-18 (mssign32.cpp) */
typedef BOOL (WINAPI *fn_PvkPrivateKeySaveToMemory)(HCRYPTPROV, DWORD, HWND, LPCWSTR, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *fn_PvkPrivateKeySaveToMemoryA)(HCRYPTPROV, DWORD, HWND, LPCSTR, DWORD, BYTE *, DWORD *);

static int g_cbt_mode = 0; /* 1=protect+block, 2=protect+allow, 3=longjmp unwind */
static void *g_cbt_protect_ptr = NULL;
static jmp_buf g_cbt_jb;

static LRESULT CALLBACK pvk_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && g_cbt_mode != 0) {
        int m = g_cbt_mode;
        g_cbt_mode = 0;
        if (m == 3) {
            longjmp(g_cbt_jb, 1);
        }
        if (g_cbt_protect_ptr) {
            DWORD old = 0;
            VirtualProtect(g_cbt_protect_ptr, 4096, PAGE_NOACCESS, &old);
            g_cbt_protect_ptr = NULL;
        }
        if (m == 1) return 1; /* block dialog */
        return 0;             /* allow dialog */
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static void test_h16p_18_mssign32(void)
{
    HMODULE hMs = LoadLibraryA("mssign32.dll");
    CHECK(hMs != NULL, "H16P-18: load mssign32.dll");
    if (!hMs) return;
    fn_PvkPrivateKeySaveToMemory pSaveW = (fn_PvkPrivateKeySaveToMemory)GetProcAddress(hMs, "PvkPrivateKeySaveToMemory");
    fn_PvkPrivateKeySaveToMemoryA pSaveA = (fn_PvkPrivateKeySaveToMemoryA)GetProcAddress(hMs, "PvkPrivateKeySaveToMemoryA");
    CHECK(pSaveW && pSaveA, "H16P-18: PvkPrivateKeySaveToMemory exports");
    if (!pSaveW || !pSaveA) return;

    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    CHECK(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "H16P-18: CryptAcquireContextW");
    CHECK(CryptGenKey(prov, AT_SIGNATURE, (512u << 16) | CRYPT_EXPORTABLE, &key), "H16P-18: CryptGenKey");
    if (!prov || !key) return;

    HHOOK hk = SetWindowsHookExW(WH_CBT, pvk_cbt_proc, NULL, GetCurrentThreadId());
    CHECK(hk != NULL, "H16P-18: SetWindowsHookExW(WH_CBT)");

    /* 3a: WH_CBT blocks dialog AND protects pcbData -> FALSE / ERROR_CANCELLED without crash */
    DWORD *cb_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *buf_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(cb_page && buf_page, "H16P-18: alloc pages");
    if (cb_page && buf_page) {
        *cb_page = 4096;
        g_cbt_protect_ptr = cb_page;
        g_cbt_mode = 1;
        SetLastError(0);
        BOOL ok1 = pSaveW(prov, AT_SIGNATURE, NULL, NULL, 0, NULL, cb_page);
        CHECK(!ok1 && GetLastError() == ERROR_CANCELLED, "H16P-18: blocked + pcbData unmap -> ERROR_CANCELLED (ok=%d err=%lu)", ok1, (unsigned long)GetLastError());

        /* 3b: WH_CBT allows dialog AND protects pcbData -> FALSE / ERROR_NOACCESS */
        DWORD old = 0;
        VirtualProtect(cb_page, 4096, PAGE_READWRITE, &old);
        *cb_page = 4096;
        g_cbt_protect_ptr = cb_page;
        g_cbt_mode = 2;
        SetLastError(0);
        BOOL ok2 = pSaveW(prov, AT_SIGNATURE, NULL, NULL, 0, NULL, cb_page);
        CHECK(!ok2 && GetLastError() == ERROR_NOACCESS, "H16P-18: allowed + pcbData unmap -> ERROR_NOACCESS (ok=%d err=%lu)", ok2, (unsigned long)GetLastError());

        /* 3c: WH_CBT allows dialog AND protects pbData -> FALSE / ERROR_NOACCESS */
        VirtualProtect(cb_page, 4096, PAGE_READWRITE, &old);
        *cb_page = 4096;
        g_cbt_protect_ptr = buf_page;
        g_cbt_mode = 2;
        SetLastError(0);
        BOOL ok3 = pSaveW(prov, AT_SIGNATURE, NULL, NULL, 0, buf_page, cb_page);
        CHECK(!ok3 && GetLastError() == ERROR_NOACCESS, "H16P-18: allowed + pbData unmap -> ERROR_NOACCESS (ok=%d err=%lu)", ok3, (unsigned long)GetLastError());

        /* 3d: longjmp unwind out of WH_CBT during PvkPrivateKeySaveToMemoryA (password buffer UnwindUndo) */
        DWORD jmp_cb = 0;
        g_cbt_mode = 3;
        int jumped = setjmp(g_cbt_jb);
        if (!jumped) {
            pSaveA(prov, AT_SIGNATURE, NULL, "SecretPass1440_Plaintext", 1, NULL, &jmp_cb);
        }
        CHECK(jumped == 1, "H16P-18: longjmp unwind out of PvkPrivateKeySaveToMemoryA");

        VirtualFree(cb_page, 0, MEM_RELEASE);
        VirtualFree(buf_page, 0, MEM_RELEASE);
    }

    if (hk) UnhookWindowsHookEx(hk);

    /* 3e: normal PvkPrivateKeySaveToMemoryA round-trip */
    DWORD sz = 0;
    CHECK(pSaveA(prov, AT_SIGNATURE, NULL, "Pass1440", 1, NULL, &sz) && sz > 24, "H16P-18: PvkPrivateKeySaveToMemoryA size");
    BYTE *pvk = (BYTE *)malloc(sz);
    CHECK(pvk && pSaveA(prov, AT_SIGNATURE, NULL, "Pass1440", 1, pvk, &sz) && *(DWORD *)pvk == 0xB0B5F11Eu,
          "H16P-18: PvkPrivateKeySaveToMemoryA data");
    free(pvk);

    CryptDestroyKey(key);
    CryptReleaseContext(prov, 0);
}

/* ================================================================== 4. H16P-19 (kernelbase_win10_sec.cpp) */
static void *g_dl_slot_page = NULL;
static BOOL WINAPI dllmain_dl_fail_unmap(HINSTANCE h, DWORD reason, LPVOID res)
{
    (void)h; (void)res;
    if (reason == DLL_PROCESS_ATTACH && g_dl_slot_page) {
        DWORD old = 0;
        VirtualProtect(g_dl_slot_page, 4096, PAGE_NOACCESS, &old);
    }
    return FALSE; /* causes u8_LoadLibrary -> NULL so ResolveDelayLoadedAPI returns before touching slot */
}

static void test_h16p_19_delayload(const WCHAR *dirA)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    fn_ResolveDelayLoadsFromDll pResDL = (fn_ResolveDelayLoadsFromDll)GetProcAddress(kb, "ResolveDelayLoadsFromDll");
    CHECK(pResDL != NULL, "H16P-19: ResolveDelayLoadsFromDll export");
    if (!pResDL) return;

    WCHAR dll_w[MAX_PATH];
    swprintf(dll_w, MAX_PATH, L"%s\\h16p19_dl.dll", dirA);
    CHECK(write_mini_dll(dll_w, (void *)dllmain_dl_fail_unmap), "H16P-19: write delayload dll");
    char dll_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, dll_w, -1, dll_a, MAX_PATH, NULL, NULL);

    BYTE *pe = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pe != NULL, "H16P-19: alloc crafted PE");
    if (pe) {
        memset(pe, 0, 0x2000);
        pe[0] = 'M'; pe[1] = 'Z';
        *(DWORD *)(pe + 60) = 0x80;
        pe[0x80] = 'P'; pe[0x81] = 'E';
        *(WORD *)(pe + 0x80 + 24) = (sizeof(void *) == 8) ? 0x020Bu : 0x010Bu;
        size_t dd_off = (sizeof(void *) == 8) ? (0x80 + 24 + 108) : (0x80 + 24 + 92);
        *(DWORD *)(pe + dd_off) = 16;
        *(DWORD *)(pe + dd_off + 4 + 13 * 8) = 0x400;
        *(DWORD *)(pe + dd_off + 4 + 13 * 8 + 4) = 64;

        memcpy(pe + 0x500, dll_a, strlen(dll_a) + 1);
        *(WORD *)(pe + 0x600) = 0;
        memcpy(pe + 0x602, "DummyExport", 12);
        *(ULONG_PTR *)(pe + 0x5C0) = 0x600;
        *(ULONG_PTR *)(pe + 0x5C0 + sizeof(ULONG_PTR)) = 0;

        /* ModuleHandleRVA = 0x1000 (separate page unprotected before call, protected inside DllMain!) */
        DWORD *desc = (DWORD *)(pe + 0x400);
        desc[0] = 1; desc[1] = 0x500; desc[2] = 0x1000u; desc[3] = 0x580; desc[4] = 0x5C0;

        g_dl_slot_page = pe + 0x1000;
        LONG st = pResDL(pe, "*", 0);
        g_dl_slot_page = NULL;
        CHECK(st == (LONG)0xC0000005, "H16P-19: post-AppCall slot_p unmap -> STATUS_ACCESS_VIOLATION (got=%08lx)", (unsigned long)st);
        VirtualFree(pe, 0, MEM_RELEASE);
    }
    DeleteFileW(dll_w);
}

/* ================================================================== 5. H16P-20 (ntdll_nls_ext.cpp) */
static void test_h16p_20_culture(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    fn_RtlCultureNameToLCID pCul = (fn_RtlCultureNameToLCID)GetProcAddress(ntdll, "RtlCultureNameToLCID");
    CHECK(pCul != NULL, "H16P-20: RtlCultureNameToLCID export");
    if (!pCul) return;

    ULONG lcid = 0x12345678u;
    CHECK(!pCul((const MY_UNICODE_STRING *)(uintptr_t)0x1234, &lcid), "H16P-20: unmapped UNICODE_STRING* -> FALSE");
    MY_UNICODE_STRING bad_buf = { 10, 10, (WCHAR *)(uintptr_t)0x1234 };
    CHECK(!pCul(&bad_buf, &lcid), "H16P-20: unmapped Buffer -> FALSE");
    WCHAR enus[] = L"en-US";
    MY_UNICODE_STRING good = { 10, 12, enus };
    lcid = 0;
    CHECK(pCul(&good, &lcid) && lcid == 0x0409u, "H16P-20: valid en-US -> TRUE / 0x0409 (got=%04lx)", (unsigned long)lcid);
}

/* ================================================================== 6. H16P-23 (upnp.cpp) */
static const GUID MY_CLSID_UPnPDeviceFinder = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8,0xe7,0xe6,0x59,0xbd,0xea,0xaa,0x02 } };
static const GUID MY_IID_IUPnPDeviceFinder  = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf,0xf9,0x18,0x60,0x0a,0x53,0x9b,0x10 } };
static const GUID MY_IID_IUPnPDeviceFinderCallback = { 0x415a984a, 0x88b3, 0x49f3, { 0x92,0xaf,0x05,0x08,0xbe,0xdf,0x0d,0x6c } };

typedef struct MyUPnPFinder MyUPnPFinder;
typedef struct {
    HRESULT (WINAPI *QI)(MyUPnPFinder *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyUPnPFinder *);
    ULONG   (WINAPI *Release)(MyUPnPFinder *);
    void *disp[4];
    HRESULT (WINAPI *FindByType)(MyUPnPFinder *, BSTR, DWORD, void **);
    HRESULT (WINAPI *CreateAsyncFind)(MyUPnPFinder *, BSTR, DWORD, IUnknown *, LONG *);
    HRESULT (WINAPI *StartAsyncFind)(MyUPnPFinder *, LONG);
    HRESULT (WINAPI *CancelAsyncFind)(MyUPnPFinder *, LONG);
} MyUPnPFinderVtbl;
struct MyUPnPFinder { MyUPnPFinderVtbl *lpVtbl; };

typedef struct {
    void **vtbl;
    LONG refs;
    int raise_on_release;
    LONG search_complete_calls;
} MockUpnpCb;

static HRESULT WINAPI upnp_cb_qi(MockUpnpCb *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IUPnPDeviceFinderCallback)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI upnp_cb_addref(MockUpnpCb *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI upnp_cb_release(MockUpnpCb *self)
{
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (self->raise_on_release) {
        self->raise_on_release = 0;
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI upnp_cb_added(MockUpnpCb *self, LONG id, void *dev) { (void)self; (void)id; (void)dev; return S_OK; }
static HRESULT WINAPI upnp_cb_removed(MockUpnpCb *self, LONG id, BSTR udn) { (void)self; (void)id; (void)udn; return S_OK; }
static HRESULT WINAPI upnp_cb_complete(MockUpnpCb *self, LONG id) { (void)id; InterlockedIncrement(&self->search_complete_calls); return S_OK; }

struct upnp_cancel_arg { MyUPnPFinder *f; LONG id; };
static void call_upnp_cancel(void *p)
{
    struct upnp_cancel_arg *a = (struct upnp_cancel_arg *)p;
    a->f->lpVtbl->CancelAsyncFind(a->f, a->id);
}

static void test_h16p_23_upnp(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MyUPnPFinder *finder = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IUPnPDeviceFinder, (void **)&finder);
    CHECK(SUCCEEDED(hr) && finder != NULL, "H16P-23: CoCreateInstance UPnPDeviceFinder (hr=%08lx)", (unsigned long)hr);
    if (!finder) { CoUninitialize(); return; }

    BSTR uri = SysAllocString(L"upnp:rootdevice");

    /* 6a: protect cb vtable page after CreateAsyncFind, then CancelAsyncFind -> job->release() must probe cb! */
    void **vtbl_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(vtbl_page != NULL, "H16P-23: alloc vtbl_page");
    if (vtbl_page) {
        vtbl_page[0] = (void *)upnp_cb_qi;
        vtbl_page[1] = (void *)upnp_cb_addref;
        vtbl_page[2] = (void *)upnp_cb_release;
        vtbl_page[3] = (void *)upnp_cb_added;
        vtbl_page[4] = (void *)upnp_cb_removed;
        vtbl_page[5] = (void *)upnp_cb_complete;

        MockUpnpCb cb1 = { vtbl_page, 1, 0, 0 };
        LONG fid1 = 0;
        CHECK(finder->lpVtbl->CreateAsyncFind(finder, uri, 0, (IUnknown *)&cb1, &fid1) == S_OK && fid1 > 0, "H16P-23: CreateAsyncFind 1");
        DWORD old = 0;
        VirtualProtect(vtbl_page, 4096, PAGE_NOACCESS, &old);
        CHECK(finder->lpVtbl->CancelAsyncFind(finder, fid1) == S_OK, "H16P-23: CancelAsyncFind with protected cb vtable");

        /* 6b: SEH unwind in cb->Release() during CancelAsyncFind (delete this before com_release_safe) */
        VirtualProtect(vtbl_page, 4096, PAGE_READWRITE, &old);
        MockUpnpCb cb2 = { vtbl_page, 1, 1, 0 };
        LONG fid2 = 0;
        CHECK(finder->lpVtbl->CreateAsyncFind(finder, uri, 0, (IUnknown *)&cb2, &fid2) == S_OK && fid2 > 0, "H16P-23: CreateAsyncFind 2");
        struct upnp_cancel_arg carg = { finder, fid2 };
        struct seh_node sn = { seh_take_custom, 0 };
        int caught = seh_call(call_upnp_cancel, &carg, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001440u, "H16P-23: caught SEH in cb->Release");

        VirtualFree(vtbl_page, 0, MEM_RELEASE);
    }

    SysFreeString(uri);
    finder->lpVtbl->Release(finder);
    CoUninitialize();
}

/* ================================================================== 7. H16K-16 (dwrite_analysis.cpp) */
/* Minimal valid GSUB v1.0 table: DFLT script -> feature 'liga' -> Lookup 0 (type 1 single subst) -> Coverage fmt1 { glyph 1 } */
static const BYTE k_mini_gsub[] = {
    /* 0x00 Header (10B) */ 0x00,0x01, 0x00,0x00,  0x00,0x0A,  0x00,0x1E,  0x00,0x2C,
    /* 0x0A ScriptList (20B): 1 script 'DFLT' -> +0x08 (Script at 0x12) */
    0x00,0x01, 'D','F','L','T', 0x00,0x08,
    /* 0x12 Script: defaultLangSys=+0x04 (0x16), count=0 */
    0x00,0x04, 0x00,0x00,
    /* 0x16 LangSys (8B): lookupOrder=0, req=0xFFFF, featCount=1, featIdx=0 */
    0x00,0x00, 0xFF,0xFF, 0x00,0x01, 0x00,0x00,
    /* 0x1E FeatureList (14B): 1 feature 'liga' -> +0x08 (Feature at 0x26) */
    0x00,0x01, 'l','i','g','a', 0x00,0x08,
    /* 0x26 Feature (6B): params=0, lookupCount=1, lookupIdx=0 */
    0x00,0x00, 0x00,0x01, 0x00,0x00,
    /* 0x2C LookupList: count=1, off[0]=+0x04 (Lookup at 0x30) */
    0x00,0x01, 0x00,0x04,
    /* 0x30 Lookup: type=1, flag=0, subCount=1, sub[0]=+0x08 (Subtable at 0x38) */
    0x00,0x01, 0x00,0x00, 0x00,0x01, 0x00,0x08,
    /* 0x38 SingleSubst fmt1: fmt=1, covOff=+0x06 (Coverage at 0x3E), delta=1 */
    0x00,0x01, 0x00,0x06, 0x00,0x01,
    /* 0x3E Coverage fmt1: fmt=1, glyphCount=1, glyph[0]=1 */
    0x00,0x01, 0x00,0x01, 0x00,0x01
};

typedef struct {
    IDWriteFontFaceVtbl *lpVtbl;
    LONG refs;
    int mode; /* 1=protect on GetMetrics, 2=protect on GetGlyphIndices, 3=return GSUB + protect */
    void *protect_ptr;
    int gi_calls;
} MockDwFace;

static HRESULT STDMETHODCALLTYPE mf_qi(IDWriteFontFace *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFace)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mf_ref(IDWriteFontFace *s) { (void)s; return 1; }
static DWRITE_FONT_FACE_TYPE STDMETHODCALLTYPE mf_type(IDWriteFontFace *s) { (void)s; return DWRITE_FONT_FACE_TYPE_TRUETYPE; }
static HRESULT STDMETHODCALLTYPE mf_files(IDWriteFontFace *s, UINT32 *n, IDWriteFontFile **f) { (void)s; (void)n; (void)f; return E_NOTIMPL; }
static UINT32 STDMETHODCALLTYPE mf_idx(IDWriteFontFace *s) { (void)s; return 0; }
static DWRITE_FONT_SIMULATIONS STDMETHODCALLTYPE mf_sims(IDWriteFontFace *s) { (void)s; return DWRITE_FONT_SIMULATIONS_NONE; }
static BOOL STDMETHODCALLTYPE mf_sym(IDWriteFontFace *s) { (void)s; return FALSE; }
static void STDMETHODCALLTYPE mf_metrics(IDWriteFontFace *s, DWRITE_FONT_METRICS *m)
{
    MockDwFace *f = (MockDwFace *)s;
    memset(m, 0, sizeof *m);
    m->designUnitsPerEm = 1000;
    m->ascent = 800; m->descent = 200; m->capHeight = 700;
    if (f->mode == 1 && f->protect_ptr) {
        DWORD old = 0;
        VirtualProtect(f->protect_ptr, 4096, PAGE_NOACCESS, &old);
        f->protect_ptr = NULL;
    }
}
static UINT16 STDMETHODCALLTYPE mf_gcnt(IDWriteFontFace *s) { (void)s; return 64; }
static HRESULT STDMETHODCALLTYPE mf_dgmetrics(IDWriteFontFace *s, UINT16 const *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL sw)
{
    (void)s; (void)g; (void)sw;
    for (UINT32 i = 0; i < n; i++) { memset(&m[i], 0, sizeof m[i]); m[i].advanceWidth = 500; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mf_gidx(IDWriteFontFace *s, UINT32 const *cps, UINT32 n, UINT16 *g)
{
    MockDwFace *f = (MockDwFace *)s;
    f->gi_calls++;
    for (UINT32 i = 0; i < n; i++) g[i] = (UINT16)((cps[i] == 0x0640) ? 10 : 1);
    if (f->mode == 2 && f->protect_ptr) {
        DWORD old = 0;
        VirtualProtect(f->protect_ptr, 4096, PAGE_NOACCESS, &old);
        f->protect_ptr = NULL;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mf_gettbl(IDWriteFontFace *s, UINT32 tag, const void **data, UINT32 *size, void **ctx, BOOL *exists)
{
    MockDwFace *f = (MockDwFace *)s;
    *data = NULL; *size = 0; *ctx = NULL; *exists = FALSE;
    if (f->mode == 3 && tag == DWRITE_MAKE_OPENTYPE_TAG('G','S','U','B')) {
        *data = k_mini_gsub;
        *size = sizeof k_mini_gsub;
        *exists = TRUE;
        if (f->protect_ptr) {
            DWORD old = 0;
            VirtualProtect(f->protect_ptr, 4096, PAGE_NOACCESS, &old);
            f->protect_ptr = NULL;
        }
    }
    return S_OK;
}
static void STDMETHODCALLTYPE mf_reltbl(IDWriteFontFace *s, void *ctx) { (void)s; (void)ctx; }
static HRESULT STDMETHODCALLTYPE mf_outline(IDWriteFontFace *s, FLOAT e, UINT16 const *g, FLOAT const *a, DWRITE_GLYPH_OFFSET const *o, UINT32 n, BOOL sw, BOOL rtl, IDWriteGeometrySink *sk)
{ (void)s;(void)e;(void)g;(void)a;(void)o;(void)n;(void)sw;(void)rtl;(void)sk; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mf_recmode(IDWriteFontFace *s, FLOAT e, FLOAT p, DWRITE_MEASURING_MODE m, IDWriteRenderingParams *rp, DWRITE_RENDERING_MODE *rm)
{ (void)s;(void)e;(void)p;(void)m;(void)rp;(void)rm; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mf_gdimetrics(IDWriteFontFace *s, FLOAT e, FLOAT p, DWRITE_MATRIX const *t, DWRITE_FONT_METRICS *m)
{ (void)s;(void)e;(void)p;(void)t;(void)m; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mf_gdidgm(IDWriteFontFace *s, FLOAT e, FLOAT p, DWRITE_MATRIX const *t, BOOL nat, UINT16 const *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL sw)
{ (void)s;(void)e;(void)p;(void)t;(void)nat;(void)g;(void)n;(void)m;(void)sw; return E_NOTIMPL; }

static IDWriteFontFaceVtbl g_mock_face_vtbl = {
    mf_qi, mf_ref, mf_ref, mf_type, mf_files, mf_idx, mf_sims, mf_sym,
    mf_metrics, mf_gcnt, mf_dgmetrics, mf_gidx, mf_gettbl, mf_reltbl,
    mf_outline, mf_recmode, mf_gdimetrics, mf_gdidgm
};

static void test_h16k_16_dwrite(void)
{
    IDWriteFactory *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "H16K-16: DWriteCreateFactory");
    if (!fac) return;
    IDWriteTextAnalyzer *a0 = NULL;
    CHECK(SUCCEEDED(IDWriteFactory_CreateTextAnalyzer(fac, &a0)) && a0, "H16K-16: CreateTextAnalyzer");
    IDWriteTextAnalyzer2 *a2 = NULL;
    CHECK(a0 && SUCCEEDED(IDWriteTextAnalyzer_QueryInterface(a0, &IID_IDWriteTextAnalyzer2, (void **)&a2)) && a2, "H16K-16: QI TextAnalyzer2");
    if (!a2) { if (a0) IDWriteTextAnalyzer_Release(a0); IDWriteFactory_Release(fac); return; }

    /* Find Latin & Arabic script ids via AnalyzeScript? No, Zzzz=0 works for GetBaseline/GetTypographicFeatures/CheckTypographicFeature,
     * and USCRIPT_ARABIC=2 (from ICU / SCRIPTS[3]) has just=0x0640! Verify via GetScriptProperties first. */
    DWRITE_SCRIPT_ANALYSIS sa_lat = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
    DWRITE_SCRIPT_ANALYSIS sa_arab = { 2, DWRITE_SCRIPT_SHAPES_DEFAULT };
    DWRITE_SCRIPT_PROPERTIES sp;
    memset(&sp, 0, sizeof sp);
    /* Locate Arabic script index dynamically via GetScriptProperties (justificationCharacter == 0x0640) */
    for (UINT16 s = 0; s < 200; s++) {
        DWRITE_SCRIPT_ANALYSIS sa = { s, DWRITE_SCRIPT_SHAPES_DEFAULT };
        if (SUCCEEDED(IDWriteTextAnalyzer1_GetScriptProperties((IDWriteTextAnalyzer1 *)a2, sa, &sp)) && sp.justificationCharacter == 0x0640) {
            sa_arab.script = s;
            break;
        }
    }

    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "H16K-16: alloc page");
    if (page) {
        DWORD old = 0;

        /* 7a: GetBaseline post-GetMetrics coordinate page protected */
        MockDwFace f1 = { &g_mock_face_vtbl, 1, 1, page, 0 };
        INT32 *coord = (INT32 *)page;
        BOOL exists = FALSE;
        hr = IDWriteTextAnalyzer1_GetBaseline((IDWriteTextAnalyzer1 *)a2, (IDWriteFontFace *)&f1, DWRITE_BASELINE_CENTRAL, FALSE, TRUE, sa_lat, L"en-US", coord, &exists);
        CHECK(hr == E_INVALIDARG, "H16K-16: GetBaseline post-CallOut unmap -> E_INVALIDARG (hr=%08lx)", (unsigned long)hr);

        /* 7b: GetTextComplexity > 256 chars, text page protected in first GetGlyphIndices chunk */
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        WCHAR *txt = (WCHAR *)page;
        for (int i = 0; i < 300; i++) txt[i] = L'a';
        txt[300] = 0;
        MockDwFace f2 = { &g_mock_face_vtbl, 1, 2, page, 0 };
        BOOL simple = FALSE; UINT32 lread = 0; UINT16 gbuf[300];
        hr = IDWriteTextAnalyzer1_GetTextComplexity((IDWriteTextAnalyzer1 *)a2, txt, 300, (IDWriteFontFace *)&f2, &simple, &lread, gbuf);
        CHECK(hr == E_INVALIDARG, "H16K-16: GetTextComplexity post-CallOut text unmap -> E_INVALIDARG (hr=%08lx)", (unsigned long)hr);

        /* 7c: GetJustifiedGlyphs Arabic kashida path with actual_count protected during GetGlyphIndices */
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        MockDwFace f3 = { &g_mock_face_vtbl, 1, 2, page, 0 };
        UINT16 cl[3] = { 0, 1, 2 }, gl[3] = { 1, 2, 3 }, ocl[8], og[8];
        FLOAT adv[3] = { 10, 10, 10 }, jadv[3] = { 40, 10, 10 }, oa[8];
        DWRITE_GLYPH_OFFSET joff[3] = { {0,0}, {0,0}, {0,0} }, oo[8];
        DWRITE_SHAPING_GLYPH_PROPERTIES props[3];
        memset(props, 0, sizeof props);
        props[0].isClusterStart = 1; props[1].isClusterStart = 1; props[1].justification = 7; props[2].isClusterStart = 1;
        UINT32 *act_p = (UINT32 *)page;
        *act_p = 0;
        hr = IDWriteTextAnalyzer1_GetJustifiedGlyphs((IDWriteTextAnalyzer1 *)a2, (IDWriteFontFace *)&f3, 20.0f, sa_arab,
            3, 3, 8, cl, gl, adv, jadv, joff, props, act_p, ocl, og, oa, oo);
        CHECK(hr == E_INVALIDARG, "H16K-16: GetJustifiedGlyphs post-CallOut unmap -> E_INVALIDARG (hr=%08lx)", (unsigned long)hr);

        /* 7d: GetTypographicFeatures with actual_tags protected during TryGetFontTable("GSUB") */
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        MockDwFace f4 = { &g_mock_face_vtbl, 1, 3, page, 0 };
        UINT32 *act_tags = (UINT32 *)page;
        DWRITE_FONT_FEATURE_TAG tags[4];
        hr = IDWriteTextAnalyzer2_GetTypographicFeatures(a2, (IDWriteFontFace *)&f4, sa_lat, L"en-US", 4, act_tags, tags);
        CHECK(hr == E_INVALIDARG, "H16K-16: GetTypographicFeatures post-CallOut unmap -> E_INVALIDARG (hr=%08lx)", (unsigned long)hr);

        /* 7e: CheckTypographicFeature with applies protected during TryGetFontTable("GSUB") */
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        MockDwFace f5 = { &g_mock_face_vtbl, 1, 3, page, 0 };
        UINT16 cg[2] = { 1, 2 };
        UINT8 *applies = (UINT8 *)page;
        hr = IDWriteTextAnalyzer2_CheckTypographicFeature(a2, (IDWriteFontFace *)&f5, sa_lat, L"en-US", DWRITE_FONT_FEATURE_TAG_STANDARD_LIGATURES, 2, cg, applies);
        CHECK(hr == E_INVALIDARG, "H16K-16: CheckTypographicFeature post-CallOut unmap -> E_INVALIDARG (hr=%08lx)", (unsigned long)hr);

        /* 7f: Normal CheckTypographicFeature still finds glyph 1 covered by 'liga' */
        MockDwFace f6 = { &g_mock_face_vtbl, 1, 3, NULL, 0 };
        UINT8 app_ok[2] = { 9, 9 };
        hr = IDWriteTextAnalyzer2_CheckTypographicFeature(a2, (IDWriteFontFace *)&f6, sa_lat, L"en-US", DWRITE_FONT_FEATURE_TAG_STANDARD_LIGATURES, 2, cg, app_ok);
        CHECK(hr == S_OK && app_ok[0] == 1 && app_ok[1] == 0, "H16K-16: normal CheckTypographicFeature ok (%d,%d)", app_ok[0], app_ok[1]);

        VirtualFree(page, 0, MEM_RELEASE);
    }

    IDWriteTextAnalyzer2_Release(a2);
    IDWriteTextAnalyzer_Release(a0);
    IDWriteFactory_Release(fac);
}

int main(void)
{
    WCHAR tmp[MAX_PATH], dirA[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dirA, MAX_PATH, L"%sh16p6cf_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dirA, NULL);

    test_h16p_14_rtl(dirA);
    test_h16p_17_menu();
    test_h16p_18_mssign32();
    test_h16p_19_delayload(dirA);
    test_h16p_20_culture();
    test_h16p_23_upnp();
    test_h16k_16_dwrite();

    RemoveDirectoryW(dirA);

    if (g_fail) {
        fprintf(stderr, "TEST_H16_P6CF_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H16_P6CF_1440 OK\n");
    return 0;
}

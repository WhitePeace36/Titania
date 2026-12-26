/*
 * Hunt-14 Push-114 Sibling P0/P1/P2 regression tests (w1440-h14-sib-p0):
 *   1. SIB-P6-15  (advapi32_ext.cpp):           LsaEnumerateTrustedDomains(Ex) pref_max paging & overflow-safe packing
 *   2. SIB-P6-5   (win32u_ext.cpp):             NtUserGetThreadState(0/1/2) non-LAA i386 GuestScratch & LastError preservation
 *   3. SIB-P6-2   (listview/richedit/trackbar): GetCursorPos non-LAA i386 GuestScratch (no ERROR_NOACCESS)
 *   4. SIB-P6-7   (uxtheme_ext.cpp):            uxtheme!#96 GetImmersiveColorTypeFromName guard-page under-probe
 *   5. SIB-P6-21  (user32_mag_desk_ime_ext.cpp): InitializeLpkHooks / UserLpkPSMTextOut / UserLpkTabbedTextOut NX & SEH AppCall
 *   6. SIB-P6-26  (msvcrt.cpp):                 _invalid_parameter NX handler rejection via tt_code_callable
 *   7. SIB-P6-19  (dbghelp.cpp):                i386 StackWalk NX fta/rd/gmb rejection via tt_code_callable
 *   8. H14K-COMCTL-IML-UW & SIB-P6-14 (comctl32.cpp): IImageList2::GetCallback re-entrant SetCallback(NULL) + SEH unwind ref safety & ImageList_Add/Replace StripPtr
 *   9. SIB-P6-17  (dnsapi.cpp):                 DnsRecordCopyEx overflow-safe new_record packing
 *  10. SIB-P6-18  (kernel32_p3_ext.cpp):        Console alias/history length queries checked accumulation
 *  11. SIB-H14A-1 & SIB-P6-13 (msi_package.cpp): MsiOpenPackageW(L"") non-throwing SummaryInfo & send_ui_raw SEH unwind
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <commctrl.h>
#include <commoncontrols.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define TEST_EXC 0xE0014401u

/* ---- Portable SEH wrapper (x64 & i386 mingw-gcc) ---- */
struct seh_node {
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
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = (void *)seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ============================================================================
 * 1. SIB-P6-15 (advapi32_ext.cpp): LsaEnumerateTrustedDomains(Ex) paging
 * ============================================================================ */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} TEST_LSA_US;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    TEST_LSA_US *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} TEST_LSA_OA;

typedef struct {
    TEST_LSA_US Name;
    TEST_LSA_US FlatName;
    PSID Sid;
    ULONG TrustDirection;
    ULONG TrustType;
    ULONG TrustAttributes;
} TEST_TD_INFO_EX;

static void test_sib_p6_15_lsa_paging(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "load advapi32");
    if (!adv) return;

    typedef LONG (WINAPI *pLsaOpenPolicy)(TEST_LSA_US *, TEST_LSA_OA *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaClose)(HANDLE);
    typedef LONG (WINAPI *pLsaFreeMemory)(void *);
    typedef LONG (WINAPI *pLsaCreateTDEx)(HANDLE, TEST_TD_INFO_EX *, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaDeleteTD)(HANDLE, PSID);
    typedef LONG (WINAPI *pLsaEnumTD)(HANDLE, ULONG *, void **, ULONG, ULONG *);

    pLsaOpenPolicy fnOpen = (pLsaOpenPolicy)GetProcAddress(adv, "LsaOpenPolicy");
    pLsaClose fnClose = (pLsaClose)GetProcAddress(adv, "LsaClose");
    pLsaFreeMemory fnFree = (pLsaFreeMemory)GetProcAddress(adv, "LsaFreeMemory");
    pLsaCreateTDEx fnCreate = (pLsaCreateTDEx)GetProcAddress(adv, "LsaCreateTrustedDomainEx");
    pLsaDeleteTD fnDel = (pLsaDeleteTD)GetProcAddress(adv, "LsaDeleteTrustedDomain");
    pLsaEnumTD fnEnum = (pLsaEnumTD)GetProcAddress(adv, "LsaEnumerateTrustedDomains");
    pLsaEnumTD fnEnumEx = (pLsaEnumTD)GetProcAddress(adv, "LsaEnumerateTrustedDomainsEx");
    if (!fnOpen || !fnClose || !fnFree || !fnCreate || !fnDel || !fnEnum || !fnEnumEx) {
        CHECK(0, "resolve LSA trusted domain exports");
        return;
    }

    TEST_LSA_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    HANDLE pol = NULL;
    LONG st = fnOpen(NULL, &oa, 0x000F0FFF /* POLICY_ALL_ACCESS */, &pol);
    CHECK(st == 0 && pol != NULL, "LsaOpenPolicy st=0x%08lx", (unsigned long)st);
    if (st != 0 || !pol) return;

    /* Create 4 trusted domains with ~1000-WCHAR names (~2 KiB each) */
    SID_IDENTIFIER_AUTHORITY auth = SECURITY_NT_AUTHORITY;
    PSID sids[4] = { NULL, NULL, NULL, NULL };
    HANDLE htds[4] = { NULL, NULL, NULL, NULL };
    WCHAR namebuf[1024];
    for (int i = 0; i < 4; i++) {
        CHECK(AllocateAndInitializeSid(&auth, 2, 21, 991440 + (DWORD)i, 0, 0, 0, 0, 0, 0, &sids[i]),
              "alloc sid %d", i);
        for (int j = 0; j < 1000; j++) namebuf[j] = (WCHAR)(L'A' + ((i + j) % 26));
        namebuf[0] = (WCHAR)(L'0' + i);
        namebuf[1000] = 0;
        TEST_TD_INFO_EX td;
        memset(&td, 0, sizeof(td));
        td.Name.Buffer = namebuf;
        td.Name.Length = 1000 * sizeof(WCHAR);
        td.Name.MaximumLength = 1001 * sizeof(WCHAR);
        td.FlatName = td.Name;
        td.Sid = sids[i];
        td.TrustDirection = 3;
        td.TrustType = 2;
        st = fnCreate(pol, &td, NULL, 0x000F007F, &htds[i]);
        CHECK(st == 0 && htds[i] != NULL, "LsaCreateTrustedDomainEx %d st=0x%08lx", i, (unsigned long)st);
    }

    /* EnumerateEx with small pref_max=1024: must page (STATUS_MORE_ENTRIES = 0x105) */
    ULONG ctx = 0, total = 0, pages = 0;
    for (;;) {
        void *buf = NULL;
        ULONG cnt = 0;
        st = fnEnumEx(pol, &ctx, &buf, 1024, &cnt);
        if (st == (LONG)0x8000001Au /* STATUS_NO_MORE_ENTRIES */) break;
        CHECK(st == 0 || st == 0x00000105L, "LsaEnumerateTrustedDomainsEx page %lu st=0x%08lx",
              (unsigned long)pages, (unsigned long)st);
        CHECK(cnt >= 1 && buf != NULL, "LsaEnumerateTrustedDomainsEx page %lu cnt=%lu",
              (unsigned long)pages, (unsigned long)cnt);
        if (buf) fnFree(buf);
        total += cnt;
        pages++;
        if (st == 0 || pages > 20) break;
    }
    CHECK(total >= 4 && pages >= 4, "SIB-P6-15 LsaEnumerateTrustedDomainsEx paged (total=%lu pages=%lu)",
          (unsigned long)total, (unsigned long)pages);

    /* Enumerate (non-Ex) with small pref_max=1024: must also page */
    ctx = 0; total = 0; pages = 0;
    for (;;) {
        void *buf = NULL;
        ULONG cnt = 0;
        st = fnEnum(pol, &ctx, &buf, 1024, &cnt);
        if (st == (LONG)0x8000001Au) break;
        CHECK(st == 0 || st == 0x00000105L, "LsaEnumerateTrustedDomains page %lu st=0x%08lx",
              (unsigned long)pages, (unsigned long)st);
        CHECK(cnt >= 1 && buf != NULL, "LsaEnumerateTrustedDomains page %lu cnt=%lu",
              (unsigned long)pages, (unsigned long)cnt);
        if (buf) fnFree(buf);
        total += cnt;
        pages++;
        if (st == 0 || pages > 20) break;
    }
    CHECK(total >= 4 && pages >= 4, "SIB-P6-15 LsaEnumerateTrustedDomains paged (total=%lu pages=%lu)",
          (unsigned long)total, (unsigned long)pages);

    for (int i = 0; i < 4; i++) {
        if (htds[i]) fnClose(htds[i]);
        if (sids[i]) { fnDel(pol, sids[i]); FreeSid(sids[i]); }
    }
    fnClose(pol);
}

/* ============================================================================
 * 2. SIB-P6-5 (win32u_ext.cpp): NtUserGetThreadState GuestScratch + LastError
 * 3. SIB-P6-2 (listview/richedit/trackbar): GetCursorPos GuestScratch
 * ============================================================================ */
static void test_sib_p6_5_and_2_ui_scratch(void)
{
    HMODULE w32u = LoadLibraryA("win32u.dll");
    if (w32u) {
        typedef ULONG_PTR (WINAPI *pNtUserGetThreadState)(DWORD);
        pNtUserGetThreadState fnState = (pNtUserGetThreadState)GetProcAddress(w32u, "NtUserGetThreadState");
        CHECK(fnState != NULL, "resolve NtUserGetThreadState");
        if (fnState) {
            HWND host = CreateWindowExW(0, L"STATIC", L"sib_p6_5", WS_OVERLAPPEDWINDOW,
                                        10, 10, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
            CHECK(host != NULL, "create host window");
            if (host) {
                SetFocus(host);
                SetCapture(host);
                for (DWORD cls = 0; cls <= 2; cls++) {
                    SetLastError(0x12345678u);
                    (void)fnState(cls);
                    DWORD le = GetLastError();
                    CHECK(le == 0x12345678u, "SIB-P6-5 NtUserGetThreadState(%lu) preserved LastError (got %lu)",
                          (unsigned long)cls, (unsigned long)le);
                }
                ReleaseCapture();
                DestroyWindow(host);
            }
        }
    }

    /* SIB-P6-2: listview WM_MOUSEHOVER, richedit WM_SETCURSOR, trackbar WM_TIMER */
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);
    HWND parent = CreateWindowExW(0, L"STATIC", L"sib_p6_2_parent", WS_OVERLAPPEDWINDOW,
                                  0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(parent != NULL, "create parent for SIB-P6-2");
    if (!parent) return;

    /* ListView WM_MOUSEHOVER with LVS_EX_TRACKSELECT */
    HWND lv = CreateWindowExW(0, L"SysListView32", L"", WS_CHILD | WS_VISIBLE | LVS_REPORT,
                              0, 0, 200, 100, parent, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(lv != NULL, "create SysListView32");
    if (lv) {
        SendMessageW(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_TRACKSELECT, LVS_EX_TRACKSELECT);
        LVITEMW it;
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_TEXT;
        it.pszText = (LPWSTR)L"Row0";
        SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        SetLastError(0x11223344u);
        SendMessageW(lv, WM_MOUSEHOVER, 0, 0);
        CHECK(GetLastError() != ERROR_NOACCESS, "SIB-P6-2 listview WM_MOUSEHOVER no ERROR_NOACCESS (le=%lu)",
              (unsigned long)GetLastError());
        DestroyWindow(lv);
    }

    /* RichEdit WM_SETCURSOR */
    HMODULE re_mod = LoadLibraryA("msftedit.dll");
    if (!re_mod) re_mod = LoadLibraryA("riched20.dll");
    HWND re = CreateWindowExW(0, L"RICHEDIT50W", L"hello world", WS_CHILD | WS_VISIBLE | ES_MULTILINE,
                              0, 0, 200, 100, parent, NULL, GetModuleHandleW(NULL), NULL);
    if (!re) re = CreateWindowExW(0, L"RichEdit20W", L"hello world", WS_CHILD | WS_VISIBLE | ES_MULTILINE,
                                  0, 0, 200, 100, parent, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(re != NULL, "create RichEdit");
    if (re) {
        SetLastError(0x11223344u);
        LRESULT r = SendMessageW(re, WM_SETCURSOR, (WPARAM)re, MAKELONG(HTCLIENT, WM_MOUSEMOVE));
        CHECK(r != 0 && GetLastError() != ERROR_NOACCESS,
              "SIB-P6-2 richedit WM_SETCURSOR ok & no ERROR_NOACCESS (r=%ld le=%lu)",
              (long)r, (unsigned long)GetLastError());
        DestroyWindow(re);
    }

    /* Trackbar WM_TIMER PAGE_TIMER */
    HWND tb = CreateWindowExW(0, TRACKBAR_CLASSW, L"", WS_CHILD | WS_VISIBLE,
                              0, 0, 200, 40, parent, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(tb != NULL, "create Trackbar");
    if (tb) {
        SendMessageW(tb, TBM_SETRANGE, TRUE, MAKELPARAM(0, 100));
        SendMessageW(tb, TBM_SETPOS, TRUE, 0);
        /* Click to the right of thumb to enter paging state (PAGE_TIMER = 1) */
        SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(180, 20));
        SetLastError(0x11223344u);
        SendMessageW(tb, WM_TIMER, 1 /* PAGE_TIMER */, 0);
        CHECK(GetLastError() != ERROR_NOACCESS,
              "SIB-P6-2 trackbar WM_TIMER PAGE_TIMER no ERROR_NOACCESS (le=%lu)",
              (unsigned long)GetLastError());
        SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(180, 20));
        DestroyWindow(tb);
    }
    DestroyWindow(parent);
}

/* ============================================================================
 * 4. SIB-P6-7 (uxtheme_ext.cpp): uxtheme!#96 guard-page under-probe
 * ============================================================================ */
static void test_sib_p6_7_uxtheme_guard(void)
{
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL, "load uxtheme");
    if (!ux) return;
    typedef UINT (WINAPI *pGetImmType)(const WCHAR *);
    pGetImmType fn = (pGetImmType)GetProcAddress(ux, (LPCSTR)(ULONG_PTR)96);
    CHECK(fn != NULL, "resolve uxtheme!#96");
    if (!fn) return;

    CHECK(fn(L"ImmersiveApplicationBackground") == 0u, "uxtheme!#96 ApplicationBackground");
    CHECK(fn(L"ImmersiveApplicationText") == 1u, "uxtheme!#96 ApplicationText");
    CHECK(fn(L"ImmersiveSystemAccent") == 2u, "uxtheme!#96 SystemAccent");
    CHECK(fn(NULL) == ~0u, "uxtheme!#96 NULL");

    /* Unterminated "ImmersiveApplication" right before PAGE_NOACCESS guard page */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    SIZE_T ps = si.dwPageSize ? si.dwPageSize : 4096;
    char *mem = (char *)VirtualAlloc(NULL, ps * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "alloc guard pages");
    if (mem) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(mem + ps, ps, PAGE_NOACCESS, &oldp), "protect guard page");
        const WCHAR sample[] = L"ImmersiveApplication"; /* 20 WCHARs, no NUL copied */
        WCHAR *edge = (WCHAR *)(mem + ps - 20 * sizeof(WCHAR));
        memcpy(edge, sample, 20 * sizeof(WCHAR));
        UINT r = fn(edge);
        CHECK(r == ~0u, "SIB-P6-7 uxtheme!#96 unterminated at guard page returned ~0u (%#x)", r);
        VirtualFree(mem, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 5. SIB-P6-21 (user32_mag_desk_ime_ext.cpp): LPK hooks NX + AppCall SEH
 * ============================================================================ */
typedef struct {
    void *lpfnLpkTabbedTextOut;
    void *lpfnLpkPSMTextOut;
    void *lpfnLpkDrawTextEx;
    void *lpfnLpkEditControl;
} TEST_LPK_HOOKS;

typedef void (WINAPI *pInitLpkHooks)(const TEST_LPK_HOOKS *);
typedef BOOL (WINAPI *pUserLpkPSM)(HDC, int, int, LPCWSTR, int, DWORD);
typedef LONG (WINAPI *pUserLpkTab)(HDC, int, int, LPCWSTR, int, int, const INT *, int, BOOL, int, int, int);

static BOOL WINAPI lpk_throw_psm(HDC hdc, int x, int y, LPCWSTR s, int c, DWORD f)
{
    (void)hdc; (void)x; (void)y; (void)s; (void)c; (void)f;
    RaiseException(TEST_EXC, 0, 0, NULL);
    return TRUE;
}
static LONG WINAPI lpk_throw_tab(HDC hdc, int x, int y, LPCWSTR s, int c, int nt, const INT *tp,
                                 int to, BOOL dr, int cw, int ch, int cs)
{
    (void)hdc; (void)x; (void)y; (void)s; (void)c; (void)nt; (void)tp;
    (void)to; (void)dr; (void)cw; (void)ch; (void)cs;
    RaiseException(TEST_EXC, 0, 0, NULL);
    return 0;
}

typedef struct { pUserLpkPSM psm; pUserLpkTab tab; HDC dc; } LpkSehArg;
static void call_lpk_psm(void *p) { LpkSehArg *a = (LpkSehArg *)p; a->psm(a->dc, 0, 0, L"Hi", 2, 0); }
static void call_lpk_tab(void *p) { LpkSehArg *a = (LpkSehArg *)p; a->tab(a->dc, 0, 0, L"Hi", 2, 0, NULL, 0, TRUE, 8, 16, 0); }

static void test_sib_p6_21_lpk_hooks(void *nx_buf)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pInitLpkHooks fnInit = (pInitLpkHooks)GetProcAddress(u32, "InitializeLpkHooks");
    pUserLpkPSM fnPsm = (pUserLpkPSM)GetProcAddress(u32, "UserLpkPSMTextOut");
    pUserLpkTab fnTab = (pUserLpkTab)GetProcAddress(u32, "UserLpkTabbedTextOut");
    CHECK(fnInit && fnPsm && fnTab, "resolve LPK exports");
    if (!fnInit || !fnPsm || !fnTab) return;

    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "create DC for LPK");
    if (!dc) return;

    /* NX (PAGE_READWRITE) function pointer must be rejected at InitializeLpkHooks */
    TEST_LPK_HOOKS nx_hooks = { nx_buf, nx_buf, NULL, NULL };
    SetLastError(0);
    fnInit(&nx_hooks);
    CHECK(GetLastError() == ERROR_NOACCESS, "SIB-P6-21 InitializeLpkHooks rejects NX fn ptr (le=%lu)",
          (unsigned long)GetLastError());

    /* And calling UserLpkPSMTextOut must NOT jump into nx_buf */
    CHECK(fnPsm(dc, 0, 0, L"Safe", 4, 0) != 0, "SIB-P6-21 UserLpkPSMTextOut did not install NX hook");

    /* Valid executable hooks raising SEH must unwind cleanly via tt::AppCall */
    TEST_LPK_HOOKS seh_hooks = { (void *)lpk_throw_tab, (void *)lpk_throw_psm, NULL, NULL };
    SetLastError(0);
    fnInit(&seh_hooks);
    CHECK(GetLastError() == 0, "SIB-P6-21 InitializeLpkHooks accepts valid hooks");

    LpkSehArg la = { fnPsm, fnTab, dc };
    struct seh_node sn = { 0 };
    CHECK(seh_call(call_lpk_psm, &la, &sn) == 1 && sn.code == TEST_EXC,
          "SIB-P6-21 UserLpkPSMTextOut SEH unwind caught (code=0x%08lx)", (unsigned long)sn.code);
    sn.code = 0;
    CHECK(seh_call(call_lpk_tab, &la, &sn) == 1 && sn.code == TEST_EXC,
          "SIB-P6-21 UserLpkTabbedTextOut SEH unwind caught (code=0x%08lx)", (unsigned long)sn.code);

    fnInit(NULL);
    DeleteDC(dc);
}

/* ============================================================================
 * 6. SIB-P6-26 (msvcrt.cpp): _invalid_parameter NX handler rejection
 * ============================================================================ */
static void test_sib_p6_26_crt_ip_nx(void *nx_buf)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(ucrt != NULL, "load ucrtbase");
    if (!ucrt) return;
    typedef void *(__cdecl *pSetIph)(void *);
    typedef void (__cdecl *pInvParam)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t);
    pSetIph fnSet = (pSetIph)GetProcAddress(ucrt, "_set_invalid_parameter_handler");
    pInvParam fnIp = (pInvParam)GetProcAddress(ucrt, "_invalid_parameter");
    CHECK(fnSet && fnIp, "resolve ucrtbase _set_invalid_parameter_handler / _invalid_parameter");
    if (!fnSet || !fnIp) return;

    void *prev = fnSet(nx_buf);
    /* Must NOT jump to non-executable nx_buf (no DEP/NX SIGSEGV) */
    fnIp(L"expr", L"func", L"file", 1, 0);
    CHECK(1, "SIB-P6-26 _invalid_parameter skipped NX handler without crashing");
    fnSet(prev);
}

/* ============================================================================
 * 7. SIB-P6-19 (dbghelp.cpp): i386 StackWalk NX fta/rd/gmb rejection
 * ============================================================================ */
static void test_sib_p6_19_dbghelp_nx(void *nx_buf)
{
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    CHECK(dbg != NULL, "load dbghelp");
    if (!dbg) return;

#ifndef __x86_64__
    typedef struct { DWORD Offset; WORD Segment; DWORD Mode; } ADDR32;
    typedef struct {
        DWORD Thread, ThCallbackStack, NextCallback, FramePointer, KiCallUserMode,
              KeUserCallbackDispatcher, SystemRangeStart, ThCallbackBStore,
              KiUserExceptionDispatcher, StackBase, StackLimit, Reserved[5];
    } KDHELP32;
    typedef struct {
        ADDR32 AddrPC, AddrReturn, AddrFrame, AddrStack;
        void *FuncTableEntry;
        DWORD Params[4];
        BOOL Far, Virtual;
        DWORD Reserved[3];
        KDHELP32 KdHelp;
        ADDR32 AddrBStore;
    } STACKFRAME32;
    typedef BOOL (WINAPI *pStackWalk)(DWORD, HANDLE, HANDLE, STACKFRAME32 *, void *, void *, void *, void *, void *);
    pStackWalk fnWalk = (pStackWalk)GetProcAddress(dbg, "StackWalk");
    CHECK(fnWalk != NULL, "resolve i386 dbghelp!StackWalk");
    if (fnWalk) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_FULL;
        RtlCaptureContext(&ctx);
        STACKFRAME32 sf;
        memset(&sf, 0, sizeof(sf));
        sf.AddrPC.Offset = ctx.Eip; sf.AddrPC.Mode = 3;
        sf.AddrFrame.Offset = ctx.Ebp; sf.AddrFrame.Mode = 3;
        sf.AddrStack.Offset = ctx.Esp; sf.AddrStack.Mode = 3;
        sf.FuncTableEntry = (void *)(ULONG_PTR)0xDEAD;
        BOOL ok = fnWalk(0x14C /* IMAGE_FILE_MACHINE_I386 */, GetCurrentProcess(), GetCurrentThread(),
                         &sf, &ctx, NULL, nx_buf /* NX fta */, nx_buf /* NX gmb */, NULL);
        CHECK(ok && sf.FuncTableEntry == NULL,
              "SIB-P6-19 i386 StackWalk skipped NX fta/gmb safely (ok=%d fte=%p)", ok, sf.FuncTableEntry);

        /* Second call with NX rd (exercises sw32_rd_thunk tt_code_callable guard) */
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_FULL;
        RtlCaptureContext(&ctx);
        memset(&sf, 0, sizeof(sf));
        sf.AddrPC.Offset = ctx.Eip; sf.AddrPC.Mode = 3;
        sf.AddrFrame.Offset = ctx.Ebp; sf.AddrFrame.Mode = 3;
        sf.AddrStack.Offset = ctx.Esp; sf.AddrStack.Mode = 3;
        (void)fnWalk(0x14C, GetCurrentProcess(), GetCurrentThread(), &sf, &ctx,
                     nx_buf /* NX rd */, nx_buf /* NX fta */, nx_buf /* NX gmb */, NULL);
        /* Step a second frame to force read_mem -> sw32_rd_thunk */
        (void)fnWalk(0x14C, GetCurrentProcess(), GetCurrentThread(), &sf, &ctx,
                     nx_buf /* NX rd */, nx_buf /* NX fta */, nx_buf /* NX gmb */, NULL);
        CHECK(1, "SIB-P6-19 i386 StackWalk skipped NX rd safely");
    }
#else
    (void)nx_buf;
    /* Verify EnumerateLoadedModules64 rejects NX callback on x64 too */
    typedef BOOL (WINAPI *pEnumMod64)(HANDLE, void *, void *);
    pEnumMod64 fnEnum = (pEnumMod64)GetProcAddress(dbg, "EnumerateLoadedModules64");
    CHECK(fnEnum != NULL, "resolve EnumerateLoadedModules64");
    if (fnEnum) {
        CHECK(!fnEnum(GetCurrentProcess(), nx_buf, NULL),
              "SIB-P6-19 EnumerateLoadedModules64 rejects NX cb");
    }
#endif
}

/* ============================================================================
 * 8. H14K-COMCTL-IML-UW & SIB-P6-14 (comctl32.cpp):
 *    IImageList2::GetCallback re-entrant SetCallback(NULL) + SEH unwind + StripPtr
 * ============================================================================ */
static const GUID kIID_IUnknown_t    = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IImageList2_t = { 0x192b9d83, 0x50fc, 0x457b, { 0x90,0xa0,0x2b,0x82,0xa8,0xb5,0xda,0xe1 } };

typedef struct {
    void **vtbl;
    LONG refs;
    IImageList2 *iml2;
    const GUID *got_riid;
} MockImlCb;

static HRESULT WINAPI mic_qi(void *s, const GUID *r, void **p)
{
    MockImlCb *m = (MockImlCb *)s;
    m->got_riid = r;
    (void)p;
    /* Re-entrantly clear callback on IImageList2, then raise SEH! */
    if (m->iml2) IImageList2_SetCallback(m->iml2, NULL);
    RaiseException(TEST_EXC, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI mic_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockImlCb *)s)->refs); }
static ULONG WINAPI mic_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockImlCb *)s)->refs); }
static void *g_mic_vtbl[3] = { (void *)mic_qi, (void *)mic_ar, (void *)mic_rel };

typedef struct { IImageList2 *iml2; } ImlGetCbArg;
static void call_iml_getcb(void *p)
{
    ImlGetCbArg *a = (ImlGetCbArg *)p;
    void *out = NULL;
    IImageList2_GetCallback(a->iml2, &kIID_IUnknown_t, &out);
}

static void test_comctl32_iml_callback_and_strip(void)
{
    /* HIMAGELIST_QueryInterface is v6-only on Win11: load comctl32 v6 under a v6 ActCtx */
    HMODULE cc6 = NULL;
    {
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "<assemblyIdentity type=\"win32\" name=\"Titania.SibP0.CC6\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
            "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
            "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
            "</dependentAssembly></dependency></assembly>\n";
        char td[MAX_PATH], mp[MAX_PATH + 32];
        GetTempPathA(MAX_PATH, td);
        snprintf(mp, sizeof mp, "%ssibp0_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof xml - 1), &wr, NULL); CloseHandle(hf); }
        ACTCTXA act;
        memset(&act, 0, sizeof act);
        act.cbSize = sizeof act;
        act.lpSource = mp;
        HANDLE hctx = CreateActCtxA(&act);
        ULONG_PTR cookie = 0;
        if (hctx != INVALID_HANDLE_VALUE && ActivateActCtx(hctx, &cookie)) {
            cc6 = LoadLibraryA("comctl32.dll");
            DeactivateActCtx(0, cookie);
        }
        if (hctx != INVALID_HANDLE_VALUE) ReleaseActCtx(hctx);
        DeleteFileA(mp);
    }
    CHECK(cc6 != NULL, "load comctl32 v6");
    if (!cc6) return;
    typedef HRESULT (WINAPI *pHimlQI)(HIMAGELIST, const GUID *, void **);
    pHimlQI fnQI = (pHimlQI)GetProcAddress(cc6, "HIMAGELIST_QueryInterface");
    CHECK(fnQI != NULL, "resolve HIMAGELIST_QueryInterface");
    if (!fnQI) return;

    HIMAGELIST himl = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
    CHECK(himl != NULL, "ImageList_Create");
    if (!himl) return;

    /* Exercise StripPtr non-throwing alloc in ImageList_Add + ImageList_Replace */
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 32, 16);
    int idx = ImageList_Add(himl, bmp, NULL);
    CHECK(idx == 0 && ImageList_GetImageCount(himl) == 2, "comctl32 StripPtr ImageList_Add (idx=%d cnt=%d)",
          idx, ImageList_GetImageCount(himl));
    CHECK(ImageList_Replace(himl, 0, bmp, NULL), "comctl32 StripPtr ImageList_Replace");
    DeleteObject(bmp);
    DeleteDC(dc);

    /* Query IImageList2 and test re-entrant SetCallback(NULL) + SEH unwind in GetCallback */
    IImageList2 *iml2 = NULL;
    HRESULT hr = fnQI(himl, &kIID_IImageList2_t, (void **)&iml2);
    CHECK(hr == S_OK && iml2 != NULL, "HIMAGELIST_QueryInterface IImageList2 hr=0x%08lx", (unsigned long)hr);
    if (iml2) {
        MockImlCb cb = { g_mic_vtbl, 1, iml2, NULL };
        hr = IImageList2_SetCallback(iml2, (IUnknown *)&cb);
        CHECK(hr == S_OK && cb.refs == 2, "IImageList2::SetCallback hr=0x%08lx refs=%ld",
              (unsigned long)hr, (long)cb.refs);

        ImlGetCbArg ga = { iml2 };
        struct seh_node sn = { 0 };
        CHECK(seh_call(call_iml_getcb, &ga, &sn) == 1 && sn.code == TEST_EXC,
              "comctl32 IImageList2::GetCallback SEH caught");
        CHECK(cb.got_riid == &kIID_IUnknown_t,
              "R1 #1 IImageList2::GetCallback forwarded guest riid verbatim (%p vs %p)",
              (const void *)cb.got_riid, (const void *)&kIID_IUnknown_t);
        CHECK(cb.refs == 1, "H14K-COMCTL-IML-UW callback released cleanly after re-entrant clear+SEH (refs=%ld)",
              (long)cb.refs);

        ULONG rem = IImageList2_Release(iml2);
        CHECK(rem == 1, "H14K-COMCTL-IML-UW IImageList2 SelfPin released on SEH (rem=%lu)", (unsigned long)rem);
    }
    ImageList_Destroy(himl);
}

/* ============================================================================
 * 9. SIB-P6-17 (dnsapi.cpp), 10. SIB-P6-18 (kernel32_p3_ext.cpp),
 * 11. SIB-H14A-1 & SIB-P6-13 (msi_package.cpp)
 * ============================================================================ */
typedef struct TEST_DNS_REC {
    struct TEST_DNS_REC *pNext;
    LPWSTR pName;
    WORD wType;
    WORD wDataLength;
    DWORD Flags;
    DWORD dwTtl;
    DWORD dwReserved;
    union {
        struct { LPWSTR pNameHost; } PTR;
        BYTE raw[32];
    } Data;
} TEST_DNS_REC;

static int WINAPI msi_throw_ui(void *ctx, UINT msg, DWORD hrec)
{
    (void)ctx; (void)msg; (void)hrec;
    RaiseException(TEST_EXC, 0, 0, NULL);
    return 0;
}

typedef UINT (WINAPI *pMsiOpenPackageW)(LPCWSTR, DWORD *);
typedef struct { pMsiOpenPackageW open; DWORD hpkg; } MsiSehArg;
static void call_msi_open_empty(void *p) { MsiSehArg *a = (MsiSehArg *)p; a->open(L"", &a->hpkg); }

static void test_dns_console_msi(void)
{
    /* 9. dnsapi DnsRecordCopyEx */
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    if (dns) {
        typedef TEST_DNS_REC *(WINAPI *pDnsCopy)(TEST_DNS_REC *, int, int);
        typedef void (WINAPI *pDnsFree)(void *, int);
        pDnsCopy fnCopy = (pDnsCopy)GetProcAddress(dns, "DnsRecordCopyEx");
        pDnsFree fnFree = (pDnsFree)GetProcAddress(dns, "DnsRecordListFree");
        CHECK(fnCopy && fnFree, "resolve dnsapi DnsRecordCopyEx/DnsRecordListFree");
        if (fnCopy && fnFree) {
            TEST_DNS_REC src;
            memset(&src, 0, sizeof(src));
            src.pName = (LPWSTR)L"example.test";
            src.wType = 12 /* DNS_TYPE_PTR */;
            src.wDataLength = sizeof(void *);
            src.Data.PTR.pNameHost = (LPWSTR)L"target.test";
            TEST_DNS_REC *dst = fnCopy(&src, 1 /* DnsCharSetUnicode */, 1);
            CHECK(dst != NULL && dst->pName != NULL && wcscmp(dst->pName, L"example.test") == 0 &&
                  dst->Data.PTR.pNameHost != NULL && wcscmp(dst->Data.PTR.pNameHost, L"target.test") == 0,
                  "SIB-P6-17 DnsRecordCopyEx valid roundtrip");
            if (dst) fnFree(dst, 1 /* DnsFreeRecordList */);
        }
    }

    /* 10. kernel32 console alias / history length queries */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *pAddAliasW)(LPCWSTR, LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *pGetAliasesLenW)(LPCWSTR);
    typedef DWORD (WINAPI *pGetAliasesLenA)(LPCSTR);
    typedef DWORD (WINAPI *pGetAliasExesLenW)(void);
    typedef DWORD (WINAPI *pGetAliasExesLenA)(void);
    typedef DWORD (WINAPI *pGetHistLenW)(LPCWSTR);
    typedef DWORD (WINAPI *pGetHistLenA)(LPCSTR);
    pAddAliasW fnAdd = (pAddAliasW)GetProcAddress(k32, "AddConsoleAliasW");
    pGetAliasesLenW fnALW = (pGetAliasesLenW)GetProcAddress(k32, "GetConsoleAliasesLengthW");
    pGetAliasesLenA fnALA = (pGetAliasesLenA)GetProcAddress(k32, "GetConsoleAliasesLengthA");
    pGetAliasExesLenW fnELW = (pGetAliasExesLenW)GetProcAddress(k32, "GetConsoleAliasExesLengthW");
    pGetAliasExesLenA fnELA = (pGetAliasExesLenA)GetProcAddress(k32, "GetConsoleAliasExesLengthA");
    pGetHistLenW fnHLW = (pGetHistLenW)GetProcAddress(k32, "GetConsoleCommandHistoryLengthW");
    pGetHistLenA fnHLA = (pGetHistLenA)GetProcAddress(k32, "GetConsoleCommandHistoryLengthA");
    if (fnAdd && fnALW && fnALA && fnELW && fnELA && fnHLW && fnHLA) {
        CHECK(fnAdd(L"sibsrc", L"sibtgt", L"sibexe.exe"), "AddConsoleAliasW");
        /* "sibsrc=sibtgt\0" = 14 chars -> 28 bytes W, 14 bytes A */
        CHECK(fnALW(L"sibexe.exe") == 14 * sizeof(WCHAR), "SIB-P6-18 GetConsoleAliasesLengthW (%lu)",
              (unsigned long)fnALW(L"sibexe.exe"));
        CHECK(fnALA("sibexe.exe") == 14, "SIB-P6-18 GetConsoleAliasesLengthA (%lu)",
              (unsigned long)fnALA("sibexe.exe"));
        CHECK(fnELW() >= 11 * sizeof(WCHAR) && fnELA() >= 11, "SIB-P6-18 GetConsoleAliasExesLengthW/A");
        CHECK(fnHLW(L"sibexe.exe") == 0 && fnHLA("sibexe.exe") == 0, "SIB-P6-18 GetConsoleCommandHistoryLengthW/A");
        fnAdd(L"sibsrc", NULL, L"sibexe.exe");
    }

    /* 11. msi_package: MsiOpenPackageW(L"") non-throwing SummaryInfo + send_ui_raw SEH unwind */
    HMODULE msi = LoadLibraryA("msi.dll");
    if (msi) {
        typedef UINT (WINAPI *pMsiClose)(DWORD);
        typedef UINT (WINAPI *pMsiSetUIRec)(void *, DWORD, void *, void **);
        pMsiOpenPackageW fnOpen = (pMsiOpenPackageW)GetProcAddress(msi, "MsiOpenPackageW");
        pMsiClose fnClose = (pMsiClose)GetProcAddress(msi, "MsiCloseHandle");
        pMsiSetUIRec fnSetUI = (pMsiSetUIRec)GetProcAddress(msi, "MsiSetExternalUIRecord");
        CHECK(fnOpen && fnClose && fnSetUI, "resolve msi exports");
        if (fnOpen && fnClose && fnSetUI) {
            DWORD hpkg = 0;
            UINT r = fnOpen(L"", &hpkg);
            CHECK(r == ERROR_SUCCESS && hpkg != 0, "SIB-P6-13 MsiOpenPackageW(L\"\") non-throwing suminfo (r=%u)", r);
            if (hpkg) fnClose(hpkg);

            void *prev_ui = NULL;
            /* INSTALLLOGMODE_COMMONDATA = (1u << 11) = 0x0800 -> fires with non-null Record* hr! */
            fnSetUI((void *)msi_throw_ui, 0x00000800u, NULL, &prev_ui);
            MsiSehArg ma = { fnOpen, 0 };
            struct seh_node sn = { 0 };
            CHECK(seh_call(call_msi_open_empty, &ma, &sn) == 1 && sn.code == TEST_EXC,
                  "SIB-H14A-1 msi send_ui_raw SEH unwind caught");
            fnSetUI(prev_ui, 0, NULL, NULL);
        }
    }
}

/* ============================================================================
 * 12. SIB-P6-1/H14A-4/P6-14 (dshow_render.cpp) & SIB-P6-3 (msgbox.cpp)
 * ============================================================================ */
static const GUID kCLSID_VMR9 = { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2,0x76,0xc8,0x28,0x33,0x0e,0x92,0x6a } };
static HHOOK g_cbt_hook = NULL;
static LRESULT CALLBACK msgbox_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_ACTIVATE && wp) {
        PostMessageW((HWND)wp, WM_COMMAND, MAKEWPARAM(IDOK, BN_CLICKED), 0);
    }
    return CallNextHookEx(g_cbt_hook, code, wp, lp);
}

static void test_dshow_render_and_msgbox(void)
{
    /* dshow_render: VMR9 CoCreateInstance exercises DsrRefPtr<Notify9State>,
     * ensure_quartz_ui_thread (ui_starting_undo), and quartz_ui_thread_proc GuestScratch<MSG> */
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IUnknown *vmr9 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VMR9, NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown_t, (void **)&vmr9);
    CHECK(hr == S_OK && vmr9 != NULL, "SIB-P6-1/14 dshow_render VMR9 CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (vmr9) IUnknown_Release(vmr9);
    if (SUCCEEDED(hr_co)) CoUninitialize();

    /* msgbox: auto-dismissed MessageBoxW exercises layout() GuestScratch<MonInfo> + GetMonitorInfoW */
    g_cbt_hook = SetWindowsHookExW(WH_CBT, msgbox_cbt_proc, NULL, GetCurrentThreadId());
    CHECK(g_cbt_hook != NULL, "install WH_CBT hook for msgbox");
    if (g_cbt_hook) {
        SetLastError(0x11223344u);
        int r = MessageBoxW(NULL, L"sib_p6_3", L"sib", MB_OK);
        DWORD le = GetLastError();
        UnhookWindowsHookEx(g_cbt_hook);
        g_cbt_hook = NULL;
        CHECK(r == IDOK && le != ERROR_NOACCESS,
              "SIB-P6-3 msgbox MessageBoxW layout GuestScratch ok (r=%d le=%lu)", r, (unsigned long)le);
    }
}

int main(void)
{
    /* Shared non-executable PAGE_READWRITE page containing 'ret' (0xC3) */
    BYTE *nx_buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_buf != NULL, "alloc NX buffer");
    if (!nx_buf) return 1;
    nx_buf[0] = 0xC3;

    test_sib_p6_15_lsa_paging();
    test_sib_p6_5_and_2_ui_scratch();
    test_sib_p6_7_uxtheme_guard();
    test_sib_p6_21_lpk_hooks(nx_buf);
    test_sib_p6_26_crt_ip_nx(nx_buf);
    test_sib_p6_19_dbghelp_nx(nx_buf);
    test_comctl32_iml_callback_and_strip();
    test_dns_console_msi();
    test_dshow_render_and_msgbox();

    VirtualFree(nx_buf, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H14_SIB_P0_1440 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H14_SIB_P0_1440 OK (%d checks)\n", g_pass);
    return 0;
}

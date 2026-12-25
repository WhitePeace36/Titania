/* Regression test for Hunt-13 Wave 8D (Common Controls, Common Dialogs & Console/TTY):
 *   - H13O-5  [P1] listview.cpp: sparse LVS_OWNERDATA state storage (100M items without 400 MiB OOM/abort)
 *   - H13O-10 [P1] console_output.cpp: rect_io drops lock before writing guest SMALL_RECT *r
 *   - H13O-12 [P2] console_tty.cpp: EINTR-safe tcgetattr/tcsetattr/poll/ioctl preserving PTY termios
 *   - H13O-16 [P2] comctl32/comdlg/listview/treeview: tt_code_callable callback probes (reject NX data ptrs,
 *                  including sibling DoReaderMode, while accepting real builtin/guest functions)
 *   - H13O-18 [P3] comdlg.cpp/treeview.cpp: nothrow allocations in FileOpenDialog/FileSaveDialog & TV insert */
#define _WIN32_WINNT 0x0602
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <ole2.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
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
    InterlockedIncrement(&n->asked);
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
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

typedef struct {
    DWORD cb;
    DWORD PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivateUsage;
} PMC_EX_;

static SIZE_T get_private_bytes(void)
{
    typedef BOOL (WINAPI *pfn_gpmi)(HANDLE, void *, DWORD);
    pfn_gpmi fn = (pfn_gpmi)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32GetProcessMemoryInfo");
    if (!fn) {
        HMODULE ps = LoadLibraryA("psapi.dll");
        if (ps) fn = (pfn_gpmi)(void *)GetProcAddress(ps, "GetProcessMemoryInfo");
    }
    if (!fn) return 0;
    PMC_EX_ pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (!fn(GetCurrentProcess(), &pmc, sizeof(pmc))) return 0;
    return pmc.PrivateUsage ? pmc.PrivateUsage : pmc.WorkingSetSize;
}

static HANDLE push_cc6_actctx(char *path_out, ULONG_PTR *cookie_out)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.H13W8D.CC6\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\n";
    char td[MAX_PATH];
    if (!GetTempPathA(MAX_PATH, td)) return INVALID_HANDLE_VALUE;
    snprintf(path_out, MAX_PATH, "%sh13_w8d_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    HANDLE f = CreateFileA(path_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    DWORD wr = 0;
    WriteFile(f, xml, (DWORD)(sizeof(xml) - 1), &wr, NULL);
    CloseHandle(f);
    ACTCTXA ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = path_out;
    HANDLE h = CreateActCtxA(&ac);
    if (h == INVALID_HANDLE_VALUE) { DeleteFileA(path_out); return INVALID_HANDLE_VALUE; }
    if (!ActivateActCtx(h, cookie_out)) { ReleaseActCtx(h); DeleteFileA(path_out); return INVALID_HANDLE_VALUE; }
    return h;
}

/* ==================================================================
 * H13O-5: Sparse LVS_OWNERDATA state storage (100M items)
 * ================================================================== */
static WNDPROC g_orig_parent_proc;
static HWND g_shrink_lv;
static int g_shrink_fired;
static LRESULT CALLBACK shrink_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && g_shrink_lv) {
        const NMLISTVIEW *nm = (const NMLISTVIEW *)lp;
        if (nm && nm->hdr.hwndFrom == g_shrink_lv && nm->hdr.code == LVN_ITEMCHANGED &&
            nm->iItem == 0 && (nm->uOldState & LVIS_FOCUSED) && !(nm->uNewState & LVIS_FOCUSED)) {
            g_shrink_fired++;
            SendMessageW(g_shrink_lv, LVM_SETITEMCOUNT, 5, 0);
        }
    }
    return CallWindowProcW(g_orig_parent_proc, h, m, wp, lp);
}

static void test_h13o5_ownerdata_sparse(HWND parent)
{
    const int N = 100000000;
    SIZE_T mem_before = get_private_bytes();
    DWORD t0 = GetTickCount();

    /* 4 virtual listviews x 100M items = 1.6 GiB if dense (aborts i386, spikes x64 by >350 MiB). */
    HWND lvs[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        lvs[i] = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT | LVS_OWNERDATA,
                                 0, 0, 200, 120, parent, (HMENU)(INT_PTR)(100 + i), NULL, NULL);
        CHECK(lvs[i] != NULL, "create ownerdata lv %d", i);
        if (!lvs[i]) return;
        CHECK(SendMessageW(lvs[i], LVM_SETITEMCOUNT, (WPARAM)N, 0) != 0, "LVM_SETITEMCOUNT(100M) #%d", i);
        CHECK(SendMessageW(lvs[i], LVM_GETITEMCOUNT, 0, 0) == N, "LVM_GETITEMCOUNT == 100M #%d", i);
    }

    SIZE_T mem_after = get_private_bytes();
    DWORD dt = GetTickCount() - t0;
    CHECK(dt < 3000, "4x100M LVM_SETITEMCOUNT took %lums (must be O(1))", (unsigned long)dt);
    if (mem_before && mem_after > mem_before) {
        SIZE_T delta_mb = (mem_after - mem_before) / (1024u * 1024u);
        CHECK(delta_mb < 64, "4x100M ownerdata RSS/private delta %lu MiB (must be <64 MiB)", (unsigned long)delta_mb);
    }

    HWND lv = lvs[0];
    /* INT_MAX still rejected (wave_974 parity) */
    CHECK(SendMessageW(lv, LVM_SETITEMCOUNT, (WPARAM)0x7FFFFFFF, 0) == 0, "LVM_SETITEMCOUNT(INT_MAX) -> FALSE");

    /* Set & query state at index 0 and 99,999,999 */
    LVITEMW li;
    memset(&li, 0, sizeof(li));
    li.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
    li.state = LVIS_SELECTED | LVIS_FOCUSED;
    CHECK(SendMessageW(lv, LVM_SETITEMSTATE, 0, (LPARAM)&li) != 0, "select+focus item 0");
    li.stateMask = LVIS_SELECTED;
    li.state = LVIS_SELECTED;
    CHECK(SendMessageW(lv, LVM_SETITEMSTATE, (WPARAM)(N - 1), (LPARAM)&li) != 0, "select item 99999999");

    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, 0, LVIS_SELECTED | LVIS_FOCUSED) == (LVIS_SELECTED | LVIS_FOCUSED), "item 0 state");
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, (WPARAM)(N - 1), LVIS_SELECTED | LVIS_FOCUSED) == LVIS_SELECTED, "item 99999999 state");
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, 12345678, LVIS_SELECTED | LVIS_FOCUSED) == 0, "untouched item state == 0");
    CHECK(SendMessageW(lv, LVM_GETSELECTEDCOUNT, 0, 0) == 2, "selected count == 2");
    CHECK(SendMessageW(lv, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED) == 0, "next selected from -1 -> 0");
    CHECK(SendMessageW(lv, LVM_GETNEXTITEM, 0, LVNI_SELECTED) == N - 1, "next selected from 0 -> 99999999");
    CHECK(SendMessageW(lv, LVM_GETNEXTITEM, (WPARAM)(N - 1), LVNI_SELECTED) == -1, "next selected from last -> -1");

    /* Bulk select-all & deselect-all on 100M items must stay O(1) */
    li.stateMask = LVIS_SELECTED;
    li.state = LVIS_SELECTED;
    CHECK(SendMessageW(lv, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&li) != 0, "select all 100M");
    CHECK(SendMessageW(lv, LVM_GETSELECTEDCOUNT, 0, 0) == N, "selected count == 100M after select-all");
    li.state = 0;
    CHECK(SendMessageW(lv, LVM_SETITEMSTATE, 5, (LPARAM)&li) != 0, "deselect item 5");
    CHECK(SendMessageW(lv, LVM_GETSELECTEDCOUNT, 0, 0) == N - 1, "selected count == 99999999");
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, 5, LVIS_SELECTED) == 0, "item 5 unselected");
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, 6, LVIS_SELECTED) == LVIS_SELECTED, "item 6 still selected");
    CHECK(SendMessageW(lv, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&li) != 0, "deselect all 100M");
    CHECK(SendMessageW(lv, LVM_GETSELECTEDCOUNT, 0, 0) == 0, "selected count == 0 after deselect-all");

    /* Checkboxes on 100M items + shrink prune + regrow */
    SendMessageW(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_CHECKBOXES, LVS_EX_CHECKBOXES);
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, 0, LVIS_STATEIMAGEMASK) == 0x1000u, "checkbox default 0x1000 at 0");
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, (WPARAM)(N - 1), LVIS_STATEIMAGEMASK) == 0x1000u, "checkbox default 0x1000 at 99999999");
    li.stateMask = LVIS_STATEIMAGEMASK;
    li.state = 0x2000u;
    CHECK(SendMessageW(lv, LVM_SETITEMSTATE, (WPARAM)(N - 1), (LPARAM)&li) != 0, "check item 99999999");
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, (WPARAM)(N - 1), LVIS_STATEIMAGEMASK) == 0x2000u, "item 99999999 checked");
    CHECK(SendMessageW(lv, LVM_SETITEMCOUNT, 10, 0) != 0, "shrink to 10");
    CHECK(SendMessageW(lv, LVM_SETITEMCOUNT, (WPARAM)N, 0) != 0, "regrow to 100M");
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, (WPARAM)(N - 1), LVIS_STATEIMAGEMASK) == 0x1000u, "pruned item reset to 0x1000");

    /* Insert / delete shift sparse states accurately */
    HWND lv2 = lvs[1];
    CHECK(SendMessageW(lv2, LVM_SETITEMCOUNT, 10, 0) != 0, "lv2 count 10");
    li.stateMask = LVIS_SELECTED;
    li.state = LVIS_SELECTED;
    SendMessageW(lv2, LVM_SETITEMSTATE, 5, (LPARAM)&li);
    LVITEMW ins;
    memset(&ins, 0, sizeof(ins));
    ins.iItem = 2;
    CHECK(SendMessageW(lv2, LVM_INSERTITEMW, 0, (LPARAM)&ins) == 2, "ownerdata insert at 2");
    CHECK(SendMessageW(lv2, LVM_GETITEMSTATE, 5, LVIS_SELECTED) == 0, "old index 5 unselected after insert");
    CHECK(SendMessageW(lv2, LVM_GETITEMSTATE, 6, LVIS_SELECTED) == LVIS_SELECTED, "shifted index 6 selected");
    CHECK(SendMessageW(lv2, LVM_DELETEITEM, 2, 0) != 0, "ownerdata delete at 2");
    CHECK(SendMessageW(lv2, LVM_GETITEMSTATE, 5, LVIS_SELECTED) == LVIS_SELECTED, "index 5 selected again after delete");
    CHECK(SendMessageW(lv2, LVM_GETITEMSTATE, 6, LVIS_SELECTED) == 0, "index 6 unselected after delete");

    /* Grow after bulk select-all on large (>65536) list keeps old selected and new unselected (R1 #1) */
    HWND lv3 = lvs[2];
    CHECK(SendMessageW(lv3, LVM_SETITEMCOUNT, 100000, 0) != 0, "lv3 count 100k");
    li.stateMask = LVIS_SELECTED;
    li.state = LVIS_SELECTED;
    SendMessageW(lv3, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&li);
    CHECK(SendMessageW(lv3, LVM_SETITEMCOUNT, 200000, 0) != 0, "lv3 grow 100k->200k");
    CHECK(SendMessageW(lv3, LVM_GETSELECTEDCOUNT, 0, 0) == 100000, "lv3 only original 100k selected after grow");
    CHECK(SendMessageW(lv3, LVM_GETITEMSTATE, 99999, LVIS_SELECTED) == LVIS_SELECTED, "lv3 item 99999 selected");
    CHECK(SendMessageW(lv3, LVM_GETITEMSTATE, 100000, LVIS_SELECTED) == 0, "lv3 new item 100000 unselected");
    CHECK(SendMessageW(lv3, LVM_GETITEMSTATE, 199999, LVIS_SELECTED) == 0, "lv3 new item 199999 unselected");

    /* VK_SPACE checkbox toggle after select-all + deselecting one row leaves unselected row untouched (R1 #2) */
    HWND lv4 = lvs[3];
    CHECK(SendMessageW(lv4, LVM_SETITEMCOUNT, 10, 0) != 0, "lv4 count 10");
    SendMessageW(lv4, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_CHECKBOXES, LVS_EX_CHECKBOXES);
    li.stateMask = LVIS_SELECTED; li.state = LVIS_SELECTED;
    SendMessageW(lv4, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&li);
    li.state = 0;
    SendMessageW(lv4, LVM_SETITEMSTATE, 5, (LPARAM)&li);
    li.stateMask = LVIS_FOCUSED; li.state = LVIS_FOCUSED;
    SendMessageW(lv4, LVM_SETITEMSTATE, 0, (LPARAM)&li);
    SendMessageW(lv4, WM_KEYDOWN, VK_SPACE, 0);
    CHECK(SendMessageW(lv4, LVM_GETITEMSTATE, 0, LVIS_STATEIMAGEMASK) == 0x2000u, "VK_SPACE checked selected row 0");
    CHECK(SendMessageW(lv4, LVM_GETITEMSTATE, 4, LVIS_STATEIMAGEMASK) == 0x2000u, "VK_SPACE checked selected row 4");
    CHECK(SendMessageW(lv4, LVM_GETITEMSTATE, 5, LVIS_STATEIMAGEMASK) == 0x1000u, "VK_SPACE left deselected row 5 unchecked");

    /* Large non-full range selection (Shift+End from item 1 on 100M items) stays O(1) without OOM (R1 #3) */
    CHECK(SendMessageW(lv, LVM_SETITEMCOUNT, (WPARAM)N, 0) != 0, "lv 100M for range select");
    li.stateMask = LVIS_SELECTED; li.state = 0;
    SendMessageW(lv, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&li);
    li.stateMask = LVIS_FOCUSED | LVIS_SELECTED; li.state = LVIS_FOCUSED | LVIS_SELECTED;
    SendMessageW(lv, LVM_SETITEMSTATE, 1, (LPARAM)&li);
    SendMessageW(lv, LVM_SETSELECTIONMARK, 0, 1);
    {
        BYTE ks[256];
        GetKeyboardState(ks);
        BYTE saved_shift = ks[VK_SHIFT];
        ks[VK_SHIFT] = 0x80;
        SetKeyboardState(ks);
        SendMessageW(lv, WM_KEYDOWN, VK_END, 0);
        ks[VK_SHIFT] = saved_shift;
        SetKeyboardState(ks);
    }
    CHECK(SendMessageW(lv, LVM_GETSELECTEDCOUNT, 0, 0) == N - 1, "Shift+End 1..99999999 selected count == 99999999");
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, 0, LVIS_SELECTED) == 0, "Shift+End left item 0 unselected");
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, 1, LVIS_SELECTED) == LVIS_SELECTED, "Shift+End selected item 1");
    CHECK(SendMessageW(lv, LVM_GETITEMSTATE, (WPARAM)(N - 1), LVIS_SELECTED) == LVIS_SELECTED, "Shift+End selected item 99999999");

    /* Reentrant LVS_SINGLESEL focus-change handler shrinking od_count below i (R1 #4) */
    HWND lvs_ss = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT | LVS_OWNERDATA,
                                  0, 0, 200, 120, parent, (HMENU)109, NULL, NULL);
    if (lvs_ss) {
        SendMessageW(lvs_ss, LVM_SETITEMCOUNT, 200, 0);
        li.stateMask = LVIS_SELECTED; li.state = LVIS_SELECTED;
        SendMessageW(lvs_ss, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&li);
        li.stateMask = LVIS_FOCUSED; li.state = LVIS_FOCUSED;
        SendMessageW(lvs_ss, LVM_SETITEMSTATE, 0, (LPARAM)&li);
        /* Switch to LVS_SINGLESEL while 200 items are selected, then focus+select item 150 while handler shrinks count to 5 */
        SetWindowLongW(lvs_ss, GWL_STYLE, GetWindowLongW(lvs_ss, GWL_STYLE) | LVS_SINGLESEL);
        g_shrink_lv = lvs_ss;
        g_shrink_fired = 0;
        g_orig_parent_proc = (WNDPROC)SetWindowLongPtrW(parent, GWLP_WNDPROC, (LONG_PTR)shrink_parent_proc);
        li.stateMask = LVIS_FOCUSED | LVIS_SELECTED; li.state = LVIS_FOCUSED | LVIS_SELECTED;
        SendMessageW(lvs_ss, LVM_SETITEMSTATE, 150, (LPARAM)&li);
        SetWindowLongPtrW(parent, GWLP_WNDPROC, (LONG_PTR)g_orig_parent_proc);
        g_shrink_lv = NULL;
        CHECK(g_shrink_fired == 1, "reentrant LVS_SINGLESEL shrink fired (%d)", g_shrink_fired);
        CHECK(SendMessageW(lvs_ss, LVM_GETITEMCOUNT, 0, 0) == 5, "reentrant shrink count == 5");
        CHECK(SendMessageW(lvs_ss, LVM_GETITEMSTATE, 150, LVIS_SELECTED) == 0, "out-of-range item 150 state == 0");
        DestroyWindow(lvs_ss);
    }

    for (int i = 0; i < 4; i++) DestroyWindow(lvs[i]);
}

/* ==================================================================
 * H13O-10: console_output.cpp rect_io lock-held guest write race
 * ================================================================== */
struct rect_race_ctx {
    SMALL_RECT *r;
    HANDLE hOut;
    volatile LONG stop;
    int write;
};

static DWORD WINAPI rect_protect_thread(void *arg)
{
    struct rect_race_ctx *c = (struct rect_race_ctx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->r, 4096, PAGE_READONLY, &old);
        VirtualProtect(c->r, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static DWORD WINAPI rect_lock_thread(void *arg)
{
    struct rect_race_ctx *c = (struct rect_race_ctx *)arg;
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        GetConsoleScreenBufferInfo(c->hOut, &csbi);
    }
    return 0;
}

static void rect_io_once(void *arg)
{
    struct rect_race_ctx *c = (struct rect_race_ctx *)arg;
    CHAR_INFO ci[4];
    memset(ci, 0, sizeof(ci));
    COORD sz = { 2, 2 }, at = { 0, 0 };
    if (c->write)
        WriteConsoleOutputW(INVALID_HANDLE_VALUE, ci, sz, at, c->r);
    else
        ReadConsoleOutputW(INVALID_HANDLE_VALUE, ci, sz, at, c->r);
}

static void test_h13o10_console_rect_io(void)
{
    SMALL_RECT *r = (SMALL_RECT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(r != NULL, "VirtualAlloc SMALL_RECT page");
    if (!r) return;

    /* Baseline: invalid handle with writable r clips r and returns FALSE / ERROR_INVALID_HANDLE */
    r->Left = 0; r->Top = 0; r->Right = 10; r->Bottom = 10;
    CHAR_INFO ci[4];
    memset(ci, 0, sizeof(ci));
    COORD sz = { 2, 2 }, at = { 0, 0 };
    SetLastError(0);
    BOOL ok = ReadConsoleOutputW(INVALID_HANDLE_VALUE, ci, sz, at, r);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "ReadConsoleOutputW(INVALID_HANDLE_VALUE) -> FALSE/6 (gle=%lu)", (unsigned long)GetLastError());
    CHECK(r->Right == 1 && r->Bottom == 1, "clipped r written back (%d,%d)", r->Right, r->Bottom);

    /* Static read-only r raises clean SEH AV (not host abort) */
    DWORD old = 0;
    VirtualProtect(r, 4096, PAGE_READONLY, &old);
    struct rect_race_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.r = r;
    ctx.hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    struct seh_node sn = { 0, 0 };
    CHECK(seh_call(rect_io_once, &ctx, &sn) == 1 && sn.code == EXCEPTION_ACCESS_VIOLATION,
          "ReadConsoleOutputW(RO r) -> SEH AV (code=0x%08lx)", (unsigned long)sn.code);
    VirtualProtect(r, 4096, PAGE_READWRITE, &old);

    /* Race VirtualProtect(PAGE_READONLY <-> PAGE_READWRITE) + lock contention against rect_io (!b path).
     * Unfixed: faulting on *r = want while holding console_output::lock triggers tt_host_fault_fatal. */
    HANDLE tp = CreateThread(NULL, 0, rect_protect_thread, &ctx, 0, NULL);
    HANDLE tl = CreateThread(NULL, 0, rect_lock_thread, &ctx, 0, NULL);
    DWORD t0 = GetTickCount();
    int avs = 0, iters = 0;
    while (GetTickCount() - t0 < 350 && iters < 30000) {
        ctx.write = (iters & 1);
        struct seh_node n = { 0, 0 };
        if (seh_call(rect_io_once, &ctx, &n)) {
            if (n.code != EXCEPTION_ACCESS_VIOLATION) {
                CHECK(0, "unexpected exception 0x%08lx during rect_io race", (unsigned long)n.code);
                break;
            }
            avs++;
        }
        iters++;
    }
    InterlockedExchange(&ctx.stop, 1);
    if (tp) { WaitForSingleObject(tp, 3000); CloseHandle(tp); }
    if (tl) { WaitForSingleObject(tl, 3000); CloseHandle(tl); }
    VirtualProtect(r, 4096, PAGE_READWRITE, &old);
    VirtualFree(r, 0, MEM_RELEASE);
    CHECK(iters > 100 && avs > 0, "rect_io race exercised (%d iters, %d clean SEH AVs)", iters, avs);
}

/* ==================================================================
 * H13O-16: NX data pointers rejected via tt_code_callable (10 sites)
 * ================================================================== */
static HHOOK g_cbt_hook;
static volatile int g_cbt_closed;
static LRESULT CALLBACK td_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_ACTIVATE && !g_cbt_closed) {
        g_cbt_closed = 1;
        PostMessageW((HWND)wp, WM_USER + 102 /* TDM_CLICK_BUTTON */, IDOK, 0);
    }
    return CallNextHookEx(g_cbt_hook, code, wp, lp);
}

typedef struct {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCWSTR lpszSubKey;
    void *lpfnCompare;
} MRUINFOW_;

typedef struct {
    UINT cbSize;
    HWND hwnd;
    DWORD fFlags;
    const RECT *prc;
    void *pfnScroll;
    void *pfnTranslateDispatch;
    LPARAM lParam;
} READERMODEINFO_;

struct drm_ctx {
    void (WINAPI *fn)(const READERMODEINFO_ *);
    READERMODEINFO_ ri;
};
static void call_drm(void *arg)
{
    struct drm_ctx *c = (struct drm_ctx *)arg;
    c->fn(&c->ri);
}

static void test_h13o16_nx_callbacks(HWND parent, HMODULE cc6)
{
    /* Readable, writable, NON-EXECUTABLE buffer containing 0xC3 (ret).
     * tt_mem_readable(nx, 1) returns TRUE; calling it triggers NX SIGSEGV/AV! */
    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc NX data page");
    if (!nx) return;
    memset(nx, 0xC3, 64);

    /* 1 & 2. ListView: LVM_SORTITEMS, LVM_SORTITEMSEX, LVM_INSERTGROUPSORTED, LVM_SORTGROUPS */
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT,
                              0, 0, 200, 120, parent, (HMENU)201, NULL, NULL);
    CHECK(lv != NULL, "create lv for H13O-16");
    if (lv) {
        LVITEMW li;
        memset(&li, 0, sizeof(li));
        li.mask = LVIF_TEXT | LVIF_PARAM;
        li.pszText = (LPWSTR)L"b"; li.lParam = 2; SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&li);
        li.iItem = 1; li.pszText = (LPWSTR)L"a"; li.lParam = 1; SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&li);

        CHECK(SendMessageW(lv, LVM_SORTITEMS, 0, (LPARAM)nx) == FALSE, "LVM_SORTITEMS(NX) -> FALSE");
        CHECK(SendMessageW(lv, LVM_SORTITEMSEX, 0, (LPARAM)nx) == FALSE, "LVM_SORTITEMSEX(NX) -> FALSE");

        LVGROUP g1;
        memset(&g1, 0, sizeof(g1));
        g1.cbSize = sizeof(g1); g1.mask = LVGF_HEADER | LVGF_GROUPID;
        g1.pszHeader = (LPWSTR)L"G1"; g1.iGroupId = 1;
        CHECK(SendMessageW(lv, LVM_INSERTGROUP, (WPARAM)-1, (LPARAM)&g1) >= 0, "insert group 1");
        LVGROUP g2 = g1; g2.pszHeader = (LPWSTR)L"G2"; g2.iGroupId = 2;
        CHECK(SendMessageW(lv, LVM_INSERTGROUP, (WPARAM)-1, (LPARAM)&g2) >= 0, "insert group 2");

        LVINSERTGROUPSORTED igs;
        memset(&igs, 0, sizeof(igs));
        igs.pfnGroupCompare = (PFNLVGROUPCOMPARE)(void *)nx;
        igs.lvGroup = g1;
        igs.lvGroup.iGroupId = 3;
        igs.lvGroup.pszHeader = (LPWSTR)L"G3";
        CHECK(SendMessageW(lv, LVM_INSERTGROUPSORTED, (WPARAM)&igs, 0) == -1, "LVM_INSERTGROUPSORTED(NX) -> -1");
        CHECK(SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)nx, 0) == FALSE, "LVM_SORTGROUPS(NX) -> FALSE");
        DestroyWindow(lv);
    }

    /* 3. TreeView: TVM_SORTCHILDRENCB */
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD,
                              0, 0, 200, 120, parent, (HMENU)202, NULL, NULL);
    CHECK(tv != NULL, "create tv for H13O-16");
    if (tv) {
        TVINSERTSTRUCTW is;
        memset(&is, 0, sizeof(is));
        is.hParent = TVI_ROOT; is.hInsertAfter = TVI_LAST;
        is.item.mask = TVIF_TEXT | TVIF_PARAM;
        is.item.pszText = (LPWSTR)L"beta"; is.item.lParam = 2;
        CHECK(SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&is) != 0, "tv insert 1 (H13O-18)");
        is.item.pszText = (LPWSTR)L"alpha"; is.item.lParam = 1;
        CHECK(SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&is) != 0, "tv insert 2");

        TVSORTCB scb;
        memset(&scb, 0, sizeof(scb));
        scb.hParent = TVI_ROOT;
        scb.lpfnCompare = (PFNTVCOMPARE)(void *)nx;
        CHECK(SendMessageW(tv, TVM_SORTCHILDRENCB, 0, (LPARAM)&scb) == FALSE, "TVM_SORTCHILDRENCB(NX) -> FALSE");
        DestroyWindow(tv);
    }

    /* 4. comctl32: MRU string & binary comparators (NX rejected; real kernel32 builtin lstrcmpiW accepted!) */
    if (cc6) {
        typedef HANDLE (WINAPI *pfn_CreateMRUListW)(const MRUINFOW_ *);
        typedef int (WINAPI *pfn_FreeMRUList)(HANDLE);
        typedef int (WINAPI *pfn_AddMRUStringW)(HANDLE, LPCWSTR);
        typedef int (WINAPI *pfn_FindMRUStringW)(HANDLE, LPCWSTR, int *);
        typedef int (WINAPI *pfn_AddMRUData)(HANDLE, const void *, UINT);
        typedef int (WINAPI *pfn_FindMRUData)(HANDLE, const void *, UINT, int *);
        pfn_CreateMRUListW pCreateW = (pfn_CreateMRUListW)(void *)GetProcAddress(cc6, (LPCSTR)400);
        pfn_FreeMRUList pFree = (pfn_FreeMRUList)(void *)GetProcAddress(cc6, (LPCSTR)152);
        pfn_AddMRUStringW pAddW = (pfn_AddMRUStringW)(void *)GetProcAddress(cc6, (LPCSTR)401);
        pfn_FindMRUStringW pFindW = (pfn_FindMRUStringW)(void *)GetProcAddress(cc6, (LPCSTR)402);
        pfn_AddMRUData pAddD = (pfn_AddMRUData)(void *)GetProcAddress(cc6, (LPCSTR)167);
        pfn_FindMRUData pFindD = (pfn_FindMRUData)(void *)GetProcAddress(cc6, (LPCSTR)169);
        if (pCreateW && pFree && pAddW && pFindW && pAddD && pFindD) {
            HKEY hk = NULL;
            WCHAR sub[64];
            swprintf(sub, 64, L"Software\\TitaniaTestH13W8D_%lu", (unsigned long)GetCurrentProcessId());
            RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);

            MRUINFOW_ mi = { sizeof(mi), 4, 0, hk, L"s_nx", nx };
            HANDLE hm = pCreateW(&mi);
            CHECK(hm != NULL, "CreateMRUListW(NX string)");
            if (hm) {
                CHECK(pAddW(hm, L"one") == 0, "AddMRUStringW first");
                CHECK(pFindW(hm, L"one", NULL) == -1, "FindMRUStringW(NX) -> -1 without NX fault");
                CHECK(pAddW(hm, L"two") >= 0, "AddMRUStringW(NX) second without NX fault");
                pFree(hm);
            }

            MRUINFOW_ mib = { sizeof(mib), 4, 1 /* MRUF_BINARY_LIST */, hk, L"b_nx", nx };
            HANDLE hmb = pCreateW(&mib);
            CHECK(hmb != NULL, "CreateMRUListW(NX binary)");
            if (hmb) {
                static const BYTE d1[4] = { 1, 2, 3, 4 }, d2[4] = { 5, 6, 7, 8 };
                CHECK(pAddD(hmb, d1, sizeof(d1)) == 0, "AddMRUData first");
                CHECK(pFindD(hmb, d1, sizeof(d1), NULL) == -1, "FindMRUData(NX) -> -1 without NX fault");
                CHECK(pAddD(hmb, d2, sizeof(d2)) >= 0, "AddMRUData(NX) second without NX fault");
                pFree(hmb);
            }

            /* Verify Titania builtin export (lstrcmpiW) still works as MRU callback on both x64 & i386 */
            void *pLstrcmpiW = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "lstrcmpiW");
            MRUINFOW_ mig = { sizeof(mig), 4, 0, hk, L"s_builtin", pLstrcmpiW };
            HANDLE hmg = pCreateW(&mig);
            CHECK(hmg != NULL, "CreateMRUListW(lstrcmpiW builtin)");
            if (hmg) {
                CHECK(pAddW(hmg, L"Hello") == 0, "AddMRUStringW(builtin)");
                CHECK(pFindW(hmg, L"HELLO", NULL) == 0, "FindMRUStringW(lstrcmpiW builtin) matches case-insensitively");
                pFree(hmg);
            }

            if (hk) RegCloseKey(hk);
            RegDeleteTreeW(HKEY_CURRENT_USER, sub);
        }

        /* 5. comctl32: TaskDialogIndirect with NX pfCallback */
        typedef HRESULT (WINAPI *pfn_TDI)(const TASKDIALOGCONFIG *, int *, int *, BOOL *);
        pfn_TDI pTdi = (pfn_TDI)(void *)GetProcAddress(cc6, (LPCSTR)345);
        CHECK(pTdi != NULL, "TaskDialogIndirect resolved");
        if (pTdi) {
            TASKDIALOGCONFIG cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.cbSize = sizeof(cfg);
            cfg.dwCommonButtons = TDCBF_OK_BUTTON;
            cfg.pszWindowTitle = L"H13O16";
            cfg.pszContent = L"nx";
            cfg.pfCallback = (PFTASKDIALOGCALLBACK)(void *)nx;
            g_cbt_closed = 0;
            g_cbt_hook = SetWindowsHookExW(WH_CBT, td_cbt_proc, NULL, GetCurrentThreadId());
            int btn = 0;
            HRESULT hr = pTdi(&cfg, &btn, NULL, NULL);
            if (g_cbt_hook) { UnhookWindowsHookEx(g_cbt_hook); g_cbt_hook = NULL; }
            CHECK(hr == S_OK && btn == IDOK, "TaskDialogIndirect(NX cb) hr=0x%08lx btn=%d", (unsigned long)hr, btn);
        }

        /* 6. comctl32 sibling: DoReaderMode (#383) with NX pfnScroll must raise AV (not succeed silently) */
        void (WINAPI *pDrm)(const READERMODEINFO_ *) = (void (WINAPI *)(const READERMODEINFO_ *))(void *)GetProcAddress(cc6, MAKEINTRESOURCEA(383));
        CHECK(pDrm != NULL, "DoReaderMode (#383) resolved");
        if (pDrm) {
            RECT rc = { 0, 0, 64, 64 };
            struct drm_ctx dc;
            memset(&dc, 0, sizeof(dc));
            dc.fn = pDrm;
            dc.ri.cbSize = sizeof(dc.ri);
            dc.ri.hwnd = parent;
            dc.ri.prc = &rc;
            dc.ri.pfnScroll = nx;
            struct seh_node sn = { 0, 0 };
            CHECK(seh_call(call_drm, &dc, &sn) == 1 && sn.code == EXCEPTION_ACCESS_VIOLATION,
                  "DoReaderMode(NX pfnScroll) -> SEH AV (caught=%ld code=0x%08lx)", (long)sn.asked, (unsigned long)sn.code);
        }
    }

    /* 7. comdlg.cpp: SHBrowseForFolderW headless with NX lpfn */
    BROWSEINFOW bi;
    memset(&bi, 0, sizeof(bi));
    bi.hwndOwner = parent;
    bi.lpszTitle = L"H13O16";
    bi.lpfn = (BFFCALLBACK)(void *)nx;
    CHECK(SHBrowseForFolderW(&bi) == NULL, "SHBrowseForFolderW(NX lpfn) -> NULL without NX fault");

    VirtualFree(nx, 0, MEM_RELEASE);
}

/* ==================================================================
 * H13O-18: comdlg.cpp FileOpenDialog / FileSaveDialog nothrow creation
 * ================================================================== */
static void test_h13o18_file_dialogs(void)
{
    static const GUID clsid_open = { 0xDC1C5A9C, 0xE88A, 0x4DDE, { 0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7 } };
    static const GUID clsid_save = { 0xC0B4E2F3, 0xBA21, 0x4773, { 0x8D, 0xBA, 0x33, 0x5E, 0xC9, 0x46, 0xEB, 0x8B } };
    static const GUID iid_unk    = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IUnknown *u1 = NULL, *u2 = NULL;
    HRESULT hr1 = CoCreateInstance(&clsid_open, NULL, CLSCTX_INPROC_SERVER, &iid_unk, (void **)&u1);
    HRESULT hr2 = CoCreateInstance(&clsid_save, NULL, CLSCTX_INPROC_SERVER, &iid_unk, (void **)&u2);
    CHECK(SUCCEEDED(hr1) && u1 != NULL, "CoCreateInstance(FileOpenDialog) hr=0x%08lx", (unsigned long)hr1);
    CHECK(SUCCEEDED(hr2) && u2 != NULL, "CoCreateInstance(FileSaveDialog) hr=0x%08lx", (unsigned long)hr2);
    if (u1) IUnknown_Release(u1);
    if (u2) IUnknown_Release(u2);
    CoUninitialize();
}

/* ==================================================================
 * H13O-12: console_tty.cpp PTY mode loops under signals
 * ================================================================== */
static int run_tty_mode(void)
{
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD orig_mode = 0;
    if (!GetConsoleMode(hIn, &orig_mode)) {
        fprintf(stderr, "FAIL: GetConsoleMode failed (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }
    DWORD wr = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "TTY_READY\n", 10, &wr, NULL);

    /* Loop GetNumberOfConsoleInputEvents (exercises tt_tty_look poll+tcgetattr+tcsetattr)
     * and SetConsoleMode (exercises tt_tty_mode_changed apply+set_mode tcsetattr) while
     * the parent harness delivers rapid SIGWINCH signals. */
    DWORD t0 = GetTickCount();
    int loops = 0;
    while (GetTickCount() - t0 < 250 || loops < 40) {
        DWORD n = 0;
        GetNumberOfConsoleInputEvents(hIn, &n);
        SetConsoleMode(hIn, orig_mode & ~(DWORD)(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT));
        GetNumberOfConsoleInputEvents(hIn, &n);
        SetConsoleMode(hIn, orig_mode | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
        Sleep(2);
        loops++;
    }
    SetConsoleMode(hIn, orig_mode);
    printf("TEST_H13_W8D_TTY_CHILD OK\n");
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "tty") == 0)
        return run_tty_mode();

    const char *only = argc > 1 ? argv[1] : NULL;
    char mf_path[MAX_PATH] = { 0 };
    ULONG_PTR cookie = 0;
    HANDLE act = push_cc6_actctx(mf_path, &cookie);
    HMODULE cc6 = LoadLibraryA("comctl32.dll");
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    HWND parent = CreateWindowExW(0, L"STATIC", L"h13w8d", WS_OVERLAPPEDWINDOW,
                                  0, 0, 300, 200, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "create parent window");

    if (parent) {
        if (!only || strcmp(only, "h13o5") == 0)  test_h13o5_ownerdata_sparse(parent);
        if (!only || strcmp(only, "h13o10") == 0) test_h13o10_console_rect_io();
        if (!only || strcmp(only, "h13o16") == 0) test_h13o16_nx_callbacks(parent, cc6);
        if (!only || strcmp(only, "h13o18") == 0) test_h13o18_file_dialogs();
        DestroyWindow(parent);
    }

    if (act != INVALID_HANDLE_VALUE) {
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(act);
        DeleteFileA(mf_path);
    }
    if (g_fails) {
        fprintf(stderr, "TEST_H13_W8D_CTL_CON_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W8D_CTL_CON_1440 OK\n");
    return 0;
}

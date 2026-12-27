/*
 * Regression tests for W2 TEB Core live-TEB single-source-of-truth & W4 Shell32 PIDL/Menu
 * artificial cap removal + OOM-safe vector growth:
 *  - src/ntdll.cpp:3514,3738: NtQuerySystemInformation(57) reads live TEB.StackBase/StackLimit
 *    before host shadow t->stack_base/stack_limit and refreshes calling thread after fill_thread_stats.
 *  - src/kernel32_vm.cpp:7783,7859: VirtualQuery (host_private / overlaps_guest_stack) reads live
 *    TEB.StackBase instead of shadow t->stack_base.
 *  - src/process_suspend.cpp:1269,1328,1543,1792: SuspendThread/GetThreadContext/pe_rec follow live TEB.
 *  - src/fiber.cpp:800: atomic release stores on SwitchToFiber + live TEB visibility.
 *  - src/shell32_pidl.cpp & src/shell32_menu.cpp: remove leftover 1u<<20 & 32768 caps
 *    (SHCreateStdEnumFmtEtc, CIDLData_CreateFromIDArray, CDefFolderMenu_Create2 /
 *    SHCreateDefaultContextMenu, SHSetFolderPathA), harden throwing vectors + ShellItemArrayImpl move-adopt.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <objidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);

static inline BYTE *get_teb(void)
{
#if defined(__x86_64__)
    BYTE *p;
    __asm__("movq %%gs:0x30, %0" : "=r"(p));
    return p;
#else
    BYTE *p;
    __asm__("movl %%fs:0x18, %0" : "=r"(p));
    return p;
#endif
}

static inline void **teb_stack_base_ptr(BYTE *teb)
{
    return (void **)(teb + (sizeof(void *) == 8 ? 0x08 : 0x04));
}

static inline void **teb_stack_limit_ptr(BYTE *teb)
{
    return (void **)(teb + (sizeof(void *) == 8 ? 0x10 : 0x08));
}

static inline void **teb_dealloc_stack_ptr(BYTE *teb)
{
    return (void **)(teb + (sizeof(void *) == 8 ? 0x1478 : 0xE0C));
}

typedef struct {
    LARGE_INTEGER KernelTime, UserTime, CreateTime;
    ULONG WaitTime;
    void *StartAddress;
    HANDLE UniqueProcess, UniqueThread;
    LONG Priority, BasePriority;
    ULONG ContextSwitches, ThreadState, WaitReason, Reserved;
} STI_;

typedef struct {
    STI_ ThreadInfo;
    void *StackBase, *StackLimit, *Win32StartAddress, *TebBase;
    ULONG_PTR Reserved2, Reserved3, Reserved4;
} SETI_;

static int query_thread_stack_cls57(pNtQuerySystemInformation fnQsi, DWORD want_tid,
                                    void **out_sb, void **out_sl)
{
    ULONG cap = 256 * 1024, rl = 0;
    BYTE *buf = (BYTE *)malloc(cap);
    if (!buf) return 0;
    NTSTATUS st = fnQsi(57, buf, cap, &rl);
    if (st == (NTSTATUS)0xC0000004L && rl > cap) {
        cap = rl + 65536;
        BYTE *nb = (BYTE *)realloc(buf, cap);
        if (!nb) { free(buf); return 0; }
        buf = nb;
        st = fnQsi(57, buf, cap, &rl);
    }
    int found = 0;
    if (st == 0) {
        DWORD pid = GetCurrentProcessId();
        for (BYTE *p = buf;;) {
            ULONG next = *(ULONG *)p;
            ULONG nthr = *(ULONG *)(p + 4);
            HANDLE upid = *(HANDLE *)(p + (sizeof(void *) == 8 ? 0x50 : 0x44));
            if ((DWORD)(ULONG_PTR)upid == pid) {
                SETI_ *ts = (SETI_ *)(p + (sizeof(void *) == 8 ? 0x100 : 0xB8));
                for (ULONG j = 0; j < nthr; j++) {
                    if ((DWORD)(ULONG_PTR)ts[j].ThreadInfo.UniqueThread == want_tid) {
                        *out_sb = ts[j].StackBase;
                        *out_sl = ts[j].StackLimit;
                        found = 1;
                        break;
                    }
                }
                break;
            }
            if (!next) break;
            p += next;
        }
    }
    free(buf);
    return found;
}

/* =========================================================================
 * 1. W2 TEB Core: live TEB priority in cls=57, VirtualQuery, SuspendThread
 * ========================================================================= */
typedef struct {
    HANDLE ready_ev;
    HANDLE done_ev;
    DWORD tid;
    void *orig_sb;
    void *orig_sl;
    void *orig_dealloc;
    void *new_dealloc;
    void *new_sb;
    void *new_sl;
    void *query_addr;
    SIZE_T before_size;
} TebWorkerCtx;

static __attribute__((noinline)) void warm_worker_stack(void)
{
    volatile char pad[32 * 1024];
    for (size_t i = 0; i < sizeof(pad); i += 4096) pad[i] = (char)(i & 0x7F);
    pad[sizeof(pad) - 1] = 1;
}

static DWORD WINAPI teb_worker_proc(void *arg)
{
    TebWorkerCtx *ctx = (TebWorkerCtx *)arg;
    /* Pre-commit 32 KiB below our frame so SetEvent/WaitForSingleObject never fault on a guard page */
    warm_worker_stack();

    BYTE *teb = get_teb();
    void *orig_sb = *teb_stack_base_ptr(teb);
    void *orig_sl = *teb_stack_limit_ptr(teb);
    void *orig_dealloc = *teb_dealloc_stack_ptr(teb);
    ctx->tid = GetCurrentThreadId();
    ctx->orig_sb = orig_sb;
    ctx->orig_sl = orig_sl;
    ctx->orig_dealloc = orig_dealloc;

    /* Pick a multi-page host-private mmap (x64: TEB block; i386: PEB64+PEB32 pair at peb - 0x1000)
     * that goes through query_maps -> host_private (not regions[]). Clamp live TEB stack bounds to
     * its first 4 KiB page while leaving host shadow t->stack_base/t->stack_limit unchanged. */
    BYTE *peb = *(BYTE **)(teb + (sizeof(void *) == 8 ? 0x60 : 0x30));
    void *cand = (sizeof(void *) == 8) ? (void *)teb : (void *)(peb - 0x1000u);
    MEMORY_BASIC_INFORMATION mb0;
    memset(&mb0, 0, sizeof(mb0));
    if (VirtualQuery(cand, &mb0, sizeof(mb0)) == sizeof(mb0) && mb0.RegionSize >= 0x2000u) {
        uintptr_t slo = (uintptr_t)mb0.BaseAddress;
        ctx->before_size = mb0.RegionSize;
        ctx->new_dealloc = (void *)slo;
        ctx->new_sl = (void *)slo;
        ctx->new_sb = (void *)(slo + 0x1000u);
        ctx->query_addr = (void *)slo;
        *teb_dealloc_stack_ptr(teb) = ctx->new_dealloc;
        *teb_stack_base_ptr(teb) = ctx->new_sb;
        *teb_stack_limit_ptr(teb) = ctx->new_sl;
    }

    SetEvent(ctx->ready_ev);
    WaitForSingleObject(ctx->done_ev, INFINITE);

    *teb_dealloc_stack_ptr(teb) = orig_dealloc;
    *teb_stack_base_ptr(teb) = orig_sb;
    *teb_stack_limit_ptr(teb) = orig_sl;
    return 0;
}

static void test_teb_live_priority(pNtQuerySystemInformation fnQsi)
{
    TebWorkerCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ctx.ready_ev && ctx.done_ev, "CreateEvent failed");
    if (!ctx.ready_ev || !ctx.done_ev) return;

    HANDLE th = CreateThread(NULL, 0, teb_worker_proc, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        DWORD w = WaitForSingleObject(ctx.ready_ev, 5000);
        CHECK(w == WAIT_OBJECT_0, "worker ready wait=%lu", (unsigned long)w);
        if (w == WAIT_OBJECT_0) {
            CHECK(ctx.before_size >= 0x2000u && ctx.new_sb != NULL,
                  "worker TEB host_private region too small: before_size=%#zx", (size_t)ctx.before_size);

            /* 1a. NtQuerySystemInformation(57) must report live TEB, not stale host shadow */
            void *sb = NULL, *sl = NULL;
            int found = query_thread_stack_cls57(fnQsi, ctx.tid, &sb, &sl);
            CHECK(found && sb == ctx.new_sb && sl == ctx.new_sl,
                  "cls=57 worker live TEB mismatch: got sb=%p sl=%p want sb=%p sl=%p (orig=%p/%p)",
                  sb, sl, ctx.new_sb, ctx.new_sl, ctx.orig_sb, ctx.orig_sl);

            /* 1b. Calling thread's own cls=57 entry must match post-call live TEB (wave_1372:427) */
            void *self_sb = NULL, *self_sl = NULL;
            int self_found = query_thread_stack_cls57(fnQsi, GetCurrentThreadId(), &self_sb, &self_sl);
            BYTE *self_teb = get_teb();
            void *want_self_sb = *teb_stack_base_ptr(self_teb);
            void *want_self_sl = *teb_stack_limit_ptr(self_teb);
            CHECK(self_found && self_sb == want_self_sb && self_sl == want_self_sl,
                  "cls=57 self live TEB mismatch: got sb=%p sl=%p want sb=%p sl=%p",
                  self_sb, self_sl, want_self_sb, want_self_sl);

            /* 1c. VirtualQuery on host-private VMA covered by worker live TEB must clamp to [new_dealloc, new_sb) */
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            SIZE_T vqr = VirtualQuery(ctx.query_addr, &mbi, sizeof(mbi));
            uintptr_t rgn_end = (uintptr_t)mbi.BaseAddress + (uintptr_t)mbi.RegionSize;
            CHECK(vqr == sizeof(mbi) && mbi.AllocationBase == ctx.new_dealloc && rgn_end == (uintptr_t)ctx.new_sb,
                  "VirtualQuery host_private alloc=%p end=%p want alloc=%p live TEB.StackBase=%p (before_size=%#zx shadow=%p)",
                  mbi.AllocationBase, (void *)rgn_end, ctx.new_dealloc, ctx.new_sb, (size_t)ctx.before_size, ctx.orig_sb);

            /* 1d. SuspendThread + GetThreadContext + ResumeThread with live modified TEB */
            DWORD sc = SuspendThread(th);
            CHECK(sc != (DWORD)-1, "SuspendThread failed: %lu", (unsigned long)GetLastError());
            if (sc != (DWORD)-1) {
                CONTEXT c;
                memset(&c, 0, sizeof(c));
                c.ContextFlags = CONTEXT_CONTROL;
                BOOL ok = GetThreadContext(th, &c);
                CHECK(ok, "GetThreadContext failed: %lu", (unsigned long)GetLastError());
                ResumeThread(th);
            }
        }
        SetEvent(ctx.done_ev);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(ctx.ready_ev);
    CloseHandle(ctx.done_ev);
}

/* =========================================================================
 * 2. W2 TEB Core: Fiber SwitchToFiber atomic store + live TEB visibility
 * ========================================================================= */
typedef struct {
    void *main_fiber;
    pNtQuerySystemInformation fnQsi;
    int checked;
} FiberCtx;

static void WINAPI fiber_proc(void *arg)
{
    FiberCtx *fc = (FiberCtx *)arg;
    void *sb = NULL, *sl = NULL;
    int found = query_thread_stack_cls57(fc->fnQsi, GetCurrentThreadId(), &sb, &sl);
    BYTE *teb = get_teb();
    void *want_sb = *teb_stack_base_ptr(teb);
    void *want_sl = *teb_stack_limit_ptr(teb);
    CHECK(found && sb == want_sb && sl == want_sl,
          "fiber cls=57 mismatch: got sb=%p sl=%p want sb=%p sl=%p", sb, sl, want_sb, want_sl);
    fc->checked = 1;
    SwitchToFiber(fc->main_fiber);
}

static void test_teb_fiber(pNtQuerySystemInformation fnQsi)
{
    void *main_fib = ConvertThreadToFiber(NULL);
    CHECK(main_fib != NULL, "ConvertThreadToFiber failed");
    if (!main_fib) return;
    FiberCtx fc = { main_fib, fnQsi, 0 };
    void *sub = CreateFiber(0, fiber_proc, &fc);
    CHECK(sub != NULL, "CreateFiber failed");
    if (sub) {
        SwitchToFiber(sub);
        CHECK(fc.checked == 1, "fiber_proc did not run");
        DeleteFiber(sub);
    }
    ConvertFiberToThread();
}

/* =========================================================================
 * 3. W4 Shell32 PIDL & Menu: cap removals, move-adopt & OOM-safe vectors
 * ========================================================================= */
typedef HRESULT (WINAPI *pSHCreateStdEnumFmtEtc)(UINT, const FORMATETC *, IEnumFORMATETC **);
typedef HRESULT (WINAPI *pCIDLData_CreateFromIDArray)(LPCITEMIDLIST, UINT, LPCITEMIDLIST *, IDataObject **);
typedef HRESULT (WINAPI *pSHCreateShellItemArray)(LPCITEMIDLIST, IShellFolder *, UINT, LPCITEMIDLIST *, IShellItemArray **);
typedef HRESULT (WINAPI *pSHCreateShellItemArrayFromIDLists)(UINT, LPCITEMIDLIST *, IShellItemArray **);
typedef HRESULT (WINAPI *pSHCreateShellItemArrayFromShellItem)(IShellItem *, REFIID, void **);
typedef HRESULT (WINAPI *pSHCreateShellItemArrayFromDataObject)(IDataObject *, REFIID, void **);
typedef HRESULT (WINAPI *pSHSetFolderPathA)(int, HANDLE, DWORD, LPCSTR);
typedef HRESULT (WINAPI *pCDefFolderMenu_Create2)(LPCITEMIDLIST, HWND, UINT, LPCITEMIDLIST *, IShellFolder *, void *, UINT, const HKEY *, IContextMenu **);

static void test_shell32_pidl_menu(void)
{
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HMODULE hsh = LoadLibraryW(L"shell32.dll");
    CHECK(hsh != NULL, "LoadLibrary(shell32.dll) failed");
    if (!hsh) { if (SUCCEEDED(co_hr)) CoUninitialize(); return; }

    pSHCreateStdEnumFmtEtc fn_enumfmt = (pSHCreateStdEnumFmtEtc)GetProcAddress(hsh, "SHCreateStdEnumFmtEtc");
    pCIDLData_CreateFromIDArray fn_cidl = (pCIDLData_CreateFromIDArray)GetProcAddress(hsh, "CIDLData_CreateFromIDArray");
    pSHCreateShellItemArray fn_sia = (pSHCreateShellItemArray)GetProcAddress(hsh, "SHCreateShellItemArray");
    pSHCreateShellItemArrayFromIDLists fn_sia_idl = (pSHCreateShellItemArrayFromIDLists)GetProcAddress(hsh, "SHCreateShellItemArrayFromIDLists");
    pSHCreateShellItemArrayFromShellItem fn_sia_item = (pSHCreateShellItemArrayFromShellItem)GetProcAddress(hsh, "SHCreateShellItemArrayFromShellItem");
    pSHCreateShellItemArrayFromDataObject fn_sia_do = (pSHCreateShellItemArrayFromDataObject)GetProcAddress(hsh, "SHCreateShellItemArrayFromDataObject");
    pSHSetFolderPathA fn_setpath_a = (pSHSetFolderPathA)GetProcAddress(hsh, "SHSetFolderPathA");
    pCDefFolderMenu_Create2 fn_defmenu = (pCDefFolderMenu_Create2)GetProcAddress(hsh, "CDefFolderMenu_Create2");

    CHECK(fn_enumfmt && fn_cidl && fn_sia && fn_sia_idl && fn_sia_item && fn_sia_do && fn_setpath_a && fn_defmenu,
          "GetProcAddress failed for shell32 exports");

    static const BYTE empty_pidl[2] = { 0, 0 };
    static const BYTE child_pidl[6] = { 4, 0, 0x31, 0x00, 0, 0 };
    const UINT over_cap = (1u << 20) + 1u;

    /* 3a. SHCreateStdEnumFmtEtc: no artificial 1u<<20 cap */
    if (fn_enumfmt) {
        IEnumFORMATETC *en = (IEnumFORMATETC *)(uintptr_t)0x1234;
        HRESULT hr = fn_enumfmt(over_cap, NULL, &en);
        CHECK(hr == E_INVALIDARG && en == NULL,
              "SHCreateStdEnumFmtEtc(over_cap, NULL) hr=0x%08lx en=%p (want E_INVALIDARG/NULL)",
              (unsigned long)hr, en);

        FORMATETC one_fmt = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        en = (IEnumFORMATETC *)(uintptr_t)0x1234;
        hr = fn_enumfmt(0xFFFFFFFFu, &one_fmt, &en);
        CHECK(hr == E_INVALIDARG && en == NULL,
              "SHCreateStdEnumFmtEtc(0xFFFFFFFF, &one) hr=0x%08lx en=%p (want E_INVALIDARG/NULL)",
              (unsigned long)hr, en);

        /* Real valid array > 1u<<20 must succeed (proves artificial cap is truly gone) */
        FORMATETC *big_fmt = (FORMATETC *)VirtualAlloc(NULL, (size_t)over_cap * sizeof(FORMATETC),
                                                       MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(big_fmt != NULL, "VirtualAlloc big_fmt failed");
        if (big_fmt) {
            big_fmt[0] = one_fmt;
            big_fmt[over_cap - 1] = one_fmt;
            big_fmt[over_cap - 1].cfFormat = CF_UNICODETEXT;
            en = NULL;
            hr = fn_enumfmt(over_cap, big_fmt, &en);
            CHECK(hr == S_OK && en != NULL,
                  "SHCreateStdEnumFmtEtc(over_cap, valid) hr=0x%08lx en=%p (want S_OK)",
                  (unsigned long)hr, en);
            if (en) {
                CHECK(IEnumFORMATETC_Skip(en, over_cap - 1) == S_OK, "Skip(over_cap-1) failed");
                FORMATETC got = { 0 };
                ULONG fetched = 0;
                CHECK(IEnumFORMATETC_Next(en, 1, &got, &fetched) == S_OK && fetched == 1 && got.cfFormat == CF_UNICODETEXT,
                      "Next after Skip got cf=%u fetched=%lu", (unsigned)got.cfFormat, (unsigned long)fetched);
                IEnumFORMATETC_Release(en);
            }
            VirtualFree(big_fmt, 0, MEM_RELEASE);
        }
    }

    /* 3b. CIDLData_CreateFromIDArray: no artificial 1u<<20 cap; NULL element -> E_INVALIDARG */
    if (fn_cidl) {
        LPCITEMIDLIST *big = (LPCITEMIDLIST *)VirtualAlloc(NULL, (size_t)over_cap * sizeof(LPCITEMIDLIST),
                                                           MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(big != NULL, "VirtualAlloc big pidl array failed");
        if (big) {
            big[0] = (LPCITEMIDLIST)child_pidl;
            IDataObject *dto = (IDataObject *)(uintptr_t)0x1234;
            HRESULT hr = fn_cidl((LPCITEMIDLIST)empty_pidl, over_cap, big, &dto);
            CHECK(hr == E_INVALIDARG && dto == NULL,
                  "CIDLData_CreateFromIDArray(over_cap, big[1]==NULL) hr=0x%08lx dto=%p (want E_INVALIDARG/NULL)",
                  (unsigned long)hr, dto);
            VirtualFree(big, 0, MEM_RELEASE);
        }
    }

    /* 3c. Valid CIDLDataObject + SetData/GetData + ShellItemArrayImpl move-adopt & EnumItems */
    LPITEMIDLIST win_pidl = ILCreateFromPathW(L"C:\\Windows");
    CHECK(win_pidl != NULL, "ILCreateFromPathW(C:\\Windows) failed");
    if (win_pidl) {
        LPCITEMIDLIST last_id = ILFindLastID(win_pidl);
        LPITEMIDLIST parent_pidl = ILClone(win_pidl);
        if (parent_pidl) ILRemoveLastID(parent_pidl);
        LPCITEMIDLIST one_rel[1] = { last_id };
        LPCITEMIDLIST one_abs[1] = { win_pidl };

        if (fn_cidl && fn_sia_do) {
            IDataObject *dto = NULL;
            HRESULT hr = fn_cidl(parent_pidl ? parent_pidl : (LPCITEMIDLIST)empty_pidl, 1, one_rel, &dto);
            CHECK(hr == S_OK && dto != NULL, "CIDLData_CreateFromIDArray valid hr=0x%08lx", (unsigned long)hr);
            if (dto) {
                /* SetData + GetData round-trip */
                UINT cf_custom = RegisterClipboardFormatW(L"TitaniaTestCustomFmt");
                HGLOBAL hg = GlobalAlloc(GHND, 16);
                if (hg) {
                    void *p = GlobalLock(hg);
                    if (p) { memcpy(p, "TEB_SHELL_OK", 13); GlobalUnlock(hg); }
                    FORMATETC f = { (CLIPFORMAT)cf_custom, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                    STGMEDIUM m = { TYMED_HGLOBAL, { .hGlobal = hg }, NULL };
                    hr = IDataObject_SetData(dto, &f, &m, TRUE);
                    CHECK(hr == S_OK, "IDataObject::SetData hr=0x%08lx", (unsigned long)hr);
                    STGMEDIUM mout = { 0 };
                    hr = IDataObject_GetData(dto, &f, &mout);
                    CHECK(hr == S_OK && mout.tymed == TYMED_HGLOBAL && mout.hGlobal != NULL,
                          "IDataObject::GetData custom hr=0x%08lx", (unsigned long)hr);
                    if (hr == S_OK && mout.hGlobal) {
                        const char *q = (const char *)GlobalLock(mout.hGlobal);
                        CHECK(q && memcmp(q, "TEB_SHELL_OK", 13) == 0, "GetData custom payload mismatch");
                        if (q) GlobalUnlock(mout.hGlobal);
                        ReleaseStgMedium(&mout);
                    }
                }
                /* CF_HDROP + FileName + CIDA via SHCreateShellItemArrayFromDataObject */
                FORMATETC fdrop = { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                STGMEDIUM mdrop = { 0 };
                hr = IDataObject_GetData(dto, &fdrop, &mdrop);
                CHECK(hr == S_OK && mdrop.hGlobal != NULL, "GetData(CF_HDROP) hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK) ReleaseStgMedium(&mdrop);

                IShellItemArray *sia_do = NULL;
                hr = fn_sia_do(dto, &IID_IShellItemArray, (void **)&sia_do);
                CHECK(hr == S_OK && sia_do != NULL, "SHCreateShellItemArrayFromDataObject hr=0x%08lx", (unsigned long)hr);
                if (sia_do) {
                    DWORD cnt = 0;
                    CHECK(IShellItemArray_GetCount(sia_do, &cnt) == S_OK && cnt == 1, "sia_do count=%lu", (unsigned long)cnt);
                    IEnumShellItems *esi = NULL;
                    CHECK(IShellItemArray_EnumItems(sia_do, &esi) == S_OK && esi != NULL, "EnumItems failed");
                    if (esi) {
                        IShellItem *got_it = NULL;
                        ULONG fetched = 0;
                        CHECK(IEnumShellItems_Next(esi, 1, &got_it, &fetched) == S_OK && fetched == 1 && got_it != NULL,
                              "EnumItems::Next failed");
                        if (got_it) {
                            IShellItemArray *sia_single = NULL;
                            CHECK(fn_sia_item(got_it, &IID_IShellItemArray, (void **)&sia_single) == S_OK && sia_single != NULL,
                                  "SHCreateShellItemArrayFromShellItem failed");
                            if (sia_single) IShellItemArray_Release(sia_single);
                            IShellItem_Release(got_it);
                        }
                        IEnumShellItems_Release(esi);
                    }
                    IShellItemArray_Release(sia_do);
                }
                IDataObject_Release(dto);
            }

            /* Multi-item CF_HDROP (4096 PIDLs): exercises O(N) file_names pre-sum + id_list_array */
            const UINT multi_n = 4096u;
            LPCITEMIDLIST *many = (LPCITEMIDLIST *)malloc((size_t)multi_n * sizeof(LPCITEMIDLIST));
            CHECK(many != NULL, "malloc many pidls failed");
            if (many) {
                for (UINT i = 0; i < multi_n; i++) many[i] = last_id;
                IDataObject *dto_many = NULL;
                hr = fn_cidl(parent_pidl ? parent_pidl : (LPCITEMIDLIST)empty_pidl, multi_n, many, &dto_many);
                CHECK(hr == S_OK && dto_many != NULL, "CIDLData_CreateFromIDArray(4096) hr=0x%08lx", (unsigned long)hr);
                if (dto_many) {
                    FORMATETC fdrop = { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                    STGMEDIUM mdrop = { 0 };
                    hr = IDataObject_GetData(dto_many, &fdrop, &mdrop);
                    CHECK(hr == S_OK && mdrop.tymed == TYMED_HGLOBAL && mdrop.hGlobal != NULL,
                          "GetData(CF_HDROP, 4096 items) hr=0x%08lx", (unsigned long)hr);
                    if (hr == S_OK && mdrop.hGlobal) {
                        UINT cnt = DragQueryFileW((HDROP)mdrop.hGlobal, ~0u, NULL, 0);
                        CHECK(cnt == multi_n, "DragQueryFileW(4096 CF_HDROP) count=%u want=%u", cnt, multi_n);
                        ReleaseStgMedium(&mdrop);
                    }
                    IDataObject_Release(dto_many);
                }
                free(many);
            }
        }

        if (fn_sia && fn_sia_idl) {
            IShellItemArray *sia1 = NULL, *sia2 = NULL;
            HRESULT hr1 = fn_sia(parent_pidl ? parent_pidl : (LPCITEMIDLIST)empty_pidl, NULL, 1, one_rel, &sia1);
            CHECK(hr1 == S_OK && sia1 != NULL, "SHCreateShellItemArray valid hr=0x%08lx", (unsigned long)hr1);
            if (sia1) {
                DWORD cnt = 0;
                CHECK(IShellItemArray_GetCount(sia1, &cnt) == S_OK && cnt == 1, "sia1 count=%lu", (unsigned long)cnt);
                IShellItemArray_Release(sia1);
            }
            HRESULT hr2 = fn_sia_idl(1, one_abs, &sia2);
            CHECK(hr2 == S_OK && sia2 != NULL, "SHCreateShellItemArrayFromIDLists valid hr=0x%08lx", (unsigned long)hr2);
            if (sia2) {
                DWORD cnt = 0;
                CHECK(IShellItemArray_GetCount(sia2, &cnt) == S_OK && cnt == 1, "sia2 count=%lu", (unsigned long)cnt);
                IShellItemArray_Release(sia2);
            }
            /* Overflow count -> E_INVALIDARG */
            IShellItemArray *sia_ovf = (IShellItemArray *)(uintptr_t)0x1234;
            CHECK(fn_sia_idl(0xFFFFFFFFu, one_abs, &sia_ovf) == E_INVALIDARG && sia_ovf == NULL,
                  "SHCreateShellItemArrayFromIDLists(0xFFFFFFFF) expected E_INVALIDARG");
        }

        /* 3d. CDefFolderMenu_Create2: overflow & valid creation */
        if (fn_defmenu) {
            IContextMenu *cm = NULL;
            HRESULT hr = fn_defmenu(parent_pidl ? parent_pidl : (LPCITEMIDLIST)empty_pidl,
                                    NULL, 1, one_rel, NULL, NULL, 0, NULL, &cm);
            CHECK(hr == S_OK && cm != NULL, "CDefFolderMenu_Create2 valid hr=0x%08lx", (unsigned long)hr);
            if (cm) IContextMenu_Release(cm);

            cm = (IContextMenu *)(uintptr_t)0x1234;
            hr = fn_defmenu((LPCITEMIDLIST)empty_pidl, NULL, 0xFFFFFFFFu, one_rel, NULL, NULL, 0, NULL, &cm);
            CHECK(hr == E_INVALIDARG && cm == NULL, "CDefFolderMenu_Create2(0xFFFFFFFF) hr=0x%08lx", (unsigned long)hr);
        }

        if (parent_pidl) ILFree(parent_pidl);
        ILFree(win_pidl);
    }

    /* 3e. SHSetFolderPathA: invalid ptr -> E_INVALIDARG; valid path with unknown csidl -> E_ACCESSDENIED */
    if (fn_setpath_a) {
        CHECK(fn_setpath_a(0xFE, NULL, 0, NULL) == E_INVALIDARG, "SHSetFolderPathA(NULL) expected E_INVALIDARG");
        CHECK(fn_setpath_a(0xFE, NULL, 0, "C:\\Windows") == E_ACCESSDENIED,
              "SHSetFolderPathA(0xFE, C:\\Windows) expected E_ACCESSDENIED");
    }

    FreeLibrary(hsh);
    if (SUCCEEDED(co_hr)) CoUninitialize();
}

int main(void)
{
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    pNtQuerySystemInformation fnQsi = hnt ? (pNtQuerySystemInformation)GetProcAddress(hnt, "NtQuerySystemInformation") : NULL;
    CHECK(fnQsi != NULL, "NtQuerySystemInformation not found");
    if (fnQsi) {
        test_teb_live_priority(fnQsi);
        test_teb_fiber(fnQsi);
    }
    test_shell32_pidl_menu();

    if (g_fail) {
        fprintf(stderr, "TEST_TEB_SHELL_REDS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_TEB_SHELL_REDS_1440 OK\n");
    return 0;
}

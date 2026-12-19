/* Wave 1251 regression test: BDO random-freeze / SuspendThread deadlock fixes.
 * Exercises concurrent SuspendThread + GetThreadContext + suspender re-entry into:
 *   1. user32 win_lock / upd_lock (CreateWindowExW, GetWindowRect, SetWindowPos, InvalidateRect)
 *   2. gdi32 lock (CreateCompatibleDC, CreateCompatibleBitmap, SelectObject, DeleteObject, DeleteDC)
 *   3. menu_lock / clip_lock / imm_lock / dbghelp sym_lock
 *   4. seh/seh32 veh_lock (Add/RemoveVectoredExceptionHandler + PAGE_GUARD + RaiseException)
 *   5. sync.cpp lock_slow (contended olock with WaitForSingleObject/SetEvent/ResetEvent)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <imm.h>
#include <stdio.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s (gle=%lu)\n", __FILE__, __LINE__, #c, (unsigned long)GetLastError()); g_fail++; } } while (0)

static volatile LONG g_stop = 0;
static volatile LONG g_ready = 0;

/* --- 1. user32 win_lock & upd_lock --- */
static HWND g_win_parent = NULL;

static DWORD WINAPI user32_worker(LPVOID arg)
{
    (void)arg;
    HWND parent = CreateWindowExW(0, L"STATIC", L"w1251_p", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    g_win_parent = parent;
    InterlockedExchange(&g_ready, 1);
    int i = 0;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        HWND ch = CreateWindowExW(0, L"STATIC", L"c", WS_CHILD | WS_VISIBLE, 0, 0, 16, 16, parent, NULL, NULL, NULL);
        RECT rc;
        GetWindowRect(parent, &rc);
        SetWindowPos(parent, NULL, i & 7, (i >> 3) & 7, 64 + (i & 3), 64, SWP_NOZORDER | SWP_NOACTIVATE);
        InvalidateRect(parent, NULL, FALSE);
        if (ch) {
            InvalidateRect(ch, NULL, FALSE);
            DestroyWindow(ch);
        }
        ValidateRect(parent, NULL);
        i++;
    }
    if (parent) DestroyWindow(parent);
    g_win_parent = NULL;
    return 0;
}

static void test_user32_locks(void)
{
    InterlockedExchange(&g_stop, 0);
    InterlockedExchange(&g_ready, 0);
    HANDLE th = CreateThread(NULL, 0, user32_worker, NULL, 0, NULL);
    CHECK(th != NULL);
    if (!th) return;
    while (!InterlockedCompareExchange(&g_ready, 0, 0)) Sleep(1);

    for (int i = 0; i < 250; i++) {
        DWORD sr = SuspendThread(th);
        CHECK(sr != (DWORD)-1);
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(th, &ctx));
        /* Re-enter win_lock and upd_lock while worker is suspended: deadlocks if locks aren't no-suspend regions */
        HWND p = g_win_parent;
        if (p) {
            RECT rc;
            GetWindowRect(p, &rc);
            InvalidateRect(p, NULL, FALSE);
            RECT ur;
            GetUpdateRect(p, &ur, FALSE);
        }
        CHECK(ResumeThread(th) != (DWORD)-1);
        if ((i & 7) == 0) Sleep(0);
    }

    InterlockedExchange(&g_stop, 1);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
}

/* --- 2. gdi32 lock --- */
static DWORD WINAPI gdi_worker(LPVOID arg)
{
    (void)arg;
    InterlockedExchange(&g_ready, 1);
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        HDC dc = CreateCompatibleDC(NULL);
        if (dc) {
            HBITMAP bmp = CreateCompatibleBitmap(dc, 16, 16);
            if (bmp) {
                HGDIOBJ old = SelectObject(dc, bmp);
                SelectObject(dc, old);
                DeleteObject(bmp);
            }
            DeleteDC(dc);
        }
    }
    return 0;
}

static void test_gdi_lock(void)
{
    InterlockedExchange(&g_stop, 0);
    InterlockedExchange(&g_ready, 0);
    HANDLE th = CreateThread(NULL, 0, gdi_worker, NULL, 0, NULL);
    CHECK(th != NULL);
    if (!th) return;
    while (!InterlockedCompareExchange(&g_ready, 0, 0)) Sleep(1);

    for (int i = 0; i < 250; i++) {
        CHECK(SuspendThread(th) != (DWORD)-1);
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(th, &ctx));
        /* Re-enter gdi::lock while worker is suspended */
        HDC dc = CreateCompatibleDC(NULL);
        CHECK(dc != NULL);
        if (dc) {
            HBITMAP bmp = CreateCompatibleBitmap(dc, 8, 8);
            CHECK(bmp != NULL);
            if (bmp) DeleteObject(bmp);
            DeleteDC(dc);
        }
        CHECK(ResumeThread(th) != (DWORD)-1);
        if ((i & 7) == 0) Sleep(0);
    }

    InterlockedExchange(&g_stop, 1);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
}

/* --- 3. menu_lock, clip_lock, imm_lock, dbghelp sym_lock --- */
typedef DWORD (WINAPI *pSymGetOptions_t)(void);
typedef DWORD (WINAPI *pSymSetOptions_t)(DWORD);
static pSymGetOptions_t pSymGetOptions;
static pSymSetOptions_t pSymSetOptions;

static DWORD WINAPI misc_locks_worker(LPVOID arg)
{
    (void)arg;
    InterlockedExchange(&g_ready, 1);
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        HMENU m = CreatePopupMenu();
        if (m) {
            AppendMenuW(m, MF_STRING, 1, L"Item");
            DestroyMenu(m);
        }
        (void)CountClipboardFormats();
        HIMC imc = ImmCreateContext();
        if (imc) ImmDestroyContext(imc);
        if (pSymGetOptions && pSymSetOptions) {
            DWORD o = pSymGetOptions();
            pSymSetOptions(o);
        }
    }
    return 0;
}

static void test_misc_locks(void)
{
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    if (dbg) {
        pSymGetOptions = (pSymGetOptions_t)GetProcAddress(dbg, "SymGetOptions");
        pSymSetOptions = (pSymSetOptions_t)GetProcAddress(dbg, "SymSetOptions");
    }
    InterlockedExchange(&g_stop, 0);
    InterlockedExchange(&g_ready, 0);
    HANDLE th = CreateThread(NULL, 0, misc_locks_worker, NULL, 0, NULL);
    CHECK(th != NULL);
    if (!th) return;
    while (!InterlockedCompareExchange(&g_ready, 0, 0)) Sleep(1);

    for (int i = 0; i < 200; i++) {
        CHECK(SuspendThread(th) != (DWORD)-1);
        HMENU m = CreatePopupMenu();
        CHECK(m != NULL);
        if (m) DestroyMenu(m);
        (void)CountClipboardFormats();
        HIMC imc = ImmCreateContext();
        if (imc) ImmDestroyContext(imc);
        if (pSymGetOptions) (void)pSymGetOptions();
        CHECK(ResumeThread(th) != (DWORD)-1);
        if ((i & 7) == 0) Sleep(0);
    }

    InterlockedExchange(&g_stop, 1);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
    if (dbg) FreeLibrary(dbg);
}

/* --- 4. seh/seh32 veh_lock (rwlock no-suspend region) --- */
#define W1251_EXC_CODE 0xE0125100u
static volatile LONG g_veh_hits = 0;
static volatile uint32_t *g_guard_page = NULL;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION || code == W1251_EXC_CODE) {
        InterlockedIncrement(&g_veh_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK veh_noop(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI veh_worker(LPVOID arg)
{
    (void)arg;
    volatile uint32_t *page = (volatile uint32_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    InterlockedExchange(&g_ready, 1);
    int i = 0;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        PVOID h = AddVectoredExceptionHandler(0, veh_noop);
        if (page && (i & 3) == 0) {
            DWORD old = 0;
            VirtualProtect((void *)page, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
            (void)*page;
        } else {
            RaiseException(W1251_EXC_CODE, 0, 0, NULL);
        }
        if (h) RemoveVectoredExceptionHandler(h);
        i++;
    }
    if (page) VirtualFree((void *)page, 0, MEM_RELEASE);
    return 0;
}

static void test_veh_lock(void)
{
    PVOID main_h = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(main_h != NULL);
    g_guard_page = (volatile uint32_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_guard_page != NULL);

    InterlockedExchange(&g_stop, 0);
    InterlockedExchange(&g_ready, 0);
    HANDLE th = CreateThread(NULL, 0, veh_worker, NULL, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        while (!InterlockedCompareExchange(&g_ready, 0, 0)) Sleep(1);
        for (int i = 0; i < 250; i++) {
            CHECK(SuspendThread(th) != (DWORD)-1);
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_CONTROL;
            CHECK(GetThreadContext(th, &ctx));
            /* Re-enter veh_lock as BOTH writer and reader while worker is suspended */
            PVOID tmp = AddVectoredExceptionHandler(0, veh_noop);
            CHECK(tmp != NULL);
            if (g_guard_page) {
                DWORD old = 0;
                VirtualProtect((void *)g_guard_page, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
                (void)*g_guard_page;
            }
            if (tmp) CHECK(RemoveVectoredExceptionHandler(tmp) != 0);
            CHECK(ResumeThread(th) != (DWORD)-1);
            if ((i & 7) == 0) Sleep(0);
        }
        InterlockedExchange(&g_stop, 1);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        CloseHandle(th);
    }

    CHECK(g_veh_hits > 250);
    if (g_guard_page) { VirtualFree((void *)g_guard_page, 0, MEM_RELEASE); g_guard_page = NULL; }
    if (main_h) CHECK(RemoveVectoredExceptionHandler(main_h) != 0);
}

/* --- 5. sync.cpp lock_slow contended olock + SuspendThread latency --- */
static HANDLE g_ev = NULL;

static DWORD WINAPI olock_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    InterlockedIncrement(&g_ready);
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        if (id & 1) {
            SetEvent(g_ev);
            ResetEvent(g_ev);
        } else {
            (void)WaitForSingleObject(g_ev, 0);
            SetEvent(g_ev);
        }
    }
    return 0;
}

static void test_olock_contention(void)
{
    g_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_ev != NULL);
    if (!g_ev) return;

    InterlockedExchange(&g_stop, 0);
    InterlockedExchange(&g_ready, 0);
    HANDLE ths[3];
    for (int k = 0; k < 3; k++) {
        ths[k] = CreateThread(NULL, 0, olock_worker, (LPVOID)(intptr_t)k, 0, NULL);
        CHECK(ths[k] != NULL);
    }
    while (InterlockedCompareExchange(&g_ready, 0, 0) < 3) Sleep(1);

    DWORD t0 = GetTickCount();
    for (int i = 0; i < 200; i++) {
        HANDLE target = ths[i % 3];
        if (!target) continue;
        CHECK(SuspendThread(target) != (DWORD)-1);
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(target, &ctx));
        /* Also touch the contended event from suspender while target is suspended */
        SetEvent(g_ev);
        (void)WaitForSingleObject(g_ev, 0);
        CHECK(ResumeThread(target) != (DWORD)-1);
    }
    DWORD elapsed = GetTickCount() - t0;
    CHECK(elapsed < 10000);

    InterlockedExchange(&g_stop, 1);
    for (int k = 0; k < 3; k++) {
        if (ths[k]) {
            CHECK(WaitForSingleObject(ths[k], 5000) == WAIT_OBJECT_0);
            CloseHandle(ths[k]);
        }
    }
    CloseHandle(g_ev);
    g_ev = NULL;
}

int main(void)
{
    test_user32_locks();
    test_gdi_lock();
    test_misc_locks();
    test_veh_lock();
    test_olock_contention();

    if (g_fail) {
        printf("WAVE_1251 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1251 OK\n");
    return 0;
}

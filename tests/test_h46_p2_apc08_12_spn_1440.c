/*
 * Regression test for Bug Hunt 46 P2 fixes:
 *   - H46-APC-08: trailing __atomic_signal_fence(__ATOMIC_SEQ_CST) after tt_ns_blocked--
 *                 and gdi_late_enter/leave brackets (GDI contention, VM busy wait, LockFileEx wait
 *                 under rapid SuspendThread/ResumeThread).
 *   - H46-APC-12: TT_RETIRE_DRAIN_HOOK + tt_retire_drain_mark draining subsystem at_end=true
 *                 retired-node lists on TerminateThread (crypt32 LRU walk, ETW ProcessTrace,
 *                 user32 WH_KEYBOARD_LL SendInput).
 *   - H46-SPN-10: Cross-process SHM spinlock (shm_clip_write) TTAS + calibrated pause/yield/sleep
 *                 backoff & rate-limited ESRCH stale-owner recovery under multi-process contention
 *                 and abrupt TerminateProcess.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================== 1. H46-APC-08: GDI + VM + LockFileEx under Suspend/Resume */

static volatile LONG g_apc08_stop = 0;
static volatile LONG g_gdi_iters = 0;

static DWORD WINAPI gdi_contender_thread(void *p)
{
    int id = (int)(intptr_t)p;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 32, 32);
    HGDIOBJ old = SelectObject(dc, bmp);
    while (!InterlockedCompareExchange(&g_apc08_stop, 0, 0)) {
        if (id & 1) {
            SIZE sz = { 0, 0 };
            GetTextExtentPoint32W(dc, L"TitaniaAPC08", 12, &sz);
        } else {
            PatBlt(dc, 0, 0, 16, 16, BLACKNESS);
            BitBlt(dc, 0, 0, 16, 16, dc, 0, 0, SRCCOPY);
        }
        InterlockedIncrement(&g_gdi_iters);
    }
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
    return 0;
}

typedef struct {
    void *buf;
    SIZE_T sz;
} vm_ctx;

static DWORD WINAPI vm_contender_thread(void *p)
{
    vm_ctx *c = (vm_ctx *)p;
    DWORD oldp = 0;
    int flip = 0;
    while (!InterlockedCompareExchange(&g_apc08_stop, 0, 0)) {
        VirtualProtect(c->buf, c->sz, (flip++ & 1) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
    }
    return 0;
}

typedef struct {
    HANDLE fh;
    HANDLE ready;
    BOOL locked;
} flock_ctx;

static DWORD WINAPI flock_waiter_thread(void *p)
{
    flock_ctx *c = (flock_ctx *)p;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    SetEvent(c->ready);
    c->locked = LockFileEx(c->fh, LOCKFILE_EXCLUSIVE_LOCK, 0, 64, 0, &ov);
    if (c->locked) UnlockFileEx(c->fh, 0, 64, 0, &ov);
    return 0;
}

static void test_h46_apc08_suspend_brackets(void)
{
    /* (a) Contended GDI + VirtualProtect (>= 128 KiB to hit VM_OFFLOCK_MIN & vm_busy_wait_locked) */
    g_apc08_stop = 0;
    g_gdi_iters = 0;
    SIZE_T vm_sz = 256 * 1024;
    void *vm_buf = VirtualAlloc(NULL, vm_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(vm_buf != NULL, "VirtualAlloc 256K failed");
    vm_ctx vc = { vm_buf, vm_sz };

    HANDLE ths[6];
    int nth = 0;
    for (int i = 0; i < 4; i++) {
        ths[nth] = CreateThread(NULL, 0, gdi_contender_thread, (void *)(intptr_t)i, 0, NULL);
        if (ths[nth]) nth++;
    }
    if (vm_buf) {
        for (int i = 0; i < 2; i++) {
            ths[nth] = CreateThread(NULL, 0, vm_contender_thread, &vc, 0, NULL);
            if (ths[nth]) nth++;
        }
    }
    CHECK(nth == 6, "created %d/6 contender threads", nth);

    /* Rapid SuspendThread / ResumeThread across all contenders */
    for (int r = 0; r < 24; r++) {
        HANDLE t = ths[r % nth];
        DWORD sc = SuspendThread(t);
        CHECK(sc != (DWORD)-1, "SuspendThread iter %d failed gle=%lu", r, (unsigned long)GetLastError());
        Sleep(1);
        DWORD rc = ResumeThread(t);
        CHECK(rc != (DWORD)-1, "ResumeThread iter %d failed gle=%lu", r, (unsigned long)GetLastError());
    }
    InterlockedExchange(&g_apc08_stop, 1);
    DWORD wr = WaitForMultipleObjects((DWORD)nth, ths, TRUE, 5000);
    CHECK(wr == WAIT_OBJECT_0, "contender join wr=0x%lx", (unsigned long)wr);
    CHECK(g_gdi_iters > 0, "gdi_iters=%ld", (long)g_gdi_iters);
    for (int i = 0; i < nth; i++) CloseHandle(ths[i]);
    if (vm_buf) VirtualFree(vm_buf, 0, MEM_RELEASE);

    /* (b) Blocking LockFileEx waiter under SuspendThread / ResumeThread */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"a08", 0, tmp_file)) {
        HANDLE fh = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileW temp failed");
        if (fh != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            BYTE buf[64] = { 0 };
            WriteFile(fh, buf, sizeof buf, &nw, NULL);
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            BOOL lk = LockFileEx(fh, LOCKFILE_EXCLUSIVE_LOCK, 0, 64, 0, &ov);
            CHECK(lk, "parent LockFileEx failed");
            HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
            flock_ctx fc = { fh, ready, FALSE };
            HANDLE fth = CreateThread(NULL, 0, flock_waiter_thread, &fc, 0, NULL);
            CHECK(fth != NULL, "flock CreateThread");
            if (fth) {
                CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "flock ready");
                Sleep(15);
                for (int r = 0; r < 4; r++) {
                    CHECK(SuspendThread(fth) != (DWORD)-1, "flock SuspendThread %d", r);
                    Sleep(2);
                    CHECK(ResumeThread(fth) != (DWORD)-1, "flock ResumeThread %d", r);
                }
                if (lk) UnlockFileEx(fh, 0, 64, 0, &ov);
                CHECK(WaitForSingleObject(fth, 5000) == WAIT_OBJECT_0, "flock waiter join");
                CHECK(fc.locked == TRUE, "flock waiter acquired after unlock");
                CloseHandle(fth);
            } else if (lk) {
                UnlockFileEx(fh, 0, 64, 0, &ov);
            }
            CloseHandle(ready);
            CloseHandle(fh);
        }
        DeleteFileW(tmp_file);
    }
}

/* ================================================================== 2. H46-APC-12: Retired-node drain hooks */

/* 2a. crypt32 I_CryptWalkAllLruCacheEntries */
typedef struct {
    DWORD cbData;
    BYTE *pbData;
} CRYPT_BLOB_;

typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} LRU_CFG_;

typedef BOOL (WINAPI *fn_I_CryptCreateLruCache)(void *, void **);
typedef BOOL (WINAPI *fn_I_CryptCreateLruEntry)(void *, const CRYPT_BLOB_ *, void *, void **);
typedef BOOL (WINAPI *fn_I_CryptInsertLruEntry)(void *, void *);
typedef void (WINAPI *fn_I_CryptReleaseLruEntry)(void *);
typedef void (WINAPI *fn_I_CryptWalkAllLruCacheEntries)(void *, BOOL (WINAPI *)(void *, void *), void *);
typedef void *(WINAPI *fn_I_CryptFreeLruCache)(void *, DWORD, void *);

static volatile LONG g_lru_removed = 0;
static void WINAPI lru_on_removal(void *data, void *ctx)
{
    (void)data; (void)ctx;
    InterlockedIncrement(&g_lru_removed);
}

typedef struct {
    fn_I_CryptWalkAllLruCacheEntries walk_fn;
    void *cache;
    HANDLE entered_ev;
    HANDLE block_ev;
} lru_walk_ctx;

static BOOL WINAPI lru_blocking_cb(void *data, void *arg)
{
    (void)data;
    lru_walk_ctx *c = (lru_walk_ctx *)arg;
    SetEvent(c->entered_ev);
    WaitForSingleObject(c->block_ev, INFINITE);
    return TRUE;
}

static DWORD WINAPI lru_walk_thread(void *p)
{
    lru_walk_ctx *c = (lru_walk_ctx *)p;
    c->walk_fn(c->cache, lru_blocking_cb, c);
    return 0;
}

static void test_h46_apc12_crypt32_lru(void)
{
    HMODULE c32 = LoadLibraryW(L"crypt32.dll");
    CHECK(c32 != NULL, "LoadLibrary crypt32");
    if (!c32) return;
    fn_I_CryptCreateLruCache pCreate = (fn_I_CryptCreateLruCache)GetProcAddress(c32, "I_CryptCreateLruCache");
    fn_I_CryptCreateLruEntry pCreateE = (fn_I_CryptCreateLruEntry)GetProcAddress(c32, "I_CryptCreateLruEntry");
    fn_I_CryptInsertLruEntry pInsert = (fn_I_CryptInsertLruEntry)GetProcAddress(c32, "I_CryptInsertLruEntry");
    fn_I_CryptReleaseLruEntry pRel = (fn_I_CryptReleaseLruEntry)GetProcAddress(c32, "I_CryptReleaseLruEntry");
    fn_I_CryptWalkAllLruCacheEntries pWalk = (fn_I_CryptWalkAllLruCacheEntries)GetProcAddress(c32, "I_CryptWalkAllLruCacheEntries");
    fn_I_CryptFreeLruCache pFree = (fn_I_CryptFreeLruCache)GetProcAddress(c32, "I_CryptFreeLruCache");
    CHECK(pCreate && pCreateE && pInsert && pRel && pWalk && pFree, "resolve crypt32 LRU exports");
    if (!pCreate || !pCreateE || !pInsert || !pRel || !pWalk || !pFree) return;

    g_lru_removed = 0;
    LRU_CFG_ cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pfnOnRemoval = lru_on_removal;
    cfg.cBuckets = 8;
    void *cache = NULL;
    CHECK(pCreate(&cfg, &cache) && cache != NULL, "I_CryptCreateLruCache");
    if (!cache) return;

    BYTE k1[] = "key1", k2[] = "key2";
    CRYPT_BLOB_ b1 = { 4, k1 }, b2 = { 4, k2 };
    void *e1 = NULL, *e2 = NULL;
    CHECK(pCreateE(cache, &b1, (void *)0x11, &e1) && pInsert(e1, NULL), "insert e1");
    if (e1) pRel(e1);
    CHECK(pCreateE(cache, &b2, (void *)0x22, &e2) && pInsert(e2, NULL), "insert e2");
    if (e2) pRel(e2);

    HANDLE entered = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE block = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 4; i++) {
        lru_walk_ctx ctx = { pWalk, cache, entered, block };
        HANDLE th = CreateThread(NULL, 0, lru_walk_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "lru walk CreateThread %d", i);
        if (!th) break;
        CHECK(WaitForSingleObject(entered, 5000) == WAIT_OBJECT_0, "lru walk entered %d", i);
        CHECK(TerminateThread(th, 0xA121u), "lru walk TerminateThread %d", i);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "lru walk join %d", i);
        CloseHandle(th);
    }
    pFree(cache, 0, NULL);
    CHECK(g_lru_removed == 2, "lru on_removal count=%ld want 2", (long)g_lru_removed);
    CloseHandle(entered);
    CloseHandle(block);
}

/* 2b. ETW ProcessTrace real-time session TerminateThread */
typedef struct {
    ULONG BufferSize;
    ULONG ProviderId;
    ULONG64 HistoricalContext;
    LARGE_INTEGER TimeStamp;
    GUID Guid;
    ULONG ClientContext;
    ULONG Flags;
} WNODE_HDR_;

typedef struct {
    WNODE_HDR_ Wnode;
    ULONG BufferSize;
    ULONG MinimumBuffers;
    ULONG MaximumBuffers;
    ULONG MaximumFileSize;
    ULONG LogFileMode;
    ULONG FlushTimer;
    ULONG EnableFlags;
    LONG AgeLimit;
    ULONG NumberOfBuffers;
    ULONG FreeBuffers;
    ULONG EventsLost;
    ULONG BuffersWritten;
    ULONG LogBuffersLost;
    ULONG RealTimeBuffersLost;
    HANDLE LoggerThreadId;
    ULONG LogFileNameOffset;
    ULONG LoggerNameOffset;
} ETW_PROPS_;

typedef struct {
    ETW_PROPS_ p;
    WCHAR name[64];
} ETW_PROPS_BUF_;

typedef struct {
    WCHAR *LogFileName;
    WCHAR *LoggerName;
    LONGLONG CurrentTime;
    ULONG BuffersRead;
    ULONG ProcessTraceMode;
    BYTE CurrentEvent[160];
    BYTE LogfileHeader[280];
    void *BufferCallback;
    ULONG BufferSize;
    ULONG Filled;
    ULONG EventsLost;
    void *EventCallback;
    ULONG IsKernelTrace;
    void *Context;
} ETW_LOGFILEW_;

typedef ULONG (WINAPI *fn_StartTraceW)(ULONG64 *, const WCHAR *, void *);
typedef ULONG (WINAPI *fn_ControlTraceW)(ULONG64, const WCHAR *, void *, ULONG);
typedef ULONG64 (WINAPI *fn_OpenTraceW)(void *);
typedef ULONG (WINAPI *fn_ProcessTrace)(ULONG64 *, ULONG, void *, void *);
typedef ULONG (WINAPI *fn_CloseTrace)(ULONG64);

typedef struct {
    fn_ProcessTrace proc_fn;
    ULONG64 htrace;
    HANDLE ready;
} etw_ctx;

static DWORD WINAPI etw_proc_thread(void *p)
{
    etw_ctx *c = (etw_ctx *)p;
    SetEvent(c->ready);
    c->proc_fn(&c->htrace, 1, NULL, NULL);
    return 0;
}

static void test_h46_apc12_etw_processtrace(void)
{
    HMODULE adv = LoadLibraryW(L"advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary advapi32");
    if (!adv) return;
    fn_StartTraceW pStart = (fn_StartTraceW)GetProcAddress(adv, "StartTraceW");
    fn_ControlTraceW pCtrl = (fn_ControlTraceW)GetProcAddress(adv, "ControlTraceW");
    fn_OpenTraceW pOpen = (fn_OpenTraceW)GetProcAddress(adv, "OpenTraceW");
    fn_ProcessTrace pProc = (fn_ProcessTrace)GetProcAddress(adv, "ProcessTrace");
    fn_CloseTrace pClose = (fn_CloseTrace)GetProcAddress(adv, "CloseTrace");
    CHECK(pStart && pCtrl && pOpen && pProc && pClose, "resolve ETW exports");
    if (!pStart || !pCtrl || !pOpen || !pProc || !pClose) return;

    static const WCHAR kSessName[] = L"TitaniaH46Apc12EtwSess";
    ETW_PROPS_BUF_ pb;
    memset(&pb, 0, sizeof pb);
    pb.p.Wnode.BufferSize = sizeof pb;
    pb.p.Wnode.Flags = 0x00020000u; /* WNODE_FLAG_TRACED_GUID */
    pb.p.LogFileMode = 0x00000100u; /* EVENT_TRACE_REAL_TIME_MODE */
    pb.p.LoggerNameOffset = (ULONG)offsetof(ETW_PROPS_BUF_, name);
    ULONG64 hsess = 0;
    ULONG rc = pStart(&hsess, kSessName, &pb);
    CHECK(rc == ERROR_SUCCESS, "StartTraceW rc=%lu", (unsigned long)rc);
    if (rc != ERROR_SUCCESS) return;

    ETW_LOGFILEW_ lf;
    memset(&lf, 0, sizeof lf);
    lf.LoggerName = (WCHAR *)kSessName;
    lf.ProcessTraceMode = 0x00000100u; /* PROCESS_TRACE_MODE_REAL_TIME */
    ULONG64 htr = pOpen(&lf);
    CHECK(htr != (ULONG64)-1 && htr != 0, "OpenTraceW failed");
    if (htr != (ULONG64)-1 && htr != 0) {
        HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
        for (int i = 0; i < 3; i++) {
            etw_ctx ec = { pProc, htr, ready };
            HANDLE th = CreateThread(NULL, 0, etw_proc_thread, &ec, 0, NULL);
            CHECK(th != NULL, "etw CreateThread %d", i);
            if (!th) break;
            CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "etw ready %d", i);
            Sleep(20);
            CHECK(TerminateThread(th, 0xA122u), "etw TerminateThread %d", i);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "etw join %d", i);
            CloseHandle(th);
        }
        CloseHandle(ready);
        ULONG crc = pClose(htr);
        CHECK(crc == ERROR_SUCCESS || crc == ERROR_CTX_CLOSE_PENDING, "CloseTrace rc=%lu", (unsigned long)crc);
    }
    memset(&pb, 0, sizeof pb);
    pb.p.Wnode.BufferSize = sizeof pb;
    pb.p.LoggerNameOffset = (ULONG)offsetof(ETW_PROPS_BUF_, name);
    CHECK(pCtrl(hsess, NULL, &pb, 1 /* EVENT_TRACE_CONTROL_STOP */) == ERROR_SUCCESS, "ControlTraceW STOP");
}

/* 2c. user32 WH_KEYBOARD_LL stalled hook + SendInput TerminateThread */
static LRESULT CALLBACK ll_kb_proc(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

typedef struct {
    HANDLE ready;
    HANDLE release;
    HHOOK hh;
} ll_owner_ctx;

static DWORD WINAPI ll_owner_thread(void *p)
{
    ll_owner_ctx *c = (ll_owner_ctx *)p;
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    c->hh = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kb_proc, GetModuleHandleW(NULL), 0);
    SetEvent(c->ready);
    /* Intentionally stall without pumping messages so SendInput waits in ll_invoke_body */
    WaitForSingleObject(c->release, 5000);
    if (c->hh) UnhookWindowsHookEx(c->hh);
    return 0;
}

static DWORD WINAPI ll_sender_thread(void *p)
{
    HANDLE ready = (HANDLE)p;
    SetEvent(ready);
    INPUT inp;
    memset(&inp, 0, sizeof inp);
    inp.type = INPUT_KEYBOARD;
    inp.ki.wVk = VK_SHIFT;
    SendInput(1, &inp, sizeof inp);
    return 0;
}

static void test_h46_apc12_ll_hook(void)
{
    HANDLE oready = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE orel = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE sready = CreateEventW(NULL, FALSE, FALSE, NULL);
    ll_owner_ctx oc = { oready, orel, NULL };
    HANDLE oth = CreateThread(NULL, 0, ll_owner_thread, &oc, 0, NULL);
    CHECK(oth != NULL, "ll owner CreateThread");
    if (oth) {
        CHECK(WaitForSingleObject(oready, 5000) == WAIT_OBJECT_0, "ll owner ready");
        CHECK(oc.hh != NULL, "SetWindowsHookExW(WH_KEYBOARD_LL)");
        if (oc.hh) {
            for (int i = 0; i < 3; i++) {
                HANDLE sth = CreateThread(NULL, 0, ll_sender_thread, sready, 0, NULL);
                CHECK(sth != NULL, "ll sender CreateThread %d", i);
                if (!sth) break;
                CHECK(WaitForSingleObject(sready, 5000) == WAIT_OBJECT_0, "ll sender ready %d", i);
                Sleep(20);
                CHECK(TerminateThread(sth, 0xA123u), "ll sender TerminateThread %d", i);
                CHECK(WaitForSingleObject(sth, 5000) == WAIT_OBJECT_0, "ll sender join %d", i);
                CloseHandle(sth);
            }
        }
        SetEvent(orel);
        CHECK(WaitForSingleObject(oth, 5000) == WAIT_OBJECT_0, "ll owner join");
        CloseHandle(oth);
    }
    CloseHandle(oready);
    CloseHandle(orel);
    CloseHandle(sready);
}

/* ================================================================== 3. H46-SPN-10: Cross-process SHM ClipCursor spinlock */

typedef struct {
    int id;
    int iters;
    int ok_count;
} clip_ctx;

static DWORD WINAPI clip_hammer_thread(void *p)
{
    clip_ctx *c = (clip_ctx *)p;
    int ok = 0;
    for (int i = 0; i < c->iters; i++) {
        RECT r = { 10 + (c->id & 3) * 10, 10 + (i & 7) * 5, 200 + (c->id & 3) * 10, 200 + (i & 7) * 5 };
        if (ClipCursor(&r)) ok++;
        if ((i & 7) == 7) ClipCursor(NULL);
    }
    c->ok_count = ok;
    return 0;
}

static int run_clip_child(int iters)
{
    HANDLE ths[4];
    clip_ctx ctxs[4];
    for (int i = 0; i < 4; i++) {
        ctxs[i].id = i + 4;
        ctxs[i].iters = iters;
        ctxs[i].ok_count = 0;
        ths[i] = CreateThread(NULL, 0, clip_hammer_thread, &ctxs[i], 0, NULL);
    }
    WaitForMultipleObjects(4, ths, TRUE, 10000);
    int fail = 0;
    for (int i = 0; i < 4; i++) {
        if (ctxs[i].ok_count != iters) fail++;
        if (ths[i]) CloseHandle(ths[i]);
    }
    return fail ? 2 : 0;
}

static void test_h46_spn10_shm_clip(void)
{
    WCHAR exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (!n || n >= MAX_PATH) return;

    /* (a) Multi-process + multi-thread heavy ClipCursor contention */
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --clip-child 150", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL spawned = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "CreateProcessW clip child gle=%lu", (unsigned long)GetLastError());

    HANDLE ths[4];
    clip_ctx ctxs[4];
    for (int i = 0; i < 4; i++) {
        ctxs[i].id = i;
        ctxs[i].iters = 150;
        ctxs[i].ok_count = 0;
        ths[i] = CreateThread(NULL, 0, clip_hammer_thread, &ctxs[i], 0, NULL);
    }
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 10000) == WAIT_OBJECT_0, "parent clip threads join");
    for (int i = 0; i < 4; i++) {
        CHECK(ctxs[i].ok_count == 150, "parent clip thread %d ok=%d/150", i, ctxs[i].ok_count);
        if (ths[i]) CloseHandle(ths[i]);
    }
    if (spawned) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "clip child join");
        DWORD ec = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0, "clip child exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* (b) Abrupt TerminateProcess of a contending child -> stale-owner recovery + exact final ClipCursor */
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --clip-child 2000000", exe);
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    spawned = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "CreateProcessW kill-child");
    if (spawned) {
        Sleep(25);
        CHECK(TerminateProcess(pi.hProcess, 0x510u), "TerminateProcess kill-child");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "kill-child join");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Verify parent ClipCursor still updates SHM cleanly and promptly */
    DWORD t0 = GetTickCount();
    RECT want = { 33, 44, 177, 188 };
    RECT got = { 0, 0, 0, 0 };
    CHECK(ClipCursor(&want), "final ClipCursor(&want)");
    CHECK(GetClipCursor(&got), "final GetClipCursor");
    DWORD dt = GetTickCount() - t0;
    CHECK(got.left == want.left && got.top == want.top && got.right == want.right && got.bottom == want.bottom,
          "final clip rect=(%ld,%ld,%ld,%ld) want (33,44,177,188)",
          (long)got.left, (long)got.top, (long)got.right, (long)got.bottom);
    CHECK(dt < 2000, "final ClipCursor took %lu ms", (unsigned long)dt);
    CHECK(ClipCursor(NULL), "restore ClipCursor(NULL)");
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--clip-child") == 0) {
        int iters = atoi(argv[2]);
        if (iters <= 0) iters = 100;
        return run_clip_child(iters);
    }

    test_h46_apc08_suspend_brackets();
    test_h46_apc12_crypt32_lru();
    test_h46_apc12_etw_processtrace();
    test_h46_apc12_ll_hook();
    test_h46_spn10_shm_clip();

    printf("passed=%d failed=%d\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H46_P2_APC08_12_SPN_1440 OK\n");
    return g_fail ? 1 : 0;
}

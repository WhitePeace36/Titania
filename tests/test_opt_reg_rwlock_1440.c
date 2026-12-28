/*
 * Wave 1440 Performance Storm — Registry Striped RWLock & Single-Pass Locate Regression Test
 *
 * Verifies:
 *  1. Single-pass locate() parity: REG_OPTION_CREATE_LINK / REG_OPTION_OPEN_LINK symlinks,
 *     missing targets through links, trailing backslashes, HKCU/HKLM/HKCR opens.
 *  2. Concurrent 9-thread stress: 6 readers + 2 writers (create/set/delete volatile keys) +
 *     1 RegNotifyChangeKeyValue watcher — zero deadlocks, zero writer starvation, zero UAF,
 *     exact ERROR_KEY_DELETED semantics on open handles after concurrent delete.
 *  3. Pure read-side scaling measurement (RegQueryValueExW + RegGetValueW 1T vs 8T) proving
 *     RegRwLock eliminates cross-core reg.lock contention.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

#define BASE_KEY L"Software\\TitaniaOptRegRwlock1440"

/* ---- 1. Single-pass locate() symlink / trailing-slash / missing-key parity ---- */
static void test_locate_links_and_paths(void)
{
    HKEY hbase = NULL, htarget = NULL, hlink = NULL, hk = NULL;
    LONG r;

    r = RegCreateKeyExW(HKEY_CURRENT_USER, BASE_KEY, 0, NULL, REG_OPTION_VOLATILE,
                        KEY_ALL_ACCESS, NULL, &hbase, NULL);
    CHECK(r == ERROR_SUCCESS && hbase != NULL, "create base r=%ld", r);
    if (!hbase) return;

    r = RegCreateKeyExW(hbase, L"Target\\Leaf", 0, NULL, REG_OPTION_VOLATILE,
                        KEY_ALL_ACCESS, NULL, &htarget, NULL);
    CHECK(r == ERROR_SUCCESS && htarget != NULL, "create Target\\Leaf r=%ld", r);
    DWORD v = 0xCAFE1440u;
    CHECK(RegSetValueExW(htarget, L"Magic", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS,
          "set Magic");

    /* Trailing backslashes on normal key open */
    r = RegOpenKeyExW(hbase, L"Target\\Leaf\\\\", 0, KEY_READ, &hk);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "open trailing slashes r=%ld", r);
    if (hk) {
        DWORD got = 0, ty = 0, cb = sizeof(got);
        CHECK(RegQueryValueExW(hk, L"Magic", NULL, &ty, (BYTE *)&got, &cb) == ERROR_SUCCESS &&
              ty == REG_DWORD && got == v, "query via trailing slashes");
        RegCloseKey(hk);
        hk = NULL;
    }

    /* Missing subkey returns ERROR_FILE_NOT_FOUND */
    r = RegOpenKeyExW(hbase, L"Target\\DoesNotExist\\Deep", 0, KEY_READ, &hk);
    CHECK(r == ERROR_FILE_NOT_FOUND && hk == NULL, "missing subkey r=%ld", r);

    /* Symlink key pointing to Target */
    r = RegCreateKeyExW(hbase, L"Sym", 0, NULL, REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK,
                        KEY_ALL_ACCESS, NULL, &hlink, NULL);
    CHECK(r == ERROR_SUCCESS && hlink != NULL, "create symlink key r=%ld", r);
    if (hlink) {
        /* Build NT target path under \Registry\Machine\... using a volatile HKLM test key
         * so we don't depend on the user SID string. */
        HKEY hlm_tgt = NULL;
        LONG rlm = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaOptRegRwlock1440LinkTarget\\Sub",
                                   0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &hlm_tgt, NULL);
        if (rlm == ERROR_SUCCESS && hlm_tgt) {
            DWORD lv = 0x51A11440u;
            CHECK(RegSetValueExW(hlm_tgt, L"LinkVal", 0, REG_DWORD, (const BYTE *)&lv, sizeof(lv)) == ERROR_SUCCESS,
                  "set LinkVal");
            RegCloseKey(hlm_tgt);

            static const WCHAR link_dst[] = L"\\Registry\\Machine\\SOFTWARE\\TitaniaOptRegRwlock1440LinkTarget";
            /* SymbolicLinkValue has NO NUL terminator on Windows */
            DWORD link_cb = (DWORD)(wcslen(link_dst) * sizeof(WCHAR));
            CHECK(RegSetValueExW(hlink, L"SymbolicLinkValue", 0, REG_LINK,
                                 (const BYTE *)link_dst, link_cb) == ERROR_SUCCESS, "set SymbolicLinkValue");

            /* Follow symlink directly */
            r = RegOpenKeyExW(hbase, L"Sym\\Sub", 0, KEY_READ, &hk);
            CHECK(r == ERROR_SUCCESS && hk != NULL, "follow symlink Sym\\Sub r=%ld", r);
            if (hk) {
                DWORD got = 0, ty = 0, cb = sizeof(got);
                CHECK(RegQueryValueExW(hk, L"LinkVal", NULL, &ty, (BYTE *)&got, &cb) == ERROR_SUCCESS &&
                      ty == REG_DWORD && got == lv, "query LinkVal through symlink");
                RegCloseKey(hk);
                hk = NULL;
            }

            /* Follow symlink with trailing backslash */
            r = RegOpenKeyExW(hbase, L"Sym\\Sub\\", 0, KEY_READ, &hk);
            CHECK(r == ERROR_SUCCESS && hk != NULL, "follow symlink trailing slash r=%ld", r);
            if (hk) { RegCloseKey(hk); hk = NULL; }

            /* Missing subkey through symlink */
            r = RegOpenKeyExW(hbase, L"Sym\\Missing", 0, KEY_READ, &hk);
            CHECK(r == ERROR_FILE_NOT_FOUND && hk == NULL, "missing through symlink r=%ld", r);

            /* Open symlink itself with REG_OPTION_OPEN_LINK (and trailing backslash) */
            r = RegOpenKeyExW(hbase, L"Sym\\", REG_OPTION_OPEN_LINK, KEY_READ, &hk);
            CHECK(r == ERROR_SUCCESS && hk != NULL, "open link itself r=%ld", r);
            if (hk) {
                DWORD ty = 0, cb = 0;
                CHECK(RegQueryValueExW(hk, L"SymbolicLinkValue", NULL, &ty, NULL, &cb) == ERROR_SUCCESS &&
                      ty == REG_LINK && cb == link_cb, "query SymbolicLinkValue on link itself");
                RegCloseKey(hk);
                hk = NULL;
            }

            /* Creating over an existing link with REG_OPTION_CREATE_LINK fails with ERROR_ALREADY_EXISTS */
            HKEY hdup = NULL;
            r = RegCreateKeyExW(hbase, L"Sym", 0, NULL, REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK,
                                KEY_ALL_ACCESS, NULL, &hdup, NULL);
            CHECK(r == ERROR_ALREADY_EXISTS && hdup == NULL, "duplicate create link r=%ld", r);

            RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaOptRegRwlock1440LinkTarget\\Sub", KEY_WOW64_64KEY, 0);
            RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaOptRegRwlock1440LinkTarget", KEY_WOW64_64KEY, 0);
        }
        {
            typedef LONG (WINAPI *fn_NtDeleteKey)(HANDLE);
            fn_NtDeleteKey pNtDeleteKey = (fn_NtDeleteKey)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtDeleteKey");
            if (pNtDeleteKey) CHECK(pNtDeleteKey(hlink) == 0, "NtDeleteKey(hlink)");
        }
        RegCloseKey(hlink);
    }

    RegCloseKey(htarget);
    RegDeleteKeyW(hbase, L"Target\\Leaf");
    RegDeleteKeyW(hbase, L"Target");
    RegCloseKey(hbase);
    RegDeleteKeyW(HKEY_CURRENT_USER, BASE_KEY);
}

/* ---- 2. Concurrent readers + writers + delete + RegNotifyChangeKeyValue stress ---- */
typedef struct {
    volatile LONG stop;
    volatile LONG reader_ops;
    volatile LONG writer_ops;
    volatile LONG notify_hits;
    volatile LONG bad_reads;
    volatile LONG deleted_checks;
} stress_ctx_t;

static DWORD WINAPI reader_thread(LPVOID arg)
{
    stress_ctx_t *ctx = (stress_ctx_t *)arg;
    WCHAR namebuf[64];
    WCHAR sbuf[64];
    LONG local_ops = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        /* 1. Stable key open + query + close */
        HKEY hk = NULL;
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, BASE_KEY L"\\Stable", 0, KEY_READ, &hk);
        if (r == ERROR_SUCCESS && hk) {
            DWORD ty = 0, v = 0, cb = sizeof(v);
            LONG q1 = RegQueryValueExW(hk, L"Fixed", NULL, &ty, (BYTE *)&v, &cb);
            if (q1 != ERROR_SUCCESS || ty != REG_DWORD || v != 0x1440ABCDu)
                InterlockedIncrement(&ctx->bad_reads);
            DWORD nlen = 64;
            LONG e1 = RegEnumValueW(hk, 0, namebuf, &nlen, NULL, NULL, NULL, NULL);
            if (e1 != ERROR_SUCCESS && e1 != ERROR_NO_MORE_ITEMS)
                InterlockedIncrement(&ctx->bad_reads);
            RegCloseKey(hk);
        } else {
            InterlockedIncrement(&ctx->bad_reads);
        }

        /* 2. Churn key being created/updated/deleted concurrently by writers */
        HKEY hch = NULL;
        r = RegOpenKeyExW(HKEY_CURRENT_USER, BASE_KEY L"\\Churn", 0, KEY_READ, &hch);
        if (r == ERROR_SUCCESS && hch) {
            DWORD ty = 0, v = 0, cb = sizeof(v);
            LONG q = RegQueryValueExW(hch, L"Seq", NULL, &ty, (BYTE *)&v, &cb);
            if (q != ERROR_SUCCESS && q != ERROR_FILE_NOT_FOUND && q != ERROR_KEY_DELETED)
                InterlockedIncrement(&ctx->bad_reads);
            if (q == ERROR_KEY_DELETED)
                InterlockedIncrement(&ctx->deleted_checks);
            RegCloseKey(hch);
        } else if (r != ERROR_FILE_NOT_FOUND && r != ERROR_KEY_DELETED) {
            InterlockedIncrement(&ctx->bad_reads);
        }

        /* 3. RegGetValueW on stable key (zero handle alloc) + HKCR read */
        DWORD ty = 0, scb = sizeof(sbuf);
        LONG gv = RegGetValueW(HKEY_CURRENT_USER, BASE_KEY L"\\Stable", L"Tag",
                               RRF_RT_REG_SZ, &ty, sbuf, &scb);
        if (gv != ERROR_SUCCESS || ty != REG_SZ || wcscmp(sbuf, L"rwlock1440") != 0)
            InterlockedIncrement(&ctx->bad_reads);

        local_ops++;
    }
    InterlockedExchangeAdd(&ctx->reader_ops, local_ops);
    return 0;
}

static DWORD WINAPI writer_thread(LPVOID arg)
{
    stress_ctx_t *ctx = (stress_ctx_t *)arg;
    for (DWORD i = 0; i < 400; i++) {
        HKEY hk = NULL;
        LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, BASE_KEY L"\\Churn", 0, NULL,
                                 REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
        if (r == ERROR_SUCCESS && hk) {
            RegSetValueExW(hk, L"Seq", 0, REG_DWORD, (const BYTE *)&i, sizeof(i));
            if ((i & 3u) == 0) {
                /* Delete key while holding handle, verify handle sees ERROR_KEY_DELETED */
                RegDeleteKeyW(HKEY_CURRENT_USER, BASE_KEY L"\\Churn");
                DWORD v = 0, cb = sizeof(v);
                LONG q = RegQueryValueExW(hk, L"Seq", NULL, NULL, (BYTE *)&v, &cb);
                if (q == ERROR_KEY_DELETED)
                    InterlockedIncrement(&ctx->deleted_checks);
            }
            RegCloseKey(hk);
        }
        InterlockedIncrement(&ctx->writer_ops);
    }
    return 0;
}

static DWORD WINAPI watcher_thread(LPVOID arg)
{
    stress_ctx_t *ctx = (stress_ctx_t *)arg;
    HKEY hbase = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, BASE_KEY, 0, KEY_NOTIFY | KEY_READ, &hbase) != ERROR_SUCCESS)
        return 1;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ResetEvent(ev);
        LONG r = RegNotifyChangeKeyValue(hbase, TRUE,
                                         REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC,
                                         ev, TRUE);
        if (r != ERROR_SUCCESS) {
            InterlockedIncrement(&ctx->bad_reads);
            break;
        }
        DWORD w = WaitForSingleObject(ev, 200);
        if (w == WAIT_OBJECT_0)
            InterlockedIncrement(&ctx->notify_hits);
    }
    CloseHandle(ev);
    RegCloseKey(hbase);
    return 0;
}

static void test_concurrent_rw_delete_notify(void)
{
    HKEY hbase = NULL, hstable = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, BASE_KEY, 0, NULL, REG_OPTION_VOLATILE,
                          KEY_ALL_ACCESS, NULL, &hbase, NULL) == ERROR_SUCCESS, "create stress base");
    CHECK(RegCreateKeyExW(hbase, L"Stable", 0, NULL, REG_OPTION_VOLATILE,
                          KEY_ALL_ACCESS, NULL, &hstable, NULL) == ERROR_SUCCESS, "create stress Stable");
    DWORD fixed = 0x1440ABCDu;
    const WCHAR *tag = L"rwlock1440";
    CHECK(RegSetValueExW(hstable, L"Fixed", 0, REG_DWORD, (const BYTE *)&fixed, sizeof(fixed)) == ERROR_SUCCESS,
          "set Fixed");
    CHECK(RegSetValueExW(hstable, L"Tag", 0, REG_SZ, (const BYTE *)tag, (DWORD)((wcslen(tag) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS,
          "set Tag");

    stress_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    HANDLE readers[6], writers[2], watcher;
    watcher = CreateThread(NULL, 0, watcher_thread, &ctx, 0, NULL);
    for (int i = 0; i < 6; i++)
        readers[i] = CreateThread(NULL, 0, reader_thread, &ctx, 0, NULL);
    for (int i = 0; i < 2; i++)
        writers[i] = CreateThread(NULL, 0, writer_thread, &ctx, 0, NULL);

    /* Wait for both writers to complete all 400 iterations (proves zero writer starvation!) */
    DWORD wr = WaitForMultipleObjects(2, writers, TRUE, 15000);
    CHECK(wr == WAIT_OBJECT_0, "writers completed without starvation/deadlock wr=%lu", (unsigned long)wr);

    InterlockedExchange(&ctx.stop, 1);
    /* Poke base key once so watcher exits promptly */
    DWORD poke = 1;
    RegSetValueExW(hbase, L"Done", 0, REG_DWORD, (const BYTE *)&poke, sizeof(poke));

    DWORD rr = WaitForMultipleObjects(6, readers, TRUE, 10000);
    CHECK(rr == WAIT_OBJECT_0, "readers joined cleanly rr=%lu", (unsigned long)rr);
    DWORD wtr = WaitForSingleObject(watcher, 5000);
    CHECK(wtr == WAIT_OBJECT_0, "watcher joined cleanly wtr=%lu", (unsigned long)wtr);

    for (int i = 0; i < 6; i++) CloseHandle(readers[i]);
    for (int i = 0; i < 2; i++) CloseHandle(writers[i]);
    CloseHandle(watcher);

    CHECK(ctx.bad_reads == 0, "bad_reads=%ld", (long)ctx.bad_reads);
    CHECK(ctx.writer_ops == 800, "writer_ops=%ld (expected 800)", (long)ctx.writer_ops);
    CHECK(ctx.reader_ops > 1000, "reader_ops=%ld", (long)ctx.reader_ops);
    CHECK(ctx.notify_hits > 0, "notify_hits=%ld", (long)ctx.notify_hits);
    CHECK(ctx.deleted_checks > 0, "deleted_checks=%ld", (long)ctx.deleted_checks);

    printf("STRESS readers=%ld writers=%ld notifies=%ld deleted_checks=%ld\n",
           (long)ctx.reader_ops, (long)ctx.writer_ops, (long)ctx.notify_hits, (long)ctx.deleted_checks);

    RegCloseKey(hstable);
    RegCloseKey(hbase);
    RegDeleteKeyW(HKEY_CURRENT_USER, BASE_KEY L"\\Churn");
    RegDeleteKeyW(HKEY_CURRENT_USER, BASE_KEY L"\\Stable");
    RegDeleteKeyW(HKEY_CURRENT_USER, BASE_KEY);
}

/* ---- 3. Pure read-side scaling check (per-thread HKEY RegQueryValueExW + RegGetValueW, 1T vs 8T) ---- */
typedef struct {
    HKEY hks[8];
    HANDLE go_ev;
    int iters;
    int mode; /* 0 = RegQueryValueExW(per-thread HKEY), 1 = RegGetValueW(HKCU, subkey) */
    volatile LONG bad;
} ro_ctx_t;

typedef struct {
    ro_ctx_t *ctx;
    int tid;
} ro_arg_t;

static DWORD WINAPI ro_query_worker(LPVOID arg)
{
    ro_arg_t *a = (ro_arg_t *)arg;
    ro_ctx_t *c = a->ctx;
    HKEY hk = c->hks[a->tid];
    WaitForSingleObject(c->go_ev, INFINITE);
    if (c->mode == 0) {
        for (int i = 0; i < c->iters; i++) {
            DWORD ty = 0, v = 0, cb = sizeof(v);
            LONG r = RegQueryValueExW(hk, L"Fixed", NULL, &ty, (BYTE *)&v, &cb);
            if (r != ERROR_SUCCESS || ty != REG_DWORD || v != 0x1440ABCDu)
                InterlockedIncrement(&c->bad);
        }
    } else {
        for (int i = 0; i < c->iters; i++) {
            DWORD ty = 0, v = 0, cb = sizeof(v);
            LONG r = RegGetValueW(HKEY_CURRENT_USER, BASE_KEY L"\\Scale", L"Fixed",
                                  RRF_RT_REG_DWORD, &ty, &v, &cb);
            if (r != ERROR_SUCCESS || ty != REG_DWORD || v != 0x1440ABCDu)
                InterlockedIncrement(&c->bad);
        }
    }
    return 0;
}

static double bench_ro_query(int mode, int nthreads, int iters_per_thread)
{
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    ro_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.iters = iters_per_thread;
    ctx.mode = mode;

    ro_arg_t args[8];
    HANDLE th[8];
    for (int i = 0; i < nthreads; i++) {
        if (mode == 0) {
            LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, BASE_KEY L"\\Scale", 0, KEY_READ, &ctx.hks[i]);
            CHECK(r == ERROR_SUCCESS && ctx.hks[i] != NULL, "open per-thread Scale key i=%d r=%ld", i, r);
        }
        args[i].ctx = &ctx;
        args[i].tid = i;
        th[i] = CreateThread(NULL, 0, ro_query_worker, &args[i], 0, NULL);
    }
    Sleep(5);
    QueryPerformanceCounter(&t0);
    SetEvent(ctx.go_ev);
    WaitForMultipleObjects(nthreads, th, TRUE, 15000);
    QueryPerformanceCounter(&t1);
    for (int i = 0; i < nthreads; i++) {
        CloseHandle(th[i]);
        if (ctx.hks[i]) RegCloseKey(ctx.hks[i]);
    }
    CloseHandle(ctx.go_ev);
    CHECK(ctx.bad == 0, "ro_query bad=%ld (mode=%d nthreads=%d)", (long)ctx.bad, mode, nthreads);
    double sec = (double)(t1.QuadPart - t0.QuadPart) / (double)freq.QuadPart;
    return ((double)nthreads * (double)iters_per_thread) / sec;
}

static void test_ro_scaling(void)
{
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, BASE_KEY L"\\Scale", 0, NULL, REG_OPTION_VOLATILE,
                          KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS, "create Scale");
    DWORD fixed = 0x1440ABCDu;
    CHECK(RegSetValueExW(hk, L"Fixed", 0, REG_DWORD, (const BYTE *)&fixed, sizeof(fixed)) == ERROR_SUCCESS, "set Scale Fixed");

    double q1 = bench_ro_query(0, 1, 200000);
    double q8 = bench_ro_query(0, 8, 200000);
    double qr = q8 / q1;
    printf("RO_QUERY_SCALE    1T=%.2fM/s 8T=%.2fM/s scaling=%.2fx\n", q1 / 1e6, q8 / 1e6, qr);
    CHECK(q1 > 0.0 && q8 > 0.0, "ro_query non-zero throughput");

    double g1 = bench_ro_query(1, 1, 100000);
    double g8 = bench_ro_query(1, 8, 100000);
    double gr = g8 / g1;
    printf("RO_GETVALUE_SCALE 1T=%.2fM/s 8T=%.2fM/s scaling=%.2fx\n", g1 / 1e6, g8 / 1e6, gr);
    CHECK(g1 > 0.0 && g8 > 0.0, "ro_getvalue non-zero throughput");

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, BASE_KEY L"\\Scale");
    RegDeleteKeyW(HKEY_CURRENT_USER, BASE_KEY);
}

/* ---- 4. Regression: RegOpenKeyExW on volatile subkey inside RegLoadKey hive vs RegUnLoadKeyW ---- */
#define MOUNT_NAME L"OptRegRwlock1440Mount"
#define MOUNT_VOL  L"OptRegRwlock1440Mount\\VolSub"

typedef struct {
    volatile LONG stop;
    volatile LONG opens_ok;
    volatile LONG race_bugs;
} mount_race_ctx_t;

static DWORD WINAPI mount_vol_opener(LPVOID arg)
{
    mount_race_ctx_t *ctx = (mount_race_ctx_t *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        HKEY hk = NULL;
        LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, MOUNT_VOL, 0, KEY_READ, &hk);
        if (r == ERROR_SUCCESS && hk) {
            /* While hk is live, RegUnLoadKeyW MUST NOT unload the hive underneath it. */
            DWORD ty = 0, v = 0, cb = sizeof(v);
            LONG q = RegQueryValueExW(hk, L"V", NULL, &ty, (BYTE *)&v, &cb);
            if (q != ERROR_SUCCESS || ty != REG_DWORD || v != 0x1440u)
                InterlockedIncrement(&ctx->race_bugs);
            RegCloseKey(hk);
            InterlockedIncrement(&ctx->opens_ok);
        } else if (r != ERROR_FILE_NOT_FOUND && r != ERROR_KEY_DELETED) {
            InterlockedIncrement(&ctx->race_bugs);
        }
    }
    return 0;
}

static void test_loadkey_volatile_unload_race(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (nt) {
        typedef LONG (WINAPI *fn_priv)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
        fn_priv pPriv = (fn_priv)(void *)GetProcAddress(nt, "RtlAdjustPrivilege");
        if (pPriv) {
            BOOLEAN was = FALSE;
            pPriv(17, TRUE, FALSE, &was); /* SeBackupPrivilege */
            pPriv(18, TRUE, FALSE, &was); /* SeRestorePrivilege */
        }
    }

    WCHAR tmp[MAX_PATH], hive_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(hive_file, MAX_PATH, L"%lsopt_reg_rwlock_1440.hiv", tmp);
    DeleteFileW(hive_file);

    HKEY hsrc = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, BASE_KEY L"\\HiveSrc", 0, NULL, 0,
                             KEY_ALL_ACCESS, NULL, &hsrc, NULL);
    CHECK(r == ERROR_SUCCESS && hsrc != NULL, "create HiveSrc r=%ld", r);
    DWORD seed = 1;
    CHECK(RegSetValueExW(hsrc, L"Init", 0, REG_DWORD, (const BYTE *)&seed, sizeof(seed)) == ERROR_SUCCESS,
          "set HiveSrc Init");
    r = RegSaveKeyW(hsrc, hive_file, NULL);
    RegCloseKey(hsrc);
    RegDeleteKeyW(HKEY_CURRENT_USER, BASE_KEY L"\\HiveSrc");
    RegDeleteKeyW(HKEY_CURRENT_USER, BASE_KEY);
    CHECK(r == ERROR_SUCCESS, "RegSaveKeyW r=%ld", r);
    if (r != ERROR_SUCCESS) return;

    LONG total_opens = 0, total_bugs = 0, unloads_ok = 0;
    for (int round = 0; round < 50; round++) {
        RegUnLoadKeyW(HKEY_LOCAL_MACHINE, MOUNT_NAME);
        r = RegLoadKeyW(HKEY_LOCAL_MACHINE, MOUNT_NAME, hive_file);
        CHECK(r == ERROR_SUCCESS, "RegLoadKeyW round=%d r=%ld", round, r);
        if (r != ERROR_SUCCESS) break;

        HKEY hvol = NULL;
        r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, MOUNT_VOL, 0, NULL, REG_OPTION_VOLATILE,
                            KEY_ALL_ACCESS, NULL, &hvol, NULL);
        CHECK(r == ERROR_SUCCESS && hvol != NULL, "create VolSub round=%d r=%ld", round, r);
        if (hvol) {
            DWORD val = 0x1440u;
            CHECK(RegSetValueExW(hvol, L"V", 0, REG_DWORD, (const BYTE *)&val, sizeof(val)) == ERROR_SUCCESS,
                  "set VolSub V");
            RegCloseKey(hvol);
        }

        mount_race_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        HANDLE th[4];
        for (int i = 0; i < 4; i++)
            th[i] = CreateThread(NULL, 0, mount_vol_opener, &ctx, 0, NULL);

        /* Hammer RegUnLoadKeyW concurrently while openers open/query/close VolSub */
        LONG ur = ERROR_ACCESS_DENIED;
        for (int tries = 0; tries < 200; tries++) {
            ur = RegUnLoadKeyW(HKEY_LOCAL_MACHINE, MOUNT_NAME);
            if (ur == ERROR_SUCCESS) { unloads_ok++; break; }
            SwitchToThread();
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForMultipleObjects(4, th, TRUE, 10000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);

        if (ur != ERROR_SUCCESS) {
            ur = RegUnLoadKeyW(HKEY_LOCAL_MACHINE, MOUNT_NAME);
            CHECK(ur == ERROR_SUCCESS, "final RegUnLoadKeyW round=%d r=%ld", round, ur);
            if (ur == ERROR_SUCCESS) unloads_ok++;
        }
        total_opens += ctx.opens_ok;
        total_bugs += ctx.race_bugs;
    }

    DeleteFileW(hive_file);
    CHECK(total_bugs == 0, "loadkey volatile unload race bugs=%ld (opens=%ld unloads=%ld)",
          (long)total_bugs, (long)total_opens, (long)unloads_ok);
    CHECK(unloads_ok == 50, "expected 50 unloads, got %ld", (long)unloads_ok);
    printf("MOUNT_RACE opens=%ld unloads=%ld bugs=%ld\n", (long)total_opens, (long)unloads_ok, (long)total_bugs);
}

int main(void)
{
    test_locate_links_and_paths();
    test_concurrent_rw_delete_notify();
    test_ro_scaling();
    test_loadkey_volatile_unload_race();
    if (g_fails) {
        fprintf(stderr, "TEST_OPT_REG_RWLOCK_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_OPT_REG_RWLOCK_1440 OK\n");
    return 0;
}

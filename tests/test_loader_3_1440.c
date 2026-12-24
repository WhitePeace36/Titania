/* The DLL loader (UNL-1, UNL-2, UNL-5, LOAD-4, LOAD-7, LOAD-15, W19-154, NCD-3). What is expected is recorded on Windows 11 26100
 * (run 23: FW 3, FX 1, GG 1; run 24: q1440.u.hdr.*, q1440.u.dll.free_in_*); DLLs are copies of the small ones of test_loader_2. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static char here[MAX_PATH], tmp[MAX_PATH];
static HMODULE copy(const char *from, const char *to, char *path)
{
    char src[MAX_PATH + 40], dst[MAX_PATH + 40];
    snprintf(src, sizeof src, "%s\\%s", here, from);
    snprintf(dst, sizeof dst, "%s\\%s", tmp, to);
    if (!CopyFileA(src, dst, FALSE)) { printf("FAIL: copy %s: %lu\n", dst, GetLastError()); exit(1); }
    if (path) { strcpy(path, dst); return NULL; }
    HMODULE m = LoadLibraryA(dst);
    if (!m) { printf("FAIL: %s: %lu\n", dst, GetLastError()); exit(1); }
    return m;
}
static IMAGE_NT_HEADERS *nt_of(void *m) { return (IMAGE_NT_HEADERS *)((BYTE *)m + ((IMAGE_DOS_HEADER *)m)->e_lfanew); }

/* ---- header ---- */
static BYTE *page;
static DWORD page_size, seen_code, reopen;
static int seen;
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    BYTE *at = (BYTE *)e->ExceptionRecord->ExceptionInformation[1];
    if (at < page || at >= page + page_size) return EXCEPTION_CONTINUE_SEARCH;
    seen++;
    seen_code = e->ExceptionRecord->ExceptionCode;
    if (!reopen) return EXCEPTION_CONTINUE_SEARCH;
    DWORD old;
    VirtualProtect(page, page_size, PAGE_READONLY, &old);
    return EXCEPTION_CONTINUE_EXECUTION;
}
enum { CLOSED, GUARD, E_LFANEW, ZEROED, FILLED };
static void spoil(int how)
{
    DWORD old;
    VirtualProtect(page, page_size, PAGE_READWRITE, &old);
    if (how == E_LFANEW) ((IMAGE_DOS_HEADER *)page)->e_lfanew = 0x7FFFFFF0;
    if (how == ZEROED) memset(page, 0, page_size);
    if (how == FILLED) memset(page, 0xE7, page_size);
    VirtualProtect(page, page_size, how == CLOSED ? PAGE_NOACCESS : how == GUARD ? PAGE_READONLY | PAGE_GUARD : PAGE_READONLY, &old);
    seen = 0; seen_code = 0;
    SetLastError(77);
}
static LONG stop_unload;
static char racer_path[MAX_PATH + 40];
static DWORD WINAPI racer(void *p)
{
    (void)p;
    while (!stop_unload) { HMODULE m = LoadLibraryA(racer_path); if (m) FreeLibrary(m); }
    return 0;
}
static LONG race_faults;
static LONG CALLBACK count_faults(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) InterlockedIncrement(&race_faults);
    return EXCEPTION_CONTINUE_SEARCH;
}
static void header(void)
{
    static const char *const hows[] = { "closed", "guard", "e_lfanew", "zeroed", "filled" };
    char importer[MAX_PATH + 40];
    BYTE saved[4096];
    DWORD old;
    HMODULE m = copy("test_loader_2_dep.dll", "test_loader_2_dep.dll", NULL);
    copy("test_loader_2_dll.dll", "l3_importer.dll", importer);
    void *fn = GetProcAddress(m, "l2_present");
    CHECK(fn && GetProcAddress(m, (LPCSTR)5) == fn, "the function");
    BYTE *exports = (BYTE *)m + nt_of(m)->OptionalHeader.DataDirectory[0].VirtualAddress;
    void *v = AddVectoredExceptionHandler(1, veh);
    page = (BYTE *)m; page_size = 4096;
    memcpy(saved, page, sizeof saved);
    for (int how = CLOSED; how <= FILLED; how++) {
        const DWORD code = how == CLOSED ? EXCEPTION_ACCESS_VIOLATION : how == GUARD ? STATUS_GUARD_PAGE_VIOLATION : 0;
        void *r;
        spoil(how);
        r = GetProcAddress(m, "l2_present");
        CHECK(!r && GetLastError() == 127 && seen == !!code && seen_code == code, "%s, name: %p error %lu, %d x %lx", hows[how], r, GetLastError(), seen, seen_code);
        spoil(how);
        r = GetProcAddress(m, (LPCSTR)5);
        CHECK(!r && GetLastError() == 182 && seen == !!code && seen_code == code, "%s, ordinal: %p error %lu, %d x %lx", hows[how], r, GetLastError(), seen, seen_code);
        spoil(how);
        r = LoadLibraryA(importer);
        CHECK(!r && GetLastError() == 193 && seen == !!code && seen_code == code, "%s, importer: %p error %lu, %d x %lx", hows[how], r, GetLastError(), seen, seen_code);
        VirtualProtect(page, page_size, PAGE_READWRITE, &old);
        memcpy(page, saved, sizeof saved);
        VirtualProtect(page, page_size, PAGE_READONLY, &old);
        CHECK(GetProcAddress(m, "l2_present") == fn, "%s: healed", hows[how]);
    }
    /* the handler opens the page: the answer; the export page's fault, too, comes to the program */
    reopen = 1;
    for (int which = 0; which < 2; which++) for (int how = CLOSED; how <= GUARD; how++) {
        const DWORD code = how == CLOSED ? EXCEPTION_ACCESS_VIOLATION : STATUS_GUARD_PAGE_VIOLATION;
        page = which ? (BYTE *)((UINT_PTR)exports & ~(UINT_PTR)4095) : (BYTE *)m;
        spoil(how);
        CHECK(GetProcAddress(m, "l2_present") == fn && seen == 1 && seen_code == code && GetLastError() == 77, "%d %s, name: error %lu, %d x %lx", which, hows[how], GetLastError(), seen, seen_code);
        spoil(how);
        CHECK(GetProcAddress(m, (LPCSTR)5) == fn && seen == 1 && seen_code == code, "%d %s, ordinal: error %lu, %d x %lx", which, hows[how], GetLastError(), seen, seen_code);
        spoil(how);
        HMODULE i = LoadLibraryA(importer);
        CHECK(i && seen == 1 && seen_code == code, "%d %s, importer: %p error %lu, %d x %lx", which, hows[how], (void *)i, GetLastError(), seen, seen_code);
        if (i) { int (*call)(void) = (void *)GetProcAddress(i, "l2_call"); CHECK(call && call() == 77, "the import"); FreeLibrary(i); }
    }
    RemoveVectoredExceptionHandler(v);

    /* names that are not sorted: the import's hint finds it, as in the PE format; GetProcAddress searches */
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)exports;
    VirtualProtect((void *)((UINT_PTR)exports & ~(UINT_PTR)4095), 4096, PAGE_READWRITE, &old);
    DWORD *names = (DWORD *)((BYTE *)m + ed->AddressOfNames);
    WORD *ords = (WORD *)((BYTE *)m + ed->AddressOfNameOrdinals);
    HMODULE i = LoadLibraryA(importer);
    IMAGE_IMPORT_DESCRIPTOR *d = (void *)((BYTE *)i + nt_of(i)->OptionalHeader.DataDirectory[1].VirtualAddress);
    while (d->Name && strcmp((char *)i + d->Name, "test_loader_2_dep.dll")) d++;
    WORD hint = ((IMAGE_IMPORT_BY_NAME *)((BYTE *)i + ((IMAGE_THUNK_DATA *)((BYTE *)i + d->OriginalFirstThunk))->u1.AddressOfData))->Hint;
    FreeLibrary(i);
    CHECK(hint < ed->NumberOfNames && !strcmp((char *)m + names[hint], "l2_present"), "the hint is %u", hint);
    DWORD all[16]; WORD allo[16], n = (WORD)ed->NumberOfNames;
    memcpy(all, names, n * 4); memcpy(allo, ords, n * 2);
    for (int k = 0, o = n - 1; k < n; k++) if (k != hint) { while (o == hint) o--; names[k] = all[o]; ords[k] = allo[o]; o--; }   /* the others backwards */
    if (GetProcAddress(m, "l2_present")) for (int k = 0; k < n; k++) if (k != hint) { names[k] = all[hint ? 0 : n - 1]; ords[k] = allo[hint ? 0 : n - 1]; }
    i = LoadLibraryA(importer);
    int (*call)(void) = i ? (void *)GetProcAddress(i, "l2_call") : NULL;
    CHECK(call && call() == 77, "names not sorted: %p, error %lu", (void *)i, GetLastError());
    memcpy(names, all, n * 4); memcpy(ords, allo, n * 2);

    /* UNL-5: the handle of a DLL that comes and goes */
    strcpy(racer_path, tmp); strcat(racer_path, "\\l3_racer.dll");
    copy("test_loader_2_dep.dll", "l3_racer.dll", racer_path);
    HMODULE r = LoadLibraryA(racer_path);
    FreeLibrary(r);
    v = AddVectoredExceptionHandler(1, count_faults);
    HANDLE t = CreateThread(NULL, 0, racer, NULL, 0, NULL);
    for (DWORD end = GetTickCount() + 400; GetTickCount() < end && !race_faults; ) GetProcAddress(r, "l2_present");
    stop_unload = 1;
    WaitForSingleObject(t, 20000);
    CHECK(!race_faults, "a fault in GetProcAddress of a DLL that goes");
    RemoveVectoredExceptionHandler(v);
}

/* ---- race ---- */
static HANDLE go, inside, detached;
static LONG calls;
static HMODULE raced;
static int loaded_at_end;
static void note(int id, DWORD reason) { (void)id; if (reason == DLL_PROCESS_DETACH) SetEvent(detached); }
static void one_call(void)
{
    InterlockedIncrement(&calls);
    SetEvent(inside);
    WaitForSingleObject(go, 20000);
    loaded_at_end = GetModuleHandleA("l3_race.dll") == raced;
}
static void CALLBACK work_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; one_call(); }
static void CALLBACK simple_cb(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; one_call(); }
static void CALLBACK timer_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; (void)c; (void)t; one_call(); }
static void CALLBACK wait_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; one_call(); }
static void race_dll(void)
{
    raced = copy("test_loader_2_dep.dll", "l3_race.dll", NULL);
    *(void (**)(int, DWORD))GetProcAddress(raced, "l2_note") = note;
    ResetEvent(go); ResetEvent(inside); ResetEvent(detached);
    calls = 0; loaded_at_end = -1;
}
static BOOL gone(DWORD ms) { return WaitForSingleObject(detached, ms) == WAIT_OBJECT_0; }
static void free_it(const char *what, BOOL holds)
{
    CHECK(FreeLibrary(raced), "%s: FreeLibrary", what);
    CHECK(gone(0) != holds && (GetModuleHandleA("l3_race.dll") != NULL) == holds, "%s: the DLL is %s", what, holds ? "gone" : "still there");
}
static void race(void)
{
    TP_CALLBACK_ENVIRON env;
    PTP_POOL pool = CreateThreadpool(NULL);
    SetThreadpoolThreadMaximum(pool, 1);
    go = CreateEventA(NULL, TRUE, FALSE, NULL); inside = CreateEventA(NULL, FALSE, FALSE, NULL); detached = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int kind = 0; kind < 2; kind++) {   /* a callback that runs: work, simple */
        const char *what = kind ? "a simple callback runs" : "a work callback runs";
        race_dll();
        InitializeThreadpoolEnvironment(&env); SetThreadpoolCallbackPool(&env, pool); SetThreadpoolCallbackLibrary(&env, raced);
        PTP_WORK w = kind ? NULL : CreateThreadpoolWork(work_cb, NULL, &env);
        if (w) SubmitThreadpoolWork(w); else CHECK(TrySubmitThreadpoolCallback(simple_cb, NULL, &env), "submit");
        WaitForSingleObject(inside, 20000);
        free_it(what, TRUE);
        SetEvent(go);
        CHECK(gone(20000) && loaded_at_end == 1, "%s: DETACH after it (%d)", what, loaded_at_end);
        if (w) CloseThreadpoolWork(w);
    }
    {   /* queued behind another one, twice; then cancelled */
        for (int cancel = 0; cancel < 2; cancel++) {
            race_dll();
            InitializeThreadpoolEnvironment(&env); SetThreadpoolCallbackPool(&env, pool);
            PTP_WORK first = CreateThreadpoolWork(work_cb, NULL, &env);
            SetThreadpoolCallbackLibrary(&env, raced);
            PTP_WORK w = CreateThreadpoolWork(work_cb, NULL, &env);
            SubmitThreadpoolWork(first);
            WaitForSingleObject(inside, 20000);
            SubmitThreadpoolWork(w); SubmitThreadpoolWork(w);
            free_it("queued", TRUE);
            if (cancel) {
                WaitForThreadpoolWorkCallbacks(w, TRUE);
                CHECK(gone(20000), "cancelled: the DLL goes");
            }
            SetEvent(go);
            CHECK(gone(20000) && WaitForSingleObject(detached, 0) == WAIT_OBJECT_0, "queued: the DLL goes");
            WaitForThreadpoolWorkCallbacks(first, FALSE); WaitForThreadpoolWorkCallbacks(w, FALSE);
            CHECK(calls == (cancel ? 1 : 3), "queued, cancel %d: %ld calls", cancel, calls);
            calls = 0;
            SubmitThreadpoolWork(w);   /* its DLL is gone */
            WaitForThreadpoolWorkCallbacks(w, FALSE);
            CHECK(!calls, "a callback for a DLL that is gone");
            CloseThreadpoolWork(w); CloseThreadpoolWork(first);
        }
    }
    for (int kind = 0; kind < 3; kind++) {   /* an object, a timer that waits, a wait: hold nothing and are not called after */
        static const char *const whats[] = { "a work object", "a timer", "a wait" };
        race_dll();
        InitializeThreadpoolEnvironment(&env); SetThreadpoolCallbackPool(&env, pool); SetThreadpoolCallbackLibrary(&env, raced);
        HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
        PTP_WORK w = kind == 0 ? CreateThreadpoolWork(work_cb, NULL, &env) : NULL;
        PTP_TIMER t = kind == 1 ? CreateThreadpoolTimer(timer_cb, NULL, &env) : NULL;
        PTP_WAIT a = kind == 2 ? CreateThreadpoolWait(wait_cb, NULL, &env) : NULL;
        LARGE_INTEGER due; due.QuadPart = -500000;   /* 50 ms */
        FILETIME ft = { due.LowPart, (DWORD)due.HighPart };
        SetEvent(go);
        if (t) SetThreadpoolTimer(t, &ft, 0, 0);
        if (a) SetThreadpoolWait(a, e, NULL);
        free_it(whats[kind], FALSE);
        SetEvent(e);
        Sleep(kind ? 120 : 0);
        if (t) { WaitForThreadpoolTimerCallbacks(t, FALSE); CloseThreadpoolTimer(t); }
        if (a) { WaitForThreadpoolWaitCallbacks(a, FALSE); CloseThreadpoolWait(a); }
        if (w) CloseThreadpoolWork(w);
        CHECK(!calls, "%s: called after its DLL has gone", whats[kind]);
        CloseHandle(e);
    }
    {   /* a timer's callback that runs holds it */
        race_dll();
        InitializeThreadpoolEnvironment(&env); SetThreadpoolCallbackPool(&env, pool); SetThreadpoolCallbackLibrary(&env, raced);
        PTP_TIMER t = CreateThreadpoolTimer(timer_cb, NULL, &env);
        FILETIME now = { 0, 0 };
        SetThreadpoolTimer(t, &now, 0, 0);
        WaitForSingleObject(inside, 20000);
        free_it("a timer callback runs", TRUE);
        SetEvent(go);
        CHECK(gone(20000) && loaded_at_end == 1, "a timer callback runs: DETACH after it");
        CloseThreadpoolTimer(t);
    }
    CloseThreadpool(pool);
}

/* ---- self ---- */
typedef struct { ULONG flags; void *full, *base; void *dll; ULONG size; } notif_data;
static int free_in_notification;
static void CALLBACK notification(ULONG reason, const notif_data *d, void *c)
{
    (void)c;
    if (reason == 1 && free_in_notification) { free_in_notification = 0; CHECK(FreeLibrary(d->dll), "FreeLibrary in the notification"); }
}
static void self(void)
{
    char path[MAX_PATH + 40], got[8] = "";
    void *cookie = NULL;
    LONG (WINAPI *reg)(ULONG, void *, void *, void **) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrRegisterDllNotification");
    copy("test_loader_3_dll.dll", "l3_self.dll", path);
    CHECK(!reg(0, (void *)notification, NULL, &cookie), "LdrRegisterDllNotification");
    for (int how = 0; how < 2; how++) {
        if (how) free_in_notification = 1; else SetEnvironmentVariableA("L3_FREE", "1");
        HMODULE m = LoadLibraryA(path);
        CHECK(m != NULL, "%d: LoadLibrary, error %lu", how, GetLastError());
        SetEnvironmentVariableA("L3_FREE", NULL);
        if (!how) { GetEnvironmentVariableA("L3_FREED", got, sizeof got); CHECK(!strcmp(got, "yes"), "FreeLibrary in ATTACH: %s", got); }
        SetLastError(77);
        CHECK(!GetModuleHandleA("l3_self.dll") && GetLastError() == 126, "%d: GetModuleHandle afterwards, error %lu", how, GetLastError());
        m = LoadLibraryA(path);   /* and the next load is a whole one */
        int (*fn)(void) = m ? (void *)GetProcAddress(m, "l3_fn") : NULL;
        CHECK(fn && fn() == 1440, "%d: loaded again: %p", how, (void *)m);
        CHECK(FreeLibrary(m) && !GetModuleHandleA("l3_self.dll"), "%d: freed again", how);
    }
}

/* ---- calls ---- */
static LONG attaches, detaches;
static void count_note(int id, DWORD reason) { (void)id; if (reason == DLL_THREAD_ATTACH) attaches++; if (reason == DLL_THREAD_DETACH) detaches++; }
static DWORD WINAPI nothing(void *p) { (void)p; return 0; }
static void calls_(void)
{
    LONG (WINAPI *ldr)(HMODULE) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrDisableThreadCalloutsForDll");
    for (int with_tls = 0; with_tls < 2; with_tls++) for (int nt = 0; nt < 2; nt++) {
        char name[20];
        snprintf(name, sizeof name, "l3_calls%d%d.dll", with_tls, nt);
        HMODULE m = copy(with_tls ? "test_loader_3_dll.dll" : "test_loader_2_dep.dll", name, NULL);
        CHECK(!nt_of(m)->OptionalHeader.DataDirectory[9].VirtualAddress == !with_tls, "%s: its TLS directory", name);
        *(void (**)(int, DWORD))GetProcAddress(m, with_tls ? "l3_note" : "l2_note") = count_note;
        attaches = detaches = 0;
        CHECK(nt ? !ldr(m) : DisableThreadLibraryCalls(m), "%s: refused", name);
        HANDLE t = CreateThread(NULL, 0, nothing, NULL, 0, NULL);
        WaitForSingleObject(t, 20000); CloseHandle(t);
        CHECK(attaches == with_tls && detaches == with_tls, "%s: %ld and %ld thread calls", name, attaches, detaches);
        FreeLibrary(m);
    }
}

/* ---- delay ---- */
typedef struct { DWORD attrs, dll_name, module_handle, iat, int_, bound_iat, unload_iat, timestamp; } delay_desc;
typedef struct { DWORD size; const delay_desc *desc; void **thunk; LPCSTR dll; struct { BOOL by_name; union { LPCSTR name; DWORD ordinal; } u; } proc; HMODULE mod; void *result; DWORD error; } delay_info;
static struct { delay_desc d; char dll[24]; WORD pad; char name[24]; ULONG_PTR names[2]; void *iat[2]; HMODULE slot; } img;   /* a delay import of this program */
static int asked, sys_asked;
static ULONG reason_was;
static delay_info info_was;
static void *hook_gives;
static void *WINAPI hook(ULONG reason, delay_info *i) { asked++; reason_was = reason; info_was = *i; return hook_gives; }
static void *WINAPI sys_hook(LPCSTR dll, LPCSTR fn) { (void)dll; (void)fn; sys_asked++; return hook_gives; }
static void inside_image(void) {}
static void delay(void)
{
    void *(WINAPI *resolve)(void *, const delay_desc *, void *, void *, void **, ULONG) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ResolveDelayLoadedAPI");
    static const struct { const char *what, *dll, *name; WORD ordinal; DWORD error; } rows[] = {
        { "dll missing", "q1440missing.dll", "Foo", 0, 126 }, { "dll missing by ordinal", "q1440missing.dll", NULL, 7, 126 },
        { "function missing", "version.dll", "Q1440Foo", 0, 127 }, { "ordinal missing", "version.dll", NULL, 4999, 182 }, { "all there", "version.dll", "VerQueryValueA", 0, 0 } };
    BYTE *base = (BYTE *)GetModuleHandleA(NULL);
    void *old = (void *)inside_image, *outside = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose");
#define RVA(x) ((DWORD)((BYTE *)(x) - base))
    for (int k = 0; k < 5; k++) for (int h = 0; h < 6; h++) {   /* no hook, hook NULL, hook function, system hook NULL, system hook function, entry outside */
        const int bad = rows[k].error != 0;
        memset(&img, 0, sizeof img);
        img.d = (delay_desc){ 1, RVA(img.dll), RVA(&img.slot), RVA(img.iat), RVA(img.names), 0, 0, 0 };
        strcpy(img.dll, rows[k].dll);
        if (rows[k].name) { strcpy(img.name, rows[k].name); img.names[0] = RVA(img.name) - 2; }
        else img.names[0] = IMAGE_ORDINAL_FLAG | rows[k].ordinal;
        img.iat[0] = h == 5 ? outside : old;
        hook_gives = h == 2 || h == 4 ? (void *)nothing : NULL;
        for (int again = 0; again < 2; again++) {
            asked = sys_asked = 0;
            SetLastError(77);
            void *r = resolve(base, &img.d, h == 1 || h == 2 ? (void *)hook : NULL, h == 3 || h == 4 ? (void *)sys_hook : NULL, img.iat, 0);
            const DWORD e = GetLastError();
            void *want = h == 5 ? outside : bad ? hook_gives : (void *)GetProcAddress(GetModuleHandleA(rows[k].dll), rows[k].name);
            const int resolved = again && rows[k].error == 182 && hook_gives;   /* written the first time: not asked again */
            CHECK(r == want && e == 77, "%s, %d: %p, wanted %p, error %lu", rows[k].what, h, r, want, e);
            CHECK(img.iat[0] == (h == 5 ? outside : !bad || (rows[k].error == 182 && hook_gives) ? want : old), "%s, %d: the entry is %p", rows[k].what, h, img.iat[0]);
            CHECK(asked == (bad && (h == 1 || h == 2)) && sys_asked == (bad && (h == 3 || h == 4)), "%s, %d, %d: asked %d and %d times", rows[k].what, h, resolved, asked, sys_asked);
            CHECK(!img.slot == (h == 5 || rows[k].error == 126), "%s, %d: module %p", rows[k].what, h, (void *)img.slot);
            if (asked) CHECK(reason_was == 4 && info_was.error == rows[k].error && info_was.mod == img.slot && info_was.thunk == img.iat && info_was.desc == &img.d,
                             "%s, %d: reason %lu error %lu module %p", rows[k].what, h, reason_was, info_was.error, (void *)info_was.mod);
        }
        if (img.slot) FreeLibrary(img.slot);
    }
}

/* ---- path ---- */
static void path(void)
{
    char p[MAX_PATH + 40], q[MAX_PATH + 40], other[MAX_PATH + 40], sys[MAX_PATH];
    HMODULE m = copy("test_loader_2_dep.dll", "l3_path.dll", NULL);
    snprintf(p, sizeof p, "%s\\l3_path.dll", tmp);
    CHECK(GetModuleHandleA(p) == m, "its path");
    strcpy(q, p); CharUpperA(q);
    CHECK(GetModuleHandleA(q) == m, "in capitals: %s", q);
    for (char *c = q; *c; c++) if (*c == '\\') *c = '/';
    CHECK(GetModuleHandleA(q) == m, "with slashes: %s", q);
    snprintf(q, sizeof q, "%s\\..\\%s\\l3_path.dll", tmp, strrchr(tmp, '\\') + 1);
    CHECK(GetModuleHandleA(q) == m, "with dots: %s", q);
    snprintf(q, sizeof q, "%s\\l3_path", tmp);
    CHECK(GetModuleHandleA(q) == m, "without .dll");
    /* renamed, and another file in its place: the loaded one still has the name */
    snprintf(other, sizeof other, "%s\\l3_moved.dll", tmp);
    CHECK(MoveFileA(p, other), "MoveFile: %lu", GetLastError());
    CHECK(GetModuleHandleA(p) == m, "renamed: the old path");
    snprintf(q, sizeof q, "%s\\no_folder\\l3_path.dll", tmp);
    CHECK(!GetModuleHandleA(q) && GetLastError() == 126, "another folder: %lu", GetLastError());
    GetSystemDirectoryA(sys, sizeof sys);
    snprintf(q, sizeof q, "%s\\kernel32.dll", sys);
    CHECK(GetModuleHandleA(q) == GetModuleHandleA("kernel32.dll"), "%s", q);
    FreeLibrary(m);
    CHECK(!GetModuleHandleA(p), "freed");
}
static void speed(const char *what, int n)   /* for count_instructions.py */
{
    HMODULE k = GetModuleHandleA("kernel32.dll"), m = copy("test_loader_2_dep.dll", "l3_speed.dll", NULL), crt = GetModuleHandleA("msvcrt.dll");
    char p[MAX_PATH + 40];
    snprintf(p, sizeof p, "%s\\l3_speed.dll", tmp);
    HMODULE big = copy("test_loader_3_dll.dll", "l3_big.dll", NULL);
    for (int i = 0; i < n; i++) switch (what[0]) {
        case 'n': GetProcAddress(m, "l2_present"); break;
        case 'o': GetProcAddress(m, (LPCSTR)5); break;
        case 'b': GetProcAddress(big, "l3_fn"); break;
        case 'k': GetProcAddress(k, "CreateFileW"); break;
        case 'w': GetModuleHandleW(L"l3_speed.dll"); break;
        case 'c': GetModuleHandleW(L"msvcrt.dll"); break;
        case 'p': GetModuleHandleA(p); break;
        case 'l': FreeLibrary(LoadLibraryW(L"l3_speed.dll")); break;
    }
    (void)crt;
}

/* ---- names: where a relative name leads (RUN23 FW 5 and 6; `mark` in the DOS header says which file it is) ---- */
static void put(const char *dir, const char *name, char mark)
{
    static char data[1 << 20];
    char p[MAX_PATH + 40];
    DWORD n = 0;
    snprintf(p, sizeof p, "%s\\test_loader_2_dep.dll", here);
    HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, data, sizeof data, &n, NULL);
    CloseHandle(f);
    data[0x3A] = mark;
    snprintf(p, sizeof p, "%s\\%s\\%s", tmp, dir, name);
    f = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(n && n < sizeof data && WriteFile(f, data, n, &n, NULL), "%s: %lu", p, GetLastError());
    CloseHandle(f);
}
static void names(void)
{
    static const char *const dirs[] = { "prog", "prog\\sub", "cur", "cur\\sub" };
    char p[MAX_PATH + 40], cmd[2 * MAX_PATH], cur[MAX_PATH + 40];
    for (int i = 0; i < 4; i++) { snprintf(p, sizeof p, "%s\\%s", tmp, dirs[i]); CreateDirectoryA(p, NULL); put(dirs[i], "x.dll", i < 2 ? 'p' : 'c'); }
    put("prog", "onlyp.dll", 'p'); put("prog\\sub", "onlyp.dll", 'p'); put("cur", "noext", 'c');
    snprintf(cmd, sizeof cmd, "%s\\test_loader_3_1440.exe", here);
    snprintf(p, sizeof p, "%s\\prog\\names.exe", tmp);
    CHECK(CopyFileA(cmd, p, FALSE), "copy: %lu", GetLastError());
    snprintf(cmd, sizeof cmd, "\"%s\" names_in", p);
    snprintf(cur, sizeof cur, "%s\\cur", tmp);
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    if (!CreateProcessA(p, cmd, NULL, NULL, TRUE, 0, NULL, cur, &si, &pi)) { CHECK(0, "CreateProcess: %lu", GetLastError()); return; }
    WaitForSingleObject(pi.hProcess, 10000);
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0, "the program ended with %lx", code);
}
static void names_in(void)
{
    static const struct { const char *name; int lib, data; } rows[] = {   /* 'p' the program's folder, 'c' the current one, else the error; 0: not asked */
        { "sub\\x.dll", 'p', 'p' }, { "sub/x.dll", 'p', 'p' }, { "sub\\x", 'p', 'p' }, { "sub\\onlyp.dll", 'p', 'p' }, { "sub\\onlyp", 'p', 'p' },
        { ".\\x.dll", 'p', 'c' }, { ".\\x", 'p', 'c' }, { ".\\onlyp.dll", 'p', 2 }, { "..\\cur\\x.dll", 'c', 'c' },
        { "@x.dll", 126, 'c' }, { "@onlyp.dll", 126, 2 }, { "@sub\\x.dll", 'c', 'c' },
        { "*\\x.dll", 'c', 'c' }, { "*\\x", 'c', 'c' }, { "\\\\?\\*\\x", 'c', 'c' }, { "*\\noext", 126, 'c' }, { "x.dll", 'p', 'p' }, { "onlyp", 'p', 'p' },
    };
    char cur[MAX_PATH], n[2 * MAX_PATH];
    GetCurrentDirectoryA(sizeof cur, cur);
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        const char *s = rows[i].name, *star = strchr(s, '*');
        if (*s == '@') snprintf(n, sizeof n, "%c:%s", cur[0], s + 1);
        else if (star) snprintf(n, sizeof n, "%.*s%s%s", (int)(star - s), s, cur, star + 1);
        else snprintf(n, sizeof n, "%s", s);
        for (int how = 0; how < 4; how++) {
            static const DWORD flags[4] = { 0, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE, LOAD_WITH_ALTERED_SEARCH_PATH };
            const int altered = !strncmp(s, "sub\\x", 5) || !strncmp(s, ".\\x", 3) ? 'c' : 0, want = how == 3 ? altered : how ? rows[i].data : rows[i].lib;
            if (!want) continue;
            HMODULE m = LoadLibraryExA(n, NULL, flags[how]);
            const int got = m ? ((const char *)((ULONG_PTR)m & ~(ULONG_PTR)3))[0x3A] : (int)GetLastError();
            CHECK(got == want, "%s, flags %lx: %d (%c), wanted %d", s, flags[how], got, m ? got : '-', want);
            if (m && !how) CHECK(GetModuleHandleA(n) == m, "%s: GetModuleHandle %p, not %p", s, (void *)GetModuleHandleA(n), (void *)m);
            if (m) FreeLibrary(m);
        }
    }
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    char base[MAX_PATH];
    GetModuleFileNameA(NULL, here, sizeof here);
    *strrchr(here, '\\') = 0;
    GetTempPathA(sizeof base, base);
    snprintf(tmp, sizeof tmp, "%sl3_%lu", base, GetCurrentProcessId());
    CreateDirectoryA(tmp, NULL);
    if (!strcmp(what, "header")) header();
    else if (!strcmp(what, "race")) race();
    else if (!strcmp(what, "self")) self();
    else if (!strcmp(what, "calls")) calls_();
    else if (!strcmp(what, "delay")) delay();
    else if (!strcmp(what, "path")) path();
    else if (!strcmp(what, "names")) names();
    else if (!strcmp(what, "names_in")) names_in();
    else if (!strcmp(what, "speed") && argc > 3) speed(argv[2], atoi(argv[3]));
    else { printf("header, race, self, calls, delay, path or names\n"); return 2; }
    printf("LOADER 3 %s %s\n", what, fails ? "FAILED" : "OK");
    return fails != 0;
}

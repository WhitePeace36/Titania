/* Wave 1021, Deep Audit #25 (loader, activation contexts):
 *  1. ActivateActCtx 80 frames deep (past the old fixed 64): every activation succeeds, the TEB's frame chain stays
 *     intact across the stack's growth, and all deactivate in order. A failed activation leaves 0 in the cookie.
 *  2. GetProcAddress on a manually mapped image whose exports forward to a DLL not loaded yet: the target's DllMain
 *     runs, repeated lookups take no new reference (one FreeLibrary unloads it), a missing target gives NULL.
 *  3. Static TLS slots: once they run out, LoadLibrary of one more TLS-using DLL fails with ERROR_NOT_ENOUGH_MEMORY
 *     (it was loaded with its TLS index aliasing the program's block); a freed slot is reused.
 *  4. NtQuerySection on an invalid handle: x64 leaves ReturnLength alone, i386 (WoW64) writes 0 - (24 - 16) as
 *     Win11 26100 does (golden p7.ntinfo.qsec.*.bogus_h_wlen: x64 rl=UNCHANGED, x86 rl=0xfffffff8).
 *  5. ResolveDelayLoadedAPI of a missing export: the failure function keeps ESP balanced on i386 (it pops the
 *     stdcall argument bytes) and gives 0 / ERROR_PROC_NOT_FOUND on both architectures, also under TITANIA_STRICT;
 *     repeated hook calls share one stub per argument byte count.
 *  6. An RtlActivateActivationContextUnsafeFast frame below the stack's growth point: the caller's frame stays in the
 *     TEB's chain with its Previous rebased into the grown stack, and everything unwinds.
 * The same source builds wave_1021_dll.dll (-DWAVE1021_DLL), the forwarders' target; MinGW links a TLS directory
 * into it (tlssup), so its copies are the TLS-using DLLs of 3. Prints WAVE_1021 OK. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#ifdef WAVE1021_DLL
static volatile LONG attached;
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *reserved)
{
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) attached = 1;
    return TRUE;
}
__declspec(dllexport) int w1021_bar(void) { return attached ? 42 : -1; }
#else

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

struct rtl_frame { struct rtl_frame *Previous; void *ActivationContext; ULONG Flags; };

static void test_actctx_depth(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    snprintf(path, sizeof path, "%swave1021.manifest", dir);
    static const char manifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"Titania.Wave1021\" version=\"1.0.0.0\"/></assembly>\n";
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD wr = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, manifest, sizeof manifest - 1, &wr, NULL));
    CloseHandle(f);
    ACTCTXA ac = { sizeof ac };
    ac.lpSource = path;
    HANDLE h = CreateActCtxA(&ac);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;

    enum { DEPTH = 80 };
    ULONG_PTR cookies[DEPTH];
    int n = 0;
    for (; n < DEPTH; n++) {
        cookies[n] = 0;
        if (!ActivateActCtx(h, &cookies[n])) break;
    }
    CHECK(n == DEPTH);
    HANDLE cur = NULL;
    CHECK(GetCurrentActCtx(&cur) && cur == h);
    if (cur) ReleaseActCtx(cur);
    /* TEB.ActivationContextStackPointer->ActiveFrame: one frame per activation, linked through the grown stack */
    void *stk = *(void **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x2c8 : 0x1a8));
    const struct rtl_frame *fr = stk ? *(struct rtl_frame **)stk : NULL;
    int chain = 0, other = 0;
    for (; fr && chain < 4 * DEPTH; fr = fr->Previous, chain++) if (fr->ActivationContext != h) other++;
    CHECK(chain == n && !other);
    int bad = 0;
    while (n > 0) if (!DeactivateActCtx(0, cookies[--n])) bad++;
    CHECK(!bad);
    cur = (HANDLE)1;
    CHECK(GetCurrentActCtx(&cur) && cur == NULL);
    stk = *(void **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x2c8 : 0x1a8));
    CHECK(stk && !*(void **)stk);

    /* a failed activation writes 0 (a caller that deactivates it anyway makes a no-op call, not one on stack garbage).
     * Titania-only: Windows does not look the handle up and faults on it */
    ULONG_PTR ck = (ULONG_PTR)0xdeadbeef;
    SetLastError(0);
    CHECK(!ActivateActCtx((HANDLE)(ULONG_PTR)0x12345670, &ck) && GetLastError() == ERROR_INVALID_PARAMETER && ck == 0);
    CHECK(DeactivateActCtx(0, ck));
    SetLastError(0);
    CHECK(!ActivateActCtx(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    ReleaseActCtx(h);
    DeleteFileA(path);
}

/* frame 16 (the stack's first capacity) is the caller's own UnsafeFast frame; 2 more activations grow the stack: the
 * caller's frame keeps its place in the chain, its Previous moved into the grown stack (else it reads freed memory) */
struct caller_frame { SIZE_T Size; ULONG Format; struct rtl_frame Frame; void *Extra[4]; };
#ifdef _WIN64
typedef struct rtl_frame *(WINAPI *uf_act_t)(struct caller_frame *, HANDLE);
typedef void (WINAPI *uf_deact_t)(struct caller_frame *);
#else
typedef struct rtl_frame *(__fastcall *uf_act_t)(struct caller_frame *, HANDLE);
typedef void (__fastcall *uf_deact_t)(struct caller_frame *);
#endif
static void test_actctx_unsafe_fast_growth(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    uf_act_t act = (uf_act_t)(void *)GetProcAddress(nt, "RtlActivateActivationContextUnsafeFast");
    uf_deact_t deact = (uf_deact_t)(void *)GetProcAddress(nt, "RtlDeactivateActivationContextUnsafeFast");
    CHECK(act && deact);
    if (!act || !deact) return;
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    snprintf(path, sizeof path, "%swave1021uf.manifest", dir);
    static const char manifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"Titania.Wave1021uf\" version=\"1.0.0.0\"/></assembly>\n";
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD wr = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, manifest, sizeof manifest - 1, &wr, NULL));
    CloseHandle(f);
    ACTCTXA ac = { sizeof ac };
    ac.lpSource = path;
    HANDLE h = CreateActCtxA(&ac);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) { DeleteFileA(path); return; }

    ULONG_PTR ck[17] = { 0 };
    int n = 0;
    for (; n < 15; n++) if (!ActivateActCtx(h, &ck[n])) break;
    CHECK(n == 15);
    struct caller_frame cf;
    memset(&cf, 0, sizeof cf);
    cf.Size = sizeof cf;
    cf.Format = 1;   /* RTL_CALLER_ALLOCATED_ACTIVATION_CONTEXT_STACK_FRAME_FORMAT_WHISTLER */
    CHECK(act(&cf, h) == &cf.Frame);
    CHECK(cf.Frame.Previous != NULL);
    for (int i = 15; i < 17; i++) if (ActivateActCtx(h, &ck[i])) n++;
    CHECK(n == 17);
    void *stk = *(void **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x2c8 : 0x1a8));
    const struct rtl_frame *fr = stk ? *(struct rtl_frame **)stk : NULL;
    int chain = 0, other = 0, seen = 0;
    for (; fr && chain < 64; fr = fr->Previous, chain++) {
        if (fr->ActivationContext != h) other++;
        if (fr == &cf.Frame) seen = chain + 1;
    }
    CHECK(chain == 18 && !other && seen == 3);
    int bad = 0;
    for (int i = 16; i >= 15; i--) if (!DeactivateActCtx(0, ck[i])) bad++;
    CHECK(!bad);
    deact(&cf);
    stk = *(void **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x2c8 : 0x1a8));
    CHECK(stk && *(void **)stk == cf.Frame.Previous);   /* the live frame below, not one in the freed stack */
    HANDLE cur = NULL;
    CHECK(GetCurrentActCtx(&cur) && cur == h);
    if (cur) ReleaseActCtx(cur);
    for (int i = 14; i >= 0; i--) if (!DeactivateActCtx(0, ck[i])) bad++;
    CHECK(!bad);
    cur = (HANDLE)1;
    CHECK(GetCurrentActCtx(&cur) && cur == NULL);
    stk = *(void **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x2c8 : 0x1a8));
    CHECK(stk && !*(void **)stk);
    ReleaseActCtx(h);
    DeleteFileA(path);
}

/* a header-only PE whose export directory forwards Foo -> wave_1021_dll.w1021_bar, Ord -> wave_1021_dll.#1 and
 * Zap -> a DLL that does not exist; never registered as a module (a manual mapper's image) */
static BYTE *make_fwd_image(void)
{
    BYTE *b = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!b) return NULL;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + 0x40);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
#endif
    nt->FileHeader.SizeOfOptionalHeader = sizeof nt->OptionalHeader;
    nt->FileHeader.Characteristics = IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x300;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + 0x1000);
    ed->Name = 0x1070;
    ed->Base = 1;
    ed->NumberOfFunctions = ed->NumberOfNames = 3;
    ed->AddressOfFunctions = 0x1040;
    ed->AddressOfNames = 0x1050;
    ed->AddressOfNameOrdinals = 0x1060;
    static const char *const names[3] = { "Foo", "Ord", "Zap" };   /* sorted */
    static const char *const fwds[3] = { "wave_1021_dll.w1021_bar", "wave_1021_dll.#1", "no_such_dll_1021.Bar" };
    for (int i = 0; i < 3; i++) {
        ((DWORD *)(b + 0x1040))[i] = 0x1100 + 0x40 * i;
        ((DWORD *)(b + 0x1050))[i] = 0x1080 + 8 * i;
        ((WORD *)(b + 0x1060))[i] = (WORD)i;
        strcpy((char *)b + 0x1080 + 8 * i, names[i]);
        strcpy((char *)b + 0x1100 + 0x40 * i, fwds[i]);
    }
    strcpy((char *)b + 0x1070, "w1021img.dll");
    return b;
}

static void test_manual_forwarder(void)
{
    CHECK(!GetModuleHandleA("wave_1021_dll.dll"));
    BYTE *img = make_fwd_image();
    CHECK(img != NULL);
    if (!img) return;
    FARPROC p1 = GetProcAddress((HMODULE)img, "Foo");
    FARPROC p2 = GetProcAddress((HMODULE)img, "Foo");
    FARPROC p3 = GetProcAddress((HMODULE)img, "Ord");
    CHECK(p1 && p1 == p2 && p1 == p3);
    HMODULE t = GetModuleHandleA("wave_1021_dll.dll");
    CHECK(t != NULL);
    CHECK(t && GetProcAddress(t, "w1021_bar") == p1);
    if (p1) CHECK(((int (*)(void))p1)() == 42);   /* the target's DllMain ran */
    SetLastError(0);
    CHECK(!GetProcAddress((HMODULE)img, "Zap"));
    CHECK(!GetModuleHandleA("no_such_dll_1021.dll"));
    /* three lookups, one reference: a single FreeLibrary unloads the target */
    if (t) CHECK(FreeLibrary(t));
    CHECK(!GetModuleHandleA("wave_1021_dll.dll"));
    VirtualFree(img, 0, MEM_RELEASE);
}

static void test_tls_slots(void)
{
    char src[MAX_PATH], dir[MAX_PATH], path[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, src, sizeof src);
    char *slash = len ? strrchr(src, '\\') : NULL;
    CHECK(slash != NULL);
    if (!slash) return;
    strcpy(slash + 1, "wave_1021_dll.dll");
    GetTempPathA(sizeof dir, dir);
    enum { MAXD = 70 };
    HMODULE mods[MAXD];
    int n = 0;
    for (; n < MAXD; n++) {
        snprintf(path, sizeof path, "%sw1021_t%02d.dll", dir, n);
        if (!CopyFileA(src, path, FALSE)) { CHECK(!"CopyFile"); break; }
        SetLastError(0);
        mods[n] = LoadLibraryA(path);
        if (!mods[n]) break;
    }
    /* Static TLS grows dynamically past the old 64-slot cap (matching Win11 LdrpAllocateTlsEntry) */
    CHECK(n == MAXD);
    if (n == MAXD) {
        int (*bar0)(void) = (int (*)(void))GetProcAddress(mods[0], "w1021_bar");
        int (*bar63)(void) = (int (*)(void))GetProcAddress(mods[63], "w1021_bar");
        int (*bar_last)(void) = (int (*)(void))GetProcAddress(mods[MAXD - 1], "w1021_bar");
        CHECK(bar0 && bar0() == 42 && bar63 && bar63() == 42 && bar_last && bar_last() == 42);
        /* Unloading a high-slot TLS DLL frees it cleanly and a reload reuses a slot */
        CHECK(FreeLibrary(mods[MAXD - 1]));
        mods[MAXD - 1] = NULL;
        snprintf(path, sizeof path, "w1021_t%02d.dll", MAXD - 1);
        CHECK(!GetModuleHandleA(path));
        snprintf(path, sizeof path, "%sw1021_t%02d.dll", dir, MAXD - 1);
        HMODULE again = LoadLibraryA(path);
        CHECK(again != NULL);
        if (again) { int (*bar)(void) = (int (*)(void))GetProcAddress(again, "w1021_bar"); CHECK(bar && bar() == 42); FreeLibrary(again); }
    }
    for (int i = 0; i < n; i++) if (mods[i]) FreeLibrary(mods[i]);
    for (int i = 0; i < MAXD; i++) {
        snprintf(path, sizeof path, "%sw1021_t%02d.dll", dir, i);
        DeleteFileA(path);
    }
}

/* a delay import the system helper cannot resolve gets DelayLoadFailureHook's function: on i386 it must pop the real
 * stdcall arguments (the program calls it as the import), else every call leaves ESP 4 * nargs off */
#ifndef _WIN64
__attribute__((noinline, noipa)) static int call3_stdcall(void *fn, long *esp_delta)
{
    int r;
    long d;
    __asm__ volatile("movl %%esp, %%edi\n\t"
                     "pushl $3\n\tpushl $2\n\tpushl $1\n\t"
                     "call *%2\n\t"
                     "movl %%edi, %1\n\t"
                     "subl %%esp, %1\n\t"
                     "movl %%edi, %%esp\n\t"
                     : "=a"(r), "=&r"(d) : "r"(fn) : "ecx", "edx", "edi", "memory", "cc");
    *esp_delta = d;
    return r;
}
#endif
struct delay_desc { DWORD attrs, dll_name, module_handle, iat, int_, bound_iat, unload_iat, timestamp; };
typedef void *(WINAPI *rdla_t)(void *, const struct delay_desc *, void *, void *, void **, ULONG);
static void test_delay_failure(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    rdla_t rdla = (rdla_t)(void *)GetProcAddress(kb ? kb : GetModuleHandleA("kernel32.dll"), "ResolveDelayLoadedAPI");
    CHECK(rdla != NULL);
    BYTE *b = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(b != NULL);
    if (!rdla || !b) return;
    struct delay_desc d = { 1 /* RVA based */, 0x100, 0, 0x400, 0x200, 0, 0, 0 };
    strcpy((char *)b + 0x100, "kernel32.dll");
    *(ULONG_PTR *)(b + 0x200) = 0x300;   /* IMAGE_IMPORT_BY_NAME: hint, then a stdcall name with 12 argument bytes */
    strcpy((char *)b + 0x302, "W1021Missing@12");
    void **thunk = (void **)(b + 0x400);
    /* recorded (RUN23 GG 1, q1440.delay.function_missing.*): no hook: NULL; a hook's answer is the result; the entry stays as it is */
    void *hook0 = (void *)GetProcAddress(kb ? kb : GetModuleHandleA("kernel32.dll"), "DelayLoadFailureHook");
    CHECK(rdla(b, &d, NULL, NULL, thunk, 0) == NULL && *thunk == NULL);
    void *f = rdla(b, &d, NULL, hook0, thunk, 0);
    CHECK(f != NULL && *thunk == NULL);
    if (f) {
        SetLastError(0);
#ifdef _WIN64
        CHECK(((int (*)(int, int, int))f)(1, 2, 3) == 0 && GetLastError() == ERROR_PROC_NOT_FOUND);
#else
        long delta = -1;
        CHECK(call3_stdcall(f, &delta) == 0 && delta == 0 && GetLastError() == ERROR_PROC_NOT_FOUND);
#endif
    }
    /* the public hook: same failure function on every call (no stub allocated per call on i386) */
    typedef void *(WINAPI *dlfh_t)(LPCSTR, LPCSTR);
    dlfh_t hook = (dlfh_t)(void *)GetProcAddress(kb ? kb : GetModuleHandleA("kernel32.dll"), "DelayLoadFailureHook");
    CHECK(hook != NULL);
    if (hook) {
        void *h1 = hook("w1021nodll.dll", "W1021Missing@12"), *h2 = hook("w1021nodll.dll", "W1021Other@12");
        CHECK(h1 && h1 == h2);
        for (int i = 0; i < 1000 && h1; i++) if (hook("w1021nodll.dll", "W1021Missing@12") != h1) { CHECK(!"stub per call"); break; }
    }
    CHECK(!rdla(b, &d, NULL, NULL, thunk, 1) && !rdla(NULL, &d, NULL, NULL, thunk, 0));   /* flags, base */
    VirtualFree(b, 0, MEM_RELEASE);
}

typedef LONG (WINAPI *qsec_t)(HANDLE, ULONG, void *, SIZE_T, SIZE_T *);
static void test_query_section(void)
{
    qsec_t q = (qsec_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySection");
    CHECK(q != NULL);
    if (!q) return;
    BYTE buf[128];
    SIZE_T rl = 0;
    CHECK(q((HANDLE)(ULONG_PTR)0xBAD0, 0, buf, sizeof buf, &rl) == (LONG)0xC0000008 /* STATUS_INVALID_HANDLE */);
#ifdef _WIN64
    CHECK(rl == 0);
#else
    CHECK(rl == 0xFFFFFFF8u);   /* WoW64: the 64-bit length (0) less the size difference, as Win11 */
#endif
    rl = 0;
    CHECK(q((HANDLE)(ULONG_PTR)0xBAD0, 0, buf, sizeof buf, NULL) == (LONG)0xC0000008);
    CHECK(q((HANDLE)(ULONG_PTR)0xBAD0, 0xFFFF, buf, sizeof buf, &rl) == (LONG)0xC0000003 /* STATUS_INVALID_INFO_CLASS */ && rl == 0);
}

static DWORD WINAPI actctx_unsafe_fast_growth_thread(LPVOID unused)
{
    (void)unused;
    test_actctx_unsafe_fast_growth();
    return 0;
}

int main(void)
{
    test_actctx_depth();
    test_manual_forwarder();
    test_tls_slots();
    test_query_section();
    test_delay_failure();
    {
        /* Fresh thread so the actctx stack starts at 0 and actually grows past 16 frames */
        HANDLE th = CreateThread(NULL, 0, actctx_unsafe_fast_growth_thread, NULL, 0, NULL);
        CHECK(th != NULL);
        if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
    }
    if (fails) { printf("WAVE_1021 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1021 OK\n");
    return 0;
}
#endif

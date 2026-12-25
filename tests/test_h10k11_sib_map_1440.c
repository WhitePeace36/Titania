/*
 * Regression test for H10K-11-SIB1:
 *   map_image_view() staging into a private anonymous mapping before publishing via mremap
 *   so concurrent VirtualProtect(PAGE_NOACCESS) on the target guest address cannot crash
 *   TEB-less tt-hbroker (or a guest thread under tt_img_hold/tt_nosuspend) inside
 *   fill_image() / tt_builtin_image_view_fill() / apply_image_relocations() / partial memcpy.
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " #cond " -- ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS_           ((NTSTATUS_)0x00000000L)
#define ST_IMAGE_NOT_AT_BASE_ ((NTSTATUS_)0x40000003L)

typedef NTSTATUS_ (WINAPI *fn_NtCreateSection)(HANDLE *, DWORD, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, DWORD, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtUnmapViewOfSection)(HANDLE, void *);

typedef struct {
    DWORD img_size;
    DWORD text_rva;
    DWORD dir_rva;
    DWORD data_rva;
    DWORD data_size;
} pe_rvas_t;

static int parse_pe_rvas(const BYTE *base, pe_rvas_t *out)
{
    memset(out, 0, sizeof *out);
    if (!base) return 0;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    out->img_size = nt->OptionalHeader.SizeOfImage;
    if (nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT)
        out->dir_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (memcmp(sec[i].Name, ".text", 6) == 0) out->text_rva = sec[i].VirtualAddress;
        if (memcmp(sec[i].Name, ".data", 6) == 0) {
            out->data_rva = sec[i].VirtualAddress;
            out->data_size = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        }
    }
    return out->img_size >= 0x2000 && out->text_rva && out->data_rva;
}

typedef struct {
    volatile LONG stop;
    volatile LONG phase;
    volatile LONG pause;
    volatile LONG paused;
    BYTE *hole;
    pe_rvas_t rvas;
    HANDLE started_ev;
} hammer_ctx_t;

static volatile const BYTE *g_probe_addr = NULL;
static volatile LONG g_probe_faults = 0;

static LONG CALLBACK probe_load_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        g_probe_addr != NULL &&
        (const BYTE *)ep->ExceptionRecord->ExceptionInformation[1] == g_probe_addr) {
        InterlockedIncrement(&g_probe_faults);
#ifdef _WIN64
        ep->ContextRecord->Rip += 2;
#else
        ep->ContextRecord->Eip += 2;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static __declspec(noinline) BYTE probe_load_byte(const BYTE *p)
{
    BYTE v = 0;
    __asm__ volatile(".byte 0x8a, 0x01" : "=a"(v) : "c"(p) : "memory");
    return v;
}

static DWORD WINAPI prot_hammer_thread(void *arg)
{
    hammer_ctx_t *c = (hammer_ctx_t *)arg;
    SetEvent(c->started_ev);
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (InterlockedCompareExchange(&c->pause, 0, 0)) {
            InterlockedExchange(&c->paused, 1);
            while (InterlockedCompareExchange(&c->pause, 0, 0) && !InterlockedCompareExchange(&c->stop, 0, 0))
                SwitchToThread();
            InterlockedExchange(&c->paused, 0);
            continue;
        }
        LONG ph = InterlockedCompareExchange(&c->phase, 0, 0);
        if (ph == 1) {
            /* Hammer all non-zero pages (.text, export dir, .data) in one call so H10K-11-SIB1 in
             * map_image_view()->fill_image()->tt_builtin_image_view_fill() is hit directly on both
             * x64 and i386 without touching page 0 (read by hbroker.cpp:1052 on pre-Push-95 base). */
            VirtualProtect(c->hole + 0x1000, c->rvas.img_size - 0x1000, PAGE_NOACCESS, &oldp);
        } else if (ph == 2) {
            /* Partial view (offset = 0x10000): hbroker skips page-0 header read when offset > 0,
             * isolating file_map.cpp's partial-view publish into base. */
            VirtualProtect(c->hole, 0x10000, PAGE_NOACCESS, &oldp);
        }
    }
    return 0;
}

static int run_child_mode(const char *tag)
{
    char n_ready[128], n_phase2[128], n_phase2_ack[128], n_stop[128];
    snprintf(n_ready, sizeof n_ready, "Local\\h10k11sib_ready_%s", tag);
    snprintf(n_phase2, sizeof n_phase2, "Local\\h10k11sib_p2_%s", tag);
    snprintf(n_phase2_ack, sizeof n_phase2_ack, "Local\\h10k11sib_p2ack_%s", tag);
    snprintf(n_stop, sizeof n_stop, "Local\\h10k11sib_stop_%s", tag);

    HANDLE hReady = OpenEventA(EVENT_MODIFY_STATE, FALSE, n_ready);
    HANDLE hP2 = OpenEventA(SYNCHRONIZE, FALSE, n_phase2);
    HANDLE hP2Ack = OpenEventA(EVENT_MODIFY_STATE, FALSE, n_phase2_ack);
    HANDLE hStop = OpenEventA(SYNCHRONIZE, FALSE, n_stop);
    if (!hReady || !hP2 || !hP2Ack || !hStop) return 2;

    pe_rvas_t rvas;
    if (!parse_pe_rvas((const BYTE *)GetModuleHandleW(L"ntdll.dll"), &rvas)) return 3;

    SIZE_T hole_sz = (SIZE_T)((rvas.img_size + 0x1FFFFu) & ~0xFFFFu);
    if (hole_sz < 0x400000u) hole_sz = 0x400000u;
    void *hole = VirtualAlloc(NULL, hole_sz, MEM_RESERVE, PAGE_NOACCESS);
    if (!hole) return 4;

    hammer_ctx_t ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.phase = 1;
    ctx.hole = (BYTE *)hole;
    ctx.rvas = rvas;
    ctx.started_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hHammer = CreateThread(NULL, 0, prot_hammer_thread, &ctx, 0, NULL);
    if (!hHammer) { VirtualFree(hole, 0, MEM_RELEASE); return 5; }
    WaitForSingleObject(ctx.started_ev, 3000);

    VirtualFree(hole, 0, MEM_RELEASE);

    printf("CHILD_INFO %llx %lx\n", (unsigned long long)(uintptr_t)hole, (unsigned long)rvas.img_size);
    fflush(stdout);
    SetEvent(hReady);

    HANDLE waits[2] = { hP2, hStop };
    DWORD wr = WaitForMultipleObjects(2, waits, FALSE, 10000);
    if (wr == WAIT_OBJECT_0) {
        InterlockedExchange(&ctx.phase, 2);
        SetEvent(hP2Ack);
        WaitForSingleObject(hStop, 10000);
    }

    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(hHammer, 3000);
    CloseHandle(hHammer);
    CloseHandle(ctx.started_ev);
    CloseHandle(hReady);
    CloseHandle(hP2);
    CloseHandle(hP2Ack);
    CloseHandle(hStop);
    return 0;
}

static HANDLE create_pe_image_section(fn_NtCreateSection pCreateSec, const WCHAR *path)
{
    HANDLE hf = CreateFileW(path, FILE_READ_DATA | FILE_EXECUTE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW failed err=%lu", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return NULL;
    HANDLE hSec = NULL;
    NTSTATUS_ st = pCreateSec(&hSec, SECTION_MAP_READ | SECTION_MAP_EXECUTE, NULL, NULL,
                              PAGE_READONLY, SEC_IMAGE, hf);
    CloseHandle(hf);
    CHECK(st == ST_SUCCESS_ && hSec != NULL, "NtCreateSection(SEC_IMAGE) st=0x%lx", (unsigned long)st);
    return hSec;
}

static void test_remote_hbroker_race(fn_NtCreateSection pCreateSec,
                                     fn_NtMapViewOfSection pMapView,
                                     fn_NtUnmapViewOfSection pUnmapView,
                                     HANDLE hNtdllSec)
{
    char tag[64], n_ready[128], n_phase2[128], n_phase2_ack[128], n_stop[128];
    snprintf(tag, sizeof tag, "%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    snprintf(n_ready, sizeof n_ready, "Local\\h10k11sib_ready_%s", tag);
    snprintf(n_phase2, sizeof n_phase2, "Local\\h10k11sib_p2_%s", tag);
    snprintf(n_phase2_ack, sizeof n_phase2_ack, "Local\\h10k11sib_p2ack_%s", tag);
    snprintf(n_stop, sizeof n_stop, "Local\\h10k11sib_stop_%s", tag);

    HANDLE hReady = CreateEventA(NULL, TRUE, FALSE, n_ready);
    HANDLE hP2 = CreateEventA(NULL, TRUE, FALSE, n_phase2);
    HANDLE hP2Ack = CreateEventA(NULL, TRUE, FALSE, n_phase2_ack);
    HANDLE hStop = CreateEventA(NULL, TRUE, FALSE, n_stop);
    CHECK(hReady && hP2 && hP2Ack && hStop, "create sync events");

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd_pipe = NULL, wr_pipe = NULL;
    CHECK(CreatePipe(&rd_pipe, &wr_pipe, &sa, 0), "CreatePipe");
    SetHandleInformation(rd_pipe, HANDLE_FLAG_INHERIT, 0);

    WCHAR self_path[MAX_PATH];
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    WCHAR wtag[64], cmd[MAX_PATH + 128];
    MultiByteToWideChar(CP_ACP, 0, tag, -1, wtag, 64);
    swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" --child %ls", self_path, wtag);

    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr_pipe;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr_pipe);
    CHECK(ok, "CreateProcessW child err=%lu", (unsigned long)GetLastError());
    if (!ok) {
        CloseHandle(rd_pipe); CloseHandle(hReady); CloseHandle(hP2); CloseHandle(hP2Ack); CloseHandle(hStop);
        return;
    }

    CHECK(WaitForSingleObject(hReady, 5000) == WAIT_OBJECT_0, "child ready");
    char line[256];
    memset(line, 0, sizeof line);
    DWORD got = 0;
    ReadFile(rd_pipe, line, sizeof(line) - 1, &got, NULL);
    CloseHandle(rd_pipe);

    unsigned long long hole_u64 = 0;
    unsigned long img_sz = 0;
    CHECK(sscanf(line, "CHILD_INFO %llx %lx", &hole_u64, &img_sz) == 2 && hole_u64 != 0 && img_sz >= 0x20000,
          "parse CHILD_INFO (got '%s')", line);

    if (hole_u64 && img_sz >= 0x20000) {
        /* Phase 1: Full SEC_IMAGE view on builtin ntdll.dll at `hole` while child hammers
         * VirtualProtect(PAGE_NOACCESS) on non-zero pages (.text / export dir / .data). */
        int mapped1 = 0;
        NTSTATUS_ last_err = 0;
        for (int i = 0; i < 40; i++) {
            void *base = (void *)(uintptr_t)hole_u64;
            SIZE_T vsz = 0;
            NTSTATUS_ st = pMapView(hNtdllSec, pi.hProcess, &base, 0, 0, NULL, &vsz, 2 /* ViewUnmap */, 0, PAGE_EXECUTE_READ);
            if (st == ST_SUCCESS_ || st == ST_IMAGE_NOT_AT_BASE_) {
                mapped1++;
                pUnmapView(pi.hProcess, base);
            } else {
                last_err = st;
                DWORD ec = 0;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(ec == STILL_ACTIVE, "Phase1 full builtin SEC_IMAGE: child crashed iter=%d st=0x%lx ec=0x%lx",
                      i, (unsigned long)st, (unsigned long)ec);
                if (ec != STILL_ACTIVE) break;
            }
        }
        CHECK(mapped1 >= 20, "Phase1 full builtin SEC_IMAGE mapped=%d/40 last_err=0x%lx", mapped1, (unsigned long)last_err);

        /* Phase 2: Partial SEC_IMAGE view (offset=0x10000, size=0x10000) while child hammers
         * VirtualProtect(PAGE_NOACCESS) on `hole`. */
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        if (ec == STILL_ACTIVE) {
            SetEvent(hP2);
            CHECK(WaitForSingleObject(hP2Ack, 3000) == WAIT_OBJECT_0, "Phase2 ack");
            int mapped2 = 0;
            last_err = 0;
            for (int i = 0; i < 40; i++) {
                void *base = (void *)(uintptr_t)hole_u64;
                LARGE_INTEGER off;
                off.QuadPart = 0x10000;
                SIZE_T vsz = 0x10000;
                NTSTATUS_ st = pMapView(hNtdllSec, pi.hProcess, &base, 0, 0, &off, &vsz, 2, 0, PAGE_EXECUTE_READ);
                if (st == ST_SUCCESS_ || st == ST_IMAGE_NOT_AT_BASE_) {
                    mapped2++;
                    pUnmapView(pi.hProcess, base);
                } else {
                    last_err = st;
                    GetExitCodeProcess(pi.hProcess, &ec);
                    CHECK(ec == STILL_ACTIVE, "Phase2 partial SEC_IMAGE: child crashed iter=%d st=0x%lx ec=0x%lx",
                          i, (unsigned long)st, (unsigned long)ec);
                    if (ec != STILL_ACTIVE) break;
                }
            }
            CHECK(mapped2 >= 20, "Phase2 partial SEC_IMAGE mapped=%d/40 last_err=0x%lx", mapped2, (unsigned long)last_err);
        }
    }

    DWORD ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == STILL_ACTIVE, "child stayed alive (ec=0x%lx)", (unsigned long)ec);

    SetEvent(hStop);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child exited cleanly");
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "child exit code=%lu", (unsigned long)ec);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hReady);
    CloseHandle(hP2);
    CloseHandle(hP2Ack);
    CloseHandle(hStop);
}

static void test_local_invariants_and_race(fn_NtCreateSection pCreateSec,
                                           fn_NtMapViewOfSection pMapView,
                                           fn_NtUnmapViewOfSection pUnmapView,
                                           HANDLE hNtdllSec)
{
    /* 1. Full vs partial SEC_IMAGE view on builtin ntdll.dll: verify header/section protections,
     *    filled builtin thunk table in .data, and byte-exact partial view via mremap. */
    void *full = NULL;
    SIZE_T full_sz = 0;
    NTSTATUS_ st = pMapView(hNtdllSec, GetCurrentProcess(), &full, 0, 0, NULL, &full_sz, 2, 0, PAGE_EXECUTE_READ);
    CHECK((st == ST_SUCCESS_ || st == ST_IMAGE_NOT_AT_BASE_) && full != NULL && full_sz >= 0x20000,
          "local full ntdll SEC_IMAGE st=0x%lx base=%p sz=0x%zx", (unsigned long)st, full, (size_t)full_sz);

    pe_rvas_t rvas;
    if (full) {
        CHECK(parse_pe_rvas((const BYTE *)full, &rvas), "parse mapped ntdll SEC_IMAGE PE headers");
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(full, &mbi, sizeof mbi) == sizeof mbi && mbi.Type == MEM_IMAGE && mbi.Protect == PAGE_READONLY,
              "full header MBI type=0x%lx prot=0x%lx", (unsigned long)mbi.Type, (unsigned long)mbi.Protect);

        if (rvas.text_rva && rvas.text_rva < full_sz) {
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery((BYTE *)full + rvas.text_rva, &mbi, sizeof mbi) == sizeof mbi &&
                  mbi.Type == MEM_IMAGE && (mbi.Protect == PAGE_EXECUTE_READ || mbi.Protect == PAGE_EXECUTE_WRITECOPY),
                  "full .text MBI type=0x%lx prot=0x%lx", (unsigned long)mbi.Type, (unsigned long)mbi.Protect);
        }
        if (rvas.data_rva && rvas.data_rva + 0x1000 <= full_sz) {
            /* Verify tt_builtin_image_view_fill populated table slots in tmp and mremap kept them. */
            const uintptr_t *slots = (const uintptr_t *)((const BYTE *)full + rvas.data_rva);
            size_t nwords = (rvas.data_size < 0x4000 ? rvas.data_size : 0x4000) / sizeof(uintptr_t);
            int filled = 0;
            for (size_t i = 0; i < nwords; i++) {
                uintptr_t v = slots[i];
                if (v != 0 && v != (uintptr_t)0x4B7E1D93A5C04B7EULL) { filled = 1; break; }
            }
            CHECK(filled, "full ntdll SEC_IMAGE .data table populated");
        }

        /* Partial view at offset=0x10000, size=0x10000 */
        void *part = NULL;
        LARGE_INTEGER off;
        off.QuadPart = 0x10000;
        SIZE_T part_sz = 0x10000;
        NTSTATUS_ pst = pMapView(hNtdllSec, GetCurrentProcess(), &part, 0, 0, &off, &part_sz, 2, 0, PAGE_EXECUTE_READ);
        CHECK(pst == ST_IMAGE_NOT_AT_BASE_ && part != NULL && part_sz == 0x10000,
              "local partial ntdll SEC_IMAGE st=0x%lx base=%p sz=0x%zx", (unsigned long)pst, part, (size_t)part_sz);
        if (part) {
            CHECK(memcmp(part, (const BYTE *)full + 0x10000, 0x10000) == 0,
                  "partial ntdll SEC_IMAGE bytes match full + 0x10000");
            CHECK(pUnmapView(GetCurrentProcess(), part) == ST_SUCCESS_, "unmap partial ntdll view");
        }
        CHECK(pUnmapView(GetCurrentProcess(), full) == ST_SUCCESS_, "unmap full ntdll view");
    }

    /* 2. Disk non-builtin PE (own executable with .reloc): full + partial view invariants */
    WCHAR self_path[MAX_PATH];
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    HANDLE hSelfSec = create_pe_image_section(pCreateSec, self_path);
    if (hSelfSec) {
        void *sf = NULL;
        SIZE_T sf_sz = 0;
        NTSTATUS_ sst = pMapView(hSelfSec, GetCurrentProcess(), &sf, 0, 0, NULL, &sf_sz, 2, 0, PAGE_EXECUTE_READ);
        CHECK((sst == ST_SUCCESS_ || sst == ST_IMAGE_NOT_AT_BASE_) && sf != NULL && sf_sz >= 0x2000,
              "local full self SEC_IMAGE st=0x%lx base=%p sz=0x%zx", (unsigned long)sst, sf, (size_t)sf_sz);
        if (sf) {
            const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)sf;
            CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE, "self SEC_IMAGE MZ header");
            if (sf_sz >= 0x20000) {
                void *sp = NULL;
                LARGE_INTEGER off;
                off.QuadPart = 0x10000;
                SIZE_T sp_sz = 0x10000;
                NTSTATUS_ spst = pMapView(hSelfSec, GetCurrentProcess(), &sp, 0, 0, &off, &sp_sz, 2, 0, PAGE_EXECUTE_READ);
                CHECK(spst == ST_IMAGE_NOT_AT_BASE_ && sp != NULL && sp_sz == 0x10000,
                      "local partial self SEC_IMAGE st=0x%lx", (unsigned long)spst);
                if (sp) {
                    CHECK(memcmp(sp, (const BYTE *)sf + 0x10000, 0x10000) == 0,
                          "partial self SEC_IMAGE matches full + 0x10000");
                    pUnmapView(GetCurrentProcess(), sp);
                }
            }
            pUnmapView(GetCurrentProcess(), sf);
        }
        CloseHandle(hSelfSec);
    }

    /* 3. Local guest-thread race: MapViewOfFileEx(ntdll SEC_IMAGE) at `hole` while local thread
     *    hammers VirtualProtect(PAGE_NOACCESS) on non-zero pages of `hole`, plus regions[]/PTE
     *    consistency verification (no PAGE_NOACCESS page readable, no readable page faulting). */
    if (parse_pe_rvas((const BYTE *)GetModuleHandleW(L"ntdll.dll"), &rvas)) {
        SIZE_T hole_sz = (SIZE_T)((rvas.img_size + 0x1FFFFu) & ~0xFFFFu);
        if (hole_sz < 0x400000u) hole_sz = 0x400000u;
        void *hole = VirtualAlloc(NULL, hole_sz, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(hole != NULL, "local race hole alloc");
        if (hole) {
            hammer_ctx_t ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.phase = 1;
            ctx.hole = (BYTE *)hole;
            ctx.rvas = rvas;
            ctx.started_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE hHammer = CreateThread(NULL, 0, prot_hammer_thread, &ctx, 0, NULL);
            CHECK(hHammer != NULL, "local race hammer thread");
            if (hHammer) {
                WaitForSingleObject(ctx.started_ev, 3000);
                VirtualFree(hole, 0, MEM_RELEASE);
                void *veh = AddVectoredExceptionHandler(1, probe_load_veh);
                int mapped = 0;
                int desyncs = 0;
                DWORD check_rvas[4] = {
                    0x1000u,
                    rvas.text_rva & ~0xFFFu,
                    rvas.dir_rva & ~0xFFFu,
                    rvas.data_rva & ~0xFFFu
                };
                for (int i = 0; i < 30; i++) {
                    void *p = MapViewOfFileEx(hNtdllSec, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0, hole);
                    if (p) {
                        mapped++;
                        /* Pause hammer to inspect exact post-race regions[] vs live kernel PTE agreement */
                        InterlockedExchange(&ctx.pause, 1);
                        while (!InterlockedCompareExchange(&ctx.paused, 0, 0)) SwitchToThread();
                        for (int k = 0; k < 4; k++) {
                            DWORD rva = check_rvas[k];
                            if (!rva || rva >= rvas.img_size) continue;
                            const BYTE *pg = (const BYTE *)p + rva;
                            MEMORY_BASIC_INFORMATION mbi;
                            memset(&mbi, 0, sizeof mbi);
                            if (VirtualQuery(pg, &mbi, sizeof mbi) == sizeof mbi) {
                                g_probe_addr = pg;
                                InterlockedExchange(&g_probe_faults, 0);
                                (void)probe_load_byte(pg);
                                LONG faulted = InterlockedCompareExchange(&g_probe_faults, 0, 0);
                                g_probe_addr = NULL;
                                DWORD base_p = mbi.Protect & 0xFFu;
                                if (base_p == PAGE_NOACCESS && !faulted) desyncs++;
                                if ((base_p == PAGE_READONLY || base_p == PAGE_EXECUTE_READ ||
                                     base_p == PAGE_WRITECOPY || base_p == PAGE_EXECUTE_WRITECOPY ||
                                     base_p == PAGE_READWRITE || base_p == PAGE_EXECUTE_READWRITE) && faulted)
                                    desyncs++;
                            }
                        }
                        InterlockedExchange(&ctx.pause, 0);
                        while (InterlockedCompareExchange(&ctx.paused, 0, 0)) SwitchToThread();
                        UnmapViewOfFile(p);
                    }
                }
                if (veh) RemoveVectoredExceptionHandler(veh);
                CHECK(mapped >= 15, "local race MapViewOfFileEx mapped=%d/30", mapped);
                CHECK(desyncs == 0, "local race regions[]/PTE desyncs=%d", desyncs);
                InterlockedExchange(&ctx.stop, 1);
                WaitForSingleObject(hHammer, 3000);
                CloseHandle(hHammer);
            } else {
                VirtualFree(hole, 0, MEM_RELEASE);
            }
            CloseHandle(ctx.started_ev);
        }
    }
}

static void test_subpage_align_cow(fn_NtCreateSection pCreateSec,
                                   fn_NtMapViewOfSection pMapView,
                                   fn_NtUnmapViewOfSection pUnmapView)
{
    /* Build a minimal valid PE with SectionAlignment=0x200 (< 0x1000) to verify CoW write-trap:
     * SEC_IMAGE must start PAGE_EXECUTE_WRITECOPY and transition to PAGE_EXECUTE_READWRITE on write;
     * SEC_IMAGE_NO_EXECUTE must start PAGE_WRITECOPY and transition to PAGE_READWRITE on write. */
    BYTE pe[0x400];
    memset(pe, 0, sizeof pe);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe + 0x40);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x140000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000u;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.SectionAlignment = 0x200;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".text", 5);
    sec->Misc.VirtualSize = 0x200;
    sec->VirtualAddress = 0x200;
    sec->SizeOfRawData = 0x200;
    sec->PointerToRawData = 0x200;
    sec->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    pe[0x200] = 0xC3; /* ret */

    WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tdir);
    CHECK(tlen > 0 && tlen < MAX_PATH, "GetTempPathW");
    if (!tlen || tlen >= MAX_PATH) return;
    swprintf(tpath, MAX_PATH, L"%ls\\h10k11_subpage_%lu.dll", tdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(tpath, GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create subpage PE temp file err=%lu", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    CHECK(WriteFile(hf, pe, sizeof pe, &wr, NULL) && wr == sizeof pe, "write subpage PE");

    /* (a) SEC_IMAGE: PAGE_EXECUTE_WRITECOPY -> write -> PAGE_EXECUTE_READWRITE */
    HANDLE hSec = NULL;
    NTSTATUS_ st = pCreateSec(&hSec, SECTION_MAP_READ | SECTION_MAP_EXECUTE, NULL, NULL,
                              PAGE_EXECUTE_READWRITE, SEC_IMAGE, hf);
    CHECK(st == ST_SUCCESS_ && hSec != NULL, "subpage NtCreateSection(SEC_IMAGE) st=0x%lx", (unsigned long)st);
    if (hSec) {
        void *v = NULL;
        SIZE_T vsz = 0;
        st = pMapView(hSec, GetCurrentProcess(), &v, 0, 0, NULL, &vsz, 2, 0, PAGE_EXECUTE_READ);
        CHECK((st == ST_SUCCESS_ || st == ST_IMAGE_NOT_AT_BASE_) && v != NULL,
              "subpage SEC_IMAGE map st=0x%lx", (unsigned long)st);
        if (v) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(v, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_EXECUTE_WRITECOPY,
                  "subpage SEC_IMAGE before write prot=0x%lx (expected 0x80)", (unsigned long)mbi.Protect);
            ((BYTE *)v)[0x200] ^= 0x55;
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(v, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_EXECUTE_READWRITE,
                  "subpage SEC_IMAGE after write prot=0x%lx (expected 0x40)", (unsigned long)mbi.Protect);
            CHECK(pUnmapView(GetCurrentProcess(), v) == ST_SUCCESS_, "unmap subpage SEC_IMAGE");
        }
        CloseHandle(hSec);
    }

    /* (b) SEC_IMAGE_NO_EXECUTE (0x11000000): PAGE_WRITECOPY -> write -> PAGE_READWRITE */
    HANDLE hSecNoEx = NULL;
    st = pCreateSec(&hSecNoEx, SECTION_MAP_READ, NULL, NULL, PAGE_READONLY, 0x11000000u, hf);
    CHECK(st == ST_SUCCESS_ && hSecNoEx != NULL, "subpage NtCreateSection(SEC_IMAGE_NO_EXECUTE) st=0x%lx", (unsigned long)st);
    if (hSecNoEx) {
        void *v = NULL;
        SIZE_T vsz = 0;
        st = pMapView(hSecNoEx, GetCurrentProcess(), &v, 0, 0, NULL, &vsz, 2, 0, PAGE_READONLY);
        CHECK((st == ST_SUCCESS_ || st == ST_IMAGE_NOT_AT_BASE_) && v != NULL,
              "subpage SEC_IMAGE_NO_EXECUTE map st=0x%lx", (unsigned long)st);
        if (v) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(v, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_WRITECOPY,
                  "subpage SEC_IMAGE_NO_EXECUTE before write prot=0x%lx (expected 0x08)", (unsigned long)mbi.Protect);
            ((BYTE *)v)[0x200] ^= 0xAA;
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(v, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_READWRITE,
                  "subpage SEC_IMAGE_NO_EXECUTE after write prot=0x%lx (expected 0x04)", (unsigned long)mbi.Protect);
            CHECK(pUnmapView(GetCurrentProcess(), v) == ST_SUCCESS_, "unmap subpage SEC_IMAGE_NO_EXECUTE");
        }
        CloseHandle(hSecNoEx);
    }

    CloseHandle(hf);
    DeleteFileW(tpath);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--child") == 0)
        return run_child_mode(argv[2]);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtCreateSection pCreateSec = (fn_NtCreateSection)(void *)GetProcAddress(nt, "NtCreateSection");
    fn_NtMapViewOfSection pMapView = (fn_NtMapViewOfSection)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    fn_NtUnmapViewOfSection pUnmapView = (fn_NtUnmapViewOfSection)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    CHECK(pCreateSec && pMapView && pUnmapView, "resolve ntdll section APIs");
    if (!pCreateSec || !pMapView || !pUnmapView) return 1;

    WCHAR ntdll_path[MAX_PATH];
    DWORD plen = GetModuleFileNameW(nt, ntdll_path, MAX_PATH);
    CHECK(plen > 0 && plen < MAX_PATH, "GetModuleFileNameW(ntdll.dll)");
    HANDLE hNtdllSec = create_pe_image_section(pCreateSec, ntdll_path);
    if (hNtdllSec) {
        test_remote_hbroker_race(pCreateSec, pMapView, pUnmapView, hNtdllSec);
        test_local_invariants_and_race(pCreateSec, pMapView, pUnmapView, hNtdllSec);
        CloseHandle(hNtdllSec);
    }
    test_subpage_align_cow(pCreateSec, pMapView, pUnmapView);

    if (g_fails) {
        fprintf(stderr, "TEST_H10K11_SIB_MAP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H10K11_SIB_MAP_1440 OK\n");
    return 0;
}

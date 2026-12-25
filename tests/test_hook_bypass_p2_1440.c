/* Regression test for HOOK-BYPASS-REMOTE-1 and HOOK-BYPASS-P2-1:
 * 1. Remote injector patching a target process's ntdll/kernelbase/combase/gdi32full via WriteProcessMemory,
 *    VirtualProtectEx, and NtWriteVirtualMemory (including already-writable MEM_IMAGE .data pages without
 *    VirtualProtectEx) must activate chaining and tt_ntdll_hooked in the target.
 * 2. Non-base shared pairs (advapi32->kernelbase, advapi32->sechost, psapi->kernelbase,
 *    wtsapi32->kernel32->kernelbase, shlwapi->kernelbase, version->kernelbase, ole32->combase,
 *    gdi32->gdi32full, secur32->sspicli) must invoke inline hooks on the lower DLL when called via the upper DLL,
 *    including late-loaded upper DLLs and re-chaining when a mid-tier lower DLL (sechost) loads later. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

typedef struct { BYTE *addr; BYTE orig[16]; size_t len; DWORD old_prot; } hook_state;

static size_t make_jmp(void *at, void *detour, BYTE out[16])
{
#ifdef _WIN64
    BYTE jmp[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dst = (uint64_t)(uintptr_t)detour;
    memcpy(jmp + 6, &dst, 8);
    memcpy(out, jmp, 14);
    return 14;
#else
    BYTE jmp[5] = { 0xE9 };
    int32_t rel = (int32_t)((uintptr_t)detour - ((uintptr_t)at + 5));
    memcpy(jmp + 1, &rel, 4);
    memcpy(out, jmp, 5);
    return 5;
#endif
}

static int patch_fn(FARPROC target, void *detour, hook_state *st)
{
    BYTE jmp[16];
    st->addr = (BYTE *)target;
    st->len = make_jmp(st->addr, detour, jmp);
    if (!target || !VirtualProtect(st->addr, st->len, PAGE_EXECUTE_READWRITE, &st->old_prot)) return 0;
    memcpy(st->orig, st->addr, st->len);
    memcpy(st->addr, jmp, st->len);
    FlushInstructionCache(GetCurrentProcess(), st->addr, st->len);
    return 1;
}

static void unpatch_fn(const hook_state *st)
{
    DWORD dummy = 0;
    memcpy(st->addr, st->orig, st->len);
    FlushInstructionCache(GetCurrentProcess(), st->addr, st->len);
    VirtualProtect(st->addr, st->len, st->old_prot, &dummy);
}

static volatile int g_hits;
static void *g_priv;

static DWORD WINAPI hk_tick(void) { g_hits++; return 0xC0FFEE; }
static void *WINAPI hk_pctfh(void *pc, void **base)
{
    if ((uintptr_t)pc - (uintptr_t)g_priv < 0x1000) { g_hits++; *base = g_priv; return g_priv; }
    *base = NULL;
    return NULL;
}
static DWORD WINAPI hk_get_length_sid(void *sid) { (void)sid; g_hits++; return 0x1234; }
static ULONG WINAPI hk_lsa_nt_err(LONG st) { (void)st; g_hits++; return 0x2345; }
static BOOL WINAPI hk_enum_procs(DWORD *pids, DWORD cb, DWORD *needed)
{
    (void)pids; (void)cb;
    g_hits++;
    if (needed) *needed = 0x3456;
    return TRUE;
}
static DWORD WINAPI hk_wts_sid(void) { g_hits++; return 0x4567; }
static const WCHAR *WINAPI hk_path_fname(const WCHAR *p) { (void)p; g_hits++; return L"HOOKED_FNAME"; }
static DWORD WINAPI hk_ver_size(const WCHAR *f, DWORD *h)
{
    (void)f;
    g_hits++;
    if (h) *h = 0x5678;
    return 0x6789;
}
static DWORD WINAPI hk_co_build_ver(void) { g_hits++; return 0x77770001; }
static HGDIOBJ WINAPI hk_stock_obj(int idx) { (void)idx; g_hits++; return (HGDIOBJ)(uintptr_t)0x8888; }
static BOOLEAN WINAPI hk_comp_obj_name(int fmt, WCHAR *buf, PULONG sz)
{
    (void)fmt; (void)buf;
    g_hits++;
    if (sz) *sz = 0x9999;
    return TRUE;
}

#define HOOKED(target, detour, call) do { \
    hook_state st_; g_hits = 0; \
    if (patch_fn((FARPROC)(target), (void *)(detour), &st_)) { call; unpatch_fn(&st_); } \
    else CHECK(0, "patch %s failed (err=%lu)", #target, GetLastError()); \
} while (0)

/* Find a builtin DLL's .data thunk slot for an in-image export (already PAGE_READWRITE MEM_IMAGE). */
static void *find_kb_data_slot(HMODULE kb, FARPROC fn)
{
#ifndef _WIN64
    (void)kb;
    const BYTE *b = (const BYTE *)fn;
    for (int i = 0; i <= 24; i++) {
        if (b[i] == 0xFF && b[i + 1] == 0x25) {
            uint32_t slot = 0;
            memcpy(&slot, b + i + 2, 4);
            return (void *)(uintptr_t)slot;
        }
    }
    return NULL;
#else
    BYTE *base = (BYTE *)kb;
    IMAGE_DOS_HEADER *dh = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)(base + dh->e_lfanew);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nh);
    DWORD text_va = 0, data_va = 0;
    for (WORD i = 0; i < nh->FileHeader.NumberOfSections; i++) {
        if (!memcmp(sec[i].Name, ".text", 5)) text_va = sec[i].VirtualAddress;
        else if (!memcmp(sec[i].Name, ".data", 5)) data_va = sec[i].VirtualAddress;
    }
    if (!text_va || !data_va) return NULL;
    uintptr_t off = (uintptr_t)fn - ((uintptr_t)base + text_va);
    if (off % 32 != 0) return NULL;
    size_t ti = off / 32;
    /* kernelbase x64 reserves 0x1000 at .data+0 for RaiseException pointer page before the thunk table */
    return base + data_va + 0x1000 + ti * sizeof(void *);
#endif
}

/* Shared memory handoff for remote-injector child tests */
typedef struct {
    uint64_t kb_tick;
    uint64_t nt_pctfh;
    uint64_t cb_cbv;
    uint64_t kb_glsid;
    uint64_t hk_tick;
    uint64_t hk_pctfh;
    uint64_t hk_cbv;
    uint64_t hk_glsid;
    uint64_t kb_data_slot;
} remote_handoff;

static int child_remote_target(const char *tag)
{
    char map_name[64], ev_r_name[64], ev_g_name[64];
    snprintf(map_name, sizeof map_name, "Local\\tt_hb_map_%s", tag);
    snprintf(ev_r_name, sizeof ev_r_name, "Local\\tt_hb_rdy_%s", tag);
    snprintf(ev_g_name, sizeof ev_g_name, "Local\\tt_hb_go_%s", tag);

    HANDLE hm = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, map_name);
    HANDLE ev_r = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_r_name);
    HANDLE ev_g = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_g_name);
    if (!hm || !ev_r || !ev_g) { fprintf(stderr, "child open ipc failed %lu\n", GetLastError()); return 2; }
    remote_handoff *h = (remote_handoff *)MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *h);
    if (!h) { fprintf(stderr, "child map failed %lu\n", GetLastError()); return 3; }

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE cb  = LoadLibraryA("combase.dll");
    if (!k32 || !kb || !nt || !adv || !ole || !cb) { fprintf(stderr, "child dlls missing\n"); return 4; }

    /* Resolve upper-DLL exports BEFORE remote patch so their tables are already built (tests chain_built) */
    DWORD (WINAPI *k32_tick)(void) = (DWORD (WINAPI *)(void))GetProcAddress(k32, "GetTickCount");
    LONG (WINAPI *nt_lms)(void *) = (LONG (WINAPI *)(void *))GetProcAddress(nt, "RtlLockModuleSection");
    DWORD (WINAPI *ole_cbv)(void) = (DWORD (WINAPI *)(void))GetProcAddress(ole, "CoBuildVersion");
    DWORD (WINAPI *adv_glsid)(void *) = (DWORD (WINAPI *)(void *))GetProcAddress(adv, "GetLengthSid");
    if (!k32_tick || !nt_lms || !ole_cbv || !adv_glsid) { fprintf(stderr, "child upper exports missing\n"); return 5; }

    g_priv = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g_priv) return 6;

    h->kb_tick  = (uint64_t)(uintptr_t)GetProcAddress(kb, "GetTickCount");
    h->nt_pctfh = (uint64_t)(uintptr_t)GetProcAddress(nt, "RtlPcToFileHeader");
    h->cb_cbv   = (uint64_t)(uintptr_t)GetProcAddress(cb, "CoBuildVersion");
    h->kb_glsid = (uint64_t)(uintptr_t)GetProcAddress(kb, "GetLengthSid");
    h->hk_tick  = (uint64_t)(uintptr_t)hk_tick;
    h->hk_pctfh = (uint64_t)(uintptr_t)hk_pctfh;
    h->hk_cbv   = (uint64_t)(uintptr_t)hk_co_build_ver;
    h->hk_glsid = (uint64_t)(uintptr_t)hk_get_length_sid;

    SetEvent(ev_r);
    if (WaitForSingleObject(ev_g, 15000) != WAIT_OBJECT_0) { fprintf(stderr, "child wait timeout\n"); return 7; }

    g_hits = 0;
    DWORD t = k32_tick();
    CHECK(g_hits == 1 && t == 0xC0FFEE, "remote WPM kb!GetTickCount bypassed via k32 (hits=%d t=%#lx)", g_hits, (unsigned long)t);

    g_hits = 0;
    LONG st = nt_lms((BYTE *)g_priv + 0x40);
    CHECK(g_hits == 1 && st == 0, "remote WPM nt!RtlPcToFileHeader bypassed via RtlLockModuleSection (hits=%d st=%#lx)", g_hits, (unsigned long)st);

    g_hits = 0;
    DWORD bv = ole_cbv();
    CHECK(g_hits == 1 && bv == 0x77770001, "remote VPEx+WPM combase!CoBuildVersion bypassed via ole32 (hits=%d bv=%#lx)", g_hits, (unsigned long)bv);

    g_hits = 0;
    DWORD sl = adv_glsid(g_priv);
    CHECK(g_hits == 1 && sl == 0x1234, "remote VPEx+WPM kb!GetLengthSid bypassed via advapi32 (hits=%d sl=%#lx)", g_hits, (unsigned long)sl);

    VirtualFree(g_priv, 0, MEM_RELEASE);
    UnmapViewOfFile(h);
    CloseHandle(hm); CloseHandle(ev_r); CloseHandle(ev_g);
    return g_fail ? 10 : 0;
}

/* Child 2: remote NtWriteVirtualMemory directly into an already-writable MEM_IMAGE .data page of kernelbase
 * (NO VirtualProtectEx called!) + direct WPM onto gdi32full!GetStockObject */
static int child_remote_rw_data(const char *tag)
{
    char map_name[64], ev_r_name[64], ev_g_name[64];
    snprintf(map_name, sizeof map_name, "Local\\tt_hb_map_%s", tag);
    snprintf(ev_r_name, sizeof ev_r_name, "Local\\tt_hb_rdy_%s", tag);
    snprintf(ev_g_name, sizeof ev_g_name, "Local\\tt_hb_go_%s", tag);

    HANDLE hm = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, map_name);
    HANDLE ev_r = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_r_name);
    HANDLE ev_g = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_g_name);
    if (!hm || !ev_r || !ev_g) return 2;
    remote_handoff *h = (remote_handoff *)MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *h);
    if (!h) return 3;

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    HMODULE gf  = LoadLibraryA("gdi32full.dll");
    if (!k32 || !kb || !gdi || !gf) return 4;

    HGDIOBJ (WINAPI *gdi_stock)(int) = (HGDIOBJ (WINAPI *)(int))GetProcAddress(gdi, "GetStockObject");
    DWORD (WINAPI *k32_tick)(void) = (DWORD (WINAPI *)(void))GetProcAddress(k32, "GetTickCount");
    DWORD (WINAPI *kb_tick)(void)  = (DWORD (WINAPI *)(void))GetProcAddress(kb, "GetTickCount");
    if (!gdi_stock || !k32_tick || !kb_tick) return 5;

    void *slot = find_kb_data_slot(kb, (FARPROC)kb_tick);
    MEMORY_BASIC_INFORMATION mbi = { 0 };
    CHECK(slot && VirtualQuery(slot, &mbi, sizeof mbi) && mbi.Type == MEM_IMAGE && (mbi.Protect & 0xCC) != 0,
          "kb .data slot writable MEM_IMAGE (slot=%p type=%#lx prot=%#lx)", slot, (unsigned long)mbi.Type, (unsigned long)mbi.Protect);

    h->kb_data_slot = (uint64_t)(uintptr_t)slot;
    h->cb_cbv   = (uint64_t)(uintptr_t)GetProcAddress(gf, "GetStockObject");
    h->hk_tick  = (uint64_t)(uintptr_t)hk_tick;
    h->hk_cbv   = (uint64_t)(uintptr_t)hk_stock_obj;

    SetEvent(ev_r);
    if (WaitForSingleObject(ev_g, 15000) != WAIT_OBJECT_0) return 7;

    /* Sanity: kernelbase!GetTickCount itself sees the remotely written slot */
    g_hits = 0;
    DWORD t0 = kb_tick();
    CHECK(g_hits == 1 && t0 == 0xC0FFEE, "sanity kb!GetTickCount via .data slot (hits=%d t0=%#lx)", g_hits, (unsigned long)t0);

    /* Core HOOK-BYPASS-REMOTE-1 check: kernel32!GetTickCount MUST chain to kernelbase after remote NtWVM to .data */
    g_hits = 0;
    DWORD t = k32_tick();
    CHECK(g_hits == 1 && t == 0xC0FFEE, "remote NtWVM kb .data bypassed k32!GetTickCount chaining (hits=%d t=%#lx)", g_hits, (unsigned long)t);

    g_hits = 0;
    HGDIOBJ o = gdi_stock(0);
    CHECK(g_hits == 1 && o == (HGDIOBJ)(uintptr_t)0x8888, "remote WPM gdi32full!GetStockObject bypassed via gdi32 (hits=%d o=%p)", g_hits, (void *)o);

    UnmapViewOfFile(h);
    CloseHandle(hm); CloseHandle(ev_r); CloseHandle(ev_g);
    return g_fail ? 10 : 0;
}

static int child_late_ole32(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase");
    if (!cb) return 2;
    FARPROC cb_cbv = GetProcAddress(cb, "CoBuildVersion");
    CHECK(cb_cbv != NULL, "combase!CoBuildVersion missing");
    if (!cb_cbv) return 3;

    hook_state st;
    g_hits = 0;
    CHECK(patch_fn(cb_cbv, (void *)hk_co_build_ver, &st), "patch combase!CoBuildVersion");
    /* Load ole32 AFTER combase was already hooked: emit_thunk / chain_late must chain it */
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary ole32");
    DWORD (WINAPI *ole_cbv)(void) = ole ? (DWORD (WINAPI *)(void))GetProcAddress(ole, "CoBuildVersion") : NULL;
    CHECK(ole_cbv != NULL && (FARPROC)ole_cbv != cb_cbv, "ole32!CoBuildVersion distinct export");
    DWORD bv = ole_cbv ? ole_cbv() : 0;
    unpatch_fn(&st);
    CHECK(g_hits == 1 && bv == 0x77770001, "late-loaded ole32!CoBuildVersion bypassed combase hook (hits=%d bv=%#lx)", g_hits, (unsigned long)bv);
    return g_fail ? 4 : 0;
}

static int child_rechain_sechost(void)
{
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(kb && adv, "kb + advapi32");
    if (!kb || !adv) return 2;
    DWORD (WINAPI *adv_glsid)(void *) = (DWORD (WINAPI *)(void *))GetProcAddress(adv, "GetLengthSid");
    ULONG (WINAPI *adv_lsa)(LONG) = (ULONG (WINAPI *)(LONG))GetProcAddress(adv, "LsaNtStatusToWinError");
    CHECK(adv_glsid && adv_lsa, "advapi32 exports");
    if (!adv_glsid || !adv_lsa) return 3;

    /* First hook kernelbase while sechost is NOT loaded yet -> advapi32 chains to kernelbase */
    DWORD r1 = 0;
    HOOKED(GetProcAddress(kb, "GetLengthSid"), hk_get_length_sid, r1 = adv_glsid(NULL));
    CHECK(g_hits == 1 && r1 == 0x1234, "advapi32!GetLengthSid bypassed kb hook (hits=%d r1=%#lx)", g_hits, (unsigned long)r1);

    /* Now load sechost later and hook sechost!LsaNtStatusToWinError -> advapi32 must re-chain to sechost */
    HMODULE sh = LoadLibraryA("sechost.dll");
    CHECK(sh != NULL, "LoadLibrary sechost");
    FARPROC sh_lsa = sh ? GetProcAddress(sh, "LsaNtStatusToWinError") : NULL;
    CHECK(sh_lsa != NULL && sh_lsa != (FARPROC)adv_lsa, "sechost!LsaNtStatusToWinError distinct");
    ULONG r2 = 0;
    if (sh_lsa) {
        HOOKED(sh_lsa, hk_lsa_nt_err, r2 = adv_lsa(0));
        CHECK(g_hits == 1 && r2 == 0x2345, "advapi32!LsaNtStatusToWinError bypassed late-loaded sechost hook (hits=%d r2=%#lx)", g_hits, (unsigned long)r2);
    }
    return g_fail ? 4 : 0;
}

static void run_remote_test(const char *mode, int use_rw_data)
{
    char tag[32], map_name[64], ev_r_name[64], ev_g_name[64];
    snprintf(tag, sizeof tag, "%lu_%d", (unsigned long)GetCurrentProcessId(), use_rw_data);
    snprintf(map_name, sizeof map_name, "Local\\tt_hb_map_%s", tag);
    snprintf(ev_r_name, sizeof ev_r_name, "Local\\tt_hb_rdy_%s", tag);
    snprintf(ev_g_name, sizeof ev_g_name, "Local\\tt_hb_go_%s", tag);

    HANDLE hm = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(remote_handoff), map_name);
    HANDLE ev_r = CreateEventA(NULL, TRUE, FALSE, ev_r_name);
    HANDLE ev_g = CreateEventA(NULL, TRUE, FALSE, ev_g_name);
    CHECK(hm && ev_r && ev_g, "parent create ipc %lu", GetLastError());
    if (!hm || !ev_r || !ev_g) return;
    remote_handoff *h = (remote_handoff *)MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *h);
    CHECK(h != NULL, "parent map");
    if (!h) return;
    memset(h, 0, sizeof *h);

    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s %s", self, mode, tag);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess %s err=%lu", mode, GetLastError());
    if (!pi.hProcess) return;

    DWORD w = WaitForSingleObject(ev_r, 15000);
    CHECK(w == WAIT_OBJECT_0, "wait child ready %s (w=%lu)", mode, (unsigned long)w);
    if (w == WAIT_OBJECT_0) {
        BYTE jmp[16];
        SIZE_T len, done = 0;
        if (!use_rw_data) {
            /* Direct WriteProcessMemory onto PAGE_EXECUTE_READ .text of kernelbase & ntdll (no VirtualProtectEx) */
            len = make_jmp((void *)(uintptr_t)h->kb_tick, (void *)(uintptr_t)h->hk_tick, jmp);
            CHECK(WriteProcessMemory(pi.hProcess, (void *)(uintptr_t)h->kb_tick, jmp, len, &done) && done == len,
                  "remote WPM kb!GetTickCount err=%lu", GetLastError());

            len = make_jmp((void *)(uintptr_t)h->nt_pctfh, (void *)(uintptr_t)h->hk_pctfh, jmp);
            CHECK(WriteProcessMemory(pi.hProcess, (void *)(uintptr_t)h->nt_pctfh, jmp, len, &done) && done == len,
                  "remote WPM nt!RtlPcToFileHeader err=%lu", GetLastError());

            /* VirtualProtectEx + WriteProcessMemory onto combase & kernelbase (advapi32) */
            DWORD old = 0;
            len = make_jmp((void *)(uintptr_t)h->cb_cbv, (void *)(uintptr_t)h->hk_cbv, jmp);
            CHECK(VirtualProtectEx(pi.hProcess, (void *)(uintptr_t)h->cb_cbv, len, PAGE_EXECUTE_READWRITE, &old),
                  "remote VPEx combase!CoBuildVersion err=%lu", GetLastError());
            CHECK(WriteProcessMemory(pi.hProcess, (void *)(uintptr_t)h->cb_cbv, jmp, len, &done) && done == len,
                  "remote WPM combase!CoBuildVersion err=%lu", GetLastError());

            len = make_jmp((void *)(uintptr_t)h->kb_glsid, (void *)(uintptr_t)h->hk_glsid, jmp);
            CHECK(VirtualProtectEx(pi.hProcess, (void *)(uintptr_t)h->kb_glsid, len, PAGE_EXECUTE_READWRITE, &old),
                  "remote VPEx kb!GetLengthSid err=%lu", GetLastError());
            CHECK(WriteProcessMemory(pi.hProcess, (void *)(uintptr_t)h->kb_glsid, jmp, len, &done) && done == len,
                  "remote WPM kb!GetLengthSid err=%lu", GetLastError());
        } else {
            /* NtWriteVirtualMemory directly onto already-writable .data slot of kernelbase (NO VirtualProtectEx!) */
            typedef LONG (WINAPI *ntwvm_t)(HANDLE, void *, const void *, SIZE_T, SIZE_T *);
            ntwvm_t ntwvm = (ntwvm_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWriteVirtualMemory");
            CHECK(ntwvm != NULL, "NtWriteVirtualMemory missing");
            void *detour_ptr = (void *)(uintptr_t)h->hk_tick;
            LONG st = ntwvm ? ntwvm(pi.hProcess, (void *)(uintptr_t)h->kb_data_slot, &detour_ptr, sizeof detour_ptr, &done) : -1;
            CHECK(st == 0 && done == sizeof detour_ptr, "remote NtWVM kb .data slot st=%#lx done=%zu", (unsigned long)st, (size_t)done);

            /* Direct WriteProcessMemory onto gdi32full!GetStockObject */
            len = make_jmp((void *)(uintptr_t)h->cb_cbv, (void *)(uintptr_t)h->hk_cbv, jmp);
            CHECK(WriteProcessMemory(pi.hProcess, (void *)(uintptr_t)h->cb_cbv, jmp, len, &done) && done == len,
                  "remote WPM gdi32full!GetStockObject err=%lu", GetLastError());
        }
        SetEvent(ev_g);
    }

    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 99;
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0, "remote child %s exit=%lu", mode, (unsigned long)code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    UnmapViewOfFile(h);
    CloseHandle(hm); CloseHandle(ev_r); CloseHandle(ev_g);
}

static void run_child(const char *arg)
{
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    DWORD code = 99;
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, arg);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess %s err=%lu", arg, GetLastError());
    if (!pi.hProcess) return;
    WaitForSingleObject(pi.hProcess, 15000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(code == 0, "child %s exit=%lu", arg, (unsigned long)code);
}

static void test_nonbase_pairs(void)
{
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE sh  = LoadLibraryA("sechost.dll");
    HMODULE psa = LoadLibraryA("psapi.dll");
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    HMODULE ver = LoadLibraryA("version.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE cb  = LoadLibraryA("combase.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    HMODULE gf  = LoadLibraryA("gdi32full.dll");
    HMODULE sec = LoadLibraryA("secur32.dll");
    HMODULE ssp = LoadLibraryA("sspicli.dll");
    CHECK(kb && k32 && adv && sh && psa && wts && shl && ver && ole && cb && gdi && gf && sec && ssp, "load all pair DLLs");
    if (!kb || !k32 || !adv || !sh || !psa || !wts || !shl || !ver || !ole || !cb || !gdi || !gf || !sec || !ssp) return;

    /* 1. advapi32 -> kernelbase */
    DWORD (WINAPI *adv_glsid)(void *) = (DWORD (WINAPI *)(void *))GetProcAddress(adv, "GetLengthSid");
    DWORD gls = 0;
    HOOKED(GetProcAddress(kb, "GetLengthSid"), hk_get_length_sid, gls = adv_glsid(NULL));
    CHECK(g_hits == 1 && gls == 0x1234, "advapi32!GetLengthSid bypassed kernelbase hook (hits=%d gls=%#lx)", g_hits, (unsigned long)gls);

    /* 2. advapi32 -> sechost */
    ULONG (WINAPI *adv_lsa)(LONG) = (ULONG (WINAPI *)(LONG))GetProcAddress(adv, "LsaNtStatusToWinError");
    ULONG lsa = 0;
    HOOKED(GetProcAddress(sh, "LsaNtStatusToWinError"), hk_lsa_nt_err, lsa = adv_lsa(0));
    CHECK(g_hits == 1 && lsa == 0x2345, "advapi32!LsaNtStatusToWinError bypassed sechost hook (hits=%d lsa=%#lx)", g_hits, (unsigned long)lsa);

    /* 3. psapi -> kernelbase */
    BOOL (WINAPI *psa_ep)(DWORD *, DWORD, DWORD *) = (BOOL (WINAPI *)(DWORD *, DWORD, DWORD *))GetProcAddress(psa, "EnumProcesses");
    DWORD need = 0; BOOL ok = FALSE;
    HOOKED(GetProcAddress(kb, "EnumProcesses"), hk_enum_procs, ok = psa_ep(NULL, 0, &need));
    CHECK(g_hits == 1 && ok && need == 0x3456, "psapi!EnumProcesses bypassed kernelbase hook (hits=%d ok=%d need=%#lx)", g_hits, ok, (unsigned long)need);

    /* 4. wtsapi32 -> kernel32 and wtsapi32 -> kernel32 -> kernelbase */
    DWORD (WINAPI *wts_sid)(void) = (DWORD (WINAPI *)(void))GetProcAddress(wts, "WTSGetActiveConsoleSessionId");
    DWORD sid = 0;
    HOOKED(GetProcAddress(k32, "WTSGetActiveConsoleSessionId"), hk_wts_sid, sid = wts_sid());
    CHECK(g_hits == 1 && sid == 0x4567, "wtsapi32!WTSGetActiveConsoleSessionId bypassed kernel32 hook (hits=%d sid=%#lx)", g_hits, (unsigned long)sid);
    sid = 0;
    HOOKED(GetProcAddress(kb, "WTSGetActiveConsoleSessionId"), hk_wts_sid, sid = wts_sid());
    CHECK(g_hits == 1 && sid == 0x4567, "wtsapi32!WTSGetActiveConsoleSessionId bypassed kernelbase hook (hits=%d sid=%#lx)", g_hits, (unsigned long)sid);

    /* 5. shlwapi -> kernelbase */
    const WCHAR *(WINAPI *shl_fn)(const WCHAR *) = (const WCHAR *(WINAPI *)(const WCHAR *))GetProcAddress(shl, "PathFindFileNameW");
    const WCHAR *fn = NULL;
    HOOKED(GetProcAddress(kb, "PathFindFileNameW"), hk_path_fname, fn = shl_fn(L"C:\\a\\b.txt"));
    CHECK(g_hits == 1 && fn && !wcscmp(fn, L"HOOKED_FNAME"), "shlwapi!PathFindFileNameW bypassed kernelbase hook (hits=%d)", g_hits);

    /* 6. version -> kernelbase */
    DWORD (WINAPI *ver_sz)(const WCHAR *, DWORD *) = (DWORD (WINAPI *)(const WCHAR *, DWORD *))GetProcAddress(ver, "GetFileVersionInfoSizeW");
    DWORD vh = 0, vsz = 0;
    HOOKED(GetProcAddress(kb, "GetFileVersionInfoSizeW"), hk_ver_size, vsz = ver_sz(L"x", &vh));
    CHECK(g_hits == 1 && vsz == 0x6789 && vh == 0x5678, "version!GetFileVersionInfoSizeW bypassed kernelbase hook (hits=%d vsz=%#lx vh=%#lx)",
          g_hits, (unsigned long)vsz, (unsigned long)vh);

    /* 7. ole32 -> combase (non-forwarded shared export) */
    DWORD (WINAPI *ole_cbv)(void) = (DWORD (WINAPI *)(void))GetProcAddress(ole, "CoBuildVersion");
    FARPROC cb_cbv = GetProcAddress(cb, "CoBuildVersion");
    CHECK(ole_cbv && cb_cbv && (FARPROC)ole_cbv != cb_cbv, "ole32/combase CoBuildVersion distinct");
    DWORD bv = 0;
    HOOKED(cb_cbv, hk_co_build_ver, bv = ole_cbv());
    CHECK(g_hits == 1 && bv == 0x77770001, "ole32!CoBuildVersion bypassed combase hook (hits=%d bv=%#lx)", g_hits, (unsigned long)bv);

    /* 8. gdi32 -> gdi32full */
    HGDIOBJ (WINAPI *gdi_so)(int) = (HGDIOBJ (WINAPI *)(int))GetProcAddress(gdi, "GetStockObject");
    HGDIOBJ go = NULL;
    HOOKED(GetProcAddress(gf, "GetStockObject"), hk_stock_obj, go = gdi_so(0));
    CHECK(g_hits == 1 && go == (HGDIOBJ)(uintptr_t)0x8888, "gdi32!GetStockObject bypassed gdi32full hook (hits=%d go=%p)", g_hits, (void *)go);

    /* 9. secur32 -> sspicli (non-forwarded shared export) */
    BOOLEAN (WINAPI *sec_con)(int, WCHAR *, PULONG) = (BOOLEAN (WINAPI *)(int, WCHAR *, PULONG))GetProcAddress(sec, "GetComputerObjectNameW");
    FARPROC ssp_con = GetProcAddress(ssp, "GetComputerObjectNameW");
    CHECK(sec_con && ssp_con && (FARPROC)sec_con != ssp_con, "secur32/sspicli GetComputerObjectNameW distinct");
    ULONG csz = 0; BOOLEAN cok = FALSE;
    HOOKED(ssp_con, hk_comp_obj_name, cok = sec_con(1, NULL, &csz));
    CHECK(g_hits == 1 && cok && csz == 0x9999, "secur32!GetComputerObjectNameW bypassed sspicli hook (hits=%d cok=%d csz=%#lx)",
          g_hits, cok, (unsigned long)csz);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "remote_target"))  return child_remote_target(argv[2]);
    if (argc > 2 && !strcmp(argv[1], "remote_rw_data")) return child_remote_rw_data(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "late_ole32"))     return child_late_ole32();
    if (argc > 1 && !strcmp(argv[1], "rechain_sechost")) return child_rechain_sechost();

    run_remote_test("remote_target", 0);
    run_remote_test("remote_rw_data", 1);
    run_child("late_ole32");
    run_child("rechain_sechost");
    test_nonbase_pairs();

    if (g_fail) { printf("%d failures\n", g_fail); return 1; }
    printf("TEST_HOOK_BYPASS_P2_1440 OK\n");
    return 0;
}

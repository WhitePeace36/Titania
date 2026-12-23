/*
 * sweep111_oracle.c - q1440 oracle, system part: open questions of wave 1440 that need no window.
 *   exports    names, ordinals and forwarders of advapi32, uxtheme and the xinput DLLs in System32 / SysWOW64
 *   vm.*       memory functions at, below and past the address limit, without and with LARGE_ADDRESS_AWARE
 *   section.*  sections and files of 1 TiB up to 2^63-1 bytes (small, sparse and pagefile backed)
 *   dirwatch.* ReadDirectoryChangesW: event sequences of replacing renames and moves, small buffers
 *   heap       alignment of heap blocks
 *   reparse, volinfo, winhttp, bcast   what wave_1274/1066, 1066, 1063 and 1047 disagree on
 *   unload.*   the unload event ring and user32 after FreeLibrary
 *   export_dump, gpa, wow   all exports of the DLLs Titania implements; GetProcAddress for foreign names; NtWow64 numbers
 *   nls, openid   NtGetNlsSectionPtr twice; NtOpenThread / NtOpenProcess output handle on failure
 * Frame, output format and command line: q1440.h. Static imports: kernel32 + CRT only (the unload groups need a
 * process without user32).
 * Build: cl /nologo /O2 /std:c11 sweep111_oracle.c   |   x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra
 */
#include "q1440.h"
#include <winhttp.h>
#include <ws2tcpip.h>
#include <malloc.h>

/* ==== exports ==== */
typedef struct { BYTE *d; DWORD n; IMAGE_NT_HEADERS32 *nt; IMAGE_SECTION_HEADER *sec; DWORD erva, esize; IMAGE_EXPORT_DIRECTORY *ed; } Pe;

static void *rva(const Pe *p, DWORD r)
{
    int i;
    for (i = 0; i < p->nt->FileHeader.NumberOfSections; i++)
        if (r >= p->sec[i].VirtualAddress && r - p->sec[i].VirtualAddress < p->sec[i].SizeOfRawData &&
            p->sec[i].PointerToRawData + (r - p->sec[i].VirtualAddress) < p->n)
            return p->d + p->sec[i].PointerToRawData + (r - p->sec[i].VirtualAddress);
    return NULL;
}

static int pe_open(Pe *p, const WCHAR *file)
{
    HANDLE h = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD got = 0;
    IMAGE_DATA_DIRECTORY *dd;
    memset(p, 0, sizeof *p);
    if (h == INVALID_HANDLE_VALUE) return 0;
    p->n = GetFileSize(h, NULL);
    p->d = malloc(p->n);
    if (!p->d || !ReadFile(h, p->d, p->n, &got, NULL) || got != p->n || p->n < 0x400) { CloseHandle(h); return 0; }
    CloseHandle(h);
    p->nt = (IMAGE_NT_HEADERS32 *)(p->d + ((IMAGE_DOS_HEADER *)p->d)->e_lfanew);
    p->sec = (IMAGE_SECTION_HEADER *)((BYTE *)&p->nt->OptionalHeader + p->nt->FileHeader.SizeOfOptionalHeader);
    dd = p->nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC ? ((IMAGE_NT_HEADERS64 *)p->nt)->OptionalHeader.DataDirectory
                                                                     : p->nt->OptionalHeader.DataDirectory;
    p->erva = dd[0].VirtualAddress;
    p->esize = dd[0].Size;
    p->ed = p->erva ? rva(p, p->erva) : NULL;
    return p->ed != NULL;
}

static const char *name_of(const Pe *p, DWORD idx)
{
    DWORD *names = rva(p, p->ed->AddressOfNames), i;
    WORD *ords = rva(p, p->ed->AddressOfNameOrdinals);
    for (i = 0; names && ords && i < p->ed->NumberOfNames; i++) if (ords[i] == idx) return rva(p, names[i]);
    return NULL;
}
static DWORD func_of(const Pe *p, DWORD idx)
{
    DWORD *f = rva(p, p->ed->AddressOfFunctions);
    return f && idx < p->ed->NumberOfFunctions ? f[idx] : 0;
}
static const char *fwd_of(const Pe *p, DWORD f) { return f >= p->erva && f < p->erva + p->esize ? rva(p, f) : NULL; }

/* the module that holds an address, by its base name */
static const char *owner(void *a)
{
    static char b[MAX_PATH];
    HMODULE m = NULL;
    char *s;
    if (!a) return "none";
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, a, &m)) return "no_module";
    GetModuleFileNameA(m, b, sizeof b);
    s = strrchr(b, '\\');
    s = s ? s + 1 : b;
    _strlwr(s);
    return s;
}

static void one_ordinal(const char *dll, const Pe *p, HMODULE m, DWORD ord)
{
    DWORD idx = ord - p->ed->Base, f = ord >= p->ed->Base ? func_of(p, idx) : 0;
    const char *n = f ? name_of(p, idx) : NULL, *fw = f ? fwd_of(p, f) : NULL;
    void *a;
    if (!CASE("%s.ord%lu", dll, ord)) return;
    CALL((a = GET(m, (const char *)(ULONG_PTR)ord)) != NULL);
    a = GET(m, (const char *)(ULONG_PTR)ord);
    ROW("in_file=%d name=%s forward=%s by_name_same=%d in=%s", f != 0, n ? n : "none", fw ? fw : "none",
        n ? GET(m, n) == a : -1, owner(a));
}

static void grp_exports(int arg)
{
    static const char *const dlls[] = { "advapi32", "uxtheme", "xinput1_4", "xinput9_1_0", "xinput1_3", "xinput1_2", "xinput1_1", "xinputuap" };
    static const char *const names[][8] = {
        { "SystemFunction036", "SystemFunction040", "SystemFunction041", "RtlGenRandom" },
        { "SetPreferredAppMode", "AllowDarkModeForApp", "AllowDarkModeForWindow", "ShouldAppsUseDarkMode", "FlushMenuThemes",
          "RefreshImmersiveColorPolicyState", "IsDarkModeAllowedForWindow", "ShouldSystemUseDarkMode" },
        { "XInputGetStateEx", "XInputGetState", "XInputWaitForGuideButton" }, { "XInputGetStateEx", "XInputGetState" },
        { "XInputGetStateEx", "XInputGetState" }, { "XInputGetStateEx", "XInputGetState" }, { "XInputGetStateEx", "XInputGetState" },
        { "XInputGetStateEx", "XInputGetState" } };
    int i, j;
    (void)arg;
    for (i = 0; i < 8; i++) {
        WCHAR sys[MAX_PATH], file[MAX_PATH + 20];
        char list[5000] = "", full[MAX_PATH] = "";
        HMODULE m;
        Pe p;
        DWORD k, n = 0, from = 0, prev = 0;
        size_t u = 0;
        int have;
        GetSystemDirectoryW(sys, MAX_PATH);
        _snwprintf(file, MAX_PATH, L"%ls\\%hs.dll", sys, dlls[i]);
        have = pe_open(&p, file);
        m = LoadLibraryW(file);
        if (CASE("%s.file", dlls[i])) {
            HMODULE any;
            char dll[32];
            snprintf(dll, sizeof dll, "%s.dll", dlls[i]);
            CALL((any = LoadLibraryA(dll)) != NULL);
            any = GetModuleHandleA(dll);
            if (any) GetModuleFileNameA(any, full, sizeof full);
            _strlwr(full);
            ROW("in_system_dir=%d loaded_from=%s base=%lu functions=%lu names=%lu", have, any ? full : "none", have ? p.ed->Base : 0,
                have ? p.ed->NumberOfFunctions : 0, have ? p.ed->NumberOfNames : 0);
        }
        if (!have || !m) continue;
        /* the ordinals without a name, as ranges */
        for (k = 0; k <= p.ed->NumberOfFunctions; k++) {
            int un = k < p.ed->NumberOfFunctions && func_of(&p, k) && !name_of(&p, k);
            DWORD o = p.ed->Base + k;
            if (un) { if (!from) from = o; prev = o; n++; }
            else if (from && u < sizeof list - 32) {
                u += (size_t)(from == prev ? snprintf(list + u, sizeof list - u, "%s%lu", u ? "," : "", from)
                                           : snprintf(list + u, sizeof list - u, "%s%lu-%lu", u ? "," : "", from, prev));
                from = 0;
            }
        }
        if (CASE("%s.unnamed", dlls[i])) { g_ret = n; g_err = SEED; ROW("%s", list); }
        for (j = 0; j < 8 && names[i][j]; j++) {
            void *a;
            const char *fw = "none";
            DWORD o = 0;
            if (!CASE("%s.%s", dlls[i], names[i][j])) continue;
            for (k = 0; k < p.ed->NumberOfFunctions; k++) {
                const char *nm = name_of(&p, k);
                if (nm && !strcmp(nm, names[i][j])) { o = p.ed->Base + k; if (fwd_of(&p, func_of(&p, k))) fw = fwd_of(&p, func_of(&p, k)); break; }
            }
            CALL((a = GET(m, names[i][j])) != NULL);
            a = GET(m, names[i][j]);
            ROW("ordinal=%lu forward=%s in=%s by_ordinal_same=%d", o, fw, owner(a), o ? GET(m, (const char *)(ULONG_PTR)o) == a : -1);
        }
        if (i == 1) for (k = 94; k <= 140; k++) one_ordinal(dlls[i], &p, m, k);
        if (i >= 2) { for (k = 1; k <= 12; k++) one_ordinal(dlls[i], &p, m, k); for (k = 100; k <= 109; k++) one_ordinal(dlls[i], &p, m, k); }
        free(p.d);
    }
}

/* every export of every DLL Titania implements, read from the files: "<dll> <ordinal> <name or -> <forwarder or ->"
 * in out\q1440_exports_<arch>.tsv, which the workflow publishes (only when its directory "out" exists) */
#include "q1440_dlls.h"
static void grp_dump(int arg)
{
    FILE *f;
    int i, files = 0, missing = 0;
    long rows = 0;
    WCHAR sys[MAX_PATH], path[MAX_PATH + 80];
    (void)arg;
    if (!CASE("files")) return;
    f = fopen(sizeof(void *) == 8 ? "out\\q1440_exports_x64.tsv" : "out\\q1440_exports_x86.tsv", "wb");
    if (!f) { SKIPROW("no_out_directory"); return; }
    fprintf(f, "#dll\tordinal\tname\tforwarder\n");
    GetSystemDirectoryW(sys, MAX_PATH);
    for (i = 0; i < (int)(sizeof g_dump_dlls / sizeof *g_dump_dlls); i++) {
        Pe p;
        DWORD k, *names;
        WORD *ords;
        BYTE *named;
        _snwprintf(path, MAX_PATH + 80, L"%ls\\%hs", sys, g_dump_dlls[i]);
        if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) { fprintf(f, "%s\t-\t(no such file)\t-\n", g_dump_dlls[i]); missing++; continue; }
        files++;
        if (!pe_open(&p, path)) { fprintf(f, "%s\t-\t(no exports)\t-\n", g_dump_dlls[i]); free(p.d); continue; }
        names = rva(&p, p.ed->AddressOfNames);
        ords = rva(&p, p.ed->AddressOfNameOrdinals);
        named = calloc(p.ed->NumberOfFunctions + 1, 1);
        for (k = 0; names && ords && named && k < p.ed->NumberOfNames; k++) {
            const char *n = rva(&p, names[k]), *fw = fwd_of(&p, func_of(&p, ords[k]));
            if (ords[k] < p.ed->NumberOfFunctions) named[ords[k]] = 1;
            fprintf(f, "%s\t%lu\t%s\t%s\n", g_dump_dlls[i], p.ed->Base + ords[k], n ? n : "?", fw ? fw : "-");
            rows++;
        }
        for (k = 0; named && k < p.ed->NumberOfFunctions; k++) {
            DWORD fn = func_of(&p, k);
            const char *fw = fn ? fwd_of(&p, fn) : NULL;
            if (!fn || named[k]) continue;
            fprintf(f, "%s\t%lu\t-\t%s\n", g_dump_dlls[i], p.ed->Base + k, fw ? fw : "-");
            rows++;
        }
        free(named);
        free(p.d);
    }
    fclose(f);
    g_ret = files; g_err = SEED;
    ROW("not_on_this_machine=%d rows=%ld", missing, rows);
}

/* GetProcAddress for functions the DLL does not export itself: does Windows find them anywhere else? */
static void grp_gpa(int arg)
{
    static const char *const d1[] = { "advapi32", "cryptbase", "cryptsp", "sechost", "bcryptprimitives", "secur32", "sspicli", "wtsapi32" };
    static const char *const f1[] = { "CreateFileW", "NtClose", "LoadLibraryA", "RtlAllocateHeap", "RegOpenKeyExW" };
    static const char *const d2[] = { "ole32", "shell32", "comctl32" };
    int i, j;
    (void)arg;
    for (i = 0; i < 11; i++) for (j = 0; j < (i < 8 ? 5 : 1); j++) {
        const char *dll = i < 8 ? d1[i] : d2[i - 8], *fn = i < 8 ? f1[j] : "GetMessageW";
        HMODULE m;
        void *a = NULL;
        if (!CASE("%s.%s", dll, fn)) continue;
        m = LoadLibraryA(dll);
        if (!m) { SKIPROW("no_dll"); continue; }
        CALL((a = GET(m, fn)) != NULL);
        ROW("in=%s", owner(a));
    }
}

/* ==== memory functions at the limit ==== */
typedef NTS (WINAPI *ntalloc_t)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
typedef NTS (WINAPI *ntfree_t)(HANDLE, void **, SIZE_T *, ULONG);
typedef NTS (WINAPI *ntprot_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
typedef NTS (WINAPI *ntquery_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
typedef NTS (WINAPI *ntmap_t)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG);
typedef NTS (WINAPI *ntunmap_t)(HANDLE, void *);

static BYTE g_big[0x30000];

static const char *mbi_text(const MEMORY_BASIC_INFORMATION *m)
{
    static char d[300];
    snprintf(d, sizeof d, "base=%p alloc=%p size=%s%llX state=%lX protect=%lX allocprotect=%lX type=%lX", m->BaseAddress, m->AllocationBase,
             m->State == MEM_FREE ? "free" : "", m->State == MEM_FREE ? 0ULL : (unsigned long long)m->RegionSize, m->State, m->Protect,
             m->AllocationProtect, m->Type);
    return d;
}

/* memory of somebody else: only questions about it are asked, nothing is changed */
static int busy(ULONG_PTR a)
{
    MEMORY_BASIC_INFORMATION m;
    return a != 0x7FFE0000u && VirtualQuery((void *)a, &m, sizeof m) == sizeof m && m.State == MEM_COMMIT;
}
static const char *where(void *r, ULONG_PTR a)
{
    ULONG_PTR v = (ULONG_PTR)r;
    return !r ? "-" : v == a ? "asked" : v < a && a - v < 0x10000 ? "rounded" : "other";
}

static void grp_vm(int arg)
{
    ntalloc_t nta = GET(g_nt, "NtAllocateVirtualMemory");
    ntfree_t ntf = GET(g_nt, "NtFreeVirtualMemory");
    ntprot_t ntp = GET(g_nt, "NtProtectVirtualMemory");
    ntquery_t ntq = GET(g_nt, "NtQueryVirtualMemory");
    ntmap_t ntm = GET(g_nt, "NtMapViewOfSection");
    ntunmap_t ntu = GET(g_nt, "NtUnmapViewOfSection");
    HANDLE self = GetCurrentProcess(), sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    SYSTEM_INFO si;
    ULONG_PTR lim, at[24];
    char an[24][24];
    int n = 0, i, s;
    static const ULONG_PTR fixed[] = { 0x7FFE0000u, 0x7FFEF000u, 0x7FFF0000u, 0x7FFFF000u, 0x80000000u, 0x80010000u, 0xFFFD0000u, 0xFFFE0000u,
                                       0xFFFEF000u, 0xFFFF0000u, 0xFFFFF000u };
    static const char *const sn[] = { "0", "1000", "10000", "20000", "wrap", "max" };
    (void)arg;
    GetSystemInfo(&si);
    lim = (ULONG_PTR)si.lpMaximumApplicationAddress + 1;    /* the first address past the limit */
    INFO("limit", "max_app=%p", si.lpMaximumApplicationAddress);
    for (i = 0; i < (int)(sizeof fixed / sizeof *fixed); i++) { at[n] = fixed[i]; snprintf(an[n++], 24, "%08lX", (unsigned long)fixed[i]); }
#define AT(name, v) do { at[n] = (v); snprintf(an[n++], 24, "%s", name); } while (0)
    AT("lim-20000", lim - 0x20000);     /* relative to lpMaximumApplicationAddress + 1, as tests/addrspace.c asks */
    AT("lim-10000", lim - 0x10000);
    AT("lim-1000", lim - 0x1000);
    AT("lim", lim);
    AT("lim+8000", lim + 0x8000);
    if (lim <= ~(ULONG_PTR)0 - 0x1FFFF) AT("lim+10000", lim + 0x10000);
#ifdef _WIN64
    AT("7FFFFFFF0000", 0x7FFFFFFF0000ULL);
    AT("800000000000", 0x800000000000ULL);
    AT("top-FFFF", ~(ULONG_PTR)0xFFFF);
#endif
    for (i = 0; i < n; i++) {
        ULONG_PTR a = at[i];
        void *A = (void *)a;
        MEMORY_BASIC_INFORMATION m;
        SIZE_T got;
        memset(&m, 0x55, sizeof m);
        if (CASE("VirtualQuery.%s", an[i])) { CALL(VirtualQuery(A, &m, sizeof m)); ROW("%s", g_ret ? mbi_text(&m) : "-"); }
        if (CASE("VirtualQueryEx.%s", an[i])) { CALL(VirtualQueryEx(self, A, &m, sizeof m)); ROW("%s", g_ret ? mbi_text(&m) : "-"); }
        if (CASE("NtQueryVirtualMemory.%s", an[i])) { CALL(ntq(self, A, 0, &m, sizeof m, NULL)); ROWST("%s", !g_ret ? mbi_text(&m) : "-"); }
        for (s = 0; s < 6; s++) {
            SIZE_T z = s == 0 ? 0 : s == 1 ? 0x1000 : s == 2 ? 0x10000 : s == 3 ? 0x20000 : s == 4 ? (SIZE_T)0 - a : ~(SIZE_T)0, zz, io;
            void *b, *r;
            DWORD old;
            ULONG o2;
            static const DWORD types[] = { MEM_RESERVE | MEM_COMMIT, MEM_RESERVE, MEM_COMMIT };
            static const char *const tn[] = { "rc", "r", "c" };
            int t, k;
            for (t = 0; t < 3; t++) {
                if (s >= 4 && t == 0) continue;     /* no huge commit */
                for (k = 0; k < 2; k++) {
                    if (!CASE("%s.%s.%s.%s", k ? "VirtualAllocEx" : "VirtualAlloc", an[i], sn[s], tn[t])) continue;
                    if (t == 2 && busy(a)) { SKIPROW("occupied"); continue; }
                    if (k) PCALL(VirtualAllocEx(self, A, z, types[t], PAGE_READWRITE));
                    else PCALL(VirtualAlloc(A, z, types[t], PAGE_READWRITE));
                    r = (void *)(ULONG_PTR)g_ret;
                    g_ret = r != NULL;
                    if (r && t != 2) QUIET(VirtualFree(r, 0, MEM_RELEASE));
                    ROW("at=%s", where(r, a));
                }
                if (CASE("NtAllocateVirtualMemory.%s.%s.%s", an[i], sn[s], tn[t])) {
                    if (t == 2 && busy(a)) { SKIPROW("occupied"); continue; }
                    b = A; zz = z;
                    CALL(nta(self, &b, 0, &zz, types[t], PAGE_READWRITE));
                    r = b; io = zz;
                    if (!g_ret && t != 2) { SIZE_T zero = 0; void *f = r; QUIET(ntf(self, &f, &zero, MEM_RELEASE)); }
                    ROWST("base%s size%s", r == A ? "=asked" : "=changed", io == z ? "=asked" : "=changed");
                }
            }
            if (CASE("MapViewOfFileEx.%s.%s", an[i], sn[s])) {
                PCALL(MapViewOfFileEx(sec, FILE_MAP_WRITE, 0, 0, z, A));
                r = (void *)(ULONG_PTR)g_ret;
                g_ret = r != NULL;
                if (r) QUIET(UnmapViewOfFile(r));
                ROW("at=%s", where(r, a));
            }
            if (CASE("NtMapViewOfSection.%s.%s", an[i], sn[s])) {
                b = A; zz = z;
                CALL(ntm(sec, self, &b, 0, 0, NULL, &zz, 1, 0, PAGE_READWRITE));
                r = b; io = zz;
                if (!g_ret) QUIET(ntu(self, r));
                ROWST("base%s size=%s", r == A ? "=asked" : "=changed", io == z ? "asked" : io == 0x20000 ? "20000" : "other");
            }
            if (CASE("VirtualLock.%s.%s", an[i], sn[s])) { CALL(VirtualLock(A, z)); if (g_ret) QUIET(VirtualUnlock(A, z)); ROW(NULL); }
            if (CASE("ReadProcessMemory.%s.%s", an[i], sn[s])) {
                if (busy(a) && s >= 2) SKIPROW("occupied");
                else { got = 0x5555; CALL(ReadProcessMemory(self, A, g_big, z, &got)); ROW("read=%llX", (unsigned long long)got); }
            }
            for (k = 0; k < 8; k++) {       /* calls that change memory: never on somebody else's */
                static const char *const kn[] = { "VirtualUnlock", "VirtualProtect", "NtProtectVirtualMemory", "VirtualFree.release", "VirtualFree.decommit",
                                                  "NtFreeVirtualMemory", "ReadProcessMemory.into", "WriteProcessMemory" };
                if (!CASE("%s.%s.%s", kn[k], an[i], sn[s])) continue;
                if (busy(a) || (k == 6 && a == 0x7FFE0000u)) { SKIPROW("occupied"); continue; }
                old = o2 = 0x5555; got = 0x5555; b = A; zz = z;
                switch (k) {
                case 0: CALL(VirtualUnlock(A, z)); ROW(NULL); break;
                case 1: CALL(VirtualProtect(A, z, PAGE_READWRITE, &old)); ROW("old=%lX", old); break;
                case 2: CALL(ntp(self, &b, &zz, PAGE_READWRITE, &o2));
                        ROWST("old=%lX base%s size%s", o2, b == A ? "=asked" : "=changed", zz == z ? "=asked" : "=changed"); break;
                case 3: CALL(VirtualFree(A, z, MEM_RELEASE)); ROW(NULL); break;
                case 4: CALL(VirtualFree(A, z, MEM_DECOMMIT)); ROW(NULL); break;
                case 5: CALL(ntf(self, &b, &zz, MEM_RELEASE)); ROWST(NULL); break;
                case 6: CALL(ReadProcessMemory(self, g_big, A, z, &got)); ROW("read=%llX", (unsigned long long)got); break;
                case 7: CALL(WriteProcessMemory(self, A, g_big, z, &got)); ROW("written=%llX", (unsigned long long)got); break;
                }
            }
        }
    }
    /* sizes without an address */
    for (i = 0; i < 12; i++) {
        static const char *const zn[] = { "0", "1", "max_app", "lim", "lim-FFFF", "lim+1", "7FFF0000", "80000000", "FFFF0000", "FFFFF000", "top-FFF", "top" };
        SIZE_T zs[12], zz;
        void *r, *b;
        zs[0] = 0; zs[1] = 1; zs[2] = lim - 1; zs[3] = lim; zs[4] = lim - 0xFFFF; zs[5] = lim + 1; zs[6] = 0x7FFF0000u; zs[7] = 0x80000000u;
        zs[8] = 0xFFFF0000u; zs[9] = 0xFFFFF000u; zs[10] = ~(SIZE_T)0xFFF; zs[11] = ~(SIZE_T)0;
        if (CASE("VirtualAlloc.null.%s", zn[i])) {
            PCALL(VirtualAlloc(NULL, zs[i], MEM_RESERVE, PAGE_NOACCESS));
            r = (void *)(ULONG_PTR)g_ret;
            g_ret = r != NULL;
            if (r) QUIET(VirtualFree(r, 0, MEM_RELEASE));
            ROW(NULL);
        }
        if (CASE("NtAllocateVirtualMemory.null.%s", zn[i])) {
            zz = zs[i];
            b = NULL;
            CALL(nta(self, &b, 0, &zz, MEM_RESERVE, PAGE_NOACCESS));
            if (!g_ret) { SIZE_T zero = 0; QUIET(ntf(self, &b, &zero, MEM_RELEASE)); }
            ROWST(NULL);
        }
        if (CASE("MapViewOfFileEx.null.%s", zn[i])) {
            PCALL(MapViewOfFileEx(sec, FILE_MAP_WRITE, 0, 0, zs[i], NULL));
            r = (void *)(ULONG_PTR)g_ret;
            g_ret = r != NULL;
            if (r) QUIET(UnmapViewOfFile(r));
            ROW(NULL);
        }
    }
    if (CASE("top_down")) {     /* the highest block there is: above 2 GiB only with LARGE_ADDRESS_AWARE */
        ULONG_PTR r;
        PCALL(VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_TOP_DOWN, PAGE_NOACCESS));
        r = (ULONG_PTR)g_ret;
        g_ret = r != 0;
        ROW("above_2g=%d above_4g=%d", r >= 0x80000000u, (int)((unsigned long long)r >> 32) != 0);
    }
}

/* ==== section and file sizes ==== */
typedef NTS (WINAPI *ntsec_t)(HANDLE *, DWORD, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
static const struct { const char *n; LONGLONG v; } g_sizes[] = {
    { "64K", 0x10000 }, { "1T", 1LL << 40 }, { "16T-64K", (16LL << 40) - 0x10000 }, { "16T", 16LL << 40 }, { "32T", 32LL << 40 },
    { "64T", 64LL << 40 }, { "128T", 128LL << 40 }, { "256T-64K", (256LL << 40) - 0x10000 }, { "256T", 256LL << 40 }, { "512T", 512LL << 40 },
    { "1P", 1LL << 50 }, { "2P", 2LL << 50 }, { "4P", 4LL << 50 }, { "8P-2M", (8LL << 50) - 0x200000 }, { "8P-64K", (8LL << 50) - 0x10000 },
    { "8P", 8LL << 50 }, { "16P-64K", (16LL << 50) - 0x10000 }, { "16P-4K", (16LL << 50) - 0x1000 }, { "16P", 16LL << 50 },
    { "16P+4K", (16LL << 50) + 0x1000 }, { "32P", 32LL << 50 }, { "64P", 64LL << 50 }, { "128P", 128LL << 50 }, { "256P", 256LL << 50 },
    { "512P", 512LL << 50 }, { "1E", 1LL << 60 }, { "4E", 4LL << 60 }, { "2^63-4K", 0x7FFFFFFFFFFFF000LL }, { "2^63-1", 0x7FFFFFFFFFFFFFFFLL } };
enum { NSIZES = sizeof g_sizes / sizeof *g_sizes };

static HANDLE size_file(int sparse)
{
    WCHAR p[MAX_PATH];
    DWORD n;
    HANDLE h = CreateFileW(path_in(p, L"size.bin"), GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (h == INVALID_HANDLE_VALUE) return h;
    if (sparse) DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL);
    WriteFile(h, g_big, 5000, &n, NULL);
    return h;
}
static const char *file_end(HANDLE h)
{
    static char d[100];
    FILE_STANDARD_INFO si;
    if (h == INVALID_HANDLE_VALUE) return "no_file";
    if (!GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof si)) return "?";
    snprintf(d, sizeof d, "file_end=%lld allocated=%lld", (long long)si.EndOfFile.QuadPart, (long long)si.AllocationSize.QuadPart);
    return d;
}

static void grp_section(int arg)       /* 0 small file, 1 sparse file, 2 page file */
{
    static const char *const tn[] = { "CreateFileMapping.commit", "CreateFileMapping.reserve", "NtCreateSection.commit", "NtCreateSection.reserve",
                                      "CreateFileMapping.readonly", "SetEndOfFile" };
    ntsec_t ncs = GET(g_nt, "NtCreateSection");
    int i, t;
    for (i = 0; i < NSIZES; i++) for (t = 0; t < (arg == 2 ? 4 : 6); t++) {
        LARGE_INTEGER z;
        HANDLE f = INVALID_HANDLE_VALUE, s = NULL;
        DWORD fl = t == 0 ? PAGE_READWRITE | SEC_COMMIT : t == 1 ? PAGE_READWRITE | SEC_RESERVE : PAGE_READONLY;
        z.QuadPart = g_sizes[i].v;
        if (!CASE("%s.%s", tn[t], g_sizes[i].n)) continue;
        if (arg != 2) { f = size_file(arg); if (f == INVALID_HANDLE_VALUE) { SKIPROW("no_file"); continue; } }
        if (t == 5) {
            BOOL sp;
            DWORD se;
            CALL(SetFilePointerEx(f, z, NULL, FILE_BEGIN));
            sp = (BOOL)g_ret; se = g_err;
            CALL(SetEndOfFile(f));
            ROW("SetFilePointerEx=%d/%ld %s", sp, se == SEED ? -1L : (long)se, file_end(f));
        } else if (t == 2 || t == 3) {
            CALL(ncs(&s, SECTION_ALL_ACCESS, NULL, &z, PAGE_READWRITE, t == 2 ? SEC_COMMIT : SEC_RESERVE, arg == 2 ? NULL : f));
            ROWST("%s", file_end(f));
        } else {
            CALL((s = CreateFileMappingW(f, NULL, fl, (DWORD)z.HighPart, z.LowPart, NULL)) != NULL);
            ROW("%s", file_end(f));
        }
        if (s) CloseHandle(s);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
    if (arg == 1) {     /* a section on a sparse file that is larger than the free disk space; the steps depend on each other */
        HANDLE f = size_file(1), s = NULL;
        BYTE *v = NULL;
        LARGE_INTEGER z, five;
        ULARGE_INTEGER av;
        z.QuadPart = 4LL << 40;
        five.QuadPart = 5000;
        av.QuadPart = 0;
        GetDiskFreeSpaceExW(g_dir, &av, NULL, NULL);
        INFO("use.disk", "larger_than_free=%d", (ULONGLONG)z.QuadPart > av.QuadPart);
        if (CASE("use.create")) { CALL((s = CreateFileMappingW(f, NULL, PAGE_READWRITE, (DWORD)z.HighPart, z.LowPart, NULL)) != NULL); ROW("%s", file_end(f)); }
        if (CASE("use.map")) { CALL((v = MapViewOfFile(s, FILE_MAP_WRITE, 0x100, 0, 0x10000)) != NULL); ROW("offset=1T"); }
        if (CASE("use.touch")) {
            if (!v) SKIPROW("no_view");
            else { CALL(((volatile BYTE *)v)[0x1000] = 7); ROW("zero_beside=%d", v[0x2000] == 0); }
        }
        if (CASE("use.flush")) { if (!v) SKIPROW("no_view"); else { CALL(FlushViewOfFile(v, 0)); ROW("%s", file_end(f)); } }
        if (CASE("use.unmap")) { if (!v) SKIPROW("no_view"); else { CALL(UnmapViewOfFile(v)); ROW(NULL); } }
        if (CASE("use.shrink_while_section")) { SetFilePointerEx(f, five, NULL, FILE_BEGIN); CALL(SetEndOfFile(f)); ROW(NULL); }
        if (CASE("use.close")) { if (!s) SKIPROW("no_section"); else { CALL(CloseHandle(s)); ROW(NULL); } }
        if (CASE("use.delete")) {
            WCHAR p[MAX_PATH];
            CALL(CloseHandle(f));       /* FILE_FLAG_DELETE_ON_CLOSE */
            ROW("gone=%d", GetFileAttributesW(path_in(p, L"size.bin")) == INVALID_FILE_ATTRIBUTES);
        }
    }
}

/* ==== ReadDirectoryChangesW ==== */
typedef struct { HANDLE h; OVERLAPPED ov; DWORD buf[4096]; char log[1200]; } Watch;
enum { NAMES = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME,
       ALLF = NAMES | FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE };
static WCHAR g_root[MAX_PATH];

static WCHAR *rooted(int slot, const WCHAR *rel)
{
    static WCHAR p[4][MAX_PATH];
    _snwprintf(p[slot], MAX_PATH, L"%ls\\%ls", g_root, rel);
    return p[slot];
}
static void touch(const WCHAR *rel, const char *text)
{
    DWORD n;
    HANDLE h = CreateFileW(rooted(3, rel), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    if (*text) WriteFile(h, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(h);
}
static HANDLE open_dir(const WCHAR *path, DWORD flags)
{
    return CreateFileW(path, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | flags, NULL);
}
static BOOL watch_arm(Watch *w, BOOL tree, DWORD filter)
{
    ResetEvent(w->ov.hEvent);
    return ReadDirectoryChangesW(w->h, w->buf, sizeof w->buf, tree, filter, NULL, &w->ov, NULL);
}
static BOOL watch_open(Watch *w, const WCHAR *rel, BOOL tree, DWORD filter)
{
    memset(w, 0, sizeof *w);
    w->ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    w->h = open_dir(rooted(0, rel), FILE_FLAG_OVERLAPPED);
    return w->h != INVALID_HANDLE_VALUE && watch_arm(w, tree, filter);
}
static const char *action(DWORD a) { return a == 1 ? "ADDED" : a == 2 ? "REMOVED" : a == 3 ? "MODIFIED" : a == 4 ? "OLD" : a == 5 ? "NEW" : "OTHER"; }
/* events up to the creation of zz_end, which the caller makes after the action: "<action>:<name>;" */
static void watch_read(Watch *w, BOOL tree, DWORD filter)
{
    size_t u = 0;
    int end = 0;
    while (!end) {
        DWORD n = 0;
        BYTE *p = (BYTE *)w->buf;
        if (WaitForSingleObject(w->ov.hEvent, 1500) != WAIT_OBJECT_0) { snprintf(w->log + u, sizeof w->log - u, "NO_END;"); break; }
        if (!GetOverlappedResult(w->h, &w->ov, &n, FALSE)) { snprintf(w->log + u, sizeof w->log - u, "ERROR%lu;", GetLastError()); break; }
        if (!n) { snprintf(w->log + u, sizeof w->log - u, "OVERFLOW;"); break; }
        for (;;) {
            FILE_NOTIFY_INFORMATION *f = (FILE_NOTIFY_INFORMATION *)p;
            int len = (int)(f->FileNameLength / sizeof(WCHAR));
            if (len == 6 && !memcmp(f->FileName, L"zz_end", 12)) { end = 1; break; }
            if (u < sizeof w->log - 100) u += (size_t)snprintf(w->log + u, sizeof w->log - u, "%s:%.*ls;", action(f->Action), len, f->FileName);
            if (!f->NextEntryOffset) break;
            p += f->NextEntryOffset;
        }
        if (!end && !watch_arm(w, tree, filter)) { snprintf(w->log + u, sizeof w->log - u, "ARM%lu;", GetLastError()); break; }
    }
    CancelIo(w->h);
    CloseHandle(w->h);
    CloseHandle(w->ov.hEvent);
}

static BOOL rename_info(const WCHAR *from, const WCHAR *to, int posix, BOOL replace)
{
    static union { BYTE b[sizeof(FILE_RENAME_INFO) + 2 * MAX_PATH]; FILE_RENAME_INFO ri; } u;
    HANDLE h = CreateFileW(from, DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    BOOL r;
    DWORD e, flags = 3;     /* FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS */
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    memset(&u, 0, sizeof u);
    if (posix) memcpy(u.b, &flags, 4);
    else u.ri.ReplaceIfExists = (BOOLEAN)replace;
    u.ri.FileNameLength = (DWORD)(wcslen(to) * 2);
    memcpy(u.b + offsetof(FILE_RENAME_INFO, FileName), to, u.ri.FileNameLength + 2);
    r = SetFileInformationByHandle(h, posix ? (FILE_INFO_BY_HANDLE_CLASS)22 : FileRenameInfo, &u, sizeof u);
    e = GetLastError();
    CloseHandle(h);
    SetLastError(e);
    return r;
}

static const struct { const char *n; int op; const WCHAR *a, *b; } g_dw[] = {
    /* op: 0 MoveFileEx(0), 1 MoveFileEx(REPLACE_EXISTING), 2 ReplaceFile, 3 ReplaceFile with backup, 4 FileRenameInfo(ReplaceIfExists),
     * 5 FileRenameInfoEx(POSIX|REPLACE), 6 mkdir a + rename to b, 7 mkdir a, file in it, rename to b, file in it,
     * 8 delete a, 9 rmdir a, 10 hard link b -> a, 11 write a, 12 FileRenameInfo without replace */
    { "rename", 0, L"t1\\a.txt", L"t1\\n.txt" }, { "rename_replace.MoveFileEx", 1, L"t1\\a.txt", L"t1\\b.txt" },
    { "rename_replace.ReplaceFile", 2, L"t1\\a.txt", L"t1\\b.txt" }, { "rename_replace.ReplaceFile_backup", 3, L"t1\\a.txt", L"t1\\b.txt" },
    { "rename_replace.FileRenameInfo", 4, L"t1\\a.txt", L"t1\\b.txt" }, { "rename_replace.FileRenameInfoEx_posix", 5, L"t1\\a.txt", L"t1\\b.txt" },
    { "rename_exists.FileRenameInfo", 12, L"t1\\a.txt", L"t1\\b.txt" },
    { "rename_case", 0, L"t1\\a.txt", L"t1\\A.TXT" }, { "rename_same", 0, L"t1\\a.txt", L"t1\\a.txt" },
    { "move_in_tree", 0, L"t1\\s1\\c.txt", L"t1\\s2\\c.txt" }, { "move_in_tree_newname", 0, L"t1\\s1\\c.txt", L"t1\\s2\\x.txt" },
    { "move_in_tree_replace", 1, L"t1\\s1\\c.txt", L"t1\\s2\\d.txt" }, { "move_in_tree_replace.FileRenameInfo", 4, L"t1\\s1\\c.txt", L"t1\\s2\\d.txt" },
    { "move_root_to_sub", 0, L"t1\\a.txt", L"t1\\s1\\a.txt" }, { "move_sub_to_root", 0, L"t1\\s1\\c.txt", L"t1\\c.txt" },
    { "rename_in_sub", 0, L"t1\\s1\\c.txt", L"t1\\s1\\n.txt" }, { "rename_in_sub_replace", 1, L"t1\\s1\\c.txt", L"t1\\s1\\d.txt" },
    { "move_two_trees", 0, L"t1\\a.txt", L"t2\\a.txt" }, { "move_two_trees_replace", 1, L"t1\\a.txt", L"t2\\b.txt" },
    { "move_out", 0, L"t1\\a.txt", L"out\\a.txt" }, { "move_in", 0, L"out\\o.txt", L"t1\\o.txt" }, { "move_in_replace", 1, L"out\\o.txt", L"t1\\b.txt" },
    { "dir_rename", 0, L"t1\\s1", L"t1\\n1" }, { "dir_move_in_tree", 0, L"t1\\s1", L"t1\\s2\\s1" }, { "dir_two_trees", 0, L"t1\\s1", L"t2\\s1" },
    { "dir_move_out", 0, L"t1\\s1", L"out\\s1" }, { "dir_move_in", 0, L"out\\od", L"t1\\od" },
    { "mkdir_rename", 6, L"t1\\nd", L"t1\\nd2" }, { "mkdir_move_to_sub", 6, L"t1\\nd", L"t1\\s1\\nd" }, { "mkdir_fill_rename_fill", 7, L"t1\\nd", L"t1\\nd2" },
    { "delete", 8, L"t1\\a.txt", L"" }, { "rmdir", 9, L"t1\\e", L"" }, { "hardlink", 10, L"t1\\a.txt", L"t1\\hl.txt" }, { "write", 11, L"t1\\a.txt", L"" } };

static void grp_dirwatch(int arg)      /* bit 0: bWatchSubtree, bit 1: all filters */
{
    static Watch w1, w2;
    static const WCHAR *const dirs[] = { L"", L"t1", L"t1\\s1", L"t1\\s2", L"t1\\e", L"t2", L"out", L"out\\od" };
    static const WCHAR *const files[] = { L"t1\\a.txt", L"t1\\b.txt", L"t1\\s1\\c.txt", L"t1\\s1\\d.txt", L"t1\\s2\\d.txt", L"t2\\b.txt", L"out\\o.txt",
                                         L"out\\od\\in.txt" };
    BOOL tree = arg & 1;
    DWORD filter = arg & 2 ? ALLF : NAMES;
    int i, j;
    for (i = 0; i < (int)(sizeof g_dw / sizeof *g_dw); i++) {
        WCHAR *a, *b;
        if (!CASE("%s", g_dw[i].n)) continue;
        _snwprintf(g_root, MAX_PATH, L"%ls\\dw%d_%d_%d", g_dir, arg, i, g_from);
        for (j = 0; j < 8; j++) CreateDirectoryW(rooted(0, dirs[j]), NULL);
        for (j = 0; j < 8; j++) touch(files[j], j & 1 ? "other text" : "text");
        if (!watch_open(&w1, L"t1", tree, filter) || !watch_open(&w2, L"t2", tree, filter)) { SKIPROW("no_watch"); continue; }
        a = rooted(1, g_dw[i].a);
        b = rooted(2, g_dw[i].b);
        switch (g_dw[i].op) {
        case 0: CALL(MoveFileExW(a, b, 0)); break;
        case 1: CALL(MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING)); break;
        case 2: CALL(ReplaceFileW(b, a, NULL, 0, NULL, NULL)); break;
        case 3: CALL(ReplaceFileW(b, a, rooted(0, L"t1\\bak.txt"), 0, NULL, NULL)); break;
        case 4: CALL(rename_info(a, b, 0, TRUE)); break;
        case 5: CALL(rename_info(a, b, 1, TRUE)); break;
        case 6: CreateDirectoryW(a, NULL); CALL(MoveFileExW(a, b, 0)); break;
        case 7: CreateDirectoryW(a, NULL); touch(L"t1\\nd\\f1", ""); CALL(MoveFileExW(a, b, 0)); touch(L"t1\\nd2\\f2", ""); break;
        case 8: CALL(DeleteFileW(a)); break;
        case 9: CALL(RemoveDirectoryW(a)); break;
        case 10: CALL(CreateHardLinkW(b, a, NULL)); break;
        case 11: CALL((touch(g_dw[i].a, "new text"), 1)); break;
        case 12: CALL(rename_info(a, b, 0, FALSE)); break;
        }
        CreateDirectoryW(rooted(0, L"t1\\zz_end"), NULL);
        CreateDirectoryW(rooted(0, L"t2\\zz_end"), NULL);
        watch_read(&w1, tree, filter);
        watch_read(&w2, tree, filter);
        if (g_ret) g_err = SEED;        /* the last error of a success is not part of the question */
        ROW("t1=[%s] t2=[%s]", w1.log, w2.log);
        rmtree(g_root);
    }
}

static DWORD WINAPI later_file(void *p) { Sleep(150); touch((const WCHAR *)p, ""); return 0; }

static void grp_dwbuf(int arg)
{
    static const int sizes[] = { 0, 1, 11, 12, 13, 14, 16, 18, 20, 24, 28, 32, 64, 0x10000, 0x10001, 0x100000 };
    static ULONGLONG aligned[0x20002];
    BYTE *buf = (BYTE *)aligned;
    OVERLAPPED ov;
    HANDLE h, ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    int i, k;
    (void)arg;
    _snwprintf(g_root, MAX_PATH, L"%ls\\dwbuf%d", g_dir, g_from);
    CreateDirectoryW(g_root, NULL);
    for (i = 0; i < (int)(sizeof sizes / sizeof *sizes); i++) for (k = 0; k < 3; k++) {    /* k: 0 overlapped, 1 blocking, 2 overlapped + misaligned */
        DWORD n = 0x5555, n2 = 0x5555, e2 = 0, e3 = 0, n3 = 0, z = (DWORD)sizes[i];
        int r2 = -1, r3 = -1;
        WCHAR f1[32], f2[32];
        FILE_NOTIFY_INFORMATION *fi = (FILE_NOTIFY_INFORMATION *)(buf + (k == 2));
        if (!CASE("one_event.%s.%d", k == 0 ? "overlapped" : k == 1 ? "blocking" : "misaligned", sizes[i])) continue;
        _snwprintf(f1, 32, L"f%02d_%d", i, k);          /* 5 characters: 12 + 10 = 22 bytes */
        _snwprintf(f2, 32, L"g%02d_%d", i, k);
        memset(buf, 0, 64);
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        h = open_dir(g_root, k == 1 ? 0 : FILE_FLAG_OVERLAPPED);
        if (k == 1) {
            HANDLE t = CreateThread(NULL, 0, later_file, f1, 0, NULL);
            CALL(ReadDirectoryChangesW(h, buf, z, FALSE, NAMES, &n, NULL, NULL));
            WaitForSingleObject(t, 5000);
            CloseHandle(t);
            ROW("bytes=%lX action=%lu namelen=%lu", n, n && n != 0x5555 ? fi->Action : 0, n && n != 0x5555 ? fi->FileNameLength : 0);
        } else {
            CALL(ReadDirectoryChangesW(h, fi, z, FALSE, NAMES, &n, &ov, NULL));
            if (g_ret) {
                touch(f1, "");
                if (WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0) { r2 = GetOverlappedResult(h, &ov, &n2, FALSE); e2 = r2 ? 0 : GetLastError(); }
                ResetEvent(ev);     /* and once more on the same handle */
                if (r2 != -1 && ReadDirectoryChangesW(h, buf + 1024, 1024, FALSE, NAMES, NULL, &ov, NULL)) {
                    touch(f2, "");
                    if (WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0) { r3 = GetOverlappedResult(h, &ov, &n3, FALSE); e3 = r3 ? 0 : GetLastError(); }
                }
            }
            ROW("first=%d/%lu bytes=%lX action=%lu second=%d/%lu bytes=%lX", r2, e2, n2, n2 && n2 != 0x5555 ? fi->Action : 0, r3, e3, n3);
            CancelIo(h);
        }
        CloseHandle(h);
    }
    for (k = 0; k < 3; k++) {       /* more events than the buffer holds, between two calls */
        static const int bs[] = { 64, 256, 1024 };
        DWORD n[3] = { 0x5555, 0x5555, 0x5555 }, e[3] = { 0, 0, 0 };
        int r[3] = { -1, -1, -1 };
        WCHAR f[32];
        if (!CASE("overflow.%d", bs[k])) continue;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        h = open_dir(g_root, FILE_FLAG_OVERLAPPED);
        CALL(ReadDirectoryChangesW(h, buf, (DWORD)bs[k], FALSE, NAMES, NULL, &ov, NULL));
        for (i = 0; i < 100; i++) { _snwprintf(f, 32, L"many_%d_%03d", k, i); touch(f, ""); }
        for (i = 0; i < 3; i++) {
            if (WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0) { r[i] = GetOverlappedResult(h, &ov, &n[i], FALSE); e[i] = r[i] ? 0 : GetLastError(); }
            ResetEvent(ev);
            if (i < 2 && !ReadDirectoryChangesW(h, buf, (DWORD)bs[k], FALSE, NAMES, NULL, &ov, NULL)) break;
            if (i == 1) touch(L"after", "");
        }
        ROW("1st=%d/%lu:%lX 2nd=%d/%lu:%lX 3rd_after_new_file=%d/%lu:%lX", r[0], e[0], n[0], r[1], e[1], n[1], r[2], e[2], n[2]);
        CancelIo(h);
        CloseHandle(h);
        DeleteFileW(rooted(0, L"after"));
    }
    for (k = 0; k < 2; k++) {
        if (!CASE(k ? "no_filter" : "null_buffer")) continue;
        h = open_dir(g_root, FILE_FLAG_OVERLAPPED);
        memset(&ov, 0, sizeof ov);
        CALL(ReadDirectoryChangesW(h, k ? buf : NULL, 1024, FALSE, k ? 0 : NAMES, NULL, &ov, NULL));
        ROW(NULL);
        CancelIo(h);
        CloseHandle(h);
    }
}

/* ==== heap alignment ==== */
static void *(*g_mal[2])(size_t);
static void (*g_fre[2])(void *);
static HANDLE g_heap;
static void *h_alloc(int how, SIZE_T n)
{
    void *p;
    switch (how) {
    case 0: return HeapAlloc(GetProcessHeap(), 0, n);
    case 1: return HeapAlloc(g_heap, 0, n);
    case 2: p = HeapAlloc(GetProcessHeap(), 0, n / 2 + 1); return p ? HeapReAlloc(GetProcessHeap(), 0, p, n) : NULL;
    case 3: p = HeapAlloc(GetProcessHeap(), 0, n * 2); return p ? HeapReAlloc(GetProcessHeap(), 0, p, n) : NULL;
    case 4: return LocalAlloc(LMEM_FIXED, n);
    case 5: return GlobalAlloc(GMEM_FIXED, n);
    case 6: p = LocalAlloc(LMEM_MOVEABLE, n); return p ? LocalLock(p) : NULL;
    case 7: p = GlobalAlloc(GMEM_MOVEABLE, n); return p ? GlobalLock(p) : NULL;
    case 8: return malloc(n);
    case 9: return g_mal[0] ? g_mal[0](n) : NULL;
    default: return g_mal[1] ? g_mal[1](n) : NULL;
    }
}
static void h_free(int how, void *p)
{
    if (how == 1) HeapFree(g_heap, 0, p);
    else if (how == 6) { p = LocalHandle(p); LocalUnlock(p); LocalFree(p); }
    else if (how == 7) { p = GlobalHandle(p); GlobalUnlock(p); GlobalFree(p); }
    else if (how == 8) free(p);
    else if (how >= 9) g_fre[how - 9](p);
    else HeapFree(GetProcessHeap(), 0, p);
}
static void grp_heap(int arg)
{
    static const char *const hn[] = { "HeapAlloc.process", "HeapAlloc.private", "HeapReAlloc.grow", "HeapReAlloc.shrink", "LocalAlloc.fixed", "GlobalAlloc.fixed",
                                      "LocalAlloc.moveable", "GlobalAlloc.moveable", "malloc.own_crt", "malloc.ucrtbase", "malloc.msvcrt" };
    static const struct { SIZE_T lo, hi; } rg[] = { { 1, 8 }, { 9, 16 }, { 17, 64 }, { 65, 256 }, { 257, 1024 }, { 1025, 2048 }, { 2049, 4096 } };
    static const SIZE_T big[] = { 4608, 5120, 8192, 12288, 16368, 16376, 16384, 16385, 20000, 32768, 65536, 100000, 0x60000, 0x7E000, 0x7F000, 0x7FFF0, 0x80000,
                                  0x100000, 0x400000, 0x1000000 };
    static const DWORD opts[] = { 0, 0x10000 /* HEAP_CREATE_ALIGN_16 */, HEAP_NO_SERIALIZE };
    static void *ptr[8];
    HMODULE u = LoadLibraryW(L"ucrtbase.dll"), m = LoadLibraryW(L"msvcrt.dll");
    int how, r, i, o;
    (void)arg;
    if (u) { g_mal[0] = GET(u, "malloc"); g_fre[0] = GET(u, "free"); }
    if (m) { g_mal[1] = GET(m, "malloc"); g_fre[1] = GET(m, "free"); }
    for (how = 0; how < 11; how++) for (o = 0; o < (how == 1 ? 3 : 1); o++) {
        char tag[64];
        if (how == 1) snprintf(tag, sizeof tag, "%s.options%lX", hn[how], opts[o]);
        else snprintf(tag, sizeof tag, "%s", hn[how]);
        if (how == 1) { g_heap = HeapCreate(opts[o], 0, 0); if (!g_heap) continue; }
        for (r = 0; r < 7; r++) {
            DWORD seen = 0, misses = 0;
            SIZE_T z;
            if (!CASE("%s.%lu-%lu", tag, (unsigned long)rg[r].lo, (unsigned long)rg[r].hi)) continue;
            for (z = rg[r].lo; z <= rg[r].hi; z++) {
                for (i = 0; i < 4; i++) { ptr[i] = h_alloc(how, z); if (ptr[i]) seen |= 1u << ((ULONG_PTR)ptr[i] & 15); else misses++; }
                for (i = 0; i < 4; i++) if (ptr[i]) h_free(how, ptr[i]);
            }
            g_ret = misses; g_err = SEED;
            /* bit n: an address with (address & 15) == n was returned */
            ROW("low4_seen=%lX aligned16=%d", seen, seen == 1);
        }
        for (r = 0; r < (int)(sizeof big / sizeof *big); r++) {
            DWORD seen = 0, page = 0;
            if (!CASE("%s.%lu", tag, (unsigned long)big[r])) continue;
            for (i = 0; i < 8; i++) { ptr[i] = h_alloc(how, big[r]); if (ptr[i]) seen |= 1u << ((ULONG_PTR)ptr[i] & 15); }
            for (i = 0; i < 8; i++) if (ptr[i]) { if (big[r] >= 0x100000) page |= (DWORD)((ULONG_PTR)ptr[i] & 0xFFF); h_free(how, ptr[i]); }
            g_ret = seen != 0; g_err = SEED;
            ROW("low4_seen=%lX aligned16=%d page_offset=%lX", seen, seen == 1, page);
        }
        if (how == 1) { HeapDestroy(g_heap); g_heap = NULL; }
    }
}

/* ==== reparse points: how small may the buffer be ==== */
typedef NTS (WINAPI *ntfs_t)(HANDLE, HANDLE, void *, void *, Iosb *, ULONG, void *, ULONG, void *, ULONG);
static DWORD junction_data(BYTE *b, const WCHAR *target)
{
    WCHAR sub[MAX_PATH + 8];
    WORD sl, pl, dl, v;
    DWORD tag = 0xA0000003u;
    _snwprintf(sub, MAX_PATH + 8, L"\\??\\%ls", target);
    sub[MAX_PATH + 7] = 0;
    sl = (WORD)(wcslen(sub) * 2); pl = (WORD)(wcslen(target) * 2); dl = (WORD)(8 + sl + 2 + pl + 2);
    memset(b, 0, 8u + dl);
    memcpy(b, &tag, 4); memcpy(b + 4, &dl, 2);
    memcpy(b + 10, &sl, 2);
    v = (WORD)(sl + 2); memcpy(b + 12, &v, 2); memcpy(b + 14, &pl, 2);
    memcpy(b + 16, sub, sl); memcpy(b + 16 + sl + 2, target, pl);
    return 8u + dl;
}
static const char *amount(ULONG_PTR v, DWORD full, DWORD asked) { return v == full ? "full" : v == asked ? "asked" : v == 0x5555 ? "kept" : v ? "other" : "0"; }
static HANDLE open_link(const WCHAR *link, DWORD fl)
{
    return CreateFileW(link, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | fl, NULL);
}
static void grp_reparse(int arg)       /* 0: a junction (Microsoft tag), 1: a tag of a third party with a GUID */
{
    static const int gs[] = { 0, 1, 4, 7, 8, 12, 16, 20, 23, 24, 25, 27, 28, 29, 32, 64, -1, 0x4000 };      /* -1: one byte less than the data */
    static const int ds[] = { 0, 7, 8, 9, 16, 23, 24, 25, 28 };
    static BYTE b[0x4000], out[0x4000], third[40];
    static const BYTE guid[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    ntfs_t nfs = GET(g_nt, "NtFsControlFile");
    WCHAR target[MAX_PATH], link[MAX_PATH], file[MAX_PATH], nm[32];
    HANDLE h, ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD n, got, tag = arg ? 0x00000020u : 0xA0000003u, full, two[2];
    WORD dl = 8;
    BYTE *set;
    int i;
    _snwprintf(nm, 32, L"rp%d_%d", arg, g_from);
    CreateDirectoryW(path_in(target, L"rp_target"), NULL);
    CreateDirectoryW(path_in(link, nm), NULL);
    h = open_link(link, 0);
    full = junction_data(b, target);
    memcpy(third, &tag, 4); memcpy(third + 4, &dl, 2); memcpy(third + 8, guid, 16); memcpy(third + 24, "payload", 8);
    set = arg ? third : b;
    n = arg ? 32 : full;
    two[0] = tag; two[1] = 0;
    if (CASE("set.tag_only")) { CALL(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, two, 8, NULL, 0, &got, NULL)); ROW(NULL); }
    for (i = 4; i > 0; i--) if (CASE("set.short_by_%d", i)) { CALL(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, set, n - (DWORD)i, NULL, 0, &got, NULL)); ROW(NULL); }
    if (CASE("set.with_out_buffer")) { CALL(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, set, n, out, 64, &got, NULL)); ROW(NULL); }
    if (CASE("set.full")) { CALL(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, set, n, NULL, 0, &got, NULL)); ROW(NULL); }
    else DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, set, n, NULL, 0, &got, NULL);
    for (i = 0; i < (int)(sizeof gs / sizeof *gs); i++) {
        DWORD z = gs[i] == -1 ? n - 1 : (DWORD)gs[i], k, same;
        char zn[16];
        Iosb io;
        if (gs[i] == -1) strcpy(zn, "full-1"); else snprintf(zn, sizeof zn, "%d", gs[i]);
        for (k = 0; k < 2; k++) {
            if (!CASE("get.%s.%s", k ? "NtFsControlFile" : "DeviceIoControl", zn)) continue;
            memset(out, 0xCC, sizeof out); got = 0x5555;
            io.Pointer = NULL; io.Status = 0x5555; io.Information = 0x5555;
            if (k) CALL(nfs(h, NULL, NULL, NULL, &io, FSCTL_GET_REPARSE_POINT, NULL, 0, out, z));
            else CALL(DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, out, z, &got, NULL));
            for (same = 0; same < n && same < z && out[same] == set[same]; same++) {}
            if (k) ROWST("iosb=%08lX info=%s same_bytes=%s", (unsigned long)io.Status, amount(io.Information, n, z), same == n ? "full" : same == z ? "asked" : "less");
            else ROW("bytes=%s same_bytes=%s untouched=%d", amount(got, n, z), same == n ? "full" : same == z ? "asked" : "less", out[0] == 0xCC);
        }
        /* as wave_1274: overlapped, with a completion port that is skipped on success */
        if (z != 16 && z != 24 && z != 27 && z != 28 && z != 0x4000) continue;
        for (k = 0; k < 2; k++) {
            OVERLAPPED ov, *pov = NULL;
            DWORD by = 0x5555, ge, e;
            ULONG_PTR key = 0;
            BOOL gq, sig;
            HANDLE hq, iocp;
            LONGLONG r;
            if (!CASE("get.%s.%s", k ? "NtFsControlFile_iocp" : "DeviceIoControl_iocp", zn)) continue;
            hq = open_link(link, FILE_FLAG_OVERLAPPED);
            iocp = CreateIoCompletionPort(hq, NULL, 0x7E9A, 1);
            SetFileCompletionNotificationModes(hq, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS);
            memset(&ov, 0, sizeof ov);
            ov.hEvent = ev;
            ResetEvent(ev);
            got = 0x5555; io.Status = 0x5555; io.Information = 0x5555;
            if (!k) CALL(DeviceIoControl(hq, FSCTL_GET_REPARSE_POINT, NULL, 0, out, z, &got, &ov));
            else CALL(nfs(hq, ev, NULL, (void *)(ULONG_PTR)0x7101, &io, FSCTL_GET_REPARSE_POINT, NULL, 0, out, z));
            r = g_ret; e = g_err;
            sig = WaitForSingleObject(ev, 0) == WAIT_OBJECT_0;
            SetLastError(0);
            gq = GetQueuedCompletionStatus(iocp, &by, &key, &pov, 50);
            ge = GetLastError();
            g_ret = r; g_err = e;
            if (!k) ROW("bytes=%s internal=%08lX high=%s event=%d queued=%d/%lu/%d", amount(got, n, z), (unsigned long)ov.Internal, amount(ov.InternalHigh, n, z), sig, gq, ge, pov == &ov);
            else ROWST("iosb=%08lX info=%s event=%d queued=%d/%lu/%d", (unsigned long)io.Status, amount(io.Information, n, z), sig, gq, ge, pov == (OVERLAPPED *)(ULONG_PTR)0x7101);
            CloseHandle(hq);
            CloseHandle(iocp);
        }
    }
    for (i = 0; i < 2 && !arg; i++) if (CASE("get.not_a_reparse_point.%d", i ? 0x4000 : 12)) {
        HANDLE t = CreateFileW(target, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CALL(DeviceIoControl(t, FSCTL_GET_REPARSE_POINT, NULL, 0, out, i ? 0x4000 : 12, &got, NULL));
        ROW(NULL);
        CloseHandle(t);
    }
    for (i = 0; i < 9; i++) {
        BYTE del[32] = { 0 };
        if (!CASE("delete.%d", ds[i])) continue;
        QUIET(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, set, n, NULL, 0, &got, NULL));
        memcpy(del, &tag, 4);
        if (arg) memcpy(del + 8, guid, 16);
        CALL(DeviceIoControl(h, FSCTL_DELETE_REPARSE_POINT, del, (DWORD)ds[i], NULL, 0, &got, NULL));
        ROW(NULL);
    }
    if (!arg && CASE("set.mount_point_on_a_file")) {
        HANDLE f = CreateFileW(path_in(file, L"rp_file"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        CALL(DeviceIoControl(f, FSCTL_SET_REPARSE_POINT, b, full, NULL, 0, &got, NULL));
        ROW(NULL);
        CloseHandle(f);
    }
    CloseHandle(h);
}

/* ==== the file system name buffer of tests/wave_1066*.c:88-97 ==== */
static void grp_volinfo(int arg)
{
    static const DWORD ns[] = { 0, 1, 2, 3, 4, 5, 6, 8, 32, 261 };
    WCHAR root[4];
    int i, k, lab;
    HANDLE h = CreateFileW(g_dir, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    (void)arg;
    wcsncpy(root, g_dir, 3);
    root[3] = 0;
    for (k = 0; k < 2; k++) for (lab = 0; lab < 2; lab++) for (i = 0; i < 10; i++) {
        WCHAR s[300] = L"zz";
        DWORD mc = 0xDEAD, fl = 0xDEAD;
        if (!CASE("%s.%s.%lu", lab ? "label" : "fsname", k ? "by_path" : "by_handle", ns[i])) continue;
        if (k) CALL(GetVolumeInformationW(root, lab ? s : NULL, lab ? ns[i] : 0, NULL, &mc, &fl, lab ? NULL : s, lab ? 0 : ns[i]));
        else CALL(GetVolumeInformationByHandleW(h, lab ? s : NULL, lab ? ns[i] : 0, NULL, &mc, &fl, lab ? NULL : s, lab ? 0 : ns[i]));
        if (lab) ROW("untouched=%d maxcomp=%lX flags_set=%d", !wcscmp(s, L"zz"), mc, fl != 0xDEAD);
        else ROW("fs=%ls maxcomp=%lX flags_set=%d", s, mc, fl != 0xDEAD);
    }
    CloseHandle(h);
}

/* ==== WinHTTP timeouts, the steps of tests/wave_1063*.c ==== */
static PF(BOOL, (WINAPI *g_qo))(HINTERNET, DWORD, void *, DWORD *);
static PF(BOOL, (WINAPI *g_so))(HINTERNET, DWORD, void *, DWORD);
static HINTERNET g_h[4];
static const char *const g_hn[] = { "session", "connect", "request", "request2" };
static const struct { const char *n; DWORD o; } g_to[] = { { "resolve", WINHTTP_OPTION_RESOLVE_TIMEOUT }, { "send", WINHTTP_OPTION_SEND_TIMEOUT },
    { "receive", WINHTTP_OPTION_RECEIVE_TIMEOUT }, { "response", WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT } };
static void http_query(const char *when, int k, int i)
{
    DWORD v = 0xDEADBEEF, n = 4;
    if (!g_h[k] || !CASE("%s.query.%s.%s", when, g_hn[k], g_to[i].n)) return;
    CALL(g_qo(g_h[k], g_to[i].o, &v, &n));
    ROW("value=%ld size=%lu", (long)v, n);
}
static void http_all(const char *when) { int i, k; for (i = 0; i < 4; i++) for (k = 0; k < 4; k++) http_query(when, k, i); }
static void http_set(const char *when, int k, int i, long val)
{
    DWORD v = (DWORD)val;
    if (!CASE("%s.set.%s.%s.%ld", when, g_hn[k], g_to[i].n, val)) return;
    CALL(g_so(g_h[k], g_to[i].o, &v, 4));
    ROW(NULL);
}
static void grp_winhttp(int arg)
{
    HMODULE w = LoadLibraryW(L"winhttp.dll");
    PF(HINTERNET, (WINAPI *o))(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD) = w ? GET(w, "WinHttpOpen") : NULL;
    PF(HINTERNET, (WINAPI *c))(HINTERNET, const WCHAR *, INTERNET_PORT, DWORD) = w ? GET(w, "WinHttpConnect") : NULL;
    PF(HINTERNET, (WINAPI *rq))(HINTERNET, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD) = w ? GET(w, "WinHttpOpenRequest") : NULL;
    static const long vals[] = { 0, -1, 90000, 100000 };
    int i;
    (void)arg;
    g_qo = w ? GET(w, "WinHttpQueryOption") : NULL;
    g_so = w ? GET(w, "WinHttpSetOption") : NULL;
    if (!o || !c || !rq || !g_qo || !g_so) return;
    g_h[0] = o(L"q1440", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    g_h[1] = c(g_h[0], L"localhost", 80, 0);
    http_all("1fresh");
    for (i = 0; i < 3; i++) http_set("2", 0, i, 0xDEAD);
    g_h[2] = rq(g_h[1], NULL, NULL, NULL, NULL, NULL, 0);
    http_all("2set_on_session");
    http_set("3", 1, 3, 30000);
    http_set("3", 2, 3, 30000);
    http_all("3response_on_request");
    http_set("4", 0, 3, 48880);      /* wave_1063*.c:192 reads this one back */
    http_all("4response_on_session");
    g_h[3] = rq(g_h[1], NULL, NULL, NULL, NULL, NULL, 0);
    http_all("5new_request");
    for (i = 0; i < 4; i++) {
        char when[16];
        snprintf(when, sizeof when, "6value%d", i);
        http_set(when, 0, 3, vals[i]);
        http_query(when, 0, 3);
        http_query(when, 0, 2);
    }
}

/* ==== a datagram socket without SO_BROADCAST, the steps of tests/wave_1047*.c ==== */
static void grp_bcast(int arg)
{
    HMODULE w = LoadLibraryW(L"ws2_32.dll"), ip = LoadLibraryW(L"iphlpapi.dll");
    PF(int, (WINAPI *start))(WORD, WSADATA *) = GET(w, "WSAStartup");
    PF(SOCKET, (WINAPI *sk))(int, int, int) = GET(w, "socket");
    PF(int, (WINAPI *cn))(SOCKET, const struct sockaddr *, int) = GET(w, "connect");
    PF(int, (WINAPI *bd))(SOCKET, const struct sockaddr *, int) = GET(w, "bind");
    PF(int, (WINAPI *st))(SOCKET, const char *, int, int, const struct sockaddr *, int) = GET(w, "sendto");
    PF(int, (WINAPI *sd))(SOCKET, const char *, int, int) = GET(w, "send");
    PF(int, (WINAPI *gs))(SOCKET, int, int, char *, int *) = GET(w, "getsockopt");
    PF(int, (WINAPI *ss))(SOCKET, int, int, const char *, int) = GET(w, "setsockopt");
    PF(int, (WINAPI *cl))(SOCKET) = GET(w, "closesocket");
    PF(DWORD, (WINAPI *gb))(DWORD, DWORD *) = ip ? GET(ip, "GetBestInterface") : NULL;
    static const struct { const char *n; DWORD a; } to[] = { { "255.255.255.255", 0xFFFFFFFF }, { "127.0.0.1", 0x7F000001 }, { "192.0.2.1", 0xC0000201 },
        { "240.0.0.1", 0xF0000001 }, { "0.0.0.0", 0 }, { "127.255.255.255", 0x7FFFFFFF } };
    static const char *const bn[] = { "unbound", "bound_any", "bound_loopback" };
    WSADATA wd;
    int b, i, set, k;
    (void)arg;
    start(MAKEWORD(2, 2), &wd);
    /* bound to 127.0.0.1 there is no route to the network, so the order of the two checks shows */
    for (b = 0; b < 3; b++) for (set = 0; set < 2; set++) for (i = 0; i < 6; i++) for (k = 0; k < 2; k++) {
        struct sockaddr_in a, l;
        int v = set, len = sizeof v, o = 7, r1, r2;
        SOCKET s;
        LONGLONG r;
        DWORD e, e1, e2;
        if (!CASE("%s.%s.%s.%s", k ? "connect" : "sendto", bn[b], set ? "so_broadcast" : "plain", to[i].n)) continue;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_port = 0x0900; a.sin_addr.s_addr = _byteswap_ulong(to[i].a);
        l = a;
        l.sin_port = 0;
        l.sin_addr.s_addr = b == 2 ? 0x0100007F : 0;
        s = sk(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (b) bd(s, (struct sockaddr *)&l, sizeof l);
        if (set) ss(s, SOL_SOCKET, SO_BROADCAST, (char *)&v, sizeof v);
        if (!k) {
            CALL(st(s, "test", 4, 0, (struct sockaddr *)&a, sizeof a));
            if (g_ret >= 0) g_err = SEED;
            ROW(NULL);
        } else {
            CALL(cn(s, (struct sockaddr *)&a, sizeof a));
            r = g_ret; e = g_ret ? g_err : SEED;
            CALL(sd(s, "test", 4, 0)); r1 = (int)g_ret; e1 = r1 < 0 ? g_err : 0;
            CALL(st(s, "test", 4, 0, (struct sockaddr *)&a, sizeof a)); r2 = (int)g_ret; e2 = r2 < 0 ? g_err : 0;
            gs(s, SOL_SOCKET, SO_BROADCAST, (char *)&o, &len);
            g_ret = r; g_err = e;
            ROW("then_send=%d/%lu then_sendto=%d/%lu so_broadcast=%d", r1, e1, r2, e2, o);
        }
        cl(s);
    }
    if (gb && CASE("GetBestInterface.255.255.255.255")) { DWORD idx = 0; CALL(gb(0xFFFFFFFF, &idx)); g_err = SEED; ROW("found=%d", idx != 0); }
}

/* ==== WoW64: the numbers in the stubs of ntdll (32-bit programs only) ==== */
#ifndef _WIN64
/* the call a stub makes, with a number of our choice: eax = number, no arguments worth reading */
static NTS __declspec(naked) wow_call(DWORD number, void *gate)
{
#ifdef _MSC_VER
    __asm { mov eax, [esp + 4]
            mov edx, [esp + 8]
            call edx
            ret }
#else
    (void)number; (void)gate;
    __asm__("movl 4(%esp), %eax\n\tmovl 8(%esp), %edx\n\tcall *%edx\n\tret");
#endif
}
#endif
static void grp_wow(int arg)
{
    Pe p;
    WCHAR f[MAX_PATH + 20];
    DWORD i, *names, top = 0, count = 0;
    const char *topname = "none";
    (void)arg;
    GetSystemDirectoryW(f, MAX_PATH);
    wcscat(f, L"\\ntdll.dll");
    if (!pe_open(&p, f)) { INFO("file", "unreadable"); return; }
    names = rva(&p, p.ed->AddressOfNames);
    for (i = 0; i < p.ed->NumberOfNames; i++) {
        const char *n = rva(&p, names[i]);
        WORD *ords = rva(&p, p.ed->AddressOfNameOrdinals);
        const BYTE *c = rva(&p, func_of(&p, ords[i]));
        DWORD num;
        int stub;
        if (!n || !c || strncmp(n, "Nt", 2)) continue;
#ifdef _WIN64
        stub = c[0] == 0x4C && c[1] == 0x8B && c[2] == 0xD1 && c[3] == 0xB8;    /* mov r10, rcx; mov eax, number */
        memcpy(&num, c + 4, 4);
#else
        stub = c[0] == 0xB8;                                                    /* mov eax, number */
        memcpy(&num, c + 1, 4);
#endif
        if (stub) { count++; if ((num & 0xFFFF) > top) { top = num & 0xFFFF; topname = n; } }
        if (strncmp(n, "NtWow64", 7)) continue;
        if (!CASE("stub.%s", n)) continue;
        g_ret = stub ? (LONGLONG)num : -1; g_err = SEED;
        ROW("hex=%lX bytes=%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X", stub ? num : 0, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9], c[10], c[11],
            c[12], c[13], c[14], c[15]);
    }
    if (CASE("highest_stub")) { g_ret = top; g_err = SEED; ROW("hex=%lX name=%s stubs=%lu", top, topname, count); }
#ifndef _WIN64
    {   /* the address every stub calls: b8 number, ba address, ff d2 */
        const BYTE *c = GET(g_nt, "NtClose");
        void *gate = NULL;
        DWORD num, base;
        int k;
        if (c && c[0] == 0xB8 && c[5] == 0xBA) memcpy(&gate, c + 6, 4);
        for (k = 0; k < 2; k++) for (i = 0; i < 8; i++) {
            base = k ? top + 1 : 0x1E9;
            num = base + i;
            if (!CASE("call.%s%lu.%lX", k ? "past_top+" : "", k ? i : 0, k ? 0 : num)) continue;
            if (!gate) { SKIPROW("no_gate"); continue; }
            CALL(wow_call(num, gate));
            ROWST("number=%lX", num);
        }
    }
#endif
}

/* ==== the unload ring and user32 ==== */
static BYTE g_img[0x1000];
static DWORD g_str;
#define RV(off) ((DWORD)(off) + 0x1C00)     /* file offset -> RVA in the second section */
static DWORD put_str(const char *s) { DWORD at = g_str; memcpy(g_img + at, s, strlen(s) + 1); g_str += (DWORD)strlen(s) + 1; return RV(at); }

/* a DLL that imports one function of each DLL in the list and exports dep_value */
static int write_dll(const WCHAR *path, const char *self, const char *const (*imp)[2], int nimp, DWORD stamp)
{
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)g_img;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(g_img + 0x80);
    IMAGE_SECTION_HEADER *sec;
    IMAGE_IMPORT_DESCRIPTOR *id = (IMAGE_IMPORT_DESCRIPTOR *)(g_img + 0x400);
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(g_img + 0x600);
    DWORD thunk = 0x500, w = 0, *tab = (DWORD *)(g_img + 0x640);
    HANDLE h;
    int i, ok;
    memset(g_img, 0, sizeof g_img);
    g_str = 0x700;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.TimeDateStamp = stamp;
    nt->FileHeader.SizeOfOptionalHeader = sizeof nt->OptionalHeader;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | IMAGE_FILE_DLL;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
    memcpy(g_img + 0x200, "\xB8\x01\x00\x00\x00\xC3", 6);                   /* DllMain: return TRUE */
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE | IMAGE_FILE_DLL;
    nt->OptionalHeader.ImageBase = 0x10000000;
    memcpy(g_img + 0x200, "\xB8\x01\x00\x00\x00\xC2\x0C\x00", 8);
#endif
    memcpy(g_img + 0x210, "\xB8\x07\x00\x00\x00\xC3", 6);                   /* dep_value: return 7 */
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nt->OptionalHeader.AddressOfEntryPoint = nt->OptionalHeader.BaseOfCode = 0x1000;
    nt->OptionalHeader.SizeOfCode = 0x200;
    nt->OptionalHeader.SizeOfInitializedData = 0xC00;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x3000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    nt->OptionalHeader.SizeOfStackReserve = nt->OptionalHeader.SizeOfHeapReserve = 0x100000;
    nt->OptionalHeader.SizeOfStackCommit = nt->OptionalHeader.SizeOfHeapCommit = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".text", 5);
    sec[0].Misc.VirtualSize = sec[0].SizeOfRawData = 0x200;
    sec[0].VirtualAddress = 0x1000;
    sec[0].PointerToRawData = 0x200;
    sec[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    memcpy(sec[1].Name, ".data", 5);
    sec[1].Misc.VirtualSize = sec[1].SizeOfRawData = 0xC00;
    sec[1].VirtualAddress = 0x2000;
    sec[1].PointerToRawData = 0x400;
    sec[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    for (i = 0; i < nimp; i++) {
        ULONG_PTR *t = (ULONG_PTR *)(g_img + thunk);
        id[i].Name = put_str(imp[i][0]);
        g_str = ((g_str + 1) & ~1u) + 2;        /* the hint before the name */
        t[0] = t[2] = put_str(imp[i][1]) - 2;
        id[i].OriginalFirstThunk = RV(thunk);
        id[i].FirstThunk = RV(thunk + 2 * sizeof *t);
        thunk += 4 * sizeof *t;
    }
    if (nimp) { nt->OptionalHeader.DataDirectory[1].VirtualAddress = RV(0x400); nt->OptionalHeader.DataDirectory[1].Size = (DWORD)((nimp + 1) * sizeof *id); }
    ed->Name = put_str(self);
    ed->Base = ed->NumberOfFunctions = ed->NumberOfNames = 1;
    ed->AddressOfFunctions = RV(0x640);
    ed->AddressOfNames = RV(0x644);
    ed->AddressOfNameOrdinals = RV(0x648);
    tab[0] = 0x1010;
    tab[1] = put_str("dep_value");
    nt->OptionalHeader.DataDirectory[0].VirtualAddress = RV(0x600);
    nt->OptionalHeader.DataDirectory[0].Size = 0x60;
    h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    ok = h != INVALID_HANDLE_VALUE && WriteFile(h, g_img, sizeof g_img, &w, NULL) && w == sizeof g_img;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok;
}

typedef struct { void *BaseAddress; SIZE_T SizeOfImage; ULONG Sequence, TimeDateStamp, CheckSum; WCHAR ImageName[32]; ULONG Version[2]; } UnloadEvent;
static ULONG g_seen;        /* events with a smaller Sequence were already shown */
static void ring(char *d, size_t n)
{
    PF(void, (WINAPI *ex))(ULONG **, ULONG **, void ***) = GET(g_nt, "RtlGetUnloadEventTraceEx");
    ULONG *size = NULL, *count = NULL, i, s;
    void **arr = NULL;
    size_t u;
    if (!ex) { snprintf(d, n, "no_api"); return; }
    ex(&size, &count, &arr);
    if (!size || !count || !arr) { snprintf(d, n, "no_ring"); return; }
    if (!*arr) { snprintf(d, n, "empty(null)"); return; }
    u = (size_t)snprintf(d, n, "entry_size=%s count=%lu: ", *size == sizeof(UnloadEvent) ? "expected" : "other", *count);
    for (s = g_seen; s < 64 && u < n - 80; s++) {
        const UnloadEvent *e = NULL;
        for (i = 0; i < *count; i++) {
            e = (const UnloadEvent *)((BYTE *)*arr + (SIZE_T)i * *size);
            if (e->Sequence == s && e->BaseAddress) break;
        }
        if (i == *count) break;
        u += (size_t)snprintf(d + u, n - u, "%lu=%.32ls;", s, e->ImageName);
        g_seen = s + 1;
    }
}
static void unload_row(void)
{
    static char d[1800];
    ring(d, sizeof d);
    ROW("main=%d dep=%d user32=%d gdi32=%d win32u=%d gdi32full=%d ring %s", GetModuleHandleW(L"q_main.dll") != NULL, GetModuleHandleW(L"q_dep.dll") != NULL,
        GetModuleHandleW(L"user32.dll") != NULL, GetModuleHandleW(L"gdi32.dll") != NULL, GetModuleHandleW(L"win32u.dll") != NULL,
        GetModuleHandleW(L"gdi32full.dll") != NULL, d);
}
static void grp_unload(int arg)        /* arg & 3: import order; arg & 4: user32 is held from the start */
{
    static const char *const v0[][2] = { { "KERNEL32.dll", "GetTickCount" }, { "USER32.dll", "GetSystemMetrics" }, { "q_dep.dll", "dep_value" } };    /* the order of unload_dll.dll */
    static const char *const v1[][2] = { { "KERNEL32.dll", "GetTickCount" }, { "q_dep.dll", "dep_value" }, { "USER32.dll", "GetSystemMetrics" } };
    WCHAR sub[MAX_PATH], pm[MAX_PATH], pd[MAX_PATH], nm[32];
    HMODULE m = NULL, held = NULL, u;
    int round;
    _snwprintf(nm, 32, L"ul%d", arg);
    CreateDirectoryW(path_in(sub, nm), NULL);
    _snwprintf(pm, MAX_PATH, L"%ls\\q_main.dll", sub);
    _snwprintf(pd, MAX_PATH, L"%ls\\q_dep.dll", sub);
    write_dll(pd, "q_dep.dll", v1, 1, 0x65000001);
    write_dll(pm, "q_main.dll", (arg & 3) == 0 ? v0 : v1, (arg & 3) == 2 ? 2 : 3, 0x65000002);
    if (arg & 4) held = LoadLibraryW(L"user32.dll");
    if (CASE("before")) { g_ret = held != NULL; g_err = SEED; unload_row(); }
    for (round = 1; round <= 2; round++) {
        if (CASE("load%d", round)) { CALL((m = LoadLibraryExW(pm, NULL, LOAD_WITH_ALTERED_SEARCH_PATH)) != NULL); if (m) g_err = SEED; unload_row(); }
        if (CASE("free%d", round)) { if (!m) SKIPROW("not_loaded"); else { CALL(FreeLibrary(m)); if (g_ret) g_err = SEED; unload_row(); } }
    }
    if (CASE("user32_alone")) { u = LoadLibraryW(L"user32.dll"); CALL(FreeLibrary(u)); g_err = SEED; unload_row(); }
    if (held && CASE("release_held")) { CALL(FreeLibrary(held)); g_err = SEED; unload_row(); }
}

/* ==== NtGetNlsSectionPtr ==== */
static void grp_nls(int arg)
{
    static const struct { ULONG t, id; } q[] = { { 11, 1252 }, { 12, 1 }, { 9, 0 }, { 11, 437 }, { 11, 932 }, { 11, 65001 }, { 12, 2 }, { 12, 5 }, { 12, 6 }, { 12, 13 },
                                                 { 10, 0 }, { 11, 0 }, { 12, 0 }, { 8, 0 }, { 13, 0 }, { 14, 0 } };
    PF(NTS, (WINAPI *f))(ULONG, ULONG, void *, void **, SIZE_T *) = GET(g_nt, "NtGetNlsSectionPtr");
    int i;
    (void)arg;
    for (i = 0; i < 16; i++) {
        void *p1 = NULL, *p2 = NULL, *p3 = SENT;
        SIZE_T s1 = 0, s2 = 0, s3 = 0x5555;
        NTS r1;
        MEMORY_BASIC_INFORMATION m;
        if (!CASE("type%lu.id%lu", q[i].t, q[i].id)) continue;
        memset(&m, 0, sizeof m);
        CALL(f(q[i].t, q[i].id, NULL, &p1, &s1));
        r1 = (NTS)g_ret;
        CALL(f(q[i].t, q[i].id, NULL, &p2, &s2));
        QUIET(f(q[i].t, q[i].id, NULL, &p3, &s3));
        if (p1) VirtualQuery(p1, &m, sizeof m);
        ROWST("first=%08lX pointer=%d size=%llX second_size=%llX same_pointer=%d with_seeded_pointer=%s size=%llX region=%llX type=%lX protect=%lX", (unsigned long)r1, p1 != NULL,
              (unsigned long long)s1, (unsigned long long)s2, p1 == p2, p3 == SENT ? "kept" : p3 == p1 ? "same" : p3 ? "other" : "zero", (unsigned long long)s3,
              (unsigned long long)m.RegionSize, m.Type, m.Protect);
    }
    if (CASE("no_size_pointer")) { void *p = NULL; CALL(f(11, 1252, NULL, &p, NULL)); ROWST("pointer=%d", p != NULL); }
    if (CASE("no_pointer")) { SIZE_T s = 0x5555; CALL(f(11, 1252, NULL, NULL, &s)); ROWST("size=%llX", (unsigned long long)s); }
}

/* ==== NtOpenThread / NtOpenProcess: the output handle when they fail ==== */
typedef struct { HANDLE pid, tid; } Cid;
#define ID(n) ((HANDLE)(ULONG_PTR)(n))
static DWORD WINAPI idle_thread(void *p) { WaitForSingleObject((HANDLE)p, 20000); return 0; }
static void grp_openid(int arg)
{
    typedef NTS (WINAPI *open_t)(HANDLE *, DWORD, OAttr *, Cid *);
    static const char *const cn[] = { "id_7FFFFFFE", "no_oa_no_cid", "no_cid", "no_oa_own", "own", "zero_cid", "own_pid_wrong_tid", "wrong_pid_own_tid", "id_odd", "oa_with_name",
                                      "oa_length_0", "refused_empty_dacl", "system_process" };
    open_t fn[2];
    HANDLE stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    SECURITY_DESCRIPTOR sd;
    ACL acl;
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    HMODULE adv = LoadLibraryW(L"advapi32.dll");
    PF(BOOL, (WINAPI *isd))(void *, DWORD) = GET(adv, "InitializeSecurityDescriptor");
    PF(BOOL, (WINAPI *iac))(ACL *, DWORD, DWORD) = GET(adv, "InitializeAcl");
    PF(BOOL, (WINAPI *sda))(void *, BOOL, ACL *, BOOL) = GET(adv, "SetSecurityDescriptorDacl");
    DWORD tid = 0, tid2 = 0, me = GetCurrentProcessId(), old;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR cmd[MAX_PATH + 32], exe[MAX_PATH];
    HANDLE *ro = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    int k, i;
    (void)arg;
    fn[0] = GET(g_nt, "NtOpenThread");
    fn[1] = GET(g_nt, "NtOpenProcess");
    isd(&sd, 1); iac(&acl, sizeof acl, 2); sda(&sd, TRUE, &acl, FALSE);
    CreateThread(NULL, 0, idle_thread, stop, 0, &tid);
    CreateThread(&sa, 0, idle_thread, stop, 0, &tid2);
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" suspended", exe);      /* it never runs: ended below */
    CreateProcessW(exe, cmd, &sa, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    for (k = 0; k < 2; k++) for (i = 0; i < 13; i++) {
        OAttr oa, *po = &oa;
        Cid c = { NULL, NULL }, *pc = &c;
        HANDLE h = SENT;
        WCHAR nmb[] = L"x";
        UStr us = { 2, 4, nmb };
        DWORD acc = k ? PROCESS_QUERY_INFORMATION : THREAD_QUERY_INFORMATION;
        if (!CASE("%s.%s", k ? "NtOpenProcess" : "NtOpenThread", cn[i])) continue;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        if (k) c.pid = ID(me); else c.tid = ID(tid);
        switch (i) {
        case 0: if (k) c.pid = ID(0x7FFFFFFE); else c.tid = ID(0x7FFFFFFE); break;      /* wave_905*.c:410 */
        case 1: po = NULL; pc = NULL; acc = k ? PROCESS_QUERY_LIMITED_INFORMATION : THREAD_QUERY_LIMITED_INFORMATION; break;     /* wave_1232*.c:189 */
        case 2: pc = NULL; break;
        case 3: po = NULL; break;
        case 5: c.pid = c.tid = NULL; break;
        case 6: c.pid = ID(me); c.tid = ID(0x7FFFFFFE); break;
        case 7: c.pid = ID(0x7FFFFFFE); c.tid = ID(tid); break;
        case 8: if (k) c.pid = ID(me | 1); else c.tid = ID(tid | 1); break;
        case 9: oa.ObjectName = &us; break;
        case 10: oa.Length = 0; break;
        case 11: acc = k ? PROCESS_ALL_ACCESS : THREAD_ALL_ACCESS; if (k) c.pid = ID(pi.dwProcessId); else c.tid = ID(tid2); break;
        case 12: acc = k ? PROCESS_ALL_ACCESS : THREAD_ALL_ACCESS; c.pid = ID(4); c.tid = k ? NULL : ID(tid); break;
        }
        CALL(fn[k](&h, acc, po, pc));
        ROWST("handle=%s", h == SENT ? "kept" : !h ? "zero" : "set");
        if (h && h != SENT && !g_ret) CloseHandle(h);
    }
    VirtualProtect(ro, 0x1000, PAGE_READONLY, &old);
    for (k = 0; k < 2; k++) for (i = 0; i < 3; i++) {
        OAttr oa;
        Cid c = { NULL, NULL };
        HANDLE *out = i == 0 ? NULL : i == 1 ? ro : (HANDLE *)(ULONG_PTR)0x10;
        if (!CASE("%s.bad_out.%s", k ? "NtOpenProcess" : "NtOpenThread", i == 0 ? "null" : i == 1 ? "readonly" : "unmapped")) continue;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        if (k) c.pid = ID(me); else c.tid = ID(tid);
        CALL(fn[k](out, k ? PROCESS_QUERY_INFORMATION : THREAD_QUERY_INFORMATION, &oa, &c));
        ROWST(NULL);
    }
    for (k = 0; k < 2; k++) for (i = 0; i < 2; i++) {
        if (!CASE("%s.%s", k ? "OpenProcess" : "OpenThread", i ? "refused_empty_dacl" : "bad_id")) continue;
        if (k) CALL(OpenProcess(i ? PROCESS_ALL_ACCESS : PROCESS_QUERY_INFORMATION, FALSE, i ? pi.dwProcessId : 0x7FFFFFFE) != NULL);
        else CALL(OpenThread(i ? THREAD_ALL_ACCESS : THREAD_QUERY_INFORMATION, FALSE, i ? tid2 : 0x7FFFFFFE) != NULL);
        ROW(NULL);
    }
    if (pi.hProcess) TerminateProcess(pi.hProcess, 0);
    SetEvent(stop);
}

#ifndef PART_139     /* sweep139_oracle.c uses the export dump alone */
static const Group groups[] = {
    { "sys_env", grp_env, 0, 0, 10000 },
    { "exports", grp_exports, 0, 0, 20000 },
    { "export_dump", grp_dump, 0, 0, 30000 },
    { "gpa", grp_gpa, 0, 0, 15000 },
    { "wow", grp_wow, 0, 0, 15000 },
    { "unload.user32_dep", grp_unload, 0, 0, 10000 },
    { "unload.dep_user32", grp_unload, 1, 0, 10000 },
    { "unload.dep_only", grp_unload, 2, 0, 10000 },
    { "unload.user32_dep_held", grp_unload, 4, 0, 10000 },
    { "unload.dep_user32_held", grp_unload, 5, 0, 10000 },
    { "nls", grp_nls, 0, 0, 10000 },
    { "openid", grp_openid, 0, 0, 10000 },
    { "heap", grp_heap, 0, 0, 15000 },
    { "volinfo", grp_volinfo, 0, 0, 10000 },
    { "reparse.junction", grp_reparse, 0, 0, 10000 },
    { "reparse.third_party", grp_reparse, 1, 0, 10000 },
    { "winhttp", grp_winhttp, 0, 0, 15000 },
    { "bcast", grp_bcast, 0, 0, 15000 },
    { "dirwatch.top_names", grp_dirwatch, 0, 0, 20000 },
    { "dirwatch.tree_names", grp_dirwatch, 1, 0, 20000 },
    { "dirwatch.top_all", grp_dirwatch, 2, 0, 20000 },
    { "dirwatch.tree_all", grp_dirwatch, 3, 0, 20000 },
    { "dirwatch.buffer", grp_dwbuf, 0, 0, 30000 },
    { "vm.nolaa", grp_vm, 0, 1, 20000 },
    { "vm.laa", grp_vm, 0, 2, 20000 },
    { "section.small", grp_section, 0, 0, 20000 },
    { "section.sparse", grp_section, 1, 0, 25000 },
    { "section.pagefile", grp_section, 2, 0, 30000 },
};

int main(int argc, char **argv) { return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440sys"); }
#endif

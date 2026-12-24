/* Loading of DLLs and start of threads (LOAD-1, 2, 3, 5, 6). The DLLs are copies of two small ones, changed in the file.
 *   tls      the thread-local block of every thread is aligned as IMAGE_TLS_DIRECTORY.Characteristics says, 16 to 16384, for
 *            a DLL loaded while threads run, for threads started after it and for a program; a block that the program
 *            has put into the slot itself is not taken for one of the loader's when the thread ends or the DLL goes
 *   names    DLLs whose names have 60 to 80 characters and differ only in the last ones are different DLLs
 *   missing  a function missing in one of the program's own DLLs: LoadLibrary fails with 127 (by ordinal 182), also when a
 *            DLL below it needs it; a program does not start (C0000139)
 *   folders  60 folders of AddDllDirectory
 *   order    the DLLs' thread calls come in the order of their start, at the end the other way round, each once, also when
 *            the program has changed the loader's list
 *   cost N T [quiet]   T threads with N DLLs, for count_instructions.py */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__declspec(dllimport) int l2_present(void);
extern ULONG _tls_index;
static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* ---- files ---- */
static char here[MAX_PATH], tmp[MAX_PATH];
static BYTE *file;
static DWORD fsize;
static void read_file(const char *path)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD got = 0;
    free(file);
    fsize = GetFileSize(h, NULL);
    file = h == INVALID_HANDLE_VALUE ? NULL : malloc(fsize);
    if (!file || !ReadFile(h, file, fsize, &got, NULL) || got != fsize) { printf("FAIL: cannot read %s: %lu\n", path, GetLastError()); exit(1); }
    CloseHandle(h);
}
static void read_own(const char *name) { char p[MAX_PATH]; snprintf(p, sizeof p, "%s\\%s", here, name); read_file(p); }
static const char *write_file(const char *name)
{
    static char p[MAX_PATH + 80];
    DWORD put = 0;
    snprintf(p, sizeof p, "%s\\%s", tmp, name);
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE || !WriteFile(h, file, fsize, &put, NULL) || put != fsize) { printf("FAIL: cannot write %s: %lu\n", p, GetLastError()); exit(1); }
    CloseHandle(h);
    return p;
}
static IMAGE_NT_HEADERS *nt(void) { return (IMAGE_NT_HEADERS *)(file + ((IMAGE_DOS_HEADER *)file)->e_lfanew); }
static void *at(DWORD rva)
{
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt());
    for (int i = 0; i < nt()->FileHeader.NumberOfSections; i++, s++)
        if (rva >= s->VirtualAddress && rva - s->VirtualAddress < s->SizeOfRawData) return file + s->PointerToRawData + (rva - s->VirtualAddress);
    printf("FAIL: rva %lx is not in the file\n", rva);
    exit(1);
}
static IMAGE_TLS_DIRECTORY *tls_dir(void) { return at(nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress); }
/* the import of l2_present in the file: another name (as long at most), or an ordinal */
static void change_import(const char *name, WORD ordinal)
{
    int done = 0;
    for (IMAGE_IMPORT_DESCRIPTOR *d = at(nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress); d->Name; d++) {
        if (strcmp(at(d->Name), "test_loader_2_dep.dll")) continue;
        IMAGE_THUNK_DATA *ilt = at(d->OriginalFirstThunk), *iat = at(d->FirstThunk);
        if (ordinal) ilt->u1.Ordinal = iat->u1.Ordinal = IMAGE_ORDINAL_FLAG | ordinal;
        else strcpy((char *)((IMAGE_IMPORT_BY_NAME *)at((DWORD)ilt->u1.AddressOfData))->Name, name);
        done = 1;
    }
    if (!done) { printf("FAIL: no import of test_loader_2_dep.dll\n"); exit(1); }
}
static DWORD run(const char *exe, const char *arg)
{
    char cmd[2 * MAX_PATH];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 0xDEAD;
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);
    fflush(stdout);
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return GetLastError();
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0, "%s does not end", cmd);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}

/* ---- tls ---- */
static BYTE *tls_block(ULONG index)
{
#ifdef _WIN64
    BYTE **blocks = *(BYTE ***)((BYTE *)NtCurrentTeb() + 0x58);
#else
    BYTE **blocks = *(BYTE ***)((BYTE *)NtCurrentTeb() + 0x2C);
#endif
    return blocks[index];
}
enum { DLLS = 16 * 4 };   /* each value of the four bits with four sizes */
static ULONG index_of[DLLS];
static DWORD size_of[DLLS], template_of[DLLS];
static HANDLE go, seen;
static LONG wrong, avx_stores;
static void look(int i, ULONG index, DWORD align, DWORD tmpl, DWORD zero)
{
    BYTE *b = tls_block(index);
    if ((UINT_PTR)b & (align - 1)) { if (!InterlockedExchangeAdd(&wrong, 1)) printf("block %d of thread %lu: %p, %lu wanted\n", i, GetCurrentThreadId(), b, align); return; }
    for (DWORD k = 0; k < zero; k++) if (b[tmpl + k]) { InterlockedIncrement(&wrong); return; }
    memset(b, 0xA5, tmpl + zero);   /* all of it is this thread's; the free at the end finds its heap in order */
    if (align >= 32 && tmpl + zero >= 32 && __builtin_cpu_supports("avx")) {
        __asm__ volatile("vmovaps %%ymm0, (%0)\n\tvzeroupper" : : "r"(b) : "memory");
        InterlockedIncrement(&avx_stores);
    }
}
static DWORD align_of(int bits) { return bits <= 5 ? 16 : 1u << (bits - 1); }   /* bits 20 to 23; Windows gives no less than 8 */
static DWORD WINAPI tls_thread(void *early)
{
    if (early) { ReleaseSemaphore(seen, 1, NULL); WaitForSingleObject(go, 20000); }
    for (int i = 0; i < DLLS; i++) look(i, index_of[i], align_of(i / 4), template_of[i], size_of[i]);
    return 0;
}
static DWORD WINAPI tls_exe_thread(void *bits) { look(-1, _tls_index, align_of((int)(INT_PTR)bits), 0, 0); return 0; }
static int tls_exe(int bits)   /* the copy with these bits */
{
    HANDLE t[17];
    tls_exe_thread((void *)(INT_PTR)bits);
    for (int i = 0; i < 17; i++) t[i] = CreateThread(NULL, 0, tls_exe_thread, (void *)(INT_PTR)bits, 0, NULL);
    WaitForMultipleObjects(17, t, TRUE, 20000);
    return wrong ? 1 : 42;
}
/* A program (a manual mapper, a protector) puts a block of its own into the slot: nothing in front of it is the loader's. */
struct own_block { void *next; char tls[4096]; };
static struct own_block *own[2];
static BYTE *next_of[2];
static HANDLE put, freed;
static void put_block(int which, int closed)   /* closed: behind a page without access */
{
    BYTE **slot = (BYTE **)*(BYTE ***)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x58 : 0x2C)) + index_of[which];
    if (closed) {
        BYTE *p = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD old;
        CHECK(p && VirtualProtect(p, 4096, PAGE_NOACCESS, &old), "VirtualProtect: %lu", GetLastError());
        *slot = p + 4096;
        return;
    }
    own[which] = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *own[which]);
    own[which]->next = next_of[which] = HeapAlloc(GetProcessHeap(), 0, 200);
    memset(next_of[which], 0x3C, 200);
    *slot = (BYTE *)own[which]->tls;
}
static DWORD WINAPI put_and_end(void *closed) { put_block(0, closed != NULL); return 0; }
static DWORD WINAPI put_and_wait(void *closed)
{
    put_block(1, closed != NULL);
    ReleaseSemaphore(put, 1, NULL);
    WaitForSingleObject(freed, 20000);
    return 0;
}
static void check_next(int which, const char *when)   /* the block that own_block.next points to is still the program's */
{
    void *more[64];
    int same = 0, bytes = 0;
    SIZE_T size = HeapSize(GetProcessHeap(), 0, next_of[which]);
    for (int i = 0; i < 64; i++) { more[i] = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 200); same += more[i] == next_of[which]; }
    for (int i = 0; i < 200; i++) bytes += next_of[which][i] == 0x3C;
    CHECK(size == 200 && !same && bytes == 200, "%s: the program's block was freed (size %ld, handed out again %d times, %d of 200 bytes left)",
          when, (long)size, same, bytes);
    for (int i = 0; i < 64; i++) HeapFree(GetProcessHeap(), 0, more[i]);
}
static void tls(void)
{
    static const DWORD recorded[] = { 16, 100, 4096 };   /* bytes of data, RUN23 (sweep353 tls), with 0 to 2, 4 to 9 and 13 to 15 */
    static const DWORD sizes[] = { 24, 40, 72, 136, 1000, 2056, 16, 4104, 8, 520, 88, 264, 6008, 152 };
    HANDLE t[17];
    HMODULE m[DLLS];
    __builtin_cpu_init();
    go = CreateEventA(NULL, TRUE, FALSE, NULL);
    seen = CreateSemaphoreA(NULL, 0, 8, NULL);
    for (int i = 0; i < 8; i++) t[i] = CreateThread(NULL, 0, tls_thread, (void *)1, 0, NULL);
    for (int i = 0; i < 8; i++) WaitForSingleObject(seen, 20000);
    for (int i = 0; i < DLLS; i++) {
        char name[40];
        read_own("test_loader_2_dll.dll");
        IMAGE_TLS_DIRECTORY *d = tls_dir();
        DWORD tmpl = template_of[i] = (DWORD)(d->EndAddressOfRawData - d->StartAddressOfRawData);
        size_of[i] = i % 4 == 3 ? sizes[i / 4 % 14] : recorded[i % 4] > tmpl ? recorded[i % 4] - tmpl : 0;
        d->SizeOfZeroFill = size_of[i];
        d->Characteristics = (DWORD)(i / 4) << 20;
        snprintf(name, sizeof name, "l2_tls_%d.dll", i);
        m[i] = LoadLibraryA(write_file(name));
        CHECK(m[i], "%s: %lu", name, GetLastError());
        if (!m[i]) return;
        index_of[i] = ((ULONG (*)(void))GetProcAddress(m[i], "l2_index"))();
    }
    tls_thread(NULL);
    CHECK(!wrong, "%ld blocks of the main thread are not as they should be", wrong);
    SetEvent(go);
    WaitForMultipleObjects(8, t, TRUE, 20000);
    CHECK(!wrong, "%ld blocks of threads from before the load are not as they should be", wrong);
    for (int i = 8; i < 17; i++) t[i] = CreateThread(NULL, 0, tls_thread, NULL, 0, NULL);
    WaitForMultipleObjects(9, t + 8, TRUE, 20000);
    CHECK(!wrong, "%ld blocks of threads are not as they should be", wrong);
    printf("%ld aligned AVX stores\n", avx_stores);
    put = CreateSemaphoreA(NULL, 0, 2, NULL);
    freed = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE w = CreateThread(NULL, 0, put_and_end, NULL, 0, NULL);
    WaitForSingleObject(w, 20000);
    t[0] = CreateThread(NULL, 0, put_and_wait, NULL, 0, NULL);
    WaitForSingleObject(put, 20000);
    CHECK(FreeLibrary(m[1]), "FreeLibrary: %lu", GetLastError());
    check_next(1, "FreeLibrary");
    w = CreateThread(NULL, 0, put_and_end, (void *)1, 0, NULL);
    WaitForSingleObject(w, 20000);
    printf("thread end with a closed page before the block\n"); fflush(stdout);
    char again[MAX_PATH + 80];
    snprintf(again, sizeof again, "%s\\l2_tls_1.dll", tmp);
    m[1] = LoadLibraryA(again);
    CHECK(m[1], "l2_tls_1.dll again: %lu", GetLastError());
    index_of[1] = ((ULONG (*)(void))GetProcAddress(m[1], "l2_index"))();
    t[1] = CreateThread(NULL, 0, put_and_wait, (void *)1, 0, NULL);
    WaitForSingleObject(put, 20000);
    for (int i = 0; i < DLLS; i++) CHECK(FreeLibrary(m[i]), "FreeLibrary: %lu", GetLastError());
    SetEvent(freed);
    WaitForMultipleObjects(2, t, TRUE, 20000);
    check_next(0, "thread end");   /* (only here: a thread's blocks may be freed after its handle is signalled) */
    check_next(1, "thread end after FreeLibrary");
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL), "the heap is damaged");

    read_own("test_loader_2_dep.dll");
    write_file("test_loader_2_dep.dll");
    read_own("test_loader_2_1440.exe");
    for (int bits = 0; bits < 16; bits++) {
        char exe[MAX_PATH], name[40];
        tls_dir()->Characteristics = (DWORD)bits << 20;
        snprintf(name, sizeof name, "l2_tls_%d.exe", bits);
        strcpy(exe, write_file(name));
        snprintf(name, sizeof name, "tlsexe %d", bits);
        DWORD code = run(exe, name);
        CHECK(code == 42, "a program whose thread-local data wants %lu: %lx", align_of(bits), code);
    }
}

/* ---- names ---- */
static void names(void)
{
    static const int lengths[] = { 58, 61, 62, 63, 64, 65, 66, 67, 68, 80 };
    enum { N = sizeof lengths / sizeof *lengths };
    char name[N][2][100], bare[100], upper[100];
    HMODULE m[N][2], x;
    read_own("test_loader_2_dep.dll");
    SetDllDirectoryA(tmp);
    for (int i = 0; i < N; i++) for (int k = 0; k < 2; k++) {
        memset(name[i][k], 'n', 100);
        strcpy(name[i][k] + lengths[i] - 5, k ? "b.dll" : "a.dll");
        write_file(name[i][k]);
    }
    for (int i = 0; i < N; i++) for (int k = 0; k < 2; k++) {
        const char *n = name[i][k];
        char path[600] = "";
        x = GetModuleHandleA(n);
        CHECK(!x && GetLastError() == ERROR_MOD_NOT_FOUND, "%d characters, %d, not loaded yet: %p", lengths[i], k, x);
        m[i][k] = LoadLibraryA(n);
        CHECK(m[i][k], "%d characters, %d: LoadLibrary: %lu", lengths[i], k, GetLastError());
        GetModuleFileNameA(m[i][k], path, sizeof path);
        CHECK(strrchr(path, '\\') && !lstrcmpiA(strrchr(path, '\\') + 1, n), "%d characters, %d: LoadLibrary gives %s", lengths[i], k, path);
    }
    for (int i = 0; i < N; i++) for (int k = 0; k < 2; k++) {
        const char *n = name[i][k];
        strcpy(bare, n); bare[lengths[i] - 4] = 0;
        strcpy(upper, n); CharUpperA(upper);
        CHECK(GetModuleHandleA(n) == m[i][k], "%d characters, %d: GetModuleHandle", lengths[i], k);
        CHECK(GetModuleHandleA(bare) == m[i][k], "%d characters, %d: without .dll", lengths[i], k);
        CHECK(GetModuleHandleA(upper) == m[i][k], "%d characters, %d: upper case", lengths[i], k);
        CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, n, &x) && x == m[i][k], "%d characters, %d: GetModuleHandleEx", lengths[i], k);
        x = LoadLibraryA(n);
        CHECK(x == m[i][k], "%d characters, %d: the second LoadLibrary", lengths[i], k);
        FreeLibrary(x);
    }
    for (int i = 0; i < N; i++) for (int k = 0; k < 2; k++) {
        CHECK(FreeLibrary(m[i][k]), "FreeLibrary: %lu", GetLastError());
        CHECK(!GetModuleHandleA(name[i][k]), "%d characters, %d: still there", lengths[i], k);
    }
    /* the first 63 characters of the file's name are a complete name of their own */
    memset(bare, 'q', 59); strcpy(bare + 59, ".dll");
    snprintf(upper, sizeof upper, "%s_x.dll", bare);
    write_file(upper);
    m[0][0] = LoadLibraryA(upper);
    CHECK(m[0][0] && GetModuleHandleA(upper) == m[0][0], "%s: %p", upper, m[0][0]);
    CHECK(!GetModuleHandleA(bare), "%s is not loaded", bare);
    CHECK(!LoadLibraryA(bare) && GetLastError() == ERROR_MOD_NOT_FOUND, "%s does not exist", bare);
    SetDllDirectoryA(NULL);
}

/* ---- missing ---- */
static void missing(void)
{
    typedef LONG (WINAPI *ldr_load_t)(const WCHAR *, ULONG *, UNICODE_STRING *, HMODULE *);
    static const struct { const char *import; WORD ordinal; DWORD error; ULONG status; } c[] = {
        { "l2_present", 0, 0, 0 }, { "l2_absent", 0, ERROR_PROC_NOT_FOUND, 0xC0000139 }, { NULL, 5, 0, 0 }, { NULL, 4, ERROR_INVALID_ORDINAL, 0xC0000138 },
        { NULL, 8, ERROR_INVALID_ORDINAL, 0xC0000138 }, { NULL, 77, ERROR_INVALID_ORDINAL, 0xC0000138 },   /* before the first one, a hole, after the last */
        { "l2_fwd", 0, 0, 0 },   /* there, but it leads to a function that kernel32 lacks: Titania's gap, not the program's mistake */
    };
    char exe[MAX_PATH];
    HMODULE m;
    ldr_load_t ldr_load = (ldr_load_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrLoadDll");
    for (int i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        WCHAR w[MAX_PATH + 80];
        UNICODE_STRING us;
        char name[40];
        read_own("test_loader_2_dll.dll");
        change_import(c[i].import, c[i].ordinal);
        snprintf(name, sizeof name, "l2_import_%d.dll", i);
        const char *p = write_file(name);
        SetLastError(0);
        m = LoadLibraryA(p);
        DWORD e = GetLastError();
        CHECK(!m == !!c[i].error && (m || e == c[i].error), "import %s #%d: %p, error %lu", c[i].import, c[i].ordinal, m, e);
        if (m && !c[i].error && !(c[i].import && !strcmp(c[i].import, "l2_fwd"))) CHECK(((int (*)(void))GetProcAddress(m, "l2_call"))() == 77, "import %d: the call", i);
        if (m) FreeLibrary(m);
        us.Length = (USHORT)(2 * (MultiByteToWideChar(CP_ACP, 0, p, -1, w, MAX_PATH + 80) - 1));
        us.MaximumLength = us.Length + 2; us.Buffer = w;
        m = NULL;
        LONG st = ldr_load(NULL, NULL, &us, &m);
        CHECK((ULONG)st == c[i].status, "LdrLoadDll, import %d: %lx", i, st);
        if (m) FreeLibrary(m);
        CHECK(!GetModuleHandleA(name), "%s is still loaded", name);
    }
    /* one level deeper: a DLL that needs l2_import_1.dll */
    read_own("test_loader_2_dll.dll");
    for (DWORD i = 0; i + 22 < fsize; i++) if (!memcmp(file + i, "test_loader_2_dep.dll", 22)) strcpy((char *)file + i, "l2_import_1.dll");
    SetDllDirectoryA(tmp);
    m = LoadLibraryA(write_file("l2_above.dll"));
    CHECK(!m && GetLastError() == ERROR_PROC_NOT_FOUND, "a DLL above it: %p, error %lu", m, GetLastError());
    SetDllDirectoryA(NULL);

    read_own("test_loader_2_dep.dll");
    write_file("test_loader_2_dep.dll");
    read_own("test_loader_2_1440.exe");
    strcpy(exe, write_file("l2_start.exe"));
    DWORD code = run(exe, "exit7");
    CHECK(code == 7, "the program as it is: %lx", code);
    change_import("l2_absent", 0);
    strcpy(exe, write_file("l2_start1.exe"));
    code = run(exe, "exit7");
    CHECK(code == 0xC0000139, "a program that needs a missing function: %lx", code);
    change_import(NULL, 77);
    strcpy(exe, write_file("l2_start2.exe"));
    code = run(exe, "exit7");
    CHECK(code == 0xC0000138, "a program that needs a missing ordinal: %lx", code);
}

/* ---- folders ---- */
static void folders(void)
{
    enum { N = 60 };
    void *cookie[N];
    HMODULE m;
    char dir[MAX_PATH + 80], name[60], path[600];
    WCHAR w[MAX_PATH + 80];
    read_own("test_loader_2_dep.dll");
    for (int i = 0; i < N; i++) {
        snprintf(dir, sizeof dir, "%s\\d%d", tmp, i);
        CreateDirectoryA(dir, NULL);
        MultiByteToWideChar(CP_ACP, 0, dir, -1, w, MAX_PATH + 80);
        cookie[i] = AddDllDirectory(w);
        CHECK(cookie[i], "folder %d: %lu", i, GetLastError());
        for (int k = 0; k < i; k++) CHECK(cookie[k] != cookie[i], "folders %d and %d have the same cookie", k, i);
    }
    write_file("d0\\l2_first.dll"); write_file("d59\\l2_last.dll"); write_file("d3\\l2_two.dll"); write_file("d40\\l2_two.dll");
    static const struct { const char *name, *in; } c[] = { { "l2_first.dll", "\\d0\\" }, { "l2_last.dll", "\\d59\\" }, { "l2_two.dll", "\\d40\\" } };
    for (int round = 0; round < 2; round++) {
        for (int i = 0; i < 3; i++) {
            const char *in = round && i == 2 ? "\\d3\\" : c[i].in;
            m = LoadLibraryExA(c[i].name, NULL, LOAD_LIBRARY_SEARCH_USER_DIRS);
            CHECK(m, "%s: %lu", c[i].name, GetLastError());
            if (!m) continue;
            GetModuleFileNameA(m, path, sizeof path);
            CHECK(strstr(path, in), "%s, round %d: %s", c[i].name, round, path);
            FreeLibrary(m);
        }
        if (!round) for (int i = 10; i < 50; i++) CHECK(RemoveDllDirectory(cookie[i]), "remove %d: %lu", i, GetLastError());   /* the others stay */
    }
    for (int i = 0; i < N; i++) if (i < 10 || i >= 50) CHECK(RemoveDllDirectory(cookie[i]), "remove %d: %lu", i, GetLastError());
    for (int i = 0; i < 3; i++) {
        snprintf(name, sizeof name, "%s", c[i].name);
        m = LoadLibraryExA(name, NULL, LOAD_LIBRARY_SEARCH_USER_DIRS);
        CHECK(!m && GetLastError() == ERROR_MOD_NOT_FOUND, "%s, all folders removed: %p, error %lu", name, m, GetLastError());
    }
}

/* ---- order, cost ---- */
static int notes[64], nnotes;
static void note(int id, DWORD reason) { if (nnotes < 64 && reason >= DLL_THREAD_ATTACH) notes[nnotes++] = reason == DLL_THREAD_ATTACH ? id : -id; }
static DWORD WINAPI nothing(void *p) { return p ? 1 : 0; }
static void one_thread(void)
{
    HANDLE t = CreateThread(NULL, 0, nothing, NULL, 0, NULL);
    WaitForSingleObject(t, 20000);
    CloseHandle(t);
}
static HMODULE *copies(int n, int with_note)
{
    HMODULE *m = calloc(n + 1, sizeof *m);
    read_own("test_loader_2_dep.dll");
    for (int i = 1; i <= n; i++) {
        char name[40];
        snprintf(name, sizeof name, "l2_copy_%d.dll", i);
        m[i] = LoadLibraryA(write_file(name));
        if (!m[i]) { printf("FAIL: %s: %lu\n", name, GetLastError()); exit(1); }
        *(int *)GetProcAddress(m[i], "l2_id") = i;
        if (with_note) *(void (**)(int, DWORD))GetProcAddress(m[i], "l2_note") = note;
    }
    return m;
}
static void expect_order(const char *what, const int *want, int n)
{
    nnotes = 0;
    one_thread();
    int same = nnotes == n;
    for (int i = 0; same && i < n; i++) same = notes[i] == want[i];
    CHECK(same, "%s:", what);
    if (!same) { for (int i = 0; i < nnotes; i++) printf(" %d", notes[i]); printf("\n"); }
}
static LIST_ENTRY *init_link(HMODULE m)   /* its InInitializationOrderLinks */
{
#ifdef _WIN64
    BYTE *ldr = *(BYTE **)(*(BYTE **)((BYTE *)NtCurrentTeb() + 0x60) + 0x18);
    enum { LIST = 0x30, BASE = 0x10 };
#else
    BYTE *ldr = *(BYTE **)(*(BYTE **)((BYTE *)NtCurrentTeb() + 0x30) + 0x0C);
    enum { LIST = 0x1C, BASE = 0x08 };
#endif
    LIST_ENTRY *h = (LIST_ENTRY *)(ldr + LIST);
    for (LIST_ENTRY *e = h->Flink; e != h; e = e->Flink) if (*(HMODULE *)((BYTE *)e + BASE) == m) return e;
    printf("FAIL: not on the list\n");
    exit(1);
}
static void order(void)
{
    HMODULE *m = copies(5, 1);
    expect_order("five DLLs", (int[]){ 1, 2, 3, 4, 5, -5, -4, -3, -2, -1 }, 10);
    DisableThreadLibraryCalls(m[3]);
    expect_order("the third without thread calls", (int[]){ 1, 2, 4, 5, -5, -4, -2, -1 }, 8);
    FreeLibrary(m[2]);
    expect_order("the second is gone", (int[]){ 1, 4, 5, -5, -4, -1 }, 6);
    LIST_ENTRY *a = init_link(m[1]), *d = init_link(m[4]), *e = init_link(m[5]), *end = e->Flink, *before = a->Blink;
    e->Flink = a;   /* forward a ring that never comes back to the head */
    expect_order("a ring forward", (int[]){ 1, 4, 5, -5, -4, -1 }, 6);
    e->Flink = end;
    a->Blink = e;   /* and backward */
    expect_order("a ring backward", (int[]){ 1, 4, 5, -5, -4, -1 }, 6);
    a->Blink = before;
    LIST_ENTRY *db = d->Blink, *df = d->Flink;
    db->Flink = df; df->Blink = db;   /* taken off the list, as programs do that hide a DLL */
    expect_order("the fourth taken off the list", (int[]){ 1, 5, -5, -1 }, 4);
    db->Flink = df->Blink = d;
    expect_order("and put back", (int[]){ 1, 4, 5, -5, -4, -1 }, 6);
}
static void cost(int n, int threads, int quiet)
{
    HMODULE *m = copies(n, 0);
    for (int i = 1; quiet && i <= n; i++) DisableThreadLibraryCalls(m[i]);
    for (int i = 0; i < threads; i++) one_thread();
}
static void speed(const char *what, int n)   /* for perf stat */
{
    HMODULE *m = copies(20, 0);
    for (int i = 0; i < n; i++) {
        HMODULE x = what[0] == 'g' ? GetModuleHandleW(L"l2_copy_9.dll") : LoadLibraryW(L"l2_copy_9.dll");
        if (x != m[9]) { printf("FAIL: %p\n", x); exit(1); }
        if (what[0] != 'g') FreeLibrary(x);
    }
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    if (!strcmp(what, "exit7")) return l2_present() == 77 ? 7 : 8;
    if (!strcmp(what, "tlsexe") && argc > 2) return tls_exe(atoi(argv[2]));
    char base[MAX_PATH];
    GetModuleFileNameA(NULL, here, sizeof here);
    *strrchr(here, '\\') = 0;
    GetTempPathA(sizeof base, base);
    snprintf(tmp, sizeof tmp, "%sl2_%lu", base, GetCurrentProcessId());
    CreateDirectoryA(tmp, NULL);
    if (!strcmp(what, "tls")) tls();
    else if (!strcmp(what, "names")) names();
    else if (!strcmp(what, "missing")) missing();
    else if (!strcmp(what, "folders")) folders();
    else if (!strcmp(what, "order")) order();
    else if (!strcmp(what, "cost") && argc > 3) cost(atoi(argv[2]), atoi(argv[3]), argc > 4);
    else if (!strcmp(what, "speed") && argc > 3) speed(argv[2], atoi(argv[3]));
    else { printf("tls, names, missing, folders, order or cost N T [quiet]\n"); return 2; }
    printf("LOADER 2 %s %s\n", what, fails ? "FAILED" : "OK");
    return fails != 0;
}

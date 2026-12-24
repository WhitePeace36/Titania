/* p30.c - activation contexts and DLLs (question 51 b, d, ACB-3, ACB-4, NCH-3). It lies in a folder of its own with a30.dll and makes everything below it.
 * left MAN HOW CALLER THREAD   exit HOW CALLER   bad N CALLER   name N   pool FAIL   place PLACE LOADED CONTEXT DLLNAME */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include "a30.h"
#define A1 "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
#define ID "<assemblyIdentity type=\"win32\" name=\"T\" version=\"1.0.0.0\"/>"
static WCHAR dir[MAX_PATH]; static void *jb[5]; static volatile LONG armed;
static WCHAR *at(const char *n) { static WCHAR b[8][MAX_PATH]; static int k; k = (k + 1) & 7; _snwprintf(b[k], MAX_PATH, L"%ls%hs", dir, n); return b[k]; }
static void sayf(const char *f, ...) { char b[300]; va_list v; int n; va_start(v, f); n = vsnprintf(b, 300, f, v); va_end(v); out(b, b + n); }
static void look(const char *w) { char b[60]; *seen(b) = 0; sayf(" %s=%s", w, b); }
static LONG CALLBACK veh(EXCEPTION_POINTERS *p) { DWORD c = p->ExceptionRecord->ExceptionCode; if (!armed || (c & 0xC0000000) != 0xC0000000) return 0; armed = 0; sayf(" raised_%08lX", c); __builtin_longjmp(jb, 1); }
static void put(const char *name, const char *t) { DWORD n; HANDLE h = CreateFileW(at(name), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, t, (DWORD)strlen(t), &n, NULL); CloseHandle(h); }
static const char *text(char c) { static char b[600]; snprintf(b, 600, A1 ID "<file name=\"mark%c.dll\"/></assembly>", c); return b; }
static HANDLE make(char c) { char n[20]; ACTCTXW a; HANDLE h; snprintf(n, 20, "%c.manifest", c); put(n, text(c)); memset(&a, 0, sizeof a); a.cbSize = sizeof a; a.lpSource = at(n); h = CreateActCtxW(&a); if (h == INVALID_HANDLE_VALUE) sayf(" CreateActCtx_%c=%lu", c, GetLastError()); return h; }
static void dll(const char *n, const char *man, int id) { HANDLE u; CopyFileW(at("a30.dll"), at(n), FALSE); if (!man) return; u = BeginUpdateResourceW(at(n), FALSE); UpdateResourceA(u, (char *)24, (char *)(ULONG_PTR)id, 0x409, (void *)man, (DWORD)strlen(man)); if (!EndUpdateResourceW(u, FALSE)) sayf(" update/%lu", GetLastError()); }
static void env(const char *n, HANDLE h) { char v[20]; snprintf(v, 20, "%lX%08lX", (ULONG)((ULONGLONG)(ULONG_PTR)h >> 32), (ULONG)(ULONG_PTR)h); SetEnvironmentVariableA(n, v); }
static HMODULE load(const WCHAR *f) { HMODULE m; SetLastError(4711); m = LoadLibraryW(f); if (!m) sayf(" LoadLibrary=%lu", GetLastError()); return m; }
typedef int (WINAPI *BackF)(void); static BackF bk; static HANDLE go;
static void back(void) { if (__builtin_setjmp(jb)) { look("after_the_exception"); return; } armed = 1; { int r = bk(); armed = 0; sayf(" back=%d", r); } look("after_it"); }
static DWORD WINAPI thr(void *p) { look("thread"); if (p) back(); return 0; }
static DWORD WINAPI early(void *p) { (void)p; WaitForSingleObject(go, 4000); look("older_thread"); return 0; }
static void off(ULONG_PTR k) { BOOL r; if (__builtin_setjmp(jb)) { look("then"); return; } armed = 1; SetLastError(4711); r = DeactivateActCtx(0, k); armed = 0; sayf(" own_given_back=%d/%lu", r, GetLastError()); look("then"); }
static void run(LPTHREAD_START_ROUTINE f, void *p) { HANDLE t = CreateThread(NULL, 0, f, p, 0, NULL); WaitForSingleObject(t, 3000); CloseHandle(t); }
int main(int c, char **v)
{
    HMODULE m; ULONG_PTR k = 0; HANDLE own = NULL, t; DWORD n = GetModuleFileNameW(NULL, dir, MAX_PATH); int caller; while (n && dir[n - 1] != L'\\') n--; dir[n] = 0; AddVectoredExceptionHandler(1, veh); SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); if (c < 3) return 2;
    go = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!strcmp(v[1], "left")) {
        char o[10] = "s?"; o[1] = v[3][0]; caller = atoi(v[4]); env("A30_C", make('C')); env("A30_D", make('D')); SetEnvironmentVariableA("A30_a", o); dll("a1.dll", atoi(v[2]) ? text('A') : NULL, 2); t = CreateThread(NULL, 0, early, NULL, 0, NULL); if (caller) { own = make('K'); ActivateActCtx(own, &k); } look("before"); m = load(at("a1.dll")); look("after_LoadLibrary"); if (!m) return 0; bk = (BackF)GetProcAddress(m, "back"); if (!bk) bk = (BackF)GetProcAddress(m, "back@0");
        if (v[3][0] == '3') { run(thr, (void *)1); SetEvent(go); WaitForSingleObject(t, 3000); } else { SetEvent(go); WaitForSingleObject(t, 3000); run(thr, NULL); if (atoi(v[5])) { off(k); back(); } else { back(); if (caller) off(k); } } FreeLibrary(m); look("after_FreeLibrary"); return 0;
    }
    if (!strcmp(v[1], "exit")) {   /* b: no manifest, m: manifest 2 with M, both loaded before; e: manifest 2 with E, ExitProcess in ATTACH */
        caller = atoi(v[3]); SetEnvironmentVariableA("A30_b", "sd"); SetEnvironmentVariableA("A30_m", "sd"); SetEnvironmentVariableA("A30_e", v[2][0] == 'a' ? "sdE" : "sd"); dll("b1.dll", NULL, 2); dll("m1.dll", text('M'), 2); dll("e1.dll", text('E'), 2); load(at("b1.dll")); load(at("m1.dll")); if (caller) { own = make('K'); ActivateActCtx(own, &k); } look("before"); if (v[2][0] != 'n') load(at("e1.dll")); look("after_LoadLibrary"); ExitProcess(8);
    }
    if (!strcmp(v[1], "bad")) {
        static const char *const x[] = { "hello", A1 ID, A1 ID "<foo/></assembly>", A1 ID "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"No.Such.Q1440\" version=\"1.0.0.0\"/></dependentAssembly></dependency><file name=\"markA.dll\"/></assembly>", A1 ID "<file name=\"markA.dll\"/><file name=\"markA.dll\"/></assembly>", A1 ID "<file name=\"markA.dll\"/></assembly>" }; int i = atoi(v[2]);
        caller = atoi(v[3]); SetEnvironmentVariableA("A30_a", "sd"); dll("a1.dll", x[i], atoi(v[4])); if (caller) { own = make('K'); ActivateActCtx(own, &k); } look("before"); m = load(at("a1.dll")); look("after_LoadLibrary"); if (m) FreeLibrary(m); return 0;
    }
    if (!strcmp(v[1], "name")) {
        static const WCHAR *const x[] = { L"kernel32.dll", L"kernel32.dll  ", L"kernel32.dll ", L"kernel32  ", L"kernel32. ", L"kernel32.dll.", L"kernel32.dll. ", L" kernel32.dll", L"kernel32.dll\t", L".", L"..", L"", L" ", L"a1.dll ", L"a1.dll", L"a1.dll  ", L"b1.dll ", L"...", L"\\", L"/", L"C:", L"a1", L"a1.", L"kernel32." }; int i = atoi(v[2]); static const DWORD fl[] = { 0, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_SEARCH_SYSTEM32 }; int j; HMODULE g; dll("a1.dll", NULL, 0); dll("b1.dll", NULL, 0); load(L"a1.dll"); SetCurrentDirectoryW(dir); SetLastError(4711); g = GetModuleHandleW(x[i]); sayf("[%ls] GetModuleHandle=%s/%lu", x[i], g == GetModuleHandleW(NULL) ? "program" : g ? "found" : "NULL", g ? 0 : GetLastError());
        for (j = 0; j < 3; j++) { SetLastError(4711); g = j ? LoadLibraryExW(x[i], NULL, fl[j]) : LoadLibraryW(x[i]); sayf(" %s=%s/%lu", j ? j == 1 ? "as_data_file" : "SEARCH_SYSTEM32" : "LoadLibrary", g ? "loaded" : "NULL", g ? 0 : GetLastError()); } return 0;
    }
    if (!strcmp(v[1], "pool")) { SetEnvironmentVariableA("A30_a", atoi(v[2]) ? "sQF" : "sQ"); dll("a1.dll", NULL, 0); m = load(at("a1.dll")); if (m && atoi(v[2]) == 0 && c > 3 && atoi(v[3])) { FreeLibrary(m); out(" freed", NULL); } Sleep(400); sayf(" still_there=%d", GetModuleHandleW(L"a1.dll") != NULL); return 0; }
    if (!strcmp(v[1], "place")) {   /* v[5]: name of the DLL that the manifest names and that is missing beside it */
        int pl = v[2][0], res = v[4][0]; WCHAR f[MAX_PATH] = L"", q[40]; char x[500], sub[40]; HMODULE g; ACTCTXW a; DLL_DIRECTORY_COOKIE dk; _snwprintf(q, 40, L"%hs", v[5]); CreateDirectoryW(at("m"), NULL); CreateDirectoryW(at("o"), NULL); snprintf(x, 500, A1 ID "<file name=\"%s\"/></assembly>", v[5]); dll("m\\a1.dll", x, 2); put("m\\a.manifest", x); snprintf(sub, 40, "o\\%s", v[5]);
        if (pl == 'p') wcscpy(f, at(v[5])); if (pl == 'd' || pl == 'P') wcscpy(f, at(sub)); if (pl == 's') { GetSystemDirectoryW(f, MAX_PATH); wcscat(f, L"\\"); wcscat(f, q); } if (pl != 'n' && !CopyFileW(at("a30.dll"), f, TRUE)) sayf(" copy/%lu", GetLastError());
        if (pl == 'd') { dk = AddDllDirectory(at("o")); (void)dk; if (v[3][0] == 'S') SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS); } if (pl == 'P') { static WCHAR pp[33000]; wcscpy(pp, at("o")); wcscat(pp, L";"); GetEnvironmentVariableW(L"PATH", pp + wcslen(pp), 32000 - (DWORD)wcslen(pp)); SetEnvironmentVariableW(L"PATH", pp); }
        if (v[3][0] == 'l') sayf(" first=%s", LoadLibraryW(pl == 'n' ? q : f) ? "loaded" : "NULL"); memset(&a, 0, sizeof a); a.cbSize = sizeof a; if (res == 'h') { a.dwFlags = ACTCTX_FLAG_HMODULE_VALID | ACTCTX_FLAG_RESOURCE_NAME_VALID; a.hModule = LoadLibraryW(at("m\\a1.dll")); a.lpResourceName = MAKEINTRESOURCEW(2); } else a.lpSource = at("m\\a.manifest"); own = CreateActCtxW(&a); if (own == INVALID_HANDLE_VALUE) sayf(" CreateActCtx=%lu", GetLastError()); ActivateActCtx(own, &k);
        SetLastError(4711); g = GetModuleHandleW(q); sayf(" GetModuleHandle=%s/%lu", g ? "found" : "NULL", g ? 0 : GetLastError()); SetLastError(4711); g = LoadLibraryW(q); sayf(" LoadLibrary=%s/%lu", g ? "loaded" : "NULL", g ? 0 : GetLastError()); if (g) { WCHAR w[MAX_PATH]; n = GetModuleFileNameW(g, w, MAX_PATH); sayf(" from=%s", pl != 'n' && !_wcsicmp(w, f) ? "that_place" : wcsstr(w, L"inSxS") || wcsstr(w, L"insxs") ? "WinSxS" : "System32"); }
        DeactivateActCtx(0, k); SetLastError(4711); g = GetModuleHandleW(q); sayf(" without_the_context=%s", g ? "found" : "NULL"); if (pl == 's') { while ((g = GetModuleHandleW(f)) != NULL && FreeLibrary(g)) ; sayf(" removed=%d", DeleteFileW(f)); } return 0;
    }
    return 2;
}

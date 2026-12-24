/*
 * sweep384_oracle.c - suite "q1440stream": one stream read and written without a seek between, msvcrt.dll and ucrtbase.dll (CBR-9, CBR-10, CFB-1); _spawnve and _execve of ucrtbase.dll.
 *   The file has 8192 bytes 'a' to 'z' in turn (byte i = 'a' + i % 26) unless the mode makes a new one; what is written is 'W' (fputs, fprintf, fputwc: "WWW"). A row names every call in its order with its result;
 *   at the end the file: its size and where 'W' stands ("W 100+8" = 8 of them from offset 100), "other" = bytes that are neither the old ones nor W.
 *   Steps: rN fread(1,N)  fN fread(N,1)  wN fwrite(1,N)  c fputc  s fputs  p fprintf  u fputwc  g fgetc  l fgets(100)  e ferror and feof  t ftell  z fseek(0,SEEK_CUR)  Z rewind  F fflush  x fclose  X N times fwrite of 8  U ungetc('U')
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static HMODULE d_; static int uc_;
#define F(ret, name, ...) ((ret (__cdecl *)(__VA_ARGS__))GET(d_, name))
static int errno_of(void) { return *F(int *, "_errno", void)(); }
static int fprintf_(void *f, const char *s, ...) { va_list a; int r; va_start(a, s); r = uc_ ? F(int, "__stdio_common_vfprintf", unsigned long long, void *, const char *, void *, va_list)(0, f, s, NULL, a) : F(int, "vfprintf", void *, const char *, va_list)(f, s, a); va_end(a); return r; }
static void file_row(const WCHAR *p, int had) { static BYTE b[70000]; HANDLE h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); DWORD n = 0, i, k = 0, other = 0; ReadFile(h, b, sizeof b, &n, NULL); CloseHandle(h); SAY(" || file %lu bytes:", n); for (i = 0; i < n; ) { DWORD j = i; while (j < n && b[j] == 'W') j++; if (j > i) { if (k++ < 12) SAY(" W %lu+%lu", i, j - i); i = j; } else { if (!had || b[i] != 'a' + i % 26) other++; i++; } } if (other) SAY(" other %lu", other); }
static void play(const char *mode, const char *st)
{
    WCHAR p[MAX_PATH], nm[40]; char a[MAX_PATH]; static char b[30000]; static int k; int had = strchr(mode, 'w') == NULL, i; void *f; const char *q; o_[0] = 0; _snwprintf(nm, 40, L"s%lu_%d.bin", GetCurrentProcessId(), k++); path_in(p, nm); WideCharToMultiByte(CP_ACP, 0, p, -1, a, MAX_PATH, NULL, NULL);
    if (had) { HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD n; for (i = 0; i < 8192; i++) b[i] = (char)('a' + i % 26); WriteFile(h, b, 8192, &n, NULL); CloseHandle(h); }
    f = F(void *, "fopen", const char *, const char *)(a, mode); if (!f) { SAY("fopen fails, errno %d", errno_of()); put_row(); return; }
    for (q = st; *q; ) { char c = *q++; int n = 0, r = 0; while (*q >= '0' && *q <= '9') n = 10 * n + *q++ - '0'; *F(int *, "_errno", void)() = 0; g_exc = 0;
        TRY switch (c) {
        case 'r': memset(b, '-', sizeof b); r = (int)F(size_t, "fread", void *, size_t, size_t, void *)(b, 1, (size_t)n, f); SAY(" fread(1,%d)=%d", n, r); b[r < 8 ? r : 8] = 0; if (r) SAY("\"%s\"", b); break;
        case 'f': memset(b, '-', sizeof b); r = (int)F(size_t, "fread", void *, size_t, size_t, void *)(b, (size_t)n, 1, f); SAY(" fread(%d,1)=%d", n, r); break;
        case 'w': memset(b, 'W', sizeof b); r = (int)F(size_t, "fwrite", const void *, size_t, size_t, void *)(b, 1, (size_t)n, f); SAY(" fwrite(1,%d)=%d", n, r); break;
        case 'X': memset(b, 'W', sizeof b); for (i = 0; i < n; i++) r += (int)F(size_t, "fwrite", const void *, size_t, size_t, void *)(b, 1, 8, f); SAY(" %d x fwrite(1,8)=%d", n, r); break;
        case 'c': r = F(int, "fputc", int, void *)('W', f); SAY(" fputc=%d", r); break; case 's': r = F(int, "fputs", const char *, void *)("WWW", f); SAY(" fputs=%d", r); break; case 'p': r = fprintf_(f, "%s", "WWW"); SAY(" fprintf=%d", r); break; case 'u': r = F(wint_t, "fputwc", wchar_t, void *)('W', f); SAY(" fputwc=%d", r); break;
        case 'g': r = F(int, "fgetc", void *)(f); SAY(" fgetc=%d", r); break; case 'l': { char *l; memset(b, 0, 200); l = F(char *, "fgets", char *, int, void *)(b, 100, f); r = l ? (int)strlen(b) : -1; SAY(" fgets(100)=%d", r); if (l) { b[8] = 0; SAY("\"%s\"", b); } break; } case 'U': r = F(int, "ungetc", int, void *)('U', f); SAY(" ungetc=%d", r); break;
        case 'e': r = !!F(int, "ferror", void *)(f); SAY(" [error=%d eof=%d]", r, !!F(int, "feof", void *)(f)); break; case 't': r = (int)F(long, "ftell", void *)(f); SAY(" ftell=%d", r); break; case 'z': r = F(int, "fseek", void *, long, int)(f, 0, 1); SAY(" fseek(0,CUR)=%d", r); break; case 'Z': F(void, "rewind", void *)(f); SAY(" rewind"); break; case 'F': r = F(int, "fflush", void *)(f); SAY(" fflush=%d", r); break;
        default: r = F(int, "fclose", void *)(f); SAY(" fclose=%d", r); } CATCH
        if (g_exc) { DWORD x = g_exc; g_exc = 0; SAY(" %c%d=EXC:%08lX", c, n, x); }
        r = errno_of(); if (r) SAY("(errno %d)", r); }
    file_row(p, had); put_row();
}
static void use(int k) { uc_ = k; d_ = LoadLibraryW(k ? L"ucrtbase.dll" : L"msvcrt.dll"); }
static const char *dn(void) { return uc_ ? "ucrtbase" : "msvcrt"; }
static void many(const char *const *mode, int nm, const char *const *st, int ns) { int k, i, j; for (k = 0; k < 2; k++) { use(k); for (i = 0; i < nm; i++) for (j = 0; j < ns; j++) if (CASE("%s.%s.%s", dn(), mode[i], st[j])) play(mode[i], st[j]); } }
static void grp_write(int arg) /* a write after a read */
{
    static const char *const mode[] = { "r+b", "a+b", "rb", "r+" }, *const st[] = { "r8w8ex", "r8w4088ex", "r8w4096ex", "r8w5000ex", "r8w20000ex", "r8cex", "r8sex", "r8pex", "r8uex", "r8w20000ew8ex", "r8cecex", "r8w20000er8ex", "r8zw20000ex", "r8zw8ex", "r8zcex", "r8Fw8ex", "r8Fcex", "r8192w20000ex", "r8192cex", "r8193w8ex", "r8193w20000ex", "r8193cex", "r4096w20000ex", "r4096w8ex", "r4096cex", "r5000w8ex", "gw20000ex", "gcex", "lw8ex", "r8Uw8ex", "r8w0ex", "w8r0w8ex" }; (void)arg;
    many(mode, 4, st, 32);
}
static void grp_read(int arg) /* a read after writes */
{
    static const char *const mode[] = { "w+b", "r+b", "a+b", "wb" }, *const st[] = { "X512r8ex", "X511r8ex", "X513r8ex", "X1r8ex", "X500r200ex", "X500r96ex", "X512gex", "X1gex", "X1lex", "X512f8ex", "X512r8er8ex", "X512r8eX1ex", "X1r8eX1ex", "X512r5000ex", "X1r5000ex", "X512Fr8ex", "X512zr8ex", "X512Zr8ex", "X512r8eZr8ex", "X512r8tex", "X512r8eFex", "w5000r8ex", "w20000r8ex", "X1024r8ex", "X512x", "cgex", "cr8ex", "sr8ex", "X512Uex", "X1r0X1ex" }; (void)arg;
    many(mode, 4, st, 30);
}
static void grp_text(int arg) /* the same in text mode, a few */
{
    static const char *const mode[] = { "w+", "a+", "r+" }, *const st[] = { "X512r8ex", "X1r8ex", "X500r200ex", "X512gex", "r8w20000ex", "r8cex", "r8uex" }; (void)arg; many(mode, 3, st, 7);
}
/* ==== spawn ==== */
static void env_out(void) { WCHAR *e = GetEnvironmentStringsW(), *p; int n = 0; char b[4000] = ""; DWORD w; for (p = e; *p; p += wcslen(p) + 1) { WCHAR *q = wcschr(p + 1, '='); n++; if (n < 40) snprintf(b + strlen(b), sizeof b - strlen(b), "%.*ls ", (int)(q ? q - p : 1), p); } if (n > 20) snprintf(b, sizeof b, "a full environment"); else snprintf(b + strlen(b), sizeof b - strlen(b), "(%d)", n); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, (DWORD)strlen(b), &w, NULL); }
static void NTAPI fls_cb(void *p) { DWORD w; (void)p; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "FLS-callback ", 13, &w, NULL); }
static int spawner(int argc, char **argv) /* sp_ DLL FUNCTION HOW : in a process of its own, everything to stdout */
{
    static const char *av[] = { "x", "se_", NULL }; const char *ev[] = { "A=1", NULL }, *evr[] = { "A=1", "SystemRoot=C:\\other", NULL }, *evn[] = { NULL }; char me[MAX_PATH], o[400]; int fn, how; intptr_t r = -2; DWORD w; const char *const *e; if (argc < 5) return 1; g_nt = GetModuleHandleW(L"ntdll.dll"); seh_init(); use(atoi(argv[2])); fn = atoi(argv[3]); how = atoi(argv[4]); GetModuleFileNameA(NULL, me, MAX_PATH);
    if (how != 5) { FlsSetValue(FlsAlloc(fls_cb), (void *)1); } if (uc_ && how != 4) { r = F(int, "_initialize_narrow_environment", void)(); snprintf(o, 400, "init=%d ", (int)r); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), o, (DWORD)strlen(o), &w, NULL); } e = how == 1 ? NULL : how == 2 ? evr : how == 3 ? evn : ev; *F(int *, "_errno", void)() = 77; g_exc = 0; r = -2;
    TRY r = fn == 0 ? F(intptr_t, "_spawnve", int, const char *, const char *const *, const char *const *)(0, me, av, e) : fn == 1 ? F(intptr_t, "_execve", const char *, const char *const *, const char *const *)(me, av, e) : fn == 2 ? F(intptr_t, "_spawnv", int, const char *, const char *const *)(0, me, av) : F(intptr_t, "_spawnvpe", int, const char *, const char *const *, const char *const *)(0, me, av, e); CATCH
    snprintf(o, 400, " result=%d errno=%d exception=%08lX there=%d", (int)r, errno_of(), (unsigned long)g_exc, GET(d_, fn == 0 ? "_spawnve" : "_execve") != NULL); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), o, (DWORD)strlen(o), &w, NULL); return 0;
}
static void grp_spawn(int arg)
{
    static const char *const fn[] = { "_spawnve", "_execve", "_spawnv", "_spawnvpe" }, *const hw[] = { "A=1", "environment_NULL", "own_SystemRoot", "empty_list", "without_initialize", "without_FLS" }; int k, f, h; (void)arg;
    for (k = 0; k < 2; k++) for (f = 0; f < 4; f++) for (h = 0; h < (f == 2 ? 1 : 6); h++) { use(k); if (CASE("%s.%s.%s", dn(), fn[f], hw[h])) { WCHAR me[MAX_PATH], c[MAX_PATH + 60], o[MAX_PATH]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOW si; PROCESS_INFORMATION pi; HANDLE of; char b[3000]; DWORD n = 0, x = 0; o_[0] = 0; path_in(o, L"sp.txt"); DeleteFileW(o); of = CreateFileW(o, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = of; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
            GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, MAX_PATH + 60, L"\"%ls\" sp_ %d %d %d", me, k, f, h); if (!CreateProcessW(me, c, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { SAY("start %lu", GetLastError()); put_row(); continue; } if (WaitForSingleObject(pi.hProcess, 6000)) { SAY("STILL RUNS "); TerminateProcess(pi.hProcess, 1); } GetExitCodeProcess(pi.hProcess, &x); if (f == 1) Sleep(400); SetFilePointer(of, 0, NULL, FILE_BEGIN); if (!ReadFile(of, b, sizeof b - 1, &n, NULL)) n = 0; b[n] = 0; CloseHandle(of); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); SAY("exit=%lX says=[%s]", x, b); put_row(); } }
}
static const Group groups[] = { { "write", grp_write, 0, 0, 20000 }, { "read", grp_read, 0, 0, 20000 }, { "text", grp_text, 0, 0, 10000 }, { "spawn", grp_spawn, 0, 0, 30000 } };
int main(int argc, char **argv)
{
    (void)grp_env; (void)sv_run; if (argc > 1 && !strcmp(argv[1], "se_")) { env_out(); return 44; } if (argc > 1 && !strcmp(argv[1], "sp_")) { SetErrorMode(3); return spawner(argc, argv); }
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440stream");
}

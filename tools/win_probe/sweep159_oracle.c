/*
 * sweep159_oracle.c - suite "q1440reg3": reg.exe and regedit.exe over whole HKEY_LOCAL_MACHINE (question 149a). The programs run
 * at the same time and are stopped after 66 s; the files are deleted. Frame and output: see q1440.h.
 */
#include "q1440.h"
static HANDLE g_p[5], g_o[5];
static WCHAR g_f[5][MAX_PATH];
static DWORD g_t0;
static LONGLONG fsize(const WCHAR *f) { WIN32_FILE_ATTRIBUTE_DATA d; return GetFileAttributesExW(f, GetFileExInfoStandard, &d) ? ((LONGLONG)d.nFileSizeHigh << 32) | d.nFileSizeLow : -1; }
/* the last bytes of a file as one line */
static void tail(HANDLE h, char *o, DWORD n)
{
    static char b[2000]; LARGE_INTEGER s, z; DWORD k = 0, i, m = 0; z.QuadPart = 0;
    if (!GetFileSizeEx(h, &s)) { strcpy(o, "?"); return; }
    z.QuadPart = s.QuadPart > (LONGLONG)n ? s.QuadPart - n : 0; SetFilePointerEx(h, z, NULL, FILE_BEGIN); ReadFile(h, b, n, &k, NULL);
    for (i = 0; i < k; i++) if (b[i] && b[i] != '\r') { char q = b[i] == '\n' || b[i] == '\t' ? '|' : (unsigned char)b[i] < 32 || (unsigned char)b[i] > 126 ? '.' : b[i]; if (q != '|' || !m || o[m - 1] != '|') o[m++] = q; }
    o[m] = 0;
}
/* looks for "[HKEY_LOCAL_MACHINE\NAME" at the start of a line (UTF-16) */
static int root_in(const WCHAR *f, const WCHAR *name)
{
    static WCHAR b[0x80000]; WCHAR w[80]; DWORD n, l, keep = 0, i; int hit = 0; HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    _snwprintf(w, 80, L"[HKEY_LOCAL_MACHINE\\%ls", name); l = (DWORD)wcslen(w);
    while (!hit && ReadFile(h, b + keep, (DWORD)(sizeof b - keep * 2) & ~1u, &n, NULL) && n) {
        n = n / 2 + keep; for (i = 0; i + l <= n; i++) if (b[i] == L'[' && !_wcsnicmp(b + i, w, l)) { hit = 1; break; }
        keep = n < l ? n : l; memmove(b, b + n - keep, keep * 2);
    }
    CloseHandle(h);
    return hit;
}
/* what an 8-bit output says about the keys SAM and SECURITY, and its error lines */
static void about(HANDLE h, char *o)
{
    static char b[0x80000 + 1]; LARGE_INTEGER z; DWORD n, keep = 0; int sam = 0, samsam = 0, sec = 0, below = 0, soft = 0, sys = 0, err = 0;
    z.QuadPart = 0; SetFilePointerEx(h, z, NULL, FILE_BEGIN);
    while (ReadFile(h, b + keep, 0x80000 - keep, &n, NULL) && n) {
        n += keep; b[n] = 0;
        sam |= strstr(b, "HKEY_LOCAL_MACHINE\\SAM\r") != NULL; samsam |= strstr(b, "HKEY_LOCAL_MACHINE\\SAM\\SAM\r") != NULL; sec |= strstr(b, "HKEY_LOCAL_MACHINE\\SECURITY\r") != NULL; below |= strstr(b, "HKEY_LOCAL_MACHINE\\SECURITY\\") != NULL;
        soft |= strstr(b, "HKEY_LOCAL_MACHINE\\SOFTWARE\r") != NULL; sys |= strstr(b, "HKEY_LOCAL_MACHINE\\SYSTEM\r") != NULL; err |= strstr(b, "\nERROR: ") != NULL || !memcmp(b, "ERROR: ", 7);
        keep = n < 60 ? n : 60; memmove(b, b + n - keep, keep);
    }
    sprintf(o, "lines: SAM=%d SAM\\SAM=%d SECURITY=%d below_SECURITY=%d SOFTWARE=%d SYSTEM=%d ERROR=%d", sam, samsam, sec, below, soft, sys, err);
}
static void grp_whole(int arg)
{
    static const char *const n[] = { "reg_export_HKLM", "reg_query_HKLM_s", "reg_query_HKLM_s_k_f" };
    static const WCHAR *const c[] = { L"reg.exe export HKLM \"%ls\" /y", L"reg.exe query HKLM /s", L"reg.exe query HKLM /s /k /e /f q1440none" };
    int i, j; (void)arg;
    g_t0 = GetTickCount();
    for (i = 0; i < 3; i++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; WCHAR x[MAX_PATH + 80], y[20];
        _snwprintf(y, 20, L"w%d.reg", i); path_in(g_f[i], y); _snwprintf(y, 20, L"w%d.txt", i); g_o[i] = CreateFileW(path_in(x, y), GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        _snwprintf(x, MAX_PATH + 80, c[i], g_f[i]); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = g_o[i];
        if (CreateProcessW(NULL, x, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { g_p[i] = pi.hProcess; CloseHandle(pi.hThread); }
    }
    for (j = 1; j <= 6; j++) {      /* every case is progress for the frame's watch */
        if (!CASE("waited_%d_s", j * 11)) continue;
        while (GetTickCount() - g_t0 < 11000u * (DWORD)j && WaitForMultipleObjects(3, g_p, TRUE, 0)) Sleep(100);
        CALL(1); g_err = SEED; ROW("-");
    }
    for (i = 0; i < 3; i++) {
        DWORD x = 9999; char o[400], a[200]; LARGE_INTEGER s; int late;
        if (!CASE("%s", n[i])) continue;
        late = g_p[i] && WaitForSingleObject(g_p[i], 0); if (late) { TerminateProcess(g_p[i], 9998); WaitForSingleObject(g_p[i], 3000); }
        if (g_p[i]) GetExitCodeProcess(g_p[i], &x);
        s.QuadPart = 0; GetFileSizeEx(g_o[i], &s); tail(g_o[i], o, late ? 0 : 200); about(g_o[i], a); CALL(x); g_err = SEED;
        ROW("(exit code)%s output_bytes=%s end_of_output=[%s] %s; file=%s; in the file: SOFTWARE=%d SYSTEM=%d SAM=%d SAM\\SAM=%d SECURITY=%d", late ? " STOPPED" : "", s.QuadPart > 100000 ? "many" : s.QuadPart ? "few" : "0", o, a, fsize(g_f[i]) < 0 ? "none" : fsize(g_f[i]) > 1000000 ? "large" : "small",
            root_in(g_f[i], L"SOFTWARE"), root_in(g_f[i], L"SYSTEM"), root_in(g_f[i], L"SAM]"), root_in(g_f[i], L"SAM\\SAM"), root_in(g_f[i], L"SECURITY"));
        CloseHandle(g_o[i]); DeleteFileW(g_f[i]); if (g_p[i]) CloseHandle(g_p[i]);
    }
}
static const Group groups[] = { { "whole", grp_whole, 0, 0, 84000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440reg3"); }

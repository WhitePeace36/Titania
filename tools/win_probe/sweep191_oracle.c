/*
 * sweep191_oracle.c - suite "q1440cells": questions 204, 205, 206, 209 and one line of comrt.c.
 *   cell     what the cells of a SAFEARRAY hold inside the Release of each object, for every function that lets go of them
 *   begin    BeginUpdateResource of a file that cannot be changed: last error
 *   patch    ApplyPatchToFileW with a patch that is damaged: is the new file still there
 *   root     deleting the root key of a loaded hive, by function, with reg.exe and with regedit; what is left in the file
 *   import   reg import and regedit /s with [-key] of a key that denies DELETE, and with a NUL in a key name
 *   front    CoAllowSetForegroundWindow with an object of this program
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <objbase.h>
#include <oleauto.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "uuid.lib")

static const GUID g_transfer = { 0x00000145, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static char g_t[3000]; static int g_tl;
#define T_(...) g_tl += snprintf(g_t + g_tl, sizeof g_t - (size_t)g_tl, __VA_ARGS__)

/* ==== 204 ==== */
typedef struct { void **v; LONG refs; int no; } Obj;
static Obj g_o[12]; static SAFEARRAY *g_s; static BYTE *g_pv; static int g_kind;
enum { A_UNKNOWN, A_DISPATCH, A_VARIANT_UNKNOWN, A_VARIANT_DISPATCH };
static HRESULT WINAPI o_qi(Obj *o, const GUID *g, void **p) { if (IsEqualGUID(g, &IID_IUnknown) || IsEqualGUID(g, &IID_IDispatch)) { InterlockedIncrement(&o->refs); *p = o; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI o_add(Obj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static void cells(const BYTE *p, int n)
{
    int i, j; T_("[");
    for (i = 0; i < n; i++) {
        const VARIANT *v = (const VARIANT *)p + i; void *q = g_kind <= A_DISPATCH ? ((void **)p)[i] : (void *)v->punkVal; if (i) T_(" ");
        for (j = 0; j < 12 && q != (void *)&g_o[j]; j++) {}
        if (g_kind > A_DISPATCH) T_("vt%d:", v->vt);
        if (j < 12) T_("%d", j); else T_("%s", q ? "?" : "NULL");
    }
    T_("]");
}
static ULONG WINAPI o_rel(Obj *o)
{
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (g_s) { T_(" Release(%d): cells=", o->no); cells(g_pv, 4); if (g_s->pvData != (void *)g_pv) { T_(" pvData=%s", g_s->pvData ? "new:" : "NULL"); if (g_s->pvData) cells(g_s->pvData, (int)(g_s->rgsabound[0].cElements < 6 ? g_s->rgsabound[0].cElements : 6)); } T_(" bounds=%lu cLocks=%lu;", g_s->rgsabound[0].cElements, g_s->cLocks); }
    return r;
}
static HRESULT WINAPI o_no(void) { return E_NOTIMPL; }
static void *g_vt[] = { o_qi, o_add, o_rel, o_no, o_no, o_no, o_no };
static SAFEARRAY *filled(int first)
{
    SAFEARRAYBOUND b = { 4, 0 }; SAFEARRAY *s = SafeArrayCreate(g_kind == A_UNKNOWN ? VT_UNKNOWN : g_kind == A_DISPATCH ? VT_DISPATCH : VT_VARIANT, 1, &b); int i;
    for (i = 0; i < 4; i++) { Obj *o = &g_o[first + i]; o->v = g_vt; o->refs = 1; o->no = first + i; if (g_kind <= A_DISPATCH) ((void **)s->pvData)[i] = o; else { VARIANT *v = (VARIANT *)s->pvData + i; v->vt = g_kind == A_VARIANT_UNKNOWN ? VT_UNKNOWN : VT_DISPATCH; v->punkVal = (IUnknown *)o; } }
    return s;
}
static void grp_cell(int arg)
{
    static const char *const kn[] = { "VT_UNKNOWN", "VT_DISPATCH", "VT_VARIANT.of_VT_UNKNOWN", "VT_VARIANT.of_VT_DISPATCH" }, *const fn[] = { "SafeArrayDestroyData", "SafeArrayDestroy", "VariantClear", "SafeArrayRedim_to_2", "SafeArrayRedim_to_0", "SafeArrayRedim_to_6", "SafeArrayRedim_lower_bound_1", "SafeArrayPutElement(1)", "SafeArrayPutElement(1).empty", "SafeArrayCopyData_over_it", "VariantCopy_over_it", "VariantChangeType_over_it" }; int f, i; (void)arg;
    for (g_kind = 0; g_kind < 4; g_kind++) for (f = 0; f < 12; f++) {
        SAFEARRAY *s, *o = NULL; VARIANT w, e; LONG ix = 1; SAFEARRAYBOUND b = { 2, 0 }; if (!CASE("%s.%s", fn[f], kn[g_kind])) continue; g_s = NULL; g_tl = 0; g_t[0] = 0; s = filled(0); if (f == 7 || f == 9) o = filled(4);
        VariantInit(&w); VariantInit(&e); w.vt = (VARTYPE)(VT_ARRAY | (g_kind == 0 ? VT_UNKNOWN : g_kind == 1 ? VT_DISPATCH : VT_VARIANT)); w.parray = s; g_pv = s->pvData; g_s = s;
        switch (f) {
        case 0: CALL(SafeArrayDestroyData(s)); break; case 1: CALL(SafeArrayDestroy(s)); break; case 2: CALL(VariantClear(&w)); break; case 3: case 4: case 5: case 6: b.cElements = f == 3 ? 2 : f == 4 ? 0 : f == 5 ? 6 : 4; b.lLbound = f == 6; CALL(SafeArrayRedim(s, &b)); break;
        case 7: { VARIANT v = ((VARIANT *)o->pvData)[0]; if (g_kind > A_DISPATCH) CALL(SafeArrayPutElement(s, &ix, &v)); else CALL(SafeArrayPutElement(s, &ix, ((void **)o->pvData)[0])); break; }
        case 8: CALL(SafeArrayPutElement(s, &ix, g_kind > A_DISPATCH ? (void *)&e : NULL)); break; case 9: CALL(SafeArrayCopyData(o, s)); break; case 10: V_VT(&e) = VT_I4; V_I4(&e) = 5; CALL(VariantCopy(&w, &e)); break; case 11: V_VT(&e) = VT_I4; V_I4(&e) = 5; CALL(VariantChangeType(&w, &e, 0, VT_BSTR)); break;
        }
        g_s = NULL; T_(" refs="); for (i = 0; i < 8; i++) if (i < 4 || o) T_("%s%ld", i ? "," : "", g_o[i].refs); ROWST("%s", g_t + 1); NEXT_PROCESS();
    }
}

/* ==== 205 ==== */
static void spit(const WCHAR *f, const void *b, DWORD n) { HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w; WriteFile(h, b, n, &w, NULL); CloseHandle(h); }
static const char *slurp(const WCHAR *f) { static char b[60]; HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); DWORD n = 0; if (h == INVALID_HANDLE_VALUE) { sprintf(b, "(cannot be opened, %lu)", GetLastError()); return b; } ReadFile(h, b, 40, &n, NULL); b[n] = 0; CloseHandle(h); return n ? b : "(empty)"; }
static void grp_begin(int arg)
{
    static const char *const sn[] = { "a_file", "read_only", "hidden", "held_read.share_0", "held_read.share_read", "held_read.share_read_write", "held_read.share_all", "held_write.share_all", "held_attributes_only.share_0", "loaded", "loaded_as_datafile", "mapped", "missing", "missing_folder", "a_folder", "empty_name", "NULL_name", "text_file", "empty_file", "drive_root", "bad_character", "NUL", "already_begun", "read_only_and_held.share_0" }; static const DWORD sh[] = { 0, FILE_SHARE_READ, 3, 7, 7, 0 };
    WCHAR src[MAX_PATH], p[MAX_PATH]; int i, a, del; (void)arg; GetSystemDirectoryW(src, MAX_PATH - 20); wcscat(src, L"\\version.dll");
    for (a = 0; a < 2; a++) for (del = 0; del < 2; del++) for (i = 0; i < 24; i++) {
        HANDLE h = NULL, u, first = NULL, m = NULL; HMODULE l = NULL; void *v = NULL; const WCHAR *n = p; char na[MAX_PATH]; const char *nap = na; WIN32_FILE_ATTRIBUTE_DATA d0, d1; BOOL en; DWORD e2, er, ex; LONGLONG r; if (!CASE("BeginUpdateResource%s.%s%s", a ? "A" : "W", sn[i], del ? ".delete_existing" : "")) continue;
        path_in(p, L"u.dll"); SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL); DeleteFileW(p); if (i != 12) CopyFileW(src, p, FALSE); SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL); if (i == 1 || i == 23) SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY); if (i == 2) SetFileAttributesW(p, FILE_ATTRIBUTE_HIDDEN);
        if (i >= 3 && i <= 8) h = CreateFileW(p, i == 7 ? GENERIC_WRITE : i == 8 ? FILE_READ_ATTRIBUTES : GENERIC_READ, sh[i - 3], NULL, OPEN_EXISTING, 0, NULL); if (i == 23) h = CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); if (i == 9) l = LoadLibraryW(p); if (i == 10) l = LoadLibraryExW(p, NULL, LOAD_LIBRARY_AS_DATAFILE);
        if (i == 11) { HANDLE f = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); m = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL); v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0); CloseHandle(f); }
        if (i == 13) path_in(p, L"missing\\u.dll"); if (i == 14) { path_in(p, L"fold"); CreateDirectoryW(p, NULL); } if (i == 15) p[0] = 0; if (i == 16) { n = NULL; nap = NULL; } if (i == 17) { path_in(p, L"u.txt"); spit(p, "hello", 5); } if (i == 18) { path_in(p, L"e.txt"); spit(p, "", 0); } if (i == 19) { wcscpy(p, g_dir); p[3] = 0; } if (i == 20) path_in(p, L"a*b.dll"); if (i == 21) wcscpy(p, L"NUL");
        if (i == 22) first = BeginUpdateResourceW(p, FALSE); WideCharToMultiByte(CP_ACP, 0, p, -1, na, MAX_PATH, NULL, NULL); memset(&d0, 0, sizeof d0); memset(&d1, 0, sizeof d1); if (n) GetFileAttributesExW(p, GetFileExInfoStandard, &d0);
        if (a) PCALL(u = BeginUpdateResourceA(nap, del)); else PCALL(u = BeginUpdateResourceW(n, del)); r = g_ret; er = g_err; ex = g_exc; u = ex ? NULL : (HANDLE)(ULONG_PTR)r; SetLastError(SEED); en = u ? EndUpdateResourceW(u, TRUE) : -1; e2 = GetLastError(); if (n) GetFileAttributesExW(p, GetFileExInfoStandard, &d1);
        d0.ftLastAccessTime = d1.ftLastAccessTime; g_ret = r != 0; g_err = er; g_exc = ex; ROW("EndUpdateResource(discard)=%d,%ld file %s", en, en < 0 || e2 == SEED ? -1L : (long)e2, memcmp(&d0, &d1, sizeof d0) ? "changed" : "unchanged");
        if (first) EndUpdateResourceW(first, TRUE); if (v) UnmapViewOfFile(v); if (m) CloseHandle(m); if (l) FreeLibrary(l); if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
}
static DWORD crc(const BYTE *p, int n) { DWORD c = ~0u; int i; while (n--) { c ^= *p++; for (i = 0; i < 8; i++) c = c & 1 ? (c >> 1) ^ 0xEDB88320u : c >> 1; } return ~c; }
static void grp_patch(int arg)
{
    static const char *const pn[] = { "good", "garbage", "empty", "only_the_mark", "half", "last_byte_changed", "middle_byte_changed", "byte_12_changed", "missing", "a_folder", "NULL", "held_share_0" }, *const cn[] = { "missing", "there", "read_only", "held_read_share_read", "the_old_file" }; int n = 0, i, w; WCHAR fo[MAX_PATH], fp[MAX_PATH], fn[MAX_PATH], t[MAX_PATH]; BYTE b[128], c[600]; DWORD v, len = 0; const char *od = "ABCDEFGH", *nd = "12345678"; HANDLE h;
    HMODULE ma = LoadLibraryW(L"mspatcha.dll"), mc = LoadLibraryW(L"mspatchc.dll"); PF(BOOL, (WINAPI *apply))(const WCHAR *, const WCHAR *, const WCHAR *, ULONG) = ma ? GET(ma, "ApplyPatchToFileW") : NULL; PF(BOOL, (WINAPI *create))(const WCHAR *, const WCHAR *, const WCHAR *, ULONG, void *) = mc ? GET(mc, "CreatePatchFileW") : NULL; (void)arg;
    path_in(fo, L"old.bin"); path_in(fp, L"p.pat"); path_in(t, L"new.bin"); spit(fo, od, 8); spit(t, nd, 8);
#define L4(x) (v = (x), memcpy(b + n, &v, 4), n += 4)
#define L2(x) (v = (x), memcpy(b + n, &v, 2), n += 2)
    memcpy(b, "PA19", 4); n = 4; L4(0x40000); b[n++] = 0x88; L4(crc((const BYTE *)nd, 8)); b[n++] = 1; b[n++] = 0x80; L4(crc((const BYTE *)od, 8)); b[n++] = 0; b[n++] = 0; b[n++] = 0x80; b[n++] = 0x80 | 26; L2(24); L2(0x3000); L2(0x80); L4(1); L4(1); L4(1); memcpy(b + n, nd, 8); n += 8; L4(~crc(b, n));
    if (!create || !create(fo, t, fp, 0, NULL)) spit(fp, b, (DWORD)n);
    h = CreateFileW(fp, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); ReadFile(h, c, sizeof c, &len, NULL); CloseHandle(h); INFO("setup", "mspatcha=%d mspatchc=%d patch of %lu bytes", apply != NULL, create != NULL, len); if (!apply || !len) return;
    for (i = 0; i < 12; i++) for (w = 0; w < 5; w++) {
        BYTE x[600]; DWORD l = len, at; HANDLE hp = NULL, hn = NULL; char o1[60]; if (!CASE("ApplyPatchToFileW.%s.new_file_is.%s", pn[i], cn[w])) continue; memcpy(x, c, sizeof x); path_in(fp, L"p2.pat"); DeleteFileW(fp); RemoveDirectoryW(fp);
        if (i == 1) { for (l = 0; l < 64; l++) x[l] = (BYTE)(l * 37 + 11); } if (i == 2) l = 0; if (i == 3) l = 4; if (i == 4) l = len / 2; if (i == 5) x[len - 1] ^= 1; if (i == 6) x[len / 2] ^= 0x10; if (i == 7) x[12] ^= 1; if (i == 9) CreateDirectoryW(fp, NULL); else if (i != 8) spit(fp, x, l); if (i == 11) hp = CreateFileW(fp, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        SetFileAttributesW(fo, FILE_ATTRIBUTE_NORMAL); spit(fo, od, 8); path_in(fn, w == 4 ? L"old.bin" : L"n.bin"); if (w && w < 4) spit(fn, "before", 6); if (w == 2) SetFileAttributesW(fn, FILE_ATTRIBUTE_READONLY); if (w == 3) hn = CreateFileW(fn, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CALL(apply(i == 10 ? NULL : fp, fo, fn, 0)); if (hp) CloseHandle(hp); if (hn) CloseHandle(hn); at = GetFileAttributesW(fn); strcpy(o1, slurp(fn)); ROW("the new file afterwards: %s attributes=%lX; the old file: %s", o1, at, slurp(fo)); SetFileAttributesW(fn, FILE_ATTRIBUTE_NORMAL); DeleteFileW(fn);
    }
}

/* ==== 206 ==== */
static WCHAR g_tm[2][MAX_PATH];
static void right(const WCHAR *name) { HANDLE t; TOKEN_PRIVILEGES p; OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t); p.PrivilegeCount = 1; p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; LookupPrivilegeValueW(NULL, name, &p.Privileges[0].Luid); AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL); CloseHandle(t); }
static void put_key(HKEY root, const WCHAR *name) { HKEY s; DWORD v = 7; if (!RegCreateKeyExW(root, name, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &s, NULL)) { RegSetValueExW(s, L"v", 0, REG_DWORD, (BYTE *)&v, 4); RegCloseKey(s); } }
static LONG templates(void)     /* two hives: one with values and keys, one with a value only */
{
    static const WCHAR src[] = L"Software\\Q1440tm"; int i; LONG e = 0;
    for (i = 0; i < 2 && !e; i++) {
        HKEY k; WCHAR n[40]; _snwprintf(n, 40, L"tm%d.hiv", i); path_in(g_tm[i], n); DeleteFileW(g_tm[i]); RegDeleteTreeW(HKEY_CURRENT_USER, src); put_key(HKEY_CURRENT_USER, src); e = RegOpenKeyExW(HKEY_CURRENT_USER, src, 0, KEY_ALL_ACCESS, &k); if (e) return e;
        if (!i) { put_key(k, L"a"); put_key(k, L"a\\deep"); put_key(k, L"b"); put_key(k, L"Software\\Classes\\x"); } e = RegSaveKeyExW(k, g_tm[i], NULL, REG_LATEST_FORMAT); RegCloseKey(k); RegDeleteTreeW(HKEY_CURRENT_USER, src);
    }
    return e;
}
static void content(const char *when, HKEY root, const WCHAR *name) { HKEY k; DWORD a = 0, b = 0; LONG e = RegOpenKeyExW(root, name, 0, KEY_READ, &k); if (e) { T_(" %s: open=%ld;", when, e); return; } e = RegQueryInfoKeyW(k, NULL, NULL, NULL, &a, NULL, NULL, &b, NULL, NULL, NULL, NULL); if (e) T_(" %s: open=0 query=%ld;", when, e); else T_(" %s: keys=%lu values=%lu;", when, a, b); RegCloseKey(k); }
static DWORD run_tool(const WCHAR *cmd, char *out, int cap)     /* exit code of the program and what it writes, without tabs and ends of lines */
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; WCHAR f[MAX_PATH], c[600]; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD code = 0xFFFF, n = 0; HANDLE h; int i; path_in(f, L"tool.out"); h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
    wcscpy(c, cmd); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = h; out[0] = 0; if (!CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { CloseHandle(h); return 0xFFFE; }
    if (WaitForSingleObject(pi.hProcess, 8000)) TerminateProcess(pi.hProcess, 0xFFFD); WaitForSingleObject(pi.hProcess, 1000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, out, (DWORD)cap - 1, &n, NULL); out[n] = 0; CloseHandle(h); for (i = 0; i < (int)n; i++) if ((BYTE)out[i] < 32) out[i] = out[i] ? ' ' : '|'; return code;
}
static DWORD import_text(int regedit, const WCHAR *body, int n, const WCHAR *more, char *out, int cap)     /* body may hold a NUL */
{
    static WCHAR t[1000]; WCHAR rf[MAX_PATH], q[600]; int l = _snwprintf(t, 100, L"\xFEFFWindows Registry Editor Version 5.00\r\n\r\n"); memcpy(t + l, body, (size_t)n * 2); path_in(rf, L"i.reg"); spit(rf, t, (DWORD)(l + n) * 2);
    _snwprintf(q, 600, regedit ? L"regedit.exe /s \"%ls\"" : L"reg.exe import \"%ls\"%ls", rf, more); return run_tool(q, out, cap);
}
static void grp_root(int arg)
{
    enum { TREE_NAME, TREE_HANDLE_NULL, TREE_HANDLE_EMPTY, KEYEX, KEY, NTDEL, SHDEL, REGDEL, REGDEL_VA, REGIMP, REGIMP_AGAIN, REGEDIT, REGEDIT_AGAIN, KEYEX_HANDLE, NO };
    static const char *const on[] = { "RegDeleteTreeW.root_and_name", "RegDeleteTreeW.handle_and_NULL", "RegDeleteTreeW.handle_and_empty_name", "RegDeleteKeyExW", "RegDeleteKeyW", "NtDeleteKey", "SHDeleteKeyW", "reg_delete_f", "reg_delete_va_f", "reg_import_minus_key", "reg_import_minus_key_then_key", "regedit_s_minus_key", "regedit_s_minus_key_then_key", "RegDeleteKeyExW.handle_and_empty_name" }, *const wn[] = { "HKU", "HKU_like_a_SID", "HKU_like_a_SID_Classes", "HKLM", "RegLoadAppKey" }, *const vn[] = { "", ".32KEY", ".64KEY" };
    static const REGSAM vf[] = { 0, KEY_WOW64_32KEY, KEY_WOW64_64KEY }; int o, w, v, c; LONG e; PF(DWORD, (WINAPI *shdel))(HKEY, const WCHAR *) = GET(LoadLibraryW(L"shlwapi.dll"), "SHDeleteKeyW"); (void)arg; right(L"SeBackupPrivilege"); right(L"SeRestorePrivilege"); e = templates(); INFO("setup", "templates=%ld", e); if (e) return;
    for (c = 0; c < 2; c++) for (w = 0; w < 5; w++) for (o = 0; o < NO; o++) for (v = 0; v < 3; v++) {
        WCHAR nm[70], f[MAX_PATH], q[400]; const WCHAR *more = v == 1 ? L" /reg:32" : v == 2 ? L" /reg:64" : L""; char out[300] = ""; HKEY root = w == 3 ? HKEY_LOCAL_MACHINE : HKEY_USERS, h = NULL, app = NULL, r2 = NULL, y; const WCHAR *rn = w == 3 ? L"HKEY_LOCAL_MACHINE" : L"HKEY_USERS"; LONG le, ue; LONGLONG g; DWORD x; int byname = o == TREE_NAME || (o >= KEYEX && o <= REGEDIT_AGAIN && o != NTDEL); WIN32_FILE_ATTRIBUTE_DATA d;
        if (v && (o == KEY || o == SHDEL || o == REGEDIT || o == REGEDIT_AGAIN)) continue; if (w == 4 && byname) continue; if (c && (o == TREE_HANDLE_EMPTY || o >= REGDEL_VA || w == 1 || w == 2)) continue; if (!CASE("%s.%s.%s%s", on[o], wn[w], c ? "only_a_value" : "keys_and_values", vn[v])) continue;
        g_tl = 0; g_t[0] = 0; _snwprintf(nm, 70, w == 1 ? L"S-1-5-21-11-22-33-%d" : w == 2 ? L"S-1-5-21-11-22-33-%d_Classes" : L"Q1440r%d", 4000 + g_cur); _snwprintf(q, 60, L"h%d.hiv", g_cur); path_in(f, q); CopyFileW(g_tm[c], f, FALSE);
        if (w == 4) le = RegLoadAppKeyW(f, &app, KEY_ALL_ACCESS, 0, 0); else le = RegLoadKeyW(root, nm, f); if (le) { char s[40]; sprintf(s, "load_error_%ld", le); SKIPROW(s); continue; }
        if (w != 4) { RegOpenKeyExW(root, NULL, 0, MAXIMUM_ALLOWED | vf[v], &r2); if (!byname) RegOpenKeyExW(root, nm, 0, KEY_ALL_ACCESS | vf[v], &h); } else RegOpenKeyExW(app, NULL, 0, KEY_ALL_ACCESS | vf[v], &h);
        switch (o) {
        case TREE_NAME: CALL(RegDeleteTreeW(v ? r2 : root, nm)); break; case TREE_HANDLE_NULL: CALL(RegDeleteTreeW(h, NULL)); break; case TREE_HANDLE_EMPTY: CALL(RegDeleteTreeW(h, L"")); break; case KEYEX: CALL(RegDeleteKeyExW(root, nm, vf[v], 0)); break; case KEYEX_HANDLE: CALL(RegDeleteKeyExW(h, L"", vf[v], 0)); break; case KEY: CALL(RegDeleteKeyW(root, nm)); break;
        case NTDEL: { PF(NTS, (WINAPI *nd))(HANDLE) = GET(g_nt, "NtDeleteKey"); CALL(nd((HANDLE)h)); break; } case SHDEL: CALL(shdel(root, nm)); break;
        case REGDEL: case REGDEL_VA: _snwprintf(q, 400, L"reg.exe delete \"%ls\\%ls\" %ls/f%ls", rn, nm, o == REGDEL_VA ? L"/va " : L"", more); CALL(run_tool(q, out, sizeof out)); break;
        case REGIMP: case REGIMP_AGAIN: case REGEDIT: case REGEDIT_AGAIN: { int n = _snwprintf(q, 400, L"[-%ls\\%ls]\r\n\r\n", rn, nm); if (o == REGIMP_AGAIN || o == REGEDIT_AGAIN) n += _snwprintf(q + n, 400 - n, L"[%ls\\%ls]\r\n\"n\"=dword:00000001\r\n\r\n", rn, nm); CALL(import_text(o >= REGEDIT, q, n, more, out, sizeof out)); break; }
        }
        g = g_ret; x = g_exc; if (out[0]) T_(" output=%.90s;", out); if (w == 4) content("then", app, NULL); else content("then", root, nm); if (h) RegCloseKey(h); if (r2) RegCloseKey(r2); if (app) { ue = RegCloseKey(app); T_(" close=%ld", ue); } else { ue = RegUnLoadKeyW(root, nm); T_(" unload=%ld", ue); }
        memset(&d, 0, sizeof d); GetFileAttributesExW(f, GetFileExInfoStandard, &d); T_(" file=%lu;", d.nFileSizeLow); le = RegLoadAppKeyW(f, &y, KEY_READ, 0, 0); if (le) T_(" loaded again=%ld", le); else { content("loaded again", y, NULL); RegCloseKey(y); }
        g_ret = g; g_exc = x; ROWST("%s", g_t + 1); DeleteFileW(f);
    }
}

/* ==== 209 ==== */
static void deny(HKEY root, const WCHAR *name, DWORD mask)
{
    static BYTE all[12] = { 1, 1, 0, 0, 0, 0, 0, 1 }; BYTE b[200]; ACL *a = (ACL *)b; SECURITY_DESCRIPTOR d; HKEY k; InitializeAcl(a, sizeof b, 2); if (mask) AddAccessDeniedAce(a, 2, mask, all); AddAccessAllowedAce(a, 2, KEY_ALL_ACCESS, all); InitializeSecurityDescriptor(&d, 1); SetSecurityDescriptorDacl(&d, TRUE, a, FALSE);
    if (!RegOpenKeyExW(root, name, 0, WRITE_DAC, &k)) { RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, &d); RegCloseKey(k); }
}
static NTS nul_key(HKEY parent, int make)      /* the key "a<NUL>b" below parent */
{
    WCHAR n[3] = { 'a', 0, 'b' }; UStr u; OAttr oa; HANDLE h = NULL; ULONG disp; NTS s; PF(NTS, (WINAPI *cr))(HANDLE *, ACCESS_MASK, OAttr *, ULONG, UStr *, ULONG, ULONG *) = GET(g_nt, "NtCreateKey"); PF(NTS, (WINAPI *op))(HANDLE *, ACCESS_MASK, OAttr *) = GET(g_nt, "NtOpenKey"); PF(NTS, (WINAPI *de))(HANDLE) = GET(g_nt, "NtDeleteKey"); PF(NTS, (WINAPI *cl))(HANDLE) = GET(g_nt, "NtClose");
    u.Buffer = n; u.Length = u.MaximumLength = 6; memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.RootDirectory = (HANDLE)parent; oa.ObjectName = &u; oa.Attributes = 0x40; s = make == 1 ? cr(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp) : op(&h, KEY_ALL_ACCESS, &oa); if (s >= 0) { if (make == 2) de(h); cl(h); } return s;
}
static void grp_import(int arg)
{
    static const char *const cn[] = { "key", "key_denies_DELETE", "child_denies_DELETE", "key_denies_KEY_ALL_ACCESS", "child_denies_KEY_ALL_ACCESS", "missing_key", "NUL_in_the_name.minus", "NUL_in_the_name.key", "NUL_in_the_name.minus.only_a_and_a_NUL_b_there", "NUL_in_a_value_name", "NUL_in_a_string", "NUL_between_the_lines" }, *const tn[] = { "reg_import", "regedit_s", "reg_delete_f", "RegDeleteTreeW" }; int t, c; (void)arg;
#define TOP L"HKEY_CURRENT_USER\\Software\\q1440im"
    for (t = 0; t < 4; t++) for (c = 0; c < 12; c++) {
        WCHAR b[600]; int n = 0; char out[300] = ""; HKEY k; LONGLONG g; DWORD x; int i; static const WCHAR *const look[] = { L"den", L"den\\one", L"den\\two", L"den\\two\\deep", L"a", L"after" }; if (t >= 2 && c >= 5) continue; if (!CASE("%s.%s", tn[t], cn[c])) continue; g_tl = 0; g_t[0] = 0;
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\q1440im"); put_key(HKEY_CURRENT_USER, L"Software\\q1440im"); if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\q1440im", 0, KEY_ALL_ACCESS, &k)) { SKIPROW("no_key"); continue; } if (c != 5) { put_key(k, L"den"); put_key(k, L"den\\one"); put_key(k, L"den\\two"); put_key(k, L"den\\two\\deep"); } put_key(k, L"a"); nul_key(k, 1);
        if (c == 1) deny(k, L"den", DELETE); if (c == 2) deny(k, L"den\\two", DELETE); if (c == 3) deny(k, L"den", KEY_ALL_ACCESS & ~(WRITE_DAC | READ_CONTROL)); if (c == 4) deny(k, L"den\\two", KEY_ALL_ACCESS & ~(WRITE_DAC | READ_CONTROL));
        if (t == 2) CALL(run_tool(L"reg.exe delete " TOP L"\\den /f", out, sizeof out)); else if (t == 3) CALL(RegDeleteTreeW(k, L"den")); else {
            static const WCHAR m1[] = L"[-" TOP L"\\a\0b]\r\n\r\n", m2[] = L"[" TOP L"\\a\0b]\r\n\"n\"=dword:00000001\r\n\r\n", m3[] = L"[" TOP L"\\a]\r\n\"x\0y\"=dword:00000001\r\n\r\n", m4[] = L"[" TOP L"\\a]\r\n\"x\"=\"1\0002\"\r\n\r\n", m5[] = L"\0\r\n[" TOP L"\\a]\r\n\"x\"=\"1\"\r\n\r\n", m0[] = L"[-" TOP L"\\den]\r\n\r\n", z[] = L"[" TOP L"\\after]\r\n\"n\"=dword:00000001\r\n\r\n";
#define ADD(m) (memcpy(b + n, m, sizeof m - 2), n += (int)(sizeof m / 2) - 1)
            if (c <= 5) ADD(m0); else if (c == 6 || c == 8) ADD(m1); else if (c == 7) ADD(m2); else if (c == 9) ADD(m3); else if (c == 10) ADD(m4); else ADD(m5); ADD(z); if (c == 8) { RegDeleteTreeW(k, L"a"); put_key(k, L"a\\sub"); } CALL(import_text(t == 1, b, n, L"", out, sizeof out)); }
        g = g_ret; x = g_exc; if (out[0]) T_(" output=%.110s;", out); T_(" there:"); for (i = 0; i < 6; i++) { HKEY y; LONG e = RegOpenKeyExW(k, look[i], 0, READ_CONTROL, &y); if (!e) { T_(" %ls", look[i]); RegCloseKey(y); } else if (e != 2) T_(" %ls(%ld)", look[i], e); } T_("%s", nul_key(k, 0) >= 0 ? " a<NUL>b" : "");
        if (c >= 6) { DWORD vi, l; WCHAR vn[20]; HKEY y; BYTE vd[40]; DWORD dl, ty; if (!RegOpenKeyExW(k, L"a", 0, KEY_READ, &y)) { T_("; values of a:"); for (vi = 0; l = 20, dl = sizeof vd, !RegEnumValueW(y, vi, vn, &l, NULL, &ty, vd, &dl); vi++) T_(" name_of_%lu_characters(type %lu, %lu bytes)", l, ty, dl); RegCloseKey(y); } }
        g_ret = g; g_exc = x; ROWST("%s", g_t + 1); deny(k, L"den", 0); deny(k, L"den\\two", 0); nul_key(k, 2); RegCloseKey(k); RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\q1440im");
    }
}

/* ==== comrt.c:1605 ==== */
static int g_fg, g_has; static void *g_res; static HRESULT g_fgr; static char g_iids[300];
static HRESULT WINAPI f_allow(Obj *o, void *r) { (void)o; g_fg++; g_res = r; return g_fgr; }
static void *g_fvt[] = { o_qi, o_add, o_rel, f_allow }; static Obj g_f = { g_fvt, 1, 0 };
static HRESULT WINAPI p_qi(Obj *o, const GUID *g, void **p) { if (strlen(g_iids) < 240) sprintf(g_iids + strlen(g_iids), " %08lX", g->Data1); if (IsEqualGUID(g, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *p = o; return S_OK; } if (g_has && IsEqualGUID(g, &g_transfer)) { InterlockedIncrement(&g_f.refs); *p = &g_f; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static void *g_pvt[] = { p_qi, o_add, o_rel }; static Obj g_p = { g_pvt, 1, 0 };
static DWORD g_cookie; static IGlobalInterfaceTable *g_git; static HANDLE g_ready, g_stop;
static DWORD WINAPI other_apartment(void *p) { CoInitializeEx(NULL, p ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED); g_git->lpVtbl->RegisterInterfaceInGlobal(g_git, (IUnknown *)&g_p, &IID_IUnknown, &g_cookie); SetEvent(g_ready); while (MsgWaitForMultipleObjects(1, &g_stop, FALSE, 8000, QS_ALLINPUT) == 1) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); } return 0; }
static void grp_front(int arg)
{
    static const char *const on[] = { "plain_object", "with_IForegroundTransfer.S_OK", "with_IForegroundTransfer.S_FALSE", "with_IForegroundTransfer.E_ACCESSDENIED", "proxy_to_a_plain_object_of_this_process", "proxy_to_an_object_of_this_process_with_IForegroundTransfer", "NULL" }, *const an[] = { "STA", "MTA", "no_apartment" }; int a, o, r; (void)arg;
    for (a = 0; a < 3; a++) for (o = 0; o < 7; o++) for (r = 0; r < 2; r++) {
        IUnknown *u = (IUnknown *)&g_p; HRESULT h = 0; if (a == 2 && (o == 4 || o == 5)) continue; if (!CASE("%s%s.%s", on[o], r ? ".reserved_1" : "", an[a])) continue; if (a < 2) CoInitializeEx(NULL, a ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED);
        g_has = (o >= 1 && o <= 3) || o == 5; g_fgr = o == 2 ? S_FALSE : o == 3 ? E_ACCESSDENIED : S_OK; g_fg = 0; g_iids[0] = 0; if (o == 6) u = NULL;
        if (o == 4 || o == 5) { g_ready = CreateEventW(NULL, FALSE, FALSE, NULL); g_stop = CreateEventW(NULL, FALSE, FALSE, NULL); CoCreateInstance(&CLSID_StdGlobalInterfaceTable, NULL, CLSCTX_INPROC_SERVER, &IID_IGlobalInterfaceTable, (void **)&g_git); CloseHandle(CreateThread(NULL, 0, other_apartment, (void *)(ULONG_PTR)(a == 1), 0, NULL)); WaitForSingleObject(g_ready, 5000); u = NULL; h = g_git->lpVtbl->GetInterfaceFromGlobal(g_git, g_cookie, &IID_IUnknown, (void **)&u); g_iids[0] = 0; }
        CALL(CoAllowSetForegroundWindow(u, r ? (void *)(ULONG_PTR)1 : NULL)); if (o == 4 || o == 5) ROWST("GetInterfaceFromGlobal=%08lX is_proxy=%d AllowForegroundTransfer calls=%d", h, u != (IUnknown *)&g_p, g_fg); else ROWST("AllowForegroundTransfer calls=%d reserved=%s; asked for%s; refs=%ld,%ld", g_fg, !g_fg ? "-" : g_res ? "1" : "NULL", g_iids[0] ? g_iids : " nothing", g_p.refs, g_f.refs); NEXT_PROCESS();
    }
}
#ifndef Q_PART
static const Group groups[] = { { "cell", grp_cell, 0, 0, 15000 }, { "begin", grp_begin, 0, 0, 10000 }, { "patch", grp_patch, 0, 0, 8000 }, { "front", grp_front, 0, 0, 15000 }, { "import", grp_import, 0, 0, 25000 }, { "root", grp_root, 0, 0, 44000 } };
int main(int argc, char **argv) { (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440cells"); }
#endif

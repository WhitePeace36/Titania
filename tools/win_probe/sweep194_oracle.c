/*
 * sweep194_oracle.c - suite "q1440keys": question 216 b, c, f, the harmless half of d, and four lines of our tests.
 *   nul      keys whose name starts with a NUL or has one in the middle, below a parent that is deleted, copied, listed, exported
 *   names    a backslash at the start, the end, doubled, alone, and "" as the key name, below a key of our own; the same with
 *            HKEY_CURRENT_USER and HKEY_CLASSES_ROOT redirected to that key by RegOverridePredefKey
 *   rename   FileRenameInformation with a NUL in the name and with a length that does not fit the text
 *   win31    reg import and regedit /s of the format of Windows 3.1, last line without an end
 *   engine   mfengine.c:353, the last Release of a media engine that never had a source
 *   task     tasksched.c:272 and its M29 and M31 cases
 * No case touches a key outside HKEY_CURRENT_USER\Software\q1440*, except win31 (HKEY_CLASSES_ROOT\q1440*).
 * Frame and output: see q1440.h.
 */
#define Q_PART
#include "sweep191_oracle.c"
#include "names1440.h"
#include <taskschd.h>
#pragma comment(lib, "advapi32.lib")

/* ==== 216 b ==== */
static HANDLE nt_key(HKEY parent, const WCHAR *name, int len, int make)
{
    UStr u; OAttr oa; HANDLE h = NULL; ULONG d; PF(NTS, (WINAPI *cr))(HANDLE *, ACCESS_MASK, OAttr *, ULONG, UStr *, ULONG, ULONG *) = GET(g_nt, "NtCreateKey"); PF(NTS, (WINAPI *op))(HANDLE *, ACCESS_MASK, OAttr *) = GET(g_nt, "NtOpenKey");
    u.Buffer = (WCHAR *)name; u.Length = u.MaximumLength = (USHORT)(2 * len); memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.RootDirectory = (HANDLE)parent; oa.ObjectName = &u; oa.Attributes = 0x40;
    return (make ? cr(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &d) : op(&h, KEY_ALL_ACCESS, &oa)) >= 0 ? h : NULL;
}
static void walk(HANDLE k, int del, int depth)      /* writes the names below k, or deletes everything below it */
{
    static const int cap = 600; PF(NTS, (WINAPI *en))(HANDLE, ULONG, int, void *, ULONG, ULONG *) = GET(g_nt, "NtEnumerateKey"); PF(NTS, (WINAPI *de))(HANDLE) = GET(g_nt, "NtDeleteKey"); ULONG i = 0, got; int j;
    if (depth > 6) { T_("..."); return; }
    for (;;) {
        BYTE b[600]; ULONG n; const WCHAR *w = (const WCHAR *)(b + 16); HANDLE h; NTS s = en(k, i, 0 /* KeyBasicInformation */, b, (ULONG)cap, &got); if (s < 0 || i > 40) break; memcpy(&n, b + 12, 4);
        if (!del) { T_("%s", i ? "," : ""); for (j = 0; j < (int)n / 2; j++) if (w[j]) T_("%c", w[j] < 127 && w[j] > 31 ? (char)w[j] : '?'); else T_("<0>"); }
        h = nt_key((HKEY)k, w, (int)n / 2, 0); if (h) { if (!del) { ULONG sub = 0; BYTE t[600]; if (en(h, 0, 0, t, 600, &sub) >= 0) { T_("("); walk(h, 0, depth + 1); T_(")"); } } else { walk(h, 1, depth + 1); if (de(h) < 0) i++; } CloseHandle(h); } else i++;
        if (!del) i++;
    }
}
static HKEY g_base; static int g_op; static LONGLONG g_opret; static DWORD g_operr, g_opexc; static char g_opout[900];
static DWORD WINAPI op_thread(void *p)
{
    PF(DWORD, (WINAPI *shdel))(HKEY, const WCHAR *) = GET(LoadLibraryW(L"shlwapi.dll"), "SHDeleteKeyW"), (WINAPI *shcopy)(HKEY, const WCHAR *, HKEY, DWORD) = GET(GetModuleHandleW(L"shlwapi.dll"), "SHCopyKeyW"); HKEY a = NULL, d = NULL; WCHAR f[MAX_PATH], q[600]; HANDLE h; (void)p;
#define NB L"HKEY_CURRENT_USER\\Software\\q1440n"
    if (g_op == 0) RegOpenKeyExW(g_base, L"P", 0, KEY_ALL_ACCESS, &a);
    if (g_op == 4 || g_op == 5) RegCreateKeyExW(g_base, L"D", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &d, NULL);
    switch (g_op) {
    case 0: CALL(RegDeleteTreeW(a, NULL)); break; case 1: CALL(RegDeleteTreeW(g_base, L"P")); break; case 2: CALL(shdel(g_base, L"P")); break; case 3: CALL(RegDeleteKeyW(g_base, L"P")); break; case 4: CALL(shcopy(g_base, L"P", d, 0)); break; case 5: CALL(RegCopyTreeW(g_base, L"P", d)); break;
    case 6: CALL(run_tool(L"reg.exe query " NB L"\\P /s", g_opout, sizeof g_opout)); break; case 7: CALL(run_tool(L"reg.exe copy " NB L"\\P " NB L"\\D /s /f", g_opout, sizeof g_opout)); break; case 8: CALL(run_tool(L"reg.exe delete " NB L"\\P /f", g_opout, sizeof g_opout)); break;
    case 9: case 10: {
        WCHAR t[2000]; DWORD n = 0, i, e, x; LONGLONG r; path_in(f, L"ex.reg"); DeleteFileW(f); if (g_op == 9) { _snwprintf(q, 600, L"regedit.exe /e \"%ls\" " NB L"\\P", f); CALL(run_tool(q, g_opout, sizeof g_opout)); } else { _snwprintf(q, 600, L"reg.exe export " NB L"\\P \"%ls\" /y", f); CALL(run_tool(q, g_opout, sizeof g_opout)); } r = g_ret; e = g_err; x = g_exc;
        h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); strcpy(g_opout, "no file"); if (h != INVALID_HANDLE_VALUE) { ReadFile(h, t, sizeof t, &n, NULL); CloseHandle(h); n /= 2; sprintf(g_opout, "file: "); for (i = 40; i < n && i < 700; i++) { char c[2] = { t[i] ? (t[i] < 32 ? ' ' : t[i] < 127 ? (char)t[i] : '?') : '|', 0 }; strcat(g_opout, c); } } g_ret = r; g_err = e; g_exc = x; break; }
    case 11: { DWORD i, l; WCHAR n[40]; RegOpenKeyExW(g_base, L"P", 0, KEY_READ, &a); g_opout[0] = 0; for (i = 0; i < 6; i++) { DWORD j; l = 40; CALL(RegEnumKeyExW(a, i, n, &l, NULL, NULL, NULL, NULL)); if (g_ret) break; sprintf(g_opout + strlen(g_opout), "%s%lu characters ", i ? "," : "", (unsigned long)l); for (j = 0; j < l; j++) sprintf(g_opout + strlen(g_opout), n[j] ? "%c" : "<0>", (char)n[j]); } break; }
    }
    if (a) RegCloseKey(a); if (d) RegCloseKey(d); g_opret = g_ret; g_operr = g_err; g_opexc = g_exc; return 0;
}
static void grp_nul(int arg)
{
    static const char *const on[] = { "RegDeleteTreeW.handle_and_NULL", "RegDeleteTreeW.name", "SHDeleteKeyW", "RegDeleteKeyW", "SHCopyKeyW", "RegCopyTreeW", "reg_query_s", "reg_copy_s", "reg_delete_f", "regedit_e", "reg_export", "RegEnumKeyExW" }, *const kn[] = { "ordinary_names", "NUL_first", "NUL_in_the_middle", "NUL_in_the_middle.with_a_subkey", "NUL_in_the_middle.beside_the_short_name", "NUL_first.between_others", "NUL_last.beside_the_short_name" }; int k; (void)arg;
    for (k = 0; k < 7; k++) for (g_op = 0; g_op < 12; g_op++) {
        HANDLE p, c, t; DWORD w; HKEY hk; DWORD v = 7;
        if (!CASE("%s.%s", on[g_op], kn[k])) continue;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440n", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &g_base, NULL)) { SKIPROW("no_key"); continue; } walk((HANDLE)g_base, 1, 0);
        p = nt_key(g_base, L"P", 1, 1); hk = (HKEY)p; RegSetValueExW(hk, L"v", 0, REG_DWORD, (BYTE *)&v, 4);
#define MK(n, l) do { c = nt_key(hk, n, l, 1); if (c) { RegSetValueExW((HKEY)c, L"v", 0, REG_DWORD, (BYTE *)&v, 4); CloseHandle(c); } } while (0)
        if (k == 0) { MK(L"a", 1); MK(L"z", 1); MK(L"z\\c", 3); } if (k == 1 || k == 5) MK(L"\0x", 2); if (k == 5) { MK(L"\1", 1); MK(L"0", 1); MK(L"z", 1); } if (k >= 2 && k <= 4) MK(L"a\0b", 3); if (k == 3) MK(L"a\0b\\c", 5); if (k == 4 || k == 6) MK(L"a", 1); if (k == 6) MK(L"a\0", 2);
        CloseHandle(p); g_opout[0] = 0; g_tl = 0; g_t[0] = 0; T_("before: "); walk((HANDLE)g_base, 0, 0);
        t = CreateThread(NULL, 0, op_thread, NULL, 0, NULL); w = WaitForSingleObject(t, 9000); T_("; after: "); walk((HANDLE)g_base, 0, 0); if (g_opout[0]) T_("; output: %.500s", g_opout);
        if (w) { g_ret = 0; g_err = SEED; g_exc = 0; ROW("DID NOT END in 9 s; %s", g_t); NEXT_PROCESS(); }
        g_ret = g_opret; g_err = g_operr; g_exc = g_opexc; ROW("%s", g_t); walk((HANDLE)g_base, 1, 0); RegCloseKey(g_base); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440n");
    }
}

/* ==== 216 d, on a key of our own ==== */
static void grp_names(int arg) { names1440(arg); }

/* ==== 216 c ==== */
typedef struct { union { LONG Status; void *P; } u; ULONG_PTR Information; } IOSB;
typedef struct { BOOLEAN Replace; HANDLE Root; ULONG Length; WCHAR Name[1]; } Ren;
static void grp_rename(int arg)
{
    static const struct { const char *n; const WCHAR *t; int text, len, extra; } c[] = { { "as_long_as_the_text", L"newname", 7, 14, 0 }, { "NUL_in_the_middle", L"new\0name", 8, 16, 0 }, { "NUL_first", L"\0name", 5, 10, 0 }, { "NUL_last", L"newname", 8, 16, 0 }, { "length_shorter", L"newname", 7, 6, 0 }, { "length_longer.NUL_and_text_behind", L"new\0abcd", 8, 14, 0 }, { "length_longer.no_NUL_behind", L"newnameabcd", 11, 22, 0 }, { "length_odd", L"newname", 7, 7, 0 }, { "length_0", L"newname", 7, 0, 0 }, { "length_0.no_text", L"", 0, 0, 0 }, { "length_more_than_the_buffer", L"newname", 7, 14, -4 }, { "length_FFFFFFFE", L"newname", 7, -2, 0 }, { "length_in_characters", L"newname", 7, 7 & ~1, 0 }, { "buffer_longer", L"newname", 7, 14, 20 } };
    static const char *const fn[] = { "NtSetInformationFile.FileRenameInformation", "SetFileInformationByHandle.FileRenameInfo", "NtSetInformationFile.FileLinkInformation", "NtSetInformationFile.FileRenameInformationEx", "SetFileInformationByHandle.FileRenameInfoEx" }, *const pn[] = { "name_alone", "full_path" };
    PF(NTS, (WINAPI *si))(HANDLE, IOSB *, void *, ULONG, int) = GET(g_nt, "NtSetInformationFile"), (WINAPI *qi)(HANDLE, IOSB *, void *, ULONG, int) = GET(g_nt, "NtQueryInformationFile"); int f, i, p; (void)arg;
    for (f = 0; f < 5; f++) for (p = 0; p < 2; p++) for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        static BYTE b[2000]; WCHAR d[MAX_PATH], s[MAX_PATH], pre[MAX_PATH]; Ren *r = (Ren *)b; HANDLE h; IOSB io; int pl = 0; ULONG size; LONGLONG ret; DWORD e, x; WIN32_FIND_DATAW fd; HANDLE fh; BYTE q[1200]; ULONG ql; int j;
        if (!CASE("%s.%s.%s", fn[f], pn[p], c[i].n)) continue;
        path_in(d, L"rn"); rmtree(d); CreateDirectoryW(d, NULL); _snwprintf(s, MAX_PATH, L"%ls\\old", d); spit(s, "x", 1); h = CreateFileW(s, DELETE | GENERIC_READ | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL);
        memset(b, 0xCC, sizeof b); memset(b, 0, 16); r->Root = NULL; if (f == 3 || f == 4) *(DWORD *)b = 0; if (p) pl = _snwprintf(pre, MAX_PATH, f == 1 || f == 4 ? L"%ls\\" : L"\\??\\%ls\\", d);
        memcpy(r->Name, pre, (size_t)pl * 2); memcpy(r->Name + pl, c[i].t, (size_t)c[i].text * 2); r->Length = c[i].len == -2 ? 0xFFFFFFFE : c[i].len ? (ULONG)(c[i].len + 2 * pl) : 0; size = (ULONG)((BYTE *)(r->Name + pl + c[i].text) - b) + (ULONG)c[i].extra; if (size < sizeof(Ren)) size = sizeof(Ren);
        if (f == 1) CALL(SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)3, b, size)); else if (f == 4) CALL(SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)22, b, size)); else CALL(si(h, &io, b, size, f == 0 ? 10 : f == 2 ? 11 : 65));
        ret = g_ret; e = g_err; x = g_exc; g_tl = 0; g_t[0] = 0; T_("name by the handle: "); if (qi(h, &io, q, sizeof q, 9 /* FileNameInformation */) >= 0) { const WCHAR *w = (const WCHAR *)(q + 4); int st; memcpy(&ql, q, 4); ql /= 2; for (st = (int)ql; st > 0 && w[st - 1] != L'\\'; st--) { } for (j = st; j < (int)ql && j < st + 40; j++) if (w[j]) T_("%c", w[j] < 127 && w[j] > 31 ? (char)w[j] : '?'); else T_("<0>"); }
        CloseHandle(h); T_("; in the directory:"); _snwprintf(s, MAX_PATH, L"%ls\\*", d); fh = FindFirstFileW(s, &fd); if (fh != INVALID_HANDLE_VALUE) { do if (fd.cFileName[0] != L'.') { T_(" "); for (j = 0; fd.cFileName[j] && j < 40; j++) T_("%c", fd.cFileName[j] < 127 && fd.cFileName[j] > 31 ? (char)fd.cFileName[j] : '?'); } while (FindNextFileW(fh, &fd)); FindClose(fh); }
        path_in(s, L"..\\newname"); g_ret = ret; g_err = e; g_exc = x; if (f == 1 || f == 4) ROW("%s", g_t); else ROWST("%s", g_t);
    }
}

/* ==== 216 f ==== */
static void grp_win31(int arg)
{
    static const struct { const char *n, *t; int len; } c[] = { { "last_line_a_key.NUL", "HKEY_CLASSES_ROOT\\q1440w2\0", -1 }, { "last_line_a_key", "HKEY_CLASSES_ROOT\\q1440w2", 0 }, { "last_line_a_key.end_of_line", "HKEY_CLASSES_ROOT\\q1440w2\r\n", 0 }, { "last_line_a_key.space", "HKEY_CLASSES_ROOT\\q1440w2 ", 0 }, { "last_line_a_key.space_equals", "HKEY_CLASSES_ROOT\\q1440w2 =", 0 }, { "last_line_a_key.space_equals.NUL", "HKEY_CLASSES_ROOT\\q1440w2 =\0", -1 }, { "last_line_a_key.equals_text", "HKEY_CLASSES_ROOT\\q1440w2 = two", 0 }, { "last_line_a_key.NUL_and_more", "HKEY_CLASSES_ROOT\\q1440w2\0abc\r\nHKEY_CLASSES_ROOT\\q1440w3 = three\r\n", -44 }, { "last_line_the_root", "HKEY_CLASSES_ROOT", 0 }, { "last_line_the_root.NUL", "HKEY_CLASSES_ROOT\0", -1 }, { "last_line_root_and_backslash.NUL", "HKEY_CLASSES_ROOT\\\0", -1 } };
    static const WCHAR *const look[] = { L"q1440w1", L"q1440w2", L"q1440w3" }; int t, h, i, j; (void)arg;
    for (t = 0; t < 2; t++) for (h = 0; h < 2; h++) for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        static const char *const hd[] = { "REGEDIT\r\n", "REGEDIT4\r\n\r\n" }; char b[400], out[300] = ""; int n; WCHAR f[MAX_PATH], q[600]; LONGLONG r; DWORD x; if (h && i > 1) continue; if (!CASE("%s.%s.%s", t ? "regedit_s" : "reg_import", h ? "REGEDIT4" : "REGEDIT", c[i].n)) continue;
        for (j = 0; j < 3; j++) RegDeleteKeyW(HKEY_CLASSES_ROOT, look[j]); n = sprintf(b, "%sHKEY_CLASSES_ROOT\\q1440w1 = one\r\n", hd[h]); { int l = (int)strlen(c[i].t); if (c[i].len == -1) l++; if (c[i].len < -1) l += 1 + (int)strlen(c[i].t + l + 1); memcpy(b + n, c[i].t, (size_t)l); n += l; }
        path_in(f, L"w31.reg"); spit(f, b, (DWORD)n); _snwprintf(q, 600, t ? L"regedit.exe /s \"%ls\"" : L"reg.exe import \"%ls\"", f); CALL(run_tool(q, out, sizeof out)); r = g_ret; x = g_exc; g_tl = 0; g_t[0] = 0;
        if (out[0]) T_("output=%.110s; ", out); for (j = 0; j < 3; j++) { char v[40] = ""; LONG l = sizeof v, e; HKEY k; e = RegOpenKeyExW(HKEY_CLASSES_ROOT, look[j], 0, KEY_READ, &k); if (e) { T_("%ls: %ld; ", look[j], e); continue; } e = RegQueryValueA(k, NULL, v, &l); T_("%ls: there, value %ld \"%s\"; ", look[j], e, v); RegCloseKey(k); }
        for (j = 0; j < 3; j++) RegDeleteKeyW(HKEY_CLASSES_ROOT, look[j]); g_ret = r; g_exc = x; ROWST("%s", g_t);
    }
}

/* ==== mfengine.c:353 ==== */
static HRESULT WINAPI en_qi(void *i, const GUID *r, void **o) { static const GUID b = { 0xfee7c112, 0xe776, 0x42b5, { 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5 } }; *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &b)) return E_NOINTERFACE; *o = i; return S_OK; }
static ULONG WINAPI en_ref(void *i) { (void)i; return 2; }
static volatile LONG g_events; static HRESULT WINAPI en_ev(void *i, DWORD ev, DWORD_PTR a, DWORD b) { (void)i; (void)ev; (void)a; (void)b; InterlockedIncrement(&g_events); return S_OK; }
static void *const en_vt[] = { (void *)en_qi, (void *)en_ref, (void *)en_ref, (void *)en_ev }; static struct { void *const *v; } g_encb = { en_vt };
#define SLOT(p, n) ((*(void ***)(p))[n])
static void grp_engine(int arg)
{
    static const GUID cl = { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } }, ii = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } }, kc = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9 } }, kf = { 0x5066893c, 0x8cf9, 0x42bc, { 0x8b, 0x8a, 0x47, 0x22, 0x12, 0xe5, 0x27, 0x26 } };
    static const char *const fl[] = { "flags_0.output_format", "AUDIOONLY" }, *const wh[] = { "Release", "Play.Release", "Play.wait_300_ms.Release", "Shutdown.Release", "Play.Shutdown.Release" }; HMODULE m = LoadLibraryW(L"mfplat.dll"); PF(HRESULT, (WINAPI *start))(ULONG, DWORD) = m ? GET(m, "MFStartup") : NULL, (WINAPI *mka)(void **, UINT32) = m ? GET(m, "MFCreateAttributes") : NULL; int f, w; (void)arg;
    for (f = 0; f < 2; f++) for (w = 0; w < 5; w++) {
        void *fa = NULL, *a = NULL, *e = NULL; HRESULT hr; long pl = -1, sh = -1; if (!CASE("%s.%s", fl[f], wh[w])) continue; if (!start || !mka) { SKIPROW("no_mfplat"); continue; }
        CoInitializeEx(NULL, COINIT_MULTITHREADED); hr = start(0x20070, 0); if (SUCCEEDED(hr)) hr = CoCreateInstance(&cl, NULL, CLSCTX_INPROC_SERVER, &ii, &fa); if (SUCCEEDED(hr)) hr = mka(&a, 2);
        if (SUCCEEDED(hr)) hr = ((HRESULT (WINAPI *)(void *, const GUID *, void *))SLOT(a, 27))(a, &kc, &g_encb); if (SUCCEEDED(hr) && !f) hr = ((HRESULT (WINAPI *)(void *, const GUID *, UINT32))SLOT(a, 21))(a, &kf, 87 /* B8G8R8A8_UNORM */); if (SUCCEEDED(hr)) hr = ((HRESULT (WINAPI *)(void *, DWORD, void *, void **))SLOT(fa, 3))(fa, f ? 1 : 0, a, &e);
        if (FAILED(hr)) { g_ret = hr; g_exc = 0; ROWST("NOT_REACHED"); NEXT_PROCESS(); }
        if (w == 1 || w == 2 || w == 4) pl = ((HRESULT (WINAPI *)(void *))SLOT(e, 32))(e); if (w == 2) Sleep(300); if (w > 2) sh = ((HRESULT (WINAPI *)(void *))SLOT(e, 42))(e);
        CALL(((ULONG (WINAPI *)(void *))SLOT(e, 2))(e)); g_err = SEED; { LONG n = g_events; Sleep(300); ROW("Play=%08lX Shutdown=%08lX further events in 300 ms=%s", (unsigned long)pl, (unsigned long)sh, g_events != n ? "yes" : "no"); } NEXT_PROCESS();
    }
}

/* ==== tasksched.c ==== */
static void grp_task(int arg)
{
    static const GUID cs = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } }, is = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };
#define BYM(b, d, m) L"<CalendarTrigger><StartBoundary>" b L"T08:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>" d L"</Day></DaysOfMonth>" m L"</ScheduleByMonth></CalendarTrigger>"
#define FEB L"<Months><February/></Months>"
    static const struct { const char *n; const WCHAR *x; WORD y0, m0, y1, m1; } c[] = { { "272_no_trigger", L"", 2027, 1, 2033, 1 }, { "M29", BYM(L"2027-01-01", L"29", FEB), 2027, 1, 2033, 1 }, { "M31", BYM(L"2027-01-01", L"31", L""), 2027, 1, 2027, 6 }, { "MLast", BYM(L"2027-01-01", L"Last", L""), 2027, 1, 2027, 6 }, { "M29.from_2096-03-01", BYM(L"2096-03-01", L"29", FEB), 2096, 1, 2110, 1 }, { "M29.from_2097-02-28", BYM(L"2097-02-28", L"29", FEB), 2097, 1, 2110, 1 }, { "M29.from_2025-02-28", BYM(L"2025-02-28", L"29", FEB), 2025, 1, 2033, 1 }, { "M30_of_February", BYM(L"2027-01-01", L"30", FEB), 2027, 1, 2033, 1 }, { "logon", L"<LogonTrigger/>", 2027, 1, 2033, 1 } };
    ITaskService *sv = NULL; ITaskFolder *fo = NULL; VARIANT v; BSTR s; HRESULT h; int i, k; (void)arg; CoInitializeEx(NULL, COINIT_MULTITHREADED); VariantInit(&v);
    h = CoCreateInstance(&cs, NULL, CLSCTX_INPROC_SERVER, &is, (void **)&sv); if (!h) h = ITaskService_Connect(sv, v, v, v, v); s = SysAllocString(L"\\"); if (!h) h = ITaskService_GetFolder(sv, s, &fo); INFO("setup", "%08lX", (unsigned long)h); if (h) return;
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        static WCHAR x[3000]; WCHAR nm[40]; BSTR bn, bx; IRegisteredTask *t = NULL; DWORD n = 0, j; SYSTEMTIME a, b, *ti = NULL; DATE d = -1; LONG nx; _snwprintf(nm, 40, L"q1440t%d", i); bn = SysAllocString(nm);
        _snwprintf(x, 3000, L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers>%ls</Triggers><Actions><Exec><Command>cmd.exe</Command><Arguments>/c exit</Arguments></Exec></Actions></Task>", c[i].x); bx = SysAllocString(x);
        h = ITaskFolder_RegisterTask(fo, bn, bx, TASK_CREATE_OR_UPDATE, v, v, TASK_LOGON_INTERACTIVE_TOKEN, v, &t); k = CASE("%s", c[i].n); if (k) { if (h) { g_ret = h; g_exc = 0; ROWST("RegisterTask"); } else {
            memset(&a, 0, sizeof a); a.wYear = c[i].y0; a.wMonth = c[i].m0; a.wDay = 1; b = a; b.wYear = c[i].y1; b.wMonth = c[i].m1; if (b.wMonth == 6) { b.wDay = 30; b.wHour = 23; } CALL(IRegisteredTask_get_NextRunTime(t, &d)); nx = (LONG)g_ret; CALL(IRegisteredTask_GetRunTimes(t, &a, &b, &n, &ti)); g_tl = 0; g_t[0] = 0; T_("NextRunTime=%08lX %s; count=%lu", (unsigned long)nx, d == 0 ? "0.0" : d < 0 ? "untouched" : "a date", (unsigned long)n); for (j = 0; ti && j < n && j < 8; j++) T_(" %d-%02d-%02dT%02d", ti[j].wYear, ti[j].wMonth, ti[j].wDay, ti[j].wHour); ROWST("%s", g_t); } }
        if (t) { IRegisteredTask_Release(t); ITaskFolder_DeleteTask(fo, bn, 0); } SysFreeString(bn); SysFreeString(bx);
    }
}

static const Group groups194[] = {
#ifndef PART
     { "rename", grp_rename, 0, 0, 10000 }, { "win31", grp_win31, 0, 0, 20000 }, { "names", grp_names, 0, 0, 10000 }, { "names_HKCU_redirected", grp_names, 1, 0, 10000 }, { "names_HKCR_redirected", grp_names, 2, 0, 10000 }, { "task", grp_task, 0, 0, 15000 }, { "engine", grp_engine, 0, 0, 20000 },
#else
    { "nul", grp_nul, 0, 0, 84000 },
#endif
};
int main(int argc, char **argv) { (void)guarded; (void)grp_cell; (void)grp_begin; (void)grp_patch; (void)grp_front; (void)grp_import; (void)grp_root; return frame_main(argc, argv, groups194, sizeof groups194 / sizeof *groups194, "q1440keys"); }

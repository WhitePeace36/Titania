/*
 * sweep477_oracle.c - suite "q1440rest30": what was left over.
 *   zero   ReadFile of 0 bytes on a named pipe with data in it (question from run 29)     alpc  NtAlpcSetInformation: a completion port without MODIFY_STATE, none at all, class 8 on communication ports     bcp  bcp_init with a number that is no handle, DB_IN
 *   write  three more functions that write over a file (question 40 d)     noseh  x86: a handler in an image marked NO_SEH (question 52)     leave  threads that end in RTWQ and configuration manager callbacks (36 f)     pool  CloseThreadpool with work queued (36 g)
 */
#define Q449_PART
#include "sweep449_oracle.c"
#include "run30/one30.h"
#include <objbase.h>
#ifdef _MSC_VER
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#endif
static HANDLE rh, wh; static DWORD rn, re_, wn, we_; static int rr, wr_; static const char *wd; static DWORD wl;
static DWORD WINAPI zero(void *x) { char b[4]; (void)x; rn = 77; SetLastError(SEED); rr = ReadFile(rh, b, 0, &rn, NULL); re_ = GetLastError(); return 0; }
static DWORD WINAPI wrote(void *x) { (void)x; wn = 77; SetLastError(SEED); wr_ = WriteFile(wh, wd, wl, &wn, NULL); we_ = GetLastError(); return 0; }
static void err_(DWORD e) { if (e == SEED) SAY("/kept"); else SAY("/%lu", e); }
static int within(LPTHREAD_START_ROUTINE f) { HANDLE t = CreateThread(NULL, 0, f, NULL, 0, NULL); if (WaitForSingleObject(t, 700)) return 0; CloseHandle(t); return 1; }
static void grp_zero(int arg)
{
    static const char *const m[] = { "byte", "message", "message_read_as_bytes" }, *const n[] = { "data.writer_open", "data.writer_closed", "empty.writer_open", "empty.writer_closed", "a_message_of_0_bytes.writer_open", "two_messages.writer_open", "one_byte_read_before.writer_open" }; int i, k, t; (void)arg;
    for (k = 0; k < 3; k++) for (i = 0; i < 7; i++) if (CASE("%s.%s", m[k], n[i])) { char nm[60], b[8]; DWORD g, a; BEGIN(); snprintf(nm, 60, "\\\\.\\pipe\\q30z_%lu_%d", GetCurrentProcessId(), g_cur); rh = CreateNamedPipeA(nm, PIPE_ACCESS_INBOUND, k ? PIPE_TYPE_MESSAGE | (k == 1 ? PIPE_READMODE_MESSAGE : 0) : 0, 1, 4096, 4096, 0, NULL); wh = CreateFileA(nm, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (i != 2 && i != 3) { wd = "xyz"; wl = i == 4 ? 0 : 3; if (!within(wrote)) { SAY("WriteFile waits"); put_row(); NEXT_PROCESS(); } SAY("write=%d", wr_); err_(we_); if (i == 5) { within(wrote); SAY(" write=%d", wr_); } SAY(" | "); } if (i == 6) { a = ReadFile(rh, b, 1, &g, NULL); SAY("read_1=%lu,%lu | ", a, g); } if (i == 1 || i == 3) CloseHandle(wh);
        for (t = 0; t < 3; t++) { if (!within(zero)) { SAY("%swaits", t ? " " : ""); put_row(); NEXT_PROCESS(); } SAY("%s%d", t ? " " : "", rr); err_(re_); SAY(" bytes=%lu", rn); } a = 0; if (PeekNamedPipe(rh, NULL, 0, NULL, &a, NULL)) SAY(" | left=%lu", a); else SAY(" | peek/%lu", GetLastError()); put_row(); CloseHandle(rh); }
}
static void grp_alpc(int arg)
{
    static const char *const pn_[] = { "connection_port", "server_side", "client_side" }, *const w[] = { "read_only_port", "NULL_port", "NULL_port_after_a_good_one", "a_good_port", "bad_handle", "class8", "class10", "class11" }; static const int sz[] = { 0, 4, 8, 12, 16, 24, 32, 64 }; int p, i, j; (void)arg;
    for (p = 0; p < 3; p++) for (i = 0; i < 8; i++) if (CASE("%s.%s", pn_[p], w[i])) { HANDLE io, ro = NULL, x, t; MSGB m; APA a; int n = 2 * sizeof(void *); BEGIN(); listen_(300 + g_cur); x = lport; if (p) { t = CreateThread(NULL, 0, client, NULL, 0, NULL); get(lport, &m, 1500); attr(&a); AACC(&sport, lport, 0, NULL, &a, (void *)0x77, &m, NULL, TRUE); WaitForSingleObject(t, 3500); CloseHandle(t); SAY("client=%lX ", (unsigned long)c_st); x = p == 1 ? sport : cport; }
        io = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); DuplicateHandle(GetCurrentProcess(), io, GetCurrentProcess(), &ro, 1, FALSE, 0);
        if (i == 0) SAY("class1=%lX class2=%lX", (unsigned long)assoc(x, 1, n, ro), (unsigned long)assoc(x, 2, n, ro)); if (i == 1) SAY("class2=%lX", (unsigned long)assoc(x, 2, n, NULL)); if (i == 2) { SAY("class2=%lX", (unsigned long)assoc(x, 2, n, io)); SAY(" NULL=%lX", (unsigned long)assoc(x, 2, n, NULL)); SAY(" again=%lX", (unsigned long)assoc(x, 2, n, io)); } if (i == 3) SAY("class2=%lX", (unsigned long)assoc(x, 2, n, io)); if (i == 4) SAY("class2=%lX", (unsigned long)assoc(x, 2, n, (HANDLE)0x1234));
        if (i > 4) for (j = 0; j < 8; j++) { ULONG_PTR b[8]; memset(b, 0, sizeof b); SAY(" %d:%lX", sz[j], (unsigned long)ASET(x, i == 5 ? 8 : i == 6 ? 10 : 11, b, sz[j])); } put_row(); if (p) { CloseHandle(sport); CloseHandle(cport); } CloseHandle(lport); CloseHandle(io); CloseHandle(ro); }
}
static void grp_bcp(int arg)
{
    static const char *const hn[] = { "14400001h", "NULL", "minus_1", "an_environment", "a_connection_not_connected" }, *const dn[] = { "DB_IN", "DB_OUT" }; HMODULE m = LoadLibraryW(L"odbcbcp.dll"), o = LoadLibraryW(L"odbc32.dll"); int i, d, w; (void)arg; if (!m || !o) { INFO("setup", "odbcbcp.dll=%d odbc32.dll=%d", m != NULL, o != NULL); return; }
    { typedef SHORT (WINAPI *AH)(SHORT, void *, void **); typedef SHORT (WINAPI *SE)(void *, int, void *, int); typedef SHORT (WINAPI *IW)(void *, const WCHAR *, const WCHAR *, const WCHAR *, int); typedef SHORT (WINAPI *IA)(void *, const char *, const char *, const char *, int); typedef SHORT (WINAPI *CO)(void *, int); AH ah = (AH)GET(o, "SQLAllocHandle"); SE se = (SE)GET(o, "SQLSetEnvAttr"); IW iw = (IW)GET(m, "bcp_initW"); IA ia = (IA)GET(m, "bcp_initA"); CO co = (CO)GET(m, "bcp_columns"); if (!ah || !iw || !ia || !co) { INFO("setup", "functions missing"); return; }
      for (i = 0; i < 5; i++) for (d = 1; d < 3; d++) for (w = 0; w < 2; w++) if (CASE("%s.%s.%s", hn[i], dn[d - 1], w ? "file_named" : "no_file_named")) { void *env = NULL, *c = NULL, *x; WCHAR f[MAX_PATH]; char fa[MAX_PATH]; int r; BEGIN(); ah(1, NULL, &env); se(env, 200, (void *)3, 0); ah(2, env, &c); x = i == 0 ? (void *)0x14400001 : i == 1 ? NULL : i == 2 ? (void *)-1 : i == 3 ? env : c; path_in(f, L"bcp.txt"); snprintf(fa, MAX_PATH, "%ls", f); drop(f, "1\r\n", 3); r = iw(x, L"dbo.T", w ? f : NULL, NULL, d); SAY("W=%d", r); r = co(x, 2000); SAY(" columns=%d", r); r = ia(x, "dbo.T", w ? fa : NULL, NULL, d); SAY(" A=%d", r); { WIN32_FILE_ATTRIBUTE_DATA a; if (GetFileAttributesExW(f, 0, &a)) SAY(" file=%lu", a.nFileSizeLow); else SAY(" file=none"); } put_row(); } }
}
#define VT(p, i) ((*(void ***)(p))[i])
typedef HRESULT (WINAPI *HS)(const WCHAR *, UINT32, void **); static HS mkhs; static HRESULT await_(void *op) { static const GUID ai = { 0x36, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }; void *a = NULL; int st = 0, i; HRESULT h = ((HRESULT (WINAPI *)(void *, const GUID *, void **))VT(op, 0))(op, &ai, &a); if (h) return h; for (i = 0; i < 300; i++) { ((HRESULT (WINAPI *)(void *, int *))VT(a, 7))(a, &st); if (st) break; Sleep(10); } if (st == 1) return 0; h = 1; ((HRESULT (WINAPI *)(void *, HRESULT *))VT(a, 8))(a, &h); SAY("status=%d ", st); return h; }
static int writer(int k, const WCHAR *f)
{
    HRESULT h; char a[MAX_PATH]; snprintf(a, MAX_PATH, "%ls", f);
    if (k == 0) {   /* Windows.Data.Xml.Dom.XmlDocument.SaveToFileAsync */
        static const GUID sf = { 0x5984c710, 0xdaf2, 0x43c8, { 0x8b, 0xb4, 0xa4, 0xd3, 0xea, 0xcf, 0xd0, 0x3f } }, io = { 0x6cd0e74e, 0xee65, 0x4489, { 0x9e, 0xbf, 0xca, 0x43, 0xe8, 0x7b, 0xa6, 0x37 } }; HMODULE m = LoadLibraryW(L"combase.dll"); HRESULT (WINAPI *gf)(void *, const GUID *, void **) = (void *)GET(m, "RoGetActivationFactory"), (WINAPI *ac)(void *, void **) = (void *)GET(m, "RoActivateInstance"), (WINAPI *ri)(int) = (void *)GET(m, "RoInitialize"); void *s, *fac = NULL, *doc = NULL, *x = NULL, *op = NULL, *file = NULL; mkhs = (HS)GET(m, "WindowsCreateString"); if (!gf || !ac || !mkhs) return 0; ri(1);
        mkhs(L"Windows.Data.Xml.Dom.XmlDocument", 32, &s); h = ac(s, &doc); if (h) { SAY("activate=%lX", (unsigned long)h); return 1; } h = ((HRESULT (WINAPI *)(void *, const GUID *, void **))VT(doc, 0))(doc, &io, &x); mkhs(L"<a><b/></a>", 11, &s); if (!h) h = ((HRESULT (WINAPI *)(void *, void *))VT(x, 6))(x, s); if (h) { SAY("LoadXml=%lX", (unsigned long)h); return 1; }
        mkhs(L"Windows.Storage.StorageFile", 27, &s); h = gf(s, &sf, &fac); if (h) { SAY("factory=%lX", (unsigned long)h); return 1; } mkhs(f, (UINT32)wcslen(f), &s); h = ((HRESULT (WINAPI *)(void *, void *, void **))VT(fac, 6))(fac, s, &op); if (!h) h = await_(op); if (!h) h = ((HRESULT (WINAPI *)(void *, void **))VT(op, 8))(op, &file); if (h) { SAY("GetFileFromPathAsync=%lX", (unsigned long)h); return 1; } op = NULL; h = ((HRESULT (WINAPI *)(void *, void *, void **))VT(x, 8))(x, file, &op); SAY("SaveToFileAsync=%lX ", (unsigned long)h); if (!h) SAY("ends=%lX", (unsigned long)await_(op)); return 1; }
    if (k == 1) { static BYTE hd[] = { 0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0, 0xAA, 0, 0x62, 0xCE, 0x6C, 134, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 2, 0xA1, 0xDC, 0xAB, 0x8C, 0x47, 0xA9, 0xCF, 0x11, 0x8E, 0xE4, 0, 0xC0, 0x0C, 0x20, 0x53, 0x65, 104, 0, 0, 0, 0, 0, 0, 0, [130] = 0x80, 0x0C, 0, 0, [134] = 0, 0, 0, 0 }; HMODULE m = LoadLibraryW(L"wmasf.dll"); HRESULT (WINAPI *w)(const WCHAR *, const BYTE *, DWORD) = m ? (void *)GET(m, "ASFWriteHeaderToFile") : NULL; if (!w) return 0; SetLastError(SEED); h = w(f, hd, 134); SAY("%lX", (unsigned long)h); err_(GetLastError()); return 1; }
    { static const char afm[] = "StartFontMetrics 2.0\r\nFontName Q1440\r\nFullName Q1440\r\nFamilyName Q1440\r\nWeight Medium\r\nItalicAngle 0\r\nIsFixedPitch false\r\nFontBBox 0 -200 1000 800\r\nUnderlinePosition -100\r\nUnderlineThickness 50\r\nVersion 1.0\r\nEncodingScheme AdobeStandardEncoding\r\nCapHeight 700\r\nXHeight 500\r\nAscender 700\r\nDescender -200\r\nStartCharMetrics 2\r\nC 32 ; WX 250 ; N space ; B 0 0 0 0 ;\r\nC 65 ; WX 600 ; N A ; B 0 0 600 700 ;\r\nEndCharMetrics\r\nEndFontMetrics\r\n"; WCHAR s[MAX_PATH]; char sa[MAX_PATH]; HMODULE m = LoadLibraryW(L"atmlib.dll"); int (WINAPI *w)(const char *, const char *, const char *, int) = m ? (void *)GET(m, "ATMMakePFMA") : NULL; if (!w) return 0; path_in(s, L"q.afm"); drop(s, afm, sizeof afm - 1); snprintf(sa, MAX_PATH, "%ls", s); SetLastError(SEED); h = w(sa, a, NULL, 0); SAY("%ld", (long)h); err_(GetLastError()); return 1; }
}
static void grp_write(int arg)
{
    static const char *const kn[] = { "XmlDocument.SaveToFileAsync", "ASFWriteHeaderToFile", "ATMMakePFM" }, *const n[] = { "normal", "hidden", "system", "hidden_system", "read_only", "not_there", "open_share_0", "open_share_all" }; static const DWORD at[] = { 0x20, 0x22, 0x24, 0x26, 0x21 }; static const WCHAR *const ex[] = { L"xml", L"asf", L"pfm" }; int k, i; (void)arg;
    for (k = 0; k < 3; k++) for (i = 0; i < 8; i++) if (CASE("%s.%s", kn[k], n[i])) { WCHAR f[MAX_PATH], nm[30]; static char old[5000], b[5000]; HANDLE h, keep = NULL; WIN32_FILE_ATTRIBUTE_DATA a; FILETIME c; SYSTEMTIME s; BEGIN(); memset(old, 'O', 5000); _snwprintf(nm, 30, L"w%d_%d.%ls", k, i, ex[k]); path_in(f, nm); if (i != 5) { drop(f, old, 5000); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); memset(&s, 0, sizeof s); s.wYear = 2001; s.wMonth = s.wDay = 5; SystemTimeToFileTime(&s, &c); SetFileTime(h, &c, NULL, NULL); CloseHandle(h); if (i < 5) SetFileAttributesW(f, at[i]); if (i > 5) keep = CreateFileW(f, GENERIC_READ, i == 6 ? 0 : 7, NULL, OPEN_EXISTING, 0, NULL); }
        if (!writer(k, f)) { SAY("the function is not there"); put_row(); if (keep) CloseHandle(keep); continue; } if (keep) CloseHandle(keep);
        if (!GetFileAttributesExW(f, 0, &a)) SAY(" | file: none/%lu", GetLastError()); else { DWORD g = 0, q = 0; FileTimeToSystemTime(&a.ftCreationTime, &s); h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); ReadFile(h, b, 5000, &g, NULL); CloseHandle(h); while (q < g && b[g - 1 - q] == 'O') q++; SAY(" | attributes=%lX created=%s %s", a.dwFileAttributes, s.wYear == 2001 ? "2001" : "now", q == 5000 ? "content is the old one" : q > 8 ? "new content, the end of the old one behind it" : g ? "new content" : "empty"); } put_row(); SetFileAttributesW(f, 0x80); DeleteFileW(f); }
}
static void grp_noseh(int arg)
{
    static const char *const e[] = { "RaiseException", "access_violation", "int3" }; int x, i, s, f; (void)arg; if (sizeof(void *) == 8) { INFO("x64", "nothing to ask"); return; }
    for (x = 0; x < 2; x++) for (i = 0; i < 3; i++) for (s = 0; s < 2; s++) for (f = 0; f < 2; f++) if (CASE("%s.%s.%s.%s", x ? "program_without_NXCOMPAT" : "program_with_NXCOMPAT", e[i], s ? "second_record" : "first_record", f ? "NO_SEH" : "the_same_without_NO_SEH")) { WCHAR p[MAX_PATH], q[MAX_PATH]; char a[40]; BEGIN(); beside30(p, x ? L"n30n.exe" : L"n30.exe"); _snwprintf(q, MAX_PATH, L"%ls\\n%d.exe", g_dir, x); if (GetFileAttributesW(q) == INVALID_FILE_ATTRIBUTES) CopyFileW(p, q, FALSE); snprintf(a, 40, "seh %d %d %d", i, s, f); one(q, a, g_cur, 5000, 900); put_row(); }
}
static void grp_leave(int arg)
{
    static const char *const q[] = { "RTWQ_standard", "RTWQ_multithreaded", "RTWQ_serial", "RTWQ_periodic", "CM_Register_Notification" }, *const h[] = { "returns", "ExitThread", "TerminateThread" }; int i, j; (void)arg;
    for (i = 0; i < 5; i++) for (j = 0; j < 3; j++) if (CASE("%s.%s", q[i], h[j])) { WCHAR p[MAX_PATH]; char a[40]; BEGIN(); beside30(p, L"n30.exe"); if (i < 4) snprintf(a, 40, "rtwq %d %d", i, j); else snprintf(a, 40, "cm %d", j); one(p, a, g_cur, 8000, 900); put_row(); }
}
static void grp_pool(int arg) { int i; (void)arg; for (i = 0; i < 2; i++) if (CASE("%s", i ? "busy" : "idle")) { WCHAR p[MAX_PATH]; char a[40]; BEGIN(); beside30(p, L"n30.exe"); snprintf(a, 40, "pool %d", i); one(p, a, g_cur, 6000, 900); put_row(); } }
static const Group groups[] = { { "zero", grp_zero, 0, 0, 12000 }, { "alpc", grp_alpc, 0, 0, 12000 }, { "bcp", grp_bcp, 0, 0, 6000 }, { "write", grp_write, 0, 0, 12000 }, { "noseh", grp_noseh, 0, 0, 12000 }, { "leave", grp_leave, 0, 0, 30000 }, { "pool", grp_pool, 0, 0, 5000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)sv_rows; (void)run_lines; (void)restart_rows; (void)start; (void)evt; (void)beside; (void)mode; (void)grp_conn; (void)grp_comm; return frame_main(argc, argv, groups, 7, "q1440rest30"); }

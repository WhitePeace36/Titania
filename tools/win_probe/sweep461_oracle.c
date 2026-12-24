/*
 * sweep461_oracle.c - suite "q1440over29": question 40 d (TDR-8): what the functions that write a whole file do with a file that is there, by its attributes; bcp_init and bcp_exec without a connection (TDA-6).
 */
#define COBJMACROS
#include "run29/member.h"
#include <ole2.h>
#include <olectl.h>
#include <oleauto.h>
#include <richedit.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#endif
static const GUID xid = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0, 0x40, 0x96, 0x32, 0x51, 0xe5 } }, disp = { 0x20400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, pdisp = { 0x7BF80981, 0xBF32, 0x101A, { 0x8B, 0xBB, 0, 0xAA, 0, 0x30, 0x0C, 0xAB } }, tomid = { 0x8CC497C0, 0xA1DF, 0x11CE, { 0x80, 0x98, 0, 0xAA, 0, 0x47, 0xBE, 0x5D } };
static HRESULT say_(IDispatch *d, const WCHAR *name, const WCHAR *s) { DISPID id; VARIANT v, r; DISPPARAMS p; HRESULT h; OLECHAR *n = (OLECHAR *)name; h = IDispatch_GetIDsOfNames(d, &IID_NULL, &n, 1, 0x409, &id); if (h) return h; VariantInit(&v); VariantInit(&r); v.vt = VT_BSTR; v.bstrVal = SysAllocString(s); memset(&p, 0, sizeof p); p.rgvarg = &v; p.cArgs = 1; return IDispatch_Invoke(d, id, &IID_NULL, 0x409, DISPATCH_METHOD, &p, &r, NULL, NULL); }
enum { HLINK, SDB, TOM, TOM_NEW, DBLOB, DBLOB_NO, COOKIE, XML, PICT, TLIB, EMF, NK };
static const char *const kn[NK] = { "HlinkCreateShortcutFromString", "SdbCreateDatabase", "ITextDocument_Save.tomCreateAlways", "ITextDocument_Save.tomCreateNew", "D3DWriteBlobToFile.TRUE", "D3DWriteBlobToFile.FALSE", "wininet_111", "IXMLDOMDocument_save", "OleSavePictureFile", "CreateTypeLib2.SaveAllChanges", "CopyEnhMetaFileW" };
static int wrote; /* 0: the function is not there */
static void put_(int k, const WCHAR *f)
{
    HRESULT h = 0; BOOL ok; wrote = 1; SetLastError(SEED);
    if (k == HLINK) { WCHAR d[MAX_PATH], b[60], *out = NULL; HRESULT (WINAPI *p)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR **, DWORD) = (void *)GET(LoadLibraryW(L"hlink.dll"), "HlinkCreateShortcutFromString"); if (!p) { wrote = 0; return; } wcscpy(d, f); wcscpy(b, wcsrchr(f, '\\') + 1); *wcsrchr(d, '\\') = 0; *wcsrchr(b, '.') = 0; h = p(0, L"http://example.invalid/a", NULL, d, b, &out, 0); SAY("%lX", (unsigned long)h); if (out) SAY(" name=%ls", wcsrchr(out, '\\') ? wcsrchr(out, '\\') + 1 : out); return; }
    if (k == SDB) { HMODULE m = LoadLibraryW(L"apphelp.dll"); void *(WINAPI *c)(const WCHAR *, int) = (void *)GET(m, "SdbCreateDatabase"); void (WINAPI *z)(void *) = (void *)GET(m, "SdbCloseDatabaseWrite"); void *db; if (!c || !z) { wrote = 0; return; } db = c(f, 0); SAY("%s", db ? "a database" : "NULL"); if (!db) { if (GetLastError() == SEED) SAY(" error=kept"); else SAY(" error=%lu", GetLastError()); } else z(db); return; }
    if (k == TOM || k == TOM_NEW) { HWND w; IUnknown *o = NULL; void **t = NULL; VARIANT v; LoadLibraryW(L"msftedit.dll"); w = CreateWindowW(L"RICHEDIT50W", L"new text", WS_POPUP | ES_MULTILINE, 0, 0, 100, 100, NULL, NULL, NULL, NULL); SendMessageW(w, EM_GETOLEINTERFACE, 0, (LPARAM)&o); if (!o || IUnknown_QueryInterface(o, &tomid, (void **)&t)) { SAY("no ITextDocument"); return; } VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(f); h = ((HRESULT (STDMETHODCALLTYPE *)(void *, VARIANT *, LONG, LONG))(*(void ***)t)[17])(t, &v, (k == TOM ? 0x20 : 0x10) | 2, 1252); SAY("%lX", (unsigned long)h); IUnknown_Release((IUnknown *)t); IUnknown_Release(o); DestroyWindow(w); return; }
    if (k == DBLOB || k == DBLOB_NO) { HMODULE m = LoadLibraryW(L"d3dcompiler_47.dll"); HRESULT (WINAPI *c)(SIZE_T, void **) = (void *)GET(m, "D3DCreateBlob"); HRESULT (WINAPI *w)(void *, const WCHAR *, BOOL) = (void *)GET(m, "D3DWriteBlobToFile"); void *b = NULL; if (!c || !w) { wrote = 0; return; } h = c(32, &b); h = w(b, f, k == DBLOB); SAY("%lX", (unsigned long)h); return; }
    if (k == COOKIE) { char a[MAX_PATH]; BOOL (WINAPI *c)(const void *, BOOL) = (void *)GetProcAddress(LoadLibraryW(L"wininet.dll"), (char *)111); if (!c) { wrote = 0; return; } snprintf(a, MAX_PATH, "%ls", f); ok = c(f, FALSE); SAY("W:%d", ok); if (GetLastError() == SEED) SAY("/kept"); else SAY("/%lu", GetLastError()); return; }
    if (k == XML) { IDispatch *d = NULL; h = CoCreateInstance(&xid, NULL, CLSCTX_INPROC_SERVER, &disp, (void **)&d); if (h) { SAY("create=%lX", (unsigned long)h); return; } say_(d, L"loadXML", L"<a><b/></a>"); h = say_(d, L"save", f); SAY("%lX", (unsigned long)h); IDispatch_Release(d); return; }
    if (k == PICT) { PICTDESC p; IDispatch *d = NULL; BSTR s = SysAllocString(f); HRESULT (WINAPI *sv)(IDispatch *, BSTR) = (void *)GET(GetModuleHandleW(L"oleaut32.dll"), "OleSavePictureFile"); memset(&p, 0, sizeof p); p.cbSizeofstruct = sizeof p; p.picType = PICTYPE_BITMAP; { HDC dc = GetDC(NULL); p.bmp.hbitmap = CreateCompatibleBitmap(dc, 4, 4); ReleaseDC(NULL, dc); } h = OleCreatePictureIndirect(&p, &pdisp, TRUE, (void **)&d); if (h || !sv) { SAY("create=%lX", (unsigned long)h); return; } h = sv(d, s); SAY("%lX", (unsigned long)h); return; }
    if (k == TLIB) { ICreateTypeLib2 *t = NULL; h = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, f, &t); SAY("create=%lX", (unsigned long)h); if (h) return; h = ICreateTypeLib2_SaveAllChanges(t); SAY(" save=%lX", (unsigned long)h); ICreateTypeLib2_Release(t); return; }
    { HDC dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL); HENHMETAFILE e, c; Rectangle(dc, 0, 0, 5, 5); e = CloseEnhMetaFile(dc); SetLastError(SEED); c = CopyEnhMetaFileW(e, f); SAY("%s", c ? "a handle" : "NULL"); if (!c) { if (GetLastError() == SEED) SAY(" error=kept"); else SAY(" error=%lu", GetLastError()); } if (c) DeleteEnhMetaFile(c); DeleteEnhMetaFile(e); }
}
static void grp_over(int arg)
{
    static const char *const n[] = { "normal", "hidden", "system", "hidden_system", "read_only", "not_there", "open_share_0", "open_share_all" }; static const DWORD at[] = { 0x20, 0x22, 0x24, 0x26, 0x21 }; static const WCHAR *const ex[NK] = { L"url", L"sdb", L"txt", L"txt", L"cso", L"cso", L"txt", L"xml", L"bmp", L"tlb", L"emf" }; int k, i; (void)arg; CoInitializeEx(NULL, 2);
    for (k = 0; k < NK; k++) for (i = 0; i < 8; i++) if (CASE("%s.%s", kn[k], n[i])) {
        WCHAR f[MAX_PATH], nm[30]; static char old[5000]; HANDLE h, keep = NULL; DWORD w; FILETIME c; SYSTEMTIME s; WIN32_FILE_ATTRIBUTE_DATA a; BEGIN(); memset(old, 'O', sizeof old); _snwprintf(nm, 30, L"o%d_%d.%ls", k, i, ex[k]); path_in(f, nm);
        if (i != 5) { h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, old, 5000, &w, NULL); memset(&s, 0, sizeof s); s.wYear = 2001; s.wMonth = s.wDay = 5; SystemTimeToFileTime(&s, &c); SetFileTime(h, &c, NULL, NULL); CloseHandle(h); if (i < 5) SetFileAttributesW(f, at[i]); if (i > 5) keep = CreateFileW(f, GENERIC_READ, i == 6 ? 0 : 7, NULL, OPEN_EXISTING, 0, NULL); }
        put_(k, f); if (keep) CloseHandle(keep); if (!wrote) { SAY("the function is not there"); put_row(); continue; }
        if (!GetFileAttributesExW(f, 0, &a)) SAY(" | file: none/%lu", GetLastError()); else { char b[5000]; DWORD g = 0, q = 0; FileTimeToSystemTime(&a.ftCreationTime, &s); h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); ReadFile(h, b, 5000, &g, NULL); CloseHandle(h); while (q < g && b[g - 1 - q] == 'O') q++; SAY(" | attributes=%lX created=%s %s", a.dwFileAttributes, s.wYear == 2001 ? "2001" : "now", q == 5000 ? "content is the old one" : q > 8 ? "new content, the end of the old one behind it" : g ? "new content" : "empty"); }
        put_row(); SetFileAttributesW(f, 0x80); DeleteFileW(f);
    }
}
static void grp_bcp(int arg)
{
    static const char *const n[] = { "not_connected.missing_file", "not_connected.existing_file", "not_a_handle.missing_file" }; HMODULE m = LoadLibraryW(L"odbcbcp.dll"), o = LoadLibraryW(L"odbc32.dll"); int i; (void)arg; if (!m) { INFO("setup", "no odbcbcp.dll %lu", GetLastError()); return; }
    { typedef SHORT (WINAPI *AH)(SHORT, void *, void **); typedef SHORT (WINAPI *SE)(void *, int, void *, int); typedef SHORT (WINAPI *IN_)(void *, const WCHAR *, const WCHAR *, const WCHAR *, int); typedef SHORT (WINAPI *EX)(void *, int *); AH ah = (AH)GET(o, "SQLAllocHandle"); SE se = (SE)GET(o, "SQLSetEnvAttr"), sc = (SE)GET(o, "SQLSetConnectAttrW"); IN_ bi = (IN_)GET(m, "bcp_initW"); EX be = (EX)GET(m, "bcp_exec"); int (WINAPI *bd)(void *) = (void *)GET(m, "bcp_done"); if (!ah || !se || !bi || !be) { INFO("setup", "functions missing"); return; }
      for (i = 0; i < 3; i++) if (CASE("%s", n[i])) { void *env = NULL, *c = NULL; WCHAR f[MAX_PATH]; int rows = 77, r; WIN32_FILE_ATTRIBUTE_DATA a; HANDLE h; DWORD w; BEGIN(); ah(1, NULL, &env); se(env, 200, (void *)3, 0); SAY("dbc=%d", ah(2, env, &c)); if (sc) SAY(" enable_bcp=%d", sc(c, 1219, (void *)1, -6)); path_in(f, L"bcp.out"); DeleteFileW(f); if (i == 1) { h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "old", 3, &w, NULL); CloseHandle(h); }
        r = bi(i == 2 ? NULL : c, L"master.dbo.x", f, NULL, 2 /* DB_OUT */); SAY(" init=%d", r); if (GetFileAttributesExW(f, 0, &a)) SAY(" file=%lu", a.nFileSizeLow); else SAY(" file=none"); r = be(i == 2 ? NULL : c, &rows); SAY(" exec=%d rows=%d", r, rows); if (GetFileAttributesExW(f, 0, &a)) SAY(" file=%lu", a.nFileSizeLow); else SAY(" file=none"); if (bd) SAY(" done=%d", bd(i == 2 ? NULL : c)); put_row(); } }
}
static const Group groups[] = { { "over", grp_over, 0, 0, 40000 }, { "bcp", grp_bcp, 0, 0, 8000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)sv_rows; (void)drop; (void)run_lines; (void)restart_rows; (void)start; (void)evt; (void)over; (void)member; return frame_main(argc, argv, groups, 2, "q1440over29"); }

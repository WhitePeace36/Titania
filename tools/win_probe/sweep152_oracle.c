/*
 * sweep152_oracle.c - suite "q1440save": what a save gives when the target cannot be written (questions 100, 111, 116).
 * Helpers (the 64 MB volume) from sweep133_oracle.c. Frame and output: see q1440.h.
 *   msi     an installer database: what others can do with its file while it is open; CREATE over an existing file; Commit while
 *           another program holds the file
 *   save    IXMLDOMDocument.save, OleSavePictureFile, ICreateTypeLib2.SaveAllChanges, a storage file, IPersistFile of a shell link
 *   font    StdFont: the bytes of IPersistStream, GetSizeMax, Load of other versions, IPersistPropertyBag
 *   misc    WritePrivateProfileStringW with a locked range, color profiles, BackupEventLogW on a full volume
 */
#define main main_133
#define groups groups_133
#include "sweep133_oracle.c"
#undef main
#undef groups
#include <initguid.h>
#include <ole2.h>
#include <olectl.h>
#include <ocidl.h>
#include <shlobj.h>
#include <icm.h>
#ifdef _MSC_VER
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "mscms.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#endif

/* ==== installer databases ==== */
static PF(UINT, (WINAPI *m_open))(const WCHAR *, const WCHAR *, ULONG *);
static PF(UINT, (WINAPI *m_commit))(ULONG), (WINAPI *m_close)(ULONG), (WINAPI *m_view)(ULONG, const WCHAR *, ULONG *), (WINAPI *m_exec)(ULONG, ULONG);
static int msi_load(void)
{
    HMODULE m = LoadLibraryW(L"msi.dll");
    if (!m) return 0;
    m_open = GET(m, "MsiOpenDatabaseW"); m_commit = GET(m, "MsiDatabaseCommit"); m_close = GET(m, "MsiCloseHandle"); m_view = GET(m, "MsiDatabaseOpenViewW"); m_exec = GET(m, "MsiViewExecute");
    return m_open && m_commit && m_close && m_view && m_exec;
}
static UINT table(ULONG db, const WCHAR *name)
{
    WCHAR q[200];
    ULONG v = 0;
    UINT e;
    _snwprintf(q, 200, L"CREATE TABLE `%ls` (`A` SHORT NOT NULL, `B` CHAR(72) PRIMARY KEY `A`)", name);
    e = m_view(db, q, &v);
    if (e) return e;
    e = m_exec(v, 0);
    m_close(v);
    return e;
}
static UINT new_db(const WCHAR *f, const WCHAR *t)
{
    ULONG db = 0;
    UINT e;
    DeleteFileW(f);
    e = m_open(f, (const WCHAR *)3, &db);
    if (e) return e;
    e = table(db, t); if (!e) e = m_commit(db);
    m_close(db);
    return e;
}
static int has(const WCHAR *f, const WCHAR *t)      /* -1: cannot be opened */
{
    ULONG db = 0, v = 0;
    WCHAR q[100];
    UINT e;
    if (m_open(f, (const WCHAR *)0, &db)) return -1;
    _snwprintf(q, 100, L"SELECT * FROM `%ls`", t);
    e = m_view(db, q, &v); if (!e) { e = m_exec(v, 0); m_close(v); }
    m_close(db);
    return e == 0;
}
static DWORD opens(const WCHAR *f, DWORD acc, DWORD share) { HANDLE h; SetLastError(0); h = CreateFileW(f, acc, share, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return GetLastError(); CloseHandle(h); return 0; }
static ULONG sum(const WCHAR *f)
{
    static BYTE b[100000];
    HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = 0, i;
    ULONG s = 1;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, b, sizeof b, &n, NULL); CloseHandle(h);
    for (i = 0; i < n; i++) s = s * 31 + b[i];
    return s ^ n;
}
static void grp_msi(int arg)
{
    static const char *const mode[] = { "READONLY", "TRANSACT", "DIRECT", "CREATE", "CREATEDIRECT" };
    static const char *const when[] = { "just_opened", "after_a_table", "after_a_commit" };
    WCHAR f[MAX_PATH], g[MAX_PATH], h2[MAX_PATH];
    int i, k;
    (void)arg;
    if (!msi_load()) { INFO("setup", "no msi.dll"); return; }
    path_in(f, L"a.msi"); path_in(g, L"copy.msi"); path_in(h2, L"moved.msi");
    for (i = 0; i < 5; i++) for (k = 0; k < (i ? 3 : 1); k++) {
        ULONG db = 0, db2 = 0;
        UINT e0, e1 = 0, e2 = 0, r;
        ULONG s0;
        if (!CASE("open_%s.%s", mode[i], when[k])) continue;
        e0 = new_db(f, L"Old"); s0 = sum(f);
        CALL(m_open(f, (const WCHAR *)(ULONG_PTR)i, &db)); r = (UINT)g_ret; g_err = SEED;
        if (k) e1 = table(db, L"New");
        if (k > 1) e2 = m_commit(db);
        {
            DWORD a = opens(f, GENERIC_READ, 7), b = opens(f, GENERIC_READ, 1), c = opens(f, GENERIC_READ, 0), d = opens(f, GENERIC_WRITE, 7), del, cp, mv;
            UINT o2 = m_open(f, (const WCHAR *)0, &db2);
            if (!o2) m_close(db2);
            DeleteFileW(g); SetLastError(0); cp = CopyFileW(f, g, FALSE) ? 0 : GetLastError();
            SetLastError(0); mv = MoveFileExW(f, h2, MOVEFILE_REPLACE_EXISTING) ? 0 : GetLastError(); if (!mv) MoveFileW(h2, f);
            SetLastError(0); del = DeleteFileW(f) ? 0 : GetLastError();
            g_ret = r;
            ROW("new=%u table=%u commit=%u; CreateFileW: read/share_all=%lu read/share_read=%lu read/share_0=%lu write/share_all=%lu MsiOpenDatabase_again=%u CopyFile=%lu copy_has_Old=%d MoveFile=%lu DeleteFile=%lu size_same_as_before=%d", e0, e1, e2, a, b, c, d, o2, cp, cp ? -2 : has(g, L"Old"), mv, del, sum(f) == s0);
        }
        m_close(db);
        DeleteFileW(f);
    }
    for (i = 1; i < 5; i++) for (k = 0; k < 3; k++) {
        static const char *const w[] = { "nothing_done", "table", "table_and_commit" };
        ULONG db = 0;
        ULONG s0;
        UINT e1 = 0, e2 = 0, r;
        LONGLONG mid;
        if (!CASE("existing_file.%s.%s.MsiCloseHandle", mode[i], w[k])) continue;
        new_db(f, L"Old"); s0 = sum(f);
        CALL(m_open(f, (const WCHAR *)(ULONG_PTR)i, &db)); r = (UINT)g_ret; g_err = SEED;
        mid = size_of(f);
        if (k) e1 = table(db, L"New");
        if (k > 1) e2 = m_commit(db);
        m_close(db);
        g_ret = r;
        ROW("table=%u commit=%u size_while_open=%lld afterwards: bytes_as_before=%d has_Old=%d has_New=%d", e1, e2, mid, sum(f) == s0, has(f, L"Old"), has(f, L"New"));
        DeleteFileW(f);
    }
    for (i = 1; i < 4; i++) for (k = 0; k < 6; k++) {
        static const char *const w[] = { "held_share_all", "held_share_read", "held_share_0", "read_only_file", "folder_gone_readonly", "held_since_before_the_open" };
        static const DWORD sh[] = { 7, 1, 0 };
        ULONG db = 0;
        HANDLE h = INVALID_HANDLE_VALUE;
        DWORD he = 0;
        UINT e1, r, r2;
        if (k == 4 || (i == 3 && k != 5 && k != 3 && k != 0)) continue;
        if (!CASE("commit.%s.%s", mode[i], w[k])) continue;
        new_db(f, L"Old");
        if (k == 5) h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        r = m_open(f, (const WCHAR *)(ULONG_PTR)i, &db);
        e1 = table(db, L"New");
        if (k < 3) { SetLastError(0); h = CreateFileW(f, GENERIC_READ, sh[k], NULL, OPEN_EXISTING, 0, NULL); he = h == INVALID_HANDLE_VALUE ? GetLastError() : 0; }
        if (k == 3) SetFileAttributesW(f, FILE_ATTRIBUTE_READONLY);
        CALL(m_commit(db)); r2 = (UINT)g_ret; g_err = SEED;
        m_close(db); if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        g_ret = r2;
        ROW("open=%u table=%u holder's_open=%lu afterwards: has_Old=%d has_New=%d", r, e1, he, has(f, L"Old"), has(f, L"New"));
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f);
    }
    for (i = 0; i < 5; i++) for (k = 0; k < 4; k++) {
        static const char *const w[] = { "held_share_all", "held_share_read", "held_share_0", "read_only_file" };
        static const DWORD sh[] = { 7, 1, 0 };
        ULONG db = 0;
        HANDLE h = INVALID_HANDLE_VALUE;
        if (!CASE("MsiOpenDatabaseW.%s.%s", mode[i], w[k])) continue;
        new_db(f, L"Old");
        if (k < 3) h = CreateFileW(f, GENERIC_READ, sh[k], NULL, OPEN_EXISTING, 0, NULL); else SetFileAttributesW(f, FILE_ATTRIBUTE_READONLY);
        CALL(m_open(f, (const WCHAR *)(ULONG_PTR)i, &db)); g_err = SEED;
        ROW(NULL);
        if (db) m_close(db);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f);
    }
}

/* ==== COM objects that save ==== */
DEFINE_GUID(T_StdFont, 0x0be35203, 0x8f91, 0x11ce, 0x9d, 0xe3, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
DEFINE_GUID(T_DOM30, 0xf5078f32, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);        /* Msxml2.DOMDocument.3.0 */
DEFINE_GUID(T_DOM60, 0x88d96a05, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);        /* Msxml2.DOMDocument.6.0 */
static HRESULT call1(IDispatch *d, const WCHAR *name, VARIANT *a, VARIANT *r)
{
    DISPID id;
    DISPPARAMS p = { a, NULL, 1, 0 };
    OLECHAR *n = (OLECHAR *)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &IID_NULL, &n, 1, 0, &id);
    EXCEPINFO x;
    memset(&x, 0, sizeof x);
    if (FAILED(hr)) return hr;
    hr = IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &p, r, &x, NULL);
    return hr == DISP_E_EXCEPTION ? x.scode : hr;
}
static HRESULT saver(int what, const WCHAR *f)
{
    HRESULT hr;
    if (what < 2) {
        IDispatch *d = NULL;
        VARIANT v, r;
        WCHAR *t = malloc(60000);
        hr = CoCreateInstance(what ? &T_DOM60 : &T_DOM30, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&d);
        if (FAILED(hr)) return hr;
        wcscpy(t, L"<a>"); wmemset(t + 3, L'x', 20000); wcscpy(t + 20003, L"</a>");
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(t); VariantInit(&r); free(t);
        hr = call1(d, L"loadXML", &v, &r);
        V_BSTR(&v) = SysAllocString(f);
        if (hr == S_OK) hr = call1(d, L"save", &v, NULL);
        IDispatch_Release(d);
        return hr;
    }
    if (what == 2) {
        PICTDESC pd;
        IDispatch *p = NULL;
        HDC dc = GetDC(NULL);
        memset(&pd, 0, sizeof pd); pd.cbSizeofstruct = sizeof pd; pd.picType = PICTYPE_BITMAP; pd.bmp.hbitmap = CreateCompatibleBitmap(dc, 100, 100); ReleaseDC(NULL, dc);
        hr = OleCreatePictureIndirect(&pd, &IID_IPictureDisp, TRUE, (void **)&p);
        if (hr == S_OK) { BSTR b = SysAllocString(f); hr = OleSavePictureFile((LPDISPATCH)p, b); IDispatch_Release(p); }
        return hr;
    }
    if (what == 3) {
        ICreateTypeLib2 *t = NULL;
        ICreateTypeInfo *ti;
        int i;
        hr = CreateTypeLib2(SYS_WIN32, f, &t);
        if (FAILED(hr)) return hr;
        ICreateTypeLib2_SetName(t, (OLECHAR *)L"qlib");
        for (i = 0; i < 40; i++) { WCHAR n[40]; _snwprintf(n, 40, L"an_interface_with_a_long_name_%d", i); if (ICreateTypeLib2_CreateTypeInfo(t, n, TKIND_INTERFACE, &ti) == S_OK) ICreateTypeInfo_Release(ti); }
        hr = ICreateTypeLib2_SaveAllChanges(t);
        ICreateTypeLib2_Release(t);
        return hr;
    }
    if (what == 4) {
        IShellLinkW *l = NULL; IPersistFile *p = NULL;
        WCHAR *t = malloc(20000);
        hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&l);
        if (FAILED(hr)) return hr;
        wmemset(t, L'x', 900); t[900] = 0; IShellLinkW_SetDescription(l, t); IShellLinkW_SetPath(l, L"C:\\Windows\\notepad.exe"); wmemset(t, L'y', 8000); t[8000] = 0; IShellLinkW_SetArguments(l, t); free(t);
        IShellLinkW_QueryInterface(l, &IID_IPersistFile, (void **)&p);
        hr = IPersistFile_Save(p, f, FALSE);
        IPersistFile_Release(p); IShellLinkW_Release(l);
        return hr;
    }
    { IStorage *s = NULL; hr = StgCreateDocfile(f, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s); if (s) IStorage_Release(s); return hr; }
}
static void grp_save(int arg)
{
    static const char *const n[] = { "IXMLDOMDocument.save.msxml3", "IXMLDOMDocument.save.msxml6", "OleSavePictureFile", "SaveAllChanges", "IShellLink.IPersistFile.Save", "StgCreateDocfile" };
    static const char *const w[] = { "new_file", "over_a_file", "missing_folder", "read_only_file", "held_share_0", "held_share_read", "a_folder", "empty_name", "full_volume", "missing_drive" };
    int i, k, vol = 0, tried = 0;
    (void)arg;
    CoInitialize(NULL);
    for (k = 0; k < 10; k++) for (i = 0; i < 6; i++) {
        WCHAR f[MAX_PATH];
        HANDLE h = INVALID_HANDLE_VALUE;
        LONGLONG old;
        if (k == 8 && !tried++) { vol = make_volume(); if (vol) fill(P(3, g_n, L"fill.bin")); }
        if (!CASE("%s.%s", n[i], w[k])) continue;
        if (k == 8 && !vol) { SKIPROW("no_volume"); continue; }
        path_in(f, L"out.bin"); SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f);
        if (k == 1 || k == 3 || k == 4 || k == 5) CloseHandle(mk(f, 3000));
        if (k == 2) path_in(f, L"no\\such\\out.bin");
        if (k == 3) SetFileAttributesW(f, FILE_ATTRIBUTE_READONLY);
        if (k == 4 || k == 5) h = CreateFileW(f, GENERIC_READ, k == 4 ? 0 : 1, NULL, OPEN_EXISTING, 0, NULL);
        if (k == 6) { path_in(f, L"dir"); CreateDirectoryW(f, NULL); }
        if (k == 7) f[0] = 0;
        if (k == 8) _snwprintf(f, MAX_PATH, L"%ls\\o%d.bin", g_n, i);
        if (k == 9) wcscpy(f, L"B:\\out.bin");
        CALL(saver(i, f)); g_err = SEED;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        old = size_of(f);
        ROWST("file_afterwards=%s", old < 0 ? "none" : old == 0 ? "empty" : old == 3000 ? "the_old_one" : "written");
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f);
    }
    DeleteFileW(P(3, g_n, L"fill.bin"));
}

/* ==== StdFont ==== */
static char b_log[900];
static HRESULT WINAPI pb_qi(IPropertyBag *i, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IPropertyBag)) { *o = i; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pb_ref(IPropertyBag *i) { (void)i; return 2; }
static HRESULT WINAPI pb_read(IPropertyBag *i, LPCOLESTR n, VARIANT *v, IErrorLog *l) { (void)i; sprintf(b_log + strlen(b_log), " read(%ls,vt=%d,log=%d)", n, V_VT(v), l != NULL); return E_INVALIDARG; }
static HRESULT WINAPI pb_write(IPropertyBag *i, LPCOLESTR n, VARIANT *v)
{
    char t[80] = "?";
    (void)i;
    switch (V_VT(v)) { case VT_BSTR: snprintf(t, sizeof t, "%ls", V_BSTR(v)); break; case VT_I2: sprintf(t, "%d", V_I2(v)); break; case VT_BOOL: sprintf(t, "%d", V_BOOL(v)); break; case VT_CY: sprintf(t, "%lld", (long long)V_CY(v).int64); break; case VT_I4: sprintf(t, "%ld", V_I4(v)); break; case VT_R4: sprintf(t, "%g", V_R4(v)); break; }
    sprintf(b_log + strlen(b_log), " write(%ls,vt=%d,%s)", n, V_VT(v), t);
    return S_OK;
}
static IPropertyBagVtbl pb_vt = { pb_qi, pb_ref, pb_ref, pb_read, pb_write };
static IPropertyBag g_pb = { &pb_vt };
static IFont *font(const WCHAR *name, int bold)
{
    FONTDESC d;
    IFont *f = NULL;
    memset(&d, 0, sizeof d); d.cbSizeofstruct = sizeof d; d.lpstrName = (OLECHAR *)name; d.cySize.int64 = 123456; d.sWeight = bold ? 700 : 400; d.sCharset = 1; d.fItalic = bold; d.fUnderline = bold; d.fStrikethrough = bold;
    OleCreateFontIndirect(&d, &IID_IFont, (void **)&f);
    return f;
}
static void hexs(const BYTE *b, DWORD n, char *o) { DWORD i; for (i = 0; i < n && i < 60; i++) sprintf(o + 2 * i, "%02X", b[i]); o[2 * i] = 0; }
static void grp_font(int arg)
{
    static const WCHAR *const nm[] = { L"Arial", L"A", L"M\x00E9\x4E2D", L"" };
    static const char *const nn[] = { "Arial.plain", "one_letter", "not_ASCII", "empty_name" };
    static const BYTE ld[][30] = { { 1, 0, 0, 0, 0x90, 1, 0x40, 0xE2, 1, 0, 5, 'A', 'r', 'i', 'a', 'l' }, { 2, 0, 0, 0, 0x90, 1, 0x40, 0xE2, 1, 0, 5, 'A', 'r', 'i', 'a', 'l' }, { 0, 0, 0, 0, 0x90, 1, 0x40, 0xE2, 1, 0, 5, 'A', 'r', 'i', 'a', 'l' }, { 1, 0, 0, 2, 0xBC, 2, 0x40, 0xE2, 1, 0, 5, 'A', 'r', 'i', 'a', 'l' }, { 1, 0, 0, 0xFF, 0x90, 1, 0x40, 0xE2, 1, 0, 5, 'A', 'r', 'i', 'a', 'l' }, { 1, 0, 0, 0, 0x90, 1, 0x40, 0xE2, 1, 0, 5, 'A', 'r' }, { 1, 0, 0, 0, 0x90 }, { 0 } };
    static const char *const ln[] = { "version_1", "version_2", "version_0", "italic_700", "all_flags", "name_cut", "head_cut", "empty_stream" };
    static const DWORD lz[] = { 16, 16, 16, 16, 16, 13, 5, 0 };
    int i;
    (void)arg;
    CoInitialize(NULL);
    for (i = 0; i < 8; i++) {
        IFont *f; IPersistStream *p = NULL; IStream *s; ULARGE_INTEGER mx; LARGE_INTEGER z; STATSTG st; BYTE b[200]; ULONG n = 0; char o[200]; HRESULT h2; CLSID c;
        if (!CASE("IPersistStream.Save.%s%s", nn[i & 3], i > 3 ? ".bold_italic_underline_strikeout" : "")) continue;
        f = font(nm[i & 3], i > 3); if (!f) { SKIPROW("no_font"); continue; }
        CALL(IFont_QueryInterface(f, &IID_IPersistStream, (void **)&p)); g_err = SEED;
        if (!p) { ROWST("no interface"); continue; }
        CreateStreamOnHGlobal(NULL, TRUE, &s); z.QuadPart = 0; mx.QuadPart = 0xDEAD;
        h2 = IPersistStream_GetSizeMax(p, &mx); IPersistStream_GetClassID(p, &c);
        CALL(IPersistStream_Save(p, s, TRUE)); g_err = SEED;
        memset(&st, 0, sizeof st); IStream_Stat(s, &st, STATFLAG_NONAME); IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_Read(s, b, sizeof b, &n); hexs(b, n, o);
        ROWST("bytes=%s length=%lu GetSizeMax=%08lX/%llu IsDirty=%08lX class=%08lX", o, n, h2, mx.QuadPart, IPersistStream_IsDirty(p), c.Data1);
        IStream_Release(s); IPersistStream_Release(p); IFont_Release(f);
    }
    for (i = 0; i < 8; i++) {
        IFont *f = NULL; IPersistStream *p = NULL; IStream *s; LARGE_INTEGER z; ULARGE_INTEGER pos; BSTR name = NULL; CY cy; BOOL it = 9, un = 9, sk = 9; SHORT we = 9, cs = 9; ULONG n;
        if (!CASE("IPersistStream.Load.%s", ln[i])) continue;
        CoCreateInstance(&T_StdFont, NULL, CLSCTX_INPROC_SERVER, &IID_IFont, (void **)&f);
        if (f) IFont_QueryInterface(f, &IID_IPersistStream, (void **)&p);
        if (!p) { SKIPROW("no_font"); continue; }
        CreateStreamOnHGlobal(NULL, TRUE, &s); z.QuadPart = 0; IStream_Write(s, ld[i], lz[i], &n); IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
        CALL(IPersistStream_Load(p, s)); g_err = SEED;
        IStream_Seek(s, z, STREAM_SEEK_CUR, &pos); cy.int64 = 0;
        IFont_get_Name(f, &name); IFont_get_Size(f, &cy); IFont_get_Italic(f, &it); IFont_get_Underline(f, &un); IFont_get_Strikethrough(f, &sk); IFont_get_Weight(f, &we); IFont_get_Charset(f, &cs);
        ROWST("read=%lu of %lu name=%ls size=%lld weight=%d charset=%d italic=%d underline=%d strikeout=%d", (ULONG)pos.QuadPart, lz[i], name ? name : L"(null)", (long long)cy.int64, we, cs, it, un, sk);
        IStream_Release(s); IPersistStream_Release(p); IFont_Release(f);
    }
    for (i = 0; i < 4; i++) {
        IFont *f; IPersistPropertyBag *p = NULL;
        if (!CASE("IPersistPropertyBag.%s", i == 0 ? "Save" : i == 1 ? "Save.only_changed" : i == 2 ? "Load" : "InitNew")) continue;
        f = font(L"Arial", 1); b_log[0] = 0;
        CALL(IFont_QueryInterface(f, &IID_IPersistPropertyBag, (void **)&p)); g_err = SEED;
        if (!p) { ROWST("no interface"); continue; }
        if (i < 2) CALL(IPersistPropertyBag_Save(p, &g_pb, FALSE, i == 0));
        if (i == 2) CALL(IPersistPropertyBag_Load(p, &g_pb, NULL));
        if (i == 3) CALL(IPersistPropertyBag_InitNew(p));
        g_err = SEED; ROWST("bag:%s", b_log);
        IPersistPropertyBag_Release(p);
    }
}
static DWORD WINAPI ini_thread(void *f) { CALL(WritePrivateProfileStringW(L"s", L"k", L"a_new_value", f)); return 0; }
static void grp_misc(int arg)
{
    static const char *const l[] = { "whole_file", "first_byte", "beyond_the_end", "none_share_0", "none_share_read" };
    int i;
    (void)arg;
    for (i = 0; i < 5; i++) {
        WCHAR f[MAX_PATH], v[20];
        HANDLE h, t;
        DWORD n, w1, w2;
        LONGLONG r; DWORD e;
        if (!CASE("WritePrivateProfileStringW.another_handle.%s", l[i])) continue;
        path_in(f, L"p.ini"); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "[s]\r\nk=old\r\n", 12, &n, NULL); CloseHandle(h);
        h = CreateFileW(f, GENERIC_READ, i == 3 ? 0 : i == 4 ? 1 : 7, NULL, OPEN_EXISTING, 0, NULL);
        if (i < 3) { OVERLAPPED o; memset(&o, 0, sizeof o); o.Offset = i == 2 ? 100000 : 0; LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, i == 0 ? 1000 : 1, 0, &o); }
        g_ret = -1; g_err = SEED; t = CreateThread(NULL, 0, ini_thread, f, 0, NULL);
        w1 = WaitForSingleObject(t, 4000); CloseHandle(h); w2 = WaitForSingleObject(t, 4000); r = g_ret; e = g_err;
        GetPrivateProfileStringW(L"s", L"k", L"(none)", v, 20, f);
        g_ret = r; g_err = e;
        ROW("%s; value_afterwards=%ls size=%lld", !w1 ? "at_once" : !w2 ? "waits_until_the_lock_is_gone" : "hangs", v, size_of(f));
        DeleteFileW(f);
    }
    {
        static const struct { const char *n; int size; DWORD disp, acc, share; } c[] = { { "OPEN_ALWAYS.5_bytes.READWRITE", 5, OPEN_ALWAYS, PROFILE_READWRITE, 0 }, { "OPEN_ALWAYS.5_bytes.READ", 5, OPEN_ALWAYS, PROFILE_READ, FILE_SHARE_READ }, { "OPEN_EXISTING.5_bytes.READWRITE", 5, OPEN_EXISTING, PROFILE_READWRITE, 0 }, { "OPEN_EXISTING.empty.READWRITE", 0, OPEN_EXISTING, PROFILE_READWRITE, 0 }, { "OPEN_ALWAYS.empty.READWRITE", 0, OPEN_ALWAYS, PROFILE_READWRITE, 0 }, { "CREATE_ALWAYS.5_bytes.READWRITE", 5, CREATE_ALWAYS, PROFILE_READWRITE, 0 }, { "OPEN_ALWAYS.no_file.READWRITE", -1, OPEN_ALWAYS, PROFILE_READWRITE, 0 }, { "TRUNCATE_EXISTING.5_bytes.READWRITE", 5, TRUNCATE_EXISTING, PROFILE_READWRITE, 0 }, { "OPEN_EXISTING.no_file.READ", -1, OPEN_EXISTING, PROFILE_READ, FILE_SHARE_READ } };
        for (i = 0; i < 9; i++) {
            WCHAR f[MAX_PATH];
            PROFILE p;
            HPROFILE h;
            BOOL valid = 9, cl;
            DWORD e1;
            LONGLONG r; DWORD e;
            if (!CASE("OpenColorProfileW.%s", c[i].n)) continue;
            path_in(f, L"c.icm"); DeleteFileW(f); if (c[i].size >= 0) CloseHandle(mk(f, (DWORD)c[i].size));
            p.dwType = PROFILE_FILENAME; p.pProfileData = f; p.cbDataSize = (DWORD)(2 * wcslen(f) + 2);
            PCALL(h = OpenColorProfileW(&p, c[i].acc, c[i].share, c[i].disp)); r = g_ret != 0; e = g_err;
            cl = 9; e1 = 0;
            if (h) { SetLastError(0); IsColorProfileValid(h, &valid); SetLastError(SEED); cl = CloseColorProfile(h); e1 = GetLastError(); }
            g_ret = r; g_err = e;
            ROW("valid=%d CloseColorProfile=%d/%lX size_afterwards=%lld", valid, cl, e1, size_of(f));
        }
    }
    if (!make_volume()) return;
    if (CASE("BackupEventLogW.full_volume")) { WCHAR f[40]; HANDLE h; fill(P(3, g_n, L"fill.bin")); privilege(L"SeBackupPrivilege"); _snwprintf(f, 40, L"%ls\\e.evt", g_n); h = OpenEventLogW(NULL, L"System"); CALL(BackupEventLogW(h, f)); CloseEventLog(h); ROW("file_afterwards=%s", size_of(f) < 0 ? "none" : size_of(f) == 0 ? "empty" : "a_part"); DeleteFileW(f); }
    if (CASE("CopyFileW.full_volume")) { WCHAR s[MAX_PATH], f[40]; fill(P(3, g_n, L"fill.bin")); CloseHandle(mk(path_in(s, L"big.bin"), 200000)); _snwprintf(f, 40, L"%ls\\c.bin", g_n); CALL(CopyFileW(s, f, FALSE)); ROW("file_afterwards=%s", size_of(f) < 0 ? "none" : size_of(f) == 0 ? "empty" : "a_part"); DeleteFileW(f); }
    if (CASE("CloseColorProfile.full_volume")) {
        WCHAR sys[MAX_PATH], f[40]; PROFILE p; HPROFILE h; DWORD n = MAX_PATH * 2; BYTE tag[60000]; DWORD off = 0, sz = 60000; int b = 0; DWORD e1 = 0;
        GetColorDirectoryW(NULL, sys, &n); wcscat(sys, L"\\sRGB Color Space Profile.icm"); DeleteFileW(P(3, g_n, L"fill.bin")); _snwprintf(f, 40, L"%ls\\s.icm", g_n);
        CopyFileW(sys, f, FALSE);
        p.dwType = PROFILE_FILENAME; p.pProfileData = f; p.cbDataSize = (DWORD)(2 * wcslen(f) + 2);
        h = OpenColorProfileW(&p, PROFILE_READWRITE, 0, OPEN_EXISTING);
        memset(tag, 'q', sizeof tag);
        if (h) { SetLastError(0); b = SetColorProfileElementSize(h, 0x71717171, sz) != 0; e1 = GetLastError(); b += 2 * (SetColorProfileElement(h, 0x71717171, off, &sz, tag) != 0); }
        fill(P(3, g_n, L"fill.bin"));
        CALL(h ? CloseColorProfile(h) : -1);
        ROW("copied=%d open=%d element=%d/%lu", size_of(f) >= 0, h != NULL, b, e1);
        DeleteFileW(f);
    }
    DeleteFileW(P(3, g_n, L"fill.bin"));
    INFO("detach", "%lu", disk(0));
}
#ifndef Q_NO_MAIN     /* sweep175_oracle.c takes the helpers */
static const Group groups[] = {
    { "save_env", grp_env, 0, 0, 5000 },
    { "msi", grp_msi, 0, 0, 25000 },
    { "font", grp_font, 0, 0, 5000 },
    { "save_to", grp_save, 0, 0, 35000 },
    { "misc", grp_misc, 0, 0, 40000 },
};
int main(int argc, char **argv)
{
    int r = frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440save");
    return r;
}
#endif

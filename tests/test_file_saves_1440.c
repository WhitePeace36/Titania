/* A file a program saves: what the API reports is what happened, and the content that was there stays when it fails.
 * argv: (none)      saves over a file another handle keeps to itself, readers during a save, .ini files written by two
 *                   processes, with a locked range and with an old write time, the font stream and property bag, the
 *                   WinINet cache index shared by processes
 *       full DIR    the same savers on a full disk: DIR is on a small file system of its own (tests/file_saves.sh)
 *       bench       1000 WritePrivateProfileString calls
 *       native DIR  another program of this system holds an flock on DIR\held.ini and DIR\held.xml until DIR\release
 *                   exists; DIR\writeonly.xml may only be written (tests/file_saves.sh)
 *       names DIR   the current folder has a name Windows would change, few descriptors are free (tests/file_saves.sh)
 *       console     standard output is a file, the console a terminal (tests/file_saves.sh)
 *       keys, cache, docs child processes */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <ocidl.h>
#include <oleauto.h>
#include <wininet.h>
#include <wincrypt.h>
#include <vfw.h>
#include <d3drm.h>
#include <msxml.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail, g_checks;
#define CHECK(cond, fmt, ...) do { DWORD gle_ = GetLastError(); g_checks++; if (!(cond)) { g_fail++; \
    fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)gle_); } } while (0)

DEFINE_GUID(CLSID_DOM60, 0x88d96a05, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DEFINE_GUID(IID_DOM, 0x2933BF81, 0x7B36, 0x11D2, 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60);
DEFINE_GUID(CLSID_DX8, 0x58356C5D, 0x0BFD, 0x48ED, 0x93, 0xC5, 0xF4, 0x52, 0x0B, 0x62, 0x33, 0xDE);
DEFINE_GUID(IID_DX8, 0x3AC50043, 0xCF82, 0x4C44, 0x86, 0x2E, 0xB2, 0x06, 0xB4, 0xF0, 0x33, 0x01);
DEFINE_GUID(CLSID_MBody, 0xfd853cdb, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
DEFINE_GUID(IID_MBody, 0xc558834c, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);

static void *proc(const char *dll, const char *fn)
{
    void *p = (void *)GetProcAddress(LoadLibraryA(dll), fn);
    if (!p) { printf("no %s!%s\n", dll, fn); exit(3); }
    return p;
}

/* ---- files ---- */
static WCHAR g_dir[MAX_PATH], g_full[MAX_PATH];
static BYTE *slurp(const WCHAR *p, DWORD *n)
{
    HANDLE h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    *n = 0;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(h, NULL);
    BYTE *b = calloc(1, sz + 1);
    if (!ReadFile(h, b, sz, n, NULL)) *n = 0;
    CloseHandle(h);
    return b;
}
static BOOL put(const WCHAR *p, const void *d, DWORD n)
{
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, d, n, &w, NULL) && w == n;
    CloseHandle(h);
    return ok;
}
static BOOL holds(const WCHAR *p, const void *d, DWORD n)
{
    DWORD got; BYTE *b = slurp(p, &got);
    BOOL same = b && got == n && !memcmp(b, d, n);
    free(b);
    return same;
}
static HANDLE g_filler;
static void fill_disk(void)
{
    static char z[65536];
    WCHAR p[MAX_PATH];
    swprintf(p, MAX_PATH, L"%ls\\filler", g_full);
    memset(z, 'f', sizeof z);
    g_filler = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    for (DWORD n = sizeof z, w; n; n = n > 512 ? 512 : 0) while (WriteFile(g_filler, z, n, &w, NULL) && w == n) {}
}
static void free_disk(void) { CloseHandle(g_filler); }

/* ---- the savers: TRUE when the API reported success ---- */
static DWORD g_err;   /* the error it reported */
static BOOL hres(HRESULT hr) { g_err = (DWORD)hr; return SUCCEEDED(hr); }
static BOOL gle(BOOL ok) { g_err = ok ? 0 : GetLastError(); return ok; }

static IXMLDOMDocument *g_dom;
static BOOL save_xml(const WCHAR *path)
{
    VARIANT v; VARIANT_BOOL ok = 0;
    if (!g_dom) {
        CHECK(CoCreateInstance(&CLSID_DOM60, NULL, CLSCTX_INPROC_SERVER, &IID_DOM, (void **)&g_dom) == S_OK, "DOMDocument");
        static WCHAR x[40100] = L"<r>";
        for (int i = 3; i < 40000; i++) x[i] = 'a' + i % 26;
        wcscpy(x + 40000, L"</r>");
        BSTR b = SysAllocString(x);
        CHECK(IXMLDOMDocument_loadXML(g_dom, b, &ok) == S_OK && ok, "loadXML");
        SysFreeString(b);
    }
    v.vt = VT_BSTR; v.bstrVal = SysAllocString(path);
    HRESULT hr = IXMLDOMDocument_save(g_dom, v);
    SysFreeString(v.bstrVal);
    return hres(hr);
}
static BOOL save_picture(const WCHAR *path)
{
    static BYTE bmp[54 + 100 * 300];
    IStream *s = NULL; IPicture *pic = NULL; IDispatch *d = NULL;
    memcpy(bmp, "BM", 2);
    *(DWORD *)(bmp + 2) = sizeof bmp; *(DWORD *)(bmp + 10) = 54; *(DWORD *)(bmp + 14) = 40;
    *(LONG *)(bmp + 18) = 100; *(LONG *)(bmp + 22) = 100; *(WORD *)(bmp + 26) = 1; *(WORD *)(bmp + 28) = 24;
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    IStream_Write(s, bmp, sizeof bmp, NULL);
    LARGE_INTEGER z = { { 0 } }; IStream_Seek(s, z, 0, NULL);
    CHECK(OleLoadPicture(s, sizeof bmp, FALSE, &IID_IPicture, (void **)&pic) == S_OK, "OleLoadPicture");
    IPicture_QueryInterface(pic, &IID_IDispatch, (void **)&d);
    BSTR b = SysAllocString(path);
    HRESULT hr = OleSavePictureFile(d, b);
    SysFreeString(b); IDispatch_Release(d); IPicture_Release(pic); IStream_Release(s);
    return hres(hr);
}
static BOOL save_typelib(const WCHAR *path)
{
    ICreateTypeLib2 *l = NULL;
    CHECK(CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, path, &l) == S_OK, "CreateTypeLib2");
    for (int i = 0; i < 100; i++) {
        WCHAR n[80]; ICreateTypeInfo *ti = NULL;
        swprintf(n, 80, L"AnInterfaceWithALongNameSoThatTheFileNeedsMorePages%d", i);
        CHECK(ICreateTypeLib2_CreateTypeInfo(l, n, TKIND_INTERFACE, &ti) == S_OK, "CreateTypeInfo");
        if (ti) ICreateTypeInfo_Release(ti);
    }
    HRESULT hr = ICreateTypeLib2_SaveAllChanges(l);
    ICreateTypeLib2_Release(l);
    return hres(hr);
}
static BOOL save_bcp(const WCHAR *path)
{
    HANDLE db = (HANDLE)(uintptr_t)0x14400001;
    INT (WINAPI *init)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, INT) = proc("odbcbcp", "bcp_initW");
    INT (WINAPI *cols)(HANDLE, INT) = proc("odbcbcp", "bcp_columns");
    INT (WINAPI *wr)(HANDLE, const WCHAR *) = proc("odbcbcp", "bcp_writefmtW");
    CHECK(init(db, L"dbo.T", NULL, NULL, 1) == 1 && cols(db, 2000) == 1, "bcp_init");
    return gle(wr(db, path) == 1);
}
static BOOL save_blob(const WCHAR *path)
{
    DWORD (WINAPI *create)(void **) = proc("npptools", "CreateBlob");
    DWORD (WINAPI *set)(void *, const char *, const char *, const char *, const char *) = proc("npptools", "SetStringInBlob");
    DWORD (WINAPI *wr)(void *, const char *) = proc("npptools", "WriteBlobToFile");
    void *b = NULL; char a[MAX_PATH], n[16];
    CHECK(create(&b) == 0, "CreateBlob");
    for (int i = 0; i < 400; i++) { sprintf(n, "Name%d", i); set(b, "NPP", "Config", n, "a value of some length for the file"); }
    WideCharToMultiByte(CP_ACP, 0, path, -1, a, MAX_PATH, NULL, NULL);
    return hres(wr(b, a) ? E_FAIL : S_OK);
}
static BOOL save_blob_text(const WCHAR *path)
{
    DWORD (WINAPI *create)(void **) = proc("npptools", "CreateBlob");
    DWORD (WINAPI *set)(void *, const char *, const char *, const char *, const char *) = proc("npptools", "SetStringInBlob");
    DWORD (WINAPI *wr)(void *, const char *) = proc("npptools", "WriteCrackedBlobToFile");
    void *b = NULL; char a[MAX_PATH], n[16];
    CHECK(create(&b) == 0, "CreateBlob");
    for (int i = 0; i < 400; i++) { sprintf(n, "Name%d", i); set(b, "NPP", "Config", n, "a value of some length for the file"); }
    WideCharToMultiByte(CP_ACP, 0, path, -1, a, MAX_PATH, NULL, NULL);
    return hres(wr(b, a) ? E_FAIL : S_OK);
}
static BOOL save_emf(const WCHAR *path)
{
    HDC dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    for (int i = 0; i < 1500; i++) LineTo(dc, i, i * 7 % 100);
    HENHMETAFILE m = CloseEnhMetaFile(dc);
    HENHMETAFILE c = CopyEnhMetaFileW(m, path);
    BOOL ok = gle(c != NULL);
    if (c) DeleteEnhMetaFile(c);
    DeleteEnhMetaFile(m);
    return ok;
}
static BOOL save_mesh(const WCHAR *path)
{
    HRESULT (WINAPI *create)(IDirect3DRM **) = proc("d3drm", "Direct3DRMCreate");
    IDirect3DRM *d = NULL; IDirect3DRMMeshBuilder *mb = NULL; char a[MAX_PATH];
    CHECK(create(&d) == 0 && IDirect3DRM_CreateMeshBuilder(d, &mb) == 0, "CreateMeshBuilder");
    WideCharToMultiByte(CP_ACP, 0, path, -1, a, MAX_PATH, NULL, NULL);
    HRESULT hr = IDirect3DRMMeshBuilder_Save(mb, a, D3DRMXOF_TEXT, D3DRMXOFSAVE_ALL);
    IDirect3DRMMeshBuilder_Release(mb); IDirect3DRM_Release(d);
    return hres(hr);
}
static BOOL save_dx8_mesh(const WCHAR *path)
{
    void **o = NULL; IUnknown *box = NULL;
    CHECK(CoCreateInstance(&CLSID_DX8, NULL, CLSCTX_INPROC_SERVER, &IID_DX8, (void **)&o) == S_OK, "D3DX8");
    void **v = *(void ***)o;
    ((HRESULT (WINAPI *)(void *, IUnknown *, float, float, float, IUnknown **, IUnknown **))v[63])(o, NULL, 1, 1, 1, NULL, &box);
    BSTR b = SysAllocString(path);
    HRESULT hr = ((HRESULT (WINAPI *)(void *, BSTR, IUnknown *, void *, void *, LONG, LONG))v[47])(o, b, box, NULL, NULL, 0, 0);
    SysFreeString(b);
    IUnknown_Release(box); IUnknown_Release((IUnknown *)o);
    return hres(hr);
}
static BOOL save_mime(const WCHAR *path)
{
    void **o = NULL; IStream *s = NULL; char a[MAX_PATH];
    CHECK(CoCreateInstance(&CLSID_MBody, NULL, CLSCTX_INPROC_SERVER, &IID_MBody, (void **)&o) == S_OK, "IMimeBody");
    void **v = *(void ***)o;
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    for (int i = 0; i < 500; i++) IStream_Write(s, "a line of the body of this message, plain text\r\n", 48, NULL);
    LARGE_INTEGER z = { { 0 } }; IStream_Seek(s, z, 0, NULL);
    CHECK(((HRESULT (WINAPI *)(void *, DWORD, LPCSTR, LPCSTR, const GUID *, void *))v[37])(o, 4, "text", "plain", &IID_IStream, s) == S_OK, "SetData");
    WideCharToMultiByte(CP_ACP, 0, path, -1, a, MAX_PATH, NULL, NULL);
    HRESULT hr = ((HRESULT (WINAPI *)(void *, DWORD, LPCSTR))v[41])(o, 4, a);
    IUnknown_Release((IUnknown *)o); IStream_Release(s);
    return hres(hr);
}
static BOOL save_cert(const WCHAR *path)
{
    struct { DWORD size; LPCWSTR file; DWORD choice; PCCERT_CONTEXT cert; DWORD n; HCERTSTORE *st; } ei;
    struct { DWORD size, fmt; BOOL chain, keys; LPCWSTR pw; BOOL strong; } ci;
    BOOL (WINAPI *ex)(DWORD, HWND, LPCWSTR, const void *, void *) = proc("cryptui", "CryptUIWizExport");
    static PCCERT_CONTEXT c;
    if (!c) {
        BYTE nb[256]; DWORD nl = sizeof nb;
        CertStrToNameA(X509_ASN_ENCODING, "CN=TitaniaFileSaves", CERT_X500_NAME_STR, NULL, nb, &nl, NULL);
        CERT_NAME_BLOB subj = { nl, nb };
        c = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
        CHECK(c != NULL, "certificate");
    }
    memset(&ei, 0, sizeof ei); memset(&ci, 0, sizeof ci);
    ei.size = sizeof ei; ei.file = path; ei.choice = 1; ei.cert = c;
    ci.size = sizeof ci; ci.fmt = 1;
    return gle(ex(1, NULL, NULL, &ei, &ci));
}
static BOOL save_filelog(const WCHAR *path)
{
    HANDLE (WINAPI *open)(LPCWSTR, DWORD) = proc("setupapi", "SetupInitializeFileLogW");
    BOOL (WINAPI *log)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPCWSTR, LPCWSTR, DWORD) = proc("setupapi", "SetupLogFileW");
    BOOL (WINAPI *end)(HANDLE) = proc("setupapi", "SetupTerminateFileLog");
    HANDLE h = open(path, 2 /* SPFILELOG_FORCENEW */);
    if (!gle(h != INVALID_HANDLE_VALUE)) return FALSE;
    BOOL ok = gle(log(h, L"Sec", L"a.dll", L"C:\\a.dll", 1, NULL, NULL, NULL, 0));
    end(h);
    return ok;
}
static BOOL save_efs(const WCHAR *path)   /* path: <folder>\desktop.ini */
{
    BOOL (WINAPI *dis)(LPCWSTR, BOOL) = proc("advapi32", "EncryptionDisable");
    WCHAR d[MAX_PATH]; wcscpy(d, path); *wcsrchr(d, '\\') = 0;
    return gle(dis(d, TRUE));
}
static BOOL save_symbols(const WCHAR *path)   /* path: <folder>\saves.dbg */
{
    BOOL (WINAPI *split)(LPSTR, LPCSTR, LPSTR, ULONG) = proc("imagehlp", "SplitSymbols");
    char self[MAX_PATH], img[MAX_PATH], dir[MAX_PATH], out[MAX_PATH] = "";
    WideCharToMultiByte(CP_ACP, 0, path, -1, dir, MAX_PATH, NULL, NULL); *strrchr(dir, '\\') = 0;
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(img, sizeof img, "%s\\saves.exe", dir);
    CHECK(CopyFileA(self, img, FALSE), "copy of the image");
    BOOL ok = gle(split(img, dir, out, 0));
    DeleteFileA(img);
    return ok;
}
static BOOL save_ini(const WCHAR *path)
{
    static WCHAR v[6000];
    for (int i = 0; i < 5999; i++) v[i] = 'a' + i % 26;
    return gle(WritePrivateProfileStringW(L"s", L"k", v, path));
}

static const struct saver { const char *name; const WCHAR *file; BOOL (*save)(const WCHAR *); BOOL full; } g_savers[] = {
    { "IXMLDOMDocument::save", L"doc.xml", save_xml, TRUE },
    { "OleSavePictureFile", L"pic.bmp", save_picture, TRUE },
    { "ICreateTypeLib2::SaveAllChanges", L"lib.tlb", save_typelib, TRUE },
    { "bcp_writefmtW", L"bcp.fmt", save_bcp, TRUE },
    { "WriteBlobToFile", L"blob.bin", save_blob, TRUE },
    { "WriteCrackedBlobToFile", L"blob.txt", save_blob_text, TRUE },
    { "CopyEnhMetaFileW", L"m.emf", save_emf, TRUE },
    { "IMimeBody::SaveToFile", L"body.txt", save_mime, TRUE },
    { "WritePrivateProfileStringW", L"p.ini", save_ini, TRUE },
    { "IDirect3DRMMeshBuilder::Save", L"mesh.x", save_mesh },
    { "ID3DX8::SaveMeshToX", L"mesh8.x", save_dx8_mesh },
    { "CryptUIWizExport", L"c.cer", save_cert },
    { "SetupInitializeFileLogW", L"file.log", save_filelog },
    { "EncryptionDisable", L"desktop.ini", save_efs },
    { "SplitSymbols", L"saves.dbg", save_symbols },
};
#define NSAVERS (sizeof g_savers / sizeof g_savers[0])
static const char OLD[] = "[old]\r\nkeep=1\r\n";

/* another handle keeps the file to itself: the save fails and changes nothing */
static void test_held(void)
{
    for (size_t i = 0; i < NSAVERS; i++) {
        const struct saver *s = &g_savers[i];
        WCHAR p[MAX_PATH]; DWORD n = 0;
        swprintf(p, MAX_PATH, L"%ls\\%ls", g_dir, s->file);
        CHECK(put(p, OLD, sizeof OLD - 1), "%s: old file", s->name);
        HANDLE h = CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        BOOL ok = s->save(p);
        CloseHandle(h);
        CHECK(!ok, "%s over a file held without sharing: success", s->name);
        CHECK(holds(p, OLD, sizeof OLD - 1), "%s changed a file held without sharing", s->name);
        CHECK(s->save(p), "%s: %#lx", s->name, (unsigned long)g_err);
        BYTE *b = slurp(p, &n);
        CHECK(b && n && !(n == sizeof OLD - 1 && !memcmp(b, OLD, n)), "%s: %lu bytes saved", s->name, (unsigned long)n);
        /* saved again it is the same file: nothing of a longer old one is left */
        BYTE *big = malloc(300000); memset(big, '\n', 300000);
        if (s->save != save_ini && s->save != save_efs) {
            DWORD n2 = 0; put(p, big, 300000);
            CHECK(s->save(p), "%s over a longer file: %#lx", s->name, (unsigned long)g_err);
            BYTE *b2 = slurp(p, &n2);
            CHECK(n2 == n, "%s over a longer file: %lu bytes, not %lu", s->name, (unsigned long)n2, (unsigned long)n);
            free(b2);
        }
        free(big); free(b);
        DeleteFileW(p);
    }
    WCHAR p[MAX_PATH];   /* read-only */
    swprintf(p, MAX_PATH, L"%ls\\ro.xml", g_dir);
    put(p, OLD, sizeof OLD - 1); SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY);
    CHECK(!save_xml(p) && g_err == 0x80070005, "save over a read-only file: %#lx", (unsigned long)g_err);
    CHECK(!WritePrivateProfileStringW(L"a", L"b", L"c", p) && GetLastError() == ERROR_ACCESS_DENIED, ".ini read-only");
    CHECK(holds(p, OLD, sizeof OLD - 1), "a read-only file changed");
    SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL); DeleteFileW(p);
}

/* the file never gets short on the way to its new content (what a killed program would leave) */
static volatile LONG g_stop, g_short, g_looks, g_least;
static WCHAR g_watch[MAX_PATH];
static DWORD WINAPI watcher(void *arg)
{
    while (!g_stop) {
        WIN32_FILE_ATTRIBUTE_DATA a;
        if (GetFileAttributesExW(g_watch, GetFileExInfoStandard, &a)) { g_looks++; if ((LONG)a.nFileSizeLow < g_least) g_short++; }
    }
    return 0;
}
static NTSTATUS (WINAPI *p_bsd)(HANDLE, BOOLEAN, ULONG, void *, ULONG, ULONG *);
static HANDLE g_bsd;
static void save_boot(int i) { UCHAR v = (UCHAR)(i % 30 + 1); ULONG n; CHECK(p_bsd(g_bsd, FALSE, 3 /* the menu's timeout */, &v, 1, &n) == 0, "RtlGetSetBootStatusData"); }
static void save_watched(int i) { CHECK(save_xml(g_watch), "save %d", i); }
static void never_short(const char *what, void (*save)(int))
{
    WIN32_FILE_ATTRIBUTE_DATA a = { 0 };
    save(0);
    CHECK(GetFileAttributesExW(g_watch, GetFileExInfoStandard, &a) && a.nFileSizeLow, "%s: saved", what);
    g_least = (LONG)a.nFileSizeLow; g_stop = g_short = g_looks = 0;
    HANDLE t = CreateThread(NULL, 0, watcher, NULL, 0, NULL);
    for (int i = 1; i < 300; i++) save(i);
    g_stop = 1; WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(g_looks > 0 && !g_short, "%s: the file was cut during a save (%ld of %ld looks)", what, g_short, g_looks);
}
static void test_never_short(void)
{
    swprintf(g_watch, MAX_PATH, L"%ls\\watch.xml", g_dir);
    never_short("IXMLDOMDocument::save", save_watched);
    DeleteFileW(g_watch);
    p_bsd = proc("ntdll", "RtlGetSetBootStatusData");
    CHECK(((NTSTATUS (WINAPI *)(void *))proc("ntdll", "RtlCreateBootStatusDataFile"))(NULL) == 0 &&
          ((NTSTATUS (WINAPI *)(HANDLE *))proc("ntdll", "RtlLockBootStatusData"))(&g_bsd) == 0, "boot status data");
    wcscpy(g_watch, L"C:\\windows\\bootstat.dat");
    never_short("bootstat.dat", save_boot);
    ((NTSTATUS (WINAPI *)(HANDLE))proc("ntdll", "RtlUnlockBootStatusData"))(g_bsd);
}

/* ---- full disk ---- */
static DWORD align4(DWORD n) { return (n + 3) & ~3u; }
static void avi_frames(IAVIFile *f, IAVIStream *s, int from, int n)
{
    static BYTE px[64 * 64 * 3];
    for (int i = from; i < from + n; i++) { memset(px, i + 1, sizeof px); AVIStreamWrite(s, i, 1, px, sizeof px, AVIIF_KEYFRAME, NULL, NULL); }
}
static HRESULT avi_make(const WCHAR *p, int frames, IAVIFile **out)
{
    HRESULT (WINAPI *open)(IAVIFile **, LPCWSTR, UINT, const CLSID *) = proc("avifil32", "AVIFileOpenW");
    IAVIFile *f = NULL; IAVIStream *s = NULL;
    HRESULT hr = open(&f, p, OF_CREATE | OF_WRITE, NULL);
    if (hr) return hr;
    AVISTREAMINFOW si; memset(&si, 0, sizeof si);
    si.fccType = streamtypeVIDEO; si.dwScale = 1; si.dwRate = 25; si.dwSuggestedBufferSize = 64 * 64 * 3; si.rcFrame.right = si.rcFrame.bottom = 64;
    BITMAPINFOHEADER bi = { sizeof bi, 64, 64, 1, 24, BI_RGB, 64 * 64 * 3 };
    hr = AVIFileCreateStreamW(f, &s, &si);
    if (!hr) hr = AVIStreamSetFormat(s, 0, &bi, sizeof bi);
    if (!hr) avi_frames(f, s, 0, frames);
    if (s) AVIStreamRelease(s);
    if (out) *out = f; else AVIFileRelease(f);
    return hr;
}
static DWORD cert_image(BYTE *pe, DWORD size)   /* the smallest PE32+ image ImageAddCertificate takes */
{
    memset(pe, 0, size);
    memcpy(pe, "MZ", 2); pe[0x3c] = 0x80; memcpy(pe + 0x80, "PE", 2);
    *(WORD *)(pe + 0x84) = 0x8664; *(WORD *)(pe + 0x86) = 1; *(WORD *)(pe + 0x94) = 0xf0; *(WORD *)(pe + 0x96) = 0x22;
    *(WORD *)(pe + 0x98) = 0x20b; *(DWORD *)(pe + 0x98 + 56) = 0x2000; *(DWORD *)(pe + 0x98 + 60) = 0x200;
    *(DWORD *)(pe + 0x98 + 64) = 0xDEADBEEF; *(WORD *)(pe + 0x98 + 68) = 3; *(DWORD *)(pe + 0x98 + 108) = 16;
    memcpy(pe + 0x188, ".text", 5);
    *(DWORD *)(pe + 0x188 + 8) = 0x200; *(DWORD *)(pe + 0x188 + 12) = 0x1000; *(DWORD *)(pe + 0x188 + 16) = 0x200; *(DWORD *)(pe + 0x188 + 20) = 0x200;
    return size;
}
static HANDLE open_profile(const WCHAR *p, DWORD create)
{
    struct { DWORD type; void *data; DWORD cb; } pr = { 1 /* PROFILE_FILENAME */, (void *)p, (DWORD)(wcslen(p) + 1) * 2 };
    HANDLE (WINAPI *open)(void *, DWORD, DWORD, DWORD) = proc("mscms", "OpenColorProfileW");
    return open(&pr, 2 /* PROFILE_READWRITE */, 1, create);
}
static BOOL close_profile(HANDLE h) { return ((BOOL (WINAPI *)(HANDLE))proc("mscms", "CloseColorProfile"))(h); }
/* IWMReaderAdvanced2::SaveFileAs: a copy of the file a reader has open */
typedef struct { const void *const *v; HANDLE opened; } WmCb;
static HRESULT WINAPI wm_qi(WmCb *c, REFIID r, void **o) { *o = c; return S_OK; }
static ULONG WINAPI wm_ref(WmCb *c) { return 2; }
static HRESULT WINAPI wm_status(WmCb *c, int st, HRESULT hr, int type, BYTE *v, void *ctx) { if (st == 1 /* WMT_OPENED */) SetEvent(c->opened); return S_OK; }
static HRESULT WINAPI wm_sample(WmCb *c, DWORD n, ULONGLONG t, ULONGLONG d, DWORD f, IUnknown *s, void *ctx) { return S_OK; }
DEFINE_GUID(IID_WmAdv2, 0xae14a945, 0xb90c, 0x4d0d, 0x91, 0x27, 0x80, 0xd6, 0x65, 0xf7, 0xd7, 0x3e);
static void test_full_wm(void)
{
    static const void *const vt[] = { wm_qi, wm_ref, wm_ref, wm_status, wm_sample };
    static BYTE wav[44 + 40000]; WCHAR in[MAX_PATH], out[MAX_PATH];
    WmCb cb = { vt, CreateEventW(NULL, TRUE, FALSE, NULL) };
    void **r = NULL, **a = NULL;
    memcpy(wav, "RIFF", 4); *(DWORD *)(wav + 4) = sizeof wav - 8; memcpy(wav + 8, "WAVEfmt ", 8); *(DWORD *)(wav + 16) = 16;
    *(WORD *)(wav + 20) = 1; *(WORD *)(wav + 22) = 1; *(DWORD *)(wav + 24) = 8000; *(DWORD *)(wav + 28) = 16000; *(WORD *)(wav + 32) = 2;
    *(WORD *)(wav + 34) = 16; memcpy(wav + 36, "data", 4); *(DWORD *)(wav + 40) = 40000;
    swprintf(in, MAX_PATH, L"%ls\\in.wav", g_dir); swprintf(out, MAX_PATH, L"%ls\\out.wav", g_full);
    CHECK(put(in, wav, sizeof wav) && put(out, OLD, sizeof OLD - 1), "wav files");
    CHECK(((HRESULT (WINAPI *)(void *, DWORD, void **))proc("wmvcore", "WMCreateReader"))(NULL, 0, (void **)&r) == S_OK, "WMCreateReader");
    if (!r) return;
    void **v = *(void ***)r;
    CHECK(((HRESULT (WINAPI *)(void *, LPCWSTR, void *, void *))v[3])(r, in, &cb, NULL) == S_OK && WaitForSingleObject(cb.opened, 10000) == WAIT_OBJECT_0, "IWMReader::Open");
    CHECK(IUnknown_QueryInterface((IUnknown *)r, &IID_WmAdv2, (void **)&a) == S_OK, "IWMReaderAdvanced2");
    if (a) {
        HRESULT (WINAPI *save)(void *, LPCWSTR) = (void *)(*(void ***)a)[28];
        fill_disk();
        HRESULT hr = save(a, out);
        free_disk();
        HANDLE h = CreateFileW(out, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        HRESULT held = save(a, out);
        CloseHandle(h);
        CHECK(FAILED(held) && holds(out, OLD, sizeof OLD - 1), "SaveFileAs over a file held without sharing: %#lx", (unsigned long)held);
        CHECK(FAILED(hr) && holds(out, OLD, sizeof OLD - 1), "SaveFileAs on a full disk: %#lx, or the old file is lost", (unsigned long)hr);
        CHECK(save(a, out) == S_OK && holds(out, wav, sizeof wav), "SaveFileAs");
        static BYTE big[60000];
        put(out, big, sizeof big);
        CHECK(save(a, out) == S_OK && holds(out, wav, sizeof wav), "SaveFileAs over a longer file");
        IUnknown_Release((IUnknown *)a);
    }
    ((HRESULT (WINAPI *)(void *))v[4])(r);
    IUnknown_Release((IUnknown *)r); DeleteFileW(in); DeleteFileW(out);
}
static void test_full(void)
{
    WCHAR p[MAX_PATH]; DWORD n = 0;
    for (size_t i = 0; i < NSAVERS; i++) {
        const struct saver *s = &g_savers[i];
        if (!s->full) continue;
        swprintf(p, MAX_PATH, L"%ls\\%ls", g_full, s->file);
        DeleteFileW(p);
        CHECK(s->save(p), "%s: %#lx", s->name, (unsigned long)g_err);
        free(slurp(p, &n));
        CHECK(n > 4096, "%s: %lu bytes fit into the old file's page", s->name, (unsigned long)n);
        CHECK(put(p, OLD, sizeof OLD - 1), "%s: old file", s->name);
        fill_disk();
        BOOL ok = s->save(p);
        free_disk();
        CHECK(!ok, "%s on a full disk: success", s->name);
        CHECK(holds(p, OLD, sizeof OLD - 1), "%s on a full disk: the old file is lost", s->name);
        if (s->save == save_ini) CHECK(g_err == ERROR_DISK_FULL, "WritePrivateProfileStringW on a full disk: error %lu", (unsigned long)g_err);
        CHECK(s->save(p), "%s with space again: %#lx", s->name, (unsigned long)g_err);
        DeleteFileW(p);
    }

    /* a colour profile: written when it closes */
    BOOL (WINAPI *setsize)(HANDLE, DWORD, DWORD) = proc("mscms", "SetColorProfileElementSize");
    swprintf(p, MAX_PATH, L"%ls\\c.icm", g_full);
    HANDLE h = open_profile(p, CREATE_NEW);
    CHECK(h && close_profile(h), "new profile");
    BYTE *b = slurp(p, &n);
    h = open_profile(p, OPEN_EXISTING);
    CHECK(h && setsize(h, 0x54657374, 60000), "SetColorProfileElementSize");
    fill_disk();
    SetLastError(0xDEADBEEF);
    BOOL ok = close_profile(h);
    DWORD ge = GetLastError();
    free_disk();
    /* TRUE, the last error kept: win26100 sweep152 q1440.misc.CloseColorProfile.full_volume */
    CHECK(ok == TRUE && ge == 0xDEADBEEF, "CloseColorProfile on a full disk: %d, error %lu", ok, (unsigned long)ge);
    CHECK(b && n && holds(p, b, n), "CloseColorProfile on a full disk: the old profile is lost");
    free(b); DeleteFileW(p);

    /* AVIFile: frames added to a file that is there, and IPersistFile::Save over another file */
    HRESULT (WINAPI *aopen)(IAVIFile **, LPCWSTR, UINT, const CLSID *) = proc("avifil32", "AVIFileOpenW");
    IAVIFile *f = NULL; IAVIStream *s = NULL; IPersistFile *pf = NULL;
    AVIFileInit();
    swprintf(p, MAX_PATH, L"%ls\\v.avi", g_full);
    CHECK(avi_make(p, 3, NULL) == 0, "AVI file");
    b = slurp(p, &n);
    CHECK(n > 3 * 64 * 64 * 3, "AVI file of %lu bytes", (unsigned long)n);
    CHECK(aopen(&f, p, OF_READWRITE, NULL) == 0 && AVIFileGetStream(f, &s, streamtypeVIDEO, 0) == 0, "AVIFileOpen OF_READWRITE");
    if (s) { avi_frames(f, s, 3, 6); AVIStreamRelease(s); }
    fill_disk();
    if (f) AVIFileRelease(f);
    free_disk();
    CHECK(b && holds(p, b, n), "AVI frames added on a full disk: the old file is damaged");
    free(b); DeleteFileW(p);
    WCHAR src[MAX_PATH]; swprintf(src, MAX_PATH, L"%ls\\src.avi", g_dir);
    f = NULL;
    CHECK(avi_make(src, 3, &f) == 0, "AVI source");
    if (f && f->lpVtbl->QueryInterface(f, &IID_IPersistFile, (void **)&pf) == S_OK) {
        put(p, OLD, sizeof OLD - 1);
        fill_disk();
        HRESULT hr = IPersistFile_Save(pf, p, FALSE);
        free_disk();
        CHECK(FAILED(hr), "AVI IPersistFile::Save on a full disk: %#lx", (unsigned long)hr);
        CHECK(holds(p, OLD, sizeof OLD - 1), "AVI IPersistFile::Save on a full disk: the old file is lost");
        IPersistFile_Release(pf);
    } else CHECK(0, "AVI IPersistFile");
    if (f) AVIFileRelease(f);
    AVIFileExit(); DeleteFileW(p); DeleteFileW(src);

    /* a certificate added to an image */
    BOOL (WINAPI *add)(HANDLE, void *, DWORD *) = proc("imagehlp", "ImageAddCertificate");
    static BYTE pe[1024]; static struct { DWORD len; WORD rev, type; BYTE d[30000]; } cert;
    DWORD idx = 0;
    cert.len = align4(sizeof cert); cert.rev = 0x200; cert.type = 2; memset(cert.d, 0x5a, sizeof cert.d);
    cert_image(pe, sizeof pe);
    swprintf(p, MAX_PATH, L"%ls\\signed.exe", g_full);
    put(p, pe, sizeof pe);
    h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    fill_disk();
    ok = gle(add(h, &cert, &idx));
    free_disk();
    CHECK(!ok && g_err == ERROR_DISK_FULL, "ImageAddCertificate on a full disk: %d, error %lu", ok, (unsigned long)g_err);
    CHECK(gle(add(h, &cert, &idx)), "ImageAddCertificate with space again: %lu", (unsigned long)g_err);
    CloseHandle(h);
    cert_image(pe, sizeof pe); put(p, pe, sizeof pe);
    h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    fill_disk(); add(h, &cert, &idx); free_disk();
    CloseHandle(h);
    CHECK(holds(p, pe, sizeof pe), "ImageAddCertificate on a full disk changed the image");
    DeleteFileW(p);

    /* the backup of an event log */
    HANDLE ev = OpenEventLogW(NULL, L"Application"), src_h = RegisterEventSourceW(NULL, L"FileSaves");
    LPCWSTR str = L"an event";
    CHECK(ev && src_h && ReportEventW(src_h, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, &str, NULL), "ReportEvent");
    swprintf(p, MAX_PATH, L"%ls\\app.evt", g_full);
    fill_disk();
    ok = gle(BackupEventLogW(ev, p));
    free_disk();
    CHECK(!ok && g_err == ERROR_DISK_FULL, "BackupEventLog on a full disk: %d, error %lu", ok, (unsigned long)g_err);
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES, "BackupEventLog on a full disk left a half backup");
    CHECK(gle(BackupEventLogW(ev, p)), "BackupEventLog with space again: %lu", (unsigned long)g_err);
    DeregisterEventSource(src_h); CloseEventLog(ev); DeleteFileW(p);
}

/* ---- processes ---- */
static HANDLE spawn(const WCHAR *args)
{
    WCHAR exe[MAX_PATH], cmd[2 * MAX_PATH + 64];
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, 2 * MAX_PATH + 64, L"\"%ls\" %ls", exe, args);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess");
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static void finish(HANDLE p, const char *what)
{
    DWORD rc = 99;
    CHECK(WaitForSingleObject(p, 60000) == WAIT_OBJECT_0 && GetExitCodeProcess(p, &rc) && rc == 0, "%s: exit code %lu", what, (unsigned long)rc);
    CloseHandle(p);
}
#define KEYS 200
static int child_keys(int me, const WCHAR *ini)
{
    HANDLE go = OpenEventW(SYNCHRONIZE, FALSE, L"FileSavesGo"), up = OpenSemaphoreW(SEMAPHORE_MODIFY_STATE, FALSE, L"FileSavesUp");
    int bad = 0;
    ReleaseSemaphore(up, 1, NULL);
    WaitForSingleObject(go, 30000);
    for (int i = 0; i < KEYS; i++) {
        WCHAR k[32]; swprintf(k, 32, L"p%d_%d", me, i);
        bad += !WritePrivateProfileStringW(L"s", k, k, ini);
    }
    return bad;
}
static BOOL g_locked_ok;
static DWORD WINAPI locked_writer(void *ini) { g_locked_ok = WritePrivateProfileStringW(L"s", L"new", L"1", ini); return 0; }
static void test_ini(void)
{
    WCHAR ini[MAX_PATH], a[MAX_PATH + 32], v[64];
    swprintf(ini, MAX_PATH, L"%ls\\two.ini", g_dir);
    CHECK(WritePrivateProfileStringW(L"first", L"keep", L"kept", ini), "first key");
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, L"FileSavesGo"), up = CreateSemaphoreW(NULL, 0, 2, L"FileSavesUp"), pr[2];
    for (int i = 0; i < 2; i++) { swprintf(a, MAX_PATH + 32, L"keys %d \"%ls\"", i, ini); pr[i] = spawn(a); }
    for (int i = 0; i < 2; i++) CHECK(WaitForSingleObject(up, 30000) == WAIT_OBJECT_0, "child %d", i);
    SetEvent(go);
    int lost_read = 0;   /* a reader meanwhile */
    while (WaitForMultipleObjects(2, pr, TRUE, 0) == WAIT_TIMEOUT) {
        GetPrivateProfileStringW(L"first", L"keep", L"", v, 64, ini);
        lost_read += wcscmp(v, L"kept") != 0;
    }
    for (int i = 0; i < 2; i++) finish(pr[i], "keys");
    CHECK(!lost_read, "%d reads during the writes did not find a key that is always there", lost_read);
    int lost = 0;
    for (int m = 0; m < 2; m++) for (int i = 0; i < KEYS; i++) {
        WCHAR k[32]; swprintf(k, 32, L"p%d_%d", m, i);
        GetPrivateProfileStringW(L"s", k, L"", v, 64, ini);
        lost += wcscmp(v, k) != 0;
    }
    CHECK(!lost, "two processes writing one .ini: %d of %d keys lost", lost, 2 * KEYS);
    CloseHandle(go); CloseHandle(up); DeleteFileW(ini);

    /* a range another handle locked: the content cannot be read, so it must not be written either */
    static char big[20000]; DWORD n = 0;
    n = (DWORD)sprintf(big, "[s]\r\n");
    while (n < 19000) n += (DWORD)sprintf(big + n, "key%lu=value\r\n", (unsigned long)n);
    CHECK(put(ini, big, n), "a big .ini");
    HANDLE h = CreateFileW(ini, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(LockFile(h, 15000, 0, 100, 0), "LockFile");
    /* it waits, then writes: win26100 sweep152 q1440.misc.WritePrivateProfileStringW.another_handle.* */
    HANDLE t = CreateThread(NULL, 0, locked_writer, ini, 0, NULL);
    CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT, "WritePrivateProfileString with a range of the file locked: no wait");
    UnlockFile(h, 15000, 0, 100, 0); CloseHandle(h);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && g_locked_ok == TRUE, "WritePrivateProfileString once the range is free");
    CloseHandle(t);
    memcpy(big + n, "new=1\r\n", 7);
    CHECK(holds(ini, big, n + 7), "WritePrivateProfileString with a range of the file locked: content lost");
    DeleteFileW(ini);

    CHECK(!WritePrivateProfileStringW(L"s", L"k", L"v", L"NUL") && GetLastError() == ERROR_INVALID_PARAMETER, "WritePrivateProfileString to NUL");

    /* same size, same write time (SetFileTime): still the new value */
    put(ini, "[s]\r\nk=1\r\n", 10);
    FILETIME c, ac, w;
    h = CreateFileW(ini, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(GetFileTime(h, &c, &ac, &w) && SetFileTime(h, NULL, NULL, &w), "SetFileTime");   /* (a multiple of 100 ns) */
    CloseHandle(h);
    Sleep(60);   /* (old enough to be remembered) */
    GetPrivateProfileStringW(L"s", L"k", L"", v, 64, ini);
    CHECK(!wcscmp(v, L"1"), "first value");
    h = CreateFileW(ini, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    SetFilePointer(h, 7, NULL, FILE_BEGIN);
    CHECK(WriteFile(h, "2", 1, &n, NULL) && SetFileTime(h, NULL, NULL, &w), "second value");
    CloseHandle(h);
    GetPrivateProfileStringW(L"s", L"k", L"", v, 64, ini);
    CHECK(!wcscmp(v, L"2"), "a changed .ini with its old write time: old value %ls", v);
    DeleteFileW(ini);
}

/* ---- two processes save one file at the same moment: it holds one of the two documents, whole ---- */
#define DOCS 400
static WCHAR g_docs[3][100008];
static void make_docs(void)   /* 0: the file before; 1 differs from it from character 10 on, 2 from 50000 on */
{
    for (int d = 0; d < 3; d++) {
        wcscpy(g_docs[d], L"<r>");
        for (int i = 3; i < 100000; i++) g_docs[d][i] = d == 1 && i >= 10 ? 'b' : d == 2 && i >= 50000 ? 'c' : 'a';
        wcscpy(g_docs[d] + 100000, L"</r>");
    }
}
static IXMLDOMDocument *load_doc(int d)
{
    IXMLDOMDocument *x = NULL; VARIANT_BOOL ok = 0;
    BSTR b = SysAllocString(g_docs[d]);
    CHECK(CoCreateInstance(&CLSID_DOM60, NULL, CLSCTX_INPROC_SERVER, &IID_DOM, (void **)&x) == S_OK && IXMLDOMDocument_loadXML(x, b, &ok) == S_OK && ok, "document %d", d);
    SysFreeString(b);
    return x;
}
static HRESULT save_doc(IXMLDOMDocument *x, const WCHAR *path)
{
    VARIANT v; v.vt = VT_BSTR; v.bstrVal = SysAllocString(path);
    HRESULT hr = IXMLDOMDocument_save(x, v);
    SysFreeString(v.bstrVal);
    return hr;
}
static HANDLE doc_event(int d, BOOL go) { WCHAR n[40]; swprintf(n, 40, L"FileSavesDoc%d%d", d, go); return CreateEventW(NULL, FALSE, FALSE, n); }
static int child_docs(int d, const WCHAR *path)
{
    HANDLE go = doc_event(d, TRUE), done = doc_event(d, FALSE);
    int bad = 0;
    CoInitialize(NULL); make_docs();
    IXMLDOMDocument *x = load_doc(d);
    SetEvent(done);
    for (int i = 0; i < DOCS; i++) {
        if (WaitForSingleObject(go, 30000) != WAIT_OBJECT_0) return 2;
        bad += save_doc(x, path) != S_OK;
        SetEvent(done);
    }
    return bad != 0;
}
static void test_docs(void)
{
    WCHAR f[MAX_PATH], a[MAX_PATH + 32]; HANDLE pr[2], go[2], done[2]; BYTE *whole[3]; DWORD len[3]; int mixed = 0;
    swprintf(f, MAX_PATH, L"%ls\\docs.xml", g_dir);
    make_docs();
    for (int d = 0; d < 3; d++) {
        IXMLDOMDocument *x = load_doc(d);
        CHECK(save_doc(x, f) == S_OK, "document %d", d);
        whole[d] = slurp(f, &len[d]); IXMLDOMDocument_Release(x);
    }
    for (int i = 0; i < 2; i++) {
        go[i] = doc_event(i + 1, TRUE); done[i] = doc_event(i + 1, FALSE);
        swprintf(a, MAX_PATH + 32, L"docs %d \"%ls\"", i + 1, f); pr[i] = spawn(a);
    }
    CHECK(WaitForMultipleObjects(2, done, TRUE, 30000) == WAIT_OBJECT_0, "the two processes");
    for (int i = 0; i < DOCS; i++) {
        put(f, whole[0], len[0]);
        SetEvent(go[i & 1]); SetEvent(go[!(i & 1)]);
        if (WaitForMultipleObjects(2, done, TRUE, 30000) != WAIT_OBJECT_0) { CHECK(0, "round %d", i); break; }
        mixed += !holds(f, whole[1], len[1]) && !holds(f, whole[2], len[2]);
    }
    CHECK(!mixed, "two processes saved one file: %d of %d times a mix of both documents", mixed, DOCS);
    for (int i = 0; i < 2; i++) { finish(pr[i], "docs"); CloseHandle(go[i]); CloseHandle(done[i]); }
    for (int d = 0; d < 3; d++) free(whole[d]);
    DeleteFileW(f);
}

/* ---- a program of this system holds an flock on the files ---- */
static void test_native(const WCHAR *dir)
{
    WCHAR ini[MAX_PATH], xml[MAX_PATH], p[MAX_PATH], v[64]; ULONGLONG t;
    swprintf(ini, MAX_PATH, L"%ls\\held.ini", dir); swprintf(xml, MAX_PATH, L"%ls\\held.xml", dir);
    t = GetTickCount64();
    GetPrivateProfileStringW(L"old", L"keep", L"", v, 64, ini);
    t = GetTickCount64() - t;
    CHECK(!wcscmp(v, L"1") && t < 2000, "a read of an .ini another program holds: '%ls' after %lu ms", v, (unsigned long)t);
    t = GetTickCount64();
    BOOL ok = gle(WritePrivateProfileStringW(L"old", L"keep", L"2", ini));
    t = GetTickCount64() - t;
    CHECK(!ok && g_err == ERROR_SHARING_VIOLATION && t < 4000, "a write to it: %d, error %lu after %lu ms", ok, (unsigned long)g_err, (unsigned long)t);
    t = GetTickCount64();
    ok = save_xml(xml);
    t = GetTickCount64() - t;
    CHECK(!ok && g_err == 0x80070020 && t < 4000, "a save over such a file: %#lx after %lu ms", (unsigned long)g_err, (unsigned long)t);
    CHECK(holds(ini, OLD, sizeof OLD - 1) && holds(xml, OLD, sizeof OLD - 1), "files held by another program changed");
    swprintf(p, MAX_PATH, L"%ls\\release", dir); put(p, "", 0);
    for (int i = 0; i < 100 && !(ok = WritePrivateProfileStringW(L"old", L"keep", L"2", ini)); i++) Sleep(20);
    CHECK(ok && save_xml(xml), "saves once the files are free");
    GetPrivateProfileStringW(L"old", L"keep", L"", v, 64, ini);
    CHECK(!wcscmp(v, L"2"), "the new value: '%ls'", v);
    swprintf(p, MAX_PATH, L"%ls\\writeonly.xml", dir);
    CHECK(save_xml(p), "save over a write-only file: %#lx", (unsigned long)g_err);
}

/* what opens a file by its name to write it anew leaves alone a file that is open without FILE_SHARE_WRITE, and the target of
 * a directory's link (CREATE_ALWAYS is refused for both; opening a file to append to it goes through the link) */
static BOOL empties(int c, const WCHAR *q)
{
    static HRESULT (WINAPI *aopen)(IAVIFile **, LPCWSTR, UINT, const CLSID *);
    static HRESULT (WINAPI *mf)(int, int, int, LPCWSTR, IUnknown **);
    static void *(__cdecl *dump[2])(void *, const char *), *(__cdecl *dead)(int, int), (__cdecl *dclose)(void *), (__cdecl *pclose)(void *);
    if (!aopen) {
        aopen = proc("avifil32", "AVIFileOpenW"); mf = proc("mfplat", "MFCreateFile");
        dump[0] = proc("wpcap", "pcap_dump_open"); dump[1] = proc("wpcap", "pcap_dump_open_append");
        dead = proc("wpcap", "pcap_open_dead"); dclose = proc("wpcap", "pcap_dump_close"); pclose = proc("wpcap", "pcap_close");
    }
    if (c == 0) { IAVIFile *f = NULL; BOOL ok = hres(aopen(&f, q, OF_CREATE | OF_WRITE, NULL)); if (f) AVIFileRelease(f); return ok; }
    if (c > 5) {   /* the same object's IPersistFile: OF_CREATE without OF_WRITE, Save */
        IAVIFile *f = NULL; IPersistFile *pf = NULL; WCHAR s[MAX_PATH]; BOOL ok = FALSE;
        swprintf(s, MAX_PATH, L"%ls\\src.avi", g_dir);
        if (!avi_make(s, 3, &f) && !f->lpVtbl->QueryInterface(f, &IID_IPersistFile, (void **)&pf)) {
            ok = hres(c == 6 ? IPersistFile_Load(pf, q, OF_CREATE) : IPersistFile_Save(pf, q, FALSE));
            IPersistFile_Release(pf);
        }
        if (f) AVIFileRelease(f);
        DeleteFileW(s);
        return ok;
    }
    if (c < 4) {   /* MF_OPENMODE_RESET_IF_EXIST, MF_OPENMODE_DELETE_IF_EXIST for writing; the latter for reading and writing */
        IUnknown *b = NULL; BOOL ok = hres(mf(c == 3 ? 3 : 2, c == 1 ? 2 : 4, 0, q, &b));
        if (b) IUnknown_Release(b);
        return ok;
    }
    char a[MAX_PATH]; void *p = dead(1, 65535), *d;
    WideCharToMultiByte(CP_ACP, 0, q, -1, a, MAX_PATH, NULL, NULL);
    if ((d = dump[c - 4](p, a))) dclose(d);
    pclose(p);
    return d != NULL;
}
static void test_emptied(void)
{
    static const char *const names[] = { "AVIFileOpen OF_CREATE", "MFCreateFile reset", "MFCreateFile delete", "MFCreateFile delete, read and write", "pcap_dump_open", "pcap_dump_open_append", "AVI Load OF_CREATE", "AVI Save" };
    static const DWORD cap[] = { 0xA1B2C3D4, 0x00040002, 0, 0, 65535, 1 };   /* what may be appended to */
    WCHAR q[MAX_PATH], l[MAX_PATH], dot[MAX_PATH]; IAVIFile *f = NULL;
    AVIFileInit();
    swprintf(q, MAX_PATH, L"%ls\\held.avi", g_dir); swprintf(l, MAX_PATH, L"%ls\\link.avi", g_dir);
    for (int c = 0; c < 8; c++) {
        const void *old = c == 5 ? (const void *)cap : OLD; const DWORD len = c == 5 ? sizeof cap : sizeof OLD - 1;
        CHECK(put(q, old, len), "%s: old file", names[c]);
        HANDLE h = CreateFileW(q, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        BOOL ok = empties(c, q);
        CHECK(!ok && holds(q, old, len), "%s over a file open without FILE_SHARE_WRITE: %s, old content %s", names[c], ok ? "done" : "refused", holds(q, old, len) ? "kept" : "gone");
        CloseHandle(h);
        CHECK(put(q, old, len) && CreateSymbolicLinkW(l, L"held.avi", 3), "%s: link", names[c]);
        ok = empties(c, l);
        CHECK(ok == (c == 5) && holds(q, old, len), "%s over a directory's link to a file: %s, old content %s", names[c], ok ? "done" : "refused", holds(q, old, len) ? "kept" : "gone");
        CHECK(GetFileAttributesW(l) != INVALID_FILE_ATTRIBUTES, "%s: the link is gone", names[c]);
        RemoveDirectoryW(l); DeleteFileW(l);
        /* a name that ends in a dot is another file than the one without */
        swprintf(dot, MAX_PATH, L"\\\\?\\%ls.", q);
        CHECK(put(q, old, len) && put(dot, old, len), "%s: held.avi and held.avi.", names[c]);
        ok = empties(c, dot);
        CHECK(ok && (c == 5 || !holds(dot, old, len)) && holds(q, old, len), "%s of held.avi.: %d, content of held.avi %s", names[c], ok, holds(q, old, len) ? "kept" : "gone");
        CHECK(DeleteFileW(dot), "%s: held.avi. is gone", names[c]);
        CHECK(empties(c, q) && (c == 5 || !holds(q, old, len)), "%s over a file nobody holds", names[c]);
        DeleteFileW(q);
    }
    /* opened for writing, not to be written anew: through the link as before */
    HRESULT (WINAPI *aopen)(IAVIFile **, LPCWSTR, UINT, const CLSID *) = proc("avifil32", "AVIFileOpenW");
    CHECK(!avi_make(q, 3, NULL) && CreateSymbolicLinkW(l, L"held.avi", 3), "AVI file and link");
    HRESULT hr = aopen(&f, l, OF_READWRITE, NULL);
    CHECK(hr == S_OK && f, "AVIFileOpen OF_READWRITE through a directory's link: %#lx", (unsigned long)hr);
    if (f) AVIFileRelease(f);
    RemoveDirectoryW(l); DeleteFileW(q);
    CHECK(empties(0, L"NUL") && empties(4, L"NUL") && empties(5, L"NUL"), "AVIFileOpen OF_CREATE %d, pcap_dump_open %d, pcap_dump_open_append %d of NUL", empties(0, L"NUL"), empties(4, L"NUL"), empties(5, L"NUL"));
    if (sizeof(void *) == 4) for (int c = 0; c < 8; c++) {   /* two folders for a 32-bit process, two files */
        static const WCHAR nat[] = L"C:\\windows\\sysnative\\fs1440.avi", wow[] = L"C:\\windows\\syswow64\\fs1440.avi";
        const void *old = c == 5 ? (const void *)cap : OLD; const DWORD len = c == 5 ? sizeof cap : sizeof OLD - 1;
        CHECK(put(nat, old, len) && put(wow, old, len), "%s: files", names[c]);
        BOOL ok = empties(c, nat);
        CHECK(ok && (c == 5 || !holds(nat, old, len)) && holds(wow, old, len), "%s in sysnative: %d, the file in SysWOW64 %s", names[c], ok, holds(wow, old, len) ? "kept" : "gone");
        DeleteFileW(nat); DeleteFileW(wow);
    }
}
/* no stream, then no descriptor of the C runtime is left: a file is not emptied by an open that fails */
static void test_crt_full(void)
{
    static const char *const dll[] = { "msvcrt", "ucrtbase" };
    static void *f[9000]; static int d[9000];
    WCHAR q[MAX_PATH]; char a[MAX_PATH];
    swprintf(q, MAX_PATH, L"%ls\\crt.txt", g_dir);
    WideCharToMultiByte(CP_ACP, 0, q, -1, a, MAX_PATH, NULL, NULL);
    for (int c = 0; c < 2; c++) {
        void *(__cdecl *open_f)(const char *, const char *) = proc(dll[c], "fopen");
        int (__cdecl *close_f)(void *) = proc(dll[c], "fclose"), (__cdecl *open_d)(const char *, int, ...) = proc(dll[c], "_open"), (__cdecl *close_d)(int) = proc(dll[c], "_close");
        int n = 0;
        CHECK(put(q, OLD, sizeof OLD - 1), "old file");
        while (n < 9000 && (f[n] = open_f("NUL", "r"))) n++;
        void *w = open_f(a, "w");
        CHECK(n < 9000 && !w && holds(q, OLD, sizeof OLD - 1), "%s: %d streams, then fopen w: %s, old content %s", dll[c], n, w ? "done" : "refused", holds(q, OLD, sizeof OLD - 1) ? "kept" : "gone");
        if (w) close_f(w);
        if (n) close_f(f[--n]);
        w = open_f(a, "w");
        CHECK(w && holds(q, "", 0), "%s: fopen w with one stream free", dll[c]);
        if (w) close_f(w);
        while (n) close_f(f[--n]);
        CHECK(put(q, OLD, sizeof OLD - 1), "old file");
        while (n < 9000 && (d[n] = open_d("NUL", 0)) >= 0) n++;
        w = open_f(a, "w");
        int e = open_d(a, 0x201 /* _O_WRONLY | _O_TRUNC */);
        CHECK(n < 9000 && !w && e < 0 && holds(q, OLD, sizeof OLD - 1), "%s: %d descriptors, then fopen w, _open _O_TRUNC: %s, old content %s", dll[c], n, w || e >= 0 ? "done" : "refused", holds(q, OLD, sizeof OLD - 1) ? "kept" : "gone");
        if (w) close_f(w);
        if (e >= 0) close_d(e);
        if (n) close_d(d[--n]);
        e = open_d(a, 0x201);
        CHECK(e >= 0 && holds(q, "", 0), "%s: _open _O_TRUNC with one descriptor free", dll[c]);
        if (e >= 0) close_d(e);
        while (n) close_d(d[--n]);
    }
    DeleteFileW(q);
}
/* a program's hook on NtCreateFile (a mod, a copy protection) that uses the C runtime while its fopen is on the way */
typedef LONG (WINAPI *create_t)(HANDLE *, ACCESS_MASK, void *, void *, void *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
static BYTE *g_nt, g_head[5], g_jump[5];
static void (*g_nested)(void);
static LONG WINAPI hook_create(HANDLE *h, ACCESS_MASK a, void *oa, void *io, void *size, ULONG attr, ULONG share, ULONG disp, ULONG opt, void *ea, ULONG n)
{
    void (*nested)(void) = g_nested;
    memcpy(g_nt, g_head, 5);
    g_nested = NULL;
    if (nested) nested();
    LONG st = ((create_t)g_nt)(h, a, oa, io, size, attr, share, disp, opt, ea, n);
    memcpy(g_nt, g_jump, 5);
    return st;
}
static BOOL hook(void)
{
    HMODULE nt = GetModuleHandleA("ntdll");
    BYTE *page = NULL; const void *to = (void *)hook_create; DWORD old;
    g_nt = proc("ntdll", "NtCreateFile");
    ULONG_PTR at = ((ULONG_PTR)nt + ((IMAGE_NT_HEADERS *)((BYTE *)nt + ((IMAGE_DOS_HEADER *)nt)->e_lfanew))->OptionalHeader.SizeOfImage + 0xFFFF) & ~(ULONG_PTR)0xFFFF;
    for (int i = 0; i < 4096 && !page; i++) page = VirtualAlloc(sizeof(void *) == 4 ? NULL : (void *)(at + i * (ULONG_PTR)0x10000), 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);   /* in reach of a jump */
    if (!page || !VirtualProtect(g_nt, 5, PAGE_EXECUTE_READWRITE, &old)) return FALSE;
    if (sizeof(void *) == 8) { memcpy(page, "\xFF\x25\0\0\0\0", 6); memcpy(page + 6, &to, 8); }
    else { INT32 rel = (INT32)((ULONG_PTR)to - (ULONG_PTR)page - 5); page[0] = 0xE9; memcpy(page + 1, &rel, 4); }
    memcpy(g_head, g_nt, 5);
    INT32 rel = (INT32)((ULONG_PTR)page - (ULONG_PTR)g_nt - 5);
    g_jump[0] = 0xE9; memcpy(g_jump + 1, &rel, 4);
    memcpy(g_nt, g_jump, 5);
    return TRUE;
}
static void *(__cdecl *n_fopen)(const char *, const char *);
static int (__cdecl *n_open)(const char *, int, ...), (__cdecl *n_all)(void);
static char g_log[MAX_PATH]; static void *n_file; static int n_fd;
static void nested_fopen(void) { n_file = n_fopen(g_log, "w"); }
static void nested_open(void) { n_fd = n_open(g_log, 0x8301 /* _O_BINARY | _O_CREAT | _O_TRUNC | _O_WRONLY */, 0600); }
static void nested_all(void) { n_all(); nested_fopen(); }
static jmp_buf g_out;
static void __cdecl jump_out(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned line, uintptr_t r) { (void)e; (void)f; (void)file; (void)line; (void)r; longjmp(g_out, 1); }
static void test_crt_nested(void)
{
    static const char *const dll[] = { "msvcrt", "ucrtbase" };
    WCHAR q[MAX_PATH], l[MAX_PATH]; char a[MAX_PATH];
    swprintf(q, MAX_PATH, L"%ls\\save.dat", g_dir); swprintf(l, MAX_PATH, L"%ls\\mod.log", g_dir);
    WideCharToMultiByte(CP_ACP, 0, q, -1, a, MAX_PATH, NULL, NULL); WideCharToMultiByte(CP_ACP, 0, l, -1, g_log, MAX_PATH, NULL, NULL);
    if (!hook()) { CHECK(0, "no hook"); return; }
    void *(__cdecl *set_ip)(void *) = proc("ucrtbase", "_set_invalid_parameter_handler");
    for (int c = 0; c < 2; c++) {
        int (__cdecl *close_f)(void *) = proc(dll[c], "fclose"), (__cdecl *puts_f)(const char *, void *) = proc(dll[c], "fputs");
        int (__cdecl *close_d)(int) = proc(dll[c], "_close"), (__cdecl *write_d)(int, const void *, unsigned) = proc(dll[c], "_write");
        void *(__cdecl *open_s)(const char *, const char *, int) = proc(dll[c], "_fsopen");
        n_fopen = proc(dll[c], "fopen"); n_open = proc(dll[c], "_open"); n_all = proc(dll[c], "_fcloseall");
        for (int all = 0; all < 2; all++) {   /* the hook opens its log; closes all streams first */
            n_file = NULL;
            g_nested = all ? nested_all : nested_fopen;
            void *f = n_fopen(a, "w");
            CHECK(f && n_file && f != n_file && !g_nested, "%s: fopen %p, in the hook %p%s", dll[c], f, n_file, all ? " after _fcloseall" : "");
            if (n_file) puts_f("log", n_file);
            if (f) { puts_f("save", f); close_f(f); }
            if (n_file && n_file != f) close_f(n_file);
            CHECK(holds(q, "save", 4) && holds(l, "log", 3), "%s: the file of fopen %s, the one of the hook %s%s", dll[c], holds(q, "save", 4) ? "right" : "wrong", holds(l, "log", 3) ? "right" : "wrong", all ? " after _fcloseall" : "");
        }
        n_fd = -1;
        g_nested = nested_open;
        int d = n_open(a, 0x8301, 0600);
        CHECK(d >= 0 && n_fd >= 0 && d != n_fd, "%s: _open %d, in the hook %d", dll[c], d, n_fd);
        if (n_fd >= 0) write_d(n_fd, "log", 3);
        if (d >= 0) { write_d(d, "SAVE", 4); close_d(d); }
        if (n_fd >= 0 && n_fd != d) close_d(n_fd);
        CHECK(holds(q, "SAVE", 4) && holds(l, "log", 3), "%s: the file of _open %s, the one of the hook %s", dll[c], holds(q, "SAVE", 4) ? "right" : "wrong", holds(l, "log", 3) ? "right" : "wrong");
        /* an open that a longjmp out of the invalid-parameter handler leaves gives its stream back */
        void *old = set_ip((void *)jump_out);
        static volatile int n;
        for (n = 0; n < 600; n++) if (!setjmp(g_out)) open_s(a, "w", 0x99);
        set_ip(old);
        void *f = n_fopen(a, "r");
        CHECK(f, "%s: no stream is left after 600 calls of _fsopen left by longjmp", dll[c]);
        if (f) close_f(f);
    }
    memcpy(g_nt, g_head, 5);
    DeleteFileW(q); DeleteFileW(l);
}
/* standard output is a file, the console a terminal (tests/file_saves.sh): a capture written to the console does not close it */
static void test_console(void)
{
    static const char *const con[] = { "CON", "CONOUT$" };
    void *(__cdecl *dead)(int, int) = proc("wpcap", "pcap_open_dead"), *p = dead(1, 65535);
    void *(__cdecl *dump)(void *, const char *) = proc("wpcap", "pcap_dump_open"), (__cdecl *dclose)(void *) = proc("wpcap", "pcap_dump_close");
    WCHAR q[MAX_PATH]; DWORD n;
    swprintf(q, MAX_PATH, L"%ls\\next.txt", g_dir);
    for (int i = 0; i < 2; i++) {
        void *d = dump(p, con[i]);
        CHECK(d, "pcap_dump_open(%s)", con[i]);
        if (d) dclose(d);
        HANDLE h = CreateFileW(q, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "output\n", 7, &n, NULL) && n == 7, "standard output is closed after %s", con[i]);
        CHECK(GetFileSize(h, NULL) == 0, "the output after %s went into the file opened next: %lu bytes", con[i], GetFileSize(h, NULL));
        CloseHandle(h);
    }
    DeleteFileW(q);
}
/* no handle is left (tests/run_tests.sh ends the table at 65536: TT_TEST_HANDLE_BLOCKS=1): a file is not emptied by an open that fails */
static void test_full_table(void)
{
    static HANDLE h[70000]; WCHAR q[MAX_PATH]; int n = 0;
    swprintf(q, MAX_PATH, L"%ls\\full.txt", g_dir);
    CHECK(put(q, OLD, sizeof OLD - 1), "old file");
    while (n < 70000 && (h[n] = CreateEventW(NULL, TRUE, FALSE, NULL))) n++;
    HANDLE a = CreateFileW(q, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL), b = CreateFileW(q, GENERIC_WRITE, 7, NULL, TRUNCATE_EXISTING, 0, NULL);
    BOOL refused = a == INVALID_HANDLE_VALUE && b == INVALID_HANDLE_VALUE;
    CloseHandle(a); CloseHandle(b);
    int all = n;
    while (n) CloseHandle(h[--n]);
    CHECK(all < 70000 && refused && holds(q, OLD, sizeof OLD - 1), "%d events, then CREATE_ALWAYS, TRUNCATE_EXISTING: %s, old content %s", all, refused ? "refused" : "done", holds(q, OLD, sizeof OLD - 1) ? "kept" : "gone");
    DeleteFileW(q);
}
/* the current folder is one Windows would name otherwise ("R.E.M." with the neighbour "R.E.M", "Who is it?"), at most 400 descriptors, and
 * dir\closed has no rights (tests/file_saves.sh) */
static void test_names(const WCHAR *dir)
{
    static const DWORD cap[] = { 0xA1B2C3D4, 0x00040002, 0, 0, 65535, 1 };
    WCHAR next[MAX_PATH], q[MAX_PATH]; static HANDLE h[1000]; int n;
    AVIFileInit();
    swprintf(next, MAX_PATH, L"%ls\\R.E.M\\rel.avi", dir);
    for (int c = 0; c < 8; c++) {
        const void *old = c == 5 ? (const void *)cap : OLD; const DWORD len = c == 5 ? sizeof cap : sizeof OLD - 1;
        CHECK(put(L"rel.avi", old, len) && put(next, old, len), "opener %d: files", c);
        BOOL ok = empties(c, L"rel.avi");
        CHECK(ok && (c == 5 || !holds(L"rel.avi", old, len)) && holds(next, old, len), "opener %d, relative name: %d, own file %s, neighbour's %s", c, ok,
              holds(L"rel.avi", old, len) ? "as it was" : "new", holds(next, old, len) ? "kept" : "gone");
        DeleteFileW(L"rel.avi");
    }
    /* one descriptor is free; everything is loaded by now */
    swprintf(q, MAX_PATH, L"%ls\\one.avi", g_dir); swprintf(next, MAX_PATH, L"%ls\\many", g_dir);
    CHECK(put(next, "", 0), "file");
    for (int c = 0; c < 5; c++) {
        CHECK(put(q, OLD, sizeof OLD - 1), "old file");
        for (n = 0; n < 1000 && (h[n] = CreateFileW(next, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE; n++) {}
        int all = n;
        CloseHandle(h[--n]);
        BOOL ok = empties(c, q);
        while (n) CloseHandle(h[--n]);
        CHECK(all < 1000 && ok != holds(q, OLD, sizeof OLD - 1) && ok, "opener %d with one free descriptor (%d files open): %s, old content %s", c, all, ok ? "done" : "refused", holds(q, OLD, sizeof OLD - 1) ? "kept" : "gone");
    }
    DeleteFileW(q); DeleteFileW(next);
    /* the target of a directory's link is in a folder without rights */
    swprintf(q, MAX_PATH, L"%ls\\closed\\sub", dir); swprintf(next, MAX_PATH, L"%ls\\shut", g_dir);
    CHECK(CreateSymbolicLinkW(next, q, 3), "link");
    for (int i = 0; i < 4; i++) {
        HANDLE f = CreateFileW(next, GENERIC_WRITE, 7, NULL, i & 1 ? TRUNCATE_EXISTING : OPEN_EXISTING, i & 2 ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL);
        CHECK(f == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "%s, flags %d, of a link into a folder without rights", i & 1 ? "TRUNCATE_EXISTING" : "OPEN_EXISTING", i >> 1);
    }
    RemoveDirectoryW(next);
    /* a missing folder, a folder: MFCreateFile answers the same whether the file is to be emptied, replaced or only opened */
    HRESULT (WINAPI *mf)(int, int, int, LPCWSTR, IUnknown **) = proc("mfplat", "MFCreateFile");
    for (int i = 0; i < 2; i++) {
        IUnknown *b = NULL; HRESULT r[3];
        swprintf(q, MAX_PATH, i ? L"%ls" : L"%ls\\none\\x.avi", g_dir);
        for (int m = 0; m < 3; m++) r[m] = mf(2, m * 2, 0, q, &b);
        CHECK(FAILED(r[0]) && r[1] == r[0] && r[2] == r[0], "MFCreateFile of a %s: %#lx, reset %#lx, delete %#lx", i ? "folder" : "name in a missing folder", (unsigned long)r[0], (unsigned long)r[1], (unsigned long)r[2]);
    }
    void *(__cdecl *dead)(int, int) = proc("wpcap", "pcap_open_dead"), *p = dead(1, 65535);
    const char *(__cdecl *err)(void *) = proc("wpcap", "pcap_geterr");
    for (int i = 0; i < 2; i++) {
        void *(__cdecl *dump)(void *, const char *) = proc("wpcap", i ? "pcap_dump_open_append" : "pcap_dump_open");
        CHECK(!dump(p, "C:\\none\\x.cap") && strstr(err(p), "No such file or directory"), "pcap_geterr: '%s'", err(p));
        CHECK(!dump(p, "C:\\") && strstr(err(p), "Is a directory"), "pcap_geterr of C:\\: '%s'", err(p));
        CHECK(!dump(p, "C:\\windows\\") && strstr(err(p), "Is a directory"), "pcap_geterr of a folder: '%s'", err(p));
    }
    ((void (__cdecl *)(void *))proc("wpcap", "pcap_close"))(p);
}

/* ---- AVI files and installer databases ---- */
static void test_avi_msi(void)
{
    HRESULT (WINAPI *aopen)(IAVIFile **, LPCWSTR, UINT, const CLSID *) = proc("avifil32", "AVIFileOpenW");
    WCHAR p[MAX_PATH], q[MAX_PATH]; IAVIFile *f = NULL, *g = NULL; IPersistFile *pf = NULL; DWORD n = 1;
    AVIFileInit();
    swprintf(p, MAX_PATH, L"%ls\\src.avi", g_dir); swprintf(q, MAX_PATH, L"%ls\\dst.avi", g_dir);
    CHECK(avi_make(p, 3, &f) == 0 && f->lpVtbl->QueryInterface(f, &IID_IPersistFile, (void **)&pf) == S_OK && put(q, OLD, sizeof OLD - 1), "AVI source");
    HANDLE h = CreateFileW(q, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    HRESULT hr = IPersistFile_Save(pf, q, FALSE), ho = aopen(&g, q, OF_CREATE | OF_WRITE, NULL);
    if (g) AVIFileRelease(g);
    CloseHandle(h);
    CHECK(FAILED(hr) && FAILED(ho) && holds(q, OLD, sizeof OLD - 1), "AVI Save %#lx and AVIFileOpen OF_CREATE %#lx over a file held without sharing", (unsigned long)hr, (unsigned long)ho);
    CHECK(IPersistFile_Save(pf, q, FALSE) == S_OK && !holds(q, OLD, sizeof OLD - 1), "AVI Save");
    IPersistFile_Release(pf); AVIFileRelease(f); DeleteFileW(p); DeleteFileW(q);
    /* a .wav without an audio stream has nothing to save: nothing of the old file is left */
    swprintf(p, MAX_PATH, L"%ls\\src.wav", g_dir); swprintf(q, MAX_PATH, L"%ls\\dst.wav", g_dir);
    put(q, OLD, sizeof OLD - 1); f = NULL; pf = NULL;
    CHECK(aopen(&f, p, OF_CREATE | OF_WRITE, NULL) == 0 && f->lpVtbl->QueryInterface(f, &IID_IPersistFile, (void **)&pf) == S_OK, "empty .wav");
    CHECK(IPersistFile_Save(pf, q, FALSE) == S_OK, "Save of an empty .wav");
    free(slurp(q, &n));
    CHECK(!n, "Save of an empty .wav left %lu bytes of the old file", (unsigned long)n);
    IPersistFile_Release(pf); AVIFileRelease(f); AVIFileExit(); DeleteFileW(p); DeleteFileW(q);

    /* a database made over a file, or saved to one, and closed without MsiDatabaseCommit: Windows deletes the file
     * then (msi:db, db.c:111 and :155), but does not cut it before, nor touch it when the open fails */
    UINT (WINAPI *mopen)(LPCWSTR, LPCWSTR, DWORD *) = proc("msi", "MsiOpenDatabaseW");
    UINT (WINAPI *commit)(DWORD) = proc("msi", "MsiDatabaseCommit"), (WINAPI *mclose)(DWORD) = proc("msi", "MsiCloseHandle");
    DWORD db = 0;
    swprintf(p, MAX_PATH, L"%ls\\a.msi", g_dir); swprintf(q, MAX_PATH, L"%ls\\b.msi", g_dir);
    put(p, OLD, sizeof OLD - 1); put(q, OLD, sizeof OLD - 1);
    h = CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    UINT r3 = mopen(p, (LPCWSTR)3 /* MSIDBOPEN_CREATE */, &db);
    CloseHandle(h);
    /* 1631: win26100 sweep152 q1440.msi.MsiOpenDatabaseW.CREATE.held_share_0 */
    CHECK(r3 == ERROR_CREATE_FAILED && holds(p, OLD, sizeof OLD - 1), "MSIDBOPEN_CREATE over a file held without sharing: %u", r3);
    CHECK(mopen(p, (LPCWSTR)3, &db) == 0 && holds(p, OLD, sizeof OLD - 1), "MSIDBOPEN_CREATE over a file");
    mclose(db);
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES, "MSIDBOPEN_CREATE without a commit: the old file stayed");
    CHECK(mopen(p, (LPCWSTR)3, &db) == 0 && commit(db) == 0, "MSIDBOPEN_CREATE and commit");
    mclose(db);
    free(slurp(p, &n));
    CHECK(n > 512, "the committed database has %lu bytes", (unsigned long)n);
    /* opens that fail: no storage at all, a storage without tables, a file held without sharing */
    WCHAR bad[MAX_PATH]; IStorage *stg = NULL;
    swprintf(bad, MAX_PATH, L"%ls\\bad.msi", g_dir); put(bad, OLD, sizeof OLD - 1);
    CHECK(mopen(bad, q, &db) != 0 && holds(q, OLD, sizeof OLD - 1), "a failed open of a file that is no database: the output database is lost");
    CHECK(StgCreateDocfile(bad, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK, "StgCreateDocfile");
    if (stg) IStorage_Release(stg);
    CHECK(mopen(bad, q, &db) != 0 && holds(q, OLD, sizeof OLD - 1), "a failed open of a storage without tables: the output database is lost");
    DeleteFileW(bad);
    h = CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    UINT r0 = mopen(p, NULL /* MSIDBOPEN_READONLY */, &db), r1 = mopen(p, (LPCWSTR)1, &db);
    CloseHandle(h);
    h = CreateFileW(q, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    UINT ro = mopen(p, q, &db);
    CloseHandle(h);
    CHECK(r0 == ERROR_OPEN_FAILED && r1 == r0 && ro == r0 && holds(q, OLD, sizeof OLD - 1), "databases held without sharing: %u, %u, output %u", r0, r1, ro);
    CHECK(mopen(p, q, &db) == 0 && holds(q, OLD, sizeof OLD - 1), "MsiOpenDatabase with an output database");
    mclose(db);
    CHECK(GetFileAttributesW(q) == INVALID_FILE_ATTRIBUTES, "an output database without a commit: the old file stayed");
    CHECK(mopen(p, q, &db) == 0 && commit(db) == 0, "output database and commit");
    mclose(db);
    CHECK(!holds(q, OLD, sizeof OLD - 1), "the committed output database");
    DeleteFileW(q);
    CHECK(mopen(q, (LPCWSTR)3, &db) == 0, "MSIDBOPEN_CREATE");
    mclose(db);
    CHECK(GetFileAttributesW(q) == INVALID_FILE_ATTRIBUTES, "a new database without a commit stayed");
    DeleteFileW(p); DeleteFileW(q);
}

/* ---- the font in a stream and in a property bag ---- */
typedef struct { IPropertyBag i; VARIANT v[8]; WCHAR n[8][24]; int count; } Bag;
static HRESULT WINAPI bag_qi(IPropertyBag *b, REFIID r, void **o) { *o = b; return S_OK; }
static ULONG WINAPI bag_ref(IPropertyBag *b) { return 2; }
static HRESULT WINAPI bag_read(IPropertyBag *i, LPCOLESTR n, VARIANT *v, IErrorLog *l)
{
    Bag *b = (Bag *)i;
    for (int k = 0; k < b->count; k++) if (!_wcsicmp(b->n[k], n)) return VariantCopy(v, &b->v[k]);
    return E_INVALIDARG;
}
static HRESULT WINAPI bag_write(IPropertyBag *i, LPCOLESTR n, VARIANT *v)
{
    Bag *b = (Bag *)i;
    if (b->count == 8) return E_FAIL;
    wcscpy(b->n[b->count], n); VariantInit(&b->v[b->count]);
    return VariantCopy(&b->v[b->count++], v);
}
static IPropertyBagVtbl bag_vt = { bag_qi, bag_ref, bag_ref, bag_read, bag_write };
static IFont *new_font(const WCHAR *name, LONGLONG size, short weight, short charset, BOOL i, BOOL u, BOOL s)
{
    FONTDESC d = { sizeof d, (LPOLESTR)name, { .int64 = size }, weight, charset, i, u, s };
    IFont *f = NULL;
    CHECK(OleCreateFontIndirect(&d, &IID_IFont, (void **)&f) == S_OK, "OleCreateFontIndirect");
    return f;
}
static void font_is(IFont *f, const char *what, const WCHAR *name, LONGLONG size, short weight, short charset, BOOL i, BOOL u, BOOL s)
{
    BSTR n = NULL; CY cy = { 0 }; short w = 0, c = 0; BOOL bi = 9, bu = 9, bs = 9;
    IFont_get_Name(f, &n); IFont_get_Size(f, &cy); IFont_get_Weight(f, &w); IFont_get_Charset(f, &c);
    IFont_get_Italic(f, &bi); IFont_get_Underline(f, &bu); IFont_get_Strikethrough(f, &bs);
    CHECK(n && !wcscmp(n, name) && cy.int64 == size && w == weight && c == charset && bi == i && bu == u && bs == s,
          "%s: %ls %ld %d %d %d%d%d", what, n, (long)cy.int64, w, c, bi, bu, bs);
    SysFreeString(n);
}
static void test_font(void)
{
    static const BYTE want[] = { 1, 0xee, 0, 0x0a, 0xbc, 2, 0x84, 0xde, 1, 0, 5, 'A', 'r', 'i', 'a', 'l' };
    LARGE_INTEGER z = { { 0 } }; ULARGE_INTEGER pos;
    IFont *f = new_font(L"Arial", 122500, 700, 238, TRUE, FALSE, TRUE), *g = new_font(L"Tahoma", 80000, 400, 0, FALSE, TRUE, FALSE);
    IPersistStream *p = NULL, *q = NULL; IStream *s = NULL; BYTE b[64]; ULONG n = 0;
    CHECK(IFont_QueryInterface(f, &IID_IPersistStream, (void **)&p) == S_OK && IFont_QueryInterface(g, &IID_IPersistStream, (void **)&q) == S_OK, "IPersistStream");
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    IStream_Write(s, "AB", 2, NULL);
    CHECK(IPersistStream_Save(p, s, TRUE) == S_OK, "font Save");
    IStream_Write(s, "Z", 1, NULL);
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_Read(s, b, sizeof b, &n);
    CHECK(n == 3 + sizeof want && !memcmp(b, "AB", 2) && !memcmp(b + 2, want, sizeof want) && b[2 + sizeof want] == 'Z', "font stream: %lu bytes", (unsigned long)n);
    CHECK(IPersistStream_GetSizeMax(p, &pos) == S_OK && pos.QuadPart == sizeof want, "font GetSizeMax %lu", (unsigned long)pos.QuadPart);
    z.QuadPart = 2; IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    CHECK(IPersistStream_Load(q, s) == S_OK, "font Load");
    b[0] = 0; IStream_Read(s, b, 1, NULL);
    CHECK(b[0] == 'Z', "after Load the stream is at the data behind the font");
    font_is(g, "font from the stream", L"Arial", 122500, 700, 238, TRUE, FALSE, TRUE);
    /* a stream cut short or of another version: an error, and the font stays */
    IFont *k = new_font(L"Tahoma", 80000, 400, 0, FALSE, TRUE, FALSE); IPersistStream *r = NULL;
    IFont_QueryInterface(k, &IID_IPersistStream, (void **)&r);
    for (int i = 0; i < 2; i++) {
        IStream *t = NULL; BYTE c[sizeof want]; LARGE_INTEGER o = { { 0 } };
        memcpy(c, want, sizeof want); if (i) c[0] = 2;
        CreateStreamOnHGlobal(NULL, TRUE, &t); IStream_Write(t, c, i ? sizeof c : sizeof c - 2, NULL); IStream_Seek(t, o, STREAM_SEEK_SET, NULL);
        CHECK(FAILED(IPersistStream_Load(r, t)), "Load of a bad font stream %d", i);
        IStream_Release(t);
    }
    font_is(k, "font after a failed Load", L"Tahoma", 80000, 400, 0, FALSE, TRUE, FALSE);
    /* Save and Load through a property bag */
    Bag bag; memset(&bag, 0, sizeof bag); bag.i.lpVtbl = &bag_vt;
    IPersistPropertyBag *pb = NULL, *rb = NULL;
    CHECK(IFont_QueryInterface(f, &IID_IPersistPropertyBag, (void **)&pb) == S_OK && IFont_QueryInterface(k, &IID_IPersistPropertyBag, (void **)&rb) == S_OK, "IPersistPropertyBag");
    CHECK(IPersistPropertyBag_Save(pb, &bag.i, TRUE, TRUE) == S_OK && bag.count == 7, "font to a property bag: %d properties", bag.count);
    CHECK(IPersistPropertyBag_Load(rb, &bag.i, NULL) == S_OK, "font from a property bag");
    font_is(k, "font from the property bag", L"Arial", 122500, 700, 238, TRUE, FALSE, TRUE);
    bag.count = 0;
    CHECK(IPersistPropertyBag_Load(rb, &bag.i, NULL) == S_OK, "font from an empty property bag");
    font_is(k, "font after an empty property bag", L"Arial", 122500, 700, 238, TRUE, FALSE, TRUE);
    IPersistPropertyBag_Release(pb); IPersistPropertyBag_Release(rb);
    IPersistStream_Release(p); IPersistStream_Release(q); IPersistStream_Release(r); IStream_Release(s);
    IFont_Release(f); IFont_Release(g); IFont_Release(k);
}

/* ---- the WinINet cache index ---- */
static BOOL cache_put(const WCHAR *url)
{
    WCHAR f[MAX_PATH]; FILETIME z = { 0 };
    return CreateUrlCacheEntryW(url, 4, L"txt", f, 0) && put(f, "data", 4) && CommitUrlCacheEntryW(url, f, z, z, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL);
}
static BOOL cache_has(const WCHAR *url, WCHAR *file)
{
    union { INTERNET_CACHE_ENTRY_INFOW i; BYTE b[8192]; } u; DWORD n = sizeof u;
    if (!GetUrlCacheEntryInfoW(url, &u.i, &n)) return FALSE;
    if (file) wcscpy(file, u.i.lpszLocalFileName);
    return TRUE;
}
#define URL(x) L"http://filesaves1440.test/" x
static int child_cache(const WCHAR *what)
{
    if (!wcscmp(what, L"first")) {   /* knows the index of now; later adds one entry and removes another */
        HANDLE go = OpenEventW(SYNCHRONIZE, FALSE, L"FileSavesCacheGo"), up = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"FileSavesCacheUp");
        BOOL ok = cache_put(URL("gone")) && cache_put(URL("a0"));
        SetEvent(up);
        ok = WaitForSingleObject(go, 30000) == WAIT_OBJECT_0 && ok;
        return !(cache_put(URL("a1")) && DeleteUrlCacheEntryW(URL("gone")) && ok);
    }
    if (!wcscmp(what, L"second")) return !cache_put(URL("b"));
    if (!wcscmp(what, L"torn")) return !cache_put(URL("t"));
    int bad = !cache_has(URL("a0"), NULL) | !cache_has(URL("a1"), NULL) << 1 | !cache_has(URL("b"), NULL) << 2 | cache_has(URL("gone"), NULL) << 3;
    if (!wcscmp(what, L"look2")) bad |= !cache_has(URL("t"), NULL) << 4;
    return bad;
}
static void test_cache(void)
{
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, L"FileSavesCacheGo"), up = CreateEventW(NULL, TRUE, FALSE, L"FileSavesCacheUp");
    HANDLE a = spawn(L"cache first");
    CHECK(WaitForSingleObject(up, 30000) == WAIT_OBJECT_0, "first process");
    finish(spawn(L"cache second"), "second process");
    SetEvent(go);
    finish(a, "first process");
    finish(spawn(L"cache look"), "entries of two processes in the cache index (1 a0, 2 a1, 4 b lost, 8 removed one is back)");
    /* a record its writer did not finish: only that one is lost */
    WCHAR f[MAX_PATH]; DWORD n;
    CHECK(cache_has(URL("a0"), f), "an entry's file");
    for (WCHAR *b; (b = wcsrchr(f, '\\')) != NULL;) {   /* the folder above it that has the index */
        wcscpy(b, L"\\index.dat");
        if (GetFileAttributesW(f) != INVALID_FILE_ATTRIBUTES) break;
        *b = 0;
    }
    HANDLE h = CreateFileW(f, FILE_APPEND_DATA, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "TTID\x40\0\0\0http://torn", 19, &n, NULL), "a torn record");
    CloseHandle(h);
    finish(spawn(L"cache torn"), "after the torn record");
    finish(spawn(L"cache look2"), "entries behind a torn record (16)");
    DeleteUrlCacheEntryW(URL("a0")); DeleteUrlCacheEntryW(URL("a1")); DeleteUrlCacheEntryW(URL("b")); DeleteUrlCacheEntryW(URL("t"));
    CloseHandle(go); CloseHandle(up);
}

static void test_profiles(void)
{
    WCHAR p[MAX_PATH];
    swprintf(p, MAX_PATH, L"%ls\\notes.icm", g_dir);
    put(p, "notes", 5);
    HANDLE h = open_profile(p, OPEN_ALWAYS);
    if (h) close_profile(h);
    CHECK(!h && holds(p, "notes", 5), "OpenColorProfile OPEN_ALWAYS on a file that is no profile replaced it");
    h = open_profile(p, CREATE_NEW);
    if (h) close_profile(h);
    CHECK(!h && holds(p, "notes", 5), "OpenColorProfile CREATE_NEW replaced a file");
    DeleteFileW(p);
    /* InstallColorProfile over an installed one that another program keeps to itself */
    BOOL (WINAPI *inst)(LPCWSTR, LPCWSTR) = proc("mscms", "InstallColorProfileW");
    BOOL (WINAPI *cdir)(LPCWSTR, WCHAR *, DWORD *) = proc("mscms", "GetColorDirectoryW");
    WCHAR d[MAX_PATH]; DWORD n = sizeof d, len = 0;
    swprintf(p, MAX_PATH, L"%ls\\fs1440.icm", g_dir);
    h = open_profile(p, CREATE_NEW);
    CHECK(h && close_profile(h) && inst(NULL, p) && cdir(NULL, d, &n), "InstallColorProfile");
    wcscat(d, L"\\fs1440.icm");
    BYTE *b = slurp(d, &len);
    CHECK(len > 128 && put(d, OLD, sizeof OLD - 1), "installed profile");
    HANDLE k = CreateFileW(d, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    BOOL ok = gle(inst(NULL, p));
    CloseHandle(k);
    CHECK(!ok && holds(d, OLD, sizeof OLD - 1), "InstallColorProfile over a file held without sharing: %d", ok);
    CHECK(inst(NULL, p) && holds(d, b, len), "InstallColorProfile again");
    free(b); DeleteFileW(d); DeleteFileW(p);
}

static void bench(void)
{
    WCHAR ini[MAX_PATH], k[16], v[16]; LARGE_INTEGER f, a, b;
    swprintf(ini, MAX_PATH, L"%ls\\bench.ini", g_dir);
    QueryPerformanceFrequency(&f);
    for (int pass = 0; pass < 2; pass++) {
        QueryPerformanceCounter(&a);
        for (int i = 0; i < 1000; i++) {
            swprintf(k, 16, L"key%d", pass ? i % 200 : i); swprintf(v, 16, L"v%d", i);
            WritePrivateProfileStringW(L"s", k, v, ini);
        }
        QueryPerformanceCounter(&b);
        printf("1000 WritePrivateProfileString, %s: %.1f ms\n", pass ? "200 keys changed" : "1000 new keys", (double)(b.QuadPart - a.QuadPart) * 1000 / (double)f.QuadPart);
    }
    DeleteFileW(ini);
}

int main(void)
{
    int argc; WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argc > 3 && !wcscmp(argv[1], L"keys")) return child_keys(_wtoi(argv[2]), argv[3]);
    if (argc > 2 && !wcscmp(argv[1], L"cache")) return child_cache(argv[2]);
    if (argc > 3 && !wcscmp(argv[1], L"docs")) return child_docs(_wtoi(argv[2]), argv[3]);
    CoInitialize(NULL);
    swprintf(g_dir, MAX_PATH, L"C:\\filesaves%lu", (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(g_dir, NULL), "folder");
    if (argc > 1 && !wcscmp(argv[1], L"bench")) bench();
    else if (argc > 2 && !wcscmp(argv[1], L"full")) { wcscpy(g_full, argv[2]); test_full(); test_full_wm(); }
    else if (argc > 2 && !wcscmp(argv[1], L"native")) test_native(argv[2]);
    else if (argc > 2 && !wcscmp(argv[1], L"names")) test_names(argv[2]);
    else if (argc > 1 && !wcscmp(argv[1], L"console")) test_console();
    else {
        test_font();
        test_held();
        test_never_short();
        test_profiles();
        test_ini();
        test_docs();
        test_avi_msi();
        test_emptied();
        test_full_table();
        test_crt_full();
        test_crt_nested();
        test_cache();
    }
    RemoveDirectoryW(g_dir);
    printf(g_fail ? "%d of %d checks failed\n" : "TEST_FILE_SAVES_1440 OK\n", g_fail, g_checks);
    return g_fail != 0;
}

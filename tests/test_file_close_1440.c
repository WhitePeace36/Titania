/*
 * What a file system says late (batch FILE-CLOSE). PART:
 *   copy     with list_faults.so: closing a file that was written with "tt_quota" in its path says EDQUOT, as NFS, SMB, FUSE and quotas do when they
 *            take the last data only then. A copy, a move to another file system and a shell move are no success; the source stays, no cut copy does
 *   save     the same for an .ini file (its old content stays), a download, and files out of a cabinet or a packed file
 *   map      with list_faults.so: a file with "tt_direct" in its path has no shared pages, as on FUSE with direct_io: it can be mapped for reading
 *   writers  the same for certificate stores, shader blobs, metafiles, font resources, regedit, rich text, PRI files, media files, drivers out of a cabinet
 *   cmd      the same for cmd.exe's copy a+b, copy /a, > and >>
 *   rollback a package deletes a file in a folder on another file system ("tt_far") and fails. The place refuses the file at its close, has no room, or
 *            takes it: it is in its place or in C:\Config.Msi, whole, and the next installation leaves it there. $TT_QUOTA_CUT
 *   backup   the same where C:\Config.Msi refuses what is copied there ($TT_QUOTA_IN), also for an .ini file that the package changes
 *   through  with folder_during.so and $TT_SYNC_LOG: MOVEFILE_WRITE_THROUGH returns when the folders are on the disk, too; nothing is synced without it
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <lzexpand.h>
#include <msi.h>
#include <msiquery.h>
#include <ole2.h>
#include <richedit.h>
#include <setupapi.h>
#include <shellapi.h>
#include <urlmon.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())
#define GONE(p) (GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES)

static char D[MAX_PATH], O[MAX_PATH];   /* on two file systems */
static const char *in(const char *dir, const char *leaf)
{
    static char p[8][MAX_PATH]; static int i;
    char *r = p[i++ & 7];
    memset(r, 0, MAX_PATH);
    snprintf(r, MAX_PATH - 1, "%s\\%s", dir, leaf);
    return r;
}
static const char *at(const char *leaf) { return in(D, leaf); }
static const WCHAR *w(const char *s)
{
    static WCHAR b[4][MAX_PATH]; static int i;
    WCHAR *r = b[i++ & 3];
    MultiByteToWideChar(CP_ACP, 0, s, -1, r, MAX_PATH);
    return r;
}
static void put(const char *path, const void *data, DWORD n)
{
    DWORD got = 0;
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, data, n, &got, NULL) && got == n, "%s: %lu", path, GLE);
    CHECK(CloseHandle(h), "%s: CloseHandle tells no late error", path);
}
static BOOL holds(const char *path, const char *text)
{
    char b[256]; DWORD n = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    const BOOL ok = h != INVALID_HANDLE_VALUE && ReadFile(h, b, sizeof b, &n, NULL) && n == strlen(text) && !memcmp(b, text, n);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok;
}

static void copy(void)
{
    char from[MAX_PATH + 1] = "", to[MAX_PATH], far_to[MAX_PATH + 1] = "";   /* (SHFileOperation wants two NULs) */
    strcpy(from, at("from")); strcpy(to, at("tt_quota")); strcpy(far_to, in(O, "tt_quota"));
    put(from, "all of it", 9);
    for (int there = 0; there < 2; there++) {
        BOOL r; HRESULT hr;
        if (there) put(to, "old", 3);
        SetLastError(0); r = CopyFileW(w(from), w(to), FALSE);
        CHECK(!r && GLE == ERROR_DISK_FULL && GONE(to), "%d: %d, %lu", there, r, GLE);
        if (there) put(to, "old", 3);
        SetLastError(0); r = CopyFileExW(w(from), w(to), NULL, NULL, NULL, 0);
        CHECK(!r && GLE == ERROR_DISK_FULL && GONE(to), "%d: %d, %lu", there, r, GLE);
        if (there) put(to, "old", 3);
        hr = CopyFile2(w(from), w(to), NULL);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_DISK_FULL) && GONE(to), "%d: %08lx", there, hr);
        if (there) put(far_to, "old", 3);
        SetLastError(0); r = MoveFileExA(from, far_to, MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING);   /* (here fsync finds nothing: a FUSE server without it) */
        CHECK(!r && GLE == ERROR_DISK_FULL && GONE(far_to), "%d: %d, %lu", there, r, GLE);
        CHECK(holds(from, "all of it"), "%d: the source is gone", there);
        put(from, "all of it", 9);
    }
    SHFILEOPSTRUCTA op = { NULL, FO_MOVE, from, far_to, FOF_NO_UI };
    int e = SHFileOperationA(&op);
    CHECK((e || op.fAnyOperationsAborted) && holds(from, "all of it") && GONE(far_to), "SHFileOperation %#x", e);
    CHECK(CopyFileA(from, at("good"), TRUE) && holds(at("good"), "all of it"), "%lu", GLE);
    CHECK(MoveFileA(at("good"), in(O, "good")) && holds(in(O, "good"), "all of it") && GONE(at("good")), "%lu", GLE);
}

static DWORD cabinet(BYTE *b, const char *name, const char *text)   /* one file, not compressed */
{
    const DWORD n = (DWORD)strlen(text), len = (DWORD)strlen(name) + 1, data = 36 + 8 + 16 + len;
    memset(b, 0, data + 8);
    memcpy(b, "MSCF", 4);
    *(DWORD *)(b + 8) = data + 8 + n;
    *(DWORD *)(b + 16) = 36 + 8;
    b[24] = 3; b[25] = 1; b[26] = 1; b[28] = 1;   /* version, one folder, one file */
    *(DWORD *)(b + 36) = data; b[40] = 1;         /* the folder: one block */
    *(DWORD *)(b + 44) = n;
    *(WORD *)(b + 54) = 0x5821; b[58] = 0x20;
    memcpy(b + 60, name, len);
    *(WORD *)(b + data + 4) = *(WORD *)(b + data + 6) = (WORD)n;
    memcpy(b + data + 8, text, n);
    return data + 8 + n;
}
static void save(void)
{
    static const char old[] = "[a]\r\nkey=old value\r\n[b]\r\nx=1\r\n";
    struct { INT size, oper, type; BOOL error; void *list; INT count, what; char to[MAX_PATH], now[MAX_PATH], rest[MAX_PATH]; void *filter; } s;
    static BYTE b[512] __attribute__((aligned(4)));
    char full[MAX_PATH], ini[MAX_PATH], cab[MAX_PATH], url[MAX_PATH + 16];
    BOOL r;

    strcpy(full, at("tt_quota.txt")); strcpy(ini, at("tt_quota.ini")); strcpy(cab, at("one.cab"));
    put(ini, old, sizeof old - 1);
    static const char *const v[] = { "a new value that is longer", "new", "new value" };
    for (int i = 0; i < 3; i++) {
        SetLastError(0); r = WritePrivateProfileStringA("a", "key", v[i], ini);
        CHECK(!r && GLE == ERROR_DISK_FULL && holds(ini, old), "'%s': %d, %lu", v[i], r, GLE);
    }
    CHECK(WritePrivateProfileStringA("a", "key", "v", at("good.ini")) && holds(at("good.ini"), "[a]\r\nkey=v\r\n"), "%lu", GLE);

    put(at("from"), "all of it", 9);
    snprintf(url, sizeof url, "file:///%s", at("from"));
    for (char *c = url; *c; c++) if (*c == '\\') *c = '/';
    HRESULT hr = URLDownloadToFileA(NULL, url, full, 0, NULL);
    CHECK(FAILED(hr) && GONE(full), "%08lx", hr);
    hr = URLDownloadToFileA(NULL, url, at("good"), 0, NULL);
    CHECK(hr == S_OK && holds(at("good"), "all of it"), "%08lx", hr);

    put(cab, b, cabinet(b, "tt_quota.txt", "packed"));
    HRESULT (WINAPI *extract)(void *, const char *) = (void *)GetProcAddress(LoadLibraryA("cabinet.dll"), "Extract");
    memset(&s, 0, sizeof s); s.what = 2 /* EXTRACT_EXTRACTFILES */; strcpy(s.to, D);
    hr = extract(&s, cab);
    CHECK(FAILED(hr) && s.error, "Extract %08lx", hr);
    UINT type = FILE_COMPRESSION_NTCAB;
    DWORD e = SetupDecompressOrCopyFileA(cab, full, &type);
    CHECK(e, "SetupDecompressOrCopyFile says success");
    e = SetupDecompressOrCopyFileA(cab, at("good"), &type);
    CHECK(!e && holds(at("good"), "packed"), "%lu", e);
    put(cab, b, cabinet(b, "good2", "packed"));
    memset(&s, 0, sizeof s); s.what = 2; strcpy(s.to, D);
    hr = extract(&s, cab);
    CHECK(!hr && holds(at("good2"), "packed"), "Extract %08lx", hr);

    for (int good = 0; good < 2; good++) {
        OFSTRUCT o;
        INT from = LZOpenFileA((char *)at("from"), &o, OF_READ), to = LZOpenFileA((char *)(good ? at("good") : full), &o, OF_CREATE);
        LONG n = LZCopy(from, to);
        CHECK(n == (good ? 9 : LZERROR_WRITE), "%d: LZCopy %ld", good, n);
        LZClose(from); LZClose(to);
    }
}

DEFINE_GUID(IID_Doc, 0x8CC497C0, 0xA1DF, 0x11CE, 0x80, 0x98, 0x00, 0xAA, 0x00, 0x47, 0xBE, 0x5D);
DEFINE_GUID(IID_WmAdv2, 0xae14a945, 0xb90c, 0x4d0d, 0x91, 0x27, 0x80, 0xd6, 0x65, 0xf7, 0xd7, 0x3e);
#define CALL(p, slot, ...) ((HRESULT (WINAPI *)(void *, ##__VA_ARGS__))(*(void ***)(p))[slot])
static void *proc(const char *dll, const char *fn) { void *p = (void *)GetProcAddress(LoadLibraryA(dll), fn); CHECK(p, "%s!%s", dll, fn); return p; }
static DWORD run(char *c)
{
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD e = ~0u;
    CHECK(CreateProcessA(NULL, c, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "%s: %lu", c, GLE);
    WaitForSingleObject(pi.hProcess, 10000); GetExitCodeProcess(pi.hProcess, &e);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return e;
}
/* IWMReaderAdvanced2::SaveFileAs: a copy of the file a reader has open */
typedef struct { const void *const *v; HANDLE opened; } WmCb;
static HRESULT WINAPI wm_qi(WmCb *c, REFIID r, void **o) { *o = c; return S_OK; }
static ULONG WINAPI wm_ref(WmCb *c) { return 2; }
static HRESULT WINAPI wm_status(WmCb *c, int st, HRESULT hr, int type, BYTE *v, void *ctx) { if (st == 1 /* WMT_OPENED */) SetEvent(c->opened); return S_OK; }
static HRESULT WINAPI wm_sample(WmCb *c, DWORD n, ULONGLONG t, ULONGLONG d, DWORD f, IUnknown *s, void *ctx) { return S_OK; }
static void media(const char *full, const char *good)
{
    static const void *const vt[] = { wm_qi, wm_ref, wm_ref, wm_status, wm_sample };
    static BYTE wav[44 + 4000]; WmCb cb = { vt, CreateEventW(NULL, TRUE, FALSE, NULL) }; void *r = NULL, *a = NULL; HRESULT hr;
    memcpy(wav, "RIFF", 4); *(DWORD *)(wav + 4) = sizeof wav - 8; memcpy(wav + 8, "WAVEfmt ", 8); wav[16] = 16; wav[20] = wav[22] = 1;
    *(DWORD *)(wav + 24) = 8000; *(DWORD *)(wav + 28) = 16000; wav[32] = 2; wav[34] = 16; memcpy(wav + 36, "data", 4); *(DWORD *)(wav + 40) = 4000;
    put(at("in.wav"), wav, sizeof wav);
    CHECK(!((HRESULT (WINAPI *)(void *, DWORD, void **))proc("wmvcore", "WMCreateReader"))(NULL, 0, &r));
    if (!r) return;
    CHECK(!CALL(r, 3, LPCWSTR, void *, void *)(r, w(at("in.wav")), &cb, NULL) && !WaitForSingleObject(cb.opened, 5000));
    CHECK(!IUnknown_QueryInterface((IUnknown *)r, &IID_WmAdv2, &a));
    if (a) {
        hr = CALL(a, 28, LPCWSTR)(a, w(full)); CHECK(FAILED(hr), "SaveFileAs %08lx", hr);
        hr = CALL(a, 28, LPCWSTR)(a, w(good)); CHECK(!hr, "SaveFileAs %08lx", hr);
        IUnknown_Release((IUnknown *)a);
    }
    CALL(r, 4)(r); IUnknown_Release((IUnknown *)r);
}
static void drivers(void)
{
    static BYTE cab[512] __attribute__((aligned(4))); SYSTEM_INFO si; GetSystemInfo(&si);
    LONG (WINAPI *add)(const WCHAR *, void *, void *, WORD, WCHAR *, DWORD *) = proc("setupapi.dll", "DriverStoreAddDriverPackageW");
    for (int good = 0; good < 2; good++) {
        const char *sys = good ? "good.sys" : "tt_quota.sys"; char b[700], inf[MAX_PATH], c[MAX_PATH]; WCHAR to[MAX_PATH]; DWORD n = MAX_PATH;
        snprintf(b, sizeof b, "[Version]\nSignature=\"$Chicago$\"\nClass=System\nClassGUID={4d36e97d-e325-11ce-bfc1-08002be10318}\n[Manufacturer]\nm=mm\n[mm]\nd=dev,ttfc_hwid\n"
            "[dev]\nCopyFiles=files\n[files]\n%s\n[SourceDisksFiles]\n%s=1\n[SourceDisksNames]\n1=d,ttfc%d.cab\n[DestinationDirs]\nDefaultDestDir=12\n", sys, sys, good);
        snprintf(c, sizeof c, "ttfc%d.cab", good); put(at(c), cab, cabinet(cab, sys, "a driver"));
        strcpy(inf, at(good ? "ttfc1.inf" : "ttfc0.inf")); put(inf, b, (DWORD)strlen(b));
        const LONG e = add(w(inf), NULL, NULL, si.wProcessorArchitecture, to, &n);
        CHECK(good ? !e : e == HRESULT_FROM_WIN32(ERROR_DISK_FULL), "%s: DriverStoreAddDriverPackage %08lx", sys, e);
        if (good && !e) SetupUninstallOEMInfW(wcsrchr(to, '\\') + 1, SUOI_FORCEDELETE, NULL);
    }
}
/* a certificate store in a file that the program holds is written in place */
static DWORD bytes(const char *path, BYTE *b, DWORD room)
{
    DWORD n = 0; HANDLE h = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && ReadFile(h, b, room, &n, NULL), "%s: %lu", path, GLE);
    CloseHandle(h);
    return n;
}
static void certs(const char *full, const char *good)
{
    static BYTE old[20000], now[20000], name[100]; CERT_NAME_BLOB subj = { sizeof name, name }; DWORD n, m;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=ttfc", CERT_X500_NAME_STR, NULL, name, &subj.cbData, NULL), "%lu", GLE);
    PCCERT_CONTEXT c[2];
    for (int i = 0; i < 2; i++) CHECK(c[i] = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL), "%lu", GLE);
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(CertAddCertificateContextToStore(s, c[0], CERT_STORE_ADD_NEW, NULL), "%lu", GLE);
    HANDLE h = CreateFileA(good, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(CertSaveStore(s, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILE, h, 0), "%lu", GLE);
    CloseHandle(h); CertCloseStore(s, 0);
    n = bytes(good, old, sizeof old); CHECK(n > 100 && n < sizeof old, "%lu", n);
    put(full, old, n);
    for (int ok = 0; ok < 2; ok++) {
        const char *p = ok ? good : full;
        h = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        s = CertOpenStore(CERT_STORE_PROV_FILE, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, h);
        CHECK(s && CertAddCertificateContextToStore(s, c[1], CERT_STORE_ADD_NEW, NULL), "%d: %lu", ok, GLE);
        SetLastError(0);
        const BOOL r = CertControlStore(s, 0, CERT_STORE_CTRL_COMMIT, NULL);
        CHECK(ok ? r : !r && GLE == ERROR_DISK_FULL, "%d: CERT_STORE_CTRL_COMMIT %d, %lu", ok, r, GLE);
        m = bytes(p, now, sizeof now);
        CHECK(ok ? m > n : m == n && !memcmp(old, now, n), "%d: the file had %lu bytes, now %lu", ok, n, m);
        CertCloseStore(s, 0); CloseHandle(h);
    }
    for (int i = 0; i < 2; i++) CertFreeCertificateContext(c[i]);
    DeleteFileA(full); DeleteFileA(good);
}
static void writers(void)
{
    char full[MAX_PATH], good[MAX_PATH], c[3 * MAX_PATH]; HRESULT hr;
    CoInitialize(NULL);
    strcpy(full, at("tt_quota")); strcpy(good, at("good"));
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    IUnknown *blob = NULL;
    CHECK(!((HRESULT (WINAPI *)(SIZE_T, void *))proc("d3dcompiler_47", "D3DCreateBlob"))(16, &blob));
    HWND edit = LoadLibraryA("msftedit.dll") ? CreateWindowA("RICHEDIT50W", "some text", WS_POPUP | ES_MULTILINE, 0, 0, 100, 100, NULL, NULL, NULL, NULL) : NULL;
    IUnknown *ole = NULL; void *doc = NULL;
    CHECK(SendMessageA(edit, EM_GETOLEINTERFACE, 0, (LPARAM)&ole) && ole && !IUnknown_QueryInterface(ole, &IID_Doc, &doc));
    for (int ok = 0; ok < 2; ok++) {
        const char *p = ok ? good : full;
        HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        SetLastError(0);
        BOOL r = CertSaveStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILE, h, 0);
        CHECK(ok ? r : !r && GLE == ERROR_DISK_FULL, "%d: CertSaveStore %d, %lu", ok, r, GLE);
        CloseHandle(h);
        hr = ((HRESULT (WINAPI *)(void *, LPCWSTR, BOOL))proc("d3dcompiler_47", "D3DWriteBlobToFile"))(blob, w(p), TRUE);
        CHECK(hr == (ok ? S_OK : HRESULT_FROM_WIN32(ERROR_DISK_FULL)), "%d: D3DWriteBlobToFile %08lx", ok, hr);
        HENHMETAFILE m = CloseEnhMetaFile(CreateEnhMetaFileA(NULL, p, NULL, NULL));
        CHECK(!m == !ok, "%d: CloseEnhMetaFile %p", ok, m);
        if (m) DeleteEnhMetaFile(m);
        HMETAFILE wm = CloseMetaFile(CreateMetaFileA(p));
        CHECK(!wm == !ok, "%d: CloseMetaFile %p", ok, wm);
        if (wm) DeleteMetaFile(wm);
        hr = ((HRESULT (WINAPI *)(LPCWSTR, LPCWSTR))proc("AppXDeploymentClient", "CreateCanonicalPriFile"))(w(D), w(p));
        CHECK(hr == (ok ? S_OK : HRESULT_FROM_WIN32(ERROR_DISK_FULL)), "%d: CreateCanonicalPriFile %08lx", ok, hr);
        snprintf(c, sizeof c, "C:\\windows\\%sregedit.exe /s /e \"%s\" HKEY_CURRENT_USER\\Environment", sizeof(void *) == 4 ? "SysWOW64\\" : "", p);   /* (of this architecture, as list_faults.so) */
        DWORD e = run(c); CHECK(e == !ok, "%d: regedit /e: %lu", ok, e);
        DeleteFileA(p); put(at("font.ttf"), "x", 1);
        SetLastError(0); r = CreateScalableFontResourceA(0, p, at("font.ttf"), NULL);
        CHECK(ok ? r : !r && GLE == ERROR_DISK_FULL, "%d: CreateScalableFontResource %d, %lu", ok, r, GLE);
        DeleteFileA(p);
        VARIANT v; v.vt = VT_BSTR; v.bstrVal = SysAllocString(w(p));
        hr = doc ? CALL(doc, 17, VARIANT *, LONG, LONG)(doc, &v, 0x12 /* tomCreateNew | tomText */, 0) : E_FAIL;
        CHECK(hr == (ok ? S_OK : HRESULT_FROM_WIN32(ERROR_DISK_FULL)), "%d: ITextDocument::Save %08lx", ok, hr);
        VariantClear(&v);
    }
    if (doc) IUnknown_Release((IUnknown *)doc);
    if (ole) IUnknown_Release(ole);
    DestroyWindow(edit); IUnknown_Release(blob); CertCloseStore(store, 0);
    media(full, good);
    drivers();
    certs(full, good);
}

static char said[2000];
static DWORD cmd(const char *fmt)   /* @: the folder. What it said is in said */
{
    char c[2 * MAX_PATH + 100]; int n = sprintf(c, "cmd.exe /c "); DWORD got = 0;
    for (const char *p = fmt; *p; p++) n += *p == '@' ? sprintf(c + n, "%s", D) : (c[n] = *p, c[n + 1] = 0, 1);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE h = CreateFileA(at("said"), GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
    SetStdHandle(STD_OUTPUT_HANDLE, h); SetStdHandle(STD_ERROR_HANDLE, h);
    const DWORD e = run(c);
    SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, said, sizeof said - 1, &got, NULL); said[got] = 0;
    CloseHandle(h);
    return e;
}
static void shell(void)
{
    static const char full[] = "There is not enough space on the disk.";
    static const char *const c[] = { "copy /y /b @\\a+@\\b @\\tt_quota", "copy /y /a @\\a @\\tt_quota /a", "echo x >@\\tt_quota", "echo x >>@\\tt_quota", "type @\\a >@\\tt_quota",
        "cmd /c echo x >@\\tt_quota", "(echo x & echo y) >@\\tt_quota" };
    put(at("a"), "one", 3); put(at("b"), "two", 3);
    for (int i = 0; i < 7; i++) {
        const DWORD e = cmd(c[i]); const char *t = strstr(said, full);
        CHECK(e == 1 && t && !strstr(t + 1, full) && !strstr(said, "1 file(s)"), "%s: %lu, %s", c[i], e, said);
    }
    DWORD e = cmd("echo x >@\\tt_quota && echo done"); CHECK(e == 1 && !strstr(said, "done"), "%lu, %s", e, said);
    e = cmd("cmd /c exit 5 >@\\tt_quota"); CHECK(e == 5, "%lu, %s", e, said);
    e = cmd("copy /b @\\a+@\\b @\\good"); CHECK(!e && strstr(said, "1 file(s) copied.") && holds(at("good"), "onetwo"), "%lu, %s", e, said);
    e = cmd("type @\\a >@\\good"); CHECK(!e && !*said && holds(at("good"), "one"), "%lu, %s", e, said);
}

static void sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0; UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (!r) { r = MsiViewExecute(v, 0); MsiViewClose(v); MsiCloseHandle(v); }
    CHECK(!r, "%s: %u", q, r);
}
/* a package that deletes *.txt in dir and changes app.ini there, and then fails, or does not */
static void install(const char *dir, BOOL fails)
{
    static const char *const q[] = {
        "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
        "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
        "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
        "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)",
        "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
        "INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`) VALUES ('C1', 'TARGETDIR', 0)",
        "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
        "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')",
        "CREATE TABLE `RemoveFile` (`FileKey` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255), `DirProperty` CHAR(72) NOT NULL, `InstallMode` SHORT NOT NULL PRIMARY KEY `FileKey`)",
        "INSERT INTO `RemoveFile` (`FileKey`, `Component_`, `FileName`, `DirProperty`, `InstallMode`) VALUES ('r', 'C1', '*.txt', 'WHERE', 1)",
        "CREATE TABLE `IniFile` (`IniFile` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `DirProperty` CHAR(72), `Section` CHAR(96) NOT NULL, `Key` CHAR(128) NOT NULL, `Value` CHAR(255) NOT NULL, `Action` SHORT NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `IniFile`)",
        "INSERT INTO `IniFile` (`IniFile`, `FileName`, `DirProperty`, `Section`, `Key`, `Value`, `Action`, `Component_`) VALUES ('i', 'app.ini', 'WHERE', 'a', 'key', 'new', 0, 'C1')",
        "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
        "INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES ('Fail', 19, 'fails')",
        "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)" };
    static const char *const seq[] = { "'CostInitialize', 800", "'CostFinalize', 1000", "'InstallInitialize', 1500", "'RemoveFiles', 3500", "'WriteIniValues', 5100",
        "'InstallExecute', 6400", "'InstallFinalize', 6600", "'Fail', 6500" };
    MSIHANDLE db = 0; char p[MAX_PATH], c[MAX_PATH + 40]; UINT r;
    strcpy(p, at("p.msi"));
    CHECK(!MsiOpenDatabaseA(p, MSIDBOPEN_CREATEDIRECT, &db));
    for (int i = 0; i < 15; i++) sql(db, q[i]);
    for (int i = 0; i < 7 + fails; i++) { snprintf(c, sizeof c, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES (%s)", seq[i]); sql(db, c); }
    CHECK(!MsiDatabaseCommit(db)); MsiCloseHandle(db);
    snprintf(c, sizeof c, "WHERE=\"%s\"", dir);
    r = MsiInstallProductA(p, c);
    CHECK(r == (fails ? ERROR_INSTALL_FAILURE : 0), "%s: %u", dir, r);
}
/* how many files of dir\mask hold text (NULL: whatever they hold); the name of the last one is in found */
static char found[MAX_PATH];
static int with(const char *dir, const char *mask, const char *text)
{
    WIN32_FIND_DATAA f; int n = 0; HANDLE h = FindFirstFileA(in(dir, mask), &f);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do if (!text || holds(in(dir, f.cFileName), text)) { n++; strcpy(found, f.cFileName); } while (FindNextFileA(h, &f));
    FindClose(h);
    return n;
}
#define SAVED "C:\\Config.Msi"
static void package(const char *dir, const char *text)   /* dir with a.txt and app.ini; the files are written before dir has its name */
{
    char t[MAX_PATH]; strcpy(t, at("tt_far_new"));
    CHECK(CreateDirectoryA(t, NULL), "%lu", GLE);
    put(in(t, "a.txt"), text, (DWORD)strlen(text)); put(in(t, "app.ini"), "[a]\r\nkey=old\r\n", 14);
    CHECK(MoveFileA(t, dir), "%s: %lu", dir, GLE);
}
static void rollback(void)
{
    static const char *const d[] = { "tt_far", "tt_far_tt_quota", "tt_far_tt_full" };
    static char log[200000]; char dir[MAX_PATH], text[40], l[MAX_PATH], name[MAX_PATH]; DWORD n = 0;
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    for (int i = 0; i < 3; i++) {
        strcpy(dir, at(d[i])); strcpy(l, at("log")); snprintf(text, sizeof text, "the only one of %s", d[i]);
        package(dir, text);
        HANDLE held = i == 2 ? CreateFileA(in(dir, "a.txt"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) : NULL;   /* (in use, too) */
        CHECK(!MsiEnableLogA(INSTALLLOGMODE_VERBOSE, l, 0));
        install(dir, TRUE);
        MsiEnableLogA(0, NULL, 0);
        if (held) CloseHandle(held);
        if (!i) { CHECK(holds(in(dir, "a.txt"), text) && !with(SAVED, "*.rbf", NULL)); continue; }
        CHECK(with(SAVED, "*.rbf", text) == 1 && GONE(in(dir, "a.txt")), "%s: the file is lost", d[i]);
        strcpy(name, found);
        HANDLE h = CreateFileA(l, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); ReadFile(h, log, sizeof log - 1, &n, NULL); CloseHandle(h);
        if (n > 1 && (BYTE)log[0] == 0xFF) { for (DWORD k = 0; k < n / 2; k++) log[k] = (char)((WCHAR *)log)[k]; n /= 2; }
        log[n] = 0;
        const char *told = strstr(log, name); CHECK(*name && told && !strstr(told + 1, name), "%s: the log names %s once", d[i], name);
        install(at("none"), FALSE);
        CHECK(with(SAVED, "*.rbf", text) == 1, "%s: the next installation deletes it", d[i]);
        for (WIN32_FIND_DATAA f; (h = FindFirstFileA(SAVED "\\*.rbf", &f)) != INVALID_HANDLE_VALUE; ) { FindClose(h); if (!DeleteFileA(in(SAVED, f.cFileName))) break; }
    }
}
static void backup(void)
{
    static const char ini[] = "[a]\r\nkey=old\r\n"; char dir[MAX_PATH];
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    strcpy(dir, at("tt_far"));
    package(dir, "the only one");
    install(dir, TRUE);
    CHECK(holds(in(dir, "a.txt"), "the only one"), "the file is lost");
    CHECK(holds(in(dir, "app.ini"), ini), "the .ini file is not as before");
    CHECK(!with(dir, "*.rbf", NULL) && !with(SAVED, "*.rbf", NULL), "%s is left", found);
    install(dir, FALSE);
    CHECK(GONE(in(dir, "a.txt")) && holds(in(dir, "app.ini"), "[a]\r\nkey=new\r\n"));
    CHECK(!with(dir, "*.rbf", NULL), "%s is left", found);
}

static void map(void)
{
    static char text[70000];
    const char *f = at("tt_direct");
    memset(text, 'x', sizeof text); text[65536] = 'y'; text[69999] = 'z';
    put(f, text, sizeof text);
    static const DWORD prot[] = { PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY };
    for (int i = 0; i < 3; i++) {
        DWORD old = 0;
        HANDLE h = CreateFileA(f, GENERIC_READ | (i == 1 ? GENERIC_WRITE : 0), 3, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE m = CreateFileMappingA(h, NULL, prot[i], 0, 0, NULL);
        const char *p = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : NULL;
        CHECK(p && !memcmp(p, text, sizeof text), "%d: %p, %lu", i, p, GLE);
        if (p) CHECK(!VirtualProtect((void *)p, 1, PAGE_READWRITE, &old), "%d: what is written there would reach nobody", i);
        CHECK(!p || UnmapViewOfFile(p), "%lu", GLE);
        p = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 65536, 4464) : NULL;
        CHECK(p && p[0] == 'y' && p[4463] == 'z', "%d: from 64 KB on: %p, %lu", i, p, GLE);
        if (p) UnmapViewOfFile(p);
        if (i == 1) { p = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0); CHECK(!p, "a view for writing that no write leaves"); }
        CloseHandle(m); CloseHandle(h);
    }
}

static const char *log_of(const char *what, const char *path)   /* the line as folder_during.so writes it: host paths */
{
    static char l[4][MAX_PATH + 8]; static int i;
    char *r = l[i++ & 3];
    snprintf(r, sizeof l[0], "%s %s\n", what, path + 2 /* Z: */);
    for (char *c = r; *c; c++) if (*c == '\\') *c = '/';
    return r;
}
static const char *moved(const char *from, const char *to, DWORD flags, BOOL *r)
{
    static char text[8192];
    char name[MAX_PATH], log[MAX_PATH + 2] = "Z:";
    DWORD n = 0, e;
    GetEnvironmentVariableA("TT_SYNC_LOG", name, sizeof name);
    strcat(log, name);
    HANDLE h = CreateFileA(log, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && SetEndOfFile(h), "%s: %lu", log, GLE);
    SetLastError(0);
    *r = MoveFileExA(from, to, flags); e = GetLastError();
    ReadFile(h, text, sizeof text - 1, &n, NULL);
    text[n] = 0;
    CloseHandle(h);
    SetLastError(e);
    return text;
}
static void through(void)
{
    char one[MAX_PATH], two[MAX_PATH], far_dir[MAX_PATH];
    const char *l, *a, *b; BOOL r;
    CHECK(GetEnvironmentVariableA("TT_SYNC_LOG", NULL, 0), "no log");
    strcpy(one, at("one")); strcpy(two, at("two")); strcpy(far_dir, in(O, "far"));
    CreateDirectoryA(one, NULL); CreateDirectoryA(two, NULL); CreateDirectoryA(far_dir, NULL);
    CreateDirectoryA(at("tt_badsync"), NULL); CreateDirectoryA(in(O, "tt_badsync"), NULL);
    put(in(one, "f"), "text", 4);

    l = moved(in(one, "f"), in(two, "f"), MOVEFILE_WRITE_THROUGH, &r);
    a = strstr(l, log_of("sync", two)); b = strstr(l, log_of("sync", one));
    CHECK(r && a && b, "%d, %lu:\n%s", r, GLE, l);
    l = moved(in(two, "f"), in(one, "f"), MOVEFILE_REPLACE_EXISTING, &r);
    CHECK(r && !strstr(l, "sync "), "a move without the flag waits for the disk: %d\n%s", r, l);

    CreateDirectoryA(in(one, "sub"), NULL);
    l = moved(in(one, "sub\\"), in(two, "sub\\"), MOVEFILE_WRITE_THROUGH, &r);
    CHECK(r && strstr(l, log_of("sync", two)) && strstr(l, log_of("sync", one)), "a folder given with a backslash at its end: %d, %lu:\n%s", r, GLE, l);

    l = moved(in(one, "f"), in(far_dir, "f"), MOVEFILE_WRITE_THROUGH | MOVEFILE_COPY_ALLOWED, &r);
    a = strstr(l, log_of("sync", in(far_dir, "f"))); b = strstr(l, log_of("sync", far_dir));
    const char *gone = strstr(l, log_of("unlink", in(one, "f"))), *c = strstr(l, log_of("sync", one));
    CHECK(r && a && b && gone && c && a < b && b < gone && gone < c, "%d, %lu: the copy, its folder, the source, its folder:\n%s", r, GLE, l);
    CHECK(holds(in(far_dir, "f"), "text") && GONE(in(one, "f")), "%lu", GLE);

    /* a folder the disk refuses */
    put(in(one, "f"), "text", 4);
    l = moved(in(one, "f"), in(in(O, "tt_badsync"), "f"), MOVEFILE_WRITE_THROUGH | MOVEFILE_COPY_ALLOWED, &r);
    CHECK(!r && GLE == ERROR_IO_DEVICE && holds(in(one, "f"), "text") && GONE(in(in(O, "tt_badsync"), "f")), "%d, %lu:\n%s", r, GLE, l);
    l = moved(in(one, "f"), at("tt_badsync\\f"), MOVEFILE_WRITE_THROUGH, &r);
    CHECK(r && GLE != ERROR_IO_DEVICE && holds(at("tt_badsync\\f"), "text") && GONE(in(one, "f")), "a rename is done, whatever the folder's sync says: %d, %lu:\n%s", r, GLE, l);

    /* only the folder of the old name: the file is at its new one, that is no failure */
    char bad[MAX_PATH]; strcpy(bad, in(O, "tt_badsync"));
    put(in(at("tt_badsync"), "g"), "text", 4);
    l = moved(in(at("tt_badsync"), "g"), in(far_dir, "g"), MOVEFILE_WRITE_THROUGH | MOVEFILE_COPY_ALLOWED, &r);
    CHECK(r && GLE != ERROR_IO_DEVICE && holds(in(far_dir, "g"), "text") && GONE(in(at("tt_badsync"), "g")), "%d, %lu:\n%s", r, GLE, l);
    put(in(at("tt_badsync"), "ro"), "text", 4); SetFileAttributesA(in(at("tt_badsync"), "ro"), FILE_ATTRIBUTE_READONLY);
    l = moved(in(at("tt_badsync"), "ro"), in(far_dir, "ro"), MOVEFILE_WRITE_THROUGH | MOVEFILE_COPY_ALLOWED, &r);
    CHECK(r && GLE != ERROR_IO_DEVICE && holds(in(far_dir, "ro"), "text") && GONE(in(at("tt_badsync"), "ro")), "read-only: %d, %lu:\n%s", r, GLE, l);
    SetFileAttributesA(in(far_dir, "ro"), FILE_ATTRIBUTE_NORMAL);
    put(in(at("tt_badsync"), "g"), "text", 4);
    l = moved(in(at("tt_badsync"), "g"), in(one, "g"), MOVEFILE_WRITE_THROUGH, &r);
    CHECK(r && GLE != ERROR_IO_DEVICE && holds(in(one, "g"), "text") && strstr(l, log_of("sync", one)), "%d, %lu:\n%s", r, GLE, l);
    /* a read-only file to a folder the disk refuses: no copy stays */
    SetFileAttributesA(in(one, "g"), FILE_ATTRIBUTE_READONLY);
    l = moved(in(one, "g"), in(bad, "g"), MOVEFILE_WRITE_THROUGH | MOVEFILE_COPY_ALLOWED, &r);
    CHECK(!r && GLE == ERROR_IO_DEVICE && GetFileAttributesA(in(one, "g")) == FILE_ATTRIBUTE_READONLY && GONE(in(bad, "g")), "%d, %lu:\n%s", r, GLE, l);
    SetFileAttributesA(in(bad, "g"), FILE_ATTRIBUTE_NORMAL); SetFileAttributesA(in(one, "g"), FILE_ATTRIBUTE_NORMAL);
    /* inside one folder: that folder, once */
    l = moved(in(one, "g"), in(one, "h"), MOVEFILE_WRITE_THROUGH, &r);
    a = strstr(l, log_of("sync", one)); CHECK(r && a && !strstr(a + 1, log_of("sync", one)), "%d, %lu:\n%s", r, GLE, l);
    char cwd[MAX_PATH]; GetCurrentDirectoryA(MAX_PATH, cwd); SetCurrentDirectoryA(one);   /* names without a folder */
    l = moved("h", "i", MOVEFILE_WRITE_THROUGH, &r);
    a = strstr(l, log_of("sync", one)); CHECK(r && a && !strstr(a + 1, log_of("sync", one)), "%d, %lu:\n%s", r, GLE, l);
    l = moved("i", in(two, "i"), MOVEFILE_WRITE_THROUGH, &r);
    CHECK(r && strstr(l, log_of("sync", two)) && strstr(l, log_of("sync", one)), "%d, %lu:\n%s", r, GLE, l);
    SetCurrentDirectoryA(cwd);
}

/* a new folder: entries that run side by side have a process namespace each, so equal ids, but one /tmp */
static void own_folder(char d[MAX_PATH], const char *in)
{
    DWORD n = GetCurrentProcessId();
    BOOL made;
    do snprintf(d, MAX_PATH, "%s\\ttfc-%lu", in, (unsigned long)n++); while (!(made = CreateDirectoryA(d, NULL)) && GLE == ERROR_ALREADY_EXISTS);
    CHECK(made, "%s: %lu", d, GLE);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } t[] = { { "copy", copy }, { "save", save }, { "map", map }, { "through", through }, { "writers", writers }, { "cmd", shell },
        { "rollback", rollback }, { "backup", backup } };
    int ran = 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    own_folder(D, argc == 2 && strstr("rollback backup", argv[1]) ? "C:" : "Z:\\tmp");   /* (the installer deletes files of C: only) */
    own_folder(O, "Z:\\dev\\shm");
    for (int i = 0; i < 8; i++) if (argc == 2 && !strcmp(argv[1], t[i].name)) { t[i].f(); ran++; }
    CHECK(ran == 1, "which part?");
    for (int i = 0; i < 2; i++) {
        SHFILEOPSTRUCTA op = { NULL, FO_DELETE, in(i ? O : D, ""), NULL, FOF_NO_UI };
        ((char *)op.pFrom)[strlen(op.pFrom) - 1] = 0;
        SHFileOperationA(&op);
    }
    if (g_fail) printf("%d failed\n", g_fail);
    else printf("TEST_FILE_CLOSE_1440 OK\n");
    return g_fail != 0;
}

/*
 * Wave 1435 Systemic Sibling Hardening — Batch A regression test (dual-arch):
 *   Class 1: Safe Windows child name + symlink/reparse guards in attrib.exe and SHFileOperationW
 *   Class 2: Off-lock guest pointer probes/writes (Authz, SetupGetFileQueueCount, StringTable,
 *            NetpOpenConfigData, Tbsi_Context_Create, bcp47langs, MSHTML IOleObject)
 *   Class 3: tt_probe_com_iface(check_slots_nonnull=true) + tt::AppCall on guest COM callbacks
 *            (shlwapi_stream, shlwapi_com, xmllite, hlink, propsys, mshtml)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <shellapi.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ---- minimal COM vtable structs (no extra SDK headers required) ---- */

typedef struct {
    void **lpVtbl;
} FakeObj;

static HRESULT WINAPI dummy_qi(void *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI dummy_release(void *self) { (void)self; return 1; }

/* ---- Real guest-implemented IStream to verify tt::AppCall round-trips ---- */

typedef struct GuestStream {
    void **lpVtbl;
    LONG refs;
    BYTE buf[8192];
    ULONG size;
    ULONG pos;
    int read_calls;
    int write_calls;
    int seek_calls;
    int stat_calls;
} GuestStream;

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ISeqStream = { 0x0C733A30, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kIID_IStream = { 0x0000000C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistStreamInit = { 0x7FD52380, 0x4E07, 0x101B, { 0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13 } };
static const GUID kIID_IOleObject = { 0x00000112, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IXmlReader = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID kIID_IXmlWriter = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID kIID_IHlink = { 0x79EAC9C3, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IPropertyStore = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };
static const GUID kIID_IPropertySetStorage = { 0x0000013A, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPropertyChangeArray = { 0x380F5CAD, 0x1B5E, 0x42F2, { 0x80,0x5D,0x63,0x7F,0xD3,0x92,0xD3,0x1E } };
static const GUID kIID_INetworkInformationStatics = { 0x5074F851, 0x950D, 0x4165, { 0x9C,0x15,0x36,0x56,0x19,0x48,0x1E,0xEA } };

/* 3-slot-only object that answers QI(IID_IPropertySetStorage) with itself (slots 3..6 are NULL) */
typedef struct ShortPSS {
    void **lpVtbl;
    LONG refs;
} ShortPSS;
static HRESULT WINAPI spss_qi(void *self, const GUID *riid, void **ppv)
{
    ShortPSS *p = (ShortPSS *)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IPropertySetStorage)) {
        InterlockedIncrement(&p->refs);
        *ppv = p;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI spss_addref(void *self) { return (ULONG)InterlockedIncrement(&((ShortPSS *)self)->refs); }
static ULONG WINAPI spss_release(void *self) { return (ULONG)InterlockedDecrement(&((ShortPSS *)self)->refs); }

/* Guest WinRT IAsyncOperationCompletedHandler */
typedef struct GuestAsyncHandler {
    void **lpVtbl;
    LONG refs;
    int invoke_calls;
} GuestAsyncHandler;
static HRESULT WINAPI gah_qi(void *self, const GUID *riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    InterlockedIncrement(&((GuestAsyncHandler *)self)->refs);
    *ppv = self;
    return S_OK;
}
static ULONG WINAPI gah_addref(void *self) { return (ULONG)InterlockedIncrement(&((GuestAsyncHandler *)self)->refs); }
static ULONG WINAPI gah_release(void *self) { return (ULONG)InterlockedDecrement(&((GuestAsyncHandler *)self)->refs); }
static HRESULT WINAPI gah_invoke(void *self, void *op, int status)
{
    (void)op; (void)status;
    ((GuestAsyncHandler *)self)->invoke_calls++;
    return S_OK;
}

static HRESULT WINAPI gs_qi(void *self, const GUID *riid, void **ppv)
{
    GuestStream *s = (GuestStream *)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_ISeqStream) || IsEqualGUID(riid, &kIID_IStream)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gs_addref(void *self) { return (ULONG)InterlockedIncrement(&((GuestStream *)self)->refs); }
static ULONG WINAPI gs_release(void *self) { return (ULONG)InterlockedDecrement(&((GuestStream *)self)->refs); }
static HRESULT WINAPI gs_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    GuestStream *s = (GuestStream *)self;
    s->read_calls++;
    ULONG avail = s->pos < s->size ? s->size - s->pos : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take && pv) memcpy(pv, s->buf + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI gs_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    GuestStream *s = (GuestStream *)self;
    s->write_calls++;
    ULONG cap = s->pos < sizeof(s->buf) ? (ULONG)sizeof(s->buf) - s->pos : 0;
    ULONG put = cb < cap ? cb : cap;
    if (put && pv) memcpy(s->buf + s->pos, pv, put);
    s->pos += put;
    if (s->pos > s->size) s->size = s->pos;
    if (pcbWritten) *pcbWritten = put;
    return put == cb ? S_OK : STG_E_MEDIUMFULL;
}
static HRESULT WINAPI gs_seek(void *self, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    GuestStream *s = (GuestStream *)self;
    s->seek_calls++;
    int64_t base = origin == 0 ? 0 : (origin == 1 ? (int64_t)s->pos : (int64_t)s->size);
    int64_t np = base + move.QuadPart;
    if (np < 0) np = 0;
    if (np > (int64_t)sizeof(s->buf)) np = (int64_t)sizeof(s->buf);
    s->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}
static HRESULT WINAPI gs_setsize(void *self, ULARGE_INTEGER n)
{
    GuestStream *s = (GuestStream *)self;
    if (n.QuadPart > sizeof(s->buf)) return STG_E_MEDIUMFULL;
    s->size = (ULONG)n.QuadPart;
    return S_OK;
}
static HRESULT WINAPI gs_copyto(void *self, void *dst, ULARGE_INTEGER n, ULARGE_INTEGER *rd, ULARGE_INTEGER *wr)
{
    (void)self; (void)dst; (void)n; (void)rd; (void)wr;
    return E_NOTIMPL;
}
static HRESULT WINAPI gs_commit(void *self, DWORD fl) { (void)self; (void)fl; return S_OK; }
static HRESULT WINAPI gs_revert(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI gs_lock(void *self, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)self; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI gs_unlock(void *self, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)self; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI gs_stat(void *self, STATSTG *st, DWORD fl)
{
    GuestStream *s = (GuestStream *)self;
    (void)fl;
    s->stat_calls++;
    if (!st) return STG_E_INVALIDPOINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = s->size;
    return S_OK;
}
static HRESULT WINAPI gs_clone(void *self, void **out) { (void)self; if (out) *out = NULL; return E_NOTIMPL; }

static void *g_gs_vtbl[14] = {
    (void *)gs_qi, (void *)gs_addref, (void *)gs_release,
    (void *)gs_read, (void *)gs_write, (void *)gs_seek, (void *)gs_setsize,
    (void *)gs_copyto, (void *)gs_commit, (void *)gs_revert,
    (void *)gs_lock, (void *)gs_unlock, (void *)gs_stat, (void *)gs_clone
};

static void gs_init(GuestStream *s)
{
    memset(s, 0, sizeof(*s));
    s->lpVtbl = g_gs_vtbl;
    s->refs = 1;
}

/* ---- Class 1: attrib.exe & SHFileOperationW symlink / unsafe child name checks ---- */

static int run_cmd_wait(const wchar_t *cmdline)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    wchar_t buf[1024];
    wcsncpy(buf, cmdline, 1023);
    buf[1023] = 0;
    if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return -1;
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int)ec;
}

static void mkfile_w(const wchar_t *path, const char *text)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(h, text, (DWORD)strlen(text), &wr, NULL);
        CloseHandle(h);
    }
}

static void test_class1_fs_guards(void)
{
    wchar_t tmp[MAX_PATH], base[MAX_PATH], sub[MAX_PATH], extdir[MAX_PATH];
    wchar_t normal[MAX_PATH], target[MAX_PATH], extkeep[MAX_PATH], flnk[MAX_PATH], dlnk[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(base, MAX_PATH, L"%sw1435_cls1_%lu", tmp, (unsigned long)GetCurrentProcessId());
    _snwprintf(sub, MAX_PATH, L"%s\\sub", base);
    _snwprintf(extdir, MAX_PATH, L"%s\\extdir", base);
    _snwprintf(normal, MAX_PATH, L"%s\\inside.txt", sub);
    _snwprintf(target, MAX_PATH, L"%s\\target.txt", base);
    _snwprintf(extkeep, MAX_PATH, L"%s\\keep.txt", extdir);
    _snwprintf(flnk, MAX_PATH, L"%s\\filelink.txt", sub);
    _snwprintf(dlnk, MAX_PATH, L"%s\\dirlink", sub);

    CreateDirectoryW(base, NULL);
    CreateDirectoryW(sub, NULL);
    CreateDirectoryW(extdir, NULL);
    mkfile_w(normal, "inside");
    mkfile_w(target, "target");
    mkfile_w(extkeep, "keep");
    SetFileAttributesW(normal, FILE_ATTRIBUTE_NORMAL);
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL);
    SetFileAttributesW(extkeep, FILE_ATTRIBUTE_NORMAL);

    /* Create file symlink + dir symlink inside sub */
    BOOLEAN fl_ok = CreateSymbolicLinkW(flnk, target, 0);
    BOOLEAN dl_ok = CreateSymbolicLinkW(dlnk, extdir, SYMBOLIC_LINK_FLAG_DIRECTORY);
    CHECK(fl_ok != 0, "CreateSymbolicLinkW(file) failed: %lu", (unsigned long)GetLastError());
    CHECK(dl_ok != 0, "CreateSymbolicLinkW(dir) failed: %lu", (unsigned long)GetLastError());

    /* attrib +R /S sub\* must mark inside.txt +R, and NEVER mutate target.txt or extdir\keep.txt */
    wchar_t cmd[1024];
    _snwprintf(cmd, 1024, L"attrib.exe +R /S \"%s\\*\"", sub);
    int ec = run_cmd_wait(cmd);
    CHECK(ec >= 0, "attrib.exe failed to launch");
    DWORD a_in = GetFileAttributesW(normal);
    DWORD a_tgt = GetFileAttributesW(target);
    DWORD a_ext = GetFileAttributesW(extkeep);
    CHECK(a_in != INVALID_FILE_ATTRIBUTES && (a_in & FILE_ATTRIBUTE_READONLY),
          "inside.txt expected +R, got %#lx", (unsigned long)a_in);
    CHECK(a_tgt != INVALID_FILE_ATTRIBUTES && !(a_tgt & FILE_ATTRIBUTE_READONLY),
          "file symlink target was mutated to +R! attrs=%#lx", (unsigned long)a_tgt);
    CHECK(a_ext != INVALID_FILE_ATTRIBUTES && !(a_ext & FILE_ATTRIBUTE_READONLY),
          "dir symlink target file was mutated to +R! attrs=%#lx", (unsigned long)a_ext);

    /* Direct attrib +R on file symlink must not mutate target either */
    _snwprintf(cmd, 1024, L"attrib.exe +R \"%s\"", flnk);
    ec = run_cmd_wait(cmd);
    CHECK(ec != 0, "direct attrib +R on symlink should fail, got %d", ec);
    a_tgt = GetFileAttributesW(target);
    CHECK(a_tgt != INVALID_FILE_ATTRIBUTES && !(a_tgt & FILE_ATTRIBUTE_READONLY),
          "direct attrib +R mutated symlink target! attrs=%#lx", (unsigned long)a_tgt);

    /* Clear +R and test attrib +R /S & SHFileOperationW with trailing-dot host file inside a folder */
    SetFileAttributesW(normal, FILE_ATTRIBUTE_NORMAL);
    wchar_t dotdir[MAX_PATH], sibfile[MAX_PATH], verbdot[MAX_PATH + 8];
    _snwprintf(dotdir, MAX_PATH, L"%s\\dotdir", base);
    _snwprintf(sibfile, MAX_PATH, L"%s\\foo", dotdir);
    _snwprintf(verbdot, MAX_PATH + 8, L"\\\\?\\%s\\foo.", dotdir);
    CreateDirectoryW(dotdir, NULL);
    mkfile_w(sibfile, "keepme");
    SetFileAttributesW(sibfile, FILE_ATTRIBUTE_NORMAL);
    HANDLE hd = CreateFileW(verbdot, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hd != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hd, "dot", 3, &wr, NULL);
        CloseHandle(hd);
        /* attrib +R on dotdir\* skips unsafe trailing-dot child while still marking sibling foo +R */
        _snwprintf(cmd, 1024, L"attrib.exe +R \"%s\\*\"", dotdir);
        ec = run_cmd_wait(cmd);
        CHECK(ec == 0, "attrib.exe +R on dotdir\\* failed: ec=%d", ec);
        DWORD a_sib = GetFileAttributesW(sibfile);
        DWORD a_dot = GetFileAttributesW(verbdot);
        CHECK(a_sib != INVALID_FILE_ATTRIBUTES && (a_sib & FILE_ATTRIBUTE_READONLY),
              "dotdir\\foo expected +R, got %#lx", (unsigned long)a_sib);
        CHECK(a_dot != INVALID_FILE_ATTRIBUTES && !(a_dot & FILE_ATTRIBUTE_READONLY),
              "dotdir\\foo. should be skipped by attrib, got %#lx", (unsigned long)a_dot);
        SetFileAttributesW(sibfile, FILE_ATTRIBUTE_NORMAL);
        /* SHFileOperationW(FO_DELETE) on dotdir cleans up foo and foo. via \\?\ without touching target.txt */
        wchar_t from[MAX_PATH + 2];
        memset(from, 0, sizeof(from));
        wcscpy(from, dotdir);
        SHFILEOPSTRUCTW op;
        memset(&op, 0, sizeof(op));
        op.wFunc = FO_DELETE;
        op.pFrom = from;
        op.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
        int r = SHFileOperationW(&op);
        CHECK(r == 0, "SHFileOperationW(FO_DELETE) on dotdir failed: %d", r);
        CHECK(GetFileAttributesW(dotdir) == INVALID_FILE_ATTRIBUTES, "dotdir still exists after FO_DELETE");
        CHECK(GetFileAttributesW(target) != INVALID_FILE_ATTRIBUTES, "target.txt unexpectedly deleted");
    }

    /* Cleanup */
    DeleteFileW(sibfile);
    RemoveDirectoryW(dotdir);
    DeleteFileW(flnk);
    RemoveDirectoryW(dlnk);
    DeleteFileW(normal);
    DeleteFileW(target);
    DeleteFileW(extkeep);
    RemoveDirectoryW(sub);
    RemoveDirectoryW(extdir);
    RemoveDirectoryW(base);
}

/* ---- Class 2: Off-lock guest pointer probes & lock-leak immunity ---- */

static void test_class2_offlock_writes(void *ro_page, void *na_page)
{
    /* 1. authz.dll */
    HMODULE hAuthz = LoadLibraryA("authz.dll");
    CHECK(hAuthz != NULL, "LoadLibrary(authz.dll) failed");
    if (hAuthz) {
        typedef BOOL (WINAPI *pAuthzInitRM)(DWORD, void *, void *, void *, const WCHAR *, HANDLE *);
        typedef BOOL (WINAPI *pAuthzFreeRM)(HANDLE);
        typedef BOOL (WINAPI *pAuthzRegEv)(DWORD, const WCHAR *, HANDLE *);
        typedef BOOL (WINAPI *pAuthzUnregEv)(DWORD, HANDLE *);
        typedef BOOL (WINAPI *pAuthziAlloc)(void **, USHORT);
        typedef BOOL (WINAPI *pAuthziFree)(void *);
        typedef BOOL (WINAPI *pAuthziInitEvType)(DWORD, USHORT, USHORT, USHORT, HANDLE *);
        typedef BOOL (WINAPI *pAuthziFreeEvType)(HANDLE);
        typedef BOOL (WINAPI *pAuthziInitQ)(HANDLE, DWORD, DWORD, DWORD, HANDLE *);
        typedef BOOL (WINAPI *pAuthziFreeQ)(HANDLE);

        pAuthzInitRM fnInitRM = (pAuthzInitRM)GetProcAddress(hAuthz, "AuthzInitializeResourceManager");
        pAuthzFreeRM fnFreeRM = (pAuthzFreeRM)GetProcAddress(hAuthz, "AuthzFreeResourceManager");
        pAuthzRegEv fnRegEv = (pAuthzRegEv)GetProcAddress(hAuthz, "AuthzRegisterSecurityEventSource");
        pAuthzUnregEv fnUnregEv = (pAuthzUnregEv)GetProcAddress(hAuthz, "AuthzUnregisterSecurityEventSource");
        pAuthziAlloc fnAlloc = (pAuthziAlloc)GetProcAddress(hAuthz, "AuthziAllocateAuditParams");
        pAuthziFree fnFree = (pAuthziFree)GetProcAddress(hAuthz, "AuthziFreeAuditParams");
        pAuthziInitEvType fnInitET = (pAuthziInitEvType)GetProcAddress(hAuthz, "AuthziInitializeAuditEventType");
        pAuthziFreeEvType fnFreeET = (pAuthziFreeEvType)GetProcAddress(hAuthz, "AuthziFreeAuditEventType");
        pAuthziInitQ fnInitQ = (pAuthziInitQ)GetProcAddress(hAuthz, "AuthziInitializeAuditQueue");
        pAuthziFreeQ fnFreeQ = (pAuthziFreeQ)GetProcAddress(hAuthz, "AuthziFreeAuditQueue");

        if (fnInitRM && fnFreeRM) {
            CHECK(!fnInitRM(1, NULL, NULL, NULL, L"test", (HANDLE *)ro_page), "AuthzInitRM(ro_page) should fail");
            HANDLE hrm = NULL;
            CHECK(fnInitRM(1, NULL, NULL, NULL, L"test", &hrm) && hrm != NULL, "AuthzInitRM valid failed");
            if (hrm) fnFreeRM(hrm);
        }
        if (fnRegEv && fnUnregEv) {
            CHECK(!fnRegEv(0, L"src1435", (HANDLE *)ro_page), "AuthzRegEv(ro_page) should fail");
            HANDLE hp = NULL;
            CHECK(fnRegEv(0, L"src1435", &hp) && hp != NULL, "AuthzRegEv valid failed");
            CHECK(!fnUnregEv(0, (HANDLE *)ro_page), "AuthzUnregEv(ro_page) should fail");
            if (hp) CHECK(fnUnregEv(0, &hp) && hp == NULL, "AuthzUnregEv valid failed");
        }
        if (fnAlloc && fnFree) {
            CHECK(!fnAlloc((void **)ro_page, 1), "AuthziAlloc(ro_page) should fail");
            void *p = NULL;
            CHECK(fnAlloc(&p, 1) && p != NULL, "AuthziAlloc valid failed");
            if (p) fnFree(p);
        }
        if (fnInitET && fnFreeET) {
            CHECK(!fnInitET(0, 1, 1, 0, (HANDLE *)ro_page), "AuthziInitEvType(ro_page) should fail");
            HANDLE het = NULL;
            CHECK(fnInitET(0, 1, 1, 0, &het) && het != NULL, "AuthziInitEvType valid failed");
            if (het) fnFreeET(het);
        }
        if (fnInitQ && fnFreeQ) {
            CHECK(!fnInitQ(NULL, 0, 10, 1, (HANDLE *)ro_page), "AuthziInitQ(ro_page) should fail");
            HANDLE hq = NULL;
            CHECK(fnInitQ(NULL, 0, 10, 1, &hq) && hq != NULL, "AuthziInitQ valid failed");
            if (hq) fnFreeQ(hq);
        }
    }

    /* 2. setupapi.dll */
    HMODULE hSetup = LoadLibraryA("setupapi.dll");
    CHECK(hSetup != NULL, "LoadLibrary(setupapi.dll) failed");
    if (hSetup) {
        typedef void *(WINAPI *pOpenQ)(void);
        typedef BOOL (WINAPI *pCloseQ)(void *);
        typedef BOOL (WINAPI *pGetQCount)(void *, UINT, UINT *);
        typedef void *(WINAPI *pSTInitEx)(DWORD, DWORD);
        typedef void (WINAPI *pSTDestroy)(void *);
        typedef DWORD (WINAPI *pSTAddEx)(void *, const WCHAR *, DWORD, const void *, DWORD);
        typedef BOOL (WINAPI *pSTGetEx)(void *, DWORD, void *, DWORD);
        typedef BOOL (WINAPI *pSTSetEx)(void *, DWORD, const void *, DWORD);

        pOpenQ fnOpenQ = (pOpenQ)GetProcAddress(hSetup, "SetupOpenFileQueue");
        pCloseQ fnCloseQ = (pCloseQ)GetProcAddress(hSetup, "SetupCloseFileQueue");
        pGetQCount fnGetQCount = (pGetQCount)GetProcAddress(hSetup, "SetupGetFileQueueCount");
        if (fnOpenQ && fnCloseQ && fnGetQCount) {
            void *q = fnOpenQ();
            CHECK(q && q != INVALID_HANDLE_VALUE, "SetupOpenFileQueue failed");
            if (q && q != INVALID_HANDLE_VALUE) {
                CHECK(!fnGetQCount(q, 0, (UINT *)ro_page), "SetupGetFileQueueCount(ro_page) should fail");
                UINT cnt = 99;
                CHECK(fnGetQCount(q, 0, &cnt) && cnt == 0, "SetupGetFileQueueCount valid failed");
                fnCloseQ(q);
            }
        }
        pSTInitEx fnSTInit = (pSTInitEx)GetProcAddress(hSetup, "pSetupStringTableInitializeEx");
        pSTDestroy fnSTDest = (pSTDestroy)GetProcAddress(hSetup, "pSetupStringTableDestroy");
        pSTAddEx fnSTAdd = (pSTAddEx)GetProcAddress(hSetup, "pSetupStringTableAddStringEx");
        pSTGetEx fnSTGet = (pSTGetEx)GetProcAddress(hSetup, "pSetupStringTableGetExtraData");
        pSTSetEx fnSTSet = (pSTSetEx)GetProcAddress(hSetup, "pSetupStringTableSetExtraData");
        if (fnSTInit && fnSTDest && fnSTAdd && fnSTGet && fnSTSet) {
            void *st = fnSTInit(16, 0);
            CHECK(st != NULL, "pSetupStringTableInitializeEx failed");
            if (st) {
                DWORD init_ex[4] = { 1, 2, 3, 4 };
                DWORD id = fnSTAdd(st, L"key1435", 1, init_ex, sizeof(init_ex));
                CHECK(id != (DWORD)-1, "StringTableAddStringEx failed");
                CHECK(!fnSTGet(st, id, ro_page, 16), "StringTableGetExtraData(ro_page) should fail");
                CHECK(!fnSTSet(st, id, na_page, 16), "StringTableSetExtraData(na_page) should fail");
                DWORD new_ex[4] = { 5, 6, 7, 8 }, out_ex[4] = { 0 };
                CHECK(fnSTSet(st, id, new_ex, 16), "StringTableSetExtraData valid failed");
                CHECK(fnSTGet(st, id, out_ex, 16) && out_ex[0] == 5 && out_ex[3] == 8,
                      "StringTableGetExtraData valid mismatch");
                fnSTDest(st);
            }
        }
    }

    /* 3. netapi32.dll: NetpOpenConfigData */
    HMODULE hNet = LoadLibraryA("netapi32.dll");
    if (hNet) {
        typedef DWORD (WINAPI *pOpenCfg)(void **, const WCHAR *, const WCHAR *, BOOL);
        typedef DWORD (WINAPI *pCloseCfg)(void *);
        pOpenCfg fnOpen = (pOpenCfg)GetProcAddress(hNet, "NetpOpenConfigData");
        pCloseCfg fnClose = (pCloseCfg)GetProcAddress(hNet, "NetpCloseConfigData");
        if (fnOpen && fnClose) {
            DWORD r = fnOpen((void **)ro_page, NULL, L"LanmanServer", FALSE);
            CHECK(r == ERROR_NOACCESS, "NetpOpenConfigData(ro_page): expected 998, got %lu", (unsigned long)r);
            void *cfg = NULL;
            r = fnOpen(&cfg, NULL, L"LanmanServer", FALSE);
            CHECK(r == 0 && cfg != NULL, "NetpOpenConfigData valid failed: %lu", (unsigned long)r);
            if (cfg) fnClose(cfg);
        }
    }

    /* 4. tbs.dll: Tbsi_Context_Create */
    HMODULE hTbs = LoadLibraryA("tbs.dll");
    if (hTbs) {
        typedef UINT32 (WINAPI *pTbsCreate)(const void *, void **);
        pTbsCreate fnCreate = (pTbsCreate)GetProcAddress(hTbs, "Tbsi_Context_Create");
        if (fnCreate) {
            struct { UINT32 ver; UINT32 flags; } params = { 2, 0x4u };
            UINT32 r = fnCreate(&params, (void **)ro_page);
            CHECK(r == 0x80284002u /* TBS_E_BAD_PARAMETER */,
                  "Tbsi_Context_Create(ro_page): expected 0x80284002, got %#x", r);
        }
    }

    /* 5. bcp47langs.dll */
    HMODULE hBcp = LoadLibraryA("bcp47langs.dll");
    if (hBcp) {
        typedef HRESULT (WINAPI *pGetOptOut)(BOOL *);
        pGetOptOut fnHttp = (pGetOptOut)GetProcAddress(hBcp, "GetHttpAcceptLanguageOptOut");
        pGetOptOut fnLoc = (pGetOptOut)GetProcAddress(hBcp, "GetUserLocaleFromLanguageProfileOptOut");
        if (fnHttp) {
            CHECK(fnHttp((BOOL *)ro_page) == E_POINTER, "GetHttpAcceptLanguageOptOut(ro_page) != E_POINTER");
            BOOL v = FALSE;
            CHECK(fnHttp(&v) == S_OK, "GetHttpAcceptLanguageOptOut valid failed");
        }
        if (fnLoc) {
            CHECK(fnLoc((BOOL *)ro_page) == E_POINTER, "GetUserLocaleFromLanguageProfileOptOut(ro_page) != E_POINTER");
            BOOL v = FALSE;
            CHECK(fnLoc(&v) == S_OK, "GetUserLocaleFromLanguageProfileOptOut valid failed");
        }
    }
}

/* ---- Class 3: Bad COM vtables + guest COM IStream under tt::AppCall ---- */

static void test_class3_com_hardening(void *ro_page, void *na_page)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    static void *null_slot_vtbl[32];
    memset(null_slot_vtbl, 0, sizeof(null_slot_vtbl));
    null_slot_vtbl[0] = (void *)dummy_qi;
    null_slot_vtbl[1] = (void *)dummy_addref;
    null_slot_vtbl[2] = (void *)dummy_release;

    FakeObj bad_vptr = { (void **)na_page };
    FakeObj null_slots = { null_slot_vtbl };

    /* 1. shlwapi: IStream_* + FileStream::CopyTo + SHWrite/ReadDataBlockList + IUnknown_* */
    HMODULE hShl = LoadLibraryA("shlwapi.dll");
    CHECK(hShl != NULL, "LoadLibrary(shlwapi.dll) failed");
    if (hShl) {
        typedef HRESULT (WINAPI *pCreateStmW)(const WCHAR *, DWORD, void **);
        typedef HRESULT (WINAPI *pIStmRead)(void *, void *, ULONG);
        typedef HRESULT (WINAPI *pIStmWrite)(void *, const void *, ULONG);
        typedef HRESULT (WINAPI *pIStmReset)(void *);
        typedef HRESULT (WINAPI *pIStmSize)(void *, ULARGE_INTEGER *);
        typedef BOOL (WINAPI *pSHIsEmpty)(void *);
        typedef HRESULT (WINAPI *pSHWriteDBL)(void *, void *);
        typedef HRESULT (WINAPI *pSHReadDBL)(void *, void **);
        typedef HRESULT (WINAPI *pUnkGetWin)(void *, HWND *);
        typedef HRESULT (WINAPI *pUnkMod)(void *, BOOL);
        typedef HRESULT (WINAPI *pUnkClsid)(void *, GUID *);
        typedef BOOL (WINAPI *pSameObj)(void *, void *);
        typedef HRESULT (WINAPI *pWeakQI)(void *, void *, const GUID *, void **);
        typedef void (WINAPI *pWeakRel)(void *, void **);

        pCreateStmW fnCreateStm = (pCreateStmW)GetProcAddress(hShl, "SHCreateStreamOnFileW");
        pIStmRead fnRd = (pIStmRead)GetProcAddress(hShl, "IStream_Read");
        pIStmWrite fnWr = (pIStmWrite)GetProcAddress(hShl, "IStream_Write");
        pIStmReset fnRst = (pIStmReset)GetProcAddress(hShl, "IStream_Reset");
        pIStmSize fnSz = (pIStmSize)GetProcAddress(hShl, "IStream_Size");
        pSHIsEmpty fnEmpty = (pSHIsEmpty)GetProcAddress(hShl, "SHIsEmptyStream");
        pSHWriteDBL fnWDBL = (pSHWriteDBL)GetProcAddress(hShl, "SHWriteDataBlockList");
        pSHReadDBL fnRDBL = (pSHReadDBL)GetProcAddress(hShl, "SHReadDataBlockList");
        pUnkGetWin fnGetWin = (pUnkGetWin)GetProcAddress(hShl, "IUnknown_GetWindow");
        pUnkMod fnMod = (pUnkMod)GetProcAddress(hShl, "IUnknown_EnableModeless");
        pUnkClsid fnClsid = (pUnkClsid)GetProcAddress(hShl, "IUnknown_GetClassID");
        pSameObj fnSame = (pSameObj)GetProcAddress(hShl, "SHIsSameObject");
        pWeakQI fnWeakQI = (pWeakQI)GetProcAddress(hShl, "SHWeakQueryInterface");
        pWeakRel fnWeakRel = (pWeakRel)GetProcAddress(hShl, "SHWeakReleaseInterface");

        /* Guest stream through IStream_* helpers (AppCall) */
        GuestStream gs;
        gs_init(&gs);
        const char msg[] = "AppCall1435!";
        char rbuf[32] = { 0 };
        ULARGE_INTEGER sz = { 0 };
        if (fnWr && fnRst && fnRd && fnSz && fnEmpty) {
            CHECK(fnWr(&gs, msg, (ULONG)sizeof(msg)) == S_OK, "IStream_Write(guest) failed");
            CHECK(fnRst(&gs) == S_OK, "IStream_Reset(guest) failed");
            CHECK(fnSz(&gs, &sz) == S_OK && sz.QuadPart == sizeof(msg), "IStream_Size(guest) mismatch");
            CHECK(!fnEmpty(&gs), "SHIsEmptyStream(non-empty guest) returned TRUE");
            CHECK(fnRd(&gs, rbuf, (ULONG)sizeof(msg)) == S_OK && memcmp(rbuf, msg, sizeof(msg)) == 0,
                  "IStream_Read(guest) mismatch");
            CHECK(gs.write_calls > 0 && gs.read_calls > 0 && gs.seek_calls > 0 && gs.stat_calls > 0,
                  "GuestStream callbacks not invoked");
        }
        if (fnWDBL && fnRDBL) {
            CHECK(fnWDBL(&bad_vptr, NULL) == E_INVALIDARG, "SHWriteDataBlockList(bad_vptr) failed");
            CHECK(fnWDBL(&null_slots, NULL) == E_INVALIDARG, "SHWriteDataBlockList(null_slots) failed");
            void *dbl = NULL;
            CHECK(fnRDBL(&bad_vptr, &dbl) == E_INVALIDARG, "SHReadDataBlockList(bad_vptr) failed");
            CHECK(fnRDBL(&null_slots, &dbl) == E_INVALIDARG, "SHReadDataBlockList(null_slots) failed");
            gs_init(&gs);
            CHECK(fnWDBL(&gs, NULL) == S_OK, "SHWriteDataBlockList(guest, NULL) failed");
            gs.pos = 0;
            CHECK(fnRDBL(&gs, &dbl) == S_OK && dbl == NULL, "SHReadDataBlockList(guest) failed");
        }
        if (fnCreateStm) {
            wchar_t tmp[MAX_PATH], fp[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp);
            _snwprintf(fp, MAX_PATH, L"%sw1435_stm_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
            void *fstm = NULL;
            HRESULT hr = fnCreateStm(fp, STGM_CREATE | STGM_READWRITE, &fstm);
            CHECK(hr == S_OK && fstm != NULL, "SHCreateStreamOnFileW failed: %#lx", (unsigned long)hr);
            if (fstm) {
                typedef HRESULT (WINAPI *pWrite)(void *, const void *, ULONG, ULONG *);
                typedef HRESULT (WINAPI *pSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
                typedef HRESULT (WINAPI *pCopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
                typedef ULONG (WINAPI *pRel)(void *);
                void **vt = *(void ***)fstm;
                ULONG wr = 0;
                ((pWrite)vt[4])(fstm, "HELLO1435", 9, &wr);
                LARGE_INTEGER z = { 0 };
                ((pSeek)vt[5])(fstm, z, 0, NULL);
                ULARGE_INTEGER n9; n9.QuadPart = 9;
                ULARGE_INTEGER got_r = { 0 }, got_w = { 0 };
                CHECK(((pCopyTo)vt[7])(fstm, &bad_vptr, n9, &got_r, &got_w) == STG_E_INVALIDPOINTER,
                      "FileStream::CopyTo(bad_vptr) != STG_E_INVALIDPOINTER");
                CHECK(((pCopyTo)vt[7])(fstm, &null_slots, n9, &got_r, &got_w) == STG_E_INVALIDPOINTER,
                      "FileStream::CopyTo(null_slots) != STG_E_INVALIDPOINTER");
                CHECK(((pCopyTo)vt[7])(fstm, &gs, n9, (ULARGE_INTEGER *)ro_page, &got_w) == STG_E_INVALIDPOINTER,
                      "FileStream::CopyTo(ro rd) != STG_E_INVALIDPOINTER");
                gs_init(&gs);
                hr = ((pCopyTo)vt[7])(fstm, &gs, n9, &got_r, &got_w);
                CHECK(hr == S_OK && got_r.QuadPart == 9 && got_w.QuadPart == 9 && memcmp(gs.buf, "HELLO1435", 9) == 0,
                      "FileStream::CopyTo(guest) failed: hr=%#lx", (unsigned long)hr);
                ((pRel)vt[2])(fstm);
                DeleteFileW(fp);
            }
        }
        /* shlwapi_com bad vtable safety */
        typedef HRESULT (WINAPI *pConnCP)(void *, const GUID *, BOOL, void *, DWORD *, void **);
        typedef HRESULT (WINAPI *pSimDrop)(void *, void *, DWORD, const POINTL *, DWORD *);
        typedef HRESULT (WINAPI *pExpFld)(void *, const void *);
        typedef HRESULT (WINAPI *pInvCmd)(HWND, void *, const void *, const char *);
        pConnCP fnConnCP = (pConnCP)GetProcAddress(hShl, "ConnectToConnectionPoint");
        pSimDrop fnSimDrop = (pSimDrop)GetProcAddress(hShl, (LPCSTR)186);
        pExpFld fnExpFld = (pExpFld)GetProcAddress(hShl, (LPCSTR)195);
        pInvCmd fnInvCmd = (pInvCmd)GetProcAddress(hShl, (LPCSTR)363);

        HWND hw = NULL;
        GUID g = { 0 };
        void *outp = NULL;
        DWORD cookie = 0;
        BYTE fake_pidl[4] = { 0, 0, 0, 0 };
        if (fnGetWin) CHECK(fnGetWin(&bad_vptr, &hw) == E_FAIL, "IUnknown_GetWindow(bad_vptr)");
        if (fnMod) CHECK(fnMod(&bad_vptr, TRUE) == E_FAIL, "IUnknown_EnableModeless(bad_vptr)");
        if (fnClsid) CHECK(fnClsid(&bad_vptr, &g) == E_FAIL, "IUnknown_GetClassID(bad_vptr)");
        if (fnSame) CHECK(!fnSame(&bad_vptr, &null_slots), "SHIsSameObject(bad_vptr)");
        if (fnWeakQI) CHECK(fnWeakQI(&bad_vptr, &null_slots, &kIID_IUnknown, &outp) == E_INVALIDARG, "SHWeakQueryInterface(bad_vptr)");
        if (fnWeakRel) {
            void *pbad = &bad_vptr;
            fnWeakRel(&bad_vptr, &pbad);
        }
        if (fnConnCP) {
            CHECK(fnConnCP(&bad_vptr, &kIID_IUnknown, TRUE, &bad_vptr, &cookie, &outp) == E_FAIL,
                  "ConnectToConnectionPoint(bad container)");
            CHECK(fnConnCP(&null_slots, &kIID_IUnknown, TRUE, &null_slots, (DWORD *)ro_page, &outp) == E_FAIL,
                  "ConnectToConnectionPoint(ro cookie)");
            CHECK(fnConnCP(&null_slots, &kIID_IUnknown, TRUE, &null_slots, &cookie, (void **)ro_page) == E_POINTER,
                  "ConnectToConnectionPoint(ro out)");
        }
        if (fnSimDrop) {
            CHECK(fnSimDrop(&bad_vptr, NULL, 0, NULL, NULL) == E_INVALIDARG, "SHSimulateDrop(bad_vptr)");
            CHECK(fnSimDrop(&null_slots, NULL, 0, NULL, NULL) == E_INVALIDARG, "SHSimulateDrop(null_slots)");
            CHECK(fnSimDrop(&gs, &bad_vptr, 0, NULL, NULL) == E_INVALIDARG, "SHSimulateDrop(bad data)");
        }
        if (fnExpFld) {
            CHECK(fnExpFld(&bad_vptr, fake_pidl) == E_INVALIDARG, "SHIsExpandableFolder(bad_vptr)");
            CHECK(fnExpFld(&null_slots, fake_pidl) == E_INVALIDARG, "SHIsExpandableFolder(null_slots)");
            CHECK(fnExpFld(&gs, na_page) == E_INVALIDARG, "SHIsExpandableFolder(na pidl)");
        }
        if (fnInvCmd) {
            CHECK(fnInvCmd(NULL, &bad_vptr, fake_pidl, NULL) == E_FAIL, "SHInvokeCommand(bad_vptr)");
            CHECK(fnInvCmd(NULL, &null_slots, fake_pidl, NULL) == E_FAIL, "SHInvokeCommand(null_slots)");
        }
    }

    /* 2. xmllite.dll */
    HMODULE hXml = LoadLibraryA("xmllite.dll");
    CHECK(hXml != NULL, "LoadLibrary(xmllite.dll) failed");
    if (hXml) {
        typedef HRESULT (WINAPI *pCreateXmlR)(const GUID *, void **, void *);
        typedef HRESULT (WINAPI *pCreateXmlW)(const GUID *, void **, void *);
        typedef HRESULT (WINAPI *pCreateRInCP)(void *, void *, UINT, BOOL, const WCHAR *, void **);
        typedef HRESULT (WINAPI *pCreateWOutCP)(void *, void *, UINT, void **);
        pCreateXmlR fnCR = (pCreateXmlR)GetProcAddress(hXml, "CreateXmlReader");
        pCreateXmlW fnCW = (pCreateXmlW)GetProcAddress(hXml, "CreateXmlWriter");
        pCreateRInCP fnRIn = (pCreateRInCP)GetProcAddress(hXml, "CreateXmlReaderInputWithEncodingCodePage");
        pCreateWOutCP fnWOut = (pCreateWOutCP)GetProcAddress(hXml, "CreateXmlWriterOutputWithEncodingCodePage");
        if (fnCR && fnCW) {
            void *bad_out = NULL;
            CHECK(fnCR(&kIID_IXmlReader, &bad_out, &bad_vptr) == E_INVALIDARG && bad_out == NULL,
                  "CreateXmlReader(bad malloc) != E_INVALIDARG");
            CHECK(fnCW(&kIID_IXmlWriter, &bad_out, &bad_vptr) == E_INVALIDARG && bad_out == NULL,
                  "CreateXmlWriter(bad malloc) != E_INVALIDARG");
            if (fnRIn) {
                GuestStream gs_ok; gs_init(&gs_ok);
                CHECK(fnRIn(&bad_vptr, NULL, 65001, FALSE, NULL, &bad_out) == E_INVALIDARG,
                      "CreateXmlReaderInputWithEncodingCodePage(bad stream)");
                CHECK(fnRIn(&gs_ok, &bad_vptr, 65001, FALSE, NULL, &bad_out) == E_INVALIDARG,
                      "CreateXmlReaderInputWithEncodingCodePage(bad malloc)");
            }
            if (fnWOut) {
                GuestStream gs_ok; gs_init(&gs_ok);
                CHECK(fnWOut(&bad_vptr, NULL, 65001, &bad_out) == E_INVALIDARG,
                      "CreateXmlWriterOutputWithEncodingCodePage(bad stream)");
                CHECK(fnWOut(&gs_ok, &bad_vptr, 65001, &bad_out) == E_INVALIDARG,
                      "CreateXmlWriterOutputWithEncodingCodePage(bad malloc)");
            }
            void *rdr = NULL, *wtr = NULL;
            CHECK(fnCR(&kIID_IXmlReader, &rdr, NULL) == S_OK && rdr != NULL, "CreateXmlReader failed");
            CHECK(fnCW(&kIID_IXmlWriter, &wtr, NULL) == S_OK && wtr != NULL, "CreateXmlWriter failed");
            if (rdr && wtr) {
                typedef HRESULT (WINAPI *pSetIO)(void *, void *);
                typedef HRESULT (WINAPI *pSetProp)(void *, UINT, LONG_PTR);
                typedef HRESULT (WINAPI *pReadNode)(void *, UINT *);
                typedef HRESULT (WINAPI *pWriteReader)(void *, void *, BOOL);
                typedef HRESULT (WINAPI *pFlush)(void *);
                typedef ULONG (WINAPI *pRel)(void *);
                void **rvt = *(void ***)rdr;
                void **wvt = *(void ***)wtr;

                CHECK(((pSetIO)rvt[3])(rdr, &bad_vptr) == E_INVALIDARG, "IXmlReader::SetInput(bad_vptr) != E_INVALIDARG");
                CHECK(((pSetIO)wvt[3])(wtr, &bad_vptr) == E_INVALIDARG, "IXmlWriter::SetOutput(bad_vptr) != E_INVALIDARG");
                CHECK(((pSetProp)rvt[5])(rdr, 0 /* MultiLanguage */, (LONG_PTR)&bad_vptr) == E_INVALIDARG,
                      "IXmlReader::SetProperty(MultiLanguage, bad_vptr)");
                CHECK(((pSetProp)rvt[5])(rdr, 3 /* XmlResolver */, (LONG_PTR)&bad_vptr) == E_INVALIDARG,
                      "IXmlReader::SetProperty(XmlResolver, bad_vptr)");
                CHECK(((pSetProp)wvt[5])(wtr, 0 /* MultiLanguage */, (LONG_PTR)&bad_vptr) == E_INVALIDARG,
                      "IXmlWriter::SetProperty(MultiLanguage, bad_vptr)");

                /* Set up guest streams for round-trip + bad pReader tests */
                GuestStream in_s, out_s;
                gs_init(&in_s);
                gs_init(&out_s);
                const char xml[] = "<doc a=\"1\">hi</doc>";
                memcpy(in_s.buf, xml, sizeof(xml) - 1);
                in_s.size = (ULONG)(sizeof(xml) - 1);
                CHECK(((pSetIO)rvt[3])(rdr, &in_s) == S_OK, "IXmlReader::SetInput(guest) failed");
                CHECK(((pSetIO)wvt[3])(wtr, &out_s) == S_OK, "IXmlWriter::SetOutput(guest) failed");

                /* WriteAttributes(6) / WriteNode(20) / WriteNodeShallow(21) with bad vtable & null slots */
                CHECK(((pWriteReader)wvt[6])(wtr, &bad_vptr, TRUE) == E_INVALIDARG, "WriteAttributes(bad_vptr)");
                CHECK(((pWriteReader)wvt[6])(wtr, &null_slots, TRUE) == E_INVALIDARG, "WriteAttributes(null_slots)");
                CHECK(((pWriteReader)wvt[20])(wtr, &bad_vptr, TRUE) == E_INVALIDARG, "WriteNode(bad_vptr)");
                CHECK(((pWriteReader)wvt[20])(wtr, &null_slots, TRUE) == E_INVALIDARG, "WriteNode(null_slots)");
                CHECK(((pWriteReader)wvt[21])(wtr, &bad_vptr, TRUE) == E_INVALIDARG, "WriteNodeShallow(bad_vptr)");
                CHECK(((pWriteReader)wvt[21])(wtr, &null_slots, TRUE) == E_INVALIDARG, "WriteNodeShallow(null_slots)");
                /* Read first node from guest stream and copy via WriteNode + Flush(31) into guest stream */
                UINT nt = 0;
                CHECK(((pReadNode)rvt[6])(rdr, &nt) == S_OK && nt == 1 /* XmlNodeType_Element */,
                      "IXmlReader::Read(guest) failed: nt=%u", nt);
                CHECK(in_s.read_calls > 0, "IXmlReader did not call guest IStream::Read");
                CHECK(((pWriteReader)wvt[20])(wtr, rdr, TRUE) == S_OK, "IXmlWriter::WriteNode(rdr) failed");
                CHECK(((pFlush)wvt[31])(wtr) == S_OK, "IXmlWriter::Flush(guest) failed");
                CHECK(out_s.write_calls > 0 && out_s.size > 0, "IXmlWriter did not write to guest IStream");
                ((pRel)rvt[2])(rdr);
                ((pRel)wvt[2])(wtr);
            }
        }
    }

    /* 3. hlink.dll */
    HMODULE hHlink = LoadLibraryA("hlink.dll");
    CHECK(hHlink != NULL, "LoadLibrary(hlink.dll) failed");
    if (hHlink) {
        typedef HRESULT (WINAPI *pOleSaveEx)(void *, void *, BOOL);
        typedef HRESULT (WINAPI *pPreproc)(void *, void *, void **);
        typedef HRESULT (WINAPI *pCreateStr)(const WCHAR *, const WCHAR *, const WCHAR *, void *, DWORD, void *, const GUID *, void **);
        pOleSaveEx fnSaveEx = (pOleSaveEx)GetProcAddress(hHlink, "OleSaveToStreamEx");
        pPreproc fnPre = (pPreproc)GetProcAddress(hHlink, "HlinkPreprocessMoniker");
        pCreateStr fnCS = (pCreateStr)GetProcAddress(hHlink, "HlinkCreateFromString");
        GuestStream gs;
        gs_init(&gs);
        if (fnSaveEx) {
            CHECK(fnSaveEx(&bad_vptr, &gs, FALSE) == E_INVALIDARG, "OleSaveToStreamEx(bad_vptr, gs)");
            CHECK(fnSaveEx(&gs, &bad_vptr, FALSE) == E_INVALIDARG, "OleSaveToStreamEx(gs, bad_vptr)");
            CHECK(fnSaveEx(&gs, &null_slots, FALSE) == E_INVALIDARG, "OleSaveToStreamEx(gs, null_slots)");
        }
        if (fnPre) {
            void *mkout = NULL;
            CHECK(fnPre(NULL, &bad_vptr, &mkout) == E_INVALIDARG && mkout == NULL, "HlinkPreprocessMoniker(bad_vptr)");
        }
        if (fnCS) {
            void *hl = NULL;
            HRESULT hr = fnCS(L"https://example.com", L"loc", L"Title", NULL, 0, NULL, &kIID_IHlink, &hl);
            CHECK(hr == S_OK && hl != NULL, "HlinkCreateFromString failed: %#lx", (unsigned long)hr);
            if (hl) {
                typedef HRESULT (WINAPI *pQI)(void *, const GUID *, void **);
                typedef HRESULT (WINAPI *pLoad)(void *, void *);
                typedef HRESULT (WINAPI *pSave)(void *, void *, BOOL);
                typedef ULONG (WINAPI *pRel)(void *);
                void *ps = NULL;
                void **hvt = *(void ***)hl;
                hr = ((pQI)hvt[0])(hl, &kIID_IPersistStream, &ps);
                CHECK(hr == S_OK && ps != NULL, "Hlink QI IPersistStream failed");
                if (ps) {
                    void **pvt = *(void ***)ps;
                    CHECK(((pSave)pvt[6])(ps, &bad_vptr, FALSE) == E_INVALIDARG, "Hlink Persist::Save(bad_vptr)");
                    CHECK(((pSave)pvt[6])(ps, &null_slots, FALSE) == E_INVALIDARG, "Hlink Persist::Save(null_slots)");
                    CHECK(((pLoad)pvt[5])(ps, &bad_vptr) == E_INVALIDARG, "Hlink Persist::Load(bad_vptr)");
                    CHECK(((pLoad)pvt[5])(ps, &null_slots) == E_INVALIDARG, "Hlink Persist::Load(null_slots)");
                    gs_init(&gs);
                    CHECK(((pSave)pvt[6])(ps, &gs, FALSE) == S_OK && gs.write_calls > 0 && gs.size > 0,
                          "Hlink Persist::Save(guest) failed");
                    gs.pos = 0;
                    CHECK(((pLoad)pvt[5])(ps, &gs) == S_OK && gs.read_calls > 0,
                          "Hlink Persist::Load(guest) failed");
                    ((pRel)pvt[2])(ps);
                }
                ((pRel)hvt[2])(hl);
            }
        }
    }

    /* 4. propsys.dll */
    HMODULE hProp = LoadLibraryA("propsys.dll");
    CHECK(hProp != NULL, "LoadLibrary(propsys.dll) failed");
    if (hProp) {
        typedef HRESULT (WINAPI *pFromPSS)(void *, DWORD, const GUID *, void **);
        typedef HRESULT (WINAPI *pFromObj)(void *, DWORD, const GUID *, void **);
        typedef HRESULT (WINAPI *pFmtPV)(void *, void *, DWORD, WCHAR **);
        typedef HRESULT (WINAPI *pGetPV)(void *, void *, void *);
        typedef HRESULT (WINAPI *pSetPV)(void *, void *, const void *);
        typedef HRESULT (WINAPI *pAdapter)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *pItemH)(void *, BOOL, const GUID *, void **);
        typedef HRESULT (WINAPI *pCreatePCA)(const void *, const DWORD *, const void *, UINT, const GUID *, void **);

        pFromPSS fnFromPSS = (pFromPSS)GetProcAddress(hProp, "PSCreatePropertyStoreFromPropertySetStorage");
        pFromObj fnFromObj = (pFromObj)GetProcAddress(hProp, "PSCreatePropertyStoreFromObject");
        pFmtPV fnFmt = (pFmtPV)GetProcAddress(hProp, "PSFormatPropertyValue");
        pGetPV fnGet = (pGetPV)GetProcAddress(hProp, "PSGetPropertyValue");
        pSetPV fnSet = (pSetPV)GetProcAddress(hProp, "PSSetPropertyValue");
        pAdapter fnAdap = (pAdapter)GetProcAddress(hProp, "PSCreateAdapterFromPropertyStore");
        pItemH fnItem = (pItemH)GetProcAddress(hProp, "PSGetItemPropertyHandler");
        pCreatePCA fnPCA = (pCreatePCA)GetProcAddress(hProp, "PSCreatePropertyChangeArray");

        void *outp = NULL;
        WCHAR *disp = NULL;
        BYTE pvbuf[32] = { 0 };
        if (fnFromPSS) {
            CHECK(fnFromPSS(&bad_vptr, 0, &kIID_IPropertyStore, &outp) == E_INVALIDARG, "PSCreateFromPSS(bad_vptr)");
            static void *spss_vtbl[8] = { (void *)spss_qi, (void *)spss_addref, (void *)spss_release, NULL, NULL, NULL, NULL, NULL };
            ShortPSS spss = { spss_vtbl, 1 };
            CHECK(fnFromPSS(&spss, 0, &kIID_IPropertyStore, &outp) == E_INVALIDARG && outp == NULL && spss.refs == 1,
                  "PSCreateFromPSS(3-slot IPropertySetStorage): refs=%ld", (long)spss.refs);
        }
        if (fnFromObj) CHECK(fnFromObj(&bad_vptr, 0, &kIID_IPropertyStore, &outp) == E_INVALIDARG, "PSCreateFromObj(bad_vptr)");
        if (fnFmt) {
            CHECK(fnFmt(&bad_vptr, &null_slots, 0, &disp) == E_INVALIDARG, "PSFormatPropertyValue(bad_vptr)");
            CHECK(fnFmt(&null_slots, &null_slots, 0, &disp) == E_INVALIDARG, "PSFormatPropertyValue(null_slots)");
        }
        if (fnGet) CHECK(fnGet(&null_slots, &null_slots, pvbuf) == E_INVALIDARG, "PSGetPropertyValue(null_slots)");
        if (fnSet) CHECK(fnSet(&null_slots, &null_slots, pvbuf) == E_INVALIDARG, "PSSetPropertyValue(null_slots)");
        if (fnAdap) CHECK(fnAdap(&bad_vptr, &kIID_IPropertyStore, &outp) == E_INVALIDARG, "PSCreateAdapter(bad_vptr)");
        if (fnItem) CHECK(fnItem(&bad_vptr, FALSE, &kIID_IPropertyStore, &outp) == E_INVALIDARG, "PSGetItemPropertyHandler(bad_vptr)");
        if (fnPCA) {
            void *pca = NULL;
            if (fnPCA(NULL, NULL, NULL, 0, &kIID_IPropertyChangeArray, &pca) == S_OK && pca) {
                typedef HRESULT (WINAPI *pIns)(void *, UINT, void *);
                typedef HRESULT (WINAPI *pApp)(void *, void *);
                typedef ULONG (WINAPI *pRel)(void *);
                void **vt = *(void ***)pca;
                CHECK(((pIns)vt[5])(pca, 0, &bad_vptr) == E_INVALIDARG, "PCA::InsertAt(bad_vptr)");
                CHECK(((pApp)vt[6])(pca, &null_slots) == E_INVALIDARG, "PCA::Append(null_slots)");
                CHECK(((pApp)vt[7])(pca, &null_slots) == E_INVALIDARG, "PCA::AppendOrReplace(null_slots)");
                ((pRel)vt[2])(pca);
            }
        }
    }

    /* 5. mshtml: CLSID_HTMLDocument IPersistStreamInit + IOleObject off-lock */
    void *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IPersistStreamInit, &doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) failed: %#lx", (unsigned long)hr);
    if (doc) {
        typedef HRESULT (WINAPI *pQI)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *pLoad)(void *, void *);
        typedef HRESULT (WINAPI *pSave)(void *, void *, BOOL);
        typedef ULONG (WINAPI *pRel)(void *);
        void **pvt = *(void ***)doc;
        CHECK(((pLoad)pvt[5])(doc, &bad_vptr) == E_INVALIDARG, "HTMLDoc::Load(bad_vptr)");
        CHECK(((pLoad)pvt[5])(doc, &null_slots) == E_INVALIDARG, "HTMLDoc::Load(null_slots)");
        CHECK(((pSave)pvt[6])(doc, &bad_vptr, FALSE) == E_INVALIDARG, "HTMLDoc::Save(bad_vptr)");
        CHECK(((pSave)pvt[6])(doc, &null_slots, FALSE) == E_INVALIDARG, "HTMLDoc::Save(null_slots)");

        GuestStream gs;
        gs_init(&gs);
        const char html[] = "<html><head><title>W1435</title></head><body>OK</body></html>";
        memcpy(gs.buf, html, sizeof(html) - 1);
        gs.size = (ULONG)(sizeof(html) - 1);
        CHECK(((pLoad)pvt[5])(doc, &gs) == S_OK && gs.read_calls > 0, "HTMLDoc::Load(guest) failed");
        gs_init(&gs);
        CHECK(((pSave)pvt[6])(doc, &gs, TRUE) == S_OK && gs.write_calls > 0 && gs.size > 0, "HTMLDoc::Save(guest) failed");

        void *ole = NULL;
        if (((pQI)pvt[0])(doc, &kIID_IOleObject, &ole) == S_OK && ole) {
            typedef HRESULT (WINAPI *pSetExt)(void *, DWORD, const SIZE *);
            typedef HRESULT (WINAPI *pGetExt)(void *, DWORD, SIZE *);
            typedef HRESULT (WINAPI *pAdv)(void *, void *, DWORD *);
            void **ovt = *(void ***)ole;
            CHECK(((pGetExt)ovt[18])(ole, 1, (SIZE *)ro_page) == E_POINTER, "HTMLDoc::GetExtent(ro_page)");
            CHECK(((pAdv)ovt[19])(ole, NULL, (DWORD *)ro_page) == E_POINTER, "HTMLDoc::Advise(ro_page)");
            SIZE s_in = { 640, 480 }, s_out = { 0, 0 };
            DWORD cookie = 0;
            CHECK(((pSetExt)ovt[17])(ole, 1, &s_in) == S_OK, "HTMLDoc::SetExtent valid failed");
            CHECK(((pGetExt)ovt[18])(ole, 1, &s_out) == S_OK && s_out.cx == 640 && s_out.cy == 480,
                  "HTMLDoc::GetExtent valid mismatch");
            CHECK(((pAdv)ovt[19])(ole, NULL, &cookie) == S_OK && cookie != 0, "HTMLDoc::Advise valid failed");
            ((pRel)ovt[2])(ole);
        }
        ((pRel)pvt[2])(doc);
    }

    /* 6. winrt_net: NetworkInformation::add_NetworkStatusChanged & CompletedAsyncObj::put_Completed */
    HMODULE hCombase = LoadLibraryA("combase.dll");
    if (hCombase) {
        typedef HRESULT (WINAPI *pCreateStr)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *pDeleteStr)(void *);
        typedef HRESULT (WINAPI *pRoGetAF)(void *, const GUID *, void **);
        pCreateStr fnWCS = (pCreateStr)GetProcAddress(hCombase, "WindowsCreateString");
        pDeleteStr fnWDS = (pDeleteStr)GetProcAddress(hCombase, "WindowsDeleteString");
        pRoGetAF fnRoAF = (pRoGetAF)GetProcAddress(hCombase, "RoGetActivationFactory");
        if (fnWCS && fnWDS && fnRoAF) {
            const WCHAR cls[] = L"Windows.Networking.Connectivity.NetworkInformation";
            void *hcls = NULL;
            if (fnWCS(cls, (UINT32)(sizeof(cls) / sizeof(cls[0]) - 1), &hcls) == S_OK && hcls) {
                void *netinfo = NULL;
                if (fnRoAF(hcls, &kIID_INetworkInformationStatics, &netinfo) == S_OK && netinfo) {
                    typedef HRESULT (WINAPI *pGetProxy)(void *, void *, void **);
                    typedef HRESULT (WINAPI *pAddStat)(void *, void *, int64_t *);
                    typedef HRESULT (WINAPI *pPutComp)(void *, void *);
                    typedef HRESULT (WINAPI *pGetComp)(void *, void **);
                    typedef ULONG (WINAPI *pRel)(void *);
                    void **nvt = *(void ***)netinfo;
                    int64_t tok = 0;
                    CHECK(((pAddStat)nvt[12])(netinfo, &bad_vptr, &tok) == E_INVALIDARG,
                          "NetworkInformation::add_NetworkStatusChanged(bad_vptr)");
                    CHECK(((pAddStat)nvt[12])(netinfo, &null_slots, &tok) == E_INVALIDARG,
                          "NetworkInformation::add_NetworkStatusChanged(null_slots)");
                    GuestStream dummy_uri; gs_init(&dummy_uri);
                    CHECK(((pAddStat)nvt[12])(netinfo, &dummy_uri, (int64_t *)ro_page) == E_POINTER,
                          "NetworkInformation::add_NetworkStatusChanged(ro cookie)");
                    void *op = NULL;
                    if (((pGetProxy)nvt[10])(netinfo, &dummy_uri, &op) == S_OK && op) {
                        void **ovt = *(void ***)op;
                        CHECK(((pPutComp)ovt[6])(op, &bad_vptr) == E_INVALIDARG,
                              "CompletedAsyncObj::put_Completed(bad_vptr)");
                        CHECK(((pPutComp)ovt[6])(op, &null_slots) == E_INVALIDARG,
                              "CompletedAsyncObj::put_Completed(null_slots)");
                        CHECK(((pGetComp)ovt[7])(op, (void **)ro_page) == E_POINTER,
                              "CompletedAsyncObj::get_Completed(ro_page)");
                        static void *gah_vtbl[4] = { (void *)gah_qi, (void *)gah_addref, (void *)gah_release, (void *)gah_invoke };
                        GuestAsyncHandler gah = { gah_vtbl, 1, 0 };
                        CHECK(((pPutComp)ovt[6])(op, &gah) == S_OK && gah.invoke_calls == 1,
                              "CompletedAsyncObj::put_Completed(valid guest handler): calls=%d", gah.invoke_calls);
                        ((pRel)ovt[2])(op);
                        CHECK(gah.refs == 1, "CompletedAsyncObj did not release guest handler: refs=%ld", (long)gah.refs);
                    }
                    ((pRel)nvt[2])(netinfo);
                }
                fnWDS(hcls);
            }
        }
    }
    CoUninitialize();
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc guard pages failed");

    test_class1_fs_guards();
    if (ro_page && na_page) {
        test_class2_offlock_writes(ro_page, na_page);
        test_class3_com_hardening(ro_page, na_page);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_SIBLINGS_HARDENING_A_1435 OK\n");
        return 0;
    }
    printf("TEST_SIBLINGS_HARDENING_A_1435 FAILED (%d)\n", g_fails);
    return 1;
}

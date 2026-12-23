/* What cannot be saved is reported and leaves the old content (tests/disk_full.sh):
 *   lock DIR       an ESE database belongs to one process: a second one gets JET_errFileAccessDenied, also after saves (which put a
 *                  new file there), until the first detaches it or is killed; read-only copies side by side
 *   excl DIR       with norename.so: JetCreateDatabase without RENAME_NOREPLACE, two threads that attach at once, an SMB share
 *   sets           property sets in a stream with too little room, IPropertyStore::SetValue; PropStgNameToFmtId as recorded
 *   full DIR       ESE databases and property sets in DIR, a file system of 1 MB
 *   drivers DIR    SetupCopyOEMInf with catroot and DriverStore\FileRepository on file systems of 256 KB */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <propidl.h>
#include <propsys.h>
#include <setupapi.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define IS(call, want) do { long r_ = (long)(call); if (r_ != (long)(want)) { printf("FAIL line %d: %s = %ld (%08lx), want %ld\n", __LINE__, #call, r_, r_, (long)(want)); fails++; } } while (0)

typedef ULONG_PTR J;
typedef struct { ULONG cbStruct, columnid, coltyp; USHORT wCountry, langid, cp, wCollate; ULONG cbMax, grbit; } JCOLDEF;
#define JET(X) \
    X(JetCreateInstanceW, (J *, const WCHAR *)) X(JetInit, (J *)) X(JetTerm, (J)) X(JetBeginSessionW, (J, J *, const WCHAR *, const WCHAR *)) \
    X(JetCreateDatabaseW, (J, const WCHAR *, const WCHAR *, ULONG *, ULONG)) X(JetAttachDatabaseW, (J, const WCHAR *, ULONG)) \
    X(JetDetachDatabaseW, (J, const WCHAR *)) X(JetOpenDatabaseW, (J, const WCHAR *, const WCHAR *, ULONG *, ULONG)) \
    X(JetCloseDatabase, (J, ULONG, ULONG)) X(JetCreateTableW, (J, ULONG, const WCHAR *, ULONG, ULONG, J *)) \
    X(JetOpenTableW, (J, ULONG, const WCHAR *, const void *, ULONG, ULONG, J *)) X(JetCloseTable, (J, J)) \
    X(JetAddColumnW, (J, J, const WCHAR *, const JCOLDEF *, const void *, ULONG, ULONG *)) X(JetBeginTransaction, (J)) \
    X(JetCommitTransaction, (J, ULONG)) X(JetPrepareUpdate, (J, J, ULONG)) X(JetSetColumn, (J, J, ULONG, const void *, ULONG, ULONG, const void *)) \
    X(JetUpdate, (J, J, void *, ULONG, ULONG *)) X(JetMove, (J, J, LONG, ULONG)) X(JetCompactW, (J, const WCHAR *, const WCHAR *, void *, void *, ULONG)) \
    X(JetDefragmentW, (J, ULONG, const WCHAR *, ULONG *, ULONG *, ULONG)) X(JetTruncateLogInstance, (J)) X(JetStopServiceInstance, (J)) \
    X(JetBeginExternalBackupInstance, (J, ULONG)) X(JetOSSnapshotPrepare, (J *, ULONG)) X(JetOSSnapshotFreezeW, (J, ULONG *, void **, ULONG)) \
    X(JetSnapshotStartW, (J, const WCHAR *, ULONG)) X(JetCreateIndexA, (J, J, const char *, ULONG, const char *, ULONG, ULONG)) \
    X(JetDeleteTableW, (J, ULONG, const WCHAR *))
#define X(n, a) static LONG (WINAPI *n) a;
JET(X)
#undef X
#define NOTFOUND (-1811)
#define DENIED (-1032)
#define FULL (-1808)

static WCHAR dir[MAX_PATH], db[MAX_PATH], self[MAX_PATH];
static BYTE blob[100000];

static J start(const WCHAR *name, J *ses)
{
    J inst = 0;
    IS(JetCreateInstanceW(&inst, name), 0); IS(JetInit(&inst), 0); IS(JetBeginSessionW(inst, ses, NULL, NULL), 0);
    return inst;
}
static ULONG c_id = 0;
static J table(J ses, ULONG dbid, BOOL make)
{
    J t = 0; JCOLDEF cd = { sizeof cd, 0, 11 /* LongBinary */, 0, 0, 0, 0, 0, 0 };
    if (!make) { IS(JetOpenTableW(ses, dbid, L"T", NULL, 0, 0, &t), 0); return t; }
    IS(JetCreateTableW(ses, dbid, L"T", 1, 80, &t), 0);
    IS(JetAddColumnW(ses, t, L"Data", &cd, NULL, 0, &c_id), 0);
    return t;
}
static LONG insert(J ses, J t, ULONG n)
{
    LONG e = JetPrepareUpdate(ses, t, 0);
    if (e) return e;
    IS(JetSetColumn(ses, t, 256, blob, n, 0, NULL), 0);
    return JetUpdate(ses, t, NULL, 0, NULL);
}
/* rows of T, or the error */
static LONG rows(J ses)
{
    ULONG d = 0; J t = 0; LONG n = 0, e = JetOpenDatabaseW(ses, db, NULL, &d, 0);
    if (e) return e;
    if (!(e = JetOpenTableW(ses, d, L"T", NULL, 0, 0, &t))) {
        for (e = JetMove(ses, t, (LONG)0x80000000, 0); !e; e = JetMove(ses, t, 1, 0)) n++;
        JetCloseTable(ses, t); e = n;
    }
    JetCloseDatabase(ses, d, 0);
    return e;
}
/* files in dir beside those named: what a save left behind */
static int others(void)
{
    WCHAR p[MAX_PATH]; WIN32_FIND_DATAW f; int n = 0; HANDLE h;
    wsprintfW(p, L"%s\\*", dir); h = FindFirstFileW(p, &f);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do {
        if (f.cFileName[0] == '.' || !wcscmp(f.cFileName, L"t.edb") || !wcscmp(f.cFileName, L"other.edb") || !wcscmp(f.cFileName, L"fill") || !wcscmp(f.cFileName, L"d.stg")) continue;
        printf("left behind: %ls\n", f.cFileName); n++;
    } while (FindNextFileW(h, &f));
    FindClose(h);
    return n;
}

/* ================================================================== lock: the other process does what it is told */
static struct shared { volatile LONG cmd, result; } *sh;
static HANDLE ev_go, ev_done;
static void share(const WCHAR *id)
{
    WCHAR n[80]; HANDLE m;
    wsprintfW(n, L"tdf1440-map-%s", id); m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *sh, n);
    sh = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    wsprintfW(n, L"tdf1440-go-%s", id); ev_go = CreateEventW(NULL, FALSE, FALSE, n);
    wsprintfW(n, L"tdf1440-done-%s", id); ev_done = CreateEventW(NULL, FALSE, FALSE, n);
}
static LONG op(J ses, int c)
{
    ULONG d = 0; J t; LONG e; WCHAR o[MAX_PATH];
    switch (c) {
    case 'a': return JetAttachDatabaseW(ses, db, 0);
    case 'r': return JetAttachDatabaseW(ses, db, 1 /* JET_bitDbReadOnly */);
    case 'o': return JetCreateDatabaseW(ses, db, NULL, &d, 0x200 /* JET_bitDbOverwriteExisting */);
    case 'd': return JetDetachDatabaseW(ses, db);
    case 'c': wsprintfW(o, L"%s\\other.edb", dir); return JetCompactW(ses, o, db, NULL, NULL, 0);
    case 'n': return rows(ses);
    case 'i':
        if ((e = JetOpenDatabaseW(ses, db, NULL, &d, 0))) return e;
        t = table(ses, d, FALSE); e = insert(ses, t, 10);
        JetCloseTable(ses, t); JetCloseDatabase(ses, d, 0);
        return e;
    }
    return 1;
}
static int serve(const WCHAR *id)
{
    J ses = 0;
    share(id); start(L"tdf_child", &ses);
    SetEvent(ev_done);
    while (WaitForSingleObject(ev_go, 20000) == WAIT_OBJECT_0 && sh->cmd != 'q') { sh->result = op(ses, sh->cmd); SetEvent(ev_done); }
    return 0;
}
static LONG tell(int c)
{
    sh->cmd = c; sh->result = 99; SetEvent(ev_go);
    CHECK(WaitForSingleObject(ev_done, 20000) == WAIT_OBJECT_0, "the other process does not answer");
    return sh->result;
}
static HANDLE child(const WCHAR *id)
{
    WCHAR cmd[3 * MAX_PATH]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    wsprintfW(cmd, L"\"%s\" serve \"%s\" %s", self, dir, id);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "error %lu", GetLastError());
    CloseHandle(pi.hThread);
    CHECK(WaitForSingleObject(ev_done, 20000) == WAIT_OBJECT_0, "the other process does not start");
    return pi.hProcess;
}
static void test_lock(void)
{
    WCHAR id[20], other[MAX_PATH], up[MAX_PATH], *p; HANDLE h; J inst, ses = 0, inst2, ses2 = 0, t; ULONG d = 0, d2 = 0;
    wsprintfW(id, L"%lu", GetCurrentProcessId()); share(id);
    inst = start(L"tdf_a", &ses);
    wsprintfW(other, L"%s\\other.edb", dir);
    IS(JetCreateDatabaseW(ses, other, NULL, &d2, 0), 0); IS(JetDetachDatabaseW(ses, other), 0);
    IS(JetCreateDatabaseW(ses, db, NULL, &d, 0), 0); t = table(ses, d, TRUE); IS(insert(ses, t, 10), 0);
    h = child(id);
    /* made and attached here: nothing of the other process gets at it */
    IS(tell('a'), DENIED); IS(tell('r'), DENIED); IS(tell('o'), DENIED); IS(tell('c'), DENIED);
    IS(insert(ses, t, 10), 0);   /* the save put a new file there */
    IS(tell('a'), DENIED); IS(tell('o'), DENIED);
    JetCloseTable(ses, t); IS(JetCloseDatabase(ses, d, 0), 0); IS(tell('a'), DENIED);
    IS(JetDetachDatabaseW(ses, db), 0);
    IS(tell('a'), 0); IS(tell('i'), 0); IS(tell('n'), 3);
    IS(op(ses, 'a'), DENIED); IS(op(ses, 'o'), DENIED); IS(op(ses, 'c'), DENIED);
    /* killed while it has the database: free at once */
    TerminateProcess(h, 5); WaitForSingleObject(h, 20000); CloseHandle(h);
    IS(op(ses, 'a'), 0); IS(rows(ses), 3); IS(op(ses, 'd'), 0);
    /* reading side by side, and nobody writes meanwhile */
    h = child(id);
    IS(op(ses, 'r'), 0); IS(tell('r'), 0); IS(tell('n'), 3); IS(rows(ses), 3);
    IS(op(ses, 'i'), -1809 /* JET_errPermissionDenied */);
    d = 0; IS(JetOpenDatabaseW(ses, db, NULL, &d, 1), 0); IS(JetCreateTableW(ses, d, L"U", 1, 80, &t), -1809); IS(JetDeleteTableW(ses, d, L"T"), -1809);
    IS(JetCloseDatabase(ses, d, 0), 0);
    IS(tell('d'), 0); IS(tell('a'), DENIED); IS(tell('o'), DENIED); IS(op(ses, 'd'), 0);
    IS(tell('a'), 0); IS(op(ses, 'r'), DENIED); IS(tell('d'), 0);
    sh->cmd = 'q'; SetEvent(ev_go); WaitForSingleObject(h, 20000); CloseHandle(h);
    /* two instances of one process are two owners as well; JetTerm gives the file back */
    inst2 = start(L"tdf_b", &ses2);
    IS(op(ses, 'a'), 0); IS(op(ses2, 'a'), -1216 /* JET_errDatabaseSharingViolation */); IS(op(ses2, 'o'), -1216);
    /* one instance, another spelling: the same database */
    lstrcpyW(up, db); CharUpperW(up); for (p = up; *p; p++) if (*p == '\\') *p = '/';
    IS(JetAttachDatabaseW(ses, up, 0), 1007 /* JET_wrnDatabaseAttached */); d = 0; IS(JetOpenDatabaseW(ses, up, NULL, &d, 0), 0);
    t = table(ses, d, FALSE);
    /* an index over a column whose name is in the ANSI code page */
    { WCHAR w[] = L"\x0160koda"; char a[40] = "+", *e; BOOL lost = FALSE; JCOLDEF cd = { sizeof cd, 0, 4, 0, 0, 0, 0, 0, 0 }; ULONG c;
      IS(JetAddColumnW(ses, t, w, &cd, NULL, 0, &c), 0);
      WideCharToMultiByte(CP_ACP, 0, w, -1, a + 1, 30, NULL, GetACP() == CP_UTF8 ? NULL : &lost); CHECK(!lost, "code page %u", GetACP());
      e = a + strlen(a) + 1; *e++ = 0;
      IS(JetCreateIndexA(ses, t, "Ix", 0, a, (ULONG)(e - a), 80), 0); }
    IS(JetTerm(inst), 0);
    IS(op(ses2, 'a'), 0); IS(rows(ses2), 3); IS(JetTerm(inst2), 0);
    CHECK(others() == 0, "files left behind");
}

static DWORD WINAPI attach_too(void *p) { return (DWORD)op(*(J *)p, 'a'); }
static void test_excl(void)
{
    J inst, ses = 0, ses2 = 0; ULONG d = 0; HANDLE h; DWORD r = 99; LONG e; WCHAR below[MAX_PATH];
    DeleteFileW(db); inst = start(L"tdf_x", &ses);
    IS(JetCreateDatabaseW(ses, db, NULL, &d, 0), 0); table(ses, d, TRUE);
    IS(JetTerm(inst), 0); inst = start(L"tdf_y", &ses);
    IS(JetCreateDatabaseW(ses, db, NULL, &d, 0), -1201 /* JET_errDatabaseDuplicate */); IS(op(ses, 'a'), 0); IS(rows(ses), 0);
    IS(op(ses, 'i'), 0); IS(op(ses, 'i'), 0); IS(rows(ses), 2); IS(op(ses, 'd'), 0);
    wsprintfW(below, L"%s\\x.edb", db); IS(JetAttachDatabaseW(ses, below, 0), NOTFOUND);   /* below a file */
    /* two threads of one instance at once: one attaches it, the other one finds it attached */
    IS(JetBeginSessionW(inst, &ses2, NULL, NULL), 0);
    h = CreateThread(NULL, 0, attach_too, &ses2, 0, NULL); e = op(ses, 'a');
    CHECK(WaitForSingleObject(h, 20000) == WAIT_OBJECT_0, "the other thread hangs"); GetExitCodeThread(h, &r); CloseHandle(h);
    CHECK((e == 0 && r == 1007) || (e == 1007 && r == 0), "attached at once: %ld and %ld", e, (LONG)r);
    IS(rows(ses2), 2); IS(JetTerm(inst), 0); CHECK(others() == 0, "files left behind");
}

/* ================================================================== full: a real file system without room */
static void fill(const WCHAR *path)
{
    HANDLE h = CreateFileW(path, FILE_APPEND_DATA, 0, NULL, OPEN_ALWAYS, 0, NULL); DWORD w, n;
    CHECK(h != INVALID_HANDLE_VALUE, "%ls: error %lu", path, GetLastError());
    for (n = 4096; n; n = n > 1 ? 1 : 0) while (WriteFile(h, blob, n, &w, NULL) && w == n) ;
    CloseHandle(h);
}
static BYTE *content(const WCHAR *path, DWORD *n)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); BYTE *p;
    *n = GetFileSize(h, NULL); p = malloc(*n + 1); ReadFile(h, p, *n, n, NULL); CloseHandle(h);
    return p;
}
static void full_ese(void)
{
    WCHAR f[MAX_PATH], u[MAX_PATH]; J inst, ses = 0, t, t2 = 77, snap = 0; ULONG d = 0, d2 = 0, c, n = 0, m = 0; void *info; BYTE *was, *is;
    JCOLDEF cd = { sizeof cd, 0, 4, 0, 0, 0, 0, 0, 0 };
    wsprintfW(f, L"%s\\fill", dir); wsprintfW(u, L"%s\\u.edb", dir);
    inst = start(L"tdf_f", &ses);
    IS(JetCreateDatabaseW(ses, db, NULL, &d, 0), 0); t = table(ses, d, TRUE); IS(insert(ses, t, 5000), 0);
    fill(f); was = content(db, &n);
    /* everything that saves says so */
    IS(insert(ses, t, 50000), FULL);
    IS(JetBeginTransaction(ses), 0); IS(insert(ses, t, 10), 0); IS(JetCommitTransaction(ses, 0), FULL);
    IS(JetAddColumnW(ses, t, L"More", &cd, NULL, 0, &c), FULL);
    IS(JetCreateTableW(ses, d, L"U", 1, 80, &t2), FULL); CHECK(t2 == 77, "a cursor of a failed call");
    IS(JetCreateDatabaseW(ses, u, NULL, &d2, 0), FULL); CHECK(GetFileAttributesW(u) == INVALID_FILE_ATTRIBUTES, "half a database");
    IS(JetDefragmentW(ses, d, NULL, NULL, NULL, 0), FULL); IS(JetTruncateLogInstance(inst), FULL);
    IS(JetBeginExternalBackupInstance(inst, 0), FULL); IS(JetBeginExternalBackupInstance(inst, 0), FULL);
    IS(JetSnapshotStartW(inst, L"s", 0), FULL); IS(JetSnapshotStartW(inst, L"s", 0), FULL);
    IS(JetOSSnapshotPrepare(&snap, 0), 0); IS(JetOSSnapshotFreezeW(snap, &c, &info, 0), FULL); IS(JetOSSnapshotFreezeW(snap, &c, &info, 0), FULL);
    IS(JetStopServiceInstance(inst), FULL);
    IS(JetCloseDatabase(ses, d, 0), FULL);
    IS(op(ses, 'd'), FULL); IS(rows(ses), 3);   /* still attached, nothing lost yet */
    is = content(db, &m); CHECK(n == m && !memcmp(was, is, n), "the old file has changed (%lu, now %lu bytes)", n, m); free(is);
    CHECK(others() == 0, "files left behind");
    /* room again: the next save has everything */
    DeleteFileW(f); IS(op(ses, 'd'), 0); IS(op(ses, 'a'), 0); IS(rows(ses), 3);
    fill(f); free(was); was = content(db, &n); IS(op(ses, 'i'), FULL); IS(JetTerm(inst), FULL);
    is = content(db, &m); CHECK(n == m && !memcmp(was, is, n), "JetTerm: the old file has changed (%lu, now %lu bytes)", n, m); free(is); free(was);
    DeleteFileW(f);
    inst = start(L"tdf_g", &ses); IS(op(ses, 'a'), 0); IS(rows(ses), 3);
    IS(op(ses, 'd'), 0); IS(JetTerm(inst), 0); DeleteFileW(db);
}
/* a stream that would outgrow the mini stream (4096 bytes) keeps what it has */
static void full_stream(void)
{
    WCHAR f[MAX_PATH], s[MAX_PATH]; IStorage *stg = NULL; IStream *st = NULL; ULARGE_INTEGER size = { { 5000, 0 } }; LARGE_INTEGER zero = { { 0, 0 } }; static BYTE is[5000]; ULONG n; int k;
    wsprintfW(f, L"%s\\fill", dir); wsprintfW(s, L"%s\\d.stg", dir);
    IS(StgCreateDocfile(s, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg), S_OK);
    IS(IStorage_CreateStream(stg, L"s", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &st), S_OK);
    IS(IStream_Write(st, blob + 1000, 4000, &n), S_OK); IS(IStorage_Commit(stg, 0), S_OK); fill(f);
    for (k = 0; k < 3; k++) {
        IS(IStream_Seek(st, zero, STREAM_SEEK_SET, NULL), S_OK);
        if (k == 0) IS(IStream_Write(st, blob, 5000, &n), STG_E_MEDIUMFULL);
        if (k == 1) IS(IStream_SetSize(st, size), STG_E_MEDIUMFULL);
        if (k == 2) {   /* the file as well */
            IStream_Release(st); IStorage_Release(stg); DeleteFileW(f);
            IS(StgOpenStorage(s, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), S_OK); IS(IStorage_OpenStream(stg, L"s", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &st), S_OK);
        }
        IS(IStream_Seek(st, zero, STREAM_SEEK_SET, NULL), S_OK); memset(is, 0, sizeof is); n = 99; IStream_Read(st, is, sizeof is, &n);
        CHECK(n == 4000 && !memcmp(is, blob + 1000, 4000), "step %d: the stream is damaged (%lu bytes)", k, n);
    }
    IStream_Release(st); IStorage_Release(stg); DeleteFileW(s);
}
static void full_sets(void)
{
    WCHAR f[MAX_PATH], s[MAX_PATH]; IStorage *stg = NULL; IPropertySetStorage *pss = NULL; IPropertyStorage *ps; IEnumSTATSTG *e; STATSTG st; IStream *pad = NULL;
    FMTID g = { 0x14401440, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } }; HRESULT hr = S_OK; int made = 0, there = 0; ULONG n;
    wsprintfW(f, L"%s\\fill", dir); wsprintfW(s, L"%s\\d.stg", dir);
    IS(StgCreateDocfile(s, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg), S_OK);
    IS(IStorage_CreateStream(stg, L"pad", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &pad), S_OK);
    fill(f); while ((hr = IStream_Write(pad, blob, 4608, &n)) == S_OK) ;
    IS(hr, STG_E_MEDIUMFULL); IStream_Release(pad);
    IS(IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss), S_OK);
    for (hr = S_OK; hr == S_OK && made < 200; made += hr == S_OK) {
        g.Data1++; ps = (void *)1; hr = IPropertySetStorage_Create(pss, &g, NULL, PROPSETFLAG_DEFAULT, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        if (hr == S_OK) IPropertyStorage_Release(ps); else CHECK(!ps, "a set of a failed call");
    }
    IS(hr, STG_E_MEDIUMFULL);
    IStorage_EnumElements(stg, 0, NULL, 0, &e);
    while (IEnumSTATSTG_Next(e, 1, &st, NULL) == S_OK) { there += st.pwcsName[0] == 5; CoTaskMemFree(st.pwcsName); }
    CHECK(there == made, "%d sets made, %d there", made, there);
    IEnumSTATSTG_Release(e); IPropertySetStorage_Release(pss); IStorage_Release(stg); DeleteFileW(f); DeleteFileW(s);
}

/* ================================================================== sets: a stream with room for `room` bytes */
typedef struct { IStream iface; LONG ref; BYTE p[70000]; ULONG size, at, room; HRESULT commit; } mem;
#define M(i) ((mem *)(i))
static HRESULT WINAPI m_qi(IStream *i, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IStream) || IsEqualGUID(r, &IID_ISequentialStream)) { *o = i; M(i)->ref++; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m_add(IStream *i) { return ++M(i)->ref; }
static ULONG WINAPI m_rel(IStream *i) { return --M(i)->ref; }
static HRESULT WINAPI m_read(IStream *i, void *p, ULONG n, ULONG *got)
{
    mem *m = M(i); ULONG k = m->at < m->size ? m->size - m->at : 0; if (k > n) k = n;
    memcpy(p, m->p + m->at, k); m->at += k; if (got) *got = k; return k == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI m_write(IStream *i, const void *p, ULONG n, ULONG *put)
{
    mem *m = M(i); ULONG k = m->at < m->room ? m->room - m->at : 0; if (k > n) k = n;   /* as much as there is room for, as files do */
    memcpy(m->p + m->at, p, k); m->at += k; if (m->at > m->size) m->size = m->at; if (put) *put = k; return k == n ? S_OK : STG_E_MEDIUMFULL;
}
static HRESULT WINAPI m_seek(IStream *i, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *at) { M(i)->at = (o == 2 ? M(i)->size : o ? M(i)->at : 0) + d.LowPart; if (at) at->QuadPart = M(i)->at; return S_OK; }
static HRESULT WINAPI m_setsize(IStream *i, ULARGE_INTEGER n) { mem *m = M(i); if (n.QuadPart > m->room) return STG_E_MEDIUMFULL; if (n.LowPart > m->size) memset(m->p + m->size, 0, n.LowPart - m->size); m->size = n.LowPart; return S_OK; }
static HRESULT WINAPI m_copyto(IStream *i, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { return E_NOTIMPL; }
static HRESULT WINAPI m_commit(IStream *i, DWORD f) { return M(i)->commit; }
static HRESULT WINAPI m_revert(IStream *i) { return S_OK; }
static HRESULT WINAPI m_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { return STG_E_INVALIDFUNCTION; }
static HRESULT WINAPI m_stat(IStream *i, STATSTG *st, DWORD f) { memset(st, 0, sizeof *st); st->type = STGTY_STREAM; st->cbSize.QuadPart = M(i)->size; return S_OK; }
static HRESULT WINAPI m_clone(IStream *i, IStream **o) { *o = NULL; return E_NOTIMPL; }
static IStreamVtbl m_vtbl = { m_qi, m_add, m_rel, m_read, m_write, m_seek, m_setsize, m_copyto, m_commit, m_revert, m_lock, m_lock, m_stat, m_clone };

/* a set of a program's own whose Commit fails */
static HRESULT set_commit; static int commits;
static ULONG WINAPI o_ref(void *i) { return 2; }
static HRESULT WINAPI o_none(void *i) { return E_NOTIMPL; }   /* (never called) */
static HRESULT WINAPI p_qi(IPropertyStorage *i, REFIID r, void **o) { *o = i; return S_OK; }
static HRESULT WINAPI p_write(IPropertyStorage *i, ULONG n, const PROPSPEC *s, const PROPVARIANT *v, PROPID f) { return S_OK; }
static HRESULT WINAPI p_delete(IPropertyStorage *i, ULONG n, const PROPSPEC *s) { return S_OK; }
static HRESULT WINAPI p_commit(IPropertyStorage *i, DWORD f) { commits++; return set_commit; }
static IPropertyStorageVtbl p_vtbl = { .QueryInterface = p_qi, .AddRef = (void *)o_ref, .Release = (void *)o_ref, .ReadMultiple = (void *)o_none, .WriteMultiple = p_write, .DeleteMultiple = p_delete,
    .ReadPropertyNames = (void *)o_none, .WritePropertyNames = (void *)o_none, .DeletePropertyNames = (void *)o_none, .Commit = p_commit, .Revert = (void *)o_none, .Enum = (void *)o_none, .SetTimes = (void *)o_none, .SetClass = (void *)o_none, .Stat = (void *)o_none };
static IPropertyStorage own_set = { &p_vtbl };
static HRESULT WINAPI s_qi(IPropertySetStorage *i, REFIID r, void **o) { *o = NULL; if (!IsEqualGUID(r, &IID_IPropertySetStorage) && !IsEqualGUID(r, &IID_IUnknown)) return E_NOINTERFACE; *o = i; return S_OK; }
static HRESULT WINAPI s_create(IPropertySetStorage *i, REFFMTID f, const CLSID *c, DWORD fl, DWORD m, IPropertyStorage **o) { *o = &own_set; return S_OK; }
static HRESULT WINAPI s_open(IPropertySetStorage *i, REFFMTID f, DWORD m, IPropertyStorage **o) { *o = &own_set; return S_OK; }
static IPropertySetStorageVtbl s_vtbl = { .QueryInterface = s_qi, .AddRef = (void *)o_ref, .Release = (void *)o_ref, .Create = s_create, .Open = s_open, .Delete = (void *)o_none, .Enum = (void *)o_none };
static IPropertySetStorage own_sets = { &s_vtbl };

static void test_sets(void)
{
    static mem m; static BYTE was[sizeof m.p]; static WCHAR big[20001]; ULONG had; IPropertyStorage *ps; PROPSPEC sp = { PRSPEC_PROPID, { 2 } }; PROPVARIANT v, r; int k;
    HRESULT (WINAPI *make)(IUnknown *, DWORD, REFIID, void **) = (void *)GetProcAddress(LoadLibraryA("propsys.dll"), "PSCreatePropertyStoreFromPropertySetStorage");
    IPropertyStore *store = NULL; PROPERTYKEY key = { { 0x14401440, 1, 2, { 3 } }, 5 }; WCHAR w[2] = { 5, 0 };
    static const WCHAR *const none[] = { L"\005", L"\005abc", L"", L"abc", L"\005bagaaymaaaaaaaaaaaaaaaaaaaa", L"\005bagaaymaaaaaaaaaaaaaaaaaaaaa", L"\005SummaryInformationx",
        L"\005Bagaaymaaaaaaaaaaaaaaaaaaaa", L"\0050agaaymaaaaaaaaaaaaaaaaaaaa", L"CONTENTS", L"\005CompObj" };
    FMTID g; static const GUID zero;
    m.iface.lpVtbl = &m_vtbl; m.ref = 1; m.room = 0;
    ps = (void *)1; IS(StgCreatePropStg((IUnknown *)&m.iface, &FMTID_SummaryInformation, NULL, PROPSETFLAG_DEFAULT, 0, &ps), STG_E_MEDIUMFULL); CHECK(!ps, "a set of a failed call");
    CHECK(m.ref == 1, "%ld references", m.ref);
    m.room = sizeof m.p;
    IS(StgCreatePropStg((IUnknown *)&m.iface, &FMTID_SummaryInformation, NULL, PROPSETFLAG_UNBUFFERED, 0, &ps), S_OK);
    v.vt = VT_LPWSTR; v.pwszVal = (WCHAR *)L"the old title"; IS(IPropertyStorage_WriteMultiple(ps, 1, &sp, &v, 2), S_OK);
    /* larger, and only half of it finds room: an error, and the old set is still in the stream */
    had = m.size; memcpy(was, m.p, had); m.room = had + 5000; for (k = 0; k < 20000; k++) big[k] = 'x';
    v.pwszVal = big; IS(IPropertyStorage_WriteMultiple(ps, 1, &sp, &v, 2), STG_E_MEDIUMFULL); IS(IPropertyStorage_Commit(ps, 0), STG_E_MEDIUMFULL);
    CHECK(m.size == had && !memcmp(m.p, was, had), "the old set is damaged (%lu, was %lu bytes)", m.size, had);
    m.room = sizeof m.p; m.commit = STG_E_MEDIUMFULL; IS(IPropertyStorage_Commit(ps, 0), STG_E_MEDIUMFULL);   /* the stream's own Commit */
    m.commit = S_OK; IS(IPropertyStorage_Commit(ps, 0), S_OK); IPropertyStorage_Release(ps);
    IS(StgOpenPropStg((IUnknown *)&m.iface, &FMTID_SummaryInformation, PROPSETFLAG_DEFAULT, 0, &ps), S_OK);
    IS(IPropertyStorage_ReadMultiple(ps, 1, &sp, &r), S_OK); CHECK(r.vt == VT_LPWSTR && !wcscmp(r.pwszVal, big), "the new title"); PropVariantClear(&r); IPropertyStorage_Release(ps);

    IS(make((IUnknown *)&own_sets, STGM_READWRITE, &IID_IPropertyStore, (void **)&store), S_OK);
    v.vt = VT_I4; v.lVal = 7; set_commit = STG_E_MEDIUMFULL; IS(IPropertyStore_SetValue(store, &key, &v), STG_E_MEDIUMFULL); CHECK(commits == 1, "%d commits", commits);
    set_commit = S_OK; IS(IPropertyStore_SetValue(store, &key, &v), S_OK); IPropertyStore_Release(store);

    /* Windows 11 26100, q1440.small.PropStgNameToFmtId.*: no set's name, S_OK and GUID_NULL */
    for (k = -1; k < (int)ARRAYSIZE(none); k++) {
        memset(&g, 0xcc, sizeof g); IS(PropStgNameToFmtId((WCHAR *)(k < 0 ? w : none[k]), &g), S_OK); CHECK(IsEqualGUID(&g, &zero), "name %d: not GUID_NULL", k);
    }
    IS(PropStgNameToFmtId(L"\005summaryinformation", &g), S_OK); CHECK(IsEqualGUID(&g, &FMTID_SummaryInformation), "the set's id");
}

/* ================================================================== drivers */
static void put_file(const WCHAR *name, const void *p, DWORD n)
{
    WCHAR f[MAX_PATH]; DWORD w; HANDLE h; wsprintfW(f, L"%s\\%s", dir, name); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(WriteFile(h, p, n, &w, NULL) && w == n, "%ls: error %lu", f, GetLastError()); CloseHandle(h);
}
static int count(const WCHAR *pattern)
{
    WIN32_FIND_DATAW f; int n = 0; HANDLE h = FindFirstFileW(pattern, &f); if (h == INVALID_HANDLE_VALUE) return 0;
    do n += f.cFileName[0] != '.'; while (FindNextFileW(h, &f)); FindClose(h); return n;
}
#define CATS L"C:\\windows\\system32\\catroot\\"
#define CATDIR CATS L"{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"
#define STORE L"C:\\windows\\system32\\DriverStore\\FileRepository\\"
#define OEMS L"C:\\windows\\inf\\oem*.inf"
static void driver(const char *sys, const WCHAR *inf)
{
    char b[1500];
    snprintf(b, sizeof b, "[Version]\nSignature=\"$Chicago$\"\nCatalogFile=tdf.cat\nClass=System\nClassGUID={4d36e97d-e325-11ce-bfc1-08002be10318}\n[Manufacturer]\nm=mm\n[mm]\nd=dev,tdf_hwid\n"
        "[dev]\nCopyFiles=files\n[files]\n%s\ntdf.cat\n[SourceDisksFiles]\n%s=1\ntdf.cat=1\n[SourceDisksNames]\n1=\n[DestinationDirs]\nDefaultDestDir=12\n", sys, sys);
    put_file(inf, b, (DWORD)strlen(b));
}
static void test_drivers(void)
{
    WCHAR inf[MAX_PATH], src[MAX_PATH], dst[MAX_PATH]; int had = count(OEMS); DWORD n; SYSTEM_INFO si; BYTE *p = calloc(1, 300000);
    LONG (WINAPI *add)(const WCHAR *, void *, void *, WORD, WCHAR *, DWORD *) = (void *)GetProcAddress(LoadLibraryA("setupapi.dll"), "DriverStoreAddDriverPackageW");
    GetSystemInfo(&si); put_file(L"tdf.cat", blob, 6000); put_file(L"big.sys", p, 300000); put_file(L"small.sys", p, 3000); free(p);
    driver("small.sys", L"small.inf"); driver("big.sys", L"big.inf");
    wsprintfW(inf, L"%s\\small.inf", dir); wsprintfW(src, L"%s\\big.inf", dir);
    /* read-only as on a driver disc: what the call made goes again all the same, and the catalog is one of the driver's files too */
    wsprintfW(dst, L"%s\\tdf.cat", dir); SetFileAttributesW(dst, FILE_ATTRIBUTE_READONLY); SetFileAttributesW(inf, FILE_ATTRIBUTE_READONLY); SetFileAttributesW(src, FILE_ATTRIBUTE_READONLY);
#define NO(call, err) do { SetLastError(0xdeadbeef); CHECK(!(call) && GetLastError() == (err), "error %lu", GetLastError()); \
        CHECK(count(OEMS) == had && !count(CATDIR L"\\oem*.cat") && !count(STORE L"*.inf_*"), "%d oem files (%d before), %d catalogs, %d packages left", count(OEMS), had, count(CATDIR L"\\oem*.cat"), count(STORE L"*.inf_*")); } while (0)
    /* no room for the catalog, for the driver store, or for the driver there */
    CreateDirectoryW(CATDIR, NULL); fill(CATS L"fill");
    NO(SetupCopyOEMInfW(inf, NULL, SPOST_NONE, SP_COPY_DELETESOURCE, NULL, 0, NULL, NULL), ERROR_DISK_FULL);
    CHECK(GetFileAttributesW(inf) != INVALID_FILE_ATTRIBUTES, "the source is gone");
    DeleteFileW(CATS L"fill"); fill(STORE L"fill");
    NO(SetupCopyOEMInfW(inf, NULL, SPOST_NONE, 0, NULL, 0, NULL, NULL), ERROR_DISK_FULL);
    DeleteFileW(STORE L"fill");
    NO(SetupCopyOEMInfW(src, NULL, SPOST_NONE, 0, NULL, 0, NULL, NULL), ERROR_DISK_FULL);
    n = MAX_PATH; IS(add(src, NULL, NULL, si.wProcessorArchitecture, dst, &n), HRESULT_FROM_WIN32(ERROR_DISK_FULL));
    /* with room it is there whole */
    CHECK(SetupCopyOEMInfW(inf, NULL, SPOST_NONE, 0, NULL, 0, NULL, NULL), "error %lu", GetLastError());
    CHECK(count(OEMS) == had + 1 && count(CATDIR L"\\oem*.cat") == 1 && count(STORE L"small.inf_*") == 1, "not installed");
}

int main(void)
{
    int n; WCHAR **a = CommandLineToArgvW(GetCommandLineW(), &n); HMODULE m = LoadLibraryA("esent.dll"); int i;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (n < 3) return 2;
#define X(f, t) f = (void *)GetProcAddress(m, #f); CHECK(f != NULL, "no export");
    JET(X)
#undef X
    if (fails) return 1;
    GetModuleFileNameW(NULL, self, MAX_PATH); lstrcpyW(dir, a[2]); wsprintfW(db, L"%s\\t.edb", dir); CreateDirectoryW(dir, NULL);
    for (i = 0; i < (int)sizeof blob; i++) blob[i] = (BYTE)(i * 7 + (i >> 8));
    CoInitialize(NULL);
    if (!wcscmp(a[1], L"serve")) return serve(a[3]);
    if (!wcscmp(a[1], L"lock")) test_lock();
    else if (!wcscmp(a[1], L"excl")) test_excl();
    else if (!wcscmp(a[1], L"sets")) test_sets();
    else if (!wcscmp(a[1], L"full")) { full_stream(); full_ese(); full_sets(); }
    else if (!wcscmp(a[1], L"drivers")) test_drivers();
    else return 2;
    if (!fails) printf("%ls OK\n", a[1]);
    return fails != 0;
}

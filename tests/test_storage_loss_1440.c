/* Compound files and saved files that lost data (Wave 1440).
 *   flush    streams the program makes inside its ILockBytes while a storage in direct mode is written (OS-3)
 *   endless  the program changes the storage in every WriteAt: what was there before the Commit is in the file (STL-10)
 *   raise    an exception out of the program's ILockBytes during a Commit (DL2-21)
 *   readers  looking at a compound file whether it can be opened keeps no other reader away (OS-1)
 *   nested   storages far inside each other, the outermost released first (OS-2)
 *   memory   a large stream written in small pieces: a write does not copy the list of its sectors (DL2-11)
 *   flags    FILE_FLAG_NO_BUFFERING for a docfile (CONST-28)
 *   targets  five savers to NUL, to a pipe, over a file with a second name, over one that is not shared for writing. A guard:
 *            it passed before the repair (S-L) too, which put another way of writing under them
 *   full DIR the same savers on a full disk: DIR is on a small file system of its own (tests/file_saves.sh)
 *   open100, small1M: only for measuring (instructions with perf stat) */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <oleauto.h>
#include <shlobj.h>
#include <malloc.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define HR(e, want) do { HRESULT h_ = (e); CHECK(h_ == (HRESULT)(want), "%s = %08lx, want %08lx", #e, (unsigned long)h_, (unsigned long)(want)); } while (0)
#define RW_EX (STGM_READWRITE | STGM_SHARE_EXCLUSIVE)
#define RD_EX (STGM_READ | STGM_SHARE_EXCLUSIVE)

/* ILockBytes of the program over memory. on_write is called before a WriteAt does its work */
typedef struct { ILockBytes iface; LONG refs; BYTE *p; ULONG size; void (*on_write)(ULONGLONG at); } disk;
static disk *dk(ILockBytes *i) { return (disk *)i; }
static int g_full;   /* no WriteAt works any more */
static HRESULT WINAPI dk_qi(ILockBytes *i, REFIID r, void **o)
{
    if (!IsEqualIID(r, &IID_IUnknown) && !IsEqualIID(r, &IID_ILockBytes)) { *o = NULL; return E_NOINTERFACE; }
    dk(i)->refs++; *o = i; return S_OK;
}
static ULONG WINAPI dk_addref(ILockBytes *i) { return ++dk(i)->refs; }
static ULONG WINAPI dk_release(ILockBytes *i) { return --dk(i)->refs; }
static HRESULT WINAPI dk_read(ILockBytes *i, ULARGE_INTEGER at, void *b, ULONG n, ULONG *got)
{
    disk *d = dk(i); ULONG k = at.QuadPart >= d->size ? 0 : d->size - at.LowPart < n ? d->size - at.LowPart : n;
    memcpy(b, d->p + at.LowPart, k); if (got) *got = k; return S_OK;
}
static HRESULT WINAPI dk_setsize(ILockBytes *i, ULARGE_INTEGER n)
{
    disk *d = dk(i);
    if (n.LowPart > d->size) { d->p = realloc(d->p, n.LowPart); memset(d->p + d->size, 0, n.LowPart - d->size); }
    d->size = n.LowPart; return S_OK;
}
static HRESULT WINAPI dk_write(ILockBytes *i, ULARGE_INTEGER at, const void *b, ULONG n, ULONG *put)
{
    ULARGE_INTEGER end; end.QuadPart = at.QuadPart + n; if (put) *put = 0;
    if (dk(i)->on_write) dk(i)->on_write(at.QuadPart);
    if (g_full) return STG_E_MEDIUMFULL;
    if (end.QuadPart > dk(i)->size) dk_setsize(i, end);
    memcpy(dk(i)->p + at.LowPart, b, n); if (put) *put = n; return S_OK;
}
static HRESULT WINAPI dk_flush(ILockBytes *i) { (void)i; return S_OK; }
static HRESULT WINAPI dk_lock(ILockBytes *i, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t) { (void)i; (void)a; (void)b; (void)t; return STG_E_INVALIDFUNCTION; }
static HRESULT WINAPI dk_stat(ILockBytes *i, STATSTG *s, DWORD f) { (void)f; memset(s, 0, sizeof *s); s->type = STGTY_LOCKBYTES; s->cbSize.QuadPart = dk(i)->size; return S_OK; }
static ILockBytesVtbl dk_vtbl = { dk_qi, dk_addref, dk_release, dk_read, dk_write, dk_flush, dk_setsize, dk_lock, dk_lock, dk_stat };

static void put(IStorage *s, const WCHAR *n, const void *t, ULONG len)
{
    IStream *o = NULL; ULONG w = 0;
    HR(IStorage_CreateStream(s, n, STGM_CREATE | RW_EX, 0, 0, &o), S_OK);
    if (o) { HR(IStream_Write(o, t, len, &w), S_OK); IStream_Release(o); }
}
static int is(IStorage *s, const WCHAR *n, const void *t, ULONG len)
{
    IStream *o = NULL; ULONG got = 0; int same; BYTE *b = malloc(len + 1);
    if (IStorage_OpenStream(s, n, NULL, RD_EX, 0, &o)) { free(b); return 0; }
    IStream_Read(o, b, len + 1, &got); IStream_Release(o);
    same = got == len && !memcmp(b, t, len); free(b); return same;
}
/* a copy of the disk as another reader, or the next start, finds it */
static IStorage *reopen(const disk *d, disk *c)
{
    IStorage *r = NULL;
    memset(c, 0, sizeof *c); c->iface.lpVtbl = &dk_vtbl; c->refs = 1; c->size = d->size; c->p = malloc(d->size + 1); memcpy(c->p, d->p, d->size);
    HR(StgOpenStorageOnILockBytes(&c->iface, NULL, RD_EX, NULL, 0, &r), S_OK);
    return r;
}

/* ================================================================== flush */
static IStorage *g_in; static IStream *g_log; static int g_left, g_made, g_deep, g_commits, g_skip; static ULONGLONG g_only;
static void make_one(ULONGLONG at)
{
    WCHAR n[150] = { 0 }; IStream *o = NULL; ULONG w;   /* (300 bytes: a chain of mini sectors) */
    if (!g_deep && g_skip > 0 && g_skip--) return;
    if (!g_left || g_deep || (g_only && at)) return;   /* (g_only: only while the header is written) */
    g_deep = 1; g_left--;
    if (g_log) { n[0] = (WCHAR)g_made; if (!IStream_Write(g_log, n, sizeof n, &w) && w == sizeof n) g_made++; g_deep = 0; return; }
    wsprintfW(n, L"late%d", g_made);
    if (!IStorage_CreateStream(g_in, n, RW_EX, 0, 0, &o)) { if (!IStream_Write(o, n, sizeof n, &w) && w == sizeof n) g_made++; IStream_Release(o); }
    if (g_commits) HR(IStorage_Commit(g_in, STGC_DEFAULT), S_OK);
    g_deep = 0;
}
/* a Commit inside WriteAt g_skip + 1; the disk is full from the g_m-th WriteAt after it (0: the one it was in), or in it (-1: its first) */
static IStorage *g_late; static int g_m, g_w; static HRESULT g_inner; static BYTE g_z[5000];
static void commit_in(ULONGLONG at)
{
    (void)at;
    if (!g_deep && !g_skip--) {
        g_deep = 1; g_w = 0;
        if (g_late) put(g_late, L"late", g_z, sizeof g_z);
        g_inner = IStorage_Commit(g_in, STGC_DEFAULT);
        g_deep = 2; g_w = 0;
    }
    if (g_deep && g_w++ == (g_deep == 1 ? -g_m - 1 : g_m)) g_full = 1;
}
static HRESULT commit_full(disk *d, IStorage *s, IStorage *in, IStorage *late, int n, int m)
{
    HRESULT h;
    g_in = in; g_late = late; g_skip = n; g_m = m; g_deep = 0; g_inner = E_PENDING; d->on_write = commit_in;
    h = IStorage_Commit(s, STGC_DEFAULT);
    d->on_write = NULL; g_full = g_deep = g_skip = 0;
    return h;
}
static void full_after(void)
{
    BYTE two[700]; int n, m, k, ok, total = 0; HRESULT h; IStorage *r, *w;
    memset(two, 2, sizeof two); memset(g_z, 9, sizeof g_z);
    /* direct mode, a stream and a Commit in WriteAt n, which then fails: what that Commit answered S_OK for is in the file (STL2-2) */
    for (n = 0; ; n++) {
        disk d = { { &dk_vtbl }, 1, NULL, 0, NULL }, c; IStorage *root = NULL;
        HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &root), S_OK); put(root, L"first", two, sizeof two);
        commit_full(&d, root, root, root, n, 0);
        if (g_inner != E_PENDING) {
            HR(g_inner, S_OK);
            r = reopen(&d, &c);
            CHECK(r && is(r, L"first", two, sizeof two) && is(r, L"late", g_z, sizeof g_z), "a Commit in WriteAt %d, which then fails: the file does not hold both", n + 1);
            if (r) IStorage_Release(r);
            w = NULL; HR(StgOpenStorageOnILockBytes(&c.iface, NULL, RW_EX, NULL, 0, &w), S_OK); if (w) IStorage_Release(w);
            free(c.p);
        }
        IStorage_Release(root); free(d.p);
        if (g_inner == E_PENDING) break;
    }
    CHECK(n > 3, "only %d WriteAt", n);
    /* two transacted storages below a root in direct mode, B.Commit in WriteAt n of A.Commit, then the disk is full: every version is whole (STL2-1) */
    for (n = 10; n < 18; n++) for (m = -30; m < 3; m++) {
        disk d = { { &dk_vtbl }, 1, NULL, 0, NULL }, c; IStorage *root = NULL, *s[2] = { NULL, NULL }, *q;
        HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &root), S_OK); put(root, L"beside", two, sizeof two);
        for (k = 1; k >= 0; k--) {
            IStorage *t = NULL; HR(IStorage_CreateStorage(root, k ? L"B" : L"A", RW_EX, 0, 0, &t), S_OK);
            if (k) put(t, L"old", g_z, 5000);
            put(t, L"s", two, 300); IStorage_Release(t);
        }
        put(root, L"r1", two, 10); put(root, L"r2", two, 10); put(root, L"r3", two, 10);
        HR(IStorage_Commit(root, STGC_DEFAULT), S_OK);
        for (k = 0; k < 2; k++) HR(IStorage_OpenStorage(root, k ? L"B" : L"A", NULL, RW_EX | STGM_TRANSACTED, NULL, 0, &s[k]), S_OK);
        put(s[0], L"new", g_z, 5000); HR(IStorage_DestroyElement(s[1], L"old"), S_OK); put(s[1], L"new", g_z, 5000);
        h = commit_full(&d, s[0], s[1], NULL, n, m);
        if (g_inner != E_PENDING) {
            total++; w = NULL;
            r = reopen(&d, &c); if (r) IStorage_Release(r);
            HR(StgOpenStorageOnILockBytes(&c.iface, NULL, RW_EX, NULL, 0, &w), S_OK);
            ok = w && is(w, L"beside", two, sizeof two) && is(w, L"r1", two, 10) && is(w, L"r2", two, 10) && is(w, L"r3", two, 10);
            for (k = 0; w && k < 2; k++) {
                IStream *o = NULL; int whole; q = NULL;
                if (IStorage_OpenStorage(w, k ? L"B" : L"A", NULL, RD_EX, NULL, 0, &q)) { ok = 0; continue; }
                whole = is(q, L"new", g_z, 5000);
                if (!IStorage_OpenStream(q, L"new", NULL, RD_EX, 0, &o)) { IStream_Release(o); ok &= whole; }
                ok &= is(q, L"s", two, 300) && (!k || is(q, L"old", g_z, 5000) != whole);
                IStorage_Release(q);
            }
            CHECK(ok, "B.Commit (%08lx) in WriteAt %d of A.Commit (%08lx), full after %d: the file is broken", (unsigned long)g_inner, n + 1, (unsigned long)h, m);
            if (w) IStorage_Release(w);
            free(c.p);
        }
        IStorage_Release(s[0]); IStorage_Release(s[1]); IStorage_Release(root); free(d.p);
    }
    CHECK(total > 60, "only %d cases", total);
}
static void reent_release_cb(ULONGLONG at)
{
    IEnumSTATSTG *en = NULL; IPropertySetStorage *pss = NULL;
    (void)at;
    if (g_deep || !g_left) return;
    g_deep = 1; g_left = 0;
    IStorage_AddRef(g_in); IStorage_Release(g_in);
    if (!IStorage_EnumElements(g_in, 0, NULL, 0, &en) && en) IEnumSTATSTG_Release(en);
    if (!IStorage_QueryInterface(g_in, &IID_IPropertySetStorage, (void **)&pss) && pss) {
        IEnumSTATPROPSETSTG *ep = NULL;
        if (!IPropertySetStorage_Enum(pss, &ep) && ep) IEnumSTATPROPSETSTG_Release(ep);
        IPropertySetStorage_Release(pss);
    }
    put(g_in, L"late_reent", "two", 3);
    g_made++;
    g_deep = 0;
}
static void flush(void)
{
    static const int many[] = { 1, 20, 140 };   /* 140: the directory and the FAT grow meanwhile */
    unsigned m; int k, how, bad;
    for (m = 0; m < 3; m++) for (how = 0; how < 5; how++) {   /* 0: the last Release, 1: Commit, 2: Release, in the header only, 3: a Commit in each WriteAt, 4: below it, in a storage */
        disk d = { { &dk_vtbl }, 1, NULL, 0, NULL }, c; IStorage *root = NULL, *sub = NULL, *r, *in;
        HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &root), S_OK);
        if (how == 4) HR(IStorage_CreateStorage(root, L"sub", RW_EX, 0, 0, &sub), S_OK);
        put(root, L"first", "one", 3);
        g_in = sub ? sub : root; g_made = 0; g_left = many[m]; g_only = how == 2; g_commits = how == 3; d.on_write = make_one;
        if (how) { if (how != 2) HR(IStorage_Commit(root, STGC_DEFAULT), S_OK); }
        if (sub) IStorage_Release(sub);
        IStorage_Release(root);
        /* (a Commit in a WriteAt has written the rest: few more WriteAt come) */
        CHECK(how == 3 ? g_made > 0 : g_made == many[m] && !g_left, "%d, way %d: only %d were made", many[m], how, g_made);
        r = reopen(&d, &c);
        if (r) {
            in = r; if (how == 4) { in = NULL; HR(IStorage_OpenStorage(r, L"sub", NULL, RD_EX, NULL, 0, &in), S_OK); }
            for (bad = k = 0; k < g_made && in; k++) { WCHAR n[150]; memset(n, 0, sizeof n); wsprintfW(n, L"late%d", k); bad += !is(in, n, n, sizeof n); }
            CHECK(in && !bad, "%d, way %d: %d streams made while it was written are lost", many[m], how, bad);
            CHECK(is(r, L"first", "one", 3), "%d, way %d: the first stream", many[m], how);
            if (how == 4 && in) IStorage_Release(in);
            IStorage_Release(r);
        }
        free(c.p); free(d.p);
    }
    /* one stream and a Commit inside the n-th WriteAt: what that WriteAt then writes is older than what the Commit wrote */
    for (m = 0, k = 1; k; m++) {
        disk d = { { &dk_vtbl }, 1, NULL, 0, NULL }, c; IStorage *root = NULL, *r; WCHAR n[150] = L"late0"; BYTE two[700]; memset(two, 2, sizeof two);
        HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &root), S_OK); put(root, L"first", two, sizeof two);
        g_in = root; g_made = 0; g_left = 1; g_only = 0; g_commits = 1; g_skip = m; d.on_write = make_one;
        HR(IStorage_Commit(root, STGC_DEFAULT), S_OK); d.on_write = NULL; k = g_made; g_skip = 0;
        r = reopen(&d, &c);
        CHECK(r && is(r, L"first", two, sizeof two) && (!k || is(r, n, n, sizeof n)), "a stream and a Commit in WriteAt %u: the file does not hold both", m + 1);
        if (r) IStorage_Release(r);
        IStorage_Release(root); free(c.p); free(d.p);
    }
    CHECK(m > 3, "only %u WriteAt", m - 1);
    /* AddRef/Release, EnumElements/Release, and IPropertySetStorage inside WriteAt during last Release: no UAF or double-destroy */
    {
        disk d = { { &dk_vtbl }, 1, NULL, 0, NULL }, c; IStorage *root = NULL, *r;
        HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &root), S_OK);
        put(root, L"first", "one", 3);
        g_in = root; g_made = 0; g_left = 1; g_deep = 0; d.on_write = reent_release_cb;
        IStorage_Release(root);
        CHECK(g_made == 1 && d.refs == 1, "re-entrant Release flush: made=%d refs=%ld", g_made, d.refs);
        r = reopen(&d, &c);
        CHECK(r && is(r, L"first", "one", 3) && is(r, L"late_reent", "two", 3), "re-entrant Release flush lost streams");
        if (r) IStorage_Release(r);
        free(c.p); free(d.p);
    }
    full_after();
}
/* ================================================================== endless */
static void endless(void)
{
    unsigned m; int k, how, bad;
    /* a program that changes the storage in every WriteAt (0: a stream made in the header's, 1: in each, 2: with a Commit too,
     * 3: a log that grows): Commit is S_OK, as before. All that was there before it is in the file then, the rest after the next one */
    for (m = 0; m < 2; m++) for (how = 0; how < 4; how++) {
        disk d = { { &dk_vtbl }, 1, NULL, 0, NULL }, c; IStorage *root = NULL, *r; ULONG len = m ? 200000 : 3000, got = 0; BYTE *two = malloc(len); STATSTG st;
        for (k = 0; k < (int)len; k++) two[k] = (BYTE)(k * 7 + k / 251);
        HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &root), S_OK); put(root, L"first", two, len);
        g_log = NULL; if (how == 3) HR(IStorage_CreateStream(root, L"log", RW_EX, 0, 0, &g_log), S_OK);
        g_in = root; g_made = 0; g_left = -1; g_only = !how; g_commits = how == 2; d.on_write = make_one;
        HR(IStorage_Commit(root, STGC_DEFAULT), S_OK); d.on_write = NULL;
        CHECK(g_made > 100, "%lu bytes, way %d: only %d changes", len, how, g_made);
        r = reopen(&d, &c); CHECK(r && is(r, L"first", two, len), "%lu bytes, way %d: what was there before the Commit is not in the file", len, how);
        if (r) IStorage_Release(r);
        free(c.p);
        if (g_log) IStream_Release(g_log);
        if (m) HR(IStorage_Commit(root, STGC_DEFAULT), S_OK); else IStorage_Release(root);
        r = reopen(&d, &c); CHECK(r && is(r, L"first", two, len), "%lu bytes, way %d: the stream after the next Commit", len, how);
        for (bad = k = 0; r && how != 3 && k < g_made; k++) { WCHAR n[150]; memset(n, 0, sizeof n); wsprintfW(n, L"late%d", k); bad += !is(r, n, n, sizeof n); }
        if (r && how == 3) { IStream *o = NULL; WCHAR n[150]; HR(IStorage_OpenStream(r, L"log", NULL, RD_EX, 0, &o), S_OK);
            if (o) { HR(IStream_Stat(o, &st, STATFLAG_NONAME), S_OK); for (k = 0; k < g_made; k++) { IStream_Read(o, n, sizeof n, &got); bad += got != sizeof n || n[0] != k; } bad += st.cbSize.QuadPart != g_made * sizeof n; IStream_Release(o); } }
        CHECK(!bad, "%lu bytes, way %d: %d of %d changes are lost after the next Commit", len, how, bad, g_made);
        if (r) IStorage_Release(r);
        if (m) IStorage_Release(root);
        free(c.p); free(d.p); free(two); g_log = NULL;
    }
}

/* ================================================================== raise */
static jmp_buf out; static int g_raise; static LONG g_writes;
static LONG CALLBACK leave(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode == 0xE0001440) longjmp(out, 1); return EXCEPTION_CONTINUE_SEARCH; }
static void raise_at(ULONGLONG at) { (void)at; if (++g_writes == g_raise || (g_raise < 0 && g_writes >= -g_raise)) RaiseException(0xE0001440, 0, 0, NULL); }
#define LONG_ONE 20000
static void raise_(void)
{
    static disk d; static IStorage *root, *t, *r; static IStream *s; static BYTE *was, *now; static volatile int n, left, total; static DWORD how; static int mode; static ULONG w; void *veh; disk c; int k, bad;
    static const DWORD hows[] = { STGC_OVERWRITE, STGC_DEFAULT };
    was = malloc(LONG_ONE); now = malloc(LONG_ONE); memset(was, 'o', LONG_ONE); memset(now, 'n', LONG_ONE);
    veh = AddVectoredExceptionHandler(1, leave);
    /* mode 0: a transacted root, 1: a transacted storage in a direct root, 2: Commit of a root in direct mode */
    for (mode = 0; mode < 3; mode++) for (k = 0; k < (mode == 2 ? 1 : 2); k++) for (n = 1, total = 0; n == 1 || left; n += 1 + n / 6) {
        how = hows[k]; left = 0;
        memset(&d, 0, sizeof d); d.iface.lpVtbl = &dk_vtbl; d.refs = 1; root = t = NULL;
        HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &root), S_OK); put(root, L"beside", "there", 5);
        if (mode == 1) HR(IStorage_CreateStorage(root, L"T", RW_EX, 0, 0, &t), S_OK);
        put(t ? t : root, L"s", was, LONG_ONE); put(t ? t : root, L"gone", "old", 3);
        if (t) IStorage_Release(t);
        HR(IStorage_Commit(root, STGC_DEFAULT), S_OK); t = root;
        if (mode == 1) HR(IStorage_OpenStorage(root, L"T", NULL, RW_EX | STGM_TRANSACTED, NULL, 0, &t), S_OK);
        if (!mode) { IStorage_Release(root); HR(StgOpenStorageOnILockBytes(&d.iface, NULL, RW_EX | STGM_TRANSACTED, NULL, 0, &root), S_OK); t = root; }
        HR(IStorage_OpenStream(t, L"s", NULL, RW_EX, 0, &s), S_OK); HR(IStream_Write(s, now, LONG_ONE, &w), S_OK); IStream_Release(s);
        put(t, L"new", "new", 3); HR(IStorage_DestroyElement(t, L"gone"), S_OK);
        g_writes = 0; g_raise = n; d.on_write = raise_at;
        if (!setjmp(out)) HR(IStorage_Commit(t, how), S_OK); else left = 1;
        d.on_write = NULL; total += left;
        if (left && mode != 2) {   /* the old version, whole */
            IStorage *o = NULL, *top = reopen(&d, &c); if (mode == 1 && top) HR(IStorage_OpenStorage(top, L"T", NULL, RD_EX, NULL, 0, &o), S_OK); else o = top;
            CHECK(o && is(o, L"s", was, LONG_ONE) && is(o, L"gone", "old", 3) && !is(o, L"new", "new", 3) && is(top, L"beside", "there", 5), "mode %d, Commit(%lu) left at WriteAt %d: the file holds a mixture", mode, how, n);
            if (o && o != top) IStorage_Release(o);
            if (top) IStorage_Release(top);
            free(c.p);
        }
        CHECK(is(t, L"s", now, LONG_ONE) && is(t, L"new", "new", 3) && !is(t, L"gone", "old", 3), "mode %d, Commit(%lu) left at WriteAt %d: the changes that wait are lost", mode, how, n);
        HR(IStorage_Commit(t, how), S_OK);
        if (t != root) IStorage_Release(t);
        IStorage_Release(root);
        r = reopen(&d, &c); t = r; if (mode == 1 && r) { t = NULL; HR(IStorage_OpenStorage(r, L"T", NULL, RD_EX, NULL, 0, &t), S_OK); }
        bad = !t || !is(t, L"s", now, LONG_ONE) || !is(t, L"new", "new", 3) || is(t, L"gone", "old", 3) || !is(r, L"beside", "there", 5);
        CHECK(!bad, "mode %d, Commit(%lu) left at WriteAt %d: the next Commit has not saved everything", mode, how, n);
        if (t && t != r) IStorage_Release(t);
        if (r) IStorage_Release(r);
        free(c.p); free(d.p);
        if (!left) CHECK(total > 2, "mode %d: only %d commits were left", mode, total);
    }
    /* one more exception while the old bytes are written back: all is reverted, nothing hangs */
    memset(&d, 0, sizeof d); d.iface.lpVtbl = &dk_vtbl; d.refs = 1;
    HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX | STGM_TRANSACTED, 0, &root), S_OK); put(root, L"s", was, LONG_ONE); HR(IStorage_Commit(root, STGC_DEFAULT), S_OK);
    put(root, L"s", now, LONG_ONE); g_writes = 0; g_raise = -3; d.on_write = raise_at;
    if (!setjmp(out)) { IStorage_Commit(root, STGC_OVERWRITE); CHECK(0, "the exception did not arrive"); }
    d.on_write = NULL; s = NULL; HR(IStorage_OpenStream(root, L"s", NULL, RW_EX, 0, &s), STG_E_REVERTED);
    IStorage_Release(root); CHECK(d.refs == 1, "%ld references to the ILockBytes are left", d.refs - 1); free(d.p);
    /* exception out of WriteAt during last Release of a direct-mode root: no second flush on unwind, ILockBytes still released */
    memset(&d, 0, sizeof d); d.iface.lpVtbl = &dk_vtbl; d.refs = 1; root = NULL;
    HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &root), S_OK); put(root, L"s", was, LONG_ONE);
    g_writes = 0; g_raise = -1; d.on_write = raise_at;
    if (!setjmp(out)) { IStorage_Release(root); CHECK(0, "Release flush exception did not arrive"); }
    d.on_write = NULL; CHECK(g_writes == 1, "Release flush retried on unwind: %ld WriteAt", g_writes);
    CHECK(d.refs == 1, "%ld references to the ILockBytes are left after Release flush exception", d.refs - 1); free(d.p);
    RemoveVectoredExceptionHandler(veh); free(was); free(now);
}

/* ================================================================== readers */
static WCHAR g_dir[MAX_PATH], g_file[MAX_PATH];
static void temp_file(void) { GetTempPathW(MAX_PATH, g_dir); GetTempFileNameW(g_dir, L"sl", 0, g_file); }
static volatile LONG g_stop;
static DWORD WINAPI exclusive(void *p) { (void)p; while (!g_stop) { IStorage *s = NULL; if (!StgOpenStorage(g_file, NULL, RD_EX, NULL, 0, &s)) IStorage_Release(s); } return 0; }
/* what another opener holds for a moment to look: a shared lock of the same range. (An exclusive one, held for good by who keeps
 * others out, is found: storage.c) */
static void readers(void)
{
    static const struct { DWORD at, len, mode; const char *what; } r[] = {
        { 0x7FFFFFBB, 20, STGM_READ | STGM_SHARE_DENY_WRITE, "reader beside one that looks for deny-read" },
        { 0x7FFFFFA7, 20, STGM_READ | STGM_SHARE_DENY_WRITE, "reader beside one that looks for writers" },
        { 0x7FFFFFCF, 20, STGM_READWRITE | STGM_SHARE_DENY_NONE | STGM_TRANSACTED, "writer beside one that looks for deny-write" } };
    IStorage *s = NULL; unsigned i;
    temp_file(); HR(StgCreateDocfile(g_file, STGM_CREATE | RW_EX, 0, &s), S_OK); put(s, L"s", "text", 4); IStorage_Release(s);
    for (i = 0; i < sizeof r / sizeof *r; i++) {
        OVERLAPPED o = { 0 }; HRESULT h; HANDLE f;
        s = NULL; f = CreateFileW(g_file, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); o.Offset = r[i].at;
        CHECK(f != INVALID_HANDLE_VALUE, "cannot open the file: %lu", GetLastError());
        CHECK(LockFileEx(f, LOCKFILE_FAIL_IMMEDIATELY, 0, r[i].len, 0, &o), "LockFileEx: %lu", GetLastError());
        h = StgOpenStorage(g_file, NULL, r[i].mode, NULL, 0, &s); CHECK(h == S_OK, "%s: %08lx", r[i].what, (unsigned long)h);
        if (s) { CHECK(is(s, L"s", "text", 4), "%s: the stream", r[i].what); IStorage_Release(s); }
        CloseHandle(f);
    }
    {   /* an exclusive reader that comes between a reader's open and its first read: refused itself or not, that one can read */
        HANDLE t = CreateThread(NULL, 0, exclusive, NULL, 0, NULL); DWORD t0 = GetTickCount(), faults = 0, opened = 0;
        while (GetTickCount() - t0 < 500) {
            HRESULT h; s = NULL; h = StgOpenStorage(g_file, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &s);
            if (h == STG_E_READFAULT) faults++;
            if (s) { opened++; faults += !is(s, L"s", "text", 4); IStorage_Release(s); }
        }
        g_stop = 1; WaitForSingleObject(t, 5000); CloseHandle(t);
        CHECK(!faults && opened, "%lu read faults beside %lu opens", faults, opened);
    }
    DeleteFileW(g_file);
}

/* ================================================================== nested */
#define FLOORS 25000
static IStorage *g_floor[FLOORS + 1];
/* with 512 KB of stack left, however much the thread got: 20 bytes for a floor */
static DWORD WINAPI release_all(void *p)
{
    ULONG_PTR low, high; int k; volatile char *use; (void)p;
    GetCurrentThreadStackLimits(&low, &high);
    if ((ULONG_PTR)&low - low > 524288) { use = _alloca((ULONG_PTR)&low - low - 524288); use[0] = 1; }
    for (k = 0; k <= FLOORS; k++) IStorage_Release(g_floor[k]);
    return 7;
}
static void nested(void)
{
    disk d = { { &dk_vtbl }, 1, NULL, 0, NULL }; HANDLE t; DWORD code = 0; int k;
    HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &g_floor[0]), S_OK);
    for (k = 0; k < FLOORS; k++) if (IStorage_CreateStorage(g_floor[k], L"x", RW_EX, 0, 0, &g_floor[k + 1])) { CHECK(0, "floor %d", k); return; }
    t = CreateThread(NULL, 0, release_all, NULL, 0, NULL);
    CHECK(!WaitForSingleObject(t, 20000) && GetExitCodeThread(t, &code) && code == 7, "releasing %d nested storages: %08lx", FLOORS, code); CloseHandle(t);
    CHECK(d.refs == 1, "%ld references to the ILockBytes are left", d.refs - 1); free(d.p);
}

/* ================================================================== memory */
/* 64 MB in pieces of 512 bytes: each write copied the list of all sectors the stream has. The processor time of this thread:
 * 2600 ms before */
static void memory(void)
{
    enum { PIECE = 512, PIECES = 131072 };
    ILockBytes *lb = NULL; IStorage *root = NULL; IStream *s = NULL; BYTE b[65536]; ULONG w, k, i, bad = 0, ms; ULARGE_INTEGER t0[2], t1[2]; FILETIME no[2];
    HR(CreateILockBytesOnHGlobal(NULL, TRUE, &lb), S_OK); HR(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | RW_EX, 0, &root), S_OK);
    HR(IStorage_CreateStream(root, L"s", RW_EX, 0, 0, &s), S_OK);
    GetThreadTimes(GetCurrentThread(), &no[0], &no[1], (FILETIME *)&t0[0], (FILETIME *)&t0[1]);
    for (k = 0; k < PIECES; k++) { memset(b, (BYTE)(k / 128 % 251), PIECE); if (IStream_Write(s, b, PIECE, &w) || w != PIECE) bad++; }
    GetThreadTimes(GetCurrentThread(), &no[0], &no[1], (FILETIME *)&t1[0], (FILETIME *)&t1[1]);
    ms = (ULONG)((t1[0].QuadPart - t0[0].QuadPart + t1[1].QuadPart - t0[1].QuadPart) / 10000); printf("64 MB in memory: %lu ms\n", ms);
    CHECK(!bad && ms < 1000, "64 MB took %lu ms of processor time, %lu writes failed", ms, bad);
    IStream_Release(s); IStorage_Release(root); root = NULL; HR(StgOpenStorageOnILockBytes(lb, NULL, RD_EX, NULL, 0, &root), S_OK);
    HR(IStorage_OpenStream(root, L"s", NULL, RD_EX, 0, &s), S_OK);
    for (k = 0; k < PIECES / 128; k++) { IStream_Read(s, b, sizeof b, &w); bad += w != sizeof b; for (i = 0; i < w; i++) bad += b[i] != (BYTE)(k % 251); }
    CHECK(!bad, "%lu bytes are wrong", bad); IStream_Release(s); IStorage_Release(root); ILockBytes_Release(lb);
}

/* ================================================================== savers */
/* ADODB.Stream (its vtable in the documented order: 7 of IDispatch, then these) and a shortcut */
static const CLSID clsid_stream = { 0x00000566, 0, 0x10, { 0x80, 0, 0, 0xAA, 0, 0x6D, 0x2E, 0xA4 } };
static const IID iid_stream = { 0x00000565, 0, 0x10, { 0x80, 0, 0, 0xAA, 0, 0x6D, 0x2E, 0xA4 } };
static HRESULT ado_save(const WCHAR *file, const char *text, ULONG times, LONG options)
{
    IUnknown *o = NULL; void **v; VARIANT none; BSTR t, f = SysAllocString(file); HRESULT h; ULONG k, n = (ULONG)strlen(text); WCHAR *w = malloc((n * times + 1) * 2);
    HR(CoCreateInstance(&clsid_stream, NULL, CLSCTX_INPROC_SERVER, &iid_stream, (void **)&o), S_OK);
    if (!o) return E_FAIL;
    v = *(void ***)o; for (k = 0; k < n * times; k++) w[k] = text[k % n];
    t = SysAllocStringLen(w, n * times); free(w); VariantInit(&none); none.vt = VT_ERROR; none.scode = DISP_E_PARAMNOTFOUND;
    HR(((HRESULT (WINAPI *)(void *, LONG))v[12])(o, 2 /* adTypeText */), S_OK);
    { BSTR cs = SysAllocString(L"utf-8"); HR(((HRESULT (WINAPI *)(void *, BSTR))v[19])(o, cs), S_OK); SysFreeString(cs); }
    HR(((HRESULT (WINAPI *)(void *, VARIANT, LONG, LONG, BSTR, BSTR))v[21])(o, none, 0, -1, NULL, NULL), S_OK);
    HR(((HRESULT (WINAPI *)(void *, BSTR, LONG))v[31])(o, t, 0), S_OK);
    h = ((HRESULT (WINAPI *)(void *, BSTR, LONG))v[28])(o, f, options);
    IUnknown_Release(o); SysFreeString(t); SysFreeString(f); return h;
}
static HRESULT link_save(const WCHAR *file, ULONG len)
{
    IShellLinkW *l = NULL; IPersistFile *p = NULL; HRESULT h; WCHAR *a = calloc(len + 1, 2); ULONG k;
    HR(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&l), S_OK);
    if (!l) return E_FAIL;
    for (k = 0; k < len; k++) a[k] = L'a' + k % 26;
    IShellLinkW_SetPath(l, L"C:\\windows\\system32\\cmd.exe"); IShellLinkW_SetArguments(l, a); free(a);
    HR(IShellLinkW_QueryInterface(l, &IID_IPersistFile, (void **)&p), S_OK);
    h = IPersistFile_Save(p, file, FALSE); IPersistFile_Release(p); IShellLinkW_Release(l); return h;
}
/* an InternetShortcut, HlinkCreateShortcutFromString, CreateDeltaW */
static const CLSID clsid_url = { 0xFBF23B40, 0xE3F0, 0x101B, { 0x84, 0x88, 0, 0xAA, 0, 0x3E, 0x56, 0xF8 } };
static const IID iid_url = { 0xCABB0DA0, 0xDA57, 0x11CF, { 0x99, 0x74, 0, 0x20, 0xAF, 0xD7, 0x97, 0x62 } };
static HRESULT url_save(const WCHAR *file, const WCHAR *url)
{
    IUnknown *u = NULL; IPersistFile *p = NULL; HRESULT h;
    HR(CoCreateInstance(&clsid_url, NULL, CLSCTX_INPROC_SERVER, &iid_url, (void **)&u), S_OK); if (!u) return E_FAIL;
    HR(((HRESULT (WINAPI *)(void *, const WCHAR *, DWORD))(*(void ***)u)[3])(u, url, 0), S_OK); HR(IUnknown_QueryInterface(u, &IID_IPersistFile, (void **)&p), S_OK);
    h = IPersistFile_Save(p, file, FALSE); IPersistFile_Release(p); IUnknown_Release(u); return h;
}
static HRESULT hlink_save(const WCHAR *file, const WCHAR *url)
{
    HRESULT (WINAPI *f)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR **, DWORD) = (void *)GetProcAddress(LoadLibraryA("hlink.dll"), "HlinkCreateShortcutFromString");
    WCHAR dir[MAX_PATH] = L"\\\\.", *b = wcsrchr(file, L'\\'), *made = NULL; HRESULT h;
    if (b) lstrcpynW(dir, file, (int)(b - file) + 1);
    h = f(0, url, NULL, dir, b ? b + 1 : file, &made, 0); CoTaskMemFree(made); return h;
}
static HRESULT delta_save(const WCHAR *file, ULONG len)
{
    typedef struct { const void *p; SIZE_T n; BOOL edit; } input;
    BOOL (WINAPI *f)(LONGLONG, LONGLONG, LONGLONG, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, input, const FILETIME *, UINT, const WCHAR *) = (void *)GetProcAddress(LoadLibraryA("msdelta.dll"), "CreateDeltaW");
    WCHAR dir[MAX_PATH], from[MAX_PATH]; input none = { 0 }; DWORD w, x = 1; ULONG k; BYTE *b = malloc(len); HANDLE h; BOOL ok;
    for (k = 0; k < len; k++) { x = x * 1103515245 + 12345; b[k] = (BYTE)(x >> 16); }   /* (which cannot be packed) */
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"df", 0, from); h = CreateFileW(from, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, b, len, &w, NULL); CloseHandle(h); free(b);
    ok = f(1 /* DELTA_FILE_TYPE_RAW */, 0, 0, NULL, from, NULL, NULL, none, NULL, 0, file); DeleteFileW(from); return ok ? S_OK : E_FAIL;
}
/* saver k writes file; size 0: a few bytes, 1: more, 2: more than the full disk takes */
#define SAVERS 5
static HRESULT save(int k, const WCHAR *file, int size)
{
    static const ULONG times[] = { 2, 2000, 5000 }, chars[] = { 10, 900, 9000 }; WCHAR *url; ULONG n; HRESULT h;
    if (k == 0) return ado_save(file, "text", times[size], 2);
    if (k == 1) return link_save(file, chars[size]);
    if (k == 4) return delta_save(file, chars[size]);
    url = malloc((chars[size] + 12) * 2); lstrcpyW(url, L"http://a/"); for (n = 9; n < chars[size] + 10; n++) url[n] = L'a' + n % 26; url[n] = 0;
    h = k == 2 ? url_save(file, url) : hlink_save(file, url); free(url); return h;
}
static BYTE *slurp(const WCHAR *f, DWORD *n)
{
    HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); BYTE *b; DWORD size;
    *n = 0; if (h == INVALID_HANDLE_VALUE) return calloc(1, 1);
    size = GetFileSize(h, NULL); b = calloc(1, size + 1); ReadFile(h, b, size, n, NULL); CloseHandle(h); return b;
}
static DWORD WINAPI pipe_reader(void *p) { DWORD n = 0, all = 0; BYTE b[512]; ConnectNamedPipe(p, NULL); while (ReadFile(p, b, sizeof b, &n, NULL) && n) all += n; return all; }
static void targets(void)
{
    int k; DWORD n, len; BYTE *a, *b; WCHAR two[MAX_PATH];
    temp_file(); lstrcpyW(two, g_file); lstrcatW(two, L".2");
    for (k = 0; k < SAVERS; k++) {
        HANDLE p, t, r; DWORD got = 0;
        HR(save(k, L"NUL", 0), S_OK);
        p = CreateNamedPipeW(L"\\\\.\\pipe\\tt_storage_loss", PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 65536, 65536, 0, NULL);
        t = CreateThread(NULL, 0, pipe_reader, p, 0, NULL); HR(save(k, L"\\\\.\\pipe\\tt_storage_loss", 0), S_OK);
        CHECK(!WaitForSingleObject(t, 5000) && GetExitCodeThread(t, &got) && got > 0, "saver %d into a pipe: %lu bytes arrived", k, got); CloseHandle(t); CloseHandle(p);
        /* over a longer and over a shorter file, which has a second name and is open in a program that shares it for writing too */
        DeleteFileW(g_file); DeleteFileW(two); HR(save(k, g_file, 1), S_OK); a = slurp(g_file, &len); HR(save(k, g_file, 0), S_OK); free(slurp(g_file, &n));
        CHECK(n && n < len, "saver %d: %lu bytes over %lu", k, n, len);
        CHECK(CreateHardLinkW(two, g_file, NULL), "CreateHardLink: %lu", GetLastError()); HR(save(k, two, 1), S_OK); b = slurp(g_file, &n);
        CHECK(n == len && !memcmp(a, b, n), "saver %d: the file's other name has the old content", k); free(a); free(b);
        r = CreateFileW(g_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); n = save(k, g_file, 0); CloseHandle(r);
        CHECK(FAILED((HRESULT)n), "saver %d wrote to a file that is not shared for writing: %08lx", k, n); free(slurp(g_file, &n)); CHECK(n == len, "saver %d: the refused file has %lu bytes, not %lu", k, n, len);
        DeleteFileW(two);
    }
    HR(ado_save(g_file, "text", 2, 1 /* adSaveCreateNotExist */), 0x800A0BBC); free(slurp(g_file, &n)); CHECK(n == len, "adSaveCreateNotExist has touched the file");
    DeleteFileW(g_file); HR(ado_save(g_file, "text", 2, 1), S_OK); DeleteFileW(g_file);
}
static void full(const char *dir)
{
    int k; DWORD n, len, w; BYTE *a, *b, z[65536] = { 0 }; WCHAR fill[MAX_PATH]; HANDLE f;
    for (k = 0; k < SAVERS; k++) {
        wsprintfW(g_file, L"%hs\\saved%d.%s", dir, k, k ? L"lnk" : L"txt"); wsprintfW(fill, L"%hs\\fill", dir);
        HR(save(k, g_file, 0), S_OK); a = slurp(g_file, &len); CHECK(len, "saver %d: nothing saved", k);
        f = CreateFileW(fill, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        for (n = sizeof z; n; n = n > 512 ? 512 : 0) while (WriteFile(f, z, n, &w, NULL) && w == n) {}
        n = save(k, g_file, 2);
        CHECK(FAILED((HRESULT)n), "saver %d on a full disk: %08lx", k, n);
        b = slurp(g_file, &n); CHECK(n == len && !memcmp(a, b, len), "saver %d on a full disk: %lu of the old %lu bytes are left", k, n, len);
        CloseHandle(f); free(a); free(b);
        HR(save(k, g_file, 1), S_OK); free(slurp(g_file, &n)); CHECK(n > len, "saver %d with room again: %lu bytes", k, n);
    }
}

/* ================================================================== flags */
static void flags(void)
{
    IStorage *s = NULL; STGOPTIONS o; temp_file(); memset(&o, 0, sizeof o); o.usVersion = 1; o.ulSectorSize = 4096;
    HR(StgCreateStorageEx(g_file, STGM_CREATE | RW_EX, STGFMT_DOCFILE, FILE_FLAG_NO_BUFFERING, &o, NULL, &IID_IStorage, (void **)&s), S_OK);
    if (s) { put(s, L"s", "text", 4); IStorage_Release(s); s = NULL; }
    HR(StgOpenStorageEx(g_file, RD_EX, STGFMT_DOCFILE, FILE_FLAG_NO_BUFFERING, NULL, NULL, &IID_IStorage, (void **)&s), S_OK);
    if (s) { CHECK(is(s, L"s", "text", 4), "the stream"); IStorage_Release(s); }
    s = NULL; HR(StgCreateStorageEx(g_file, STGM_CREATE | RW_EX, STGFMT_STORAGE, FILE_FLAG_NO_BUFFERING, NULL, NULL, &IID_IStorage, (void **)&s), STG_E_INVALIDPARAMETER);
    DeleteFileW(g_file);
}

/* ================================================================== only for measuring */
static void open100(void)
{
    IStorage *s = NULL; WCHAR n[16]; BYTE b[3000]; int k, r; memset(b, 'x', sizeof b);
    temp_file(); HR(StgCreateDocfile(g_file, STGM_CREATE | RW_EX, 0, &s), S_OK); for (k = 0; k < 100; k++) { wsprintfW(n, L"s%d", k); put(s, n, b, sizeof b); } IStorage_Release(s);
    for (r = 0; r < 20; r++) { HR(StgOpenStorage(g_file, NULL, RD_EX, NULL, 0, &s), S_OK); for (k = 0; k < 100; k++) { wsprintfW(n, L"s%d", k); if (!is(s, n, b, sizeof b)) CHECK(0, "%d", k); } IStorage_Release(s); }
    DeleteFileW(g_file);
}
static void small1M(void)
{
    IStorage *s = NULL; IStream *o = NULL; ULONG w; int k; BYTE b[100] = { 1 };
    temp_file(); HR(StgCreateDocfile(g_file, STGM_CREATE | RW_EX, 0, &s), S_OK); HR(IStorage_CreateStream(s, L"s", RW_EX, 0, 0, &o), S_OK);
    for (k = 0; k < 10486; k++) if (IStream_Write(o, b, sizeof b, &w)) CHECK(0, "%d", k);
    IStream_Release(o); IStorage_Release(s); DeleteFileW(g_file);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } parts[] = { { "flush", flush }, { "endless", endless }, { "raise", raise_ }, { "readers", readers }, { "nested", nested },
        { "memory", memory }, { "flags", flags }, { "targets", targets }, { "open100", open100 }, { "small1M", small1M } };
    unsigned i; int ran = 0;
    CoInitialize(NULL);
    for (i = 0; argc > 1 && i < sizeof parts / sizeof *parts; i++) if (!strcmp(argv[1], parts[i].name)) { parts[i].run(); ran = 1; }
    if (argc > 2 && !strcmp(argv[1], "full")) { full(argv[2]); ran = 1; }
    CHECK(ran, "no such part");
    CoUninitialize();
    printf(fails ? "TEST_STORAGE_LOSS_1440 FAILED: %d\n" : "TEST_STORAGE_LOSS_1440 OK\n", fails);
    return fails != 0;
}

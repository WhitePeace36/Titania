/* Calls after which the user's data was gone (Wave 1440).
 *   storage  a copy whose target lies around its source, on it or behind it in the same stream; a commit on a full disk
 *   atl      the ATL registrar: ForceRemove, NoRemove, Delete and unregistering with an empty name, CLSID, a backslash
 *   cert     deleting a certificate store whose name is empty or has a backslash
 *   siblings the same two mistakes in other DLLs (the refusals are ours: Windows' answers are not recorded)
 * One part: its name as argument; none: all. Windows' answers: sweep195 and sweep196 (10.0.26100, x64 and x86 alike). */
#define COBJMACROS
#include "own_prefix.h"
#include <objbase.h>
#include <objidl.h>
#include <shlwapi.h>
#include <stdlib.h>
#include <setjmp.h>
#include <wchar.h>
#include <wincrypt.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define HR(e, want) do { HRESULT h_ = (e); CHECK(h_ == (HRESULT)(want), "%s = %08lx, want %08lx", #e, (unsigned long)h_, (unsigned long)(want)); } while (0)

/* ================================================================== storage */
#define RW_EX (STGM_READWRITE | STGM_SHARE_EXCLUSIVE)

/* ILockBytes of the program: memory that takes no more than `room` bytes, as a full disk */
typedef struct { ILockBytes iface; LONG refs; BYTE *p; ULONG size, room; } disk;
static disk *dk(ILockBytes *i) { return (disk *)i; }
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
    if (n.QuadPart > d->room) return STG_E_MEDIUMFULL;
    if (n.LowPart > d->size) { d->p = realloc(d->p, n.LowPart); memset(d->p + d->size, 0, n.LowPart - d->size); }
    d->size = n.LowPart; return S_OK;
}
static HRESULT WINAPI dk_write(ILockBytes *i, ULARGE_INTEGER at, const void *b, ULONG n, ULONG *put)
{
    ULARGE_INTEGER end; end.QuadPart = at.QuadPart + n; if (put) *put = 0;
    if (end.QuadPart > dk(i)->size && dk_setsize(i, end)) return STG_E_MEDIUMFULL;
    memcpy(dk(i)->p + at.LowPart, b, n); if (put) *put = n; return S_OK;
}
static HRESULT WINAPI dk_flush(ILockBytes *i) { (void)i; return S_OK; }
static HRESULT WINAPI dk_lock(ILockBytes *i, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t) { (void)i; (void)a; (void)b; (void)t; return STG_E_INVALIDFUNCTION; }
static HRESULT WINAPI dk_stat(ILockBytes *i, STATSTG *s, DWORD f) { (void)f; memset(s, 0, sizeof *s); s->type = STGTY_LOCKBYTES; s->cbSize.QuadPart = dk(i)->size; return S_OK; }
static ILockBytesVtbl dk_vtbl = { dk_qi, dk_addref, dk_release, dk_read, dk_write, dk_flush, dk_setsize, dk_lock, dk_lock, dk_stat };

/* an IStorage of the program (or a proxy) that leads to one of ole32 */
typedef struct { IStorage iface; IStorage *in; } wrapped;
#define INNER(i) (((wrapped *)(i))->in)
static HRESULT WINAPI w_qi(IStorage *i, REFIID r, void **o) { if (!IsEqualIID(r, &IID_IUnknown) && !IsEqualIID(r, &IID_IStorage)) { *o = NULL; return E_NOINTERFACE; } *o = i; return S_OK; }
static ULONG WINAPI w_ref(IStorage *i) { (void)i; return 1; }
static HRESULT WINAPI w_mkstm(IStorage *i, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStream **o) { return IStorage_CreateStream(INNER(i), n, m, a, b, o); }
static HRESULT WINAPI w_opstm(IStorage *i, const OLECHAR *n, void *a, DWORD m, DWORD b, IStream **o) { return IStorage_OpenStream(INNER(i), n, a, m, b, o); }
static HRESULT WINAPI w_mkstg(IStorage *i, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStorage **o) { return IStorage_CreateStorage(INNER(i), n, m, a, b, o); }
static HRESULT WINAPI w_opstg(IStorage *i, const OLECHAR *n, IStorage *p, DWORD m, SNB x, DWORD a, IStorage **o) { return IStorage_OpenStorage(INNER(i), n, p, m, x, a, o); }
static HRESULT WINAPI w_copy(IStorage *i, DWORD n, const IID *x, SNB s, IStorage *d) { return IStorage_CopyTo(INNER(i), n, x, s, d); }
static HRESULT WINAPI w_move(IStorage *i, const OLECHAR *n, IStorage *d, const OLECHAR *t, DWORD f) { return IStorage_MoveElementTo(INNER(i), n, d, t, f); }
static HRESULT WINAPI w_commit(IStorage *i, DWORD f) { return IStorage_Commit(INNER(i), f); }
static HRESULT WINAPI w_revert(IStorage *i) { return IStorage_Revert(INNER(i)); }
static HRESULT WINAPI w_enum(IStorage *i, DWORD a, void *b, DWORD c, IEnumSTATSTG **o) { return IStorage_EnumElements(INNER(i), a, b, c, o); }
static HRESULT WINAPI w_destroy(IStorage *i, const OLECHAR *n) { return IStorage_DestroyElement(INNER(i), n); }
static HRESULT WINAPI w_rename(IStorage *i, const OLECHAR *a, const OLECHAR *b) { return IStorage_RenameElement(INNER(i), a, b); }
static HRESULT WINAPI w_times(IStorage *i, const OLECHAR *n, const FILETIME *a, const FILETIME *b, const FILETIME *c) { return IStorage_SetElementTimes(INNER(i), n, a, b, c); }
static HRESULT WINAPI w_class(IStorage *i, REFCLSID c) { return IStorage_SetClass(INNER(i), c); }
static HRESULT WINAPI w_state(IStorage *i, DWORD a, DWORD b) { return IStorage_SetStateBits(INNER(i), a, b); }
static HRESULT WINAPI w_stat(IStorage *i, STATSTG *s, DWORD f) { return IStorage_Stat(INNER(i), s, f); }
static IStorageVtbl w_vtbl = { w_qi, w_ref, w_ref, w_mkstm, w_opstm, w_mkstg, w_opstg, w_copy, w_move, w_commit, w_revert, w_enum, w_destroy, w_rename, w_times, w_class, w_state, w_stat };

static IStorage *docfile(void)
{
    ILockBytes *lb = NULL; IStorage *s = NULL;
    HR(CreateILockBytesOnHGlobal(NULL, TRUE, &lb), S_OK);
    HR(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | RW_EX, 0, &s), S_OK);
    ILockBytes_Release(lb);
    return s;
}
static IStorage *mk(IStorage *s, const WCHAR *n) { IStorage *o = NULL; HR(IStorage_CreateStorage(s, n, RW_EX, 0, 0, &o), S_OK); return o; }
static IStorage *op(IStorage *s, const WCHAR *n, DWORD m) { IStorage *o = NULL; IStorage_OpenStorage(s, n, NULL, RW_EX | m, NULL, 0, &o); return o; }
static void put(IStorage *s, const WCHAR *n, const char *t)
{
    IStream *o = NULL; ULONG w = 0;
    HR(IStorage_CreateStream(s, n, RW_EX, 0, 0, &o), S_OK);
    if (o) { HR(IStream_Write(o, t, (ULONG)strlen(t), &w), S_OK); IStream_Release(o); }
}
/* the text of a stream; "-" when there is none */
static const char *text(IStorage *s, const WCHAR *n)
{
    static char b[4][32]; static int k; char *t = b[k++ & 3]; IStream *o = NULL; ULONG got = 0;
    if (!s || IStorage_OpenStream(s, n, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &o)) return "-";
    if (IStream_Read(o, t, 31, &got)) got = 0;
    t[got] = 0; IStream_Release(o); return t;
}
static int is(IStorage *s, const WCHAR *n, const char *t)
{
    const char *have = text(s, n); if (!strcmp(have, t)) return 1;
    printf("     stream %ls holds \"%s\", not \"%s\"\n", n, have, t); return 0;
}

/* the target lies around the source: the source stays, or the copy is whole */
static void around(int transacted, int foreign)
{
    DWORD t = transacted ? STGM_TRANSACTED : 0;
    IStorage *root = docfile(), *a, *b, *p; wrapped w = { { &w_vtbl }, NULL }; IStorage *to; HRESULT h;
    WCHAR nameA[] = L"A", *snb[] = { nameA, NULL }; IID stm = IID_IStream;
    printf("around: %s%s\n", transacted ? "transacted" : "direct", foreign ? ", through the program's own IStorage" : "");

    /* A holds a stream A: beside A it would take A's place, and all of A with it. (What Windows answers is not recorded) */
    a = mk(root, L"A"); put(a, L"A", "inner"); put(a, L"B", "beside"); IStorage_Release(a);
    a = op(root, L"A", t); w.in = root; to = foreign ? &w.iface : root;
    h = IStorage_CopyTo(a, 0, NULL, NULL, to);
    CHECK(h == STG_E_ACCESSDENIED, "copy to the parent = %08lx", (unsigned long)h);
    CHECK(is(a, L"A", "inner") && is(a, L"B", "beside"), "the source has lost its streams");
    /* without that stream there is nothing in the way */
    HR(IStorage_CopyTo(a, 0, NULL, snb, to), S_OK);
    CHECK(is(root, L"B", "beside") && is(a, L"A", "inner"), "copy without A");
    HR(IStorage_CopyTo(a, 1, &stm, NULL, to), S_OK);
    CHECK(is(a, L"A", "inner"), "copy without streams");
    IStorage_Release(a);
    CHECK((a = op(root, L"A", 0)) && is(a, L"A", "inner") && is(a, L"B", "beside"), "the source is gone from its parent");
    if (a) IStorage_Release(a);

    /* one level more: the stream would replace the source's parent */
    p = mk(root, L"P"); put(p, L"own", "parent"); a = mk(p, L"Q"); put(a, L"P", "inner"); IStorage_Release(a); a = op(p, L"Q", t);
    h = IStorage_CopyTo(a, 0, NULL, NULL, to);
    CHECK(h == STG_E_ACCESSDENIED, "copy to the grandparent = %08lx", (unsigned long)h);
    CHECK(is(a, L"P", "inner") && is(p, L"own", "parent"), "the source or its parent has lost its streams");
    IStorage_Release(a);

    /* a single element with the name of the storage that holds it, and onto itself */
    h = IStorage_MoveElementTo(p, L"own", to, L"P", STGMOVE_COPY);
    CHECK(h == STG_E_ACCESSDENIED, "MoveElementTo over the source's storage = %08lx", (unsigned long)h);
    CHECK(is(p, L"own", "parent"), "MoveElementTo: the source is gone");
    w.in = p;
    h = IStorage_MoveElementTo(p, L"own", foreign ? &w.iface : p, L"own", STGMOVE_COPY);
    CHECK(h == STG_E_ACCESSDENIED, "MoveElementTo onto itself = %08lx", (unsigned long)h);
    CHECK(is(p, L"own", "parent"), "MoveElementTo onto itself: the element is gone");
    IStorage_Release(p);

    /* A holds a storage A: it is merged into the source while that is being read */
    a = mk(root, L"M"); b = mk(a, L"M"); put(b, L"x", "new"); IStorage_Release(b); put(a, L"x", "old"); IStorage_Release(a); a = op(root, L"M", t); w.in = root;
    h = IStorage_CopyTo(a, 0, NULL, NULL, to);
    if (foreign) CHECK(h == STG_E_ACCESSDENIED && is(a, L"x", "old"), "merge into the source = %08lx", (unsigned long)h);   /* it is open */
    else CHECK(h == S_OK && is(root, L"x", "old"), "merge into the source = %08lx: \"old\" is nowhere any more", (unsigned long)h);
    IStorage_Release(a);
    if (!foreign) { CHECK((a = op(root, L"M", 0)) && is(a, L"x", "new"), "merged"); if (a) IStorage_Release(a); }

    /* documented: a storage that is there already keeps what the source does not have */
    { IStorage *other = docfile(); a = mk(other, L"S"); put(a, L"kept", "kept"); put(a, L"both", "older"); IStorage_Release(a);
      a = mk(root, L"T"); b = mk(a, L"S"); put(b, L"both", "newer"); IStorage_Release(b);
      w.in = other; HR(IStorage_CopyTo(a, 0, NULL, NULL, foreign ? &w.iface : other), S_OK); IStorage_Release(a);
      a = op(other, L"S", 0); CHECK(is(a, L"kept", "kept") && is(a, L"both", "newer"), "CopyTo replaced a storage instead of merging it"); if (a) IStorage_Release(a); IStorage_Release(other); }
    IStorage_Release(root);
}

/* the program's IStorage leaves the copy with an exception: the source is free again and the file closes */
static jmp_buf out; static DWORD out_of;
static LONG CALLBACK leave(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode == 0xE0001440 && GetCurrentThreadId() == out_of) longjmp(out, 1); return EXCEPTION_CONTINUE_SEARCH; }
static HRESULT WINAPI w_raise(IStorage *i, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStream **o) { (void)i; (void)n; (void)m; (void)a; (void)b; (void)o; RaiseException(0xE0001440, 0, 0, NULL); return E_FAIL; }
static void thrown(void)
{
    static IStorageVtbl vtbl; static wrapped w; static volatile int k; static IStorage *root, *a; WCHAR dir[MAX_PATH], file[MAX_PATH]; void *veh;
    vtbl = w_vtbl; vtbl.CreateStream = w_raise; w.iface.lpVtbl = &vtbl;
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"dl", 0, file);
    HR(StgCreateDocfile(file, STGM_CREATE | RW_EX, 0, &root), S_OK); w.in = root;
    a = mk(root, L"A"); put(a, L"s", "x");
    veh = AddVectoredExceptionHandler(1, leave); out_of = GetCurrentThreadId();
    for (k = 0; k < 2; k++) if (!setjmp(out)) {
        if (k) IStorage_MoveElementTo(a, L"s", &w.iface, L"t", STGMOVE_COPY); else IStorage_CopyTo(a, 0, NULL, NULL, &w.iface);
        CHECK(0, "the exception did not arrive");
    }
    RemoveVectoredExceptionHandler(veh);
    HR(IStorage_DestroyElement(root, L"A"), S_OK); IStorage_Release(a); IStorage_Release(root);
    CHECK(DeleteFileW(file), "the file is still open: error %lu", GetLastError());
}

/* IStream::CopyTo in one stream: documented as if all bytes were read first and written then */
#define BIG 200000
static BYTE pat[BIG], got_[4 * BIG];
static void same_stream(IStream *s, IStream *ahead, const char *what)
{
    LARGE_INTEGER z = { { 0 } }; ULARGE_INTEGER n, r, w, pos; ULONG got = 0; int k;
    for (k = 0; k < BIG; k++) pat[k] = (BYTE)(k * 7 + (k >> 8) + (k >> 16));
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL); n.QuadPart = 0; IStream_SetSize(s, n);
    HR(IStream_Write(s, pat, BIG, &got), S_OK); IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    n.QuadPart = 3 * BIG; r.QuadPart = w.QuadPart = 7;
    HR(IStream_CopyTo(s, s, n, &r, &w), S_OK);
    CHECK(r.QuadPart == BIG && w.QuadPart == BIG, "%s onto itself: read %lu, written %lu", what, r.LowPart, w.LowPart);
    IStream_Seek(s, z, STREAM_SEEK_CUR, &pos); CHECK(pos.QuadPart == 2 * BIG, "%s: position %lu", what, pos.LowPart);
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_Read(s, got_, sizeof got_, &got);
    CHECK(got == 2 * BIG && !memcmp(got_, pat, BIG) && !memcmp(got_ + BIG, pat, BIG), "%s onto itself: bytes lost (size %lu)", what, got);
    if (!ahead) return;
    n.QuadPart = BIG; IStream_SetSize(s, n); IStream_Seek(s, z, STREAM_SEEK_SET, NULL); z.LowPart = 1000; IStream_Seek(ahead, z, STREAM_SEEK_SET, NULL); z.LowPart = 0;
    n.QuadPart = 3 * BIG;
    HR(IStream_CopyTo(s, ahead, n, &r, &w), S_OK);
    CHECK(r.QuadPart == BIG && w.QuadPart == BIG, "%s to a clone: read %lu, written %lu", what, r.LowPart, w.LowPart);
    IStream_Seek(s, z, STREAM_SEEK_CUR, &pos); IStream_Seek(ahead, z, STREAM_SEEK_CUR, &r); CHECK(pos.QuadPart == BIG && r.QuadPart == BIG + 1000, "%s: positions %lu and %lu", what, pos.LowPart, r.LowPart);
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_Read(s, got_, sizeof got_, &got);
    CHECK(got == BIG + 1000 && !memcmp(got_, pat, 1000) && !memcmp(got_ + 1000, pat, BIG), "%s to a clone: bytes lost (size %lu)", what, got);
    /* and backwards */
    n.QuadPart = BIG; IStream_SetSize(s, n); IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_Write(s, pat, BIG, &got);
    z.LowPart = 1000; IStream_Seek(s, z, STREAM_SEEK_SET, NULL); z.LowPart = 0; IStream_Seek(ahead, z, STREAM_SEEK_SET, NULL);
    HR(IStream_CopyTo(s, ahead, n, &r, &w), S_OK);
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_Read(s, got_, sizeof got_, &got);
    CHECK(r.QuadPart == BIG - 1000 && got == BIG && !memcmp(got_, pat + 1000, BIG - 1000), "%s to a clone behind it: bytes lost", what);
}
static void streams(void)
{
    IStorage *root = docfile(); IStream *s = NULL, *c = NULL; WCHAR dir[MAX_PATH], file[MAX_PATH];
    HR(IStorage_CreateStream(root, L"s", RW_EX, 0, 0, &s), S_OK); HR(IStream_Clone(s, &c), S_OK);
    same_stream(s, c, "docfile stream"); IStream_Release(c); IStream_Release(s); IStorage_Release(root);
    HR(CreateStreamOnHGlobal(NULL, TRUE, &s), S_OK); HR(IStream_Clone(s, &c), S_OK);
    same_stream(s, c, "HGLOBAL stream"); IStream_Release(c); IStream_Release(s);
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"dl", 0, file);
    HR(SHCreateStreamOnFileW(file, STGM_READWRITE | STGM_CREATE, &s), S_OK);
    same_stream(s, NULL, "file stream"); IStream_Release(s); DeleteFileW(file);
}

/* a transacted storage in a file that is open in direct mode: a commit that finds the disk full changes nothing, and
 * works once there is room (documented: only STGC_OVERWRITE may lose the old version) */
static void full_disk(void)
{
    static disk d = { { &dk_vtbl }, 1, NULL, 0, 0x7FFFFFFF };
    IStorage *root = NULL, *t; IStream *s = NULL; LARGE_INTEGER z = { { 0 } }; ULONG got = 0, had; HRESULT h; int k, i; BYTE *full;
    for (k = 0; k < BIG; k++) pat[k] = (BYTE)(k * 7 + (k >> 8) + (k >> 16));
    HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &root), S_OK);
    t = mk(root, L"T"); put(t, L"small", "kept"); put(t, L"gone", "deleted later");
    HR(IStorage_CreateStream(t, L"big", RW_EX, 0, 0, &s), S_OK); IStream_Write(s, pat, 60000, &got); IStream_Release(s); IStorage_Release(t);
    put(root, L"direct", "written just now");
    t = op(root, L"T", STGM_TRANSACTED);
    HR(IStorage_OpenStream(t, L"big", NULL, RW_EX, 0, &s), S_OK);
    for (k = 0; k < BIG; k++) got_[k] = (BYTE)~pat[k];
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_Write(s, got_, BIG, &got); IStream_Release(s);
    HR(IStorage_DestroyElement(t, L"gone"), S_OK);
    d.room = d.size + 70000;
    h = IStorage_Commit(t, STGC_DEFAULT); CHECK(h == STG_E_MEDIUMFULL, "commit on a full disk = %08lx", (unsigned long)h);
    /* what the disk holds now: another reader, or the next start after a crash */
    had = d.size; full = malloc(had); memcpy(full, d.p, had);
    for (i = 0; i < 2; i++) {
        static disk c = { { &dk_vtbl }, 1, NULL, 0, 0x7FFFFFFF }; IStorage *r2 = NULL, *t2;
        if (i) { d.room = 0x7FFFFFFF; HR(IStorage_Commit(t, STGC_DEFAULT), S_OK); IStorage_Release(t); CHECK(is(root, L"direct", "written just now"), "the root"); IStorage_Release(root); }
        c.p = i ? d.p : full; c.size = i ? d.size : had;
        HR(StgOpenStorageOnILockBytes(&c.iface, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &r2), S_OK);
        if (!r2) continue;
        t2 = NULL; IStorage_OpenStorage(r2, L"T", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &t2); s = NULL; got = 0;
        if (t2) IStorage_OpenStream(t2, L"big", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s);
        memset(got_, 0, sizeof got_); if (s) { IStream_Read(s, got_, sizeof got_, &got); IStream_Release(s); }
        for (k = 0; k < BIG && i; k++) got_[k] = (BYTE)~got_[k];
        CHECK(got == (i ? BIG : 60000) && !memcmp(got_, pat, got), "%s: the stream has %lu bytes, or others", i ? "commit with room again" : "failed commit", got);
        CHECK(is(t2, L"small", "kept") && is(t2, L"gone", i ? "-" : "deleted later") && is(r2, L"direct", "written just now"), "%s: the other streams", i ? "commit with room again" : "failed commit");
        if (t2) IStorage_Release(t2);
        IStorage_Release(r2);
    }
    free(full); free(d.p);
}
static void storage(void)
{
    int k; for (k = 0; k < 4; k++) around(k & 1, k >> 1);
    thrown();
    streams(); full_disk();
}

/* ================================================================== registry: which of these keys are there? */
static void keys_make(const WCHAR *base, const WCHAR *const *names, int n)
{
    WCHAR p[300]; HKEY k; int i;
    for (i = 0; i < n; i++) {
        _snwprintf(p, 300, L"%ls%ls", base, names[i]);
        CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, p, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) && !RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE *)L"mine", 10), "cannot make %ls", p);
        RegCloseKey(k);
    }
}
/* one digit for each: 1 there with its value, 0 not */
static const char *keys_look(const WCHAR *base, const WCHAR *const *names, int n)
{
    static char r[16]; WCHAR p[300], v[8]; HKEY k; int i; DWORD cb;
    for (i = 0; i < n; i++) {
        _snwprintf(p, 300, L"%ls%ls", base, names[i]); r[i] = '0'; cb = sizeof v; v[0] = 0;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, p, 0, KEY_READ, &k)) continue;
        if (!RegQueryValueExW(k, NULL, NULL, NULL, (BYTE *)v, &cb) && !wcscmp(v, L"mine")) r[i] = '1';
        RegCloseKey(k);
    }
    r[n] = 0; return r;
}

/* ================================================================== atl */
#define EXC 0x80020009
typedef HRESULT (WINAPI *run_t)(void *, const WCHAR *);
static void atl(void)
{
    static const GUID cls = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } }, iid = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
    static const WCHAR *const names[] = { L"q1440x", L"q1440x\\c", L"Software\\q1440x\\c", L"CLSID\\{00001440-0000-0000-0000-000000000000}\\c", L"TypeLib\\{00001440-0000-0000-0000-000000000000}\\c" };
    /* P is an empty replacement. "ours": Windows crashes, runs out of stack or deletes what it can until a key refuses; here nothing goes */
    static const struct { const WCHAR *s; HRESULT reg; const char *after_reg; HRESULT unreg; const char *after_unreg; } c[] = {
        { L"ForceRemove 'q1440x' { }", 0, "00111", 0, "11111" },            /* emptied and made again; stays, for the script does not name c */
        { L"NoRemove 'q1440x' { }", 0, "11111", 0, "11111" },
        { L"Delete 'q1440x'", 0, "00111", EXC, "11111" },
        { L"ForceRemove 'q1440x\\' { }", EXC, "11111", EXC, "11111" },
        { L"ForceRemove 'Software\\q1440x' { }", EXC, "11111", EXC, "11111" },
        { L"ForceRemove '\\' { }", EXC, "11111", EXC, "11111" },
        { L"ForceRemove 'CLSID\\' { }", EXC, "11111", EXC, "11111" },
        { L"ForceRemove CLSID { }", 0, "11111", 0, "11111" },
        { L"ForceRemove clsid { }", 0, "11111", 0, "11111" },
        { L"Delete CLSID", 0, "11111", EXC, "11111" },
        { L"NoRemove '%P%' { }", 0, "11111", 0, "11111" },                  /* unregister: ours */
        { L"ForceRemove '%P%' { }", EXC, "11111", EXC, "11111" },           /* ours, to the end */
        { L"ForceRemove '%P%'", EXC, "11111", EXC, "11111" },
        { L"ForceRemove '%P%' = s 'x' { CLSID = s 'x' }", EXC, "11111", EXC, "11111" },
        { L"Delete '%P%'", EXC, "11111", EXC, "11111" },
        { L"Delete '\\'", EXC, "11111", EXC, "11111" },
        { L"'%P%'", 0, "11111", EXC, "11111" },
        { L"NoRemove Software { ForceRemove '%P%' { } }", EXC, "11111", EXC, "11111" },
        { L"ForceRemove Software { }", 0, "11111", 0, "11111" },
        { L"ForceRemove TypeLib { }", 0, "11111", 0, "11111" },
        { L"Delete TypeLib", 0, "11111", EXC, "11111" },
        { L"Software { q1440new { val a = s 'b' } }", 0, "11111", 0, "11111" },   /* a forgotten NoRemove */
        { L"Software { q1440x { c } }", 0, "11111", 0, "11011" },           /* what the script names goes, as before */
    };
    void *r = NULL; int i, u, root; HRESULT h; const char *have;
    HR(CoCreateInstance(&cls, NULL, CLSCTX_INPROC_SERVER, &iid, &r), S_OK);
    if (!r) return;
    void **vt = *(void ***)r;
    HR(((HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *))vt[3])(r, L"P", L""), S_OK);   /* AddReplacement */
    for (root = 0; root < 2; root++) for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (u = 0; u < 2; u++) {
        const WCHAR *base = root ? L"Software\\Classes\\" : L""; WCHAR s[300]; const char *want = u ? c[i].after_unreg : c[i].after_reg; HRESULT hw = u ? c[i].unreg : c[i].reg;
        keys_make(base, names, 5);
        _snwprintf(s, 300, L"%ls { %ls }", root ? L"HKCR" : L"HKCU", c[i].s);
        h = ((run_t)vt[u ? 10 : 9])(r, s);   /* StringUnregister : StringRegister */
        have = keys_look(base, names, 5);
        CHECK(h == hw && !strcmp(have, want), "%s %ls = %08lx, keys %s; want %08lx, %s", u ? "Unregister" : "Register", s, (unsigned long)h, have, (unsigned long)hw, want);
    }
    /* a script in a file can have a NUL in a name; the registry functions end the name there */
    static const char nul[][64] = { "HKCU { ForceRemove '\0' { } }", "HKCU { ForceRemove 'q1440x\0y' { } }", "HKCU { Delete 'q1440x\0y' }", "HKCU { '\0' }" };
    WCHAR rgs[MAX_PATH]; GetTempPathW(MAX_PATH - 16, rgs); wcscat(rgs, L"q1440.rgs");
    for (i = 0; i < 4; i++) for (u = 0; u < 2; u++) {
        FILE *f = _wfopen(rgs, L"wb");
        CHECK(f && fwrite(nul[i], 1, 48, f) == 48, "cannot write %ls", rgs);   /* (NULs at the end are white space) */
        if (f) fclose(f);
        keys_make(L"", names, 5);
        h = ((run_t)vt[u ? 8 : 7])(r, rgs);   /* FileUnregister : FileRegister */
        have = keys_look(L"", names, 5);
        CHECK((h == (HRESULT)EXC || (i == 3 && !u)) && !strcmp(have, "11111"), "%s, NUL script %d: %08lx, keys %s", u ? "FileUnregister" : "FileRegister", i, (unsigned long)h, have);
    }
    DeleteFileW(rgs);
    ((ULONG (WINAPI *)(void *))vt[2])(r);
}

/* ================================================================== cert */
static void cert(void)
{
    static const WCHAR base[] = L"Software\\Microsoft\\SystemCertificates\\";
    static const WCHAR *const names[] = { L"q1440a", L"q1440a\\Certificates\\x", L"q1440a\\sub\\deep", L"q1440b\\Certificates\\x", L"My\\Certificates\\x", L"q1440a\\PhysicalStores\\p" };
    static const struct { const WCHAR *n; DWORD err; const char *after; DWORD err_reg; const char *after_reg; } c[] = {   /* the last two: SYSTEM_REGISTRY_W */
        { L"q1440a", 0, "000110", 0, "101111" },
        { L"q1440a\\", 0x80070057, "111111", 0x80070057, "111111" }, { L"\\q1440a", 0x80070057, "111111", 0x80070057, "111111" },
        { L"q1440a\\sub", 0x80070057, "111111", 0x80070057, "111111" }, { L"q1440a\\\\sub", 0x80070057, "111111", 0x80070057, "111111" },
        { L"My\\", 0x80070057, "111111", 0x80070057, "111111" }, { NULL, 0x80070057, "111111", 0x80070057, "111111" },
        { L"", 0x80070057, "111111", 0x80070057, "111111" }, { L"\\", 0x80070057, "111111", 0x80070057, "111111" },
        { L"\\\\", 0x80070057, "111111", 0x80070057, "111111" }, { L"q1440missing", 2, "111111", 0, "111111" },
        { L".", 2, "111111", 0, "111111" }, { L"/", 2, "111111", 0, "111111" },
    };
    static const struct { const WCHAR *sys, *phys; BOOL ok; const char *after; } ph[] = {   /* (the refusals are not recorded: ours) */
        { L"q1440a", L"\\", FALSE, "111111" }, { L"q1440a", L"p\\", FALSE, "111111" }, { L"\\", L"p", FALSE, "111111" }, { L"q1440a\\", L"p", FALSE, "111111" },
        { L"q1440a", L"..", FALSE, "111111" }, { L"q1440a", L"p", TRUE, "111110" },
    };
    int i, f; const char *have; HKEY k;
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (f = 0; f < 3; f++) {
        static const char *const fn[] = { "CertUnregisterSystemStore", "CertOpenStore(SYSTEM_W, DELETE)", "CertOpenStore(SYSTEM_REGISTRY_W, DELETE)" };
        DWORD e, want = f == 2 ? c[i].err_reg : c[i].err; const char *after = f == 2 ? c[i].after_reg : c[i].after; BOOL ok = FALSE; HCERTSTORE s = NULL; WCHAR p[200];
        keys_make(base, names, 6); SetLastError(0xBEEF);
        if (!f) ok = CertUnregisterSystemStore(c[i].n, CERT_SYSTEM_STORE_CURRENT_USER);
        else s = CertOpenStore(f == 1 ? CERT_STORE_PROV_SYSTEM_W : CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_DELETE_FLAG, c[i].n);
        e = GetLastError(); have = keys_look(base, names, 6);
        CHECK(!s && ok == (!f && !want) && (ok || e == want) && !strcmp(have, after), "%s \"%ls\": %d, error %08lx, keys %s; want %08lx, %s", fn[f], c[i].n ? c[i].n : L"(null)", ok, e, have, want, after);
        if (f == 2 && !want && c[i].n[0] != L'q') continue;
        if (f == 2 && !want) { _snwprintf(p, 200, L"%ls%ls", base, c[i].n); CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, p, 0, KEY_READ, &k), "%ls is not there", p); RegCloseKey(k); }
    }
    /* another user's store is named "user\\store" (documented); the user alone would be all of theirs (ours) */
    static const struct { const WCHAR *n; DWORD err; } us[] = { { L"q1440u", 0x80070057 }, { L"q1440u\\", 0x80070057 }, { L"\\My", 0x80070057 }, { L"q1440u\\My", 2 } };
    for (i = 0; i < 4; i++) {
        SetLastError(0xBEEF);
        CHECK(!CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_USERS | CERT_STORE_DELETE_FLAG, us[i].n) && GetLastError() == us[i].err, "USERS \"%ls\": error %08lx, want %08lx", us[i].n, GetLastError(), us[i].err);
    }
    for (i = 0; i < (int)(sizeof ph / sizeof *ph); i++) {
        BOOL ok; keys_make(base, names, 6);
        ok = CertUnregisterPhysicalStore(ph[i].sys, CERT_SYSTEM_STORE_CURRENT_USER, ph[i].phys); have = keys_look(base, names, 6);
        CHECK(ok == ph[i].ok && !strcmp(have, ph[i].after), "CertUnregisterPhysicalStore \"%ls\" \"%ls\" = %d, keys %s; want %d, %s", ph[i].sys, ph[i].phys, ok, have, ph[i].ok, ph[i].after);
    }
}

/* ================================================================== siblings of the three */
static BOOL there(HKEY root, const WCHAR *path) { HKEY k; if (RegOpenKeyExW(root, path, 0, KEY_READ, &k)) return FALSE; RegCloseKey(k); return TRUE; }
static BOOL make(HKEY root, const WCHAR *path) { HKEY k; if (RegCreateKeyExW(root, path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return FALSE; RegCloseKey(k); return TRUE; }
#define FN(ret, name, dll, args) ret (WINAPI *name) args = (ret (WINAPI *) args)GetProcAddress(LoadLibraryA(dll), #name); CHECK(name != NULL, dll " " #name)
static void siblings(void)
{
    static const GUID ras_iid = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
    static const WCHAR comp[] = L"Software\\Microsoft\\Active Setup\\Installed Components", comp1[] = L"Software\\Microsoft\\Active Setup\\Installed Components\\{q1440}";
    WCHAR dir[MAX_PATH], file[MAX_PATH]; char a[MAX_PATH]; IStream *s = NULL; IUnknown *u = NULL; HKEY k; HRESULT h;
    /* streams that copied onto themselves piece by piece */
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"dl", 0, file); WideCharToMultiByte(CP_ACP, 0, file, -1, a, MAX_PATH, NULL, NULL);
    FN(HRESULT, CreateRandomAccessStreamOnFile, "shcore.dll", (LPCWSTR, DWORD, REFIID, void **)); FN(HRESULT, CreateStreamOverRandomAccessStream, "shcore.dll", (IUnknown *, REFIID, void **));
    HR(CreateRandomAccessStreamOnFile(file, 1 /* ReadWrite */, &ras_iid, (void **)&u), S_OK);
    if (u) { HR(CreateStreamOverRandomAccessStream(u, &IID_IStream, (void **)&s), S_OK); IUnknown_Release(u); }
    if (s) { same_stream(s, NULL, "stream over a random access stream"); IStream_Release(s); s = NULL; }
    FN(HRESULT, OpenStreamOnFile, "mapi32.dll", (void *, void *, ULONG, const char *, const char *, IStream **));
    HR(OpenStreamOnFile(NULL, NULL, STGM_READWRITE | 0x1000, a, NULL, &s), S_OK);
    if (s) { same_stream(s, NULL, "MAPI file stream"); IStream_Release(s); s = NULL; }
    DeleteFileW(file);
    FN(HRESULT, MimeOleCreateVirtualStream, "inetcomm.dll", (IStream **));
    HR(MimeOleCreateVirtualStream(&s), S_OK);
    if (s) { same_stream(s, NULL, "MIME virtual stream"); IStream_Release(s); s = NULL; }
    FN(HRESULT, MFCreateTempFile, "mfplat.dll", (int, int, int, IUnknown **)); FN(HRESULT, MFCreateStreamOnMFByteStream, "mfplat.dll", (IUnknown *, IStream **));
    FN(HRESULT, MFStartup, "mfplat.dll", (ULONG, DWORD)); FN(HRESULT, MFShutdown, "mfplat.dll", (void));
    HR(MFStartup(0x20070, 0), S_OK); u = NULL; HR(MFCreateTempFile(3 /* read and write */, 4 /* delete if there */, 0, &u), S_OK);
    if (u) { HR(MFCreateStreamOnMFByteStream(u, &s), S_OK); IUnknown_Release(u); }
    if (s) { same_stream(s, NULL, "stream on a media byte stream"); IStream_Release(s); }
    MFShutdown();

    /* names that stand for the key above */
    FN(LONG, UserUnInstStubWrapperW, "advpack.dll", (HWND, HINSTANCE, const WCHAR *, INT));
    CHECK(make(HKEY_LOCAL_MACHINE, comp) && make(HKEY_CURRENT_USER, comp1), "no component");
    h = UserUnInstStubWrapperW(NULL, NULL, L"\\", 0); CHECK(FAILED(h) && there(HKEY_CURRENT_USER, comp1), "UserUnInstStubWrapper(\"\\\") = %08lx, or the user's components are gone", (unsigned long)h);
    FN(LONG, recursiveDeleteKey, "npptools.dll", (HKEY, const char *));
    CHECK(make(HKEY_CURRENT_USER, L"Software\\q1440n\\c") && !RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\q1440n", 0, KEY_ALL_ACCESS, &k), "no key");
    CHECK(make(HKEY_CURRENT_USER, L"Software\\Classes\\q1440n"), "no class");
    CHECK(recursiveDeleteKey(HKEY_CLASSES_ROOT, "\\") && recursiveDeleteKey(k, "\\") && recursiveDeleteKey(k, "") && there(HKEY_CLASSES_ROOT, L"q1440n") && there(k, L"c"), "recursiveDeleteKey(\"\\\") emptied the parent");
    CHECK(!recursiveDeleteKey(k, "c") && !there(k, L"c"), "recursiveDeleteKey"); RegCloseKey(k);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } parts[] = { { "storage", storage }, { "atl", atl }, { "cert", cert }, { "siblings", siblings } };
    unsigned i;
    need_own_prefix();
    CoInitialize(NULL);
    for (i = 0; i < sizeof parts / sizeof *parts; i++) if (argc < 2 || !strcmp(argv[1], parts[i].name)) { printf("== %s\n", parts[i].name); fflush(stdout); parts[i].run(); }
    CoUninitialize();
    printf(fails ? "TEST_DATA_LOSS_1440 FAILED: %d\n" : "TEST_DATA_LOSS_1440 OK\n", fails);
    return fails != 0;
}

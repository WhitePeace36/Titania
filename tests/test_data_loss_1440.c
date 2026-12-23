/* Calls after which the user's data was gone (Wave 1440).
 *   storage  a copy whose target lies around its source, on it or behind it in the same stream; a commit on a full disk
 *   atl      the ATL registrar: ForceRemove, NoRemove, Delete and unregistering with an empty name, CLSID, a backslash
 *   cert     deleting a certificate store whose name is empty or has a backslash
 *   siblings the same two mistakes in other DLLs (the refusals are ours: Windows' answers are not recorded)
 *   copies   IStream::CopyTo of other DLLs to a clone, to a second stream over the same data, to a full or short
 *            target, and when a callback of the program drops the last reference in the middle
 * One part: its name (or the start of it) as argument; none: all. Windows' answers: sweep195 and sweep196 (10.0.26100, x64 and x86 alike). */
#define COBJMACROS
#include "own_prefix.h"
#include <objbase.h>
#include <objidl.h>
#include <mfobjects.h>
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
    IStorage *root = docfile(), *a, *b, *p; wrapped w = { { &w_vtbl }, NULL }; IStorage *to; HRESULT h; int k;
    WCHAR nameA[] = L"A", *snb[] = { nameA, NULL }; IID stm = IID_IStream;
    printf("around: %s%s\n", transacted ? "transacted" : "direct", foreign ? ", through the program's own IStorage" : "");

    /* A holds a stream A: beside A it would take A's place, and all of A with it. Recorded (sweep218, group storage), as all answers here */
    a = mk(root, L"A"); put(a, L"A", "inner"); put(a, L"B", "beside"); IStorage_Release(a);
    a = op(root, L"A", t); w.in = root; to = foreign ? &w.iface : root;
    h = IStorage_CopyTo(a, 0, NULL, NULL, to);
    CHECK(h == STG_E_FILEALREADYEXISTS, "copy to the parent = %08lx", (unsigned long)h);
    CHECK(is(a, L"A", "inner") && is(a, L"B", "beside") && is(root, L"B", "-"), "the source has lost its streams, or something was copied");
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
    CHECK(h == STG_E_FILEALREADYEXISTS, "copy to the grandparent = %08lx", (unsigned long)h);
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
    /* the same as a move, and with a storage: refused before "it is there already" */
    a = mk(p, L"sub"); put(a, L"in", "inner"); IStorage_Release(a);
    for (k = 0; k < 8; k++) {
        const WCHAR *n = k & 1 ? L"sub" : L"own"; w.in = k & 2 ? p : root;
        h = IStorage_MoveElementTo(p, n, foreign ? &w.iface : w.in, k & 2 ? n : L"P", k & 4 ? STGMOVE_MOVE : STGMOVE_COPY);
        CHECK(h == STG_E_ACCESSDENIED, "MoveElementTo(%ls) %s, %s = %08lx", n, k & 2 ? "onto itself" : "over the source's storage", k & 4 ? "MOVE" : "COPY", (unsigned long)h);
        a = op(p, L"sub", 0); CHECK(is(p, L"own", "parent") && a && is(a, L"in", "inner"), "MoveElementTo(%ls), %d: the source is gone", n, k); if (a) IStorage_Release(a);
    }
    IStorage_Release(p);

    /* a storage onto itself and into its own child */
    a = mk(root, L"I"); put(a, L"s", "text"); b = mk(a, L"child"); IStorage_Release(b); IStorage_Release(a); a = op(root, L"I", t); b = op(a, L"child", 0);
    for (k = 0; k < 2; k++) {
        w.in = k ? b : a; h = IStorage_CopyTo(a, 0, NULL, NULL, foreign ? &w.iface : w.in);
        CHECK(h == STG_E_ACCESSDENIED && is(a, L"s", "text") && is(b, L"s", "-"), "copy %s = %08lx, or the source has changed", k ? "into its own child" : "onto itself", (unsigned long)h);
    }
    IStorage_Release(b); IStorage_Release(a);

    /* M holds a storage M: it would be merged into the source, and nothing is copied */
    a = mk(root, L"M"); b = mk(a, L"M"); put(b, L"x", "new"); IStorage_Release(b); put(a, L"x", "old"); IStorage_Release(a); a = op(root, L"M", t); w.in = root;
    h = IStorage_CopyTo(a, 0, NULL, NULL, to);
    CHECK(h == STG_E_ACCESSDENIED && is(a, L"x", "old") && is(root, L"x", "-"), "merge into the source = %08lx, or something was copied", (unsigned long)h);
    IStorage_Release(a);
    a = op(root, L"M", 0); b = a ? op(a, L"M", 0) : NULL; CHECK(b && is(a, L"x", "old") && is(b, L"x", "new"), "M has changed"); if (b) IStorage_Release(b); if (a) IStorage_Release(a);

    /* documented: a storage that is there already keeps what the source does not have */
    { IStorage *other = docfile(); a = mk(other, L"S"); put(a, L"kept", "kept"); put(a, L"both", "older"); IStorage_Release(a);
      a = mk(root, L"T"); b = mk(a, L"S"); put(b, L"both", "newer"); IStorage_Release(b);
      w.in = other; HR(IStorage_CopyTo(a, 0, NULL, NULL, foreign ? &w.iface : other), S_OK); IStorage_Release(a);
      a = op(other, L"S", 0); CHECK(is(a, L"kept", "kept") && is(a, L"both", "newer"), "CopyTo replaced a storage instead of merging it"); if (a) IStorage_Release(a); IStorage_Release(other); }
    IStorage_Release(root);
}

/* a wrapper that answers Stat itself hides where it leads: into the source of the copy, which then replaced its own streams (golden:
 * the stream is gone). Recorded for storages that can be seen (sweep218, group storage): 80030005, no element changed (the class of a child: sweep256) */
static HRESULT WINAPI w_ownstat(IStorage *i, STATSTG *s, DWORD f) { (void)i; (void)f; memset(s, 0, sizeof *s); s->type = STGTY_STORAGE; return S_OK; }
static void hidden(int transacted)
{
    static const CLSID mark = { 0x1440, 0, 0, { 1 } }; static IStorageVtbl vtbl; wrapped w = { { &vtbl }, NULL }; IStorage *root = docfile(), *a, *b, *x; STATSTG st, sb; HRESULT h; int k;
    static const char *const how[] = { "CopyTo onto itself", "CopyTo into its own child", "MoveElementTo(stream) onto itself", "MoveElementTo(storage) onto itself", "MoveElementTo(storage) into itself" };
    vtbl = w_vtbl; vtbl.Stat = w_ownstat;
    a = mk(root, L"A"); put(a, L"s", "text"); b = mk(a, L"child"); put(b, L"in", "inner"); IStorage_Release(b); HR(IStorage_SetClass(a, &mark), S_OK); IStorage_Release(a);
    a = op(root, L"A", transacted ? STGM_TRANSACTED : 0);
    for (k = 0; k < 5; k++) {
        b = op(a, L"child", 0); w.in = k == 1 || k == 4 ? b : a; if (k == 3) { IStorage_Release(b); b = NULL; }
        h = k < 2 ? IStorage_CopyTo(a, 0, NULL, NULL, &w.iface) : IStorage_MoveElementTo(a, k == 2 ? L"s" : L"child", &w.iface, k == 2 ? L"s" : k == 3 ? L"child" : L"new", STGMOVE_COPY);
        if (!b) b = op(a, L"child", 0);
        memset(&st, 0, sizeof st); memset(&sb, 0, sizeof sb); IStorage_Stat(a, &st, STATFLAG_NONAME); if (b) IStorage_Stat(b, &sb, STATFLAG_NONAME);
        CHECK(h == STG_E_ACCESSDENIED, "%s, hidden, %d = %08lx", how[k], transacted, (unsigned long)h);
        x = b ? op(b, L"child", 0) : NULL; if (!x && b) x = op(b, L"new", 0);
        CHECK(is(a, L"s", "text") && is(b, L"in", "inner") && is(b, L"s", "-") && !x && IsEqualGUID(&st.clsid, &mark) && IsEqualGUID(&sb.clsid, k ? &mark : &GUID_NULL), "%s, hidden, %d: the source has changed", how[k], transacted);
        if (x) IStorage_Release(x);
        if (b) IStorage_Release(b);
    }
    /* recorded (sweep256, inside.*, 36 rows): refused whatever is left out, at the first element; the class id goes before it */
    for (k = 0; k < 18; k++) {
        static const char *const to[] = { "the child", "a wrapper of the child", "a wrapper of the child with its own Stat", "itself", "a wrapper of itself", "a wrapper of itself with its own Stat" }, *const less[] = { "nothing", "storages", "streams" };
        IID iid = k / 6 == 2 ? IID_IStream : IID_IStorage; int child = k % 6 < 3; b = op(a, L"child", 0); HR(IStorage_SetClass(b, &GUID_NULL), S_OK); w.in = child ? b : a; vtbl.Stat = k % 3 == 2 ? w_ownstat : w_stat;
        h = IStorage_CopyTo(a, k >= 6, k >= 6 ? &iid : NULL, NULL, k % 3 ? &w.iface : w.in); memset(&st, 0, sizeof st); memset(&sb, 0, sizeof sb); IStorage_Stat(a, &st, STATFLAG_NONAME); IStorage_Stat(b, &sb, STATFLAG_NONAME);
        x = op(b, L"child", 0); CHECK(h == STG_E_ACCESSDENIED && is(a, L"s", "text") && is(b, L"in", "inner") && is(b, L"s", "-") && !x, "CopyTo into %s without %s, %d = %08lx, or an element was copied", to[k % 6], less[k / 6], transacted, (unsigned long)h);
        CHECK(IsEqualGUID(&st.clsid, &mark) && IsEqualGUID(&sb.clsid, child ? &mark : &GUID_NULL), "CopyTo into %s without %s, %d: class of the source %lx, of the child %lx", to[k % 6], less[k / 6], transacted, st.clsid.Data1, sb.clsid.Data1);
        if (x) IStorage_Release(x);
        IStorage_Release(b);
    }
    IStorage_Release(a); IStorage_Release(root);
}
/* a thread that is ended by TerminateThread. In a Commit(STGC_OVERWRITE) into a file: the file holds a whole version. (The main thread
 * sees the first sectors change in the file and ends it then; thousands are still to come. A commit that was over by then, on a busy
 * machine, is followed by another one.) In a copy, in the program's own
 * CreateStream: nothing of the program runs any more, the last reference would call its ILockBytes */
#define LONG_COMMIT (4 << 20)
static IStorage *g_root, *g_to; static HANDLE g_in;
static DWORD WINAPI commits(void *p) { (void)p; return IStorage_Commit(g_root, STGC_OVERWRITE); }
static DWORD WINAPI copies_out(void *p) { (void)p; return IStorage_CopyTo(g_root, 0, NULL, NULL, g_to); }
static HRESULT WINAPI w_waits(IStorage *i, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStream **o) { (void)i; (void)n; (void)m; (void)a; (void)b; *o = NULL; SetEvent(g_in); Sleep(INFINITE); return E_FAIL; }
/* what is refused in the source of a copy: 1 CreateStream, 2 SetClass, 4 DestroyElement */
static DWORD WINAPI writes(void *p)
{
    IStream *o = NULL; DWORD no = 0; (void)p;
    if (IStorage_CreateStream(g_root, L"t", STGM_CREATE | RW_EX, 0, 0, &o)) no |= 1; else IStream_Release(o);
    if (IStorage_SetClass(g_root, &IID_IStorage)) no |= 2;
    if (IStorage_DestroyElement(g_root, L"t")) no |= 4;
    return no;
}
static void ended(void)
{
    static disk d = { { &dk_vtbl }, 1, NULL, 0, 0x7FFFFFFF }, c = { { &dk_vtbl }, 1, NULL, 0, 0x7FFFFFFF }; static IStorageVtbl vtbl; static wrapped w;
    WCHAR dir[MAX_PATH], file[MAX_PATH]; IStream *s = NULL; IStorage *r = NULL; BYTE *b = malloc(LONG_COMMIT), at[2048], v; HANDLE f, t; ULONG got = 0, same = 0, i; DWORD code = 0, t0; int k, seen;
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"dl", 0, file); memset(b, 'o', LONG_COMMIT);
    HR(StgCreateDocfile(file, STGM_CREATE | RW_EX, 0, &g_root), S_OK); put(g_root, L"beside", "there"); HR(IStorage_CreateStream(g_root, L"s", RW_EX, 0, 0, &s), S_OK); HR(IStream_Write(s, b, LONG_COMMIT, &got), S_OK); IStream_Release(s); IStorage_Release(g_root);
    HR(StgOpenStorage(file, NULL, STGM_READWRITE | STGM_TRANSACTED | STGM_SHARE_DENY_NONE, NULL, 0, &g_root), S_OK);
    f = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL); CHECK(f != INVALID_HANDLE_VALUE, "cannot open the file: %lu", GetLastError());
    for (k = 0; k < 8 && code != 9; k++) {
        v = k & 1 ? 'o' : 'n'; HR(IStorage_OpenStream(g_root, L"s", NULL, RW_EX, 0, &s), S_OK); memset(b, v, LONG_COMMIT); HR(IStream_Write(s, b, LONG_COMMIT, &got), S_OK); IStream_Release(s);
        t = CreateThread(NULL, 0, commits, NULL, 0, NULL); t0 = GetTickCount();
        do {   /* (one of the four sectors can be a sector of the FAT) */
            SetFilePointer(f, 65536, NULL, FILE_BEGIN); got = 0; ReadFile(f, at, 2048, &got, NULL);
            for (seen = 0, i = 0; i < got; i += 512) seen |= at[i] == v && at[i + 511] == v;
        } while (!seen && GetTickCount() - t0 < 5000);
        TerminateThread(t, 9); WaitForSingleObject(t, 5000); GetExitCodeThread(t, &code); CloseHandle(t);
    }
    CHECK(code == 9, "no Commit was ended in the middle (exit code %08lx)", code);
    /* (TerminateThread waits 250 ms for the end of the call, which can last longer: Stat needs the lock it holds) */
    { STATSTG st; HR(IStorage_Stat(g_root, &st, STATFLAG_NONAME), S_OK); }
    c.size = GetFileSize(f, NULL); c.p = malloc(c.size); SetFilePointer(f, 0, NULL, FILE_BEGIN); ReadFile(f, c.p, c.size, &got, NULL); CloseHandle(f);
    HR(StgOpenStorageOnILockBytes(&c.iface, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &r), S_OK); s = NULL; got = 0;
    if (r && !IStorage_OpenStream(r, L"s", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s)) { IStream_Read(s, b, LONG_COMMIT, &got); IStream_Release(s); }
    for (i = 0; i < got; i++) same += b[i] == b[0];
    CHECK(got == LONG_COMMIT && same == got && (*b == 'o' || *b == 'n') && is(r, L"beside", "there"), "thread ended in Commit(STGC_OVERWRITE): %lu of %lu bytes are of one version, the file holds neither", same, got);
    if (r) IStorage_Release(r);
    IStorage_Release(g_root); free(c.p); c.p = NULL; DeleteFileW(file); free(b);

    vtbl = w_vtbl; vtbl.CreateStream = w_waits; w.iface.lpVtbl = &vtbl; g_to = &w.iface; g_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &g_root), S_OK); put(g_root, L"s", "text"); w.in = docfile();
    t = CreateThread(NULL, 0, copies_out, NULL, 0, NULL); WaitForSingleObject(g_in, 5000); IStorage_Release(g_root); i = d.refs;   /* (the copy holds the last reference now) */
    TerminateThread(t, 9); WaitForSingleObject(t, 5000); CloseHandle(t); CloseHandle(g_in); IStorage_Release(w.in);
    CHECK(d.refs == (LONG)i && i > 1, "thread ended in a copy: it has called the program's ILockBytes (%ld references, before %lu)", d.refs, i);

    /* a copy keeps no other thread from the source, and nobody once its own thread was ended (a new thread can get that one's memory) */
    r = docfile(); g_root = mk(r, L"A"); put(g_root, L"s", "text"); put(g_root, L"t", "other"); w.in = docfile(); g_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    t = CreateThread(NULL, 0, copies_out, NULL, 0, NULL); CHECK(!WaitForSingleObject(g_in, 5000), "the copy does not wait");
    code = writes(NULL); CHECK(!code, "refused to another thread during a copy: %lu", code);
    put(g_root, L"t", "other"); TerminateThread(t, 9); WaitForSingleObject(t, 5000); CloseHandle(t); CloseHandle(g_in);
    for (k = 0; k < 3; k++) {
        code = 8; if (k == 2) code = writes(NULL); else { t = CreateThread(NULL, 0, writes, NULL, 0, NULL); WaitForSingleObject(t, 5000); GetExitCodeThread(t, &code); CloseHandle(t); }
        CHECK(!code, "refused after the copying thread was ended, %d: %lu", k, code);
    }
    CHECK(is(g_root, L"s", "text"), "the source has changed"); HR(IStorage_DestroyElement(r, L"A"), S_OK);
    IStorage_Release(g_root); IStorage_Release(r); IStorage_Release(w.in);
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

/* IStream::CopyTo of a stream onto itself. Recorded (sweep218, group stream, *.itself.*): a docfile stream copies pieces of 8192 bytes
 * and reads what it has written, no more than there was; a file stream does so with 65536, to the end; the memory streams and
 * those over a random access stream move their position and change nothing; a media stream copies 4096 bytes in turn. AT_ONCE: not recorded, all bytes are read first */
#define BIG 200000
enum { AT_ONCE, NOTHING, DOCFILE, BY_64K, BY_4K };
static BYTE pat[BIG], got_[4 * BIG], want_[4 * BIG];
static void onto_itself(IStream *s, IStream *same, ULONG at, ULONG n, int how, const char *what)
{
    LARGE_INTEGER z = { { 0 } }; ULARGE_INTEGER c, r, w, pos; ULONG got = 0, size = BIG, end = at, done = 0, k; HRESULT h, want = S_OK;
    for (k = 0; k < BIG; k++) pat[k] = (BYTE)(k * 7 + (k >> 8) + (k >> 16));
    c.QuadPart = 0; IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_SetSize(s, c); HR(IStream_Write(s, pat, BIG, &got), S_OK);
    memset(want_, 0, sizeof want_); memcpy(want_, pat, BIG);
    if (how < BY_64K && n > BIG - at) n = BIG - at;
    while (done < n) {
        k = how == DOCFILE ? 8192 : how == BY_64K ? 65536 : how == BY_4K ? 4096 : n; if (k > n - done) k = n - done;
        if (end + k > size) { if (how == DOCFILE) { want = STG_E_READFAULT; end = size; break; } if (end >= size) break; k = size - end; }
        if (how != NOTHING) { memcpy(want_ + end + k, want_ + end, k); if (end + 2 * k > size) size = end + 2 * k; }
        end += 2 * k; done += k;
    }
    z.LowPart = at; IStream_Seek(s, z, STREAM_SEEK_SET, NULL); c.QuadPart = at + n > BIG || n == BIG - at ? 3 * BIG : n; r.QuadPart = w.QuadPart = 7;
    h = IStream_CopyTo(s, same, c, &r, &w); z.LowPart = 0; IStream_Seek(s, z, STREAM_SEEK_CUR, &pos);
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_Read(s, got_, sizeof got_, &got);
    CHECK(h == want && r.QuadPart == done && w.QuadPart == done && pos.QuadPart == end, "%s onto itself from %lu = %08lx, read %lu, written %lu, position %lu; want %08lx, %lu, %lu", what, at, (unsigned long)h, r.LowPart, w.LowPart, pos.LowPart, (unsigned long)want, done, end);
    CHECK(got == size && !memcmp(got_, want_, size), "%s onto itself from %lu: bytes lost, or others (size %lu, want %lu)", what, at, got, size);
}
static void same_stream(IStream *s, IStream *ahead, const char *what, int how)
{
    LARGE_INTEGER z = { { 0 } }; ULARGE_INTEGER n, r, w, pos; ULONG got = 0;
    onto_itself(s, s, 0, BIG, how, what); onto_itself(s, s, 1000, 30000, how, what); onto_itself(s, s, 1000, BIG, how, what); onto_itself(s, s, BIG - 10, 100, how, what);
    if (!ahead) return;
    n.QuadPart = BIG; IStream_SetSize(s, n); IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_Write(s, pat, BIG, &got);
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL); z.LowPart = 1000; IStream_Seek(ahead, z, STREAM_SEEK_SET, NULL); z.LowPart = 0;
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
    same_stream(s, c, "docfile stream", DOCFILE); IStream_Release(c); IStream_Release(s); IStorage_Release(root);
    HR(CreateStreamOnHGlobal(NULL, TRUE, &s), S_OK); HR(IStream_Clone(s, &c), S_OK);
    same_stream(s, c, "HGLOBAL stream", NOTHING); IStream_Release(c); IStream_Release(s);
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"dl", 0, file);
    HR(SHCreateStreamOnFileW(file, STGM_READWRITE | STGM_CREATE, &s), S_OK);
    same_stream(s, NULL, "file stream", BY_64K); IStream_Release(s); DeleteFileW(file);
    s = SHCreateMemStream(NULL, 0); HR(IStream_Clone(s, &c), S_OK); same_stream(s, c, "SHCreateMemStream", NOTHING); IStream_Release(c); IStream_Release(s);
    { HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 2 * BIG); LARGE_INTEGER z = { { 0 } }; ULARGE_INTEGER n, r, w; ULONG got = 0;   /* two streams on one HGLOBAL */
      HR(CreateStreamOnHGlobal(h, FALSE, &s), S_OK); HR(CreateStreamOnHGlobal(h, FALSE, &c), S_OK);
      HR(IStream_Write(s, pat, BIG, &got), S_OK); IStream_Seek(s, z, STREAM_SEEK_SET, NULL); z.LowPart = 1000; IStream_Seek(c, z, STREAM_SEEK_SET, NULL); z.LowPart = 0;
      n.QuadPart = BIG; HR(IStream_CopyTo(s, c, n, &r, &w), S_OK); IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_Read(s, got_, 1000 + BIG, &got);
      CHECK(r.QuadPart == BIG && w.QuadPart == BIG && !memcmp(got_, pat, 1000) && !memcmp(got_ + 1000, pat, BIG), "a second stream on the same HGLOBAL: bytes lost");
      IStream_Release(c); IStream_Release(s); GlobalFree(h); }
}

/* a stream of the program: what it is given goes to `in` or, without one, to got_ */
typedef struct { IStream iface; LONG refs; IStream *in; int half, fail, raise, writes; ULONG at; IStream *drop; } sink;
static sink *sk(IStream *i) { return (sink *)i; }
static HRESULT WINAPI sk_qi(IStream *i, REFIID r, void **o) { (void)r; sk(i)->refs++; *o = i; return S_OK; }
static ULONG WINAPI sk_addref(IStream *i) { return ++sk(i)->refs; }
static ULONG WINAPI sk_release(IStream *i) { LONG n = --sk(i)->refs; if (!n && sk(i)->in) IStream_Release(sk(i)->in); return n; }
static HRESULT WINAPI sk_read(IStream *i, void *b, ULONG n, ULONG *got) { (void)i; (void)b; (void)n; if (got) *got = 0; return S_FALSE; }
static HRESULT WINAPI sk_write(IStream *i, const void *b, ULONG n, ULONG *done)
{
    sink *s = sk(i); IStream *d = s->drop; ULONG w = 0; HRESULT h = S_OK;
    s->drop = NULL; if (d) IStream_Release(d);
    if (done) *done = 0;
    if (++s->writes > 1 && s->fail) return STG_E_MEDIUMFULL;
    if (s->raise) RaiseException(0xE0001440, 0, 0, NULL);
    if (s->half) n = s->half == 2 ? 0 : n / 2;
    if (s->in) h = IStream_Write(s->in, b, n, &w);
    else if (s->at + n <= sizeof got_) { memcpy(got_ + s->at, b, w = n); s->at += n; }
    if (done) *done = w;
    return s->half == 3 ? STG_E_MEDIUMFULL : h;
}
static HRESULT WINAPI sk_seek(IStream *i, LARGE_INTEGER a, DWORD o, ULARGE_INTEGER *p) { (void)a; (void)o; if (p) p->QuadPart = sk(i)->at; return S_OK; }
static HRESULT WINAPI sk_setsize(IStream *i, ULARGE_INTEGER n) { (void)i; (void)n; return S_OK; }
static HRESULT WINAPI sk_copyto(IStream *i, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI sk_commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI sk_revert(IStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI sk_lock(IStream *i, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t) { (void)i; (void)a; (void)b; (void)t; return STG_E_INVALIDFUNCTION; }
static HRESULT WINAPI sk_stat(IStream *i, STATSTG *s, DWORD f) { (void)i; (void)f; memset(s, 0, sizeof *s); s->type = STGTY_STREAM; return S_OK; }
static HRESULT WINAPI sk_clone(IStream *i, IStream **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl sk_vtbl = { sk_qi, sk_addref, sk_release, sk_read, sk_write, sk_seek, sk_setsize, sk_copyto, sk_commit, sk_revert, sk_lock, sk_lock, sk_stat, sk_clone };

/* through the program's IStorage whose streams take half of each write (1), nothing (2), or half and say so (3): the source stays
 * whole, and the cut element does not stay in the target. Recorded (sweep218, group half) */
static int half;
static HRESULT WINAPI w_mkhalf(IStorage *i, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStream **o)
{
    static sink s; IStream *in = NULL; HRESULT h = IStorage_CreateStream(INNER(i), n, m, a, b, &in);
    if (h) return h;
    memset(&s, 0, sizeof s); s.iface.lpVtbl = &sk_vtbl; s.refs = 1; s.in = in; s.half = half; *o = &s.iface; return S_OK;
}
static IStorageVtbl half_vtbl;
static ULONG WINAPI w_subrelease(IStorage *i) { if (INNER(i)) IStorage_Release(INNER(i)); INNER(i) = NULL; return 0; }
static HRESULT WINAPI w_mksub(IStorage *i, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStorage **o)
{
    static IStorageVtbl vtbl; static wrapped sub; HRESULT h = IStorage_CreateStorage(INNER(i), n, m, a, b, &sub.in);
    vtbl = half_vtbl; vtbl.Release = w_subrelease; sub.iface.lpVtbl = &vtbl; *o = h ? NULL : &sub.iface; return h;
}
static int empty(IStorage *s) { IEnumSTATSTG *e = NULL; STATSTG st; ULONG n = 0; IStorage_EnumElements(s, 0, NULL, 0, &e); if (IEnumSTATSTG_Next(e, 1, &st, &n) == S_OK) CoTaskMemFree(st.pwcsName); IEnumSTATSTG_Release(e); return !n; }
static void short_move(void)
{
    static const char *const how[] = { "MoveElementTo(stream), MOVE", "MoveElementTo(stream), COPY", "MoveElementTo(storage), MOVE", "MoveElementTo(storage), COPY", "CopyTo" };
    wrapped w = { { &half_vtbl }, NULL }; IStorage *from = docfile(), *to = docfile(), *a; IStream *s = NULL; ULONG n = 0; HRESULT h; int k;
    half_vtbl = w_vtbl; half_vtbl.CreateStream = w_mkhalf; half_vtbl.CreateStorage = w_mksub; w.in = to;
    for (k = 0; k < BIG; k++) pat[k] = (BYTE)(k * 7 + (k >> 8) + (k >> 16));
    HR(IStorage_CreateStream(from, L"s", RW_EX, 0, 0, &s), S_OK); HR(IStream_Write(s, pat, BIG, &n), S_OK); IStream_Release(s);
    a = mk(from, L"A"); put(a, L"in", "precious"); IStorage_Release(a);   /* and one floor below */
    for (half = 1; half <= 3; half++) for (k = 0; k < 5; k++) {
        HRESULT want = half == 3 ? STG_E_MEDIUMFULL : STG_E_WRITEFAULT;
        h = k == 4 ? IStorage_CopyTo(from, 0, NULL, NULL, &w.iface) : IStorage_MoveElementTo(from, k & 2 ? L"A" : L"s", &w.iface, L"new", k & 1 ? STGMOVE_COPY : STGMOVE_MOVE);
        CHECK(h == want, "%s, target %d = %08lx, want %08lx", how[k], half, (unsigned long)h, (unsigned long)want);
        s = NULL; n = 0; if (!IStorage_OpenStream(from, L"s", NULL, RW_EX, 0, &s)) { IStream_Read(s, got_, sizeof got_, &n); IStream_Release(s); }
        a = op(from, L"A", 0);
        CHECK(n == BIG && !memcmp(got_, pat, BIG) && a && is(a, L"in", "precious"), "%s, target %d: the source has %lu bytes, its storage is %s", how[k], half, n, a ? "there" : "gone");
        CHECK(empty(to), "%s, target %d: a cut element is there", how[k], half);
        if (a) IStorage_Release(a);
    }
    IStorage_Release(from); IStorage_Release(to);
}

/* a transacted storage in a file that is open in direct mode: a commit that finds the disk full changes nothing, and
 * works once there is room */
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
/* STGC_OVERWRITE too, which needs no room to write over a stream. Recorded (sweep218, group full: *.STGC_OVERWRITE.room_0, *.STGC_CONSOLIDATE.*) */
static void full_overwrite(int transacted, int small)
{
    static disk d = { { &dk_vtbl }, 1, NULL, 0, 0x7FFFFFFF }, c = { { &dk_vtbl }, 1, NULL, 0, 0x7FFFFFFF };
    IStorage *root = NULL, *t, *r2 = NULL; IStream *s = NULL; ULONG got = 0; HRESULT h, want = small ? STG_E_MEDIUMFULL : S_OK; int k; BYTE was;
    memset(pat, 'o', 20000); d.room = 0x7FFFFFFF; d.size = 0;
    HR(StgCreateDocfileOnILockBytes(&d.iface, STGM_CREATE | RW_EX, 0, &root), S_OK); t = mk(root, L"S"); put(t, L"gone", "gone");
    HR(IStorage_CreateStream(t, L"old", RW_EX, 0, 0, &s), S_OK); IStream_Write(s, pat, 20000, &got); IStream_Release(s); IStorage_Release(t); IStorage_Release(root);
    HR(StgOpenStorageOnILockBytes(&d.iface, NULL, RW_EX | (transacted ? STGM_TRANSACTED : 0), NULL, 0, &root), S_OK); t = op(root, L"S", STGM_TRANSACTED);
    memset(got_, 'n', 20000); if (small) { HR(IStorage_CreateStream(t, L"new", RW_EX, 0, 0, &s), S_OK); } else HR(IStorage_OpenStream(t, L"old", NULL, RW_EX, 0, &s), S_OK);
    HR(IStream_Write(s, got_, small ? 100 : 20000, &got), S_OK); IStream_Release(s);
    d.room = d.size;
    if (transacted) { HR(IStorage_Commit(t, STGC_CONSOLIDATE), 0x00030206 /* STG_S_CANNOTCONSOLIDATE: not the file's */); HR(IStorage_Commit(t, STGC_OVERWRITE), S_OK); }
    h = IStorage_Commit(transacted ? root : t, STGC_OVERWRITE); CHECK(h == want, "Commit(STGC_OVERWRITE) on a full disk, %d %d = %08lx, want %08lx", transacted, small, (unsigned long)h, (unsigned long)want);
    for (k = 0; k < 2; k++) {
        free(c.p); c.p = malloc(d.size); memcpy(c.p, d.p, c.size = d.size); was = k || !small ? 'n' : 'o'; r2 = NULL;
        HR(StgOpenStorageOnILockBytes(&c.iface, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &r2), S_OK);
        if (r2) {
            IStorage *t2 = NULL; IStorage_OpenStorage(r2, L"S", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &t2); s = NULL; got = 0;
            if (t2) IStorage_OpenStream(t2, L"old", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s);
            if (s) { IStream_Read(s, got_, sizeof got_, &got); IStream_Release(s); }
            memset(want_, small ? 'o' : 'n', 20000);
            CHECK(got == 20000 && !memcmp(got_, want_, got) && is(t2, L"gone", "gone"), "Commit(STGC_OVERWRITE) on a full disk, %d %d: %s", transacted, small, k ? "after the second commit" : "the old version is gone");
            s = NULL; if (small && t2) { h = IStorage_OpenStream(t2, L"new", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s); if (s) IStream_Release(s); CHECK(!h == (was == 'n'), "the new stream, %d: %08lx", k, (unsigned long)h); }
            if (t2) IStorage_Release(t2);
            IStorage_Release(r2);
        }
        d.room = 0x7FFFFFFF; if (!k) HR(IStorage_Commit(transacted ? root : t, STGC_OVERWRITE), S_OK);
    }
    IStorage_Release(t); IStorage_Release(root); free(d.p); d.p = NULL; free(c.p); c.p = NULL;
}
/* A is copied into the program's IStorage, which stops in CreateStream or in Write; meanwhile another thread destroys or replaces A in
 * its parent. DestroyElement recorded (sweep256, during.*.parent.DestroyElement(source)): it waits until the copy has ended, both give 0
 * and the copy is whole. CreateStream and CreateStorage in its place: ours, the same. How 3, ours: the copying thread is ended (on
 * Windows nobody comes back then). The program's object itself, on the copying thread, never waits, not for another copy either */
typedef struct { wrapped w; IStorage *up, *from; const WCHAR *other; HANDLE in, go; HRESULT own, copy; int place; LONG once; } stops;
static stops *g_stops; static IStreamVtbl st_vtbl; static HRESULT g_op;
static void stop_here(stops *s, int place) { if (s->place == place && !InterlockedExchange(&s->once, 1)) { s->own = IStorage_DestroyElement(s->up, s->other); SetEvent(s->in); WaitForSingleObject(s->go, 10000); } }
static HRESULT WINAPI st_write(IStream *i, const void *b, ULONG n, ULONG *put) { stop_here(g_stops, 1); return sk_vtbl.Write(i, b, n, put); }
static HRESULT WINAPI w_stops(IStorage *i, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStream **o)
{
    static sink k; HRESULT h; stop_here((stops *)i, 0); h = w_mkstm(i, n, m, a, b, o); if (h || !((stops *)i)->place) return h;
    memset(&k, 0, sizeof k); st_vtbl = sk_vtbl; st_vtbl.Write = st_write; k.iface.lpVtbl = &st_vtbl; k.refs = 1; k.in = *o; *o = &k.iface; return h;
}
static HRESULT WINAPI w_stopstg(IStorage *i, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStorage **o) { stop_here((stops *)i, 2); return w_mkstg(i, n, m, a, b, o); }
/* place 2: not a copy of from, A is moved, and it stops in CreateStorage */
static DWORD WINAPI st_copy(void *p) { stops *s = p; s->copy = s->place == 2 ? IStorage_MoveElementTo(s->up, L"A", &s->w.iface, L"A", STGMOVE_MOVE) : IStorage_CopyTo(s->from, 0, NULL, NULL, &s->w.iface); return 0; }
static HANDLE st_start(stops *s, IStorage *up, IStorage *from, const WCHAR *other, int place)
{
    static IStorageVtbl vtbl; HANDLE t; vtbl = w_vtbl; vtbl.CreateStream = w_stops; vtbl.CreateStorage = w_stopstg; memset(s, 0, sizeof *s); s->w.iface.lpVtbl = &vtbl; s->w.in = docfile(); s->up = up; s->from = from; s->other = other; s->place = place; s->own = s->copy = 1;
    s->in = CreateEventW(NULL, TRUE, FALSE, NULL); s->go = CreateEventW(NULL, TRUE, FALSE, NULL); t = CreateThread(NULL, 0, st_copy, s, 0, NULL); CHECK(!WaitForSingleObject(s->in, 5000), "the copy does not come to the program's object, or that waits"); return t;
}
static void st_end(stops *s, HANDLE t) { CHECK(!WaitForSingleObject(t, 5000), "the copy does not end"); CloseHandle(t); CloseHandle(s->in); CloseHandle(s->go); IStorage_Release(s->w.in); }
static DWORD WINAPI st_op(void *p)
{
    int how = *(int *)p; IStream *s = NULL; IStorage *n = NULL;
    g_op = how == 1 ? IStorage_CreateStream(g_root, L"A", STGM_CREATE | RW_EX, 0, 0, &s) : how == 2 ? IStorage_CreateStorage(g_root, L"A", STGM_CREATE | RW_EX, 0, 0, &n) : IStorage_DestroyElement(g_root, L"A");
    if (s) IStream_Release(s);
    if (n) IStorage_Release(n);
    return 0;
}
static void meanwhile(int transacted, int place, int how)
{
    static const char *const what[] = { "DestroyElement", "CreateStream", "CreateStorage", "DestroyElement, thread ended" }; static stops s; IStorage *a, *c; STATSTG st; HANDLE t, u; HRESULT h; int late;
    g_root = docfile(); a = mk(g_root, L"A"); put(a, L"s1", "first"); put(a, L"s2", "second"); put(a, L"s3", "third"); c = mk(a, L"c"); IStorage_Release(c); IStorage_Release(a); a = op(g_root, L"A", transacted ? STGM_TRANSACTED : 0);
    g_stops = &s; g_op = 1; u = st_start(&s, g_root, a, L"A", place); CHECK(s.own == STG_E_ACCESSDENIED, "%s: DestroyElement on the copying thread = %08lx", what[how], (unsigned long)s.own);
    t = CreateThread(NULL, 0, st_op, &how, 0, NULL); late = WaitForSingleObject(t, 50) == WAIT_TIMEOUT;
    if (how == 3) TerminateThread(u, 9); else SetEvent(s.go);
    CHECK(!WaitForSingleObject(t, 5000), "%s: never ends", what[how]); CloseHandle(t);
    if (how != 3) { WaitForSingleObject(u, 5000); c = op(s.w.in, L"c", 0); CHECK(s.copy == S_OK && is(s.w.in, L"s1", "first") && is(s.w.in, L"s2", "second") && is(s.w.in, L"s3", "third") && c, "%s, %d %d: CopyTo = %08lx, or the copy is not whole", what[how], transacted, place, (unsigned long)s.copy); if (c) IStorage_Release(c); }
    h = IStorage_Stat(a, &st, STATFLAG_NONAME);
    CHECK(late && g_op == S_OK && h == STG_E_REVERTED, "%s, %d %d: %s, = %08lx, Stat of the source = %08lx", what[how], transacted, place, late ? "waited" : "did not wait", (unsigned long)g_op, (unsigned long)h);
    st_end(&s, u); IStorage_Release(a); IStorage_Release(g_root);
}
/* A move is over when its source is gone: others that destroy the source meanwhile find nothing (80030002, inferred), and the move gives 0.
 * One of them that was let on before gave 0 and the move 80030102: who throws the target away then has lost A. One processor and many
 * rounds, for that order was a matter of luck */
static DWORD WINAPI st_destroy(void *p) { (void)p; return IStorage_DestroyElement(g_root, L"A"); }
static void moved(void)
{
    static stops s; IStorage *a; HANDLE t[4], u; DWORD code, bad = 0; DWORD_PTR was = 1, all; int k, i;
    GetProcessAffinityMask(GetCurrentProcess(), &was, &all); SetProcessAffinityMask(GetCurrentProcess(), was & (0 - was));
    for (k = 0; k < 60 && !bad; k++) {
        g_root = docfile(); a = mk(g_root, L"A"); put(a, L"s", "text"); IStorage_Release(a); u = st_start(&s, g_root, NULL, L"A", 2);
        for (i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, st_destroy, NULL, 0, NULL);
        Sleep(2); SetEvent(s.go);
        for (i = 0; i < 4; i++) { code = 1; CHECK(!WaitForSingleObject(t[i], 5000), "DestroyElement beside a move never ends"); GetExitCodeThread(t[i], &code); CloseHandle(t[i]); if (code != (DWORD)STG_E_FILENOTFOUND) bad = code + 1; }
        WaitForSingleObject(u, 5000); a = op(s.w.in, L"A", 0); CHECK(is(a, L"s", "text"), "round %d: the target of the move is not whole", k); if (a) IStorage_Release(a);
        a = op(g_root, L"A", 0); CHECK(s.copy == S_OK && !bad && !a && s.own == STG_E_ACCESSDENIED, "round %d: move = %08lx, DestroyElement beside it = %08lx, on its own thread %08lx, the source is %s", k, (unsigned long)s.copy, bad ? bad - 1 : (DWORD)STG_E_FILENOTFOUND, (unsigned long)s.own, a ? "there" : "gone");
        if (a) IStorage_Release(a);
        st_end(&s, u); IStorage_Release(g_root);
    }
    SetProcessAffinityMask(GetCurrentProcess(), was);
}
static void two_copies(void)
{
    static stops s, o; IStorage *root = docfile(), *a = mk(root, L"A"), *b = mk(root, L"B"); HANDLE t, u; put(a, L"s", "a"); put(b, L"s", "b");
    u = st_start(&o, root, b, L"B", 0); t = st_start(&s, root, a, L"B", 0); CHECK(s.own == STG_E_ACCESSDENIED, "DestroyElement of what another thread copies, on a copying thread = %08lx", (unsigned long)s.own);
    SetEvent(s.go); SetEvent(o.go); WaitForSingleObject(t, 5000); WaitForSingleObject(u, 5000); CHECK(!s.copy && !o.copy && is(s.w.in, L"s", "a") && is(o.w.in, L"s", "b"), "two copies = %08lx, %08lx", (unsigned long)s.copy, (unsigned long)o.copy);
    st_end(&s, t); st_end(&o, u); IStorage_Release(a); IStorage_Release(b); IStorage_Release(root);
}
static void storage(void)
{
    int k; for (k = 0; k < 4; k++) around(k & 1, k >> 1);
    hidden(0); hidden(1);
    thrown(); ended(); for (k = 0; k < 7; k++) meanwhile(k < 4 && k & 1, k < 4 && k >> 1, k < 4 ? 0 : k - 3);
    two_copies(); moved();
    streams(); full_disk(); for (k = 0; k < 4; k++) full_overwrite(k & 1, k >> 1);
    short_move();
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
/* a class as the ATL wizards write it: the {GUID} without quotes, with a tab or a line behind it, and as a value */
static BOOL value_is(const WCHAR *key, const WCHAR *name, const WCHAR *want)
{
    WCHAR v[80]; DWORD cb = sizeof v; HKEY k; BOOL ok; if (RegOpenKeyExW(HKEY_CLASSES_ROOT, key, 0, KEY_READ, &k)) return FALSE;
    ok = !RegQueryValueExW(k, name, NULL, NULL, (BYTE *)v, &cb) && !wcscmp(v, want); RegCloseKey(k); return ok;
}
static void wizard(void **vt, void *r)
{
#define CLS L"{00001440-0000-0000-0000-0000000000A1}"
#define LIB L"{00001440-0000-0000-0000-0000000000A2}"
    static const WCHAR s[] = L"HKCR\r\n{\r\n\tq1440.Class.1 = s 'Class'\r\n\t{\r\n\t\tCLSID = s '" CLS L"'\r\n\t}\r\n\tNoRemove CLSID\r\n\t{\r\n\t\tForceRemove " CLS L" = s 'Class'\r\n\t\t{\r\n"
        L"\t\t\tProgID = s 'q1440.Class.1'\r\n\t\t\tForceRemove Programmable\r\n\t\t\tInprocServer32 = s 'q1440.dll'\r\n\t\t\t{\r\n\t\t\t\tval ThreadingModel = s 'Apartment'\r\n\t\t\t}\r\n"
        L"\t\t\tval AppID = s " LIB L"\r\n\t\t\tTypeLib = s " LIB L"\r\n\t\t\t'Implemented Categories'\r\n\t\t\t{\r\n\t\t\t\t" LIB L"\r\n\t\t\t\t" CLS L"\t{ }\r\n\t\t\t}\r\n\t\t}\r\n\t}\r\n}\r\n";
    static const WCHAR *const names[] = { L"CLSID\\{00001440-0000-0000-0000-000000000000}" }; HKEY k; HRESULT h;
    keys_make(L"Software\\Classes\\", names, 1);
    h = ((run_t)vt[9])(r, s);
    CHECK(h == S_OK && value_is(L"CLSID\\" CLS, NULL, L"Class") && value_is(L"CLSID\\" CLS, L"AppID", LIB) && value_is(L"CLSID\\" CLS L"\\TypeLib", NULL, LIB) && value_is(L"CLSID\\" CLS L"\\InprocServer32", L"ThreadingModel", L"Apartment"),
          "Register of a wizard's script = %08lx, or the class is not whole", (unsigned long)h);
    h = RegOpenKeyExW(HKEY_CLASSES_ROOT, L"CLSID\\" CLS L"\\Implemented Categories\\" LIB, 0, KEY_READ, &k); if (!h) RegCloseKey(k);
    CHECK(!h && !RegOpenKeyExW(HKEY_CLASSES_ROOT, L"CLSID\\" CLS L"\\Implemented Categories\\" CLS, 0, KEY_READ, &k) && !RegCloseKey(k), "a category of the class is missing");
    h = ((run_t)vt[10])(r, s);
    /* (the block of a key without subkeys: recorded, sweep219, script.StringUnregister.missing_then_there.no_child and both_there) */
    CHECK(h == (HRESULT)EXC && RegOpenKeyExW(HKEY_CLASSES_ROOT, L"CLSID\\" CLS, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND && RegOpenKeyExW(HKEY_CLASSES_ROOT, L"q1440.Class.1", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "Unregister of a wizard's script = %08lx, or the class is still there", (unsigned long)h);
    CHECK(!strcmp(keys_look(L"Software\\Classes\\", names, 1), "1"), "the other class is gone");
    /* the same {GUID} behind a path, and replaced */
    HR(((run_t)vt[9])(r, L"HKCU { NoRemove Software { q1440w { {%Q%} = s {a} val x = d 1 } } }"), S_OK); { WCHAR v[8] = L""; DWORD cb = sizeof v; CHECK(!RegGetValueW(HKEY_CURRENT_USER, L"Software\\q1440w\\{guid}", NULL, RRF_RT_REG_SZ, NULL, v, &cb) && !wcscmp(v, L"{a}"), "{%%Q%%} = s {a}: no key, or \"%ls\"", v); }
    HR(((run_t)vt[10])(r, L"HKCU { NoRemove Software { q1440w { {%Q%} = s {a} val x = d 1 } } }"), S_OK); CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\q1440w", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "q1440w is still there");
}
/* HKCU and HKCR lead to an empty key of our own: with some of these scripts Windows deletes all of HKCU\\Software */
static HKEY own;
static void own_roots(int on)
{
    static const WCHAR base[] = L"Software\\q1440own";
    if (!on) { RegOverridePredefKey(HKEY_CURRENT_USER, NULL); RegOverridePredefKey(HKEY_CLASSES_ROOT, NULL); RegCloseKey(own); }
    RegDeleteTreeW(HKEY_CURRENT_USER, base);
    if (on) { HR(RegCreateKeyExW(HKEY_CURRENT_USER, base, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &own, NULL), 0); HR(RegOverridePredefKey(HKEY_CURRENT_USER, own), 0); HR(RegOverridePredefKey(HKEY_CLASSES_ROOT, own), 0); }
}
static void tree(HKEY r, const WCHAR *p, char *o)
{
    HKEY k; DWORD i, n, l; WCHAR nm[100], d[60]; int any = 0; if (RegOpenKeyExW(r, p, 0, KEY_READ, &k)) { strcat(o, "GONE"); return; }
    strcat(o, "{");
    for (i = 0; n = 100, l = sizeof d - 2, memset(d, 0, sizeof d), !RegEnumValueW(k, i, nm, &n, NULL, NULL, (BYTE *)d, &l); i++) sprintf(o + strlen(o), "%s%ls=%ls", any++ ? " " : "", nm[0] ? nm : L"(default)", d);
    for (i = 0; n = 100, !RegEnumKeyExW(k, i, nm, &n, NULL, NULL, NULL, NULL); i++) { sprintf(o + strlen(o), "%s%ls", any++ ? " " : "", nm); tree(k, nm, o); }
    strcat(o, "}"); RegCloseKey(k);
}
/* the scripts and answers of Windows 11 26100 (sweep219, groups script and fixed; x64 and x86 the same). prep: path, path=default value, path!value V */
static void recorded(void **vt, void *r)
{
#define GUW L"{01234567-1440-1440-1440-0123456789AB}"
#define GU "{01234567-1440-1440-1440-0123456789AB}"
    static const struct { const char *n; const WCHAR *prep, *s; HRESULT reg; const char *after_reg; HRESULT unreg; const char *after_unreg; } c[] = {
        { "missing_then_there.no_child", L"Software\\q1440there", L"HKCU { NoRemove Software { q1440miss { } q1440there { } } }", 0, "{Software{q1440miss{} q1440there{}}}", EXC, "{Software{}}" },
        { "missing_then_there.no_block", L"Software\\q1440there", L"HKCU { NoRemove Software { q1440miss q1440there { } } }", 0, "{Software{q1440miss{} q1440there{}}}", 0, "{Software{q1440there{}}}" },
        { "missing_NoRemove_then_there", L"Software\\q1440there", L"HKCU { NoRemove Software { NoRemove q1440miss { a { } } q1440there { } } }", 0, "{Software{q1440miss{a{}} q1440there{}}}", EXC, "{Software{q1440there{}}}" },
        { "there_then_missing", L"Software\\q1440there", L"HKCU { NoRemove Software { q1440there { } q1440miss { InprocServer32 = s 'x' } } }", 0, "{Software{q1440miss{InprocServer32{(default)=x}} q1440there{}}}", EXC, "{Software{}}" },
        { "both_there", L"Software\\q1440miss\\InprocServer32;Software\\q1440there", L"HKCU { NoRemove Software { q1440miss { InprocServer32 = s 'x' } q1440there { } } }", 0, "{Software{q1440miss{InprocServer32{(default)=x}} q1440there{}}}", EXC, "{Software{}}" },
        { "there_with_a_foreign_subkey", L"Software\\q1440there\\foreign", L"HKCU { NoRemove Software { q1440there { } } }", 0, "{Software{q1440there{foreign{}}}}", 0, "{Software{q1440there{foreign{}}}}" },
        { "the_block_around_is_missing", L"other", L"HKCU { NoRemove Software { q1440there { } } }", 0, "{other{} Software{q1440there{}}}", 0, "{other{}}" },
        { "backslash_in_a_name.no_subkey", L"Software\\q1440x", L"HKCU { 'Software\\q1440x' { } }", EXC, "{Software{q1440x{}}}", EXC, "{Software{q1440x{}}}" },
        { "NoRemove_with_a_default_value", L"Software\\q1440x=old", L"HKCU { NoRemove Software { NoRemove q1440x = s 'v' } }", 0, "{Software{q1440x{(default)=v}}}", 0, "{Software{q1440x{(default)=old}}}" },
        { "NoRemove_with_a_default_value.and_a_block", L"Software\\q1440x=old", L"HKCU { NoRemove Software { NoRemove q1440x = s 'v' { } } }", 0, "{Software{q1440x{(default)=v}}}", EXC, "{Software{q1440x{(default)=old}}}" },
        { "NoRemove_with_val.missing_value", L"Software\\q1440x=old", L"HKCU { NoRemove Software { NoRemove q1440x { val V = s 'x' } q1440y { } } }", 0, "{Software{q1440x{(default)=old V=x} q1440y{}}}", EXC, "{Software{q1440x{(default)=old}}}" },
        { "plain_with_val.foreign_subkey", L"Software\\q1440x\\foreign;Software\\q1440x!old;Software\\q1440x=old", L"HKCU { NoRemove Software { q1440x = s 'v' { val V = s 'x' } } }", 0, "{Software{q1440x{V=x (default)=v foreign{}}}}", 0, "{Software{q1440x{(default)=old foreign{}}}}" },
        { "plain_with_val", L"Software\\q1440x!old;Software\\q1440x=old", L"HKCU { NoRemove Software { q1440x = s 'v' { val V = s 'x' } } }", 0, "{Software{q1440x{V=x (default)=v}}}", 0, "{Software{}}" },
        { "Delete.missing", L"Software", L"HKCU { Delete MissingKeyQ1440 }", 0, "{Software{}}", 0, "{Software{}}" },
        { "Delete.missing.in_Software", L"Software", L"HKCU { NoRemove Software { Delete MissingKeyQ1440 } }", 0, "{Software{}}", EXC, "{Software{}}" },
        { "Delete.missing.then_another", L"Software;q1440y", L"HKCU { Delete MissingKeyQ1440 q1440y { } }", 0, "{q1440y{} Software{}}", 0, "{q1440y{} Software{}}" },
        { "Delete.there.in_Software", L"Software\\q1440x", L"HKCU { NoRemove Software { Delete q1440x } }", 0, "{Software{}}", 0, "{Software{}}" },
        { "Delete.there_with_a_subkey.in_Software", L"Software\\q1440x\\c", L"HKCU { NoRemove Software { Delete q1440x } }", 0, "{Software{}}", EXC, "{Software{q1440x{c{}}}}" },
        { "Delete.with_a_block", L"q1440x\\c", L"HKCU { Delete q1440x { } }", 0, "{}", 0, "{q1440x{c{}}}" },
        { "Delete.with_a_block.no_subkey", L"q1440x", L"HKCU { Delete q1440x { } }", 0, "{}", EXC, "{}" },
        { "wizard.HKCR.unquoted_GUID.there", L"CLSID\\other;CLSID\\" GUW L"\\foreign;CLSID\\" GUW L"=old", L"HKCR { NoRemove CLSID { ForceRemove " GUW L" = s 'x' { InprocServer32 = s 'a.dll' { val ThreadingModel = s 'Both' } ProgID = s 'q.1' } } }", 0, "{CLSID{other{} " GU "{(default)=x InprocServer32{(default)=a.dll ThreadingModel=Both} ProgID{(default)=q.1}}}}", 0, "{CLSID{other{} " GU "{(default)=old foreign{}}}}" },
        { "wizard.HKCR.unquoted_GUID.no_word", L"CLSID\\other;CLSID\\" GUW L"=old", L"HKCR { NoRemove CLSID { " GUW L" = s 'x' { InprocServer32 = s 'a.dll' } } }", 0, "{CLSID{other{} " GU "{(default)=x InprocServer32{(default)=a.dll}}}}", EXC, "{CLSID{other{}}}" },
        { "wizard.HKCR.unquoted_GUID.brace_at_once", L"CLSID\\other", L"HKCR { NoRemove CLSID { ForceRemove " GUW L" { InprocServer32 = s 'a.dll' } } }", 0, "{CLSID{other{} " GU "{InprocServer32{(default)=a.dll}}}}", 0, "{CLSID{other{}}}" },
        /* where a { begins a block. BRACE: Software is there for Register, also q1440a and {q1440a} for Unregister */
#define BRACE NULL
        { "brace.root_brace_name", BRACE, L"HKCU {q1440a { } }", EXC, "{Software{} {{}}", EXC, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.name_brace_name", BRACE, L"HKCU { q1440a{ q1440b } }", EXC, "{q1440a{{} q1440b{} Software{}}", EXC, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.root_without_blank", BRACE, L"HKCU{ q1440a }", EXC, "{Software{}}", EXC, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.braces_name_and_value", BRACE, L"HKCU { {q1440a} = s {b} }", 0, "{Software{} {q1440a}{(default)={b}}}", 0, "{q1440a{} Software{}}" },
        { "brace.no_blanks_around_the_equals_sign", BRACE, L"HKCU { q1440a=s 'x' }", 0, "{q1440a=s{} Software{} x{}}", 0, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.no_blank_behind_the_type", BRACE, L"HKCU { q1440a = s'x' }", EXC, "{Software{}}", EXC, "{Software{} {q1440a}{}}" },
        { "brace.braces_together", BRACE, L"HKCU { q1440a {} }", 0, "{q1440a{} Software{} {}{}}", 0, "{Software{} {q1440a}{}}" },
        { "brace.closing_braces_together", BRACE, L"HKCU { q1440a { q1440b }}", EXC, "{Software{}}", 0, "{Software{} {q1440a}{}}" },
        { "brace.everything_together", BRACE, L"HKCU{q1440a{q1440b}}", EXC, "{Software{}}", EXC, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.root_brace_name_together", BRACE, L"HKCU{q1440a { } }", EXC, "{Software{}}", EXC, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.name_and_closing_brace", BRACE, L"HKCU { q1440a { q1440b} }", EXC, "{Software{}}", 0, "{Software{} {q1440a}{}}" },
        { "brace.name_brace_blank", BRACE, L"HKCU { q1440a{ } }", EXC, "{q1440a{{} Software{}}", EXC, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.brace_name_brace", BRACE, L"HKCU { {q1440a} { } }", 0, "{Software{} {q1440a}{}}", EXC, "{q1440a{} Software{}}" },
        { "brace.brace_name_brace_together", BRACE, L"HKCU { {q1440a}{ } }", EXC, "{Software{} {q1440a}{{}}", EXC, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.brace_name_no_closing_one", BRACE, L"HKCU { {q1440a { } }", 0, "{Software{} {q1440a{}}", 0, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.brace_name_with_a_blank_inside", BRACE, L"HKCU { {q1440a b} { } }", 0, "{b}{} Software{} {q1440a{}}", 0, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.quoted_then_brace", BRACE, L"HKCU { 'q1440a'{ } }", 0, "{q1440a{} Software{}}", EXC, "{Software{} {q1440a}{}}" },
        { "brace.quoted_then_brace_name", BRACE, L"HKCU { 'q1440a' {q1440b} }", 0, "{q1440a{} Software{} {q1440b}{}}", 0, "{Software{} {q1440a}{}}" },
        { "brace.two_opening_braces", BRACE, L"HKCU { q1440a { { } } }", EXC, "{q1440a{{{}} Software{}}", EXC, "{Software{} {q1440a}{}}" },
        { "brace.val_then_brace_together", BRACE, L"HKCU { q1440a { val x = s 'y'} }", 0, "{q1440a{x=y} Software{}}", EXC, "{Software{} {q1440a}{}}" },
        { "brace.line_ends", BRACE, L"HKCU\r\n{\r\n\tq1440a\r\n\t{\r\n\t}\r\n}\r\n", 0, "{q1440a{} Software{}}", EXC, "{Software{} {q1440a}{}}" },
        { "brace.tab_behind_a_guid", BRACE, L"HKCU { " GUW L"\t{ q1440b } }", 0, "{Software{} " GU "{q1440b{}}}", 0, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.line_end_behind_a_guid", BRACE, L"HKCU { " GUW L"\r\n{ q1440b } }", 0, "{Software{} " GU "{q1440b{}}}", 0, "{q1440a{} Software{} {q1440a}{}}" },
        { "brace.ForceRemove_brace_name", BRACE, L"HKCU { ForceRemove {q1440a} { } }", 0, "{Software{} {q1440a}{}}", EXC, "{q1440a{} Software{}}" },
        { "brace.Delete_brace_name", BRACE, L"HKCU { Delete {q1440a} }", 0, "{Software{}}", 0, "{q1440a{} Software{}}" },
        { "empty_name", L"Software\\q1440x", L"HKCU { '' { } }", 0, "{Software{q1440x{}}}", 0, "{Software{q1440x{}}}" },
        { "empty_name.with_a_value", L"Software\\q1440x", L"HKCU { '' = s 'v' }", 0, "{Software{q1440x{}}}", EXC, "{Software{q1440x{}}}" },
        { "empty_name.with_a_child", L"Software\\q1440x;q1440c", L"HKCU { '' { q1440c { } } }", 0, "{q1440c{} Software{q1440x{}}}", EXC, "{q1440c{} Software{q1440x{}}}" },
        { "empty_name.NoRemove", L"Software\\q1440x", L"HKCU { NoRemove '' { Software { } } }", 0, "{Software{q1440x{}}}", 0, "{Software{q1440x{}}}" },
        { "no_closing_brace", L"Software", L"HKCU { NoRemove Software { q1440x { }", EXC, "{Software{}}", EXC, "{Software{}}" },
        /* not recorded, ours: a refused script takes away what it has made, not what was there */
        { "no_closing_brace.there", L"Software\\q1440x\\c", L"HKCU { NoRemove Software { q1440x { new { a } }", EXC, "{Software{q1440x{c{}}}}", EXC, "{Software{q1440x{c{}}}}" },
        /* only white space ends a name, also behind a GUID (sweep219, script4.*; for Register only Software is there; the recording shows 40 letters of a name) */
        { "guid.GUID_and_brace.ForceRemove", L"CLSID\\other;CLSID\\" GUW L"\\InprocServer32", L"HKCR { NoRemove CLSID { ForceRemove " GUW L"{ InprocServer32 = s 'a.dll' } } }", EXC, "{CLSID{InprocServer32{(default)=a.dll} " GU "{{}} Software{}}", EXC, "{CLSID{other{} " GU "{InprocServer32{}}}}" },
        { "guid.GUID_and_brace.plain", L"CLSID\\other;CLSID\\" GUW L"\\InprocServer32", L"HKCR { NoRemove CLSID { " GUW L"{ InprocServer32 = s 'a.dll' } } }", EXC, "{CLSID{InprocServer32{(default)=a.dll} " GU "{{}} Software{}}", EXC, "{CLSID{other{} " GU "{InprocServer32{}}}}" },
        { "guid.GUID_and_closing_brace", L"Software;q1440a\\" GUW L"", L"HKCU { q1440a { " GUW L"} }", EXC, "{Software{}}", EXC, "{q1440a{" GU "{}} Software{}}" },
        { "guid.GUID_and_closing_brace.Delete", L"Software;q1440a\\" GUW L"", L"HKCU { NoRemove q1440a { Delete " GUW L"} }", EXC, "{q1440a{} Software{}}", EXC, "{q1440a{" GU "{}} Software{}}" },
        { "guid.GUID_and_equals_sign", L"Software;q1440a\\" GUW L"", L"HKCU { q1440a { " GUW L"=s 'x' } }", 0, "{q1440a{x{} " GU "=s{}} Software{}}", 0, "{q1440a{" GU "{}} Software{}}" },
        { "guid.GUID_and_letters", L"Software;q1440a\\" GUW L"", L"HKCU { q1440a { " GUW L"abc } }", 0, "{q1440a{" GU "abc{}} Software{}}", 0, "{q1440a{" GU "{}} Software{}}" },
        { "guid.GUID_of_37_characters_and_brace", L"Software;q1440a", L"HKCU { q1440a { {01234567-1440-1440-1440-0123456789A}{ b } } }", EXC, "{q1440a{b{} {01234567-1440-1440-1440-0123456789A}{{}} Software{}}", EXC, "{Software{}}" },
        { "guid.GUID_of_39_characters_and_brace", L"Software;q1440a", L"HKCU { q1440a { {01234567-1440-1440-1440-0123456789ABC}{ b } } }", EXC, "{q1440a{b{} {01234567-1440-1440-1440-0123456789ABC}{{}} Software{}}", EXC, "{Software{}}" },
        { "guid.38_characters_that_are_no_GUID_and_brace", L"Software;q1440a", L"HKCU { q1440a { {012345678144081440814408012345678901AB}{ b } } }", EXC, "{q1440a{b{} {012345678144081440814408012345678901AB}{{}} Software{}}", EXC, "{Software{}}" },
        { "guid.letters_behind_the_closing_brace", L"Software;q1440a\\b", L"HKCU { q1440a { b }x }", 0, "{q1440a{b{}} Software{}}", 0, "{Software{}}" },
        { "guid.letters_behind_the_closing_brace.then_a_key", L"Software;q1440a\\b;q1440c", L"HKCU { q1440a { b }x q1440c }", 0, "{q1440a{b{}} q1440c{} Software{}}", 0, "{Software{}}" },
        { "guid.letters_behind_the_last_closing_brace", L"Software;q1440a\\b", L"HKCU { q1440a { b } }x", 0, "{q1440a{b{}} Software{}}", 0, "{Software{}}" },
        { "guid.letters_behind_the_opening_brace", L"Software;q1440a\\b", L"HKCU { q1440a {b } }", EXC, "{q1440a{} Software{} {b{}}", 0, "{q1440a{b{}} Software{}}" },
        /* the same script, for a replacement is put in first */
        { "guid.replaced_GUID_and_brace", L"CLSID\\other;CLSID\\" GUW L"\\InprocServer32", L"HKCR { NoRemove CLSID { ForceRemove %G%{ InprocServer32 = s 'a.dll' } } }", EXC, "{CLSID{InprocServer32{(default)=a.dll} " GU "{{}} Software{}}", EXC, "{CLSID{other{} " GU "{InprocServer32{}}}}" },
        /* a deliberate difference: Windows deletes Software here (empty_name.inside_Software) */
        { "empty_name.inside_Software", L"Software\\q1440x", L"HKCU { NoRemove Software { '' { } } }", 0, "{Software{q1440x{}}}", EXC, "{Software{q1440x{}}}" },
    };
    static const WCHAR *const names[] = { L"Software", L"SYSTEM", L"SECURITY", L"SAM", L"Hardware", L"AppID", L"CLSID", L"TypeLib", L"Interface", L"FileType", L"Mime", L"Component Categories", L"q1440other" };
    char have[1200], want[200]; WCHAR p[300], *q, *n; HRESULT h, hw; int i, u; HKEY k;
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (u = 0; u < 2; u++) {
        own_roots(1); wcscpy(p, !u && !strncmp(c[i].n, "guid.", 5) ? L"Software" : c[i].prep ? c[i].prep : u ? L"Software;q1440a;{q1440a}" : L"Software");
        for (q = p; q; q = n) {
            WCHAR *v = wcspbrk(q, L"=!;"), kind = v ? *v : 0; if (v) *v++ = 0; n = kind == L';' ? v : NULL; if (kind && !n) { n = wcschr(v, L';'); if (n) *n++ = 0; }
            HR(RegCreateKeyExW(own, q, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), 0); if (kind && kind != L';') RegSetValueExW(k, kind == L'!' ? L"V" : NULL, 0, REG_SZ, (const BYTE *)v, (DWORD)(wcslen(v) + 1) * 2); RegCloseKey(k);
        }
        h = ((run_t)vt[u ? 10 : 9])(r, c[i].s); have[0] = 0; tree(own, NULL, have); own_roots(0); hw = u ? c[i].unreg : c[i].reg;
        CHECK(h == hw && !strcmp(have, u ? c[i].after_unreg : c[i].after_reg), "%s %s = %08lx, %s; want %08lx, %s", u ? "Unregister" : "Register", c[i].n, (unsigned long)h, have, (unsigned long)hw, u ? c[i].after_unreg : c[i].after_reg);
    }
    /* ForceRemove and Delete spare CLSID and TypeLib, nothing else */
    for (i = 0; i < 13; i++) for (u = 0; u < 4; u++) {
        own_roots(1); _snwprintf(p, 300, L"%ls\\m", names[i]); HR(RegCreateKeyExW(own, p, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), 0); RegCloseKey(k);
        _snwprintf(p, 300, u & 1 ? L"%ls { Delete '%ls' }" : L"%ls { ForceRemove '%ls' { } }", u & 2 ? L"HKCR" : L"HKCU", names[i]); h = ((run_t)vt[9])(r, p); have[0] = 0; tree(own, NULL, have); own_roots(0);
        if (i == 6 || i == 7) sprintf(want, "{%ls{m{}}}", names[i]); else if (u & 1) strcpy(want, "{}"); else sprintf(want, "{%ls{}}", names[i]);
        CHECK(h == S_OK && !strcmp(have, want), "Register %ls = %08lx, %s; want %s", p, (unsigned long)h, have, want);
    }
}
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
        { L"ForceRemove '%P%' { }", EXC, "11111", 0, "11111" },             /* unregister recorded (sweep195, HKCU); register ours, as all to the end */
        { L"ForceRemove '%P%'", EXC, "11111", EXC, "11111" },
        { L"ForceRemove '%P%' = s 'x' { CLSID = s 'x' }", EXC, "11111", EXC, "11111" },
        { L"Delete '%P%'", EXC, "11111", EXC, "11111" },
        { L"Delete '\\'", EXC, "11111", EXC, "11111" },
        { L"'%P%'", 0, "11111", EXC, "11111" },
        { L"NoRemove Software { ForceRemove '%P%' { } }", EXC, "11111", EXC, "11111" },
        { L"ForceRemove Software { }", 0, "11011", 0, "11111" },            /* recorded (sweep219, fixed.*.StringRegister.ForceRemove.Software) */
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
    HR(((HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *))vt[3])(r, L"Q", L"guid"), S_OK);
    HR(((HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *))vt[3])(r, L"G", GUW), S_OK);
    for (root = 0; root < 2; root++) for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (u = 0; u < 2; u++) {
        const WCHAR *base = root ? L"Software\\Classes\\" : L""; WCHAR s[300]; const char *want = u ? c[i].after_unreg : c[i].after_reg; HRESULT hw = u ? c[i].unreg : c[i].reg;
        if (!root) own_roots(1);
        keys_make(base, names, 5);
        _snwprintf(s, 300, L"%ls { %ls }", root ? L"HKCR" : L"HKCU", c[i].s);
        h = ((run_t)vt[u ? 10 : 9])(r, s);   /* StringUnregister : StringRegister */
        have = keys_look(base, names, 5);
        if (!root) own_roots(0);
        CHECK(h == hw && !strcmp(have, want), "%s %ls = %08lx, keys %s; want %08lx, %s", u ? "Unregister" : "Register", s, (unsigned long)h, have, (unsigned long)hw, want);
    }
    recorded(vt, r);
    /* unregistering skips a Delete whose key is not there. (Delete.missing.in_Software above fails, for there Software has no subkeys) */
    HR(((run_t)vt[10])(r, L"HKCU { Delete q1440missing NoRemove Software { Delete q1440missing } NoRemove q1440missing { Delete 'c' } q1440mine }"), S_OK);
    wizard(vt, r);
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
    /* recorded (sweep219, group cert). phys: which of PhysicalStores, \\r, \\p and \\p\\sub are there; open: CertOpenStore(PHYSICAL_W, DELETE) */
    static const struct { const WCHAR *sys, *phys; DWORD err; const char *after; } ph[] = {
        { L"q1440a", L"\\", 161, "1111" }, { L"q1440a", L"p\\", 0, "1100" }, { L"\\", L"p", 0x80070057, "1111" }, { L"q1440a\\", L"p", 0x80070057, "1111" },
        { L"q1440a", L"..", 2, "1111" }, { L"q1440a", L"p", 0, "1100" }, { L"q1440a", L"\\p", 161, "1111" }, { L"q1440a", L"p\\sub", 0, "1110" }, { L"q1440a", L"a\\b", 2, "1111" },
        { L"q1440a", L"", 0, "0000" }, { L"q1440a", NULL, ERROR_INVALID_PARAMETER, "1000" }, { L"q1440a", L"missing", 2, "1111" }, { L"\\q1440a", L"p", 0x80070057, "1111" }, { L"", L"p", 0x80070057, "1111" },
        { NULL, L"p", 0x80070057, "1111" }, { L"q1440a\\PhysicalStores", L"p", 0x80070057, "1111" }, { L"missing", L"p", 2, "1111" },
    }, open[] = {
        { L"q1440a\\p", NULL, 0, "1100" }, { L"q1440a\\", NULL, 0x80070057, "1111" }, { L"q1440a\\p\\", NULL, 0x80070057, "1111" }, { L"q1440a\\p\\sub", NULL, 0x80070057, "1111" },
        { L"\\p", NULL, 0x80070057, "1111" }, { L"q1440a", NULL, 0x80070057, "1111" }, { L"q1440a\\missing", NULL, 2, "1111" }, { L"\\", NULL, 0x80070057, "1111" },
    };
    static const WCHAR *const parts[] = { L"q1440a\\PhysicalStores", L"q1440a\\PhysicalStores\\r", L"q1440a\\PhysicalStores\\p", L"q1440a\\PhysicalStores\\p\\sub" };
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
    /* another user's store is named "user\\store" (documented); the user alone would be all of theirs. Recorded (sweep219, group cert) */
    static const struct { const WCHAR *n; DWORD err; } us[] = { { L"q1440u", 0x80070057 }, { L"q1440u\\", 0x80070057 }, { L"\\My", 0x80070057 }, { L"q1440u\\My", 2 }, { L"q1440u\\My\\x", 53 }, { L"q1440u\\My\\", 0x80070057 }, { L"\\", 0x80070057 }, { L"My", 0x80070057 } };
    for (i = 0; i < 8; i++) {
        SetLastError(0xBEEF);
        CHECK(!CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_USERS | CERT_STORE_DELETE_FLAG, us[i].n) && GetLastError() == us[i].err, "USERS \"%ls\": error %08lx, want %08lx", us[i].n, GetLastError(), us[i].err);
    }
    /* a service's stores: HKLM\\Software\\Microsoft\\Cryptography\\Services\\<service>\\SystemCertificates\\<store>. That store goes, the others stay */
#define SV L"Software\\Microsoft\\Cryptography\\Services\\q1440u\\SystemCertificates"
    for (f = 0; f < 2; f++) for (i = 0; i < 9; i++) {
        const WCHAR *n = i < 8 ? us[i].n : L"q1440u\\missing"; const DWORD want = i == 3 ? 0 : i == 8 ? 2 : us[i].err; BOOL ok = FALSE, my, other; HCERTSTORE s = NULL; DWORD e;
        HR(RegCreateKeyExW(HKEY_LOCAL_MACHINE, SV L"\\My\\x", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), 0); RegCloseKey(k); HR(RegCreateKeyExW(HKEY_LOCAL_MACHINE, SV L"\\q1440s", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), 0); RegCloseKey(k); SetLastError(0xBEEF);
        if (f) s = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_SERVICES | CERT_STORE_DELETE_FLAG, n); else ok = CertUnregisterSystemStore(n, CERT_SYSTEM_STORE_SERVICES);
        e = GetLastError(); my = !RegOpenKeyExW(HKEY_LOCAL_MACHINE, SV L"\\My\\x", 0, KEY_READ, &k); if (my) RegCloseKey(k); other = !RegOpenKeyExW(HKEY_LOCAL_MACHINE, SV L"\\q1440s", 0, KEY_READ, &k); if (other) RegCloseKey(k);
        CHECK(!s && ok == (!f && !want) && e == (!want && !f ? 2 : want) && my == (want != 0) && other, "%s SERVICES \"%ls\" = %d, error %08lx, My %d, the other store %d", f ? "CertOpenStore" : "CertUnregisterSystemStore", n, ok, e, my, other);
    }
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Cryptography\\Services\\q1440u");
    for (f = 0; f < 2; f++) for (i = 0; i < (int)(f ? sizeof open / sizeof *open : sizeof ph / sizeof *ph); i++) {
        const WCHAR *sys = f ? open[i].sys : ph[i].sys, *phys = f ? NULL : ph[i].phys; const DWORD want = f ? open[i].err : ph[i].err; const char *after = f ? open[i].after : ph[i].after;
        BOOL ok = FALSE; HCERTSTORE s = NULL; DWORD e; char is_there[5] = ""; int n; keys_make(base, names, 6); keys_make(base, parts, 4); SetLastError(0xBEEF);
        if (f) s = CertOpenStore(CERT_STORE_PROV_PHYSICAL_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_DELETE_FLAG, sys); else ok = CertUnregisterPhysicalStore(sys, CERT_SYSTEM_STORE_CURRENT_USER, phys);
        e = GetLastError(); for (n = 0; n < 4; n++) { WCHAR p[200]; _snwprintf(p, 200, L"%ls%ls", base, parts[n]); is_there[n] = '0' + !RegOpenKeyExW(HKEY_CURRENT_USER, p, 0, KEY_READ, &k); if (is_there[n] == '1') RegCloseKey(k); }
        have = is_there;
        CHECK(!s && ok == (!f && !want) && e == want && !strcmp(have, after), "%s \"%ls\" \"%ls\" = %d, error %08lx, keys %s; want %08lx, %s", f ? "CertOpenStore(PHYSICAL_W, DELETE)" : "CertUnregisterPhysicalStore", sys ? sys : L"(null)", phys ? phys : L"(null)", ok, e, have, want, after);
        have = keys_look(base, names, 5); CHECK(!strcmp(have, "11111"), "\"%ls\" \"%ls\": keys %s", sys ? sys : L"(null)", phys ? phys : L"(null)", have);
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
    if (s) { same_stream(s, NULL, "stream over a random access stream", BY_64K); IStream_Release(s); s = NULL; }   /* over a file: Titania hands out the file stream (question 249) */
    FN(HRESULT, OpenStreamOnFile, "mapi32.dll", (void *, void *, ULONG, const char *, const char *, IStream **));
    HR(OpenStreamOnFile(NULL, NULL, STGM_READWRITE | 0x1000, a, NULL, &s), S_OK);
    if (s) { same_stream(s, NULL, "MAPI file stream", AT_ONCE); IStream_Release(s); s = NULL; }   /* Windows never comes back (stream2.OpenStreamOnFile) */
    DeleteFileW(file);
    FN(HRESULT, MimeOleCreateVirtualStream, "inetcomm.dll", (IStream **));
    HR(MimeOleCreateVirtualStream(&s), S_OK);
    if (s) { IStream *c = NULL; HR(IStream_Clone(s, &c), E_NOTIMPL); same_stream(s, NULL, "MIME virtual stream", NOTHING); IStream_Release(s); s = NULL; }
    FN(HRESULT, MFCreateTempFile, "mfplat.dll", (int, int, int, IUnknown **)); FN(HRESULT, MFCreateStreamOnMFByteStream, "mfplat.dll", (IUnknown *, IStream **));
    FN(HRESULT, MFStartup, "mfplat.dll", (ULONG, DWORD)); FN(HRESULT, MFShutdown, "mfplat.dll", (void));
    HR(MFStartup(0x20070, 0), S_OK); u = NULL; HR(MFCreateTempFile(3 /* read and write */, 4 /* delete if there */, 0, &u), S_OK);
    if (u) { HR(MFCreateStreamOnMFByteStream(u, &s), S_OK); IUnknown_Release(u); }
    if (s) { same_stream(s, NULL, "stream on a media byte stream", BY_4K); IStream_Release(s); }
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

/* ================================================================== IStream::CopyTo of the other DLLs */
static void fill(IStream *s)
{
    LARGE_INTEGER z = { { 0 } }; ULARGE_INTEGER n; ULONG got = 0; int k; for (k = 0; k < BIG; k++) pat[k] = (BYTE)(k * 7 + (k >> 8) + (k >> 16));
    n.QuadPart = 0; IStream_Seek(s, z, STREAM_SEEK_SET, NULL); IStream_SetSize(s, n);
    HR(IStream_Write(s, pat, BIG, &got), S_OK); CHECK(got == BIG, "wrote %lu", got); IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
}
/* s to a second stream that has its data and its position: as s onto itself */
static void one_position(IStream *s, IStream *same, const char *what, int how) { onto_itself(s, same, 0, BIG, how, what); }
/* the target leaves the copy with an exception: nothing holds s any more */
static void raised(IStream *s, const char *what)
{
    static sink t; ULARGE_INTEGER n; void *veh = AddVectoredExceptionHandler(1, leave); out_of = GetCurrentThreadId();
    fill(s); memset(&t, 0, sizeof t); t.iface.lpVtbl = &sk_vtbl; t.refs = 1; t.raise = 1; n.QuadPart = BIG;
    if (!setjmp(out)) { IStream_CopyTo(s, &t.iface, n, NULL, NULL); CHECK(0, "%s: the exception did not arrive", what); }
    RemoveVectoredExceptionHandler(veh); IStream_AddRef(s);
    CHECK(IStream_Release(s) == 1, "%s: a copy that ended with an exception still holds it", what);
}
/* the target drops the last reference to s in the middle of the copy */
static void dropped(IStream *s, const char *what)
{
    static sink t; ULARGE_INTEGER n, r, w; HRESULT h;
    raised(s, what);
    fill(s); memset(&t, 0, sizeof t); t.iface.lpVtbl = &sk_vtbl; t.refs = 1; t.drop = s; memset(got_, 0, BIG);
    n.QuadPart = 3 * BIG; r.QuadPart = w.QuadPart = 7; printf("%s: released in the middle\n", what); fflush(stdout);
    h = IStream_CopyTo(s, &t.iface, n, &r, &w);
    CHECK(h == S_OK && r.QuadPart == BIG && w.QuadPart == BIG && t.at == BIG && !memcmp(got_, pat, BIG), "%s released in the middle = %08lx, read %lu, written %lu, or other bytes", what, (unsigned long)h, r.LowPart, w.LowPart);
}
/* a target that is full after the first piece */
static void full_target(IStream *s, const char *what)
{
    static sink t; ULARGE_INTEGER n, r, w; HRESULT h;
    fill(s); memset(&t, 0, sizeof t); t.iface.lpVtbl = &sk_vtbl; t.refs = 1; t.fail = 1; n.QuadPart = BIG; r.QuadPart = w.QuadPart = 7;
    h = IStream_CopyTo(s, &t.iface, n, &r, &w);
    CHECK(h == STG_E_MEDIUMFULL && t.writes == 2 && w.QuadPart == t.at && r.QuadPart > w.QuadPart, "%s to a full target = %08lx after %d writes, read %lu, written %lu", what, (unsigned long)h, t.writes, r.LowPart, w.LowPart);
    /* and one that takes half of a write: the copy ends there, the count says so */
    fill(s); t.fail = t.writes = 0; t.at = 0; t.half = 1; r.QuadPart = w.QuadPart = 7;
    h = IStream_CopyTo(s, &t.iface, n, &r, &w);
    CHECK(h == S_OK && t.writes == 1 && w.QuadPart == t.at && r.QuadPart == 2 * w.QuadPart, "%s to a target that takes half = %08lx after %d writes, read %lu, written %lu", what, (unsigned long)h, t.writes, r.LowPart, w.LowPart);
}

/* a media byte stream of the program */
static struct bytes { IMFByteStream iface; BYTE p[4 * BIG]; QWORD len, pos; IStream *drop; int fail, writes; } by;
static HRESULT WINAPI by_qi(IMFByteStream *i, REFIID r, void **o) { static const GUID me = { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d } }; if (!IsEqualIID(r, &IID_IUnknown) && !IsEqualIID(r, &me)) { *o = NULL; return E_NOINTERFACE; } *o = i; return S_OK; }
static ULONG WINAPI by_ref(IMFByteStream *i) { (void)i; return 1; }
static HRESULT WINAPI by_caps(IMFByteStream *i, DWORD *c) { (void)i; *c = 7; return S_OK; }
static HRESULT WINAPI by_getlen(IMFByteStream *i, QWORD *n) { (void)i; *n = by.len; return S_OK; }
static HRESULT WINAPI by_setlen(IMFByteStream *i, QWORD n) { (void)i; if (n > sizeof by.p) return E_FAIL; by.len = n; if (by.pos > n) by.pos = n; return S_OK; }
static HRESULT WINAPI by_getpos(IMFByteStream *i, QWORD *n) { (void)i; *n = by.pos; return S_OK; }
static HRESULT WINAPI by_setpos(IMFByteStream *i, QWORD n) { (void)i; by.pos = n; return S_OK; }
static HRESULT WINAPI by_eos(IMFByteStream *i, BOOL *e) { (void)i; *e = by.pos >= by.len; return S_OK; }
static HRESULT WINAPI by_read(IMFByteStream *i, BYTE *b, ULONG n, ULONG *got)
{
    IStream *d = by.drop; (void)i; by.drop = NULL; if (d) IStream_Release(d);
    if (by.pos >= by.len) n = 0; else if (n > by.len - by.pos) n = (ULONG)(by.len - by.pos);
    memcpy(b, by.p + by.pos, n); by.pos += n; *got = n; return S_OK;
}
static HRESULT WINAPI by_write(IMFByteStream *i, const BYTE *b, ULONG n, ULONG *put)
{
    (void)i; if (by.fail && ++by.writes == by.fail) return E_ACCESSDENIED;
    if (by.pos + n > sizeof by.p) return E_FAIL;
    memcpy(by.p + by.pos, b, n); by.pos += n; if (by.pos > by.len) by.len = by.pos;
    *put = n; return S_OK;
}
static HRESULT WINAPI by_beginread(IMFByteStream *i, BYTE *b, ULONG n, IMFAsyncCallback *c, IUnknown *u) { (void)i; (void)b; (void)n; (void)c; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI by_beginwrite(IMFByteStream *i, const BYTE *b, ULONG n, IMFAsyncCallback *c, IUnknown *u) { (void)i; (void)b; (void)n; (void)c; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI by_end(IMFByteStream *i, IMFAsyncResult *r, ULONG *n) { (void)i; (void)r; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI by_seek(IMFByteStream *i, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG a, DWORD f, QWORD *n) { (void)i; (void)f; by.pos = (o ? by.pos : 0) + a; if (n) *n = by.pos; return S_OK; }
static HRESULT WINAPI by_flush(IMFByteStream *i) { (void)i; return S_OK; }
static IMFByteStreamVtbl by_vtbl = { by_qi, by_ref, by_ref, by_caps, by_getlen, by_setlen, by_getpos, by_setpos, by_eos, by_read, by_beginread, by_end, by_write, by_beginwrite, by_end, by_seek, by_flush, by_flush };

static void media(void)
{
    IStream *s = NULL, *c = NULL, *hg = NULL; IMFByteStream *a = NULL, *b = NULL; ULARGE_INTEGER n, r, w; HRESULT h;
    FN(HRESULT, MFStartup, "mfplat.dll", (ULONG, DWORD)); FN(HRESULT, MFShutdown, "mfplat.dll", (void));
    FN(HRESULT, MFCreateStreamOnMFByteStream, "mfplat.dll", (IMFByteStream *, IStream **)); FN(HRESULT, MFCreateMFByteStreamOnStream, "mfplat.dll", (IStream *, IMFByteStream **));
    HR(MFStartup(0x20070, 0), S_OK); by.iface.lpVtbl = &by_vtbl;
    HR(MFCreateStreamOnMFByteStream(&by.iface, &s), S_OK); HR(IStream_Clone(s, &c), S_OK);
    one_position(s, c, "media stream to its clone", BY_4K); IStream_Release(c);
    HR(MFCreateStreamOnMFByteStream(&by.iface, &c), S_OK); one_position(s, c, "media stream to a second one", BY_4K); IStream_Release(c);
    /* recorded (sweep85): the counts are 0 unless the whole copy succeeds */
    fill(s); by.fail = 2; by.writes = 0; n.QuadPart = BIG; r.QuadPart = w.QuadPart = 7; h = IStream_CopyTo(s, s, n, &r, &w); by.fail = 0;
    CHECK(h == E_ACCESSDENIED && !r.QuadPart && !w.QuadPart, "media stream onto itself, second write fails = %08lx, read %lu, written %lu", (unsigned long)h, r.LowPart, w.LowPart);
    /* two byte streams on one IStream, each with its own position */
    HR(CreateStreamOnHGlobal(NULL, TRUE, &hg), S_OK); HR(MFCreateMFByteStreamOnStream(hg, &a), S_OK); HR(MFCreateMFByteStreamOnStream(hg, &b), S_OK); c = NULL;
    { IStream *x = NULL; HR(MFCreateStreamOnMFByteStream(a, &x), S_OK); HR(MFCreateStreamOnMFByteStream(b, &c), S_OK); same_stream(x, c, "media stream on a shared IStream", BY_4K); IStream_Release(x); IStream_Release(c); }
    IMFByteStream_Release(a); IMFByteStream_Release(b); IStream_Release(hg);
    one_position(s, s, "media stream", BY_4K);   /* (sets want_) */
    fill(s); by.drop = s; n.QuadPart = 3 * BIG; printf("media stream onto itself: released in the middle\n"); fflush(stdout);
    HR(IStream_CopyTo(s, s, n, &r, &w), S_OK); CHECK(r.QuadPart == 101696 && w.QuadPart == 101696 && by.len == 203392 && !memcmp(by.p, want_, 203392), "media stream released in the middle: read %lu, written %lu, or other bytes", r.LowPart, w.LowPart);
    HR(MFCreateStreamOnMFByteStream(&by.iface, &s), S_OK); dropped(s, "media stream");
    MFShutdown();
}

/* a random access stream of the program over an InMemoryRandomAccessStream */
static const GUID iid_ras = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static struct { void **vt; void *in; IStream *drop; } ra;
#define RA(n, args) ((HRESULT (WINAPI *) args)(*(void ***)ra.in)[n])
static HRESULT WINAPI ra_qi(void *i, REFIID r, void **o)
{
    IStream *d = ra.drop; if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &iid_ras)) { *o = i; return S_OK; }
    ra.drop = NULL; if (d) IStream_Release(d);
    return RA(0, (void *, REFIID, void **))(ra.in, r, o);
}
static ULONG WINAPI ra_ref(void *i) { (void)i; return 1; }
static HRESULT WINAPI ra_iids(void *i, ULONG *n, GUID **g) { (void)i; return RA(3, (void *, ULONG *, GUID **))(ra.in, n, g); }
static HRESULT WINAPI ra_4(void *i, void *a) { (void)i; return RA(4, (void *, void *))(ra.in, a); }
static HRESULT WINAPI ra_5(void *i, void *a) { (void)i; return RA(5, (void *, void *))(ra.in, a); }
static HRESULT WINAPI ra_getsize(void *i, ULONGLONG *n) { IStream *d = ra.drop; (void)i; ra.drop = NULL; if (d) IStream_Release(d); return RA(6, (void *, ULONGLONG *))(ra.in, n); }
static HRESULT WINAPI ra_putsize(void *i, ULONGLONG n) { (void)i; return RA(7, (void *, ULONGLONG))(ra.in, n); }
static HRESULT WINAPI ra_at(void *i, ULONGLONG n, void **o) { (void)i; (void)n; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ra_getpos(void *i, ULONGLONG *n) { (void)i; return RA(10, (void *, ULONGLONG *))(ra.in, n); }
static HRESULT WINAPI ra_seek(void *i, ULONGLONG n) { (void)i; return RA(11, (void *, ULONGLONG))(ra.in, n); }
static HRESULT WINAPI ra_clone(void *i, void **o) { (void)i; return RA(12, (void *, void **))(ra.in, o); }
static HRESULT WINAPI ra_canread(void *i, BYTE *b) { (void)i; *b = 1; return S_OK; }
static void *ra_vtbl[] = { ra_qi, ra_ref, ra_ref, ra_iids, ra_4, ra_5, ra_getsize, ra_putsize, ra_at, ra_at, ra_getpos, ra_seek, ra_clone, ra_canread, ra_canread };
static void random_access(void)
{
    static const WCHAR name[] = L"Windows.Storage.Streams.InMemoryRandomAccessStream"; void *str = NULL; IUnknown *u = NULL; IStream *s = NULL, *c = NULL; ULARGE_INTEGER n, r, w;
    FN(HRESULT, WindowsCreateString, "combase.dll", (const WCHAR *, UINT32, void **)); FN(HRESULT, WindowsDeleteString, "combase.dll", (void *)); FN(HRESULT, RoActivateInstance, "combase.dll", (void *, IUnknown **));
    FN(HRESULT, CreateStreamOverRandomAccessStream, "shcore.dll", (void *, REFIID, void **));
    HR(WindowsCreateString(name, 50, &str), S_OK); HR(RoActivateInstance(str, &u), S_OK); WindowsDeleteString(str);
    if (!u) return;
    HR(IUnknown_QueryInterface(u, &iid_ras, &ra.in), S_OK); IUnknown_Release(u); ra.vt = ra_vtbl;
    HR(CreateStreamOverRandomAccessStream(ra.in, &IID_IStream, (void **)&s), S_OK); HR(IStream_Clone(s, &c), S_OK);
    same_stream(s, c, "stream over an InMemoryRandomAccessStream", NOTHING); IStream_Release(c);
    HR(CreateStreamOverRandomAccessStream(ra.in, &IID_IStream, (void **)&c), S_OK); one_position(s, c, "second stream over an InMemoryRandomAccessStream", NOTHING); IStream_Release(c);
    {   /* a stream over the program's own clone of it: another class of stream, on the same bytes */
        IUnknown *twin = NULL; HR(RA(12, (void *, void **))(ra.in, (void **)&twin), S_OK); HR(CreateStreamOverRandomAccessStream(twin, &IID_IStream, (void **)&c), S_OK); IUnknown_Release(twin);
        same_stream(s, c, "stream over an InMemoryRandomAccessStream, to one over its CloneStream", NOTHING); same_stream(c, s, "stream over a CloneStream, to one over the InMemoryRandomAccessStream", NOTHING); IStream_Release(c);
    }
    full_target(s, "stream over a random access stream"); dropped(s, "stream over a random access stream");
    HR(CreateStreamOverRandomAccessStream(&ra, &IID_IStream, (void **)&s), S_OK);
    { LARGE_INTEGER z = { { 0 } }; ULONG got = 0; int k;   /* onto itself, and to a clone (which reads and writes) */
      for (k = 0; k < 2; k++) {
        IStream *to = s; if (k) { HR(CreateStreamOverRandomAccessStream(&ra, &IID_IStream, (void **)&s), S_OK); HR(IStream_Clone(s, &to), S_OK); }
        fill(s); z.LowPart = BIG; if (k) IStream_Seek(to, z, STREAM_SEEK_SET, NULL); z.LowPart = 0;
        ra.drop = s; n.QuadPart = 3 * BIG; printf("stream over the program's random access stream %s: released in the middle\n", k ? "to its clone" : "onto itself"); fflush(stdout);
        HR(IStream_CopyTo(s, to, n, &r, &w), S_OK); CHECK(!ra.drop && r.QuadPart == BIG && w.QuadPart == BIG, "not released, or read %lu, written %lu", r.LowPart, w.LowPart); if (k) IStream_Release(to);
        HR(CreateStreamOverRandomAccessStream(ra.in, &IID_IStream, (void **)&c), S_OK); IStream_Seek(c, z, STREAM_SEEK_SET, NULL); IStream_Read(c, got_, sizeof got_, &got); IStream_Release(c);
        CHECK(got == (k ? 2 * BIG : BIG) && !memcmp(got_, pat, BIG) && (!k || !memcmp(got_ + BIG, pat, BIG)), "stream released in the middle: bytes lost (size %lu)", got);
      } }
    ((ULONG (WINAPI *)(void *))(*(void ***)ra.in)[2])(ra.in);
}

/* streams whose target is full, and streams nobody holds any more */
static void targets(void)
{
    WCHAR dir[MAX_PATH], file[MAX_PATH]; char a[MAX_PATH]; IStream *s = NULL; int k;
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"dl", 0, file); WideCharToMultiByte(CP_ACP, 0, file, -1, a, MAX_PATH, NULL, NULL);
    FN(HRESULT, OpenStreamOnFile, "mapi32.dll", (void *, void *, ULONG, const char *, const char *, IStream **)); FN(HRESULT, MimeOleCreateVirtualStream, "inetcomm.dll", (IStream **));
    for (k = 0; k < 2; k++) {
        HR(OpenStreamOnFile(NULL, NULL, STGM_READWRITE | 0x1000, a, NULL, &s), S_OK); if (k) dropped(s, "MAPI file stream"); else { full_target(s, "MAPI file stream"); IStream_Release(s); }
        HR(MimeOleCreateVirtualStream(&s), S_OK); if (k) dropped(s, "MIME virtual stream"); else { full_target(s, "MIME virtual stream"); IStream_Release(s); }
    }
    HR(CreateStreamOnHGlobal(NULL, TRUE, &s), S_OK); dropped(s, "HGLOBAL stream");
    { IStorage *root = docfile(); HR(IStorage_CreateStream(root, L"s", RW_EX, 0, 0, &s), S_OK); dropped(s, "docfile stream"); IStorage_Release(root); }
    HR(SHCreateStreamOnFileW(file, STGM_READWRITE | STGM_CREATE, &s), S_OK); dropped(s, "file stream");
    DeleteFileW(file);
}

/* wrappers that hand CopyTo on to the IStream inside: the target can be the wrapper itself */
static void wrappers(void)
{
    static const GUID wic = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } }, iid_wic = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } },
        sp = { 0x715d9c59, 0x4442, 0x11d2, { 0x96, 0x05, 0x00, 0xc0, 0x4f, 0x8e, 0xe6, 0x28 } }, iid_sp = { 0x12e3cca9, 0x7518, 0x44c5, { 0xa5, 0xe7, 0xba, 0x5a, 0x79, 0xcb, 0x92, 0x9e } },
        wave = { 0xc31adbae, 0x527f, 0x4ff5, { 0xa2, 0x30, 0xf6, 0x2b, 0xb6, 0x1f, 0xf7, 0x0c } };
    static const WAVEFORMATEX fmt = { 1, 1, 22050, 44100, 2, 16, 0 };
    IUnknown *f = NULL; IStream *hg = NULL, *s[2] = { NULL, NULL }, *c = NULL; int k;
    HR(CoCreateInstance(&wic, NULL, CLSCTX_INPROC_SERVER, &iid_wic, (void **)&f), S_OK); HR(CreateStreamOnHGlobal(NULL, TRUE, &hg), S_OK);
    for (k = 0; k < 2 && f; k++) { HR(((HRESULT (WINAPI *)(void *, IStream **))(*(void ***)f)[14])(f, &s[k]), S_OK); HR(((HRESULT (WINAPI *)(void *, IStream *))(*(void ***)s[k])[14])(s[k], hg), S_OK); }   /* CreateStream, InitializeFromIStream */
    if (s[1]) {   /* no CopyTo and no Clone, to nothing (recorded, sweep218 stream2.IWICStream.*) */
        IStream *const to[] = { s[0], s[1], hg }; LARGE_INTEGER z = { { 0 } }; ULARGE_INTEGER n, r, w, pos; ULONG got = 0; HRESULT h;
        HR(IStream_Clone(s[0], &c), E_NOTIMPL); n.QuadPart = BIG;
        for (k = 0; k < 3; k++) {
            fill(s[0]); z.LowPart = 1000; IStream_Seek(s[0], z, STREAM_SEEK_SET, NULL); r.QuadPart = w.QuadPart = 7; h = IStream_CopyTo(s[0], to[k], n, &r, &w);
            z.LowPart = 0; IStream_Seek(s[0], z, STREAM_SEEK_CUR, &pos); IStream_Seek(s[0], z, STREAM_SEEK_SET, NULL); IStream_Read(s[0], got_, sizeof got_, &got);
            CHECK(h == E_NOTIMPL && r.QuadPart == 7 && w.QuadPart == 7 && pos.QuadPart == 1000 && got == BIG && !memcmp(got_, pat, BIG), "WIC stream to %d = %08lx, read %lu, written %lu, position %lu, size %lu", k, (unsigned long)h, r.LowPart, w.LowPart, pos.LowPart, got);
        }
        IStream_Release(s[0]); IStream_Release(s[1]); IUnknown_Release(f);
    }
    s[0] = s[1] = NULL;
    for (k = 0; k < 2; k++) { HR(CoCreateInstance(&sp, NULL, CLSCTX_INPROC_SERVER, &iid_sp, (void **)&s[k]), S_OK); if (s[k]) HR(((HRESULT (WINAPI *)(void *, IStream *, REFIID, const WAVEFORMATEX *))(*(void ***)s[k])[15])(s[k], hg, &wave, &fmt), S_OK); }   /* SetBaseStream */
    if (s[1]) { same_stream(s[0], NULL, "speech stream", NOTHING); one_position(s[0], s[1], "speech stream to a second one", NOTHING); IStream_Release(s[0]); IStream_Release(s[1]); }
    IStream_Release(hg);
    /* a stream of urlmon takes no Write: the copy fails and changes nothing */
    WCHAR dir[MAX_PATH], file[MAX_PATH], url[MAX_PATH + 8]; ULARGE_INTEGER n, r, w; LARGE_INTEGER z = { { 0 } }; ULONG got = 0; HRESULT h; FILE *o;
    FN(HRESULT, URLOpenBlockingStreamW, "urlmon.dll", (IUnknown *, const WCHAR *, IStream **, DWORD, void *));
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"dl", 0, file); _snwprintf(url, MAX_PATH + 8, L"file:///%ls", file);
    o = _wfopen(file, L"wb"); CHECK(o && fwrite(pat, 1, BIG, o) == BIG, "cannot write %ls", file); if (o) fclose(o);
    HR(URLOpenBlockingStreamW(NULL, url, &c, 0, NULL), S_OK); n.QuadPart = BIG; h = IStream_CopyTo(c, c, n, &r, &w);
    IStream_Seek(c, z, STREAM_SEEK_SET, NULL); IStream_Read(c, got_, sizeof got_, &got);
    CHECK(FAILED(h) && got == BIG && !memcmp(got_, pat, BIG), "urlmon stream onto itself = %08lx, size %lu, or other bytes", (unsigned long)h, got);
    IStream_Release(c); DeleteFileW(file);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } parts[] = { { "storage", storage }, { "atl", atl }, { "cert", cert }, { "siblings", siblings },
        { "copies-media", media }, { "copies-random", random_access }, { "copies-targets", targets }, { "copies-wrappers", wrappers } };
    unsigned i;
    need_own_prefix();
    CoInitialize(NULL);
    for (i = 0; i < sizeof parts / sizeof *parts; i++) if (argc < 2 || !strncmp(argv[1], parts[i].name, strlen(argv[1]))) { printf("== %s\n", parts[i].name); fflush(stdout); parts[i].run(); }
    CoUninitialize();
    printf(fails ? "TEST_DATA_LOSS_1440 FAILED: %d\n" : "TEST_DATA_LOSS_1440 OK\n", fails);
    return fails != 0;
}

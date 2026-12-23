/*
 * sweep218_oracle.c - suite "q1440copies": questions 245 and 249 with their additions, copies whose source and target overlap.
 *   storage  245  IStorage::CopyTo and MoveElementTo inside one tree, own storages and one that only forwards, the tree afterwards
 *   half     245  MoveElementTo and CopyTo into a foreign IStorage whose stream takes only a part of each write
 *   stream   249  IStream::CopyTo to itself, to a clone ahead and behind, to a second stream over the same data
 *   full     249  Commit of a transacted storage while the ILockBytes below is full, then once more with room
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <objbase.h>
#include <ole2.h>
#include <shlwapi.h>
#include <mfapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#endif
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)
#define RW (STGM_READWRITE | STGM_SHARE_EXCLUSIVE)

/* ==== a stream that forwards everything but takes only a part of a write: w_part 1 half, 2 nothing (S_OK both), 3 half and STG_E_MEDIUMFULL ==== */
typedef struct { IStream s; LONG refs; IStream *in; } Half;
static int w_part;
#define ST(t) (((Half *)(t))->in)
static HRESULT STDMETHODCALLTYPE h_q(IStream *t, REFIID r, void **v) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IStream) || IsEqualGUID(r, &IID_ISequentialStream)) { ((Half *)t)->refs++; *v = t; return S_OK; } *v = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE h_add(IStream *t) { return (ULONG)++((Half *)t)->refs; }
static ULONG STDMETHODCALLTYPE h_rel(IStream *t) { LONG n = --((Half *)t)->refs; if (!n) { IStream_Release(ST(t)); free(t); } return (ULONG)n; }
static HRESULT STDMETHODCALLTYPE h_rd(IStream *t, void *v, ULONG n, ULONG *g) { return ST(t)->lpVtbl->Read(ST(t), v, n, g); }
static HRESULT STDMETHODCALLTYPE h_wr(IStream *t, const void *v, ULONG n, ULONG *g) { ULONG m = 0; HRESULT h = S_OK; if (w_part != 2 && n / 2) h = ST(t)->lpVtbl->Write(ST(t), v, n / 2, &m); if (g) *g = m; return h ? h : w_part == 3 ? STG_E_MEDIUMFULL : S_OK; }
static HRESULT STDMETHODCALLTYPE h_sk(IStream *t, LARGE_INTEGER a, DWORD b, ULARGE_INTEGER *c) { return IStream_Seek(ST(t), a, b, c); }
static HRESULT STDMETHODCALLTYPE h_sz(IStream *t, ULARGE_INTEGER a) { (void)t; (void)a; return S_OK; }
static HRESULT STDMETHODCALLTYPE h_cp(IStream *t, IStream *d, ULARGE_INTEGER a, ULARGE_INTEGER *b, ULARGE_INTEGER *c) { return IStream_CopyTo(ST(t), d, a, b, c); }
static HRESULT STDMETHODCALLTYPE h_co(IStream *t, DWORD f) { return IStream_Commit(ST(t), f); }
static HRESULT STDMETHODCALLTYPE h_rv(IStream *t) { return IStream_Revert(ST(t)); }
static HRESULT STDMETHODCALLTYPE h_lk(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)t; (void)a; (void)b; (void)c; return STG_E_INVALIDFUNCTION; }
static HRESULT STDMETHODCALLTYPE h_st(IStream *t, STATSTG *s, DWORD f) { return IStream_Stat(ST(t), s, f); }
static HRESULT STDMETHODCALLTYPE h_cl(IStream *t, IStream **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl h_vt = { h_q, h_add, h_rel, h_rd, h_wr, h_sk, h_sz, h_cp, h_co, h_rv, h_lk, h_lk, h_st, h_cl };

/* ==== an IStorage that forwards everything; its storages are wrapped too, so that a copy without end can be stopped ==== */
typedef struct { IStorage s; LONG refs; IStorage *in; } Wrap;
static IStorageVtbl w_vt; static LONG w_calls; static int w_cap = 300;
static IStorage *wrap(IStorage *in) { Wrap *w = calloc(1, sizeof *w); w->s.lpVtbl = &w_vt; w->refs = 1; w->in = in; return &w->s; }
#define SG(t) (((Wrap *)(t))->in)
static HRESULT STDMETHODCALLTYPE w_q(IStorage *t, REFIID r, void **v) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IStorage)) { ((Wrap *)t)->refs++; *v = t; return S_OK; } *v = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE w_add(IStorage *t) { return (ULONG)++((Wrap *)t)->refs; }
static ULONG STDMETHODCALLTYPE w_rel(IStorage *t) { LONG n = --((Wrap *)t)->refs; if (!n) { IStorage_Release(SG(t)); free(t); } return (ULONG)n; }
static HRESULT STDMETHODCALLTYPE w_cs(IStorage *t, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStream **o) { HRESULT h; if (++w_calls > w_cap) return STG_E_MEDIUMFULL; h = IStorage_CreateStream(SG(t), n, m, a, b, o); if (!h && w_part) { Half *x = calloc(1, sizeof *x); x->s.lpVtbl = &h_vt; x->refs = 1; x->in = *o; *o = &x->s; } return h; }
static HRESULT STDMETHODCALLTYPE w_os(IStorage *t, const OLECHAR *n, void *a, DWORD m, DWORD b, IStream **o) { return IStorage_OpenStream(SG(t), n, a, m, b, o); }
static HRESULT STDMETHODCALLTYPE w_cd(IStorage *t, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStorage **o) { HRESULT h; IStorage *i = NULL; if (++w_calls > w_cap) return STG_E_MEDIUMFULL; h = IStorage_CreateStorage(SG(t), n, m, a, b, &i); *o = i ? wrap(i) : NULL; return h; }
static HRESULT STDMETHODCALLTYPE w_od(IStorage *t, const OLECHAR *n, IStorage *p, DWORD m, SNB e, DWORD b, IStorage **o) { IStorage *i = NULL; HRESULT h = IStorage_OpenStorage(SG(t), n, p, m, e, b, &i); *o = i ? wrap(i) : NULL; return h; }
static HRESULT STDMETHODCALLTYPE w_cp(IStorage *t, DWORD n, const IID *i, SNB e, IStorage *d) { return IStorage_CopyTo(SG(t), n, i, e, d); }
static HRESULT STDMETHODCALLTYPE w_mv(IStorage *t, const OLECHAR *n, IStorage *d, const OLECHAR *m, DWORD f) { return IStorage_MoveElementTo(SG(t), n, d, m, f); }
static HRESULT STDMETHODCALLTYPE w_co(IStorage *t, DWORD f) { return IStorage_Commit(SG(t), f); }
static HRESULT STDMETHODCALLTYPE w_rv(IStorage *t) { return IStorage_Revert(SG(t)); }
static HRESULT STDMETHODCALLTYPE w_en(IStorage *t, DWORD a, void *b, DWORD c, IEnumSTATSTG **o) { return IStorage_EnumElements(SG(t), a, b, c, o); }
static HRESULT STDMETHODCALLTYPE w_de(IStorage *t, const OLECHAR *n) { return IStorage_DestroyElement(SG(t), n); }
static HRESULT STDMETHODCALLTYPE w_re(IStorage *t, const OLECHAR *a, const OLECHAR *b) { return IStorage_RenameElement(SG(t), a, b); }
static HRESULT STDMETHODCALLTYPE w_st(IStorage *t, const OLECHAR *n, const FILETIME *a, const FILETIME *b, const FILETIME *c) { return IStorage_SetElementTimes(SG(t), n, a, b, c); }
static HRESULT STDMETHODCALLTYPE w_cl(IStorage *t, REFCLSID c) { return IStorage_SetClass(SG(t), c); }
static HRESULT STDMETHODCALLTYPE w_sb(IStorage *t, DWORD a, DWORD b) { return IStorage_SetStateBits(SG(t), a, b); }
static HRESULT STDMETHODCALLTYPE w_sa(IStorage *t, STATSTG *s, DWORD f) { return IStorage_Stat(SG(t), s, f); }
static IStorageVtbl w_vt = { w_q, w_add, w_rel, w_cs, w_os, w_cd, w_od, w_cp, w_mv, w_co, w_rv, w_en, w_de, w_re, w_st, w_cl, w_sb, w_sa };

static DWORD g_tr;      /* 0 or STGM_TRANSACTED for every storage */
static IStorage *sub(IStorage *s, const WCHAR *n) { IStorage *r = NULL; IStorage_OpenStorage(s, n, NULL, RW | g_tr, NULL, 0, &r); return r; }
static IStorage *newsub(IStorage *s, const WCHAR *n) { IStorage *r = NULL; IStorage_CreateStorage(s, n, RW | STGM_CREATE, 0, 0, &r); return r; }
static void newstream(IStorage *s, const WCHAR *n, const char *text, ULONG len) { IStream *r = NULL; if (!IStorage_CreateStream(s, n, RW | STGM_CREATE, 0, 0, &r)) { r->lpVtbl->Write(r, text, len, NULL); IStream_Release(r); } }
#define TEXT_(s, n, t) newstream(s, n, t, (ULONG)strlen(t))
/* the elements by name with the text of the streams: A=a P{Q{}} */
static void tree(IStorage *s, char *o, size_t size, int depth)
{
    IEnumSTATSTG *e = NULL; STATSTG t[24]; int n = 0, i, j; ULONG g; size_t l; HRESULT h;
#define ADD(...) (l = strlen(o), snprintf(o + l, size - l, __VA_ARGS__))
    if (!s) { ADD("NULL"); return; }
    h = IStorage_EnumElements(s, 0, NULL, 0, &e); if (h) { ADD("enum_%08lX", (unsigned long)h); return; }
    while (n < 24 && IEnumSTATSTG_Next(e, 1, &t[n], &g) == S_OK) n++;
    IEnumSTATSTG_Release(e);
    for (i = 0; i < n; i++) for (j = i + 1; j < n; j++) if (wcscmp(t[i].pwcsName, t[j].pwcsName) > 0 || (!wcscmp(t[i].pwcsName, t[j].pwcsName) && t[i].type > t[j].type)) { STATSTG x = t[i]; t[i] = t[j]; t[j] = x; }
    for (i = 0; i < n; i++) {
        if (i) ADD(" ");
        ADD("%ls", t[i].pwcsName);
        if (t[i].type == STGTY_STREAM) { IStream *r = NULL; char b[24]; ULONG c = 0; h = IStorage_OpenStream(s, t[i].pwcsName, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &r); if (h) ADD("=error_%08lX", (unsigned long)h); else { r->lpVtbl->Read(r, b, 10, &c); b[c] = 0; if (t[i].cbSize.QuadPart > 10) ADD("=%s..%lu", b, (ULONG)t[i].cbSize.QuadPart); else ADD("=%s", b); IStream_Release(r); } }
        else if (depth > 6) ADD("{...}");
        else { IStorage *r = NULL; h = IStorage_OpenStorage(s, t[i].pwcsName, NULL, g_tr ? STGM_READ | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED : RW, NULL, 0, &r); if (h) h = IStorage_OpenStorage(s, t[i].pwcsName, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &r); if (h) ADD("{%s}", h == STG_E_ACCESSDENIED ? "is_open" : "error"); else { ADD("{"); tree(r, o, size, depth + 1); ADD("}"); IStorage_Release(r); } }
        CoTaskMemFree(t[i].pwcsName);
    }
}
static WCHAR *fresh(WCHAR *f, const WCHAR *what) { static int k; WCHAR n[40]; _snwprintf(n, 40, L"%ls%d_%lu", what, ++k, GetTickCount()); return path_in(f, n); }
static void grp_storage(int arg)
{
    static const char *const cn[] = { "P-A.CopyTo(P)", "P-A.CopyTo(P).exclude_A", "P-A.CopyTo(P).exclude_streams", "P-Q.CopyTo(root).Q_holds_a_stream_P", "root-M.CopyTo(root).M_holds_x_and_M", "P.MoveElementTo(own_stream,root,P).COPY", "P.MoveElementTo(own_stream,root,P).MOVE", "P.MoveElementTo(own_storage,root,P).COPY", "P.MoveElementTo(own_storage,root,P).MOVE",
        "P.MoveElementTo(own_stream,P,own_stream).COPY", "P.MoveElementTo(own_stream,P,own_stream).MOVE", "P.MoveElementTo(own_storage,P,own_storage).COPY", "P.MoveElementTo(own_storage,P,own_storage).MOVE", "P.MoveElementTo(own_stream,P,other).COPY", "P.MoveElementTo(own_storage,P,other).COPY", "P-A.CopyTo(P-A-C)", "P-A.CopyTo(itself)", "P-A.CopyTo(P-X).an_ordinary_copy", "root.CopyTo(P)" };
    static const char *const dn[] = { "own", "forwarding_target", "forwarding_source", "both_forwarding" }; int c, d, m; (void)arg; CoInitialize(NULL); w_part = 0;
    for (m = 0; m < 2; m++) for (d = 0; d < 4; d++) for (c = 0; c < 19; c++) {
        WCHAR f[MAX_PATH]; IStorage *root = NULL, *p, *a, *src = NULL, *dst = NULL, *hold[6] = { 0 }; int nh = 0, i; HRESULT h; char o[2500] = ""; LONGLONG ret; DWORD x; static WCHAR ex_[] = L"A"; LPOLESTR snb[2]; ULONG w;
        if (!CASE("%s.%s.%s", m ? "transacted" : "direct", dn[d], cn[c])) continue;
        snb[0] = ex_; snb[1] = NULL; w_calls = 0; g_tr = 0;
        h = StgCreateDocfile(fresh(f, L"d"), RW | STGM_CREATE, 0, &root); if (h) { SKIPROW("no_docfile"); continue; }
        p = newsub(root, L"P"); a = newsub(p, L"A"); TEXT_(a, L"A", "stream_A"); TEXT_(a, L"B", "stream_B"); if (c == 15) IStorage_Release(newsub(a, L"C")); IStorage_Release(a); IStorage_Release(newsub(p, L"X"));
        if (c == 3) { a = newsub(p, L"Q"); TEXT_(a, L"P", "from_Q"); IStorage_Release(a); }
        if (c >= 5) { TEXT_(p, L"own_stream", "own"); a = newsub(p, L"own_storage"); TEXT_(a, L"in", "inner"); IStorage_Release(a); }
        IStorage_Release(p);
        if (c == 4) { p = newsub(root, L"M"); TEXT_(p, L"x", "x_of_M"); a = newsub(p, L"M"); TEXT_(a, L"x", "x_of_M-M"); IStorage_Release(a); IStorage_Release(p); }
        IStorage_Release(root); root = NULL;
        g_tr = m ? STGM_TRANSACTED : 0; h = StgOpenStorage(f, NULL, RW | g_tr, NULL, 0, &root); if (h) { SKIPROW("not_opened_again"); continue; }
        p = c == 4 ? sub(root, L"M") : sub(root, L"P"); hold[nh++] = p;
        switch (c) {
        case 0: case 1: case 2: src = sub(p, L"A"); hold[nh++] = src; dst = p; break;
        case 3: src = sub(p, L"Q"); hold[nh++] = src; dst = root; break;
        case 4: case 5: case 6: case 7: case 8: src = p; dst = root; break;
        case 15: src = sub(p, L"A"); hold[nh++] = src; dst = sub(src, L"C"); hold[nh++] = dst; break;
        case 16: src = sub(p, L"A"); hold[nh++] = src; dst = src; break;
        case 17: src = sub(p, L"A"); hold[nh++] = src; dst = sub(p, L"X"); hold[nh++] = dst; break;
        case 18: src = root; dst = p; break;
        default: src = p; dst = p; break;
        }
        if (!src || !dst) { SKIPROW("setup"); continue; }
        if (d & 1) { IStorage_AddRef(dst); dst = wrap(dst); }
        if (d & 2) { IStorage_AddRef(src); src = wrap(src); }
        if (c < 5 || c > 14) CALL(IStorage_CopyTo(src, c == 2 ? 1 : 0, c == 2 ? &IID_IStream : NULL, c == 1 ? snb : NULL, dst));
        else { int storage = c < 13 ? (c - 5) & 2 : c == 14, move = c < 13 && ((c - 5) & 1); const WCHAR *n = storage ? L"own_storage" : L"own_stream"; CALL(IStorage_MoveElementTo(src, n, dst, c < 9 ? L"P" : c < 13 ? n : L"other", move ? STGMOVE_MOVE : STGMOVE_COPY)); }
        ret = g_ret; x = g_exc; if (d & 1) IStorage_Release(dst);
        if (d & 2) IStorage_Release(src);
        if (w_calls > w_cap) SAY("STOPPED_after_%d_creations ", w_cap);
        if (m) { SAY("Commit"); for (i = nh - 1; i >= 0; i--) SAY("=%lX", (unsigned long)IStorage_Commit(hold[i], STGC_DEFAULT)); }
        for (i = nh - 1; i >= 0; i--) if ((w = IStorage_Release(hold[i])) != 0) SAY(" references_left=%lu", w);
        SAY(" tree: "); tree(root, o, sizeof o, 0); if (m) SAY(" root_Commit=%lX", (unsigned long)IStorage_Commit(root, STGC_DEFAULT));
        IStorage_Release(root); g_tr = 0; root = NULL; h = StgOpenStorage(f, NULL, RW, NULL, 0, &root); SAY(" opened_again: ");
        if (h) SAY("error_%08lX", (unsigned long)h); else { char q[1200] = "", *z; tree(root, q, sizeof q, 0); z = strstr(o, " tree: "); if (z && !m && !strncmp(z + 7, q, strlen(q))) SAY("the_same"); else SAY("%s", q); IStorage_Release(root); }
        g_ret = ret; g_exc = x; ROWST("%s", o[0] == ' ' ? o + 1 : o); DeleteFileW(f);
    }
}
static void grp_half(int arg)
{
    static const char *const cn[] = { "MoveElementTo(stream).MOVE", "MoveElementTo(stream).COPY", "MoveElementTo(storage).MOVE", "MoveElementTo(storage).COPY", "CopyTo" }, *const pn[] = { "all_of_each_write", "half_of_each_write_and_S_OK", "nothing_and_S_OK", "half_and_STG_E_MEDIUMFULL" }; static char big[20000]; int c, k; (void)arg; CoInitialize(NULL); memset(big, 'b', sizeof big);
    for (k = 0; k < 4; k++) for (c = 0; c < 5; c++) if (CASE("%s.target_takes_%s", cn[c], pn[k])) {
        WCHAR f[MAX_PATH], g[MAX_PATH]; IStorage *from = NULL, *to = NULL, *a, *w; char o[900] = ""; LONGLONG ret; DWORD x; g_tr = 0; w_calls = 0; w_part = 0; StgCreateDocfile(fresh(f, L"f"), RW | STGM_CREATE, 0, &from); StgCreateDocfile(fresh(g, L"t"), RW | STGM_CREATE, 0, &to); if (!from || !to) { SKIPROW("no_docfile"); continue; }
        newstream(from, L"stream", big, sizeof big); a = newsub(from, L"storage"); newstream(a, L"in", big, sizeof big); IStorage_Release(a); IStorage_AddRef(to); w = wrap(to); w_part = k;
        if (c == 4) CALL(IStorage_CopyTo(from, 0, NULL, NULL, w)); else CALL(IStorage_MoveElementTo(from, c < 2 ? L"stream" : L"storage", w, L"new", c & 1 ? STGMOVE_COPY : STGMOVE_MOVE));
        ret = g_ret; x = g_exc; IStorage_Release(w); w_part = 0; SAY("source: "); tree(from, o, sizeof o, 0); SAY(" target: "); tree(to, o, sizeof o, 0); IStorage_Release(from); IStorage_Release(to); g_ret = ret; g_exc = x; ROWST("%s", o);
    }
}

/* ==== 249 ==== */
#define N 200000
static BYTE pat(ULONG i) { return (BYTE)(i * 31 + (i >> 8) * 7); }
static BYTE model[500000], real_[500000];
#define VT_(o, i, ...) ((HRESULT (STDMETHODCALLTYPE *)(void *, __VA_ARGS__))(*(void ***)(o))[i])
typedef struct { void *keep, *base; IStream *s; } Src;       /* base: what a second stream over the same data is made of */
static PF(HRESULT, (WINAPI *over_ras))(IUnknown *, const GUID *, void **); static PF(HRESULT, (WINAPI *over_mf))(void *, IStream **);
static int mk_stream(int kind, Src *r, char *why)
{
    IStream *s = NULL; HRESULT h = E_FAIL; WCHAR f[MAX_PATH]; HMODULE m; memset(r, 0, sizeof *r); fresh(f, L"s");
    switch (kind) {
    case 0: { IStorage *g = NULL; h = StgCreateDocfile(f, RW | STGM_CREATE, 0, &g); if (!h) h = IStorage_CreateStream(g, L"s", RW | STGM_CREATE, 0, 0, &s); r->keep = g; break; }
    case 1: { HGLOBAL g; h = CreateStreamOnHGlobal(NULL, TRUE, &s); if (!h && !GetHGlobalFromStream(s, &g)) r->base = g; break; }
    case 2: { PF(IStream *, (WINAPI *mk))(const BYTE *, UINT); m = LoadLibraryW(L"shlwapi.dll"); mk = GET(m, "SHCreateMemStream"); if (!mk) mk = GET(m, MAKEINTRESOURCEA(12)); s = mk ? mk(NULL, 0) : NULL; h = s ? S_OK : E_FAIL; break; }
    case 3: { PF(HRESULT, (WINAPI *mk))(const WCHAR *, DWORD, DWORD, BOOL, IStream *, IStream **); m = LoadLibraryW(L"shlwapi.dll"); mk = GET(m, "SHCreateStreamOnFileEx"); h = mk ? mk(f, STGM_READWRITE | STGM_CREATE, FILE_ATTRIBUTE_NORMAL, TRUE, NULL, &s) : E_NOTIMPL; break; }
    case 4: { PF(HRESULT, (WINAPI *ro))(int); PF(HRESULT, (WINAPI *cs))(const WCHAR *, UINT, void **); PF(HRESULT, (WINAPI *ai))(void *, void **); void *str = NULL; IUnknown *u = NULL; HMODULE c = LoadLibraryW(L"combase.dll"); static const WCHAR cn[] = L"Windows.Storage.Streams.InMemoryRandomAccessStream";
        m = LoadLibraryW(L"shcore.dll"); over_ras = m ? GET(m, "CreateStreamOverRandomAccessStream") : NULL; ro = GET(c, "RoInitialize"); cs = GET(c, "WindowsCreateString"); ai = GET(c, "RoActivateInstance"); if (!over_ras || !ro || !cs || !ai) break; ro(1); h = cs(cn, (UINT)wcslen(cn), &str); if (!h) h = ai(str, (void **)&u); if (!h) h = over_ras(u, &IID_IStream, (void **)&s); r->base = u; break; }
    case 5: { PF(HRESULT, (WINAPI *mk))(void *, void *, ULONG, char *, char *, IStream **); char a[MAX_PATH]; m = LoadLibraryW(L"mapi32.dll"); mk = m ? GET(m, "OpenStreamOnFile") : NULL; if (!mk && m) mk = GET(m, "OpenStreamOnFile@24"); if (!mk) { strcpy(why, "no_OpenStreamOnFile_in_mapi32"); return 0; } WideCharToMultiByte(CP_ACP, 0, f, -1, a, MAX_PATH, NULL, NULL); h = mk(GET(m, "MAPIAllocateBuffer"), GET(m, "MAPIFreeBuffer"), STGM_CREATE | STGM_READWRITE, a, NULL, &s); break; }
    case 7: { static const GUID cls = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } }, iid = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } }; void *fac = NULL; IStream *in = NULL; h = CoCreateInstance(&cls, NULL, CLSCTX_INPROC_SERVER, &iid, &fac); if (!h) h = VT_(fac, 14, IStream **)(fac, &s); if (!h) h = CreateStreamOnHGlobal(NULL, TRUE, &in); if (!h) h = VT_(s, 14, IStream *)(s, in); break; }
    case 8: { static const GUID cls = { 0x715d9c59, 0x4442, 0x11d2, { 0x96, 0x05, 0x00, 0xc0, 0x4f, 0x8e, 0xe6, 0x28 } }, iid = { 0x12e3cca9, 0x7518, 0x44c5, { 0xa5, 0xe7, 0xba, 0x5a, 0x79, 0xcb, 0x92, 0x9e } }, text = { 0x7ceef9f9, 0x3d13, 0x11d2, { 0x9e, 0xe7, 0x00, 0xc0, 0x4f, 0x79, 0x73, 0x96 } }; IStream *in = NULL; h = CoCreateInstance(&cls, NULL, CLSCTX_INPROC_SERVER, &iid, (void **)&s); if (!h) h = CreateStreamOnHGlobal(NULL, TRUE, &in); if (!h) h = VT_(s, 15, IStream *, const GUID *, const void *)(s, in, &text, NULL); break; }
    case 9: { PF(HRESULT, (WINAPI *mk))(IStream **); m = LoadLibraryW(L"inetcomm.dll"); mk = m ? GET(m, "MimeOleCreateVirtualStream") : NULL; if (!mk) { strcpy(why, "no_MimeOleCreateVirtualStream"); return 0; } h = mk(&s); break; }
    case 10: case 11: { PF(HRESULT, (WINAPI *of))(const WCHAR *, DWORD, const GUID *, void **); PF(HRESULT, (WINAPI *os))(IStream *, int, const GUID *, void **); PF(HRESULT, (WINAPI *mk))(const WCHAR *, DWORD, DWORD, BOOL, IStream *, IStream **); static const GUID ras = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } }; IUnknown *u = NULL; IStream *in = NULL;
        m = LoadLibraryW(L"shcore.dll"); over_ras = m ? GET(m, "CreateStreamOverRandomAccessStream") : NULL; of = m ? GET(m, "CreateRandomAccessStreamOnFile") : NULL; os = m ? GET(m, "CreateRandomAccessStreamOverStream") : NULL; mk = GET(LoadLibraryW(L"shlwapi.dll"), "SHCreateStreamOnFileEx"); if (!over_ras || !of || !os || !mk) break; { HANDLE e = CreateFileW(f, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(e); }
        if (kind == 10) h = of(f, 1 /* ReadWrite */, &ras, (void **)&u); else { h = mk(f, STGM_READWRITE, FILE_ATTRIBUTE_NORMAL, FALSE, NULL, &in); if (!h) h = os(in, 0, &ras, (void **)&u); } if (!h) h = over_ras(u, &IID_IStream, (void **)&s); r->base = u; break; }
    default: { PF(HRESULT, (WINAPI *st))(ULONG, DWORD); PF(HRESULT, (WINAPI *tf))(int, int, int, const WCHAR *, void **); void *bs = NULL; m = LoadLibraryW(L"mfplat.dll"); if (!m) break; st = GET(m, "MFStartup"); tf = GET(m, "MFCreateFile"); over_mf = GET(m, "MFCreateStreamOnMFByteStream"); if (!st || !tf || !over_mf) break; st(MF_VERSION, 0); h = tf(3 /* MF_ACCESSMODE_READWRITE */, 4 /* MF_OPENMODE_DELETE_IF_EXIST */, 0, f, &bs); if (!h) h = over_mf(bs, &s); r->base = bs; break; }
    }
    r->s = s; if (h || !s) { sprintf(why, "create_%08lX", (unsigned long)h); return 0; }
    return 1;
}
static ULONG at(IStream *s) { LARGE_INTEGER z; ULARGE_INTEGER p; z.QuadPart = 0; p.QuadPart = 0x1440; IStream_Seek(s, z, STREAM_SEEK_CUR, &p); return (ULONG)p.QuadPart; }
static void go(IStream *s, ULONG n) { LARGE_INTEGER z; z.QuadPart = n; IStream_Seek(s, z, STREAM_SEEK_SET, NULL); }
static void grp_stream(int arg)     /* arg 1: the streams of other DLLs; OpenStreamOnFile last, onto itself it never ends on Windows */
{
    static const char *const kn[] = { "docfile", "HGLOBAL", "SHCreateMemStream", "SHCreateStreamOnFileEx", "CreateStreamOverRandomAccessStream", "OpenStreamOnFile", "MFCreateStreamOnMFByteStream", "IWICStream", "ISpStream", "MimeOleCreateVirtualStream", "over_CreateRandomAccessStreamOnFile", "over_CreateRandomAccessStreamOverStream(SHCreateStreamOnFileEx)" };
    static const struct { const char *n; int to_what; ULONG from, to, cb; } c[] = { { "itself.at_0.200000", 0, 0, 0, N }, { "itself.at_1000.30000", 0, 1000, 1000, 30000 }, { "itself.at_1000.200000", 0, 1000, 1000, N }, { "itself.at_the_end_minus_10.100", 0, N - 10, N - 10, 100 }, { "clone.1000_ahead.200000", 1, 0, 1000, N }, { "clone.1000_behind.200000", 1, 1000, 0, N }, { "clone.1000_ahead.30000", 1, 1000, 2000, 30000 }, { "clone.the_same_place.200000", 1, 0, 0, N },
        { "second_stream_over_the_data.the_same_place.200000", 3, 0, 0, N }, { "second_stream_over_the_data.1000_ahead.200000", 3, 0, 1000, N }, { "second_stream_over_the_data.1000_behind.200000", 3, 1000, 0, N }, { "another_stream.200000", 2, 0, 0, N } };     /* to_what: 0 itself, 1 a clone, 2 another stream, 3 a second one over the same data */
    static const int other[] = { 6, 7, 8, 9, 5 }, third[] = { 10, 11, 4, 3, 5 };     /* arg 2: run 20 */ int z, k, i; CoInitialize(NULL);
    for (z = 0; z < 5; z++) for (k = arg == 2 ? third[z] : arg ? other[z] : z, i = 0; i < 12; i++) if (!(k == 5 && c[i].to_what != 2) && CASE("%s.%s_bytes", kn[k], c[i].n)) {
        Src a, b; char why[60] = ""; IStream *s, *t; ULONG j, n = 0, first, len, right = 0, have, m, to, total; ULARGE_INTEGER cb, r, w; HRESULT h; STATSTG st; LONGLONG ret; DWORD ex; char o[600] = ""; static BYTE part[N];
        if (!mk_stream(k, &a, why)) { SKIPROW(why); continue; }
        t = s = a.s; for (j = 0; j < N; j++) model[j] = pat(j);
        h = s->lpVtbl->Write(s, model, N, &n); if (h || n != N) { SKIPROW("write"); continue; }
        if (c[i].to_what == 1) { t = NULL; h = IStream_Clone(s, &t); if (h || !t) { sprintf(why, "Clone_%08lX", (unsigned long)h); SKIPROW(why); continue; } }
        if (c[i].to_what == 2) { if (!mk_stream(k, &b, why)) { SKIPROW(why); continue; } t = b.s; }
        if (c[i].to_what == 3) { t = NULL; h = E_NOTIMPL; if (k == 1) { HGLOBAL g = NULL; h = GetHGlobalFromStream(s, &g); if (!h) h = CreateStreamOnHGlobal(g, FALSE, &t); } else if (k == 4 || k >= 10) h = over_ras(a.base, &IID_IStream, (void **)&t); else if (k == 6) h = over_mf(a.base, &t); if (h || !t) { sprintf(why, "no_second_stream_%08lX", (unsigned long)h); SKIPROW(why); continue; } }
        go(s, c[i].from); if (t != s) go(t, c[i].to);
        cb.QuadPart = c[i].cb; r.QuadPart = w.QuadPart = 0x1440; CALL(IStream_CopyTo(s, t, cb, &r, &w)); ret = g_ret; ex = g_exc; SAY("read=%lu written=%lu source_at=%lu target_at=%lu", (ULONG)r.QuadPart, (ULONG)w.QuadPart, at(s), at(t));
        memset(&st, 0, sizeof st); IStream_Stat(t, &st, STATFLAG_NONAME); len = (ULONG)st.cbSize.QuadPart; SAY(" size=%lu", len); go(t, 0); n = 0; if (len > sizeof real_) len = sizeof real_;
        while (n < len) { ULONG g = 0; h = t->lpVtbl->Read(t, real_ + n, len - n, &g); if (FAILED(h) || !g) break; n += g; }
        /* the content if all bytes were read before the first is written */
        have = N - c[i].from; m = c[i].cb < have ? c[i].cb : have; memcpy(part, model + c[i].from, m); to = c[i].to_what ? c[i].to : c[i].from + m; memcpy(model + to, part, m); total = c[i].to_what == 2 ? m : to + m > N ? to + m : N;
        for (first = 0; first < n && first < total && model[first] == real_[first]; first++) { }
        for (j = 0; j < n && j < total; j++) right += model[j] == real_[j];
        if (total == n && right == n) SAY(" content=as_if_all_was_read_first"); else { ULONG v = 2166136261u; for (j = 0; j < n; j++) v = (v ^ real_[j]) * 16777619u; SAY(" content=DIFFERENT as_if_all_was_read_first_would_be=%lu_bytes right=%lu first_wrong=%lu hash=%08lX", total, right, first, v); }
        g_ret = ret; g_exc = ex; ROWST("%s", o); if (t != s) IStream_Release(t);
        IStream_Release(s); if (a.keep) IStorage_Release((IStorage *)a.keep);
    }
}

/* ==== 249, the full medium ==== */
typedef struct { ILockBytes l; LONG refs; BYTE *b; ULONG size, cap; int refused; } Mem;
static HRESULT STDMETHODCALLTYPE l_q(ILockBytes *t, REFIID r, void **v) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ILockBytes)) { ((Mem *)t)->refs++; *v = t; return S_OK; } *v = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE l_add(ILockBytes *t) { return (ULONG)++((Mem *)t)->refs; }
static ULONG STDMETHODCALLTYPE l_rel(ILockBytes *t) { return (ULONG)--((Mem *)t)->refs; }
static HRESULT STDMETHODCALLTYPE l_read(ILockBytes *t, ULARGE_INTEGER a, void *v, ULONG n, ULONG *g) { Mem *m = (Mem *)t; ULONG c = a.QuadPart >= m->size ? 0 : n < m->size - (ULONG)a.QuadPart ? n : m->size - (ULONG)a.QuadPart; memcpy(v, m->b + a.QuadPart, c); if (g) *g = c; return S_OK; }
static HRESULT STDMETHODCALLTYPE l_write(ILockBytes *t, ULARGE_INTEGER a, const void *v, ULONG n, ULONG *g)
{
    Mem *m = (Mem *)t; if (g) *g = 0;
    if (a.QuadPart + n > m->cap) { m->refused++; return STG_E_MEDIUMFULL; }
    if (a.QuadPart + n > m->size) { memset(m->b + m->size, 0, (size_t)(a.QuadPart + n - m->size)); m->size = (ULONG)a.QuadPart + n; }
    memcpy(m->b + a.QuadPart, v, n); if (g) *g = n;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE l_flush(ILockBytes *t) { (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE l_size(ILockBytes *t, ULARGE_INTEGER a) { Mem *m = (Mem *)t; if (a.QuadPart > m->cap) { m->refused++; return STG_E_MEDIUMFULL; } if (a.QuadPart > m->size) memset(m->b + m->size, 0, (size_t)(a.QuadPart - m->size)); m->size = (ULONG)a.QuadPart; return S_OK; }
static HRESULT STDMETHODCALLTYPE l_lock(ILockBytes *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD k) { (void)t; (void)a; (void)b; (void)k; return STG_E_INVALIDFUNCTION; }
static HRESULT STDMETHODCALLTYPE l_stat(ILockBytes *t, STATSTG *s, DWORD f) { (void)f; memset(s, 0, sizeof *s); s->type = STGTY_LOCKBYTES; s->cbSize.QuadPart = ((Mem *)t)->size; s->grfMode = RW; return S_OK; }
static ILockBytesVtbl l_vt = { l_q, l_add, l_rel, l_read, l_write, l_flush, l_size, l_lock, l_lock, l_stat };
#define ROOM 0x400000
static void bytes_tree(Mem *m, char *o, size_t size)     /* what a program finds that opens a copy of the bytes now */
{
    Mem c = *m; IStorage *r = NULL; HRESULT h; size_t l; DWORD keep = g_tr; c.b = calloc(1, ROOM); memcpy(c.b, m->b, m->size); c.cap = ROOM; c.refs = 1; g_tr = 0;
    h = StgOpenStorageOnILockBytes(&c.l, NULL, RW, NULL, 0, &r); if (h) ADD("cannot_be_opened_%08lX", (unsigned long)h); else { tree(r, o, size, 0); IStorage_Release(r); }
    g_tr = keep; free(c.b);
}
static void grp_full(int arg)
{
    static const char *const rn[] = { "direct_root", "transacted_root" }, *const wn[] = { "new_stream_of_20000", "old_stream_written_over_20000", "small_stream_of_100", "new_stream_and_one_deleted" }, *const fn[] = { "DEFAULT", "OVERWRITE", "CONSOLIDATE" }; static const DWORD fl[] = { STGC_DEFAULT, STGC_OVERWRITE, 8 }, room[] = { 0, 4096 }; int r_, w_, f_, q; (void)arg; CoInitialize(NULL);
    for (r_ = 0; r_ < 2; r_++) for (w_ = 0; w_ < 4; w_++) for (f_ = 0; f_ < 3; f_++) for (q = 0; q < 2; q++) if (CASE("%s.%s.STGC_%s.room_%lu", rn[r_], wn[w_], fn[f_], room[q])) {
        static Mem m; static char big[20000]; IStorage *root = NULL, *s = NULL; IStream *t = NULL; HRESULT h; char o[1500] = ""; ULONG n = 0; LONGLONG ret; DWORD x; memset(&m, 0, sizeof m); m.l.lpVtbl = &l_vt; m.refs = 1; m.b = calloc(1, ROOM); m.cap = ROOM; g_tr = 0;
        h = StgCreateDocfileOnILockBytes(&m.l, RW | STGM_CREATE, 0, &root); if (h) { SKIPROW("no_docfile"); continue; }
        s = newsub(root, L"S"); memset(big, 'o', sizeof big); newstream(s, L"old", big, sizeof big); TEXT_(s, L"gone", "gone"); IStorage_Release(s); IStorage_Release(root); memset(big, 'n', sizeof big);
        s = root = NULL; h = StgOpenStorageOnILockBytes(&m.l, NULL, RW | (r_ ? STGM_TRANSACTED : 0), NULL, 0, &root); if (!h) h = IStorage_OpenStorage(root, L"S", NULL, RW | STGM_TRANSACTED, NULL, 0, &s); if (h || !s) { SKIPROW("not_opened"); continue; }
        if (w_ == 1) h = IStorage_OpenStream(s, L"old", NULL, RW, 0, &t); else h = IStorage_CreateStream(s, L"new", RW | STGM_CREATE, 0, 0, &t);
        if (!h) { h = t->lpVtbl->Write(t, big, w_ == 2 ? 100 : 20000, &n); IStream_Release(t); }
        SAY("write=%lX:%lu", (unsigned long)h, n); if (w_ == 3) SAY(" delete=%lX", (unsigned long)IStorage_DestroyElement(s, L"gone"));
        m.cap = m.size + room[q]; m.refused = 0; CALL(IStorage_Commit(s, fl[f_])); ret = g_ret; x = g_exc; if (r_) SAY(" root_Commit=%lX", (unsigned long)IStorage_Commit(root, fl[f_]));
        SAY(" refused=%s bytes_now: ", m.refused ? "yes" : "no"); bytes_tree(&m, o, sizeof o); SAY(" open_storage_now: "); tree(s, o, sizeof o, 0);
        m.cap = ROOM; SAY(" second_Commit_with_room=%lX", (unsigned long)IStorage_Commit(s, STGC_DEFAULT)); if (r_) SAY(" root=%lX", (unsigned long)IStorage_Commit(root, STGC_DEFAULT));
        IStorage_Release(s); IStorage_Release(root); SAY(" after_Release: "); bytes_tree(&m, o, sizeof o); g_ret = ret; g_exc = x; ROWST("%s", o); free(m.b);
    }
}
#ifndef Q218_PART     /* sweep256_oracle.c takes the storages */
static const Group groups[] = { { "stream3", grp_stream, 2, 0, 40000 } };
static const Group groups_run18[] = { { "copies_env", grp_env, 0, 0, 5000 }, { "storage", grp_storage, 0, 0, 30000 }, { "half", grp_half, 0, 0, 5000 }, { "stream", grp_stream, 0, 0, 15000 }, { "stream2", grp_stream, 1, 0, 15000 }, { "full", grp_full, 0, 0, 20000 } };
int main(int argc, char **argv) { (void)groups_run18; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440copies"); }
#endif

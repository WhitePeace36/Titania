/*
 * sweep256_oracle.c - suite "q1440copies2": question 320 with its addition, ole32 storages while they are copied into a program's own IStorage.
 *   inside  (a) (e) A.CopyTo without storages into an object that forwards to A's own child, or to A itself; its Stat is A's or its own
 *   during  (b) (d) another thread uses the source, its elements and its parent while CopyTo waits inside the program's object
 *   ended   (c) (d) the same after the copying thread was ended there by TerminateThread
 * The wrapper: sweep218_oracle.c. Frame and output: see q1440.h.
 */
#define Q218_PART
#include "sweep218_oracle.c"
static HRESULT STDMETHODCALLTYPE v_ownstat(IStorage *t, STATSTG *s, DWORD f) { (void)t; (void)f; memset(s, 0, sizeof *s); s->type = STGTY_STORAGE; return S_OK; }
static void name_class(IStorage *s, const char *n, char *o, size_t size) { STATSTG t; size_t l = strlen(o); memset(&t, 0, sizeof t); if (!s || IStorage_Stat(s, &t, STATFLAG_NONAME)) snprintf(o + l, size - l, " %s:no_Stat", n); else snprintf(o + l, size - l, " %s:class=%lX", n, (unsigned long)t.clsid.Data1); }
static const CLSID mark_ = { 0x1440, 0, 0, { 1 } };
static IStorage *docfile_(void) { WCHAR f[MAX_PATH]; IStorage *r = NULL; StgCreateDocfile(fresh(f, L"c"), RW | STGM_CREATE, 0, &r); return r; }
static void grp_inside(int arg)
{
    static const char *const to[] = { "the_child_itself", "a_wrapper_of_the_child", "a_wrapper_of_the_child_with_its_own_Stat", "itself", "a_wrapper_of_itself", "a_wrapper_of_itself_with_its_own_Stat" }, *const ex[] = { "nothing_excluded", "without_storages", "without_streams" }; int k, e, tr; (void)arg;
    for (tr = 0; tr < 2; tr++) for (e = 0; e < 3; e++) for (k = 0; k < 6; k++) if (CASE("%s.%s.into_%s", tr ? "transacted" : "direct", ex[e], to[k])) {
        IStorage *root = docfile_(), *a, *b, *d; IID iid = e == 2 ? IID_IStream : IID_IStorage; char o[1500] = ""; LONGLONG r; IStorageVtbl vt = w_vt; vt.Stat = v_ownstat; g_tr = 0; w_calls = 0; w_part = 0; if (!root) { SKIPROW("no_docfile"); continue; }
        a = newsub(root, L"A"); TEXT_(a, L"s", "text"); b = newsub(a, L"child"); TEXT_(b, L"in", "inner"); IStorage_Release(b); IStorage_SetClass(a, &mark_); IStorage_Release(a); g_tr = tr ? STGM_TRANSACTED : 0; a = sub(root, L"A"); if (k < 3) b = sub(a, L"child"); else { b = a; IStorage_AddRef(b); }
        if (!a || !b) { SKIPROW("no_storages"); continue; } if (k % 3 == 0) d = b; else { d = wrap(b); if (k % 3 == 2) d->lpVtbl = &vt; }
        CALL(IStorage_CopyTo(a, e ? 1 : 0, e ? &iid : NULL, NULL, d)); r = g_ret; if (k < 3) name_class(b, "child", o, sizeof o); name_class(a, "A", o, sizeof o); if (d != b) IStorage_Release(d); else if (k < 3) IStorage_Release(b); SAY(" calls=%s A{", w_calls > w_cap ? "without_end" : "few"); tree(a, o, sizeof o, 0); SAY("}"); if (tr) { SAY(" commit=%08lX", (unsigned long)IStorage_Commit(a, 0)); } IStorage_Release(a); g_tr = 0; IStorage_Release(root); g_ret = r; ROWST("%s", o);
    }
}
/* ==== a target that stops in CreateStream or in the first Write ==== */
static HANDLE p_in, p_go; static int p_place; static volatile LONG p_once;
static void stop_here(int place) { if (place == p_place && !InterlockedExchange(&p_once, 1)) { SetEvent(p_in); WaitForSingleObject(p_go, 6000); } }
static IStreamVtbl ps_vt; static IStorageVtbl pw_vt;
static HRESULT STDMETHODCALLTYPE p_wr(IStream *t, const void *v, ULONG n, ULONG *g) { stop_here(1); return ST(t)->lpVtbl->Write(ST(t), v, n, g); }
static HRESULT STDMETHODCALLTYPE p_cs(IStorage *t, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStream **o) { HRESULT h; Half *x; stop_here(0); h = IStorage_CreateStream(SG(t), n, m, a, b, o); if (h) return h; x = calloc(1, sizeof *x); x->s.lpVtbl = &ps_vt; x->refs = 1; x->in = *o; *o = &x->s; return h; }
typedef struct { IStorage *root, *a, *d; HRESULT copy, op; int k; HANDLE t; IStream *s2; } Copy;
static DWORD WINAPI p_copy(void *p) { Copy *c = p; c->copy = IStorage_CopyTo(c->a, 0, NULL, NULL, c->d); return 0; }
enum { O_CREATESTREAM, O_CREATESTORAGE, O_SETCLASS, O_DESTROY_NEXT, O_DESTROY_COPIED, O_OPENREAD, O_READ_OPEN, O_STAT, O_COMMIT, O_RENAME, O_TIMES, O_PARENT_DESTROY, O_PARENT_CREATE, O_RELEASE_STREAM, N_OP };
static const char *const op_n[] = { "CreateStream", "CreateStorage", "SetClass", "DestroyElement_of_a_later_stream", "DestroyElement_of_the_stream_being_copied", "OpenStream_and_Read", "Read_of_an_open_stream", "Stat", "Commit", "RenameElement", "SetElementTimes", "parent.DestroyElement(source)", "parent.CreateStream", "Release_of_an_open_stream" };
static DWORD WINAPI p_op(void *p)
{
    Copy *c = p; IStream *s = NULL; IStorage *n = NULL; STATSTG st; char b[8]; ULONG g = 0; FILETIME ft = { 0x1440, 0x01D00000 }; HRESULT h = 0; memset(&st, 0, sizeof st); switch (c->k) {
    case O_CREATESTREAM: h = IStorage_CreateStream(c->a, L"new", RW | STGM_CREATE, 0, 0, &s); if (!h) { s->lpVtbl->Write(s, "new", 3, NULL); IStream_Release(s); } break; case O_CREATESTORAGE: h = IStorage_CreateStorage(c->a, L"newstorage", RW | STGM_CREATE, 0, 0, &n); if (!h) IStorage_Release(n); break; case O_SETCLASS: h = IStorage_SetClass(c->a, &mark_); break;
    case O_DESTROY_NEXT: h = IStorage_DestroyElement(c->a, L"s3"); break; case O_DESTROY_COPIED: h = IStorage_DestroyElement(c->a, L"s1"); break; case O_OPENREAD: h = IStorage_OpenStream(c->a, L"s3", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s); if (!h) { h = s->lpVtbl->Read(s, b, 5, &g); IStream_Release(s); } break; case O_READ_OPEN: h = c->s2->lpVtbl->Read(c->s2, b, 5, &g); break; case O_STAT: h = IStorage_Stat(c->a, &st, STATFLAG_NONAME); break;
    case O_COMMIT: h = IStorage_Commit(c->a, 0); break; case O_RENAME: h = IStorage_RenameElement(c->a, L"s3", L"s9"); break; case O_TIMES: h = IStorage_SetElementTimes(c->a, L"c", NULL, NULL, &ft); break; case O_PARENT_DESTROY: h = IStorage_DestroyElement(c->root, L"A"); break; case O_PARENT_CREATE: h = IStorage_CreateStream(c->root, L"beside", RW | STGM_CREATE, 0, 0, &s); if (!h) IStream_Release(s); break; case O_RELEASE_STREAM: IStream_Release(c->s2); c->s2 = NULL; break; }
    c->op = h; return 0;
}
static int p_up(Copy *c, int k, int place, int tr)
{
    IStorage *b, *x; memset(c, 0, sizeof *c); c->k = k; c->copy = c->op = (HRESULT)0xDEAD1440; g_tr = 0; w_part = 0; w_calls = 0; p_place = place; p_once = 0; p_in = CreateEventW(NULL, TRUE, FALSE, NULL); p_go = CreateEventW(NULL, TRUE, FALSE, NULL); pw_vt = w_vt; pw_vt.CreateStream = p_cs; ps_vt = h_vt; ps_vt.Write = p_wr;
    c->root = docfile_(); b = docfile_(); if (!c->root || !b) return 0; x = newsub(c->root, L"A"); TEXT_(x, L"s1", "first"); TEXT_(x, L"s2", "second"); TEXT_(x, L"s3", "third"); IStorage_Release(newsub(x, L"c")); IStorage_Release(x); g_tr = tr ? STGM_TRANSACTED : 0; c->a = sub(c->root, L"A"); g_tr = 0; if (!c->a) return 0; c->d = wrap(b); c->d->lpVtbl = &pw_vt;
    if ((k == O_READ_OPEN || k == O_RELEASE_STREAM) && IStorage_CreateStream(c->a, L"open", RW | STGM_CREATE, 0, 0, &c->s2)) return 0; if (c->s2) { LARGE_INTEGER z; z.QuadPart = 0; c->s2->lpVtbl->Write(c->s2, "opened", 6, NULL); IStream_Seek(c->s2, z, STREAM_SEEK_SET, NULL); }
    c->t = CreateThread(NULL, 0, p_copy, c, 0, NULL); return WaitForSingleObject(p_in, 4000) == 0;
}
static void grp_during(int arg)
{
    int k, pl, tr; (void)arg; for (tr = 0; tr < 2; tr++) for (pl = 0; pl < 2; pl++) for (k = 0; k < N_OP; k++) if (CASE("%s.%s.%s", tr ? "transacted" : "direct", pl ? "the_copy_waits_in_Write" : "the_copy_waits_in_CreateStream", op_n[k])) {
        static Copy c; HANDLE t; char o[1500] = ""; int late; if (!p_up(&c, k, pl, tr)) { SAY("copy=%08lX", (unsigned long)c.copy); SKIPROW("the_copy_does_not_come_to_the_object"); NEXT_PROCESS(); } t = CreateThread(NULL, 0, p_op, &c, 0, NULL); late = WaitForSingleObject(t, 500) != 0; SAY("%s", late ? "waits_for_the_copy" : "at_once"); SetEvent(p_go); if (WaitForSingleObject(t, 3000)) { SAY(" never_ends"); g_ret = 0; g_exc = 0; ROWST("%s", o); NEXT_PROCESS(); } SAY(" result=%08lX", (unsigned long)c.op); if (WaitForSingleObject(c.t, 3000)) { SAY(" the_copy_never_ends"); g_ret = 0; g_exc = 0; ROWST("%s", o); NEXT_PROCESS(); }
        SAY(" CopyTo=%08lX", (unsigned long)c.copy); name_class(c.a, "source", o, sizeof o); SAY(" source{"); tree(c.a, o, sizeof o, 0); SAY("} target{"); tree(SG(c.d), o, sizeof o, 0); SAY("}"); g_ret = c.op; g_exc = 0; ROWST("%s", o); NEXT_PROCESS();
    }
}
static void grp_ended(int arg)
{
    int k, pl, tr; (void)arg; for (tr = 0; tr < 2; tr++) for (pl = 0; pl < 2; pl++) for (k = 0; k < N_OP; k++) if ((!pl || k < 5) && CASE("%s.%s.%s", tr ? "transacted" : "direct", pl ? "ended_in_Write" : "ended_in_CreateStream", op_n[k])) {
        static Copy c; HANDLE t; char o[1500] = ""; if (!p_up(&c, k, pl, tr)) { SAY("copy=%08lX", (unsigned long)c.copy); SKIPROW("the_copy_does_not_come_to_the_object"); NEXT_PROCESS(); } TerminateThread(c.t, 7); WaitForSingleObject(c.t, 2000); t = CreateThread(NULL, 0, p_op, &c, 0, NULL); if (WaitForSingleObject(t, 700)) SAY("never_ends"); else { SAY("result=%08lX", (unsigned long)c.op); name_class(c.a, "source", o, sizeof o); SAY(" source{"); tree(c.a, o, sizeof o, 0); SAY("}"); } g_ret = c.op; g_exc = 0; ROWST("%s", o); NEXT_PROCESS();
    }
}
#ifndef Q256_PART     /* sweep271_oracle.c takes the copies */
static const Group groups[] = { { "inside", grp_inside, 0, 0, 20000 }, { "during", grp_during, 0, 0, 35000 }, { "ended", grp_ended, 0, 0, 30000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; (void)grp_storage; (void)grp_half; (void)grp_stream; (void)grp_full; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440copies2"); }
#endif

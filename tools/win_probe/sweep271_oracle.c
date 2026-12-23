/*
 * sweep271_oracle.c - suite "q1440copies3" (W19-33d): what sweep256 left open about ole32 storages that are copied.
 *   refused  A.CopyTo into an element of A: the class and the state bits of the target afterwards, names left out, a target two floors below
 *   moved    another thread uses the source and its parent while MoveElementTo waits inside the program's object
 *   waits    does an apartment thread that waits for the copy dispatch messages and calls
 * Frame and output: see q1440.h.
 */
#define Q256_PART
#include "sweep256_oracle.c"
#pragma comment(lib, "user32.lib")

static void state_of(IStorage *s, const char *n, char *o, size_t size) { STATSTG t; size_t l = strlen(o); memset(&t, 0, sizeof t); if (!s || IStorage_Stat(s, &t, STATFLAG_NONAME)) snprintf(o + l, size - l, " %s:no_Stat", n); else snprintf(o + l, size - l, " %s:class=%lX,state=%lX", n, (unsigned long)t.clsid.Data1, (unsigned long)t.grfStateBits); }
static void grp_refused(int arg)
{
    static const char *const to[] = { "the_child", "the_grandchild", "a_child_beside_an_excluded_one" }, *const ex[] = { "nothing_excluded", "without_storages", "without_streams", "names:the_target", "names:every_element", "names:another_stream", "names:the_child", "names:the_target.without_streams" }, *const by[] = { "itself", "wrapper", "wrapper_with_its_own_Stat" };
    static WCHAR nc[] = L"child", ns[] = L"s", ng[] = L"grand", nx[] = L"xstream", nm[] = L"zother"; int e, k, w, tr; (void)arg;
    for (tr = 0; tr < 2; tr++) for (w = 0; w < 3; w++) for (k = 0; k < 3; k++) for (e = 0; e < 8; e++) if (CASE("%s.into_%s.%s.%s", tr ? "transacted" : "direct", to[k], by[w], ex[e])) {
        IStorage *root = docfile_(), *a, *b, *c, *t, *d; IID iid = e == 2 || e == 7 ? IID_IStream : IID_IStorage; char o[1800] = ""; LONGLONG r; DWORD x; IStorageVtbl vt = w_vt; LPOLESTR snb[6]; int n = 0; vt.Stat = v_ownstat; g_tr = 0; w_calls = 0; w_part = 0; if (!root) { SKIPROW("no_docfile"); continue; }
        a = newsub(root, L"A"); TEXT_(a, ns, "text"); TEXT_(a, nx, "more"); b = newsub(a, nc); TEXT_(b, L"in", "inner"); c = newsub(b, ng); TEXT_(c, L"deep", "deepest"); IStorage_Release(c); IStorage_Release(b); b = newsub(a, nm); TEXT_(b, L"o", "other"); IStorage_Release(b); IStorage_SetClass(a, &mark_); IStorage_SetStateBits(a, 0x1440, 0xFFFFFFFF); IStorage_Release(a);
        g_tr = tr ? STGM_TRANSACTED : 0; a = sub(root, L"A"); b = sub(a, nc); c = b ? sub(b, ng) : NULL; if (!a || !b || !c) { SKIPROW("no_storages"); continue; } t = k == 1 ? c : b;
        if (e == 3 || e == 7) snb[n++] = k == 1 ? ng : nc; if (e == 4) { snb[n++] = nc; snb[n++] = ns; snb[n++] = nx; snb[n++] = nm; } if (e == 5) snb[n++] = nx; if (e == 6) snb[n++] = nc; if (k == 2) snb[n++] = nm; snb[n] = NULL;
        if (!w) d = t; else { IStorage_AddRef(t); d = wrap(t); if (w == 2) d->lpVtbl = &vt; }
        CALL(IStorage_CopyTo(a, e == 1 || e == 2 || e == 7 ? 1 : 0, e == 1 || e == 2 || e == 7 ? &iid : NULL, n ? snb : NULL, d)); r = g_ret; x = g_exc; state_of(t, "target", o, sizeof o); state_of(a, "A", o, sizeof o); if (w) IStorage_Release(d); IStorage_Release(c); IStorage_Release(b); SAY(" calls=%s A{", w_calls > w_cap ? "without_end" : "few"); tree(a, o, sizeof o, 0); SAY("}"); IStorage_Release(a); g_tr = 0; IStorage_Release(root); g_ret = r; g_exc = x; ROWST("%s", o);
    }
}

/* ==== moved ==== */
static IStorageVtbl mv_vt; static DWORD mv_how;
static HRESULT STDMETHODCALLTYPE m_cd(IStorage *t, const OLECHAR *n, DWORD m, DWORD a, DWORD b, IStorage **o) { HRESULT h; stop_here(2); h = w_cd(t, n, m, a, b, o); if (!h) (*o)->lpVtbl = &pw_vt; return h; }
static DWORD WINAPI m_move(void *p) { Copy *c = p; c->copy = IStorage_MoveElementTo(c->root, L"A", c->d, L"B", mv_how); return 0; }
enum { M_DESTROY, M_OPEN, M_RENAME, M_CREATE_BESIDE, M_CREATE_SAME, M_DESTROY_OTHER, M_STAT, M_COMMIT, M_SECOND_MOVE, M_ENUM, N_MOP };
static const char *const mop_n[] = { "root.DestroyElement(source)", "root.OpenStorage(source)", "root.RenameElement(source)", "root.CreateStream(beside)", "root.CreateStorage(source).STGM_CREATE", "root.DestroyElement(another)", "root.Stat", "root.Commit", "root.MoveElementTo(source).a_second_time", "root.EnumElements" };
static IStorage *m_two;
static DWORD WINAPI m_op(void *p)
{
    Copy *c = p; HRESULT h = 0; IStorage *n = NULL; IStream *s = NULL; STATSTG st; IEnumSTATSTG *e = NULL;
    switch (c->k) { case M_DESTROY: h = IStorage_DestroyElement(c->root, L"A"); break; case M_OPEN: h = IStorage_OpenStorage(c->root, L"A", NULL, RW, NULL, 0, &n); break; case M_RENAME: h = IStorage_RenameElement(c->root, L"A", L"Z"); break; case M_CREATE_BESIDE: h = IStorage_CreateStream(c->root, L"beside", RW | STGM_CREATE, 0, 0, &s); break;
    case M_CREATE_SAME: h = IStorage_CreateStorage(c->root, L"A", RW | STGM_CREATE, 0, 0, &n); break; case M_DESTROY_OTHER: h = IStorage_DestroyElement(c->root, L"other"); break; case M_STAT: h = IStorage_Stat(c->root, &st, STATFLAG_NONAME); break; case M_COMMIT: h = IStorage_Commit(c->root, 0); break; case M_SECOND_MOVE: h = IStorage_MoveElementTo(c->root, L"A", m_two, L"C", STGMOVE_MOVE); break; default: h = IStorage_EnumElements(c->root, 0, NULL, 0, &e); }
    if (n) IStorage_Release(n); if (s) IStream_Release(s); if (e) IEnumSTATSTG_Release(e); c->op = h; return 0;
}
static int m_up(Copy *c, int k, int place)
{
    IStorage *b, *x; memset(c, 0, sizeof *c); c->k = k; c->copy = c->op = (HRESULT)0xDEAD1440; g_tr = 0; w_part = 0; w_calls = 0; p_place = place; p_once = 0; p_in = CreateEventW(NULL, TRUE, FALSE, NULL); p_go = CreateEventW(NULL, TRUE, FALSE, NULL); pw_vt = w_vt; pw_vt.CreateStream = p_cs; ps_vt = h_vt; ps_vt.Write = p_wr; mv_vt = pw_vt; mv_vt.CreateStorage = m_cd;
    c->root = docfile_(); b = docfile_(); m_two = docfile_(); if (!c->root || !b || !m_two) return 0; x = newsub(c->root, L"A"); TEXT_(x, L"s1", "first"); TEXT_(x, L"s2", "second"); IStorage_Release(newsub(x, L"c")); IStorage_Release(x); TEXT_(c->root, L"other", "other"); c->d = wrap(b); c->d->lpVtbl = &mv_vt; c->t = CreateThread(NULL, 0, m_move, c, 0, NULL); return WaitForSingleObject(p_in, 4000) == 0;
}
static void grp_moved(int arg)
{
    static const char *const pl[] = { "CreateStream", "Write", "CreateStorage" }; int k, p, m; (void)arg; for (m = 0; m < 2; m++) for (p = 0; p < 3; p++) for (k = 0; k < N_MOP; k++) if ((!m || p < 1) && CASE("%s.the_move_waits_in_%s.%s", m ? "STGMOVE_COPY" : "STGMOVE_MOVE", pl[p], mop_n[k])) {
        static Copy c; HANDLE t; char o[1500] = ""; int late; mv_how = m ? STGMOVE_COPY : STGMOVE_MOVE; if (!m_up(&c, k, p)) { SAY("move=%08lX", (unsigned long)c.copy); g_ret = 0; g_exc = 0; ROWST("the move does not come to the object: %s", o); NEXT_PROCESS(); }
        t = CreateThread(NULL, 0, m_op, &c, 0, NULL); late = WaitForSingleObject(t, 400) != 0; SAY("%s", late ? "waits_for_the_move" : "at_once"); SetEvent(p_go); if (WaitForSingleObject(t, 3000)) { SAY(" never_ends"); g_ret = 0; g_exc = 0; ROWST("%s", o); NEXT_PROCESS(); } SAY(" result=%08lX", (unsigned long)c.op); if (WaitForSingleObject(c.t, 3000)) { SAY(" the_move_never_ends"); g_ret = 0; g_exc = 0; ROWST("%s", o); NEXT_PROCESS(); }
        SAY(" MoveElementTo=%08lX root{", (unsigned long)c.copy); tree(c.root, o, sizeof o, 0); SAY("} target{"); tree(SG(c.d), o, sizeof o, 0); SAY("}"); g_ret = c.op; g_exc = 0; ROWST("%s", o); NEXT_PROCESS();
    }
}

/* ==== waits: the main thread is an apartment with a window; it waits in a method of the source while the copy stands ==== */
static volatile LONG v_post, v_sent, v_call, v_back, v_thread; static HWND v_w; static IStream *v_stm; static DWORD v_main;
static LRESULT CALLBACK v_proc(HWND w, UINT m, WPARAM a, LPARAM b) { if (m == WM_APP) { InterlockedCompareExchange(&v_post, v_back ? 2 : 1, 0); return 0; } if (m == WM_APP + 1) { InterlockedCompareExchange(&v_sent, v_back ? 2 : 1, 0); return 7; } return DefWindowProcW(w, m, a, b); }
static HRESULT STDMETHODCALLTYPE c_qi(IClassFactory *f, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) { *o = f; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE c_ref(IClassFactory *f) { (void)f; return 2; }
static HRESULT STDMETHODCALLTYPE c_new(IClassFactory *f, IUnknown *u, REFIID r, void **o) { (void)f; (void)u; (void)r; *o = NULL; return E_NOINTERFACE; }
static HRESULT STDMETHODCALLTYPE c_lock(IClassFactory *f, BOOL l) { (void)f; (void)l; InterlockedCompareExchange(&v_call, v_back ? 2 : 1, 0); return S_OK; }
static IClassFactoryVtbl c_vt = { c_qi, c_ref, c_ref, c_new, c_lock }; static IClassFactory c_o = { &c_vt };
static DWORD WINAPI v_caller(void *p) { IClassFactory *f = NULL; LARGE_INTEGER z; (void)p; CoInitializeEx(NULL, COINIT_MULTITHREADED); z.QuadPart = 0; IStream_Seek(v_stm, z, STREAM_SEEK_SET, NULL); if (!CoUnmarshalInterface(v_stm, &IID_IClassFactory, (void **)&f)) IClassFactory_LockServer(f, TRUE); return 0; }
static DWORD WINAPI v_sender(void *p) { DWORD_PTR r = 0; (void)p; SendMessageTimeoutW(v_w, WM_APP + 1, 0, 0, SMTO_NORMAL, 3000, &r); return 0; }
static DWORD WINAPI v_driver(void *p) { (void)p; Sleep(200); PostMessageW(v_w, WM_APP, 0, 0); CreateThread(NULL, 0, v_sender, NULL, 0, NULL); CreateThread(NULL, 0, v_caller, NULL, 0, NULL); Sleep(800); v_thread = (v_post == 1) | (v_sent == 1) << 1 | (v_call == 1) << 2 | 8; SetEvent(p_go); return 0; }
static void grp_waits(int arg)
{
    static const int ops[] = { O_PARENT_DESTROY, O_CREATESTREAM, O_STAT, O_OPENREAD, O_SETCLASS, -1 }; int i, m; (void)arg;
    for (m = 0; m < 2; m++) for (i = 0; i < 6; i++) if (CASE("a_thread_%s.waits_in_%s", m ? "of_the_MTA" : "of_a_STA", ops[i] < 0 ? "WaitForSingleObject_for_comparison" : op_n[ops[i]])) {
        static Copy c; char o[600] = ""; WNDCLASSW wc; MSG g; HRESULT h; DWORD t0; memset(&wc, 0, sizeof wc); wc.lpfnWndProc = v_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q1440sta"; RegisterClassW(&wc); h = CoInitializeEx(NULL, m ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED); (void)h; v_main = GetCurrentThreadId();
        v_w = CreateWindowExW(0, L"q1440sta", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL); CreateStreamOnHGlobal(NULL, TRUE, &v_stm); CoMarshalInterface(v_stm, &IID_IClassFactory, (IUnknown *)&c_o, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        if (!p_up(&c, ops[i] < 0 ? O_STAT : ops[i], 0, 0)) { SKIPROW("the_copy_does_not_come_to_the_object"); NEXT_PROCESS(); } CreateThread(NULL, 0, v_driver, NULL, 0, NULL); t0 = GetTickCount(); if (ops[i] < 0) WaitForSingleObject(p_go, 5000); else p_op(&c); t0 = GetTickCount() - t0; InterlockedExchange(&v_back, 1);
        SAY("%s; while it waited: posted message %s, sent message %s, COM call %s", t0 > 500 ? "it waited" : "it did not wait", v_post == 1 ? "dispatched" : "not", v_sent == 1 ? "handled" : "not", v_call == 1 ? "handled" : "not"); t0 = GetTickCount(); while (GetTickCount() - t0 < 400) { while (PeekMessageW(&g, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&g); Sleep(5); }
        SAY("; afterwards with a message loop: %ld %ld %ld (1 while waiting, 2 afterwards)", v_post, v_sent, v_call); WaitForSingleObject(c.t, 2000); SAY("; CopyTo=%08lX", (unsigned long)c.copy); g_ret = ops[i] < 0 ? 0 : c.op; g_exc = 0; ROWST("%s", o); NEXT_PROCESS();
    }
}
static const Group groups[] = { { "refused", grp_refused, 0, 0, 25000 }, { "moved", grp_moved, 0, 0, 40000 }, { "waits", grp_waits, 0, 0, 20000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; (void)grp_storage; (void)grp_half; (void)grp_stream; (void)grp_full; (void)grp_inside; (void)grp_during; (void)grp_ended; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440copies3"); }

/*
 * sweep223_oracle.c - suite "q1440own": question 270 and the exception handler chain (SEHCH-1).
 *   own      270  SafeArrayDestroyData, Destroy, Redim and CopyData for four objects in a descriptor the program built itself
 *   chain         the records at fs:[0] of a 32-bit program: main thread, new threads, callbacks, window procedures, hooks, handlers:
 *                 how many, the module each handler lies in, and how the chain ends (64-bit: whether the TEB field is zero)
 * Frame and output: see q1440.h; the objects are those of sweep191_oracle.c.
 */
#define Q_PART
#include "sweep191_oracle.c"
#include <process.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "advapi32.lib")
#endif

/* ==== 270 ==== */
static void grp_own(int arg)
{
    static const char *const kn[] = { "VT_UNKNOWN", "VT_DISPATCH", "VT_VARIANT.of_VT_UNKNOWN", "VT_VARIANT.of_VT_DISPATCH" }, *const fn[] = { "SafeArrayDestroyData", "SafeArrayDestroy", "SafeArrayRedim_to_2", "SafeArrayRedim_to_6", "SafeArrayRedim_to_0", "SafeArrayCopyData_over_it", "SafeArrayPutElement(1)" }, *const mn[] = { "own_memory", "own_memory.FADF_AUTO", "own_memory.FADF_STATIC", "own_memory.FADF_EMBEDDED", "own_memory.no_type_flag", "SafeArrayAllocDescriptor", "SafeArrayAllocDescriptorEx" }; int f, i, m; (void)arg;
    for (m = 0; m < 7; m++) for (g_kind = 0; g_kind < 4; g_kind++) for (f = 0; f < 7; f++) {
        static BYTE mem[16 + sizeof(SAFEARRAY)]; SAFEARRAY *s = (SAFEARRAY *)(mem + 16), *o = NULL; HRESULT h; LONG ix = 1; SAFEARRAYBOUND b = { 2, 0 }; VARTYPE vt = g_kind == 0 ? VT_UNKNOWN : g_kind == 1 ? VT_DISPATCH : VT_VARIANT; WORD fl = (WORD)(g_kind == 0 ? FADF_UNKNOWN : g_kind == 1 ? FADF_DISPATCH : FADF_VARIANT); char fe[60]; LONGLONG r; DWORD x;
        if (!CASE("%s.%s.%s", mn[m], fn[f], kn[g_kind])) continue; g_s = NULL; g_tl = 0; g_t[0] = 0; o = filled(4); memset(mem, 0, sizeof mem); if (m == 5) SafeArrayAllocDescriptor(1, &s); if (m == 6) SafeArrayAllocDescriptorEx(vt, 1, &s);
        s->cDims = 1; if (m < 5) s->fFeatures = (USHORT)(m == 4 ? 0 : fl | (m == 1 ? FADF_AUTO : m == 2 ? FADF_STATIC : m == 3 ? FADF_EMBEDDED : 0)); else if (m == 5) s->fFeatures |= fl; s->cbElements = g_kind < 2 ? sizeof(void *) : sizeof(VARIANT); s->rgsabound[0].cElements = 4; s->rgsabound[0].lLbound = 0; h = SafeArrayAllocData(s); if (h || !s->pvData) { SKIPROW("SafeArrayAllocData_fails"); NEXT_PROCESS(); }
        for (i = 0; i < 4; i++) { Obj *q = &g_o[i]; q->v = g_vt; q->refs = 1; q->no = i; if (g_kind < 2) ((void **)s->pvData)[i] = q; else { VARIANT *v = (VARIANT *)s->pvData + i; v->vt = g_kind == 2 ? VT_UNKNOWN : VT_DISPATCH; v->punkVal = (IUnknown *)q; } } sprintf(fe, "fFeatures=%X", s->fFeatures); g_pv = s->pvData; g_s = s;
        switch (f) { case 0: CALL(SafeArrayDestroyData(s)); break; case 1: CALL(SafeArrayDestroy(s)); break; case 2: case 3: case 4: b.cElements = f == 2 ? 2 : f == 3 ? 6 : 0; CALL(SafeArrayRedim(s, &b)); break; case 5: CALL(SafeArrayCopyData(o, s)); break; default: { VARIANT v = ((VARIANT *)o->pvData)[0]; if (g_kind > 1) CALL(SafeArrayPutElement(s, &ix, &v)); else CALL(SafeArrayPutElement(s, &ix, ((void **)o->pvData)[0])); } }
        r = g_ret; x = g_exc; g_s = NULL; if (m < 5) { T_(" afterwards: pvData=%s bounds=%lu", !s->pvData ? "NULL" : (BYTE *)s->pvData == g_pv ? "the_same" : "new", s->rgsabound[0].cElements); if (s->pvData && f != 1) { T_(" cells="); cells(s->pvData, (int)s->rgsabound[0].cElements); } } T_(" refs="); for (i = 0; i < 8; i++) T_("%s%ld", i ? "," : "", g_o[i].refs); g_ret = r; g_exc = x; ROWST("%s%s", fe, g_t); NEXT_PROCESS();
    }
}

/* ==== the chain ==== */
static char c_log[1500]; static ULONG_PTR c_outer;      /* fs:[0] of the thread before the call that leads into the callback */
static ULONG_PTR head(void)
{
#ifdef _WIN64
    return (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->ExceptionList;
#else
    return __readfsdword(0);
#endif
}
static __declspec(noinline) void walk(const char *where)
{
    char *o = c_log + strlen(c_log); size_t left = sizeof c_log - strlen(c_log); ULONG_PTR p = head(); NT_TIB *t = (NT_TIB *)NtCurrentTeb(); int n = 0, inner = -1, in_stack = 1, upward = 1;
#ifdef _WIN64
    (void)n; (void)inner; (void)in_stack; (void)upward; (void)t; snprintf(o, left, "%s: field=%s; ", where, p == ~(ULONG_PTR)0 ? "FFFFFFFFFFFFFFFF" : p ? "set" : "zero");
#else
    char m[900] = ""; for (; p != 0xffffffffu && n < 24; n++) { ULONG_PTR *r = (ULONG_PTR *)p; HMODULE h = NULL; WCHAR w[MAX_PATH] = L"", *b; char c[40]; if (p == c_outer) inner = n; if (p < (ULONG_PTR)t->StackLimit || p >= (ULONG_PTR)t->StackBase || (p & 3)) { in_stack = 0; break; } if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (const WCHAR *)r[1], &h) || !h) strcpy(c, r[1] ? "no_module" : "NULL"); else if (h == GetModuleHandleW(NULL)) strcpy(c, "the_program"); else { GetModuleFileNameW(h, w, MAX_PATH); b = wcsrchr(w, '\\'); WideCharToMultiByte(CP_ACP, 0, b ? b + 1 : w, -1, c, 40, NULL, NULL); _strlwr(c); } snprintf(m + strlen(m), sizeof m - strlen(m), "%s%s", n ? " " : "", c); if (r[0] <= p) upward = 0; p = r[0]; }
    if (p == c_outer && inner < 0) inner = n; snprintf(o, left, "%s: records=%d added_since_the_caller=%d [%s] end=%s first_at_the_stack=%s%s; ", where, n, inner, m, p == 0xffffffffu ? "FFFFFFFF" : p ? "bad" : "0", in_stack ? "inside" : "outside", upward ? "" : " not_upward");
#endif
}
static void c_begin(void) { c_log[0] = 0; c_outer = head(); }
static DWORD WINAPI c_thread(void *p) { c_outer = 0; walk((const char *)p); return 0; }
static unsigned __stdcall c_thread2(void *p) { c_outer = 0; walk((const char *)p); return 0; }
static void c_wait(HANDLE h) { WaitForSingleObject(h, 4000); CloseHandle(h); }
static void c_seh(DWORD code, volatile int *z);
static LRESULT CALLBACK c_wnd(HWND w, UINT m, WPARAM a, LPARAM b) { static int inside; if (m == WM_APP + 2) { c_seh(0xE0001442, NULL); return 7; } if (m == WM_NCCREATE) walk("WM_NCCREATE"); if (m == WM_APP) { walk("WM_APP"); return 7; } if (m == WM_APP + 1) { if (!inside) { inside = 1; SendMessageW(w, m, a, b); inside = 0; } else walk("WM_APP+1_sent_from_the_window_procedure"); return 7; } if (m == WM_GETMINMAXINFO) return 0; return DefWindowProcW(w, m, a, b); }
static INT_PTR CALLBACK c_dlg(HWND w, UINT m, WPARAM a, LPARAM b) { (void)a; (void)b; if (m == WM_INITDIALOG) { walk("WM_INITDIALOG"); EndDialog(w, 1); return 1; } return 0; }
static int c_hooked; static const char *c_hn;
static LRESULT CALLBACK c_hook(int n, WPARAM w, LPARAM l) { if (!c_hooked++) walk(c_hn); return CallNextHookEx(NULL, n, w, l); }
static void CALLBACK c_timer(HWND w, UINT m, UINT_PTR i, DWORD t) { (void)w; (void)m; (void)t; KillTimer(NULL, i); walk("TIMERPROC"); }
static BOOL CALLBACK c_enum(HWND w, LPARAM l) { (void)w; (void)l; walk("EnumWindows"); return FALSE; }
static void CALLBACK c_event(HWINEVENTHOOK h, DWORD e, HWND w, LONG o, LONG c, DWORD t, DWORD m) { (void)h; (void)e; (void)w; (void)o; (void)c; (void)t; (void)m; if (!c_hooked++) walk("WinEventProc"); }
static void CALLBACK c_apc(ULONG_PTR p) { (void)p; walk("APC"); }
static HANDLE c_done;
static void CALLBACK c_pool(PTP_CALLBACK_INSTANCE i, void *p) { (void)i; (void)p; c_outer = 0; walk("thread_pool_callback"); SetEvent(c_done); }
static void CALLBACK c_tq(void *p, BOOLEAN b) { (void)p; (void)b; c_outer = 0; walk("timer_queue_callback"); SetEvent(c_done); }
static void *c_back; static void CALLBACK c_fiber(void *p) { (void)p; walk("fiber"); SwitchToFiber(c_back); }
static LONG CALLBACK c_veh(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode != 0xE0001440) return EXCEPTION_CONTINUE_SEARCH; walk("vectored_handler"); return EXCEPTION_CONTINUE_EXECUTION; }
static LONG CALLBACK c_vch(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode == 0xE0001440) walk("vectored_continue_handler"); return EXCEPTION_CONTINUE_SEARCH; }
#ifdef _MSC_VER
static int c_filter(void) { walk("__except_filter"); return EXCEPTION_EXECUTE_HANDLER; }
static void c_seh(DWORD code, volatile int *z) { __try { __try { if (code) RaiseException(code, 0, 0, NULL); else *z = 1; } __finally { walk("__finally_while_unwinding"); } } __except (c_filter()) { walk("__except_block"); } }
#elif !defined _WIN64
static EXCEPTION_DISPOSITION __cdecl c_rec(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)d; if (r->ExceptionFlags & 6) return ExceptionContinueSearch; walk("handler_of_an_own_record"); if (r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) c->Eip += 6; return ExceptionContinueExecution; }
static void c_seh(DWORD code, volatile int *z) { ULONG_PTR rec[2]; rec[0] = head(); rec[1] = (ULONG_PTR)c_rec; __writefsdword(0, (DWORD)(ULONG_PTR)rec); if (code) RaiseException(code, 0, 0, NULL); (void)z; __writefsdword(0, (DWORD)rec[0]); }
#else
static void c_seh(DWORD code, volatile int *z) { (void)code; (void)z; }
#endif
static HWND c_window(DWORD ex) { WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = c_wnd; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440chain"; RegisterClassW(&c); (void)ex; return CreateWindowExW(0, L"q1440chain", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, c.hInstance, NULL); }
static HWND c_w; static HANDLE c_up;
static DWORD WINAPI c_owner(void *p) { MSG m; (void)p; c_w = c_window(0); c_log[0] = 0; SetEvent(c_up); while (GetMessageW(&m, NULL, 0, 0) > 0) { c_outer = head(); DispatchMessageW(&m); if (m.message == WM_APP + 9) break; } DestroyWindow(c_w); return 0; }
static DWORD WINAPI c_sender(void *p) { SendMessageW((HWND)p, WM_APP, 0, 0); PostMessageW((HWND)p, WM_APP + 9, 0, 0); return 0; }
static void grp_chain(int arg)
{
    static const char *const fn[] = { "main_thread", "CreateThread", "_beginthreadex", "thread_from_a_new_thread", "TrySubmitThreadpoolCallback", "timer_queue", "QueueUserAPC_SleepEx", "fiber", "CreateWindowExW", "SendMessage_the_same_thread", "SendMessage_nested", "SendMessage_from_another_thread_GetMessage", "DispatchMessage_posted", "DispatchMessage_TIMERPROC", "CallWindowProc", "DialogBoxIndirect", "EnumWindows", "hook_CBT", "hook_CALLWNDPROC", "hook_CALLWNDPROCRET", "hook_GETMESSAGE", "hook_CBT_on_a_new_thread", "SetWinEventHook_in_context", "vectored_handler", "handler.RaiseException", "handler.write_to_0", "handler.in_a_window_procedure" }; int f; MSG m; (void)arg;
    for (f = 0; f < 27; f++) if (CASE("%s", fn[f])) {
        HWND w = NULL; DWORD id; HANDLE h; LRESULT lr = 0; if (f >= 9 && f <= 21 && f != 11 && f != 17) { w = c_window(0); if (!w) { SKIPROW("no_window"); NEXT_PROCESS(); } } c_done = CreateEventW(NULL, 0, 0, NULL); c_begin(); c_hooked = 0; CALL(1);
        switch (f) {
        case 0: walk("main"); break; case 1: h = CreateThread(NULL, 0, c_thread, "thread", 0, &id); c_wait(h); break; case 2: h = (HANDLE)_beginthreadex(NULL, 0, c_thread2, "thread", 0, NULL); c_wait(h); break; case 3: h = CreateThread(NULL, 0x20000, c_thread, "thread_with_a_small_stack", 0, &id); c_wait(h); break;
        case 4: TrySubmitThreadpoolCallback(c_pool, NULL, NULL); WaitForSingleObject(c_done, 4000); break; case 5: CreateTimerQueueTimer(&h, NULL, c_tq, NULL, 1, 0, WT_EXECUTEONLYONCE); WaitForSingleObject(c_done, 4000); break; case 6: QueueUserAPC(c_apc, GetCurrentThread(), 0); SleepEx(0, TRUE); break; case 7: { void *fb; c_back = ConvertThreadToFiber(NULL); fb = CreateFiber(0, c_fiber, NULL); SwitchToFiber(fb); break; }
        case 8: w = c_window(0); break; case 9: lr = SendMessageW(w, WM_APP, 0, 0); break; case 10: lr = SendMessageW(w, WM_APP + 1, 0, 0); break; case 11: { HANDLE t; c_up = CreateEventW(NULL, 0, 0, NULL); t = CreateThread(NULL, 0, c_owner, NULL, 0, &id); WaitForSingleObject(c_up, 4000); c_sender(c_w); c_wait(t); break; }
        case 12: PostMessageW(w, WM_APP, 0, 0); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); break; case 13: { int k; SetTimer(NULL, 0, 10, c_timer); for (k = 0; k < 40 && !c_log[0]; k++) { Sleep(5); while (PeekMessageW(&m, NULL, WM_TIMER, WM_TIMER, PM_REMOVE)) DispatchMessageW(&m); } break; } case 14: lr = CallWindowProcW(c_wnd, w, WM_APP, 0, 0); break;
        case 15: { static DWORD dt[10]; DLGTEMPLATE *d = (DLGTEMPLATE *)dt; d->style = WS_POPUP; d->cx = d->cy = 10; DialogBoxIndirectParamW(GetModuleHandleW(NULL), d, NULL, c_dlg, 0); break; } case 16: EnumWindows(c_enum, 0); break;
        case 17: c_hn = "CBTProc"; SetWindowsHookExW(WH_CBT, c_hook, NULL, GetCurrentThreadId()); w = c_window(0); break; case 18: c_hn = "CallWndProc"; SetWindowsHookExW(WH_CALLWNDPROC, c_hook, NULL, GetCurrentThreadId()); lr = SendMessageW(w, WM_APP, 0, 0); break; case 19: c_hn = "CallWndRetProc"; SetWindowsHookExW(WH_CALLWNDPROCRET, c_hook, NULL, GetCurrentThreadId()); lr = SendMessageW(w, WM_APP, 0, 0); break; case 20: c_hn = "GetMsgProc"; SetWindowsHookExW(WH_GETMESSAGE, c_hook, NULL, GetCurrentThreadId()); PostMessageW(w, WM_APP, 0, 0); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {} break;
        case 21: { HANDLE t; c_up = CreateEventW(NULL, 0, 0, NULL); t = CreateThread(NULL, 0, c_owner, NULL, 0, &id); WaitForSingleObject(c_up, 4000); c_hn = "CallWndProc_on_the_other_thread"; SetWindowsHookExW(WH_CALLWNDPROC, c_hook, NULL, id); c_sender(c_w); c_wait(t); break; } case 22: SetWinEventHook(EVENT_OBJECT_CREATE, EVENT_OBJECT_CREATE, GetModuleHandleW(NULL), c_event, GetCurrentProcessId(), GetCurrentThreadId(), WINEVENT_INCONTEXT); w = c_window(0); break;
        case 23: AddVectoredExceptionHandler(1, c_veh); AddVectoredContinueHandler(1, c_vch); RaiseException(0xE0001440, 0, 0, NULL); break; case 24: c_seh(0xE0001441, NULL); break; case 25: c_seh(0, NULL); break; default: w = c_window(0); c_begin(); lr = SendMessageW(w, WM_APP + 2, 0, 0); break;
        }
        g_ret = lr; g_exc = 0; g_err = SEED; ROW("%s", c_log[0] ? c_log : "the_callback_did_not_run"); NEXT_PROCESS();
    }
}
static const Group groups[] = { { "own_env", grp_env, 0, 0, 5000 }, { "chain", grp_chain, 0, 0, 20000 }, { "own", grp_own, 0, 0, 45000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440own"); }

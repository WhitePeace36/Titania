/*
 * sweep204_oracle.c - suite "q1440last": questions 218 (DirectWrite) and 219.
 *   sign     a trimming sign whose callbacks change or measure the layout (rows that sweep179 did not reach)
 *   locale   locale names of 0 to 100 characters in CreateTextFormat, SetLocaleName and IDWriteFactory6::CreateTextFormat
 *   find     the program's own font collection changes the layout from its FindFamilyName
 *   lastrel  the renderer or an inline object releases the last reference to the layout inside Draw
 *   defproc  where DefWindowProcW and NtdllDefWindowProc_W lead, by GetProcAddress, by the loader and by the export table; is a shim there
 *   jobui    JobObjectBasicUIRestrictions with bits above 0xFF: accepted, and what is read back
 *   queue    (question 220) how many messages an unread queue takes, the last error of the first failing post, a key from SendInput in a full queue
 *   suspend  (question 220) does the target of SuspendThread still run after the call has returned
 * Frame and output: see q1440.h.
 */
#define Q_PART
#include "sweep179_oracle.c"
#include <psapi.h>
#pragma comment(lib, "user32.lib")

static void grp_locale(int arg)
{
    static const int ln[] = { 0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 15, 16, 17, 20, 29, 30, 31, 32, 84, 85, 100 }; static const WCHAR *const real[] = { L"en", L"en-us", L"EN-US", L"en_us", L"zh-hant-tw", L"de-DE-x-private", L"en us", L"\x00e9\x00e9" }; static const char *const fn[] = { "CreateTextFormat", "SetLocaleName", "IDWriteFactory6.CreateTextFormat" };
    static const GUID i6 = { 0xF3744D80, 0x21F7, 0x42EB, { 0xB3, 0x5D, 0x99, 0x5B, 0xC7, 0x2F, 0xC2, 0x23 } }; void *f6 = NULL; int f, i; (void)arg; if (!dw()) { INFO("setup", "no dwrite"); return; } VT(d_f, 0, const GUID *, void **)(d_f, &i6, &f6); INFO("setup", "IDWriteFactory6=%d", !!f6);
    for (f = 0; f < 3; f++) for (i = 0; i < 29; i++) {
        WCHAR s[128], b[128] = L""; void *t = NULL, *l = NULL; UINT32 n = 99; HRESULT h = 0; if (i < 21) { wmemset(s, L'x', (size_t)ln[i]); s[ln[i]] = 0; } else wcscpy(s, real[i - 21]);
        if (i < 21) { if (!CASE("%s.%d_characters", fn[f], ln[i])) continue; } else if (!CASE("%s.name_%d", fn[f], i - 21)) continue;
        if (f == 0) { CALL(format(L"Arial", s, 16, &t)); } else if (f == 1) { l = layout(500); CALL(VT(l, 41, const WCHAR *, Range)(l, s, ALL)); } else { if (!f6) { SKIPROW("no_IDWriteFactory6"); continue; } CALL(VT(f6, 54, const WCHAR *, void *, const void *, UINT32, float, const WCHAR *, void **)(f6, L"Arial", NULL, NULL, 0, 16, s, &t)); }
        if (t) { n = VR(UINT32, t, 26)(t); h = VT(t, 27, WCHAR *, UINT32)(t, b, 128); } if (l) { VT(l, 56, UINT32, UINT32 *, Range *)(l, 0, &n, NULL); h = VT(l, 57, UINT32, WCHAR *, UINT32, Range *)(l, 0, b, 128, NULL); }
        ROWST("object=%d; read back=%08lX length=%u %s", !!(t || l), h, n, !t && !l ? "" : !wcscmp(b, s) ? "the same text" : !_wcsicmp(b, s) ? "other case" : "another text"); rel(t); rel(l);
    }
}

/* a font collection of the program in front of the system's */
static void *k_sys; static int k_calls; static HRESULT WINAPI k_qi(void *t, const GUID *g, void **p) { static const GUID ic = { 0xa84cee02, 0x3eea, 0x4eee, { 0xa8, 0x27, 0x87, 0xc1, 0xa0, 0x2a, 0x0f, 0xcc } }; if (IsEqualGUID(g, &IID_IUnknown) || IsEqualGUID(g, &ic)) { *p = t; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static UINT32 WINAPI k_count(void *t) { (void)t; return VR(UINT32, k_sys, 3)(k_sys); } static HRESULT WINAPI k_get(void *t, UINT32 i, void **f) { (void)t; return VT(k_sys, 4, UINT32, void **)(k_sys, i, f); }
static HRESULT WINAPI k_find(void *t, const WCHAR *n, UINT32 *i, BOOL *e) { (void)t; k_calls++; act(W_DRAW); return VT(k_sys, 5, const WCHAR *, UINT32 *, BOOL *)(k_sys, n, i, e); } static HRESULT WINAPI k_face(void *t, void *f, void **o) { (void)t; return VT(k_sys, 6, void *, void **)(k_sys, f, o); }
static void *k_vt[] = { k_qi, r_ref, r_ref, k_count, k_get, k_find, k_face }; static void **k_o = k_vt;
static void *build_k(void) { void *f = NULL, *l = NULL; VT(d_f, 15, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **)(d_f, L"Arial", &k_o, 400, 0, 5, 16, L"en-us", &f); if (f) VT(d_f, 18, const WCHAR *, UINT32, void *, float, float, void **)(d_f, TXT, 19, f, 90, 200, &l); rel(f); return l; }
static void grp_find(int arg)
{
    int q, a; if (!dw()) { INFO("setup", "no dwrite"); return; } VT(d_f, 3, void **, BOOL)(d_f, &k_sys, FALSE); c_other = &o_b;
    for (q = arg; q < QS; q++) for (a = 0; a < ACTS; a++) {
        void *l; char o[200], o2[200], x[200], y[200], ran[40]; HRESULT h2; LONGLONG r; DWORD e; if (a == A_INLINE_OFF || a == A_EFFECT_OFF || a == A_EFFECT_ELSE || (q > Q_POINT && a != A_SIZE && a != A_METRICS)) continue; if (!CASE("%s.FindFamilyName.%s", qn[q], an[a])) continue;
        c_armed = 0; l = build_k(); ask(q, l, x); rel(l); l = build_k(); apply(l, a); ask(q, l, y); rel(l); l = build_k(); c_l = l; c_act = a; c_left = 1; c_hr = 0; k_calls = 0; c_armed = W_DRAW; o[0] = 0; CALL(ask(q, l, o)); r = g_ret; e = g_exc; c_armed = 0; if (c_left) strcpy(ran, "not called"); else sprintf(ran, "%08lX", c_hr); QUIET(h2 = ask(q, l, o2)); if (g_exc) h2 = (HRESULT)g_exc; g_ret = r; g_exc = e;
        ROWST("calls=%d nested=%s; result %s; asked again %08lX %s", k_calls, ran, !strcmp(x, y) ? "same either way" : !strcmp(o, x) ? "from before" : !strcmp(o, y) ? "from after" : "neither", h2, !strcmp(x, y) ? "same either way" : !strcmp(o2, x) ? "from before" : !strcmp(o2, y) ? "from after" : "neither"); rel(l);
    }
}

static void *z_l; static int z_run, z_obj, z_at; static ULONG z_left;
static HRESULT WINAPI z_drawrun(void *t, void *c, float x, float y, int m, const void *a, const void *b, void *e) { (void)t; (void)c; (void)x; (void)y; (void)m; (void)a; (void)b; (void)e; if (++z_run == 1 && z_at == 1) z_left = rel(z_l); return S_OK; }
static HRESULT WINAPI z_drawobj(Obj *o, void *c, void *r, float x, float y, BOOL s, BOOL rtl, void *e) { (void)o; (void)c; (void)r; (void)x; (void)y; (void)s; (void)rtl; (void)e; if (++z_obj == 1 && z_at == 2) z_left = rel(z_l); return S_OK; }
static void grp_lastrel(int arg)
{
    static const char *const n[] = { "nobody_releases", "DrawGlyphRun_releases", "the_inline_object_releases" }; void *rv[10], **ro = rv, *ov[7]; Obj ob = { ov, 1 }; int eff; (void)arg; if (!dw()) { INFO("setup", "no dwrite"); return; } memcpy(rv, r_vt, sizeof rv); rv[6] = (void *)z_drawrun; memcpy(ov, o_vt, sizeof ov); ov[3] = (void *)z_drawobj;
    for (eff = 0; eff < 2; eff++) for (z_at = 0; z_at < 3; z_at++) {
        Range at = { 5, 1 }, half = { 0, 9 }; if (!CASE("Draw.%s%s", n[z_at], eff ? ".with_an_effect" : "")) continue; z_l = layout(60); VT(z_l, 39, void *, Range)(z_l, &ob, at); if (eff) VT(z_l, 38, void *, Range)(z_l, &o_a, half); z_run = z_obj = 0; z_left = 99; c_armed = 0; CALL(VT(z_l, 58, void *, void *, float, float)(z_l, NULL, &ro, 0, 0)); if (!z_at) z_left = rel(z_l); ROWST("DrawGlyphRun calls=%d inline calls=%d, the last Release returned %lu; references of object=%ld effect=%ld", z_run, z_obj, z_left, ob.refs, o_a.refs); NEXT_PROCESS();
    }
}

/* ==== 219 ==== */
static void where(char *o, void *p)
{
    HMODULE m = NULL; WCHAR n[MAX_PATH] = L"", *b; if (!p) { strcpy(o, "NULL"); return; } if (!GetModuleHandleExW(6, (const WCHAR *)p, &m)) { strcpy(o, "no module"); return; } GetModuleFileNameW(m, n, MAX_PATH); b = wcsrchr(n, L'\\'); sprintf(o, "%.40ls", b ? b + 1 : n); { char *q = o; for (; *q; q++) if (*q >= 'A' && *q <= 'Z') *q = (char)(*q + 32); }
}
static const char *forwarder(HMODULE m, const char *name)       /* the export table itself: the text of a forward, or "code" */
{
    BYTE *b = (BYTE *)m; IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew); IMAGE_DATA_DIRECTORY *d = &nh->OptionalHeader.DataDirectory[0]; IMAGE_EXPORT_DIRECTORY *x = (IMAGE_EXPORT_DIRECTORY *)(b + d->VirtualAddress); DWORD i, *nm = (DWORD *)(b + x->AddressOfNames), *fn = (DWORD *)(b + x->AddressOfFunctions); WORD *od = (WORD *)(b + x->AddressOfNameOrdinals);
    if (!d->VirtualAddress) return "no table"; for (i = 0; i < x->NumberOfNames; i++) if (!strcmp((char *)b + nm[i], name)) { DWORD r = fn[od[i]]; return r >= d->VirtualAddress && r < d->VirtualAddress + d->Size ? (char *)b + r : "code"; } return "not exported";
}
static void grp_defproc(int arg)
{
    static const char *const n[] = { "DefWindowProcW", "DefWindowProcA", "DefDlgProcW", "GetWindowLongW" }, *const nn[] = { "NtdllDefWindowProc_W", "NtdllDefWindowProc_A", "NtdllDialogWndProc_W", NULL }; static const WCHAR *const sh[] = { L"apphelp.dll", L"AcLayers.dll", L"AcGenral.dll", L"AcSpecfc.dll", L"AcXtrnal.dll" }; HMODULE u = LoadLibraryW(L"user32.dll"), nt = GetModuleHandleW(L"ntdll.dll"), as = LoadLibraryW(L"ext-ms-win-ntuser-window-l1-1-0.dll"); NTS (WINAPI *lg)(HMODULE, void *, ULONG, void **) = GET(nt, "LdrGetProcedureAddress"); int i; char t[200] = ""; (void)arg;
    BYTE *peb = *(BYTE **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x60 : 0x30)); for (i = 0; i < 5; i++) if (GetModuleHandleW(sh[i])) sprintf(t + strlen(t), " %ls", sh[i]); INFO("shims", "loaded:%s; PEB.pShimData=%d; api set host=%d", t[0] ? t : " none", !!*(void **)(peb + (sizeof(void *) == 8 ? 0x2D8 : 0x1E8)), as == u ? 1 : as ? 2 : 0);
    for (i = 0; i < 4; i++) {
        char w1[60], w2[60], w3[60], w4[60]; void *g, *l = NULL, *a, *x; struct { USHORT l, m; const char *b; } s; if (!CASE("%s", n[i])) continue; g = GET(u, n[i]); s.l = s.m = (USHORT)strlen(n[i]); s.b = n[i]; if (lg) lg(u, &s, 0, &l); a = as ? GET(as, n[i]) : NULL; x = nn[i] ? GET(nt, nn[i]) : NULL; where(w1, g); where(w2, l); where(w3, a); where(w4, x); g_ret = 0; g_exc = 0; g_err = SEED;
        ROWST("GetProcAddress(user32)=%s LdrGetProcedureAddress=%s%s api_set=%s%s; ntdll's=%s%s; user32's table: %.60s; linked=%s", w1, w2, l == g ? "(the same)" : "(ANOTHER)", w3, a == g ? "(the same)" : a == l ? "(as the loader's)" : "(ANOTHER)", w4, !x ? "" : x == g ? "(the same as GetProcAddress)" : x == l ? "(the same as the loader's)" : "(another)", forwarder(u, n[i]), i ? "-" : (void *)DefWindowProcW == g ? "as GetProcAddress" : (void *)DefWindowProcW == l ? "as the loader's" : (void *)DefWindowProcW == x ? "ntdll's" : "another");
    }
}
static void grp_jobui(int arg)
{
    static const DWORD v[] = { 0xFF, 0x100, 0x1FF, 0x200, 0x3FF, 0x400, 0x7FF, 0x800, 0x80000000, 0xFFFFFFFF, 0 }; int i; (void)arg;
    for (i = 0; i < 11; i++) { HANDLE j; JOBOBJECT_BASIC_UI_RESTRICTIONS u = { 0x1FF }; DWORD got = 0xDEAD; if (!CASE("SetInformationJobObject.%lX", v[i])) continue; j = CreateJobObjectW(NULL, NULL); if (v[i] == 0x200) SetInformationJobObject(j, JobObjectBasicUIRestrictions, &u, sizeof u); u.UIRestrictionsClass = v[i]; CALL(SetInformationJobObject(j, JobObjectBasicUIRestrictions, &u, sizeof u)); QUIET((u.UIRestrictionsClass = 0xDEAD, QueryInformationJobObject(j, JobObjectBasicUIRestrictions, &u, sizeof u, NULL))); got = u.UIRestrictionsClass; ROW("read back=%lX%s", got, v[i] == 0x200 ? " (1FF was set before)" : ""); CloseHandle(j); }
}
/* ==== 220 ==== */
static HWND q_w; static HANDLE q_ready, q_stop;
static DWORD WINAPI q_thread(void *p) { MSG m; PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); q_w = CreateWindowExW(0, L"Static", L"q", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL); (void)p; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { } SetEvent(q_ready); WaitForSingleObject(q_stop, INFINITE); return 0; }
enum { TO_THREAD, TO_WINDOW, TO_BOTH };
static BOOL post(int to, HWND w, DWORD tid, UINT msg, int i) { return to == TO_THREAD || (to == TO_BOTH && (i & 1)) ? PostThreadMessageW(tid, msg, 0, i) : PostMessageW(w, msg, 0, i); }
static int fill(int to, HWND w, DWORD tid, DWORD *e1, DWORD *e2) { int i; for (i = 0; i < 80000; i++) { SetLastError(SEED); if (!post(to, w, tid, WM_APP, i)) { *e1 = GetLastError(); SetLastError(SEED); post(to, w, tid, WM_APP, i); *e2 = GetLastError(); break; } } return i; }
static int drain(int *keys, int *apps) { MSG m; int n = 0; *keys = *apps = 0; while (n < 200000 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { n++; if (m.message == WM_KEYDOWN || m.message == WM_KEYUP) ++*keys; if (m.message == WM_APP) ++*apps; } return n; }
static void grp_queue(int arg)
{
    static const char *const tn[] = { "PostThreadMessageW", "PostMessageW", "both_in_turn" }; int to, other; MSG m; (void)arg; PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    for (other = 0; other < 2; other++) for (to = 0; to < 3; to++) {
        HWND w; DWORD tid = GetCurrentThreadId(), e1 = 0, e2 = 0; HANDLE t = NULL; int k, a, k2, a2, after = -1, quit = 0; if (!CASE("%s.%s", other ? "another_thread" : "own_thread", tn[to])) continue; q_ready = CreateEventW(0, 0, 0, 0); q_stop = CreateEventW(0, 1, 0, 0);
        if (other) { t = CreateThread(NULL, 0, q_thread, NULL, 0, &tid); WaitForSingleObject(q_ready, 5000); w = q_w; } else { w = CreateWindowExW(0, L"Static", L"q", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL); drain(&k, &a); }
        g_ret = fill(to, w, tid, &e1, &e2); g_exc = 0; g_err = SEED; k = a = 0;
        if (!other) { PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); after = 0; while (after < 5 && post(to, w, tid, WM_APP, 0)) after++; PostQuitMessage(3); drain(&k, &a); quit = PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); (void)quit; drain(&k2, &a2); }
        ROWST("accepted=%lld; last error of the first failing call=%lu, of the next=%lu%s; after one is taken %d more fit; taken out again=%d", g_ret, e1, e2, e1 == SEED ? " (untouched)" : "", after, a); SetEvent(q_stop); if (t) { WaitForSingleObject(t, 5000); CloseHandle(t); } if (!other) DestroyWindow(w);
    }
    for (to = 0; to < 2; to++) {
        HWND w; INPUT in[2]; int k, a, i; DWORD e1 = 0, e2 = 0; UINT s; SHORT st; BOOL fg; if (!CASE("SendInput_key.%s", to ? "full_queue" : "empty_queue")) continue; w = CreateWindowExW(WS_EX_TOPMOST, L"Static", L"q", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL); SetForegroundWindow(w); SetFocus(w); for (i = 0; i < 10; i++) { drain(&k, &a); Sleep(10); } fg = GetForegroundWindow() == w;
        if (to) fill(TO_THREAD, w, GetCurrentThreadId(), &e1, &e2); memset(in, 0, sizeof in); in[0].type = in[1].type = INPUT_KEYBOARD; in[0].ki.wVk = in[1].ki.wVk = VK_F13; in[1].ki.dwFlags = KEYEVENTF_KEYUP; SetLastError(SEED); s = SendInput(1, in, sizeof *in); e1 = GetLastError(); Sleep(50); st = GetAsyncKeyState(VK_F13); SendInput(1, in + 1, sizeof *in); Sleep(50); { DWORD qs = GetQueueStatus(QS_ALLINPUT); drain(&k, &a); g_ret = s; g_exc = 0; g_err = SEED; ROWST("last error=%lu foreground=%d; GetAsyncKeyState=%04X; QS_KEY=%d; key messages=%d", e1, fg, (USHORT)st, !!(HIWORD(qs) & QS_KEY), k); } DestroyWindow(w);
    }
}
static volatile LONG u_n, u_quit; static DWORD WINAPI u_thread(void *p) { (void)p; while (!u_quit) u_n++; return 0; }
static const char *often(int n, int all) { return !n ? "never" : n == all ? "always" : "sometimes"; }
static void grp_suspend(int arg)
{
    static const char *const n[] = { "read_twice", "GetThreadContext_first", "same_processor" }; int k; (void)arg;
    for (k = 0; k < 3; k++) {
        int i, near2 = 0, late = 0, after = 0; HANDLE t; DWORD_PTR me = 0; if (!CASE("SuspendThread.%s", n[k])) continue; u_quit = 0; u_n = 0; if (k == 2) me = SetThreadAffinityMask(GetCurrentThread(), 1); t = CreateThread(NULL, 0, u_thread, NULL, CREATE_SUSPENDED, NULL); if (k == 2) SetThreadAffinityMask(t, 1); ResumeThread(t); while (!u_n) Sleep(1);
        for (i = 0; i < 300; i++) { LONG a, b, c; int j; volatile int sp = 0; CONTEXT x; g_ret = (LONG)SuspendThread(t); if (k == 1) { x.ContextFlags = CONTEXT_CONTROL; GetThreadContext(t, &x); } a = u_n; b = u_n; for (j = 0; j < 20000; j++) sp++; c = u_n; near2 += a != b; late += a != c; a = u_n; Sleep(1); after += a != u_n; ResumeThread(t); for (j = 0; j < 20000; j++) sp++; }
        u_quit = 1; WaitForSingleObject(t, 5000); CloseHandle(t); if (me) SetThreadAffinityMask(GetCurrentThread(), me); g_exc = 0; ROWST("counter moves between two reads right after the return: %s; within the next 20000 turns of a loop: %s; within the millisecond after that: %s", often(near2, 300), often(late, 300), often(after, 300)); INFO("counts", "%s: %d, %d, %d of 300", n[k], near2, late, after);
    }
}
#ifndef Q_PART204
static const Group groups204[] = { { "queue", grp_queue, 0, 0, 12000 }, { "suspend", grp_suspend, 0, 0, 8000 }, { "defproc", grp_defproc, 0, 0, 4000 }, { "jobui", grp_jobui, 0, 0, 4000 }, { "locale", grp_locale, 0, 0, 8000 }, { "lastrel", grp_lastrel, 0, 0, 10000 }, { "find", grp_find, 0, 0, 15000 }, { "sign", grp_inline, 1, 0, 40000 } };
int main(int argc, char **argv) { (void)grp_names; (void)grp_effect; return frame_main(argc, argv, groups204, sizeof groups204 / sizeof *groups204, "q1440last"); }
#endif

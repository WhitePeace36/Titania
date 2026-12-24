/*
 * sweep314_oracle.c - suite "q1440own": question 337, first part (RT2-7): only the ways without a circle of owners.
 *   b gets the owner a, or c (a child of a), by SetWindowLongPtr or CreateWindowEx; then a, b or c is destroyed. A process for each case.
 *   (sweep268, sweep283 and sweep293 asked everything in one group and took the machine down.)
 * Windows: sweep268_oracle.c. Frame and output: q1440.h.
 */
#define Q268_PART
#include "sweep268_oracle.c"
#define put_row() ROWST("%s", o_)
static void grp_plain(int arg)
{
    static const char *const how[] = { "SetWindowLongPtr_HWNDPARENT", "CreateWindowEx" }, *const kill[] = { "DestroyWindow_a", "DestroyWindow_b", "DestroyWindow_c", "nothing" }, *const own[] = { "c_a_child_of_a", "a_itself" };
    WNDCLASSW wc; int h, k, o, vis; (void)arg; memset(&wc, 0, sizeof wc); wc.lpfnWndProc = w_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q1440win"; RegisterClassW(&wc);
    for (h = 1; h >= 0; h--) for (o = 1; o >= 0; o--) for (vis = 0; vis < 2; vis++) for (k = 3; k >= 0; k--) {
        LONG_PTR r = 0; DWORD e; DWORD st = WS_POPUP | (vis ? WS_VISIBLE : 0); if (!CASE("%s.b_gets_the_owner_%s_by_%s.%s", vis ? "visible" : "hidden", own[o], how[h], kill[k])) continue;
        w_a = w_b = w_c = w_d = NULL; w_a = w_new(st, NULL); w_c = w_new(WS_CHILD | (vis ? WS_VISIBLE : 0), w_a); SetLastError(SEED); if (h) w_b = w_new(st, o ? w_a : w_c); else { w_b = w_new(st, NULL); SetLastError(SEED); r = SetWindowLongPtrW(w_b, GWLP_HWNDPARENT, (LONG_PTR)(o ? w_a : w_c)); } e = GetLastError();
        o_[0] = 0; SAY("b: call=%s%s GW_OWNER=%s GetParent=%s HWNDPARENT=%s root=%s root owner=%s", h ? "created" : w_name((HWND)r), e == SEED || !e ? "" : " (error)", w_name(GetWindow(w_b, GW_OWNER)), w_name(GetParent(w_b)), w_name((HWND)GetWindowLongPtrW(w_b, GWLP_HWNDPARENT)), w_name(GetAncestor(w_b, GA_ROOT)), w_name(GetAncestor(w_b, GA_ROOTOWNER)));
        w_log[0] = 0; if (k < 3) { CALL(DestroyWindow(k == 0 ? w_a : k == 1 ? w_b : w_c)); SAY("; result=%lld", (long long)g_ret); } SAY("; order:%s; left: %s%s%s", w_log, IsWindow(w_a) ? "a" : "", IsWindow(w_b) ? "b" : "", IsWindow(w_c) ? "c" : ""); if (IsWindow(w_b)) { SAY(" (b: GW_OWNER=%s", w_name(GetWindow(w_b, GW_OWNER))); SAY(" HWNDPARENT=%s visible=%d)", w_name((HWND)GetWindowLongPtrW(w_b, GWLP_HWNDPARENT)), IsWindowVisible(w_b)); }
        if (IsWindow(w_b)) DestroyWindow(w_b); if (IsWindow(w_a)) DestroyWindow(w_a); put_row(); NEXT_PROCESS(); }
}
static const Group groups[] = { { "plain", grp_plain, 0, 0, 30000 } };
int main(int argc, char **argv) { (void)grp_getobj; (void)grp_menu; (void)grp_replace; (void)grp_lang; (void)grp_show; (void)grp_cpsui; (void)grp_owner; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440own"); }

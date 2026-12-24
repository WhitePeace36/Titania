/*
 * sweep373_oracle.c - suite "q1440sock6": the two places of sweep366 that had no answer.
 *   reg       what a registration of ProcessSocketNotifications accepts     again   how often a notification comes, registered as documented (no count, no entries, no time)     select   as in sweep366, with more time
 */
#define main main366
#include "sweep366_oracle.c"
#undef main
static void grp_reg(int arg)
{
    static const struct { const char *n; int f, op, tr, ms, max, cnt, key; } c[] = { /* cnt: 1 pointer to the count, 0 NULL; max: entries */
        { "as_documented", 1, 1, 6, 0, 0, 0, 1 }, { "with_count", 1, 1, 6, 0, 0, 1, 1 }, { "with_time", 1, 1, 6, 40, 0, 0, 1 }, { "with_time_and_count", 1, 1, 6, 40, 0, 1, 1 }, { "with_8_entries", 1, 1, 6, 40, 8, 1, 1 }, { "with_8_entries_time_0", 1, 1, 6, 0, 8, 1, 1 }, { "with_8_entries_no_count", 1, 1, 6, 40, 8, 0, 1 }, { "key_NULL", 1, 1, 6, 0, 0, 0, 0 }, { "op_0", 1, 0, 6, 0, 0, 0, 1 }, { "op_0.trigger_0", 1, 0, 0, 0, 0, 0, 1 }, { "op_2", 1, 2, 6, 0, 0, 0, 1 }, { "op_3", 1, 3, 6, 0, 0, 0, 1 }, { "op_4", 1, 4, 6, 0, 0, 0, 1 }, { "op_4.trigger_0", 1, 4, 0, 0, 0, 0, 1 }, { "op_8", 1, 8, 6, 0, 0, 0, 1 },
        { "trigger_0", 1, 1, 0, 0, 0, 0, 1 }, { "trigger_level_only", 1, 1, 4, 0, 0, 0, 1 }, { "trigger_persistent_only", 1, 1, 2, 0, 0, 0, 1 }, { "trigger_level_edge", 1, 1, 14, 0, 0, 0, 1 }, { "trigger_oneshot_persistent", 1, 1, 7, 0, 0, 0, 1 }, { "trigger_10", 1, 1, 0x16, 0, 0, 0, 1 }, { "filter_0", 0, 1, 6, 0, 0, 0, 1 }, { "filter_2", 2, 1, 6, 0, 0, 0, 1 }, { "filter_4", 4, 1, 6, 0, 0, 0, 1 }, { "filter_7", 7, 1, 6, 0, 0, 0, 1 }, { "filter_8", 8, 1, 6, 0, 0, 0, 1 }, { "filter_40", 0x40, 1, 6, 0, 0, 0, 1 }, { "filter_80", 0x80, 1, 6, 0, 0, 0, 1 } }; int i; (void)arg; start_(); psn = (void *)GET(GetModuleHandleW(L"ws2_32.dll"), "ProcessSocketNotifications");
    for (i = 0; i < (int)(sizeof c / sizeof *c) + 3; i++) if (CASE("%s", i < (int)(sizeof c / sizeof *c) ? c[i].n : i == (int)(sizeof c / sizeof *c) ? "no_socket" : i == (int)(sizeof c / sizeof *c) + 1 ? "twice" : "no_registration_no_entries")) {
        int k = i < (int)(sizeof c / sizeof *c) ? -1 : i - (int)(sizeof c / sizeof *c), m = k < 0 ? i : 0, t; SOCKET s[2]; HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); Reg r; OVERLAPPED_ENTRY e[8]; UINT32 n = 0x55; DWORD x; if (!psn) { SKIPROW("no function"); continue; } pair(s); nonblock(s[0]); send(s[1], "0123456789", 10, 0); Sleep(20); o_[0] = 0;
        for (t = 0; t < (k == 1 ? 2 : 1); t++) { memset(&r, 0, sizeof r); r.s = k == 0 ? (SOCKET)0x1440 : s[0]; r.key = c[m].key ? (void *)0x1440 : NULL; r.filter = (UINT16)c[m].f; r.op = (UINT8)c[m].op; r.trigger = (UINT8)c[m].tr; r.result = 0x77; x = psn(p, k == 2 ? 0 : 1, k == 2 ? NULL : &r, (UINT32)c[m].ms, (ULONG)c[m].max, c[m].max ? e : NULL, c[m].cnt ? &n : NULL); SAY("%lu, registrationResult %lu", x, r.result); if (c[m].cnt) SAY(", count %u", n); SAY(";"); }
        n = 0; memset(e, 0, sizeof e); x = psn(p, 0, NULL, 40, 8, e, &n); SAY(" then dequeue %lu,%u{%lX key %lX}", x, n, e[0].dwNumberOfBytesTransferred, (unsigned long)e[0].lpCompletionKey); put_row(); closesocket(s[0]); closesocket(s[1]); CloseHandle(p); }
}
static void grp_again(int arg)
{
    static const struct { const char *n; UINT8 t; } tr[] = { { "level_persistent", 6 }, { "level_oneshot", 5 }, { "edge_persistent", 10 }, { "edge_oneshot", 9 } }; static const struct { const char *n; UINT16 f; } fi[] = { { "in", 1 }, { "out", 2 }, { "in_out_hangup", 7 } }; int i, k, q; (void)arg; start_(); psn = (void *)GET(GetModuleHandleW(L"ws2_32.dll"), "ProcessSocketNotifications");
    for (i = 0; i < 4; i++) for (k = 0; k < 3; k++) for (q = 1; q <= 8; q += 7) if ((q == 8 || !k) && CASE("%s.%s.room_%d", tr[i].n, fi[k].n, q)) {
        SOCKET s[2]; HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); Reg r; char b[20]; if (!psn) { SKIPROW("no function"); continue; } pair(s); nonblock(s[0]); memset(&r, 0, sizeof r); r.s = s[0]; r.key = (void *)0x1440; r.filter = fi[k].f; r.op = 1; r.trigger = tr[i].t; o_[0] = 0;
        SAY(" register:%lu", psn(p, 1, &r, 0, 0, NULL, NULL)); SAY("(reg %lu)", r.result); deq("empty", p, NULL, q); send(s[1], "0123456789", 10, 0); Sleep(30); deq("10_unread", p, NULL, q); deq("again", p, NULL, q); deq("again", p, NULL, q); recv(s[0], b, 3, 0); deq("7_unread", p, NULL, q); deq("again", p, NULL, q); send(s[1], "abc", 3, 0); Sleep(30); deq("3_more", p, NULL, q); deq("again", p, NULL, q);
        recv(s[0], b, 20, 0); deq("all_read", p, NULL, q); deq("again", p, NULL, q); send(s[1], "x", 1, 0); Sleep(30); deq("1_more", p, NULL, q); deq("again", p, NULL, q); if (i & 1) { memset(&r, 0, sizeof r); r.s = s[0]; r.key = (void *)0x1440; r.filter = fi[k].f; r.op = 1; r.trigger = tr[i].t; SAY(" register_again:%lu", psn(p, 1, &r, 0, 0, NULL, NULL)); deq("then", p, NULL, q); deq("again", p, NULL, q); } closesocket(s[1]); Sleep(30); deq("peer_closed", p, NULL, q); deq("again", p, NULL, q); closesocket(s[0]); deq("closed", p, NULL, q); deq("again", p, NULL, q); put_row(); CloseHandle(p); }
}
static void grp_refused(int arg)
{
    int w; (void)arg; start_(); for (w = 5; w < 8; w++) if (CASE("refused_connect.%s%s%s", w & 1 ? "read" : "", w & 2 ? "write" : "", w & 4 ? "except" : "")) { struct sockaddr_in a; SOCKET s = socket(AF_INET, SOCK_STREAM, 0), l = listener(&a); int e = 0, n = 4, c, x; closesocket(l); nonblock(s); c = connect(s, SA(&a), sizeof a); x = c ? WSAGetLastError() : 0; o_[0] = 0; SAY("connect=%d/%d", c, x); sel("select", s, w, 4000); sel("again", s, w, 300); getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &n); SAY(" SO_ERROR=%d", e); put_row(); closesocket(s); }
}
static const Group groups2[] = { { "reg", grp_reg, 0, 0, 12000 }, { "again", grp_again, 0, 0, 25000 }, { "select", grp_refused, 0, 0, 12000 } };
int main(int argc, char **argv) { (void)main366; return frame_main(argc, argv, groups2, 3, "q1440sock6"); }

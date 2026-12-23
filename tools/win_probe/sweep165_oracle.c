/*
 * sweep165_oracle.c - suite "q1440rpc": RpcMgmtSetServerStackSize; a jump out of an MMIOPROC; acmDriverRemove from inside the driver's
 * procedure; keys typed ahead of a console read; AccessCheckAndAuditAlarm as SYSTEM and the descriptor cases that sweep164 left open.
 * Frame and output: see q1440.h; the descriptors: sweep164_oracle.c.
 */
#define main main164
#define groups groups164
#include "sweep164_oracle.c"
#undef main
#undef groups
#include <rpc.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <setjmp.h>
#undef ACMDM_DRIVER_DETAILS          /* msacmdrv.h is not in every SDK */
#define ACMDM_DRIVER_NOTIFY 0x6001
#define ACMDM_DRIVER_DETAILS 0x600A
#define ACMDM_FORMATTAG_DETAILS 0x6019
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "msacm32.lib")

/* ---- RpcMgmtSetServerStackSize ---- */
static void listen_(void) { RpcServerUseProtseqW((RPC_WSTR)L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, NULL); RpcServerListen(1, 4, TRUE); }
static void grp_rpc(int arg)
{
    static const ULONG v[] = { 0, 1, 0x100, 0xFFF, 0x1000, 0x1001, 0x2000, 0x4000, 0x8000, 0xFFFF, 0x10000, 0x10001, 0x11000, 0x18000, 0x20000, 0x40000, 0x7FFFF, 0x80000, 0xFF000, 0xFFFFF, 0x100000, 0x100001, 0x101000, 0x200000, 0x400000, 0x1000000, 0x10000000, 0x40000000, 0x7FFFFFFF, 0x80000000, 0xFFFFF000, 0xFFFFFFFF };
    static const ULONG q[][4] = { { 0x10000, 0x10000, 0x10000, 0x10000 }, { 0x100000, 0x10000, 0x200000, 0x100000 }, { 0x200000, 0x100000, 0x200001, 0x10000 }, { 0, 0x10000, 0, 0x100000 }, { 0x40000, 0x80000, 0x100000, 0x200000 } };
    PF(LONG, (WINAPI *f))(ULONG) = GET(LoadLibraryW(L"rpcrt4.dll"), "RpcMgmtSetServerStackSize"); int i, w; (void)arg;
    { IMAGE_NT_HEADERS *h = (void *)((BYTE *)GetModuleHandleW(NULL) + ((IMAGE_DOS_HEADER *)GetModuleHandleW(NULL))->e_lfanew); INFO("this_program", "stack_reserve=0x%lx stack_commit=0x%lx", (ULONG)h->OptionalHeader.SizeOfStackReserve, (ULONG)h->OptionalHeader.SizeOfStackCommit); }
    for (w = 0; w < 2; w++) for (i = 0; i < (int)(sizeof v / sizeof *v); i++) if (CASE("RpcMgmtSetServerStackSize.%s.0x%lx", w ? "server_listens" : "first_rpc_call_of_the_process", v[i])) { if (w) listen_(); CALL(f(v[i])); ROW("(return value)"); NEXT_PROCESS(); }
    for (i = 0; i < 5; i++) if (CASE("RpcMgmtSetServerStackSize.in_one_process.%lx_%lx_%lx_%lx", q[i][0], q[i][1], q[i][2], q[i][3])) { LONG a = f(q[i][0]), b = f(q[i][1]), c = f(q[i][2]); CALL(f(q[i][3])); ROW("the first three: %ld %ld %ld", a, b, c); NEXT_PROCESS(); }
    if (CASE("RpcMgmtSetServerStackSize.after_RpcServerRegisterIf_and_UseProtseq_no_listen.0x20000")) { RpcServerUseProtseqW((RPC_WSTR)L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, NULL); CALL(f(0x20000)); ROW("(return value)"); NEXT_PROCESS(); }
    if (CASE("RpcMgmtSetServerStackSize.after_UuidCreate.0x20000")) { UUID u; UuidCreate(&u); CALL(f(0x20000)); ROW("(return value)"); NEXT_PROCESS(); }
}

/* ---- a jump out of an MMIOPROC ---- */
static int m_at = -1, m_how, m_cnt[8]; static jmp_buf m_jb;
static LRESULT CALLBACK mproc(LPSTR info, UINT msg, LPARAM a, LPARAM b)
{
    MMIOINFO *i = (MMIOINFO *)info; if (msg < 8) m_cnt[msg]++;
    if ((int)msg == m_at) { m_at = -1; if (m_how) longjmp(m_jb, 1); RaiseException(0xE0000001, 0, 0, NULL); }
    switch (msg) { case MMIOM_OPEN: case MMIOM_CLOSE: case MMIOM_WRITEFLUSH: return 0; case MMIOM_READ: memset((void *)a, 'r', (size_t)b); i->lDiskOffset += (LONG)b; return b; case MMIOM_WRITE: i->lDiskOffset += (LONG)b; return b; case MMIOM_SEEK: i->lDiskOffset = b == SEEK_CUR ? i->lDiskOffset + (LONG)a : (LONG)a; return i->lDiskOffset; }
    return 0;
}
static HMMIO g_h; static int g_op; static LONGLONG g_opr; static BOOL g_jumped;
static LONGLONG m_do(int op)
{
    char b[16] = ""; switch (op) { case 0: return mmioRead(g_h, b, 8); case 1: return mmioWrite(g_h, b, 8); case 2: return mmioSeek(g_h, 4, SEEK_SET); case 3: return mmioFlush(g_h, 0); case 4: return mmioClose(g_h, 0); case 5: { MMIOINFO q; memset(&q, 0, sizeof q); return mmioGetInfo(g_h, &q, 0); } case 6: return (LONGLONG)mmioSendMessage(g_h, MMIOM_USER, 1, 2); } return -1;
}
static DWORD WINAPI m_thread(void *p) { (void)p; g_opr = m_do(g_op); return 0; }
static char g_first[60];
/* the second call may never come back: then this thread writes the row */
static DWORD WINAPI m_dog(void *p) { (void)p; Sleep(900); g_ret = -98; g_exc = 0; g_err = SEED; ROW("first=%s; the second call (same thread) still waits after 0.9 s; messages READ=%d WRITE=%d SEEK=%d FLUSH=%d CLOSE=%d", g_first, m_cnt[0], m_cnt[1], m_cnt[2], m_cnt[5], m_cnt[4]); NEXT_PROCESS(); return 0; }
static void grp_mmio(int arg)
{
    static const char *const opn[] = { "mmioRead", "mmioWrite", "mmioSeek", "mmioFlush", "mmioClose" }, *const th[] = { "nothing", "mmioClose", "mmioClose_twice", "mmioClose_other_thread", "mmioRead", "mmioRead_other_thread", "mmioGetInfo", "mmioOpen_of_another_file" }; static const int msg[] = { MMIOM_READ, MMIOM_WRITE, MMIOM_SEEK, MMIOM_WRITE, MMIOM_CLOSE };
    int how, op, t; (void)arg;
    for (how = 0; how < 2; how++) for (op = 0; op < 5; op++) for (t = 0; t < 8; t++) {
        MMIOINFO mi; DWORD e; LONGLONG r; char first[60];
        if (!CASE("%s_out_of_the_MMIOPROC.%s.then_%s", how ? "longjmp" : "exception", opn[op], th[t])) continue;
        memset(&mi, 0, sizeof mi); mi.pIOProc = mproc; m_at = -1; g_h = mmioOpenW(NULL, &mi, MMIO_READWRITE | (op == 3 ? MMIO_ALLOCBUF : 0)); if (!g_h) { SKIPROW("not_opened"); continue; }
        if (op == 3) m_do(1);       /* something to flush */
        memset(m_cnt, 0, sizeof m_cnt); m_how = how; m_at = msg[op]; g_jumped = FALSE;
        if (how) { if (!setjmp(m_jb)) { CALL(m_do(op)); } else { g_jumped = TRUE; g_exc = 0; g_ret = -77; g_err = SEED; } } else CALL(m_do(op));
        r = g_ret; e = g_exc; m_at = -1; if (g_jumped) strcpy(first, "jumped"); else if (e) sprintf(first, "exception %lx", e); else sprintf(first, "%lld (procedure not called)", r);
        g_ret = 0; g_exc = 0; g_err = SEED; strcpy(g_first, first); if (t == 1 || t == 2 || t == 4 || t == 6 || t == 7) CloseHandle(CreateThread(NULL, 0, m_dog, NULL, 0, NULL));
        switch (t) {
        case 1: CALL(mmioClose(g_h, 0)); break; case 2: mmioClose(g_h, 0); CALL(mmioClose(g_h, 0)); break; case 4: CALL(m_do(0)); break; case 6: CALL(m_do(5)); break;
        case 7: mi.pIOProc = mproc; PCALL(mmioOpenW(NULL, &mi, MMIO_READWRITE)); if (!g_exc) g_ret = g_ret != 0; break;
        case 3: case 5: { HANDLE x; g_op = t == 3 ? 4 : 0; x = CreateThread(NULL, 0, m_thread, NULL, 0, NULL); if (WaitForSingleObject(x, 700)) { g_ret = -99; ROW("first=%s; the second call still waits after 0.7 s; messages READ=%d WRITE=%d SEEK=%d FLUSH=%d CLOSE=%d", first, m_cnt[0], m_cnt[1], m_cnt[2], m_cnt[5], m_cnt[4]); NEXT_PROCESS(); } g_ret = g_opr; break; }
        }
        ROW("first=%s; messages READ=%d WRITE=%d SEEK=%d FLUSH=%d CLOSE=%d", first, m_cnt[0], m_cnt[1], m_cnt[2], m_cnt[5], m_cnt[4]);
        NEXT_PROCESS();
    }
    for (how = 0; how < 2; how++) if (CASE("%s_out_of_the_MMIOPROC.mmioOpen", how ? "longjmp" : "exception")) {
        MMIOINFO mi; HMMIO h; memset(&mi, 0, sizeof mi); mi.pIOProc = mproc; m_how = how; m_at = MMIOM_OPEN; g_jumped = FALSE; if (how) { if (!setjmp(m_jb)) PCALL(mmioOpenW(NULL, &mi, MMIO_READWRITE)); else g_jumped = TRUE; } else PCALL(mmioOpenW(NULL, &mi, MMIO_READWRITE));
        if (g_jumped) { g_ret = -77; g_exc = 0; g_err = SEED; }
        memset(&mi, 0, sizeof mi); mi.pIOProc = mproc; h = mmioOpenW(NULL, &mi, MMIO_READWRITE); ROW("jumped=%d; a second mmioOpen works=%d", g_jumped, h != NULL); NEXT_PROCESS();
    }
}

/* ---- acmDriverRemove from inside the driver's procedure ---- */
static HACMDRIVERID g_id; static UINT a_at; static int a_other; static char a_log[700], a_in[80];
static const struct { UINT m; const char *n; } am[] = { { DRV_LOAD, "LOAD" }, { DRV_ENABLE, "ENABLE" }, { DRV_OPEN, "OPEN" }, { ACMDM_DRIVER_DETAILS, "DETAILS" }, { ACMDM_FORMATTAG_DETAILS, "FORMATTAG" }, { ACMDM_DRIVER_NOTIFY, "NOTIFY" }, { DRV_CLOSE, "CLOSE" }, { DRV_DISABLE, "DISABLE" }, { DRV_FREE, "FREE" } };
static DWORD WINAPI a_thread(void *p) { *(MMRESULT *)p = acmDriverRemove(g_id, 0); return 0; }
static LRESULT CALLBACK aproc(DWORD_PTR id, HDRVR h, UINT msg, LPARAM l1, LPARAM l2)
{
    size_t i; const char *n = NULL; (void)id; (void)h; (void)l2;
    for (i = 0; i < sizeof am / sizeof *am; i++) if (am[i].m == msg) n = am[i].n;
    if (strlen(a_log) < 250) { if (n) sprintf(a_log + strlen(a_log), " %s", n); else sprintf(a_log + strlen(a_log), " %x", msg); }
    if (msg == a_at && a_at) {
        a_at = 0; strcat(a_log, "(");
        if (a_other) { static MMRESULT r; HANDLE t; r = 7777; t = CreateThread(NULL, 0, a_thread, &r, 0, NULL); if (WaitForSingleObject(t, 700)) strcpy(a_in, "waits"); else sprintf(a_in, "%u", r); CloseHandle(t); }
        else sprintf(a_in, "%u", acmDriverRemove(g_id, 0));
        strcat(a_log, ")");
    }
    switch (msg) {
    case DRV_LOAD: case DRV_FREE: case DRV_OPEN: case DRV_CLOSE: case DRV_ENABLE: case DRV_DISABLE: return 1;
    case ACMDM_DRIVER_DETAILS: { static ACMDRIVERDETAILSW q; ACMDRIVERDETAILSW *d = (void *)l1; DWORD c = d->cbStruct; memset(&q, 0, sizeof q); if (strlen(a_log) < 250) sprintf(a_log + strlen(a_log), "[cbStruct %s]", c == sizeof q ? "right" : c > sizeof q ? "larger" : "smaller"); if (c > sizeof q) c = sizeof q; q.cbStruct = c; q.fccType = ACMDRIVERDETAILS_FCCTYPE_AUDIOCODEC; q.fccComp = ACMDRIVERDETAILS_FCCCOMP_UNDEFINED; q.wMid = 1; q.wPid = 1; q.vdwACM = 0x04000000; q.fdwSupport = ACMDRIVERDETAILS_SUPPORTF_CODEC; q.cFormatTags = 1; memcpy(d, &q, c); return 0; }
    case ACMDM_FORMATTAG_DETAILS: {     /* the one format tag: PCM with one format */
        static ACMFORMATTAGDETAILSW q; ACMFORMATTAGDETAILSW *d = (void *)l1; DWORD c = d->cbStruct;
        if (l2 == ACM_FORMATTAGDETAILSF_INDEX ? d->dwFormatTagIndex != 0 : l2 == ACM_FORMATTAGDETAILSF_FORMATTAG ? d->dwFormatTag != WAVE_FORMAT_PCM : d->dwFormatTag != WAVE_FORMAT_UNKNOWN && d->dwFormatTag != WAVE_FORMAT_PCM) return ACMERR_NOTPOSSIBLE;
        memset(&q, 0, sizeof q); if (c > sizeof q) c = sizeof q; q.cbStruct = c; q.dwFormatTag = WAVE_FORMAT_PCM; q.cbFormatSize = 16; q.fdwSupport = ACMDRIVERDETAILS_SUPPORTF_CODEC; q.cStandardFormats = 1; memcpy(d, &q, c); return 0; }
    }
    return MMSYSERR_NOTSUPPORTED;
}
static void grp_acm(int arg)
{
    int i, o; ACMDRIVERDETAILSW d; HACMDRIVER hd; MMRESULT rd, ro, rc, rr, r2; (void)arg;
    for (o = 0; o < 2; o++) for (i = -1; i < (int)(sizeof am / sizeof *am); i++) {
        if (!CASE("acmDriverRemove.%s.in_%s", o ? "other_thread_while_the_procedure_runs" : "inside_the_procedure", i < 0 ? "no_message" : am[i].n)) continue;
        a_log[0] = 0; strcpy(a_in, "not called"); a_other = o; a_at = i >= 0 ? am[i].m : 0; g_id = NULL; hd = NULL;
        CALL(acmDriverAddW(&g_id, GetModuleHandleW(NULL), (LPARAM)aproc, 0, ACM_DRIVERADDF_FUNCTION)); strcat(a_log, " |details"); memset(&d, 0, sizeof d); d.cbStruct = sizeof d; rd = acmDriverDetailsW(g_id, &d, 0); strcat(a_log, " |open"); ro = acmDriverOpen(&hd, g_id, 0); strcat(a_log, " |close"); rc = ro ? 7777 : acmDriverClose(hd, 0); strcat(a_log, " |remove"); rr = acmDriverRemove(g_id, 0); strcat(a_log, " |again"); r2 = acmDriverRemove(g_id, 0);
        ROW("(acmDriverAdd) remove_inside=%s details=%u open=%u close=%u remove_afterwards=%u again=%u; messages:%s", a_in, rd, ro, rc, rr, r2, a_log); NEXT_PROCESS();
    }
    for (i = 0; i < 4; i++) {       /* one step more each time: which one does the driver not survive? */
        static const char *const sn[] = { "add", "add_remove", "add_details_remove", "add_open_close_remove" };
        if (!CASE("steps.%s", sn[i])) continue;
        a_at = 0; a_log[0] = 0; hd = NULL; CALL(acmDriverAddW(&g_id, GetModuleHandleW(NULL), (LPARAM)aproc, 0, ACM_DRIVERADDF_FUNCTION)); rd = ro = rc = rr = 7777; memset(&d, 0, sizeof d); d.cbStruct = sizeof d;
        if (i == 2) rd = acmDriverDetailsW(g_id, &d, 0);
        if (i == 3) { ro = acmDriverOpen(&hd, g_id, 0); if (!ro) rc = acmDriverClose(hd, 0); }
        if (i) rr = acmDriverRemove(g_id, 0);
        ROW("(acmDriverAdd) details=%u open=%u close=%u remove=%u (7777: not called) heap_ok=%d messages:%s", rd, ro, rc, rr, HeapValidate(GetProcessHeap(), 0, NULL), a_log); NEXT_PROCESS();
    }
    if (CASE("acmDriverRemove.driver_is_open")) { a_at = 0; a_log[0] = 0; acmDriverAddW(&g_id, GetModuleHandleW(NULL), (LPARAM)aproc, 0, ACM_DRIVERADDF_FUNCTION); acmDriverOpen(&hd, g_id, 0); CALL(acmDriverRemove(g_id, 0)); rc = acmDriverClose(hd, 0); rr = acmDriverRemove(g_id, 0); ROW("close=%u remove_afterwards=%u messages:%s", rc, rr, a_log); NEXT_PROCESS(); }
}

/* ---- the console ---- */
static HANDLE g_in;
static void con_open(void) { HANDLE std = GetStdHandle(STD_OUTPUT_HANDLE); FreeConsole(); AllocConsole(); SetStdHandle(STD_OUTPUT_HANDLE, std); g_in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); }
static void con_type(const WCHAR *s)
{
    INPUT_RECORD r[2]; DWORD n;
    for (; *s; s++) {
        KEY_EVENT_RECORD *k = &r[0].Event.KeyEvent; memset(r, 0, sizeof r); r[0].EventType = r[1].EventType = KEY_EVENT; k->bKeyDown = TRUE; k->wRepeatCount = 1; k->uChar.UnicodeChar = *s;
        k->wVirtualKeyCode = *s == '\r' ? VK_RETURN : *s == 8 ? VK_BACK : *s < 27 ? (WORD)(*s + 64) : *s >= 'a' && *s <= 'z' ? (WORD)(*s - 32) : 0; k->wVirtualScanCode = (WORD)MapVirtualKeyW(k->wVirtualKeyCode, 0); if (*s < 27 && *s != '\r' && *s != 8) k->dwControlKeyState = LEFT_CTRL_PRESSED;
        r[1] = r[0]; r[1].Event.KeyEvent.bKeyDown = FALSE; WriteConsoleInputW(g_in, r, 2, &n);
    }
}
static struct { int f; BOOL ret; DWORD n, err; WCHAR b[64]; } K;
static DWORD WINAPI con_reader(void *p)
{
    (void)p; memset(K.b, 0, sizeof K.b); K.n = 0; SetLastError(SEED);
    if (K.f == 0) K.ret = ReadConsoleW(g_in, K.b, 60, &K.n, NULL); else if (K.f == 1) K.ret = ReadConsoleA(g_in, K.b, 60, &K.n, NULL); else if (K.f == 2) K.ret = ReadFile(g_in, K.b, 60, &K.n, NULL);
    else { CONSOLE_READCONSOLE_CONTROL c = { sizeof c, 0, 1u << 4, 0 }; K.ret = ReadConsoleW(g_in, K.b, 60, &K.n, &c); }
    K.err = GetLastError(); return 0;
}
static void con_rec(const INPUT_RECORD *r, DWORD n, char *o)
{
    DWORD i; o[0] = 0; for (i = 0; i < n && i < 6; i++) { if (r[i].EventType == KEY_EVENT) sprintf(o + strlen(o), "{key down=%d char=%04x}", r[i].Event.KeyEvent.bKeyDown, (WORD)r[i].Event.KeyEvent.uChar.UnicodeChar); else sprintf(o + strlen(o), "{type %d}", r[i].EventType); }
}
static void grp_console(int arg)
{
    static const struct { const char *n; const WCHAR *s; } t[] = { { "ab_CtrlD_cd_Enter", L"ab\4cd\r" }, { "CtrlD_Enter", L"\4\r" }, { "CtrlD_CtrlD_Enter", L"\4\4\r" }, { "a_CtrlD_BS_b_Enter", L"a\4\bb\r" }, { "ab_CtrlZ_cd_Enter", L"ab\x1A" L"cd\r" }, { "CtrlZ_Enter", L"\x1A\r" }, { "CtrlA_Enter", L"\1\r" }, { "CtrlD_only", L"\4" } };
    static const char *const fn[] = { "ReadConsoleW", "ReadConsoleA", "ReadFile", "ReadConsoleW_wakeup_mask_CtrlD" }; int f, m, w, i, k; INPUT_RECORD r[8]; DWORD n = 0, c = 0, j; char o[400], q[400]; (void)arg;
    con_open();
    if (CASE("new_console.first_records")) { DWORD md = 0; GetConsoleMode(g_in, &md); GetNumberOfConsoleInputEvents(g_in, &c); memset(r, 0, sizeof r); if (c) { CALL(PeekConsoleInputW(g_in, r, 8, &n)); } else { g_ret = 0; g_exc = 0; g_err = SEED; } con_rec(r, n, o); ROW("events=%lu mode=%lx %s", c, md, o); }
    for (w = 0; w < 3; w++) for (f = 0; f < 4; f++) for (m = 0; m < 2; m++) for (i = 0; i < 8; i++) {
        HANDLE h; int late = 0; if (!CASE("line_read.%s.%s.%s.%s", w == 0 ? "typed_ahead" : w == 1 ? "typed_ahead_then_a_look" : "typed_while_it_waits", fn[f], m ? "echo" : "no_echo", t[i].n)) continue;
        SetConsoleMode(g_in, ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | (m ? ENABLE_ECHO_INPUT : 0)); FlushConsoleInputBuffer(g_in); if (w < 2) con_type(t[i].s); if (w == 1) { PeekConsoleInputW(g_in, r, 8, &n); GetNumberOfConsoleInputEvents(g_in, &c); }
        K.f = f; h = CreateThread(NULL, 0, con_reader, NULL, 0, NULL); if (w == 2) { Sleep(30); con_type(t[i].s); }
        if (WaitForSingleObject(h, 250)) { late = 1; con_type(L"\r"); if (WaitForSingleObject(h, 500)) { g_ret = -99; g_exc = 0; g_err = SEED; ROW("waits also after Enter"); NEXT_PROCESS(); } }
        o[0] = 0; for (j = 0; j < K.n && j < 20; j++) sprintf(o + strlen(o), "%02x ", f == 0 || f == 3 ? K.b[j] : ((BYTE *)K.b)[j]);
        g_ret = K.ret; g_exc = 0; g_err = K.err; ROW("%sn=%lu: %s", late ? "waited for one more Enter; " : "", K.n, o);
    }
    /* a two-byte character and the A functions */
    for (k = 0; k < 6; k++) {
        static const char *const kn[] = { "Peek1_Read1_Read1", "Read1_Read1", "Peek2_Read2", "Read2", "Peek1_Peek1_Read2", "Peek1_ReadW1_ReadW1" }; UINT cp; INPUT_RECORD z[2]; DWORD a = 0, b = 0, d = 0; char x[400]; if (!CASE("two_byte_character.%s", kn[k])) continue;
        cp = GetConsoleCP(); if (!SetConsoleCP(932)) { SKIPROW("no_code_page_932"); continue; }
        SetConsoleMode(g_in, 0); FlushConsoleInputBuffer(g_in); memset(z, 0, sizeof z); z[0].EventType = z[1].EventType = KEY_EVENT; z[0].Event.KeyEvent.bKeyDown = TRUE; z[0].Event.KeyEvent.wRepeatCount = z[1].Event.KeyEvent.wRepeatCount = 1; z[0].Event.KeyEvent.uChar.UnicodeChar = 0x3042; z[1].Event.KeyEvent.bKeyDown = TRUE; z[1].Event.KeyEvent.uChar.UnicodeChar = 'x'; WriteConsoleInputW(g_in, z, 2, &n);
        memset(r, 0, sizeof r); o[0] = q[0] = x[0] = 0;
#define STEP(call, cnt, out) do { memset(r, 0, sizeof r); cnt = 0; call; con_rec(r, cnt, out); } while (0)
        switch (k) {
        case 0: STEP(PeekConsoleInputA(g_in, r, 1, &a), a, o); STEP(CALL(ReadConsoleInputA(g_in, r, 1, &b)), b, q); STEP(ReadConsoleInputA(g_in, r, 1, &d), d, x); break; case 1: STEP(CALL(ReadConsoleInputA(g_in, r, 1, &a)), a, o); STEP(ReadConsoleInputA(g_in, r, 1, &b), b, q); break;
        case 2: STEP(PeekConsoleInputA(g_in, r, 2, &a), a, o); STEP(CALL(ReadConsoleInputA(g_in, r, 2, &b)), b, q); break; case 3: STEP(CALL(ReadConsoleInputA(g_in, r, 2, &a)), a, o); break;
        case 4: STEP(PeekConsoleInputA(g_in, r, 1, &a), a, o); STEP(PeekConsoleInputA(g_in, r, 1, &b), b, q); STEP(CALL(ReadConsoleInputA(g_in, r, 2, &d)), d, x); break; case 5: STEP(PeekConsoleInputA(g_in, r, 1, &a), a, o); STEP(CALL(ReadConsoleInputW(g_in, r, 1, &b)), b, q); GetNumberOfConsoleInputEvents(g_in, &c); if (c) STEP(ReadConsoleInputW(g_in, r, 1, &d), d, x); break;
        }
        GetNumberOfConsoleInputEvents(g_in, &c); ROW("1: %s 2: %s 3: %s left=%lu", o, q, x, c); SetConsoleCP(cp);
    }
}

/* ---- the open security rows ---- */
static BOOL is_system(void) { setup(); return EqualSid(me, system_); }
static void grp_as_system(int arg) { (void)arg; if (!is_system()) { INFO("started_by_the_group_audit", "this user is not SYSTEM"); return; } grp_check(0); }
static int run_wait(WCHAR *c) { STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD x = 999; memset(&si, 0, sizeof si); si.cb = sizeof si; if (!CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return -1; if (WaitForSingleObject(pi.hProcess, 15000)) TerminateProcess(pi.hProcess, 998); GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return (int)x; }
static void grp_audit(int arg)
{
    static char b[400000]; WCHAR c[4 * MAX_PATH], bat[MAX_PATH], out[MAX_PATH], done[MAX_PATH], self[MAX_PATH], tn[40]; char t[4 * MAX_PATH]; HANDLE h; DWORD n = 0; int i, made, ran; char *p, *e; (void)arg;
    if (!CASE("task_as_SYSTEM")) return;
    GetModuleFileNameW(NULL, self, MAX_PATH); path_in(bat, L"run.cmd"); path_in(out, L"out.txt"); path_in(done, L"done.txt"); _snwprintf(tn, 40, L"q1440a%lu", GetCurrentProcessId());
    h = CreateFileW(bat, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); n = (DWORD)snprintf(t, sizeof t, "@\"%ls\" run 25 as_system > \"%ls\"\r\n@echo done> \"%ls\"\r\n", self, out, done); WriteFile(h, t, n, &n, NULL); CloseHandle(h);
    _snwprintf(c, 4 * MAX_PATH, L"schtasks.exe /create /f /tn %ls /sc once /st 00:00 /ru SYSTEM /tr \"cmd.exe /c \\\"%ls\\\"\"", tn, bat); made = run_wait(c);
    _snwprintf(c, 4 * MAX_PATH, L"schtasks.exe /run /tn %ls", tn); ran = made ? -1 : run_wait(c);
    for (i = 0; i < 100 && !ran && !made && GetFileAttributesW(done) == INVALID_FILE_ATTRIBUTES; i++) Sleep(100);
    _snwprintf(c, 4 * MAX_PATH, L"schtasks.exe /delete /f /tn %ls", tn); if (!made) run_wait(c);
    n = 0; h = CreateFileW(out, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { ReadFile(h, b, sizeof b - 1, &n, NULL); CloseHandle(h); } b[n] = 0;
    g_ret = made; g_exc = 0; g_err = SEED; ROW("(schtasks /create) run=%d bytes_of_output=%lu finished=%d", ran, n, GetFileAttributesW(done) != INVALID_FILE_ATTRIBUTES);
    for (p = b; (e = strchr(p, '\n')) != NULL; p = e + 1) if (!strncmp(p, "q1440.as_system.", 16)) put(p, (int)(e - p) + 1);
}
static void grp_odd(int half) { only_k = S_SELFREL_ODD; grp_create(half); }
static void grp_registry(int f) { only_f = f; grp_create(2); }
static void grp_setk(int arg)
{
    int k; (void)arg; setup();
    for (k = 1; k < NSD; k++) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, make(S_VALID), FALSE }; HANDLE h, h2; SECURITY_DESCRIPTOR *d; DWORD info = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION; if (!CASE("SetKernelObjectSecurity.event_created_with_a_descriptor.%s", sdn[k])) continue;
        h = CreateEventW(&sa, TRUE, FALSE, NULL); d = make(k); if (k == S_SACL_PRIV || k == S_SACL_NA) priv(L"SeSecurityPrivilege", 1); if (k == S_FOREIGN_PRIV) priv(L"SeRestorePrivilege", 1); h2 = h;
        if ((k >= S_SACL && k <= S_SACL_NULL) || k == S_SACL_NA) { info |= SACL_SECURITY_INFORMATION; if (DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &h2, EVENT_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, FALSE, 0)) CloseHandle(h); else h2 = h; }
        CALL(SetKernelObjectSecurity(h2, info, d)); ROW("handle_with_ACCESS_SYSTEM_SECURITY=%d", h2 != h); CloseHandle(h2); priv(L"SeSecurityPrivilege", 0); priv(L"SeRestorePrivilege", 0);
    }
}
#ifndef Q_NO_MAIN       /* sweep168 takes parts of this file */
static const Group groups[] = {
    { "rpc", grp_rpc, 0, 0, 25000 }, { "audit", grp_audit, 0, 0, 46000 }, { "as_system", grp_as_system, 0, 0, 20000 }, { "setk", grp_setk, 0, 0, 5000 }, { "odd", grp_odd, 0, 0, 5000 }, { "odd2", grp_odd, 1, 0, 5000 }, { "regcreate", grp_registry, F_REG, 0, 5000 }, { "regset", grp_registry, F_SETR, 0, 5000 },
    { "mmio", grp_mmio, 0, 0, 40000 }, { "acm", grp_acm, 0, 0, 15000 }, { "console", grp_console, 0, 0, 40000 },
};
int main(int argc, char **argv) { (void)main164; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440rpc"); }
#endif

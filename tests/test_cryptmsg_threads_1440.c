/* Wave 1440: one CryptMsg message and several threads, and a pfnStreamOutput that leaves through an exception or calls back
 * with the message. Bugs: CryptMsgUpdate/GetParam/Control had no lock (lost data, corrupted heap); a CryptMsgUpdate from
 * inside the decoder's callback moved the input that was being walked; an exception through CryptMsgUpdate leaked the message.
 * Recorded on Windows 11 26100, x64 = x86 (question 98): an exception out of pfnStreamOutput ends in CryptMsgUpdate, which
 * returns 0 with its code; a CryptMsgUpdate from inside the callback gives 0/80091001, encoder and decoder; another thread's
 * call on the same message waits until the callback has returned, one on another message does not. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <wincrypt.h>
#include <excpt.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %#lx)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define ENC (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)

/* guarded(fn) is __try { fn(); return 0; } __except (EXCEPTION_EXECUTE_HANDLER) { return 1; } (as in followups_589.c) */
#ifdef __x86_64__
__attribute__((used)) long CALLBACK filter(EXCEPTION_POINTERS *e) { (void)e; return EXCEPTION_EXECUTE_HANDLER; }
int guarded(void (*fn)(void));
__asm__(".text\n.globl guarded\n.def guarded; .scl 2; .type 32; .endef\n.seh_proc guarded\nguarded:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n"
    "gs_begin:\n\tcall *%rcx\n\tnop\ngs_end:\n\txorl %eax, %eax\n\taddq $40, %rsp\n\tret\n"
    "gs_except:\n\tmovl $1, %eax\n\taddq $40, %rsp\n\tret\n"
    "\t.seh_handler __C_specific_handler, @except, @unwind\n\t.seh_handlerdata\n\t.long 1\n\t.rva gs_begin, gs_end, filter, gs_except\n\t.text\n\t.seh_endproc\n");
#else
struct frame { void *next; void *handler; void *jb[5]; };
static EXCEPTION_DISPOSITION __cdecl on_exception(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6) return ExceptionContinueSearch;
    RtlUnwind(fr, NULL, rec, NULL);
    __builtin_longjmp(((struct frame *)fr)->jb, 1);
}
static __attribute__((noinline)) int guarded(void (*fn)(void))
{
    struct frame f;
    f.handler = (void *)on_exception;
    if (__builtin_setjmp(f.jb)) { __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next)); return 1; }
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.next));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    fn();
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next) : "memory");
    return 0;
}
#endif

/* ---- four threads feed one digested message, one asks for its content: no byte is lost, no piece is cut */
#define THREADS 4
#define PIECES 6000
#define PIECE 48
static HCRYPTMSG shared;
static volatile LONG started, feeding, refused;
static DWORD WINAPI feeder(void *arg)
{
    BYTE piece[PIECE];
    memset(piece, 'a' + (int)(INT_PTR)arg, sizeof piece);
    InterlockedIncrement(&started);
    while (started < THREADS) YieldProcessor();
    for (int i = 0; i < PIECES; i++) if (!CryptMsgUpdate(shared, piece, sizeof piece, FALSE)) InterlockedIncrement(&refused);
    InterlockedDecrement(&feeding);
    return 0;
}
static DWORD WINAPI asker(void *arg)
{
    (void)arg;
    while (feeding) {
        DWORD n = 0, type = 0, tn = sizeof type;
        CryptMsgGetParam(shared, CMSG_BARE_CONTENT_PARAM, 0, NULL, &n);
        if (!CryptMsgGetParam(shared, CMSG_TYPE_PARAM, 0, &type, &tn) && GetLastError() != (DWORD)CRYPT_E_INVALID_MSG_TYPE) InterlockedIncrement(&refused);
        HCRYPTMSG d = CryptMsgDuplicate(shared);
        CryptMsgClose(d);
    }
    return 0;
}
static ULONGLONG out_bytes;
static BOOL WINAPI keep_out(const void *arg, BYTE *data, DWORD n, BOOL final)
{
    struct { BYTE *p; DWORD n; } *o = (void *)arg; (void)final;
    memcpy(o->p + o->n, data, n); o->n += n;
    return TRUE;
}
static void test_threads(void)
{
    const DWORD total = THREADS * PIECES * PIECE;
    struct { BYTE *p; DWORD n; } o = { malloc(total * 2 + 65536), 0 };
    CMSG_STREAM_INFO si = { CMSG_INDEFINITE_LENGTH, keep_out, &o };
    HANDLE th[THREADS + 1];
    shared = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, &si);
    CHECK(shared != NULL);
    feeding = THREADS;
    for (int i = 0; i < THREADS; i++) th[i] = CreateThread(NULL, 0, feeder, (void *)(INT_PTR)i, 0, NULL);
    th[THREADS] = CreateThread(NULL, 0, asker, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(THREADS + 1, th, TRUE, 60000) == WAIT_OBJECT_0);
    for (int i = 0; i <= THREADS; i++) CloseHandle(th[i]);
    CHECK(!refused && CryptMsgUpdate(shared, NULL, 0, TRUE));
    CryptMsgClose(shared);

    /* decoded again: every piece whole */
    BYTE *plain = malloc(total + 65536);
    struct { BYTE *p; DWORD n; } b = { plain, 0 };
    CMSG_STREAM_INFO so = { 0, keep_out, &b };
    HCRYPTMSG d = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &so);
    CHECK(CryptMsgUpdate(d, o.p, o.n, TRUE));
    CryptMsgClose(d);
    int cut = 0, seen[THREADS] = { 0 };
    for (DWORD i = 0; b.n == total && i < total; i += PIECE) {
        for (int k = 1; k < PIECE; k++) cut += plain[i + k] != plain[i];
        seen[(plain[i] - 'a') & (THREADS - 1)]++;
    }
    if (b.n != total || cut) { printf("FAIL: %lu of %lu bytes, %d in a piece of another thread\n", b.n, total, cut); fails++; }
    for (int i = 0; i < THREADS; i++) CHECK(seen[i] == PIECES);
    free(o.p); free(plain);
}
/* ---- a decoder that threads feed (cut short: refused) and read at once takes the whole message afterwards */
static BYTE signed_msg[1100000]; static DWORD signed_len;
static DWORD WINAPI reader(void *arg)
{
    (void)arg;
    while (feeding) {
        BYTE buf[256]; DWORD n = sizeof buf;
        CryptMsgGetParam(shared, CMSG_COMPUTED_HASH_PARAM, 0, buf, &n);
        n = 0; CryptMsgGetParam(shared, CMSG_CONTENT_PARAM, 0, NULL, &n);
        CryptMsgControl(shared, 0, CMSG_CTRL_VERIFY_HASH, NULL);
        CryptMsgUpdate(shared, signed_msg, signed_len - 1, TRUE);   /* fails and starts afresh */
    }
    return 0;
}
static void test_decode_threads(void)
{
    CMSG_HASHED_ENCODE_INFO hi; memset(&hi, 0, sizeof hi);
    static BYTE body[60000];
    hi.cbSize = sizeof hi; hi.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    HCRYPTMSG e = CryptMsgOpenToEncode(ENC, 0, CMSG_HASHED, &hi, NULL, NULL);
    signed_len = sizeof signed_msg;
    CHECK(e && CryptMsgUpdate(e, body, sizeof body, TRUE) && CryptMsgGetParam(e, CMSG_CONTENT_PARAM, 0, signed_msg, &signed_len));
    CryptMsgClose(e);
    DWORD end = GetTickCount() + 700;
    int rounds = 0, bad = 0;
    while ((int)(GetTickCount() - end) < 0) {
        HANDLE th[3];
        shared = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
        feeding = 1;
        for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, reader, NULL, 0, NULL);
        for (int i = 0; i < 20; i++) CryptMsgUpdate(shared, signed_msg, signed_len - 1, TRUE);   /* fails and starts afresh */
        bad += !CryptMsgUpdate(shared, signed_msg, signed_len, TRUE);
        bad += !CryptMsgControl(shared, 0, CMSG_CTRL_VERIFY_HASH, NULL);
        InterlockedExchange(&feeding, 0);
        WaitForMultipleObjects(3, th, TRUE, 60000);
        for (int i = 0; i < 3; i++) CloseHandle(th[i]);
        CryptMsgClose(shared);
        rounds++;
    }
    CHECK(rounds && !bad);
}

/* ---- two threads give one decoder the same whole message: always one is taken, the other is told CRYPT_E_MSG_ERROR (recorded on
 * Windows 11 26100, 60 of 60; the old runtime ended with exit code 3) */
static volatile LONG at_gate;
static DWORD WINAPI whole_feeder(void *arg)
{
    (void)arg;
    InterlockedIncrement(&at_gate);
    while (at_gate < 2) YieldProcessor();
    return CryptMsgUpdate(shared, signed_msg, signed_len, TRUE) ? 0 : GetLastError();
}
static void test_decode_twice(void)
{
    static BYTE body[1000000];   /* (long enough for the two to meet) */
    CMSG_HASHED_ENCODE_INFO hi; memset(&hi, 0, sizeof hi);
    hi.cbSize = sizeof hi; hi.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    HCRYPTMSG e = CryptMsgOpenToEncode(ENC, 0, CMSG_HASHED, &hi, NULL, NULL);
    signed_len = sizeof signed_msg;
    CHECK(e && CryptMsgUpdate(e, body, sizeof body, TRUE) && CryptMsgGetParam(e, CMSG_CONTENT_PARAM, 0, signed_msg, &signed_len));
    CryptMsgClose(e);
    for (int i = 0; i < 60; i++) {
        HANDLE th[2]; DWORD r[2] = { 99, 99 };
        shared = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
        at_gate = 0;
        for (int k = 0; k < 2; k++) th[k] = CreateThread(NULL, 0, whole_feeder, NULL, 0, NULL);
        WaitForMultipleObjects(2, th, TRUE, 60000);
        for (int k = 0; k < 2; k++) { GetExitCodeThread(th[k], &r[k]); CloseHandle(th[k]); }
        CHECK((!r[0] && r[1] == (DWORD)CRYPT_E_MSG_ERROR) || (!r[1] && r[0] == (DWORD)CRYPT_E_MSG_ERROR));
        CHECK(CryptMsgControl(shared, 0, CMSG_CTRL_VERIFY_HASH, NULL));
        CryptMsgClose(shared);
    }
}

/* ---- the callback raises: CryptMsgUpdate fails with the exception's code, the message is free for other threads, and can be closed */
static HCRYPTMSG hot;
static int raise_now;   /* 1 RaiseException, 2 an access violation */
static BOOL WINAPI raising_out(const void *arg, BYTE *data, DWORD n, BOOL final)
{
    (void)arg; (void)data; (void)n; (void)final;
    if (raise_now == 1) RaiseException(0xE0001440, 0, 0, NULL);
    if (raise_now == 2) *(volatile int *)16 = 1;
    return TRUE;
}
static BOOL fed; static DWORD fed_error;
static void feed_hot(void)
{
    SetLastError(0xBADF00D);
    fed = CryptMsgUpdate(hot, (const BYTE *)"0123456789", 10, FALSE);
    fed_error = GetLastError();
}
static DWORD WINAPI other_thread(void *arg)
{
    DWORD type = 0, n = sizeof type;
    (void)arg;
    return CryptMsgGetParam(hot, CMSG_TYPE_PARAM, 0, &type, &n) || GetLastError() != ERROR_INVALID_HANDLE;
}
static void test_exception(int decode)
{
    static const BYTE head[] = { 0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x80, 0x24, 0x80, 0x04, 0x81, 0xF0 };
    CMSG_STREAM_INFO si = { CMSG_INDEFINITE_LENGTH, raising_out, NULL };
    hot = decode ? CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &si) : CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, &si);
    CHECK(hot != NULL);
    raise_now = 0;
    if (decode) CHECK(CryptMsgUpdate(hot, head, sizeof head, FALSE));
    for (int i = 0; i < 10; i++) {   /* (more often than a thread has room for held locks) */
        raise_now = 1 + i % 2;
        fed = TRUE;
        CHECK(guarded(feed_hot) == 0);   /* it does not reach the handler around the call */
        if (fed || fed_error != (raise_now == 1 ? 0xE0001440 : 0xC0000005)) { printf("FAIL: exception %d: returned %d, error %#lx\n", raise_now, fed, fed_error); fails++; }
    }
    HANDLE th = CreateThread(NULL, 0, other_thread, NULL, 0, NULL);
    BOOL free_again = WaitForSingleObject(th, 5000) == WAIT_OBJECT_0;
    CHECK(free_again);   /* else the raising thread still holds the message */
    raise_now = 0;
    if (decode && free_again) CHECK(CryptMsgUpdate(hot, (const BYTE *)"x", 1, FALSE));   /* not "inside the callback" for ever */
    CHECK(CryptMsgClose(hot));
    CloseHandle(th);
}

/* ---- the callback uses its message: reading, a second reference and closing work; feeding it is refused */
static int nested_updates, nested_params;
static BOOL WINAPI nesting_out(const void *arg, BYTE *data, DWORD n, BOOL final)
{
    static BYTE more[100000];
    DWORD type = 0, tn = sizeof type;
    BYTE before = n ? data[n - 1] : 0;
    (void)arg; (void)final;
    if (CryptMsgGetParam(hot, CMSG_TYPE_PARAM, 0, &type, &tn) && type == CMSG_DATA) nested_params++;
    if (CryptMsgUpdate(hot, more, sizeof more, FALSE) || GetLastError() != (DWORD)CRYPT_E_MSG_ERROR) nested_updates++;
    if (CryptMsgUpdate(hot, more, 1, TRUE) || GetLastError() != (DWORD)CRYPT_E_MSG_ERROR) nested_updates++;
    if (n && data[n - 1] != before) nested_updates += 100;
    return arg ? keep_out(arg, data, n, final) : TRUE;
}
/* ---- another thread's calls while the callback runs: the same message makes them wait, another one does not */
static HCRYPTMSG elsewhere;
static HANDLE turn[3], callers[3];   /* the callers: GetParam and Update on the same message, both on another one */
static volatile LONG returned[3], during[3];
static BOOL answers[3]; static DWORD answer_errors[3];
static DWORD WINAPI caller(void *arg)
{
    int i = (int)(INT_PTR)arg;
    DWORD type = 0, n = sizeof type;
    HCRYPTMSG m = i == 2 ? elsewhere : hot;
    SetEvent(turn[i]);
    SetLastError(0);
    answers[i] = i == 0 ? CryptMsgGetParam(m, CMSG_TYPE_PARAM, 0, &type, &n) : CryptMsgUpdate(m, (const BYTE *)"abc", 3, FALSE);
    answer_errors[i] = GetLastError();
    InterlockedExchange(&returned[i], 1);
    return 0;
}
static BOOL WINAPI waiting_out(const void *arg, BYTE *data, DWORD n, BOOL final)
{
    (void)arg; (void)data; (void)n; (void)final;
    if (callers[0]) return TRUE;
    for (int i = 0; i < 3; i++) callers[i] = CreateThread(NULL, 0, caller, (void *)(INT_PTR)i, 0, NULL);
    CHECK(WaitForMultipleObjects(3, turn, TRUE, 10000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(callers[2], 10000) == WAIT_OBJECT_0);   /* another message: answered at once */
    Sleep(200);
    for (int i = 0; i < 3; i++) during[i] = returned[i];
    return TRUE;
}
static BOOL WINAPI no_out(const void *arg, BYTE *data, DWORD n, BOOL final) { (void)arg; (void)data; (void)n; (void)final; return TRUE; }
static void test_blocking(int decode)
{
    static const BYTE whole[] = { 0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x80, 0x24, 0x80, 0x04, 0x03, 'x', 'y', 'z',
                                  0, 0, 0, 0, 0, 0 };
    CMSG_STREAM_INFO si = { CMSG_INDEFINITE_LENGTH, waiting_out, NULL }, sn = { CMSG_INDEFINITE_LENGTH, no_out, NULL };
    for (int i = 0; i < 3; i++) { turn[i] = CreateEventW(NULL, TRUE, FALSE, NULL); callers[i] = NULL; returned[i] = during[i] = 0; }
    hot = decode ? CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &si) : CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, &si);
    elsewhere = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, &sn);
    CHECK(hot && elsewhere && CryptMsgUpdate(hot, whole, sizeof whole, TRUE));
    CHECK(callers[0] && WaitForMultipleObjects(3, callers, TRUE, 10000) == WAIT_OBJECT_0);
    CHECK(!during[0] && !during[1] && during[2]);
    if (decode) CHECK(answers[0]);
    else CHECK(!answers[0] && answer_errors[0] == (DWORD)CRYPT_E_INVALID_MSG_TYPE);
    CHECK(!answers[1] && answer_errors[1] == (DWORD)CRYPT_E_MSG_ERROR);   /* the message was finished meanwhile */
    CHECK(answers[2]);
    for (int i = 0; i < 3; i++) { CloseHandle(turn[i]); CloseHandle(callers[i]); }
    CHECK(CryptMsgClose(hot) && CryptMsgClose(elsewhere));
}
static BOOL WINAPI closing_out(const void *arg, BYTE *data, DWORD n, BOOL final)
{
    (void)arg; (void)data; (void)final;
    out_bytes += n;
    if (hot) { CryptMsgClose(hot); hot = NULL; }   /* the running update keeps the message */
    return TRUE;
}
static void test_nested(void)
{
    static BYTE body[5000], enc[6000];
    struct { BYTE *p; DWORD n; } o = { enc, 0 };
    CMSG_STREAM_INFO so = { CMSG_INDEFINITE_LENGTH, keep_out, &o }, sn = { 0, nesting_out, NULL }, sc = { 0, closing_out, NULL };
    HCRYPTMSG e = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, &so);
    CHECK(e && CryptMsgUpdate(e, body, 2500, FALSE) && CryptMsgUpdate(e, body, 2500, TRUE));
    CryptMsgClose(e);
    hot = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &sn);
    CHECK(CryptMsgUpdate(hot, enc, 3000, FALSE) && CryptMsgUpdate(hot, enc + 3000, o.n - 3000, TRUE));
    CHECK(nested_params >= 2 && !nested_updates);
    CHECK(CryptMsgClose(hot));
    /* the encoder refuses it too, and what it writes is not disturbed */
    static BYTE enc2[6000];
    struct { BYTE *p; DWORD n; } o2 = { enc2, 0 };
    CMSG_STREAM_INFO se = { CMSG_INDEFINITE_LENGTH, nesting_out, &o2 };
    hot = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, &se);
    CHECK(hot && CryptMsgUpdate(hot, body, 2500, FALSE) && CryptMsgUpdate(hot, body, 2500, TRUE));
    CHECK(!nested_updates && o2.n == o.n && !memcmp(enc, enc2, o.n));
    CHECK(CryptMsgClose(hot));
    hot = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &sc);
    out_bytes = 0;
    CHECK(CryptMsgUpdate(hot, enc, o.n, TRUE) && out_bytes == 5000 && !hot);
}

/* an argument: only this part */
/* every piece of an indefinite message is an OCTET STRING of its own */
static BYTE head[8]; static DWORD head_len, pieces_out;
static BOOL WINAPI head_out(const void *arg, BYTE *data, DWORD n, BOOL final)
{
    (void)arg; (void)final;
    if (++pieces_out == 1 && n <= sizeof head) { memcpy(head, data, n); head_len = n; }
    return TRUE;
}
static void test_piece_headers(void)
{
    static const struct { DWORD n; BYTE len, der[4]; } want[] = {
        { 1, 2, { 4, 1 } }, { 127, 2, { 4, 0x7F } }, { 128, 3, { 4, 0x81, 0x80 } }, { 255, 3, { 4, 0x81, 0xFF } },
        { 256, 4, { 4, 0x82, 1, 0 } }, { 65535, 4, { 4, 0x82, 0xFF, 0xFF } } };
    CMSG_STREAM_INFO si = { CMSG_INDEFINITE_LENGTH, head_out, NULL };
    HCRYPTMSG m = CryptMsgOpenToEncode(ENC, 0, CMSG_DATA, NULL, NULL, &si);
    static const BYTE big[65536];
    CHECK(m && CryptMsgUpdate(m, big, 1, FALSE));
    for (int i = 0; i < (int)ARRAYSIZE(want); i++) {
        pieces_out = head_len = 0;
        CHECK(CryptMsgUpdate(m, big, want[i].n, FALSE) && pieces_out == 2 && head_len == want[i].len && !memcmp(head, want[i].der, head_len));
    }
    pieces_out = head_len = 0;
    CHECK(CryptMsgUpdate(m, big, 65536, FALSE) && pieces_out == 2 && head_len == 5 && !memcmp(head, "\x04\x83\x01\x00\x00", 5));
    CHECK(CryptMsgClose(m));
}

int main(int argc, char **argv)
{
#define PART(n) (argc < 2 || !strcmp(argv[1], n))
    setvbuf(stdout, NULL, _IONBF, 0);
    if (PART("headers")) test_piece_headers();
    if (PART("nested")) test_nested();
    if (PART("exception")) test_exception(0);
    if (PART("exception-decode")) test_exception(1);
    if (PART("blocking")) test_blocking(0);
    if (PART("blocking-decode")) test_blocking(1);
    if (PART("threads")) test_threads();
    if (PART("decode")) test_decode_threads();
    if (PART("decode-twice")) test_decode_twice();
    if (fails) { printf("%d failed\n", fails); return 1; }
    printf("TEST_CRYPTMSG_THREADS_1440 OK\n");
    return 0;
}

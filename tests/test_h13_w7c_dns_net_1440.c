/*
 * Regression test for Hunt-13 Wave 7C (DNSAPI, IPHLPAPI, NetAPI32 & DHCP):
 *   1. H13S-6  (iphlpapi.cpp): subscribe (NotifyIpInterfaceChange / NotifyUnicastIpAddressChange /
 *              NotifyRouteChange2) probes out and writes *out via tt_poke before subs.push_back
 *              so unwritable out returns ERROR_INVALID_PARAMETER without faulting or leaking into subs,
 *              and *out is already populated when the initial notification callback runs.
 *   2. H13S-21 (dnsapi.cpp): Dns_WriteQuestionToMessage validates/probes BufferLength (0, 0xFFFF,
 *              exceeding writable page, small valid buffer); Dns_SkipToRecord guards pointer
 *              overflow/underflow/rdlen wraparound and past-end idx; mDNS resolve/dereg workers
 *              free their heap args before invoking guest callbacks.
 *   3. H13S-23 (iphlpapi.cpp): echo_apc copies callback/ctx/iosb to stack and deletes echo_job
 *              before invoking the guest APC so SEH unwind inside the APC does not leak echo_job.
 *   4. H13S-11 (netapi32.cpp, dhcpcsvc.cpp, dnsapi.cpp): no raw guest pointer deref/write under
 *              non-recursive host mutexes (NetScheduleJobAdd, NetShareCheck, HostsFile_ReadLine,
 *              Dhcpv6IsEnabled, Dhcpv6SetUserClass) under concurrent VirtualProtect(PAGE_NOACCESS).
 *   5. H13S-2  (dnsapi.cpp): DnsAcquireContextHandle_W/_A/_UTF8 probes out/id/strings and caps
 *              counted credential lengths (no std::terminate on 0x40000000, no crash on bad ptrs).
 */
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0137C01u

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static HMODULE g_dns, g_iph, g_net, g_dhcp6;
static BYTE *g_ro_page;
static BYTE *g_guard_pair; /* page 0 RW, page 1 NOACCESS */

/* ================================================================== 1. H13S-6 (iphlpapi subscribe) */
typedef void (WINAPI *mib_cb_t)(void *ctx, void *row, int type);
typedef DWORD (WINAPI *pNotifyIp_t)(USHORT, mib_cb_t, void *, BOOLEAN, HANDLE *);
typedef DWORD (WINAPI *pCancelMib_t)(HANDLE);

struct sub_call_ctx {
    pNotifyIp_t fn;
    USHORT family;
    mib_cb_t cb;
    void *ctx;
    BOOLEAN initial;
    HANDLE *out;
    DWORD rc;
};

static void call_sub_seh(void *p)
{
    struct sub_call_ctx *c = (struct sub_call_ctx *)p;
    c->rc = c->fn(c->family, c->cb, c->ctx, c->initial, c->out);
}

static volatile LONG g_bad_sub_hits = 0;
static void WINAPI bad_sub_cb(void *ctx, void *row, int type)
{
    (void)ctx; (void)row; (void)type;
    InterlockedIncrement(&g_bad_sub_hits);
}

struct init_check_ctx {
    HANDLE handle;
    volatile LONG initial_seen;
    volatile LONG handle_was_set;
};

static void WINAPI init_check_cb(void *ctx, void *row, int type)
{
    struct init_check_ctx *ic = (struct init_check_ctx *)ctx;
    (void)row;
    if (type == 3 /* MibInitialNotification */) {
        InterlockedIncrement(&ic->initial_seen);
        if (ic->handle != NULL) InterlockedIncrement(&ic->handle_was_set);
    }
}

static void test_h13s_6_iphlpapi_subscribe(void)
{
    pNotifyIp_t fn_if  = (pNotifyIp_t)(void *)GetProcAddress(g_iph, "NotifyIpInterfaceChange");
    pNotifyIp_t fn_uni = (pNotifyIp_t)(void *)GetProcAddress(g_iph, "NotifyUnicastIpAddressChange");
    pNotifyIp_t fn_rt  = (pNotifyIp_t)(void *)GetProcAddress(g_iph, "NotifyRouteChange2");
    pCancelMib_t fn_cancel = (pCancelMib_t)(void *)GetProcAddress(g_iph, "CancelMibChangeNotify2");
    CHECK(fn_if && fn_uni && fn_rt && fn_cancel, "iphlpapi Notify* exports missing");
    if (!fn_if || !fn_uni || !fn_rt || !fn_cancel) return;

    pNotifyIp_t fns[3] = { fn_if, fn_uni, fn_rt };
    const char *names[3] = { "NotifyIpInterfaceChange", "NotifyUnicastIpAddressChange", "NotifyRouteChange2" };
    g_bad_sub_hits = 0;

    for (int i = 0; i < 3; i++) {
        /* Read-only out pointer must fail cleanly with ERROR_INVALID_PARAMETER, no AV, no callback */
        struct sub_call_ctx sc = { fns[i], 0 /* AF_UNSPEC */, bad_sub_cb, NULL, TRUE, (HANDLE *)g_ro_page, 0 };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_sub_seh, &sc, &n);
        CHECK(!caught && sc.rc == ERROR_INVALID_PARAMETER,
              "%s(ro_page) caught=%d code=0x%lx rc=%lu", names[i], caught, (unsigned long)n.code, (unsigned long)sc.rc);

        /* Unmapped low out pointer */
        sc.out = (HANDLE *)(uintptr_t)0x1000;
        sc.initial = FALSE;
        sc.rc = 0;
        n.asked = 0; n.code = 0;
        caught = seh_call(call_sub_seh, &sc, &n);
        CHECK(!caught && sc.rc == ERROR_INVALID_PARAMETER,
              "%s(0x1000) caught=%d code=0x%lx rc=%lu", names[i], caught, (unsigned long)n.code, (unsigned long)sc.rc);
    }
    CHECK(g_bad_sub_hits == 0, "bad subscribe invoked callback %ld times", (long)g_bad_sub_hits);

    /* Valid call with initial=TRUE: *out must already be populated inside the synchronous callback */
    struct init_check_ctx ic = { NULL, 0, 0 };
    DWORD rc = fn_if(0 /* AF_UNSPEC */, init_check_cb, &ic, TRUE, &ic.handle);
    CHECK(rc == NO_ERROR && ic.handle != NULL, "valid NotifyIpInterfaceChange rc=%lu h=%p", (unsigned long)rc, ic.handle);
    CHECK(ic.initial_seen == 1 && ic.handle_was_set == 1,
          "initial callback seen=%ld handle_was_set=%ld", (long)ic.initial_seen, (long)ic.handle_was_set);
    if (ic.handle) CHECK(fn_cancel(ic.handle) == NO_ERROR, "CancelMibChangeNotify2 failed");
}

/* ================================================================== 2. H13S-21 (dnsapi packet + mDNS) */
typedef struct {
    void *pNext;
    WORD BufferLength;
    WORD MessageLength;
    DWORD fTcp;
    DWORD fSwapped;
    int Socket;
    BYTE RemoteAddr[32];
    BYTE MessageHead[12];
    BYTE MessageBody[512];
} TEST_DNS_MSG_BUF;

typedef BOOL  (WINAPI *pDnsWriteQ_t)(TEST_DNS_MSG_BUF *, const char *, WORD, BOOL);
typedef BYTE *(WINAPI *pDnsSkipRec_t)(const BYTE *, const BYTE *, DWORD);

typedef struct {
    WCHAR *pszInstanceName;
    WCHAR *pszHostName;
    DWORD *ip4Address;
    BYTE  *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    WCHAR **keys;
    WCHAR **values;
    DWORD dwInterfaceIndex;
} TEST_DNS_SVC_INST;

typedef void (WINAPI *pDnsRegCb_t)(DWORD, void *, TEST_DNS_SVC_INST *);
typedef void (WINAPI *pDnsResCb_t)(DWORD, void *, TEST_DNS_SVC_INST *);

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    TEST_DNS_SVC_INST *pServiceInstance;
    pDnsRegCb_t pRegisterCompletionCallback;
    void *pQueryContext;
    HANDLE hCredentials;
    BOOL unicastEnabled;
} TEST_DNS_REG_REQ;

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    WCHAR *QueryName;
    pDnsResCb_t pResolveCompletionCallback;
    void *pQueryContext;
} TEST_DNS_RES_REQ;

typedef struct { void *reserved; } TEST_DNS_SVC_CANCEL;

typedef TEST_DNS_SVC_INST *(WINAPI *pDnsSvcCtor_t)(PCWSTR, PCWSTR, DWORD *, BYTE *, WORD, WORD, WORD, DWORD, PCWSTR *, PCWSTR *);
typedef void (WINAPI *pDnsSvcFree_t)(TEST_DNS_SVC_INST *);
typedef LONG (WINAPI *pDnsSvcReg_t)(TEST_DNS_REG_REQ *, TEST_DNS_SVC_CANCEL *);
typedef LONG (WINAPI *pDnsSvcDeReg_t)(TEST_DNS_REG_REQ *, TEST_DNS_SVC_CANCEL *);
typedef LONG (WINAPI *pDnsSvcRes_t)(TEST_DNS_RES_REQ *, TEST_DNS_SVC_CANCEL *);

struct mdns_ev_ctx {
    HANDLE ev;
    pDnsSvcFree_t fn_free;
    int exit_thread;
};

static void WINAPI mdns_reg_cb(DWORD status, void *ctx, TEST_DNS_SVC_INST *inst)
{
    struct mdns_ev_ctx *c = (struct mdns_ev_ctx *)ctx;
    (void)status;
    if (inst && c->fn_free) c->fn_free(inst);
    SetEvent(c->ev);
    if (c->exit_thread) ExitThread(0);
}

static void test_h13s_21_dns_packet_and_mdns(void)
{
    pDnsWriteQ_t fn_wq = (pDnsWriteQ_t)(void *)GetProcAddress(g_dns, "Dns_WriteQuestionToMessage");
    pDnsSkipRec_t fn_skip = (pDnsSkipRec_t)(void *)GetProcAddress(g_dns, "Dns_SkipToRecord");
    CHECK(fn_wq && fn_skip, "Dns_WriteQuestionToMessage / Dns_SkipToRecord missing");
    if (fn_wq && fn_skip) {
        size_t hdr_off = offsetof(TEST_DNS_MSG_BUF, MessageBody);

        /* BufferLength == 0 -> FALSE */
        TEST_DNS_MSG_BUF msg;
        memset(&msg, 0, sizeof msg);
        msg.BufferLength = 0;
        CHECK(!fn_wq(&msg, "a.b", 1, FALSE), "WriteQuestion(BufferLength=0) must fail");

        /* BufferLength == 0xFFFF (> 65535 - 12) -> FALSE */
        memset(&msg, 0, sizeof msg);
        msg.BufferLength = 0xFFFF;
        CHECK(!fn_wq(&msg, "a.b", 1, FALSE), "WriteQuestion(BufferLength=0xFFFF) must fail");

        /* BufferLength exceeds writable memory before guard page -> FALSE */
        TEST_DNS_MSG_BUF *m128 = (TEST_DNS_MSG_BUF *)(g_guard_pair + 0x1000 - hdr_off - 128);
        memset(m128, 0, hdr_off + 128);
        m128->BufferLength = 512;
        CHECK(!fn_wq(m128, "a.b", 1, FALSE), "WriteQuestion(BufferLength=512 > 128 writable) must fail");

        /* Small valid buffer (32 bytes before guard page) -> TRUE */
        TEST_DNS_MSG_BUF *m32 = (TEST_DNS_MSG_BUF *)(g_guard_pair + 0x1000 - hdr_off - 32);
        memset(m32, 0, hdr_off + 32);
        m32->BufferLength = 32;
        CHECK(fn_wq(m32, "a.b", 1, FALSE) && m32->MessageLength == 12 + 5 + 4,
              "WriteQuestion(BufferLength=32) failed (len=%u)", (unsigned)m32->MessageLength);

        /* Dns_SkipToRecord: crafted packet with rdlen = 0xFFFF */
        static const BYTE bad_pkt[] = {
            0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
            1, 'a', 0, 0, 1, 0, 1,                              /* question (7B, ends at offset 19) */
            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0xFF, 0xFF     /* RR with rdlen=0xFFFF (12B) */
        };
        CHECK(fn_skip(bad_pkt, bad_pkt + sizeof(bad_pkt), 1) == NULL,
              "SkipToRecord(rdlen=0xFFFF) must return NULL");
        /* 0 records after question: idx=0 returns pkt+19, idx=1 must return NULL */
        CHECK(fn_skip(bad_pkt, bad_pkt + 19, 0) == bad_pkt + 19,
              "SkipToRecord(0 recs, idx=0) must return end of question");
        CHECK(fn_skip(bad_pkt, bad_pkt + 19, 1) == NULL,
              "SkipToRecord(0 recs, idx=1) must return NULL");
        /* Pointer wrap / inverted range */
        CHECK(fn_skip((const BYTE *)(uintptr_t)-4, (const BYTE *)(uintptr_t)0x1000, 0) == NULL,
              "SkipToRecord(wrap hdr) must return NULL");
        CHECK(fn_skip(bad_pkt + 19, bad_pkt, 0) == NULL,
              "SkipToRecord(hdr > end) must return NULL");
        /* Valid packet with 2 records */
        static const BYTE ok_pkt[] = {
            0, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0,
            1, 'a', 0, 0, 1, 0, 1,                              /* ends at 19 */
            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4,  /* ends at 35 */
            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 5, 6, 7, 8   /* ends at 51 */
        };
        CHECK(fn_skip(ok_pkt, ok_pkt + sizeof(ok_pkt), 0) == ok_pkt + 19, "SkipToRecord idx=0");
        CHECK(fn_skip(ok_pkt, ok_pkt + sizeof(ok_pkt), 1) == ok_pkt + 35, "SkipToRecord idx=1");
        CHECK(fn_skip(ok_pkt, ok_pkt + sizeof(ok_pkt), 2) == ok_pkt + 51, "SkipToRecord idx=2");
        CHECK(fn_skip(ok_pkt, ok_pkt + sizeof(ok_pkt), 3) == NULL, "SkipToRecord idx=3");
    }

    /* mDNS register -> local resolve (ExitThread in callback) -> deregister (ExitThread in callback) */
    pDnsSvcCtor_t fn_ctor = (pDnsSvcCtor_t)(void *)GetProcAddress(g_dns, "DnsServiceConstructInstance");
    pDnsSvcFree_t fn_free = (pDnsSvcFree_t)(void *)GetProcAddress(g_dns, "DnsServiceFreeInstance");
    pDnsSvcReg_t  fn_reg  = (pDnsSvcReg_t)(void *)GetProcAddress(g_dns, "DnsServiceRegister");
    pDnsSvcDeReg_t fn_dereg = (pDnsSvcDeReg_t)(void *)GetProcAddress(g_dns, "DnsServiceDeRegister");
    pDnsSvcRes_t  fn_res  = (pDnsSvcRes_t)(void *)GetProcAddress(g_dns, "DnsServiceResolve");
    if (fn_ctor && fn_free && fn_reg && fn_dereg && fn_res) {
        WCHAR sname[128];
        wsprintfW(sname, L"h13w7c_%lu._http._tcp.local", (unsigned long)GetCurrentProcessId());
        DWORD ip4 = 0x0100007Fu;
        TEST_DNS_SVC_INST *inst = fn_ctor(sname, L"localhost.local", &ip4, NULL, 8080, 0, 0, 0, NULL, NULL);
        CHECK(inst != NULL, "DnsServiceConstructInstance");
        if (inst) {
            HANDLE ev_reg = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct mdns_ev_ctx rctx = { ev_reg, fn_free, 0 };
            TEST_DNS_REG_REQ rreq = { 1, 0, inst, mdns_reg_cb, &rctx, NULL, FALSE };
            TEST_DNS_SVC_CANCEL rcan = { NULL };
            LONG r = fn_reg(&rreq, &rcan);
            CHECK(r == 9506 /* DNS_REQUEST_PENDING */, "DnsServiceRegister r=%ld", (long)r);
            if (r == 9506) {
                CHECK(WaitForSingleObject(ev_reg, 3000) == WAIT_OBJECT_0, "reg callback wait");

                /* Resolve local service with ExitThread inside callback (exercises resolve_local_worker_thread) */
                HANDLE ev_res = CreateEventW(NULL, TRUE, FALSE, NULL);
                struct mdns_ev_ctx res_ctx = { ev_res, fn_free, 1 };
                TEST_DNS_RES_REQ qreq = { 1, 0, sname, mdns_reg_cb, &res_ctx };
                TEST_DNS_SVC_CANCEL qcan = { NULL };
                LONG qr = fn_res(&qreq, &qcan);
                CHECK(qr == 9506, "DnsServiceResolve qr=%ld", (long)qr);
                if (qr == 9506)
                    CHECK(WaitForSingleObject(ev_res, 3000) == WAIT_OBJECT_0, "resolve callback wait");
                CloseHandle(ev_res);

                /* DeRegister with ExitThread inside callback (exercises dereg_worker_thread) */
                HANDLE ev_dr = CreateEventW(NULL, TRUE, FALSE, NULL);
                struct mdns_ev_ctx dr_ctx = { ev_dr, fn_free, 1 };
                TEST_DNS_REG_REQ dreq = { 1, 0, inst, mdns_reg_cb, &dr_ctx, NULL, FALSE };
                LONG dr = fn_dereg(&dreq, NULL);
                CHECK(dr == 9506, "DnsServiceDeRegister dr=%ld", (long)dr);
                if (dr == 9506)
                    CHECK(WaitForSingleObject(ev_dr, 3000) == WAIT_OBJECT_0, "dereg callback wait");
                CloseHandle(ev_dr);
            }
            CloseHandle(ev_reg);
            fn_free(inst);
        }
    }
}

/* ================================================================== 3. H13S-23 (iphlpapi echo_apc SEH) */
typedef HANDLE (WINAPI *pIcmpCreate_t)(void);
typedef BOOL   (WINAPI *pIcmpClose_t)(HANDLE);
typedef DWORD  (WINAPI *pIcmpSend2_t)(HANDLE, HANDLE, void *, void *, DWORD, void *, WORD, void *, void *, DWORD, DWORD);

static volatile LONG g_echo_apc_runs = 0;
static volatile LONG g_echo_iosb_on_stack = 0;

static void WINAPI echo_seh_apc(void *ctx, void *iosb, ULONG reserved)
{
    volatile int local_marker = 0;
    uintptr_t diff = (uintptr_t)&local_marker > (uintptr_t)iosb
                   ? (uintptr_t)&local_marker - (uintptr_t)iosb
                   : (uintptr_t)iosb - (uintptr_t)&local_marker;
    (void)reserved;
    if (ctx == (void *)(uintptr_t)0x5A5Au && iosb != NULL && diff < 0x10000u)
        InterlockedIncrement(&g_echo_iosb_on_stack);
    InterlockedIncrement(&g_echo_apc_runs);
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}

static void sleep_alertable_seh(void *p)
{
    (void)p;
    SleepEx(2000, TRUE);
}

static void test_h13s_23_echo_apc_seh(void)
{
    pIcmpCreate_t fn_create = (pIcmpCreate_t)(void *)GetProcAddress(g_iph, "IcmpCreateFile");
    pIcmpClose_t  fn_close  = (pIcmpClose_t)(void *)GetProcAddress(g_iph, "IcmpCloseHandle");
    pIcmpSend2_t  fn_send2  = (pIcmpSend2_t)(void *)GetProcAddress(g_iph, "IcmpSendEcho2");
    CHECK(fn_create && fn_close && fn_send2, "ICMP exports missing");
    if (!fn_create || !fn_close || !fn_send2) return;

    HANDLE h = fn_create();
    CHECK(h != NULL && h != INVALID_HANDLE_VALUE, "IcmpCreateFile failed");
    if (!h || h == INVALID_HANDLE_VALUE) return;

    char req[16] = "h13w7c_echo_apc";
    BYTE reply[256];
    g_echo_apc_runs = 0;
    g_echo_iosb_on_stack = 0;

    for (int i = 0; i < 6; i++) {
        SetLastError(0);
        DWORD r = fn_send2(h, NULL, (void *)echo_seh_apc, (void *)(uintptr_t)0x5A5Au,
                           0x0100007Fu /* 127.0.0.1 */, req, (WORD)sizeof(req),
                           NULL, reply, (DWORD)sizeof(reply), 1000);
        CHECK(r == 0 && GetLastError() == ERROR_IO_PENDING,
              "IcmpSendEcho2[%d] r=%lu err=%lu", i, (unsigned long)r, (unsigned long)GetLastError());
        if (r == 0 && GetLastError() == ERROR_IO_PENDING) {
            struct seh_node n = { 0, 0 };
            int caught = seh_call(sleep_alertable_seh, NULL, &n);
            CHECK(caught && n.code == TEST_SEH_CODE,
                  "IcmpSendEcho2[%d] SEH caught=%d code=0x%lx", i, caught, (unsigned long)n.code);
        }
    }
    CHECK(g_echo_apc_runs == 6, "echo_apc runs=%ld (want 6)", (long)g_echo_apc_runs);
    /* After fix, echo_apc copies iosb to stack & deletes echo_job BEFORE calling guest APC */
    CHECK(g_echo_iosb_on_stack == 6, "echo_apc iosb on stack=%ld (want 6)", (long)g_echo_iosb_on_stack);
    CHECK(fn_close(h), "IcmpCloseHandle failed");
}

/* ================================================================== 4. H13S-11 (off-lock guest derefs) */
typedef struct {
    DWORD_PTR JobTime;
    DWORD DaysOfMonth;
    UCHAR DaysOfWeek;
    UCHAR Flags;
    LPWSTR Command;
} TEST_AT_INFO;

typedef struct {
    uint32_t magic;
    uintptr_t handle;
} TEST_HOSTS_CTX;

typedef struct {
    LPWSTR lgrpi1_name;
    LPWSTR lgrpi1_comment;
} TEST_LOCALGROUP_INFO_1;

typedef DWORD (WINAPI *pNetSchedAdd_t)(LPCWSTR, LPBYTE, LPDWORD);
typedef DWORD (WINAPI *pNetSchedDel_t)(LPCWSTR, DWORD, DWORD);
typedef DWORD (WINAPI *pNetShareCheck_t)(LPCWSTR, LPCWSTR, LPDWORD);
typedef DWORD (WINAPI *pNetLgSetInfo_t)(LPCWSTR, LPCWSTR, DWORD, LPBYTE, LPDWORD);
typedef BOOL  (WINAPI *pHostsOpen_t)(TEST_HOSTS_CTX *);
typedef BOOL  (WINAPI *pHostsRead_t)(TEST_HOSTS_CTX *);
typedef void  (WINAPI *pHostsClose_t)(TEST_HOSTS_CTX *);
typedef DWORD (WINAPI *pDnsSetCfgVal_t)(DWORD, const WCHAR *, const BYTE *, DWORD, DWORD);
typedef DWORD (WINAPI *pDnsSetWkProp_t)(const WCHAR *, DWORD, const void *, DWORD);
typedef DWORD (WINAPI *pDnsSetRetry_t)(DWORD, const DWORD *, void *, void *, void *, void *);
typedef DWORD (WINAPI *pDnsSetNrpt_t)(const void *, const WCHAR *, BOOL);
typedef DWORD (WINAPI *pDhcpv6IsEn_t)(WCHAR *, BOOL *);
typedef DWORD (WINAPI *pDhcpv6SetUC_t)(WCHAR *, DWORD, BYTE *);

struct race_state {
    BYTE *page;
    volatile LONG stop;
    DWORD prot_off;
};

static DWORD WINAPI flipper_thread(void *p)
{
    struct race_state *rs = (struct race_state *)p;
    DWORD old;
    while (!InterlockedCompareExchange(&rs->stop, 0, 0)) {
        VirtualProtect(rs->page, 0x1000, rs->prot_off, &old);
        VirtualProtect(rs->page, 0x1000, PAGE_READWRITE, &old);
    }
    VirtualProtect(rs->page, 0x1000, PAGE_READWRITE, &old);
    return 0;
}

struct net_race_arg {
    pNetSchedAdd_t fn_add;
    pNetShareCheck_t fn_chk;
    pNetLgSetInfo_t fn_lgset;
    pHostsRead_t fn_hread;
    pDnsSetCfgVal_t fn_setcfg;
    pDnsSetWkProp_t fn_setwk;
    pDnsSetRetry_t fn_setret;
    pDnsSetNrpt_t fn_setnrpt;
    pDhcpv6IsEn_t fn_v6en;
    pDhcpv6SetUC_t fn_v6uc;
    BYTE *page;
    int which;
};

static void run_race_once(void *p)
{
    struct net_race_arg *a = (struct net_race_arg *)p;
    if (a->which == 0) {
        TEST_AT_INFO ai = { 0, 0, 0, 0, (LPWSTR)L"cmd.exe" };
        a->fn_add(NULL, (LPBYTE)&ai, (LPDWORD)a->page);
    } else if (a->which == 1) {
        a->fn_chk(NULL, L"C:\\", (LPDWORD)a->page);
    } else if (a->which == 2) {
        a->fn_hread((TEST_HOSTS_CTX *)a->page);
    } else if (a->which == 3) {
        a->fn_v6en((WCHAR *)L"lo", (BOOL *)a->page);
    } else if (a->which == 4) {
        a->fn_v6uc((WCHAR *)L"lo", 16, a->page);
    } else if (a->which == 5) {
        TEST_LOCALGROUP_INFO_1 lgi = { (LPWSTR)L"bad/name", (LPWSTR)L"c" };
        a->fn_lgset(NULL, L"Guests", 1, (LPBYTE)&lgi, (LPDWORD)a->page);
    } else if (a->which == 6) {
        a->fn_setcfg(1, NULL, a->page, 16, 0);
    } else if (a->which == 7) {
        a->fn_setwk(L"1.1.1.1", 1, a->page, 16);
    } else if (a->which == 8) {
        a->fn_setret(4, (const DWORD *)a->page, NULL, NULL, NULL, NULL);
    } else if (a->which == 9) {
        a->fn_setnrpt(a->page, L".h13w7c.invalid", FALSE);
    }
}

static void test_h13s_11_off_lock_races(void)
{
    pNetSchedAdd_t   fn_add     = (pNetSchedAdd_t)(void *)GetProcAddress(g_net, "NetScheduleJobAdd");
    pNetSchedDel_t   fn_del     = (pNetSchedDel_t)(void *)GetProcAddress(g_net, "NetScheduleJobDel");
    pNetShareCheck_t fn_chk     = (pNetShareCheck_t)(void *)GetProcAddress(g_net, "NetShareCheck");
    pNetLgSetInfo_t  fn_lgset   = (pNetLgSetInfo_t)(void *)GetProcAddress(g_net, "NetLocalGroupSetInfo");
    pHostsOpen_t     fn_ho      = (pHostsOpen_t)(void *)GetProcAddress(g_dns, "HostsFile_Open");
    pHostsRead_t     fn_hr      = (pHostsRead_t)(void *)GetProcAddress(g_dns, "HostsFile_ReadLine");
    pHostsClose_t    fn_hc      = (pHostsClose_t)(void *)GetProcAddress(g_dns, "HostsFile_Close");
    pDnsSetCfgVal_t  fn_setcfg  = (pDnsSetCfgVal_t)(void *)GetProcAddress(g_dns, "DnsSetConfigValue");
    pDnsSetWkProp_t  fn_setwk   = (pDnsSetWkProp_t)(void *)GetProcAddress(g_dns, "DnsSetWellKnownServerProperty");
    pDnsSetRetry_t   fn_setret  = (pDnsSetRetry_t)(void *)GetProcAddress(g_dns, "DnsSetQueryRetryTimeouts");
    pDnsSetNrpt_t    fn_setnrpt = (pDnsSetNrpt_t)(void *)GetProcAddress(g_dns, "DnsSetNrptRule");
    pDhcpv6IsEn_t    fn_v6en    = (pDhcpv6IsEn_t)(void *)GetProcAddress(g_dhcp6, "Dhcpv6IsEnabled");
    pDhcpv6SetUC_t   fn_v6uc    = (pDhcpv6SetUC_t)(void *)GetProcAddress(g_dhcp6, "Dhcpv6SetUserClass");
    CHECK(fn_add && fn_del && fn_chk && fn_lgset && fn_ho && fn_hr && fn_hc &&
          fn_setcfg && fn_setwk && fn_setret && fn_setnrpt && fn_v6en && fn_v6uc,
          "H13S-11 exports missing");
    if (!fn_add || !fn_del || !fn_chk || !fn_lgset || !fn_ho || !fn_hr || !fn_hc ||
        !fn_setcfg || !fn_setwk || !fn_setret || !fn_setnrpt || !fn_v6en || !fn_v6uc) return;

    BYTE *page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc race page");
    if (!page) return;

    /* Sanity checks without race + oversized len caps on DnsSetConfigValue / DnsSetWellKnownServerProperty */
    DWORD type = 0;
    CHECK(fn_chk(NULL, L"C:\\", &type) == 0 && type != 0, "NetShareCheck(C:\\) failed");
    BOOL v6en = FALSE;
    CHECK(fn_v6en((WCHAR *)L"lo", &v6en) == 0, "Dhcpv6IsEnabled(lo) failed");
    DWORD perr = 0;
    TEST_LOCALGROUP_INFO_1 bad_lgi = { (LPWSTR)L"bad/name", (LPWSTR)L"c" };
    CHECK(fn_lgset(NULL, L"Guests", 1, (LPBYTE)&bad_lgi, &perr) == ERROR_INVALID_NAME && perr == 1,
          "NetLocalGroupSetInfo invalid name perr=%lu", (unsigned long)perr);
    CHECK(fn_setcfg(1, NULL, page, 0x40000000u, 0) == ERROR_INVALID_PARAMETER,
          "DnsSetConfigValue(len=0x40000000) must return ERROR_INVALID_PARAMETER");
    CHECK(fn_setwk(L"1.1.1.1", 1, page, 0x40000000u) == ERROR_INVALID_PARAMETER,
          "DnsSetWellKnownServerProperty(len=0x40000000) must return ERROR_INVALID_PARAMETER");

    TEST_HOSTS_CTX *hctx = (TEST_HOSTS_CTX *)page;
    BOOL hopen = fn_ho(hctx);
    TEST_HOSTS_CTX hcopy = *hctx;

    struct race_state rs = { page, 0, PAGE_NOACCESS };
    HANDLE th = CreateThread(NULL, 0, flipper_thread, &rs, 0, NULL);
    CHECK(th != NULL, "CreateThread flipper");
    if (th) {
        struct net_race_arg a = {
            fn_add, fn_chk, fn_lgset, fn_hr, fn_setcfg, fn_setwk, fn_setret, fn_setnrpt,
            fn_v6en, fn_v6uc, page, 0
        };
        struct seh_node n = { 0, 0 };
        for (int which = 0; which < 10; which++) {
            if (which == 2 && !hopen) continue;
            a.which = which;
            int iters = (which == 3 || which == 4) ? 200 : 300;
            for (int k = 0; k < iters; k++) {
                seh_call(run_race_once, &a, &n);
            }
        }
        InterlockedExchange(&rs.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    /* Clean up schedule jobs, hosts handle & config state */
    fn_del(NULL, 1, 0xFFFFFFFFu);
    if (hopen) {
        *hctx = hcopy;
        fn_hc(hctx);
    }
    fn_setcfg(1, NULL, NULL, 0, 0);
    fn_v6uc((WCHAR *)L"lo", 0, NULL);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ================================================================== 5. H13S-2 (DnsAcquireContextHandle) */
typedef struct {
    void *User;
    ULONG UserLength;
    void *Domain;
    ULONG DomainLength;
    void *Password;
    ULONG PasswordLength;
    ULONG Flags;
} TEST_AUTH_ID;

typedef LONG (WINAPI *pDnsAcq_t)(DWORD, void *, HANDLE *);
typedef void (WINAPI *pDnsRel_t)(HANDLE);

struct acq_call_ctx {
    pDnsAcq_t fn;
    void *id;
    HANDLE *out;
    LONG rc;
};

static void call_acq_seh(void *p)
{
    struct acq_call_ctx *c = (struct acq_call_ctx *)p;
    c->rc = c->fn(0, c->id, c->out);
}

static void test_h13s_2_dns_acquire_ctx(void)
{
    pDnsAcq_t fn_w = (pDnsAcq_t)(void *)GetProcAddress(g_dns, "DnsAcquireContextHandle_W");
    pDnsAcq_t fn_a = (pDnsAcq_t)(void *)GetProcAddress(g_dns, "DnsAcquireContextHandle_A");
    pDnsAcq_t fn_u = (pDnsAcq_t)(void *)GetProcAddress(g_dns, "DnsAcquireContextHandle_UTF8");
    pDnsRel_t fn_rel = (pDnsRel_t)(void *)GetProcAddress(g_dns, "DnsReleaseContextHandle");
    CHECK(fn_w && fn_a && fn_u && fn_rel, "DnsAcquireContextHandle exports missing");
    if (!fn_w || !fn_a || !fn_u || !fn_rel) return;

    HANDLE h = NULL;
    struct seh_node n = { 0, 0 };

    /* 1. Unwritable out pointer */
    struct acq_call_ctx ac = { fn_w, NULL, (HANDLE *)g_ro_page, 0 };
    int caught = seh_call(call_acq_seh, &ac, &n);
    CHECK(!caught && ac.rc == ERROR_INVALID_PARAMETER,
          "AcqW(ro out) caught=%d rc=%ld", caught, (long)ac.rc);

    /* 2. Invalid id pointer */
    ac.id = (void *)(uintptr_t)0x1000;
    ac.out = &h;
    ac.rc = 0; n.asked = 0; n.code = 0;
    caught = seh_call(call_acq_seh, &ac, &n);
    CHECK(!caught && ac.rc == ERROR_INVALID_PARAMETER,
          "AcqW(bad id) caught=%d rc=%ld", caught, (long)ac.rc);

    /* 3. Invalid User pointer */
    TEST_AUTH_ID bad_ptr = { (void *)(uintptr_t)0x1000, 4, NULL, 0, NULL, 0, 2 /* UNICODE */ };
    ac.id = &bad_ptr; ac.out = &h; ac.rc = 0; n.asked = 0; n.code = 0;
    caught = seh_call(call_acq_seh, &ac, &n);
    CHECK(!caught && ac.rc == ERROR_INVALID_PARAMETER,
          "AcqW(bad User ptr) caught=%d rc=%ld", caught, (long)ac.rc);

    /* 4. NULL User with non-zero UserLength */
    TEST_AUTH_ID null_nonzero = { NULL, 4, NULL, 0, NULL, 0, 2 };
    CHECK(fn_w(0, &null_nonzero, &h) == ERROR_INVALID_PARAMETER,
          "AcqW(NULL User, len=4) must fail");

    /* 5. Huge UserLength (0x40000000) — aborts via std::terminate on golden! */
    static const WCHAR u_w[] = L"u";
    TEST_AUTH_ID huge_w = { (void *)u_w, 0x40000000u, NULL, 0, NULL, 0, 2 /* UNICODE */ };
    CHECK(fn_w(0, &huge_w, &h) == ERROR_INVALID_PARAMETER,
          "AcqW(UserLength=0x40000000) must return ERROR_INVALID_PARAMETER");

    static const char u_a[] = "u";
    TEST_AUTH_ID huge_a = { (void *)u_a, 0x40000000u, NULL, 0, NULL, 0, 1 /* ANSI */ };
    CHECK(fn_a(0, &huge_a, &h) == ERROR_INVALID_PARAMETER,
          "AcqA(UserLength=0x40000000) must return ERROR_INVALID_PARAMETER");
    CHECK(fn_u(0, &huge_a, &h) == ERROR_INVALID_PARAMETER,
          "AcqUTF8(UserLength=0x40000000) must return ERROR_INVALID_PARAMETER");

    /* 6. Valid counted strings right before guard page (Unicode + ANSI + empty NULL/0) */
    memcpy(g_guard_pair + 0x1000 - 4, L"pw", 4);
    TEST_AUTH_ID ok_w = { (void *)L"user", 4, NULL, 0, g_guard_pair + 0x1000 - 4, 2, 2 };
    h = NULL;
    CHECK(fn_w(0, &ok_w, &h) == 0 && h != NULL, "AcqW(valid guard-edge) failed");
    if (h) fn_rel(h);

    memcpy(g_guard_pair + 0x1000 - 2, "pw", 2);
    TEST_AUTH_ID ok_a = { (void *)"user", 4, (void *)"dom", 3, g_guard_pair + 0x1000 - 2, 2, 1 };
    h = NULL;
    CHECK(fn_a(0, &ok_a, &h) == 0 && h != NULL, "AcqA(valid guard-edge) failed");
    if (h) fn_rel(h);
}

int main(void)
{
    g_dns   = LoadLibraryA("dnsapi.dll");
    g_iph   = LoadLibraryA("iphlpapi.dll");
    g_net   = LoadLibraryA("netapi32.dll");
    g_dhcp6 = LoadLibraryA("dhcpcsvc6.dll");
    CHECK(g_dns && g_iph && g_net && g_dhcp6, "LoadLibrary failed");
    if (!g_dns || !g_iph || !g_net || !g_dhcp6) return 1;

    g_ro_page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_guard_pair = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old;
    CHECK(g_ro_page && g_guard_pair && VirtualProtect(g_guard_pair + 0x1000, 0x1000, PAGE_NOACCESS, &old),
          "VirtualAlloc/VirtualProtect setup failed");
    if (!g_ro_page || !g_guard_pair) return 1;

    test_h13s_6_iphlpapi_subscribe();
    test_h13s_21_dns_packet_and_mdns();
    test_h13s_23_echo_apc_seh();
    test_h13s_11_off_lock_races();
    test_h13s_2_dns_acquire_ctx();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_guard_pair, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W7C_DNS_NET_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W7C_DNS_NET_1440 OK\n");
    return 0;
}

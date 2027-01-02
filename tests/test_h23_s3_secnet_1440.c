/*
 * Bug Hunt 23 Slice 3 regression test (test_h23_s3_secnet_1440), dual-arch:
 *   1. P1 src/snmp_net_ext.cpp   WSD ProbeHandler & MatchProbeEx SEH unwind (arena/xml heap-boxed).
 *   2. P1 src/msi_package.cpp    run_script_ca SEH unwind (code/entry heap-boxed across ActiveScript AppCalls).
 *   3. P2 src/winhttp.cpp        notify_proxy_change BoxVec SEH unwind across guest proxy-change callbacks.
 *   4. P2 src/dnsapi.cpp         DnsQueryRaw BoxVec reply (UDP + TCP) & non-blocking TCP connect paths.
 *   5. P2 src/samlib.cpp         SAM user password set/change/delete & DSRM password paths (wiping).
 *   6. P2 src/p2_security_ext.cpp DsMakePasswordCredentialsW/A round-trip & free (wiping).
 *   7. P2 src/snmp_net_ext.cpp   MprInfoBlock* (> 1024 entries, > 1 MiB) & MprAdmin*Credentials* (> 64 KiB + round-trip).
 */
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <msi.h>
#include <msiquery.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0002303u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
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

static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

#define VT(obj) (*(void ***)(obj))

/* ================================================================== 1. WSD ProbeHandler & MatchProbeEx */
typedef struct { void **vt; volatile LONG refs; int raise_sockaddr; } TestUdpAddr;
static HRESULT WINAPI t_ua_qi(TestUdpAddr *o, REFIID r, void **p) { (void)r; InterlockedIncrement(&o->refs); *p = o; return S_OK; }
static ULONG WINAPI t_ua_ar(TestUdpAddr *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI t_ua_rel(TestUdpAddr *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI t_ua_stub(TestUdpAddr *o) { (void)o; return E_NOTIMPL; }
static HRESULT WINAPI t_ua_get_sa(TestUdpAddr *o, void *sa)
{
    (void)sa;
    if (o->raise_sockaddr) raise_it();
    return S_OK;
}
static void *g_ua_vt[20];

typedef struct { void **vt; volatile LONG refs; int raise_get_ra; TestUdpAddr *addr; } TestMsgParams;
static HRESULT WINAPI t_mp_qi(TestMsgParams *o, REFIID r, void **p) { (void)r; InterlockedIncrement(&o->refs); *p = o; return S_OK; }
static ULONG WINAPI t_mp_ar(TestMsgParams *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI t_mp_rel(TestMsgParams *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI t_mp_stub(TestMsgParams *o) { (void)o; return E_NOTIMPL; }
static HRESULT WINAPI t_mp_get_ra(TestMsgParams *o, void **ppAddr)
{
    if (o->raise_get_ra) raise_it();
    InterlockedIncrement(&o->addr->refs);
    *ppAddr = o->addr;
    return S_OK;
}
static void *g_mp_vt[10];

typedef struct {
    void **vt;
    volatile LONG refs;
    HANDLE ev;
    volatile LONG got_probe;
    int got_fields;
} TestWsdSink;

typedef struct {
    const WCHAR *To;
    const WCHAR *Action;
    const WCHAR *MessageID;
    void *RelatesToType;
    const WCHAR *RelatesToId;
    void *ReplyTo;
    void *From;
    void *FaultTo;
    void *AppSequence;
    void *AnyHeaders;
} TestSoapHeader;

typedef struct {
    TestSoapHeader Header;
    void *Body;
} TestSoapMsg;

static HRESULT WINAPI t_ws_qi(TestWsdSink *o, REFIID r, void **p) { (void)r; InterlockedIncrement(&o->refs); *p = o; return S_OK; }
static ULONG WINAPI t_ws_ar(TestWsdSink *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI t_ws_rel(TestWsdSink *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI t_ws_probe(TestWsdSink *o, const void *soap_p, void *params)
{
    const TestSoapMsg *m = (const TestSoapMsg *)soap_p;
    if (m && m->Header.MessageID && wcsstr(m->Header.MessageID, L"h23-probe-id") &&
        m->Header.AppSequence && m->Header.AnyHeaders && m->Body && params) {
        o->got_fields = 1;
    }
    InterlockedIncrement(&o->got_probe);
    if (o->ev) SetEvent(o->ev);
    return S_OK;
}
static HRESULT WINAPI t_ws_resolve(TestWsdSink *o, const void *soap_p, void *params)
{
    (void)o; (void)soap_p; (void)params;
    return S_OK;
}
static void *g_ws_vt[6];

typedef HRESULT (WINAPI *wsd_create_pub_t)(void *, void **);
typedef HRESULT (WINAPI *wsd_reg_sink_t)(void *, void *);
typedef HRESULT (WINAPI *wsd_unreg_sink_t)(void *, void *);
typedef HRESULT (WINAPI *wsd_match_probe_ex_t)(
    void *, const void *, void *, const WCHAR *, uint64_t, uint64_t, uint64_t,
    const WCHAR *, const void *, const void *, const void *,
    const void *, const void *, const void *, const void *, const void *);

struct mp_call_ctx {
    void *pub;
    const void *probe;
    void *params;
    const WCHAR *id;
    const WCHAR *sess;
};
static void call_match_probe_ex(void *a)
{
    struct mp_call_ctx *c = (struct mp_call_ctx *)a;
    ((wsd_match_probe_ex_t)VT(c->pub)[11])(c->pub, c->probe, c->params, c->id, 1, 2, 3, c->sess,
                                           NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
}

static void test_wsd_unwind(void)
{
    HMODULE m = LoadLibraryA("wsdapi.dll");
    CHECK(m != NULL, "load wsdapi.dll");
    if (!m) return;
    wsd_create_pub_t pCreatePub = (wsd_create_pub_t)(void *)GetProcAddress(m, "WSDCreateDiscoveryPublisher");
    CHECK(pCreatePub != NULL, "WSDCreateDiscoveryPublisher");
    if (!pCreatePub) return;

    void *pub = NULL;
    CHECK(pCreatePub(NULL, &pub) == S_OK && pub != NULL, "WSDCreateDiscoveryPublisher");
    if (!pub) return;

    for (int i = 0; i < 20; i++) g_ua_vt[i] = (void *)t_ua_stub;
    g_ua_vt[0] = (void *)t_ua_qi;
    g_ua_vt[1] = (void *)t_ua_ar;
    g_ua_vt[2] = (void *)t_ua_rel;
    g_ua_vt[11] = (void *)t_ua_get_sa; /* IWSDUdpAddress::GetSockaddr slot 11 */

    for (int i = 0; i < 10; i++) g_mp_vt[i] = (void *)t_mp_stub;
    g_mp_vt[0] = (void *)t_mp_qi;
    g_mp_vt[1] = (void *)t_mp_ar;
    g_mp_vt[2] = (void *)t_mp_rel;
    g_mp_vt[5] = (void *)t_mp_get_ra; /* IWSDUdpMessageParameters::GetRemoteAddress slot 5 */

    TestUdpAddr ua = { g_ua_vt, 0, 1 };
    TestMsgParams mp = { g_mp_vt, 1, 1, &ua };

    const WCHAR *long_id = L"urn:uuid:11111111-2222-3333-4444-555555555555-h23-matchprobe-long-endpoint-id";
    const WCHAR *long_sess = L"urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee-h23-matchprobe-long-session-id";
    TestSoapMsg fake_probe;
    memset(&fake_probe, 0, sizeof fake_probe);
    fake_probe.Header.MessageID = L"urn:uuid:99999999-8888-7777-6666-555555555555-relates-to-long-message-id";

    struct mp_call_ctx ctx = { pub, &fake_probe, &mp, long_id, long_sess };

    /* 1a. Unwind out of GetRemoteAddress (16x) */
    for (int i = 0; i < 16; i++)
        CHECK(unwinds(call_match_probe_ex, &ctx), "MatchProbeEx GetRemoteAddress unwind [%d]", i);

    /* 1b. Unwind out of GetSockaddr (16x) -> ra must be released every time */
    mp.raise_get_ra = 0;
    ua.raise_sockaddr = 1;
    for (int i = 0; i < 16; i++) {
        ua.refs = 0;
        CHECK(unwinds(call_match_probe_ex, &ctx), "MatchProbeEx GetSockaddr unwind [%d]", i);
        CHECK(ua.refs == 0, "MatchProbeEx ra released on unwind [%d] refs=%ld", i, (long)ua.refs);
    }

    /* 1c. Full SOAP ProbeHandler dispatch populating all 6 ProbeArena deques + env + ns_map */
    g_ws_vt[0] = (void *)t_ws_qi;
    g_ws_vt[1] = (void *)t_ws_ar;
    g_ws_vt[2] = (void *)t_ws_rel;
    g_ws_vt[3] = (void *)t_ws_probe;
    g_ws_vt[4] = (void *)t_ws_resolve;
    g_ws_vt[5] = NULL;
    TestWsdSink sink = { g_ws_vt, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
    CHECK(((wsd_reg_sink_t)VT(pub)[4])(pub, &sink) == S_OK, "RegisterNotificationSink");

    const char *probe_xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" "
        "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
        "xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" "
        "xmlns:ex=\"http://example.invalid/ns\">"
        "<soap:Header>"
        "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>"
        "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>"
        "<wsa:MessageID>urn:uuid:h23-probe-id-1234567890abcdef</wsa:MessageID>"
        "<wsd:AppSequence InstanceId=\"7\" SequenceId=\"urn:seq:long-sequence-identifier-001\" MessageNumber=\"42\"/>"
        "<ex:CustomHdr>header-payload-beyond-sso-length</ex:CustomHdr>"
        "</soap:Header>"
        "<soap:Body><wsd:Probe>"
        "<wsd:Types>ex:Printer ex:Scanner</wsd:Types>"
        "<ex:CustomBody>body-payload-beyond-sso-length</ex:CustomBody>"
        "</wsd:Probe></soap:Body></soap:Envelope>";
    SOCKET ps = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (ps != INVALID_SOCKET) {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof dst);
        dst.sin_family = AF_INET;
        dst.sin_port = htons(3702);
        dst.sin_addr.s_addr = inet_addr("239.255.255.250");
        struct in_addr lo;
        lo.s_addr = htonl(INADDR_LOOPBACK);
        setsockopt(ps, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&lo, sizeof lo);
        for (int tries = 0; tries < 5 && !sink.got_probe; tries++) {
            sendto(ps, probe_xml, (int)strlen(probe_xml), 0, (struct sockaddr *)&dst, sizeof dst);
            if (WaitForSingleObject(sink.ev, 200) == WAIT_OBJECT_0) break;
        }
        closesocket(ps);
    }
    CHECK(sink.got_probe >= 1 && sink.got_fields == 1,
          "ProbeHandler received parsed ProbeArena fields (got=%ld fields=%d)",
          (long)sink.got_probe, sink.got_fields);

    ((wsd_unreg_sink_t)VT(pub)[5])(pub, &sink);
    ((ULONG (WINAPI *)(void *))VT(pub)[2])(pub);
    CloseHandle(sink.ev);
}

/* ================================================================== 2. MSI run_script_ca SEH unwind */
static const GUID H23_CLSID_VBS = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID H23_IID_AS    = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef __x86_64__
static const GUID H23_IID_ASP   = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID H23_IID_ASP   = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

typedef struct { void **vt; volatile LONG refs; } MsiMockObj;
static void *g_mas_vt[16], *g_masp_vt[8], *g_mdisp_vt[8], *g_mcf_vt[6];
static MsiMockObj g_mas = { g_mas_vt, 0 };
static MsiMockObj g_masp = { g_masp_vt, 0 };
static MsiMockObj g_mdisp = { g_mdisp_vt, 0 };
static MsiMockObj g_mcf = { g_mcf_vt, 1 };
static int g_msi_raise_parse = 0;
static volatile LONG g_msi_closed = 0;
static int g_msi_saw_long_code = 0;
static int g_msi_saw_long_entry = 0;

static ULONG WINAPI m_ar(MsiMockObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI m_rel(MsiMockObj *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI m_as_qi(MsiMockObj *o, REFIID r, void **p)
{
    (void)o;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &H23_IID_AS)) { InterlockedIncrement(&g_mas.refs); *p = &g_mas; return S_OK; }
    if (IsEqualIID(r, &H23_IID_ASP)) { InterlockedIncrement(&g_masp.refs); *p = &g_masp; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI m_set_site(MsiMockObj *o, void *s) { (void)o; (void)s; return S_OK; }
static HRESULT WINAPI m_set_state(MsiMockObj *o, LONG st) { (void)o; (void)st; return S_OK; }
static HRESULT WINAPI m_close(MsiMockObj *o) { (void)o; InterlockedIncrement(&g_msi_closed); return S_OK; }
static HRESULT WINAPI m_add_named(MsiMockObj *o, const WCHAR *n, DWORD f) { (void)o; (void)n; (void)f; return S_OK; }
static HRESULT WINAPI m_get_disp(MsiMockObj *o, const WCHAR *n, IDispatch **pp)
{
    (void)o; (void)n;
    InterlockedIncrement(&g_mdisp.refs);
    *pp = (IDispatch *)&g_mdisp;
    return S_OK;
}
static HRESULT WINAPI m_init_new(MsiMockObj *o) { (void)o; return S_OK; }
static HRESULT WINAPI m_parse(MsiMockObj *o, const WCHAR *code, const WCHAR *item, IUnknown *ctx,
                              const WCHAR *delim, DWORD_PTR cookie, ULONG line, DWORD flags, VARIANT *vr, EXCEPINFO *ei)
{
    (void)o; (void)item; (void)ctx; (void)delim; (void)cookie; (void)line; (void)flags; (void)vr; (void)ei;
    if (code && wcslen(code) > 200) g_msi_saw_long_code = 1;
    if (g_msi_raise_parse) raise_it();
    return S_OK;
}
static HRESULT WINAPI m_disp_qi(MsiMockObj *o, REFIID r, void **p)
{
    (void)r; InterlockedIncrement(&o->refs); *p = o; return S_OK;
}
static HRESULT WINAPI m_disp_ids(MsiMockObj *o, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)o; (void)r; (void)c; (void)l;
    if (names && names[0] && wcslen(names[0]) > 20) g_msi_saw_long_entry = 1;
    if (ids) ids[0] = 1;
    return S_OK;
}
static HRESULT WINAPI m_disp_inv(MsiMockObj *o, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp,
                                 VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)o; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    if (vr) { VariantInit(vr); V_VT(vr) = VT_I4; V_I4(vr) = 1; }
    return S_OK;
}
static HRESULT WINAPI m_cf_qi(MsiMockObj *o, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { InterlockedIncrement(&o->refs); *p = o; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI m_cf_ci(MsiMockObj *o, IUnknown *outer, REFIID r, void **p)
{
    (void)o; if (outer) return CLASS_E_NOAGGREGATION;
    return m_as_qi(&g_mas, r, p);
}
static HRESULT WINAPI m_cf_lock(MsiMockObj *o, BOOL f) { (void)o; (void)f; return S_OK; }

typedef UINT (WINAPI *msi_open_db_w_t)(LPCWSTR, LPCWSTR, MSIHANDLE *);
typedef UINT (WINAPI *msi_db_open_view_w_t)(MSIHANDLE, LPCWSTR, MSIHANDLE *);
typedef UINT (WINAPI *msi_view_exec_t)(MSIHANDLE, MSIHANDLE);
typedef UINT (WINAPI *msi_db_commit_t)(MSIHANDLE);
typedef UINT (WINAPI *msi_open_pkg_w_t)(LPCWSTR, MSIHANDLE *);
typedef UINT (WINAPI *msi_do_action_w_t)(MSIHANDLE, LPCWSTR);
typedef UINT (WINAPI *msi_close_h_t)(MSIHANDLE);
typedef UINT (WINAPI *msi_get_si_w_t)(MSIHANDLE, LPCWSTR, UINT, MSIHANDLE *);
typedef UINT (WINAPI *msi_set_si_w_t)(MSIHANDLE, UINT, UINT, INT, FILETIME *, LPCWSTR);
typedef UINT (WINAPI *msi_pers_si_t)(MSIHANDLE);

struct msi_act_ctx { msi_do_action_w_t fn; MSIHANDLE hpkg; const WCHAR *act; UINT rc; };
static void call_msi_action(void *a)
{
    struct msi_act_ctx *c = (struct msi_act_ctx *)a;
    c->rc = c->fn(c->hpkg, c->act);
}

static void test_msi_script_unwind(void)
{
    HMODULE hm = LoadLibraryA("msi.dll");
    CHECK(hm != NULL, "load msi.dll");
    if (!hm) return;
    msi_open_db_w_t pOpenDb = (msi_open_db_w_t)(void *)GetProcAddress(hm, "MsiOpenDatabaseW");
    msi_db_open_view_w_t pOpenView = (msi_db_open_view_w_t)(void *)GetProcAddress(hm, "MsiDatabaseOpenViewW");
    msi_view_exec_t pViewExec = (msi_view_exec_t)(void *)GetProcAddress(hm, "MsiViewExecute");
    msi_db_commit_t pCommit = (msi_db_commit_t)(void *)GetProcAddress(hm, "MsiDatabaseCommit");
    msi_open_pkg_w_t pOpenPkg = (msi_open_pkg_w_t)(void *)GetProcAddress(hm, "MsiOpenPackageW");
    msi_do_action_w_t pDoAct = (msi_do_action_w_t)(void *)GetProcAddress(hm, "MsiDoActionW");
    msi_close_h_t pClose = (msi_close_h_t)(void *)GetProcAddress(hm, "MsiCloseHandle");
    msi_get_si_w_t pGetSi = (msi_get_si_w_t)(void *)GetProcAddress(hm, "MsiGetSummaryInformationW");
    msi_set_si_w_t pSetSi = (msi_set_si_w_t)(void *)GetProcAddress(hm, "MsiSummaryInfoSetPropertyW");
    msi_pers_si_t pPersSi = (msi_pers_si_t)(void *)GetProcAddress(hm, "MsiSummaryInfoPersist");
    CHECK(pOpenDb && pOpenView && pViewExec && pCommit && pOpenPkg && pDoAct && pClose && pGetSi && pSetSi && pPersSi, "msi exports");
    if (!pOpenDb || !pOpenView || !pViewExec || !pCommit || !pOpenPkg || !pDoAct || !pClose) return;

    WCHAR path[MAX_PATH];
    GetTempPathW(MAX_PATH, path);
    wcscat(path, L"h23_s3_script_ca.msi");
    DeleteFileW(path);

    MSIHANDLE db = 0;
    CHECK(pOpenDb(path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db) == ERROR_SUCCESS && db, "MsiOpenDatabaseW");
    if (!db) return;

    WCHAR long_script[512];
    wcscpy(long_script, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('BIGSCRIPT', '");
    for (int i = 0; i < 240; i++) wcscat(long_script, L"x");
    wcscat(long_script, L"')");

    const WCHAR *stmts[] = {
        L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
        L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
        L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{14402303-1440-4000-8000-000000000001}')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H23S3')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')",
        long_script,
        L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
        L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('RunBigVbs', 54, 'BIGSCRIPT', 'LongScriptEntryPointNameBeyondSso')",
    };
    for (size_t i = 0; i < sizeof(stmts) / sizeof(stmts[0]); i++) {
        MSIHANDLE v = 0;
        CHECK(pOpenView(db, stmts[i], &v) == ERROR_SUCCESS && pViewExec(v, 0) == ERROR_SUCCESS, "msi sql[%zu]", i);
        if (v) pClose(v);
    }
    if (pGetSi && pSetSi && pPersSi) {
        MSIHANDLE si = 0;
        if (pGetSi(db, NULL, 4, &si) == ERROR_SUCCESS && si) {
            pSetSi(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, L"{14402303-1440-4000-8000-000000000099}");
            pSetSi(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL);
            pPersSi(si);
            pClose(si);
        }
    }
    CHECK(pCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit");
    pClose(db);

    memset(g_mas_vt, 0, sizeof g_mas_vt);
    g_mas_vt[0] = (void *)m_as_qi; g_mas_vt[1] = (void *)m_ar; g_mas_vt[2] = (void *)m_rel;
    g_mas_vt[3] = (void *)m_set_site; g_mas_vt[5] = (void *)m_set_state;
    g_mas_vt[7] = (void *)m_close; g_mas_vt[8] = (void *)m_add_named; g_mas_vt[10] = (void *)m_get_disp;
    memset(g_masp_vt, 0, sizeof g_masp_vt);
    g_masp_vt[0] = (void *)m_as_qi; g_masp_vt[1] = (void *)m_ar; g_masp_vt[2] = (void *)m_rel;
    g_masp_vt[3] = (void *)m_init_new; g_masp_vt[5] = (void *)m_parse;
    memset(g_mdisp_vt, 0, sizeof g_mdisp_vt);
    g_mdisp_vt[0] = (void *)m_disp_qi; g_mdisp_vt[1] = (void *)m_ar; g_mdisp_vt[2] = (void *)m_rel;
    g_mdisp_vt[5] = (void *)m_disp_ids; g_mdisp_vt[6] = (void *)m_disp_inv;
    memset(g_mcf_vt, 0, sizeof g_mcf_vt);
    g_mcf_vt[0] = (void *)m_cf_qi; g_mcf_vt[1] = (void *)m_ar; g_mcf_vt[2] = (void *)m_rel;
    g_mcf_vt[3] = (void *)m_cf_ci; g_mcf_vt[4] = (void *)m_cf_lock;

    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&H23_CLSID_VBS, (IUnknown *)&g_mcf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject(VBS) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        MSIHANDLE hpkg = 0;
        CHECK(pOpenPkg(path, &hpkg) == ERROR_SUCCESS && hpkg, "MsiOpenPackageW");
        if (hpkg) {
            g_msi_raise_parse = 1;
            struct msi_act_ctx ctx = { pDoAct, hpkg, L"RunBigVbs", 0 };
            for (int i = 0; i < 8; i++) {
                g_msi_closed = 0;
                CHECK(unwinds(call_msi_action, &ctx), "MsiDoActionW script unwind [%d]", i);
                CHECK(g_msi_closed == 1 && g_mas.refs == 0 && g_masp.refs == 0,
                      "script CA cleanup [%d] closed=%ld as=%ld asp=%ld",
                      i, (long)g_msi_closed, (long)g_mas.refs, (long)g_masp.refs);
            }
            /* Normal path */
            g_msi_raise_parse = 0;
            g_msi_closed = 0;
            CHECK(pDoAct(hpkg, L"RunBigVbs") == ERROR_SUCCESS, "MsiDoActionW normal");
            CHECK(g_msi_saw_long_code && g_msi_saw_long_entry &&
                  g_msi_closed == 1 && g_mas.refs == 0 && g_masp.refs == 0 && g_mdisp.refs == 0,
                  "script CA normal code=%d entry=%d refs=%ld/%ld/%ld",
                  g_msi_saw_long_code, g_msi_saw_long_entry,
                  (long)g_mas.refs, (long)g_masp.refs, (long)g_mdisp.refs);
            pClose(hpkg);
        }
        CoRevokeClassObject(cookie);
    }
    DeleteFileW(path);
}

/* ================================================================== 3. WinHTTP proxy-change SEH unwind */
typedef DWORD (WINAPI *wh_reg_proxy_t)(uint64_t, void (WINAPI *)(uint64_t, void *), void *, void **);
typedef DWORD (WINAPI *wh_unreg_proxy_t)(void *);
typedef DWORD (WINAPI *wh_refresh_proxy_t)(void *, BOOL, void *, void *);

static volatile LONG g_wh_cb_hits = 0;
static void WINAPI wh_cb_ok(uint64_t flags, void *ctx)
{
    (void)flags; (void)ctx;
    InterlockedIncrement(&g_wh_cb_hits);
}
static void WINAPI wh_cb_throw(uint64_t flags, void *ctx)
{
    (void)flags; (void)ctx;
    raise_it();
}
static void call_wh_refresh(void *a)
{
    ((wh_refresh_proxy_t)a)(NULL, TRUE, NULL, NULL);
}

static void test_winhttp_proxy_unwind(void)
{
    HMODULE h = LoadLibraryA("winhttp.dll");
    CHECK(h != NULL, "load winhttp.dll");
    if (!h) return;
    wh_reg_proxy_t pReg = (wh_reg_proxy_t)(void *)GetProcAddress(h, "WinHttpRegisterProxyChangeNotification");
    wh_unreg_proxy_t pUnreg = (wh_unreg_proxy_t)(void *)GetProcAddress(h, "WinHttpUnregisterProxyChangeNotification");
    wh_refresh_proxy_t pRef = (wh_refresh_proxy_t)(void *)GetProcAddress(h, "WinHttpRefreshProxySettings");
    CHECK(pReg && pUnreg && pRef, "winhttp proxy exports");
    if (!pReg || !pUnreg || !pRef) return;

    void *r1 = NULL, *r2 = NULL, *r3 = NULL;
    CHECK(pReg(1, wh_cb_ok, NULL, &r1) == 0 && r1, "reg cb1");
    CHECK(pReg(1, wh_cb_throw, NULL, &r2) == 0 && r2, "reg cb2");
    CHECK(pReg(1, wh_cb_ok, NULL, &r3) == 0 && r3, "reg cb3");

    for (int i = 0; i < 8; i++)
        CHECK(unwinds(call_wh_refresh, (void *)pRef), "WinHttpRefreshProxySettings unwind [%d]", i);

    CHECK(pUnreg(r2) == 0, "unreg throwing cb");
    g_wh_cb_hits = 0;
    CHECK(pRef(NULL, TRUE, NULL, NULL) == 0 && g_wh_cb_hits == 2, "WinHttpRefreshProxySettings normal hits=%ld", (long)g_wh_cb_hits);
    CHECK(pUnreg(r1) == 0 && pUnreg(r3) == 0, "unreg remaining cbs");
}

/* ================================================================== 4. Dnsapi DnsQueryRaw (UDP + TCP) & TCP connect */
typedef struct {
    DWORD dwServerType;
    ULONG64 ullFlags;
    void *pwszTemplate;
    BYTE MaxSa[32];
} H23_DNS_CUSTOM_SERVER;

typedef struct {
    ULONG version;
    LONG queryStatus;
    ULONG64 queryOptions;
    ULONG64 queryRawOptions;
    ULONG64 responseFlags;
    ULONG queryRawResponseSize;
    BYTE *queryRawResponse;
    void *queryRecords;
    ULONG protocol;
    BYTE maxSa[32];
} H23_DNS_RAW_RES;

typedef void (WINAPI *h23_dns_cb_t)(void *, H23_DNS_RAW_RES *);

typedef struct {
    ULONG version;
    ULONG resultsVersion;
    ULONG dnsQueryRawSize;
    BYTE *dnsQueryRaw;
    WCHAR *dnsQueryName;
    USHORT dnsQueryType;
    ULONG64 queryOptions;
    ULONG interfaceIndex;
    h23_dns_cb_t queryCompletionCallback;
    void *queryContext;
    ULONG64 queryRawOptions;
    ULONG customServersSize;
    H23_DNS_CUSTOM_SERVER *customServers;
    ULONG protocol;
    BYTE maxSa[32];
} H23_DNS_RAW_REQ;

static int build_dns_a_reply(const BYTE *q, int qlen, BYTE *out, int cap, DWORD ip_net)
{
    if (qlen < 12 || qlen + 16 > cap) return 0;
    memcpy(out, q, (size_t)qlen);
    out[2] = 0x81; out[3] = 0x80; /* QR=1, RD=1, RA=1, NOERROR */
    out[6] = 0x00; out[7] = 0x01; /* ANCOUNT=1 */
    out[8] = 0; out[9] = 0; out[10] = 0; out[11] = 0;
    int o = qlen;
    out[o++] = 0xC0; out[o++] = 0x0C; /* pointer to QNAME */
    out[o++] = 0x00; out[o++] = 0x01; /* TYPE A */
    out[o++] = 0x00; out[o++] = 0x01; /* CLASS IN */
    out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 60; /* TTL 60 */
    out[o++] = 0x00; out[o++] = 0x04; /* RDLENGTH 4 */
    memcpy(out + o, &ip_net, 4);
    o += 4;
    return o;
}

struct dns_srv_arg { SOCKET s; int is_tcp; volatile LONG stop; };

static DWORD WINAPI dns_test_srv(void *p)
{
    struct dns_srv_arg *a = (struct dns_srv_arg *)p;
    DWORD rto = 100;
    setsockopt(a->s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
    DWORD ip = htonl(0x0A172D43u); /* 10.23.45.67 */
    while (!a->stop) {
        if (!a->is_tcp) {
            BYTE qb[512], rb[512];
            struct sockaddr_in from;
            int fl = sizeof from;
            int n = recvfrom(a->s, (char *)qb, sizeof qb, 0, (struct sockaddr *)&from, &fl);
            if (n >= 12) {
                int rn = build_dns_a_reply(qb, n, rb, sizeof rb, ip);
                if (rn > 0) sendto(a->s, (const char *)rb, rn, 0, (struct sockaddr *)&from, fl);
            }
        } else {
            fd_set rf;
            FD_ZERO(&rf);
            FD_SET(a->s, &rf);
            struct timeval tv = { 0, 100000 };
            if (select(0, &rf, NULL, NULL, &tv) > 0) {
                SOCKET c = accept(a->s, NULL, NULL);
                if (c != INVALID_SOCKET) {
                    DWORD cto = 1000;
                    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&cto, sizeof cto);
                    BYTE lh[2], qb[512], rb[514];
                    if (recv(c, (char *)lh, 2, MSG_WAITALL) == 2) {
                        WORD ql = (WORD)((lh[0] << 8) | lh[1]);
                        if (ql >= 12 && ql <= sizeof qb && recv(c, (char *)qb, ql, MSG_WAITALL) == ql) {
                            int rn = build_dns_a_reply(qb, ql, rb + 2, sizeof rb - 2, ip);
                            if (rn > 0) {
                                rb[0] = (BYTE)(rn >> 8);
                                rb[1] = (BYTE)(rn & 0xFF);
                                send(c, (const char *)rb, rn + 2, 0);
                            }
                        }
                    }
                    closesocket(c);
                }
            }
        }
    }
    return 0;
}

struct dns_cb_ctx { HANDLE ev; LONG st; ULONG sz; ULONG proto; H23_DNS_RAW_RES *res; };
static void WINAPI h23_dns_cb(void *ctx, H23_DNS_RAW_RES *res)
{
    struct dns_cb_ctx *c = (struct dns_cb_ctx *)ctx;
    if (res) {
        c->st = res->queryStatus;
        c->sz = res->queryRawResponseSize;
        c->proto = res->protocol;
        c->res = res;
    }
    SetEvent(c->ev);
}

static void test_dnsapi_raw_and_tcp(void)
{
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "load dnsapi.dll");
    if (!h) return;
    typedef LONG (WINAPI *qr_t)(const void *, void *);
    typedef void (WINAPI *rf_t)(void *);
    qr_t pQR = (qr_t)(void *)GetProcAddress(h, "DnsQueryRaw");
    rf_t pRF = (rf_t)(void *)GetProcAddress(h, "DnsQueryRawResultFree");
    CHECK(pQR && pRF, "dnsapi raw exports");
    if (!pQR || !pRF) return;

    for (int mode = 0; mode < 2; mode++) {
        int is_tcp = (mode == 1);
        SOCKET s = socket(AF_INET, is_tcp ? SOCK_STREAM : SOCK_DGRAM, is_tcp ? IPPROTO_TCP : IPPROTO_UDP);
        CHECK(s != INVALID_SOCKET, "dns srv socket mode=%d", mode);
        if (s == INVALID_SOCKET) continue;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int sl = sizeof sa;
        if (bind(s, (struct sockaddr *)&sa, sizeof sa) == 0 &&
            getsockname(s, (struct sockaddr *)&sa, &sl) == 0 &&
            (!is_tcp || listen(s, 4) == 0)) {
            struct dns_srv_arg arg = { s, is_tcp, 0 };
            HANDLE th = CreateThread(NULL, 0, dns_test_srv, &arg, 0, NULL);

            H23_DNS_CUSTOM_SERVER cs;
            memset(&cs, 0, sizeof cs);
            cs.dwServerType = 1;
            memcpy(cs.MaxSa, &sa, sizeof sa);

            struct dns_cb_ctx cb = { CreateEventW(NULL, TRUE, FALSE, NULL), -1, 0, 0, NULL };
            H23_DNS_RAW_REQ rq;
            memset(&rq, 0, sizeof rq);
            rq.version = 1;
            rq.resultsVersion = 1;
            rq.dnsQueryName = (WCHAR *)L"h23.example";
            rq.dnsQueryType = 1;
            rq.queryCompletionCallback = h23_dns_cb;
            rq.queryContext = &cb;
            rq.customServersSize = 1;
            rq.customServers = &cs;
            rq.protocol = is_tcp ? 2u : 1u;
            BYTE cancel[32] = { 0 };

            LONG st = pQR(&rq, cancel);
            CHECK(st == 9506 /* DNS_REQUEST_PENDING */, "DnsQueryRaw mode=%d st=%ld", mode, (long)st);
            if (st == 9506) {
                CHECK(WaitForSingleObject(cb.ev, 2500) == WAIT_OBJECT_0, "DnsQueryRaw cb mode=%d", mode);
                CHECK(cb.st == 0 && cb.sz >= 28 && cb.proto == (is_tcp ? 2u : 1u),
                      "DnsQueryRaw reply mode=%d st=%ld sz=%lu proto=%lu",
                      mode, (long)cb.st, (unsigned long)cb.sz, (unsigned long)cb.proto);
                if (cb.res) pRF(cb.res);
            }
            CloseHandle(cb.ev);
            InterlockedExchange(&arg.stop, 1);
            if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
        }
        closesocket(s);
    }
}

/* ================================================================== 5. Samlib & DsMakePasswordCredentials */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } H23_USTR;
typedef struct { H23_USTR Password; BOOLEAN PasswordExpired; } H23_USER_SET_PWD;

static H23_USTR make_ustr(const WCHAR *s)
{
    H23_USTR u;
    USHORT n = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u.Length = n;
    u.MaximumLength = (USHORT)(n + sizeof(WCHAR));
    u.Buffer = (WCHAR *)s;
    return u;
}

typedef struct {
    WCHAR *User; ULONG UserLength;
    WCHAR *Domain; ULONG DomainLength;
    WCHAR *Password; ULONG PasswordLength;
    ULONG Flags;
} H23_AUTH_ID_W;

static void test_samlib_and_ds_creds(void)
{
    HMODULE hs = LoadLibraryA("samlib.dll");
    CHECK(hs != NULL, "load samlib.dll");
    if (hs) {
        typedef LONG (WINAPI *sam_conn_t)(H23_USTR *, HANDLE *, DWORD, void *);
        typedef LONG (WINAPI *sam_lkp_dom_t)(HANDLE, H23_USTR *, void **);
        typedef LONG (WINAPI *sam_open_dom_t)(HANDLE, DWORD, void *, HANDLE *);
        typedef LONG (WINAPI *sam_cr_u2_t)(HANDLE, H23_USTR *, ULONG, DWORD, HANDLE *, ULONG *, ULONG *);
        typedef LONG (WINAPI *sam_set_u_t)(HANDLE, ULONG, void *);
        typedef LONG (WINAPI *sam_chg1_t)(HANDLE, H23_USTR *, H23_USTR *);
        typedef LONG (WINAPI *sam_chg2_t)(H23_USTR *, H23_USTR *, H23_USTR *, H23_USTR *);
        typedef LONG (WINAPI *sam_chg3_t)(H23_USTR *, H23_USTR *, H23_USTR *, H23_USTR *, void **, void **);
        typedef LONG (WINAPI *sam_del_u_t)(HANDLE);
        typedef LONG (WINAPI *sam_close_t)(HANDLE);
        typedef LONG (WINAPI *sam_free_t)(void *);
        typedef LONG (WINAPI *sami_dsrm_t)(H23_USTR *, ULONG, H23_USTR *);

        sam_conn_t pConn = (sam_conn_t)(void *)GetProcAddress(hs, "SamConnect");
        sam_lkp_dom_t pLkp = (sam_lkp_dom_t)(void *)GetProcAddress(hs, "SamLookupDomainInSamServer");
        sam_open_dom_t pOpenD = (sam_open_dom_t)(void *)GetProcAddress(hs, "SamOpenDomain");
        sam_cr_u2_t pCrU = (sam_cr_u2_t)(void *)GetProcAddress(hs, "SamCreateUser2InDomain");
        sam_set_u_t pSetU = (sam_set_u_t)(void *)GetProcAddress(hs, "SamSetInformationUser");
        sam_chg1_t pChg1 = (sam_chg1_t)(void *)GetProcAddress(hs, "SamChangePasswordUser");
        sam_chg2_t pChg2 = (sam_chg2_t)(void *)GetProcAddress(hs, "SamChangePasswordUser2");
        sam_chg3_t pChg3 = (sam_chg3_t)(void *)GetProcAddress(hs, "SamChangePasswordUser3");
        sam_del_u_t pDelU = (sam_del_u_t)(void *)GetProcAddress(hs, "SamDeleteUser");
        sam_close_t pClose = (sam_close_t)(void *)GetProcAddress(hs, "SamCloseHandle");
        sam_free_t pFree = (sam_free_t)(void *)GetProcAddress(hs, "SamFreeMemory");
        sami_dsrm_t pDsrm = (sami_dsrm_t)(void *)GetProcAddress(hs, "SamiSetDSRMPassword");
        CHECK(pConn && pLkp && pOpenD && pCrU && pSetU && pChg1 && pChg2 && pChg3 && pDelU && pClose && pFree && pDsrm, "samlib exports");

        if (pConn && pLkp && pOpenD && pCrU && pSetU && pChg1 && pChg2 && pChg3 && pDelU && pClose && pFree && pDsrm) {
            HANDLE hSrv = NULL, hDom = NULL, hUsr = NULL;
            CHECK(pConn(NULL, &hSrv, 0x000F003Fu, NULL) == 0 && hSrv, "SamConnect");
            void *domSid = NULL;
            H23_USTR uDom = make_ustr(L"BUILTIN");
            /* Use account domain (index 0) by looking up computer name, or fallback to SamEnumerateDomains */
            WCHAR comp[128] = { 0 };
            DWORD clen = 128;
            GetComputerNameW(comp, &clen);
            uDom = make_ustr(comp);
            LONG st = pLkp(hSrv, &uDom, &domSid);
            CHECK(st == 0 && domSid, "SamLookupDomainInSamServer st=0x%08lx", (unsigned long)st);
            if (st == 0 && domSid) {
                CHECK(pOpenD(hSrv, 0x000F07FFu, domSid, &hDom) == 0 && hDom, "SamOpenDomain");
                pFree(domSid);
            }
            if (hDom) {
                H23_USTR uName = make_ustr(L"H23WipeUser");
                ULONG granted = 0, rid = 0;
                CHECK(pCrU(hDom, &uName, 0x10u, 0x000F07FFu, &hUsr, &granted, &rid) == 0 && hUsr, "SamCreateUser2InDomain");
                if (hUsr) {
                    H23_USER_SET_PWD sp = { make_ustr(L"InitialLongSecretPassword#001!"), 0 };
                    CHECK(pSetU(hUsr, 24, &sp) == 0, "SamSetInformationUser(24)");
                    H23_USTR bad = make_ustr(L"WrongPassword#000!");
                    H23_USTR p1 = make_ustr(L"InitialLongSecretPassword#001!");
                    H23_USTR p2 = make_ustr(L"SecondLongSecretPassword#002!");
                    H23_USTR p3 = make_ustr(L"ThirdLongSecretPassword#003!");
                    H23_USTR p4 = make_ustr(L"FourthLongSecretPassword#004!");
                    CHECK(pChg1(hUsr, &bad, &p2) == (LONG)0xC000006Au, "SamChangePasswordUser wrong old");
                    CHECK(pChg1(hUsr, &p1, &p2) == 0, "SamChangePasswordUser ok");
                    CHECK(pChg2(NULL, &uName, &p2, &p3) == 0, "SamChangePasswordUser2 ok");
                    void *pol = NULL, *fail = NULL;
                    CHECK(pChg3(NULL, &uName, &p3, &p4, &pol, &fail) == 0, "SamChangePasswordUser3 ok");
                    if (pol) pFree(pol);
                    if (fail) pFree(fail);
                    CHECK(pDelU(hUsr) == 0, "SamDeleteUser");
                }
                pClose(hDom);
            }
            H23_USTR dsrmPw = make_ustr(L"DsrmLongSecretPassword#999!");
            CHECK(pDsrm(NULL, 500, &dsrmPw) == (LONG)0xC0000022u, "SamiSetDSRMPassword returns ACCESS_DENIED");
            if (hSrv) pClose(hSrv);
        }
    }

    HMODULE hn = LoadLibraryA("ntdsapi.dll");
    CHECK(hn != NULL, "load ntdsapi.dll");
    if (hn) {
        typedef DWORD (WINAPI *mk_w_t)(LPCWSTR, LPCWSTR, LPCWSTR, void **);
        typedef DWORD (WINAPI *mk_a_t)(LPCSTR, LPCSTR, LPCSTR, void **);
        typedef void  (WINAPI *fr_t)(void *);
        mk_w_t pMkW = (mk_w_t)(void *)GetProcAddress(hn, "DsMakePasswordCredentialsW");
        mk_a_t pMkA = (mk_a_t)(void *)GetProcAddress(hn, "DsMakePasswordCredentialsA");
        fr_t pFr = (fr_t)(void *)GetProcAddress(hn, "DsFreePasswordCredentials");
        CHECK(pMkW && pMkA && pFr, "ntdsapi cred exports");
        if (pMkW && pMkA && pFr) {
            void *idw = NULL, *ida = NULL;
            const WCHAR *pw = L"LongUnicodePasswordBeyondSsoThreshold_H23_SecNet_1234567890!";
            CHECK(pMkW(L"alice", L"CORP", pw, &idw) == ERROR_SUCCESS && idw != NULL, "DsMakePasswordCredentialsW");
            if (idw) {
                H23_AUTH_ID_W *a = (H23_AUTH_ID_W *)idw;
                CHECK(a->Flags == 2 && a->Password && wcscmp(a->Password, pw) == 0 && a->PasswordLength == wcslen(pw),
                      "DsMakePasswordCredentialsW fields");
                pFr(idw);
            }
            const char *pa = "LongAnsiPasswordBeyondSsoThreshold_H23_SecNet_ABCDEFGHIJ!";
            CHECK(pMkA("bob", "CONTOSO", pa, &ida) == ERROR_SUCCESS && ida != NULL, "DsMakePasswordCredentialsA");
            if (ida) {
                H23_AUTH_ID_W *a = (H23_AUTH_ID_W *)ida;
                CHECK(a->Flags == 2 && a->User && wcscmp(a->User, L"bob") == 0 &&
                      a->Domain && wcscmp(a->Domain, L"CONTOSO") == 0 &&
                      a->Password && a->PasswordLength == strlen(pa),
                      "DsMakePasswordCredentialsA fields");
                pFr(ida);
            }
        }
    }
}

/* ================================================================== 6. MPR uncapped InfoBlock & Credentials */
typedef struct { DWORD InfoType, InfoSize, Count, Offset; } H23_TOC;
typedef struct { DWORD Version, Size, TocEntriesCount; H23_TOC TocEntry[1]; } H23_RTR_HDR;
typedef struct { DWORD dwSize; BYTE *lpbCredentialsInfo; } H23_MPR_CRED0;
typedef struct {
    WCHAR wszInterfaceName[257];
    HANDLE hInterface;
    BOOL fEnabled;
    DWORD dwIfType, dwConnectionState, fUnReachabilityReasons, dwLastError;
} H23_MPR_IF0;

static void test_mpr_uncapped_and_creds(void)
{
    HMODULE hm = LoadLibraryA("mprapi.dll");
    CHECK(hm != NULL, "load mprapi.dll");
    if (!hm) return;

    typedef DWORD (WINAPI *mi_cr_t)(DWORD, void **);
    typedef DWORD (WINAPI *mi_del_t)(void *);
    typedef DWORD (WINAPI *mi_qsz_t)(void *);
    typedef DWORD (WINAPI *mi_dup_t)(void *, void **);
    typedef DWORD (WINAPI *mi_find_t)(void *, DWORD, DWORD *, DWORD *, BYTE **);
    typedef DWORD (WINAPI *mi_add_t)(void *, DWORD, DWORD, DWORD, BYTE *, void **);
    typedef DWORD (WINAPI *mi_set_t)(void *, DWORD, DWORD, DWORD, BYTE *, void **);
    typedef DWORD (WINAPI *mi_rem_t)(void *, DWORD, void **);
    typedef DWORD (WINAPI *ms_conn_t)(const WCHAR *, HANDLE *);
    typedef void  (WINAPI *ms_disc_t)(HANDLE);
    typedef DWORD (WINAPI *ms_sc_t)(HANDLE, DWORD, BYTE *);
    typedef DWORD (WINAPI *ms_gc_t)(HANDLE, DWORD, BYTE **);
    typedef DWORD (WINAPI *mi_icr_t)(HANDLE, DWORD, BYTE *, HANDLE *);
    typedef DWORD (WINAPI *mi_idel_t)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *mi_isc_t)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    typedef DWORD (WINAPI *mi_igc_t)(const WCHAR *, const WCHAR *, WCHAR *, WCHAR *, WCHAR *);
    typedef DWORD (WINAPI *mi_iscex_t)(HANDLE, HANDLE, DWORD, BYTE *);
    typedef DWORD (WINAPI *mi_igcex_t)(HANDLE, HANDLE, DWORD, BYTE **);
    typedef DWORD (WINAPI *mb_free_t)(void *);

    mi_cr_t pCreate = (mi_cr_t)(void *)GetProcAddress(hm, "MprInfoCreate");
    mi_del_t pDel = (mi_del_t)(void *)GetProcAddress(hm, "MprInfoDelete");
    mi_qsz_t pQSz = (mi_qsz_t)(void *)GetProcAddress(hm, "MprInfoBlockQuerySize");
    mi_dup_t pDup = (mi_dup_t)(void *)GetProcAddress(hm, "MprInfoDuplicate");
    mi_find_t pFind = (mi_find_t)(void *)GetProcAddress(hm, "MprInfoBlockFind");
    mi_add_t pAdd = (mi_add_t)(void *)GetProcAddress(hm, "MprInfoBlockAdd");
    mi_set_t pSet = (mi_set_t)(void *)GetProcAddress(hm, "MprInfoBlockSet");
    mi_rem_t pRem = (mi_rem_t)(void *)GetProcAddress(hm, "MprInfoBlockRemove");
    ms_conn_t pSrvConn = (ms_conn_t)(void *)GetProcAddress(hm, "MprAdminServerConnect");
    ms_disc_t pSrvDisc = (ms_disc_t)(void *)GetProcAddress(hm, "MprAdminServerDisconnect");
    ms_sc_t pSrvSetC = (ms_sc_t)(void *)GetProcAddress(hm, "MprAdminServerSetCredentials");
    ms_gc_t pSrvGetC = (ms_gc_t)(void *)GetProcAddress(hm, "MprAdminServerGetCredentials");
    mi_icr_t pIfCr = (mi_icr_t)(void *)GetProcAddress(hm, "MprAdminInterfaceCreate");
    mi_idel_t pIfDel = (mi_idel_t)(void *)GetProcAddress(hm, "MprAdminInterfaceDelete");
    mi_isc_t pIfSetC = (mi_isc_t)(void *)GetProcAddress(hm, "MprAdminInterfaceSetCredentials");
    mi_igc_t pIfGetC = (mi_igc_t)(void *)GetProcAddress(hm, "MprAdminInterfaceGetCredentials");
    mi_iscex_t pIfSetCEx = (mi_iscex_t)(void *)GetProcAddress(hm, "MprAdminInterfaceSetCredentialsEx");
    mi_igcex_t pIfGetCEx = (mi_igcex_t)(void *)GetProcAddress(hm, "MprAdminInterfaceGetCredentialsEx");
    mb_free_t pBufFree = (mb_free_t)(void *)GetProcAddress(hm, "MprAdminBufferFree");

    CHECK(pCreate && pDel && pQSz && pDup && pFind && pAdd && pSet && pRem &&
          pSrvConn && pSrvDisc && pSrvSetC && pSrvGetC &&
          pIfCr && pIfDel && pIfSetC && pIfGetC && pIfSetCEx && pIfGetCEx && pBufFree, "mprapi exports");
    if (!pCreate || !pAdd || !pFind || !pDup || !pSrvConn || !pSrvSetC || !pIfSetCEx) return;

    /* 6a. MprInfoBlock* with > 1024 entries (1100 entries) */
    const DWORD N = 1100;
    size_t hdr_sz = 12 + (size_t)N * sizeof(H23_TOC);
    size_t pay_off = (hdr_sz + 7u) & ~(size_t)7u;
    size_t raw_sz = pay_off + (size_t)N * 8u;
    BYTE *raw = (BYTE *)calloc(1, raw_sz);
    CHECK(raw != NULL, "alloc 1100-entry header");
    if (raw) {
        H23_RTR_HDR *h = (H23_RTR_HDR *)raw;
        h->Version = 5;
        h->Size = (DWORD)raw_sz;
        h->TocEntriesCount = N;
        for (DWORD i = 0; i < N; i++) {
            DWORD off = (DWORD)(pay_off + (size_t)i * 8u);
            h->TocEntry[i].InfoType = 1000u + i;
            h->TocEntry[i].InfoSize = 4;
            h->TocEntry[i].Count = 1;
            h->TocEntry[i].Offset = off;
            DWORD val = 0xCAFE0000u + i;
            memcpy(raw + off, &val, 4);
        }
        DWORD isz = 0, icnt = 0;
        BYTE *idata = NULL;
        CHECK(pFind(raw, 1000u + 1099u, &isz, &icnt, &idata) == ERROR_SUCCESS &&
              isz == 4 && icnt == 1 && idata && *(DWORD *)idata == 0xCAFE0000u + 1099u,
              "MprInfoBlockFind >1024 entries");

        DWORD extra = 0x12345678u;
        void *h2 = NULL, *h3 = NULL, *h4 = NULL;
        CHECK(pAdd(raw, 9999u, 4, 1, (BYTE *)&extra, &h2) == ERROR_SUCCESS && h2 != NULL,
              "MprInfoBlockAdd 1101st entry");
        if (h2) {
            CHECK(pFind(h2, 9999u, &isz, &icnt, &idata) == ERROR_SUCCESS && idata && *(DWORD *)idata == extra,
                  "MprInfoBlockFind 1101st entry");
            DWORD upd = 0x87654321u;
            CHECK(pSet(h2, 9999u, 4, 1, (BYTE *)&upd, &h3) == ERROR_SUCCESS && h3 != NULL,
                  "MprInfoBlockSet >1024 entries");
            if (h3) {
                CHECK(pFind(h3, 9999u, &isz, &icnt, &idata) == ERROR_SUCCESS && idata && *(DWORD *)idata == upd,
                      "MprInfoBlockFind updated >1024");
                CHECK(pRem(h3, 9999u, &h4) == ERROR_SUCCESS && h4 != NULL, "MprInfoBlockRemove >1024");
                if (h4) {
                    CHECK(pFind(h4, 9999u, NULL, NULL, NULL) != ERROR_SUCCESS, "removed entry gone");
                    pDel(h4);
                }
                pDel(h3);
            }
            pDel(h2);
        }
        free(raw);
    }

    /* 6b. MprInfoBlock* with > 1 MiB payload (1.5 MiB) */
    const DWORD BIG_SZ = 1572864u; /* 1.5 MiB */
    BYTE *big = (BYTE *)malloc(BIG_SZ);
    CHECK(big != NULL, "alloc 1.5 MiB payload");
    if (big) {
        for (DWORD i = 0; i < BIG_SZ; i++) big[i] = (BYTE)((i * 37u) ^ 0xA5u);
        void *bh0 = NULL, *bh1 = NULL, *bh2 = NULL;
        CHECK(pCreate(5, &bh0) == ERROR_SUCCESS && bh0, "MprInfoCreate");
        if (bh0) {
            CHECK(pAdd(bh0, 42u, BIG_SZ, 1, big, &bh1) == ERROR_SUCCESS && bh1 != NULL,
                  "MprInfoBlockAdd >1 MiB");
            if (bh1) {
                CHECK(pQSz(bh1) > (1u << 20), "MprInfoBlockQuerySize >1 MiB (%lu)", (unsigned long)pQSz(bh1));
                DWORD isz = 0, icnt = 0;
                BYTE *idata = NULL;
                CHECK(pFind(bh1, 42u, &isz, &icnt, &idata) == ERROR_SUCCESS &&
                      isz == BIG_SZ && icnt == 1 && idata &&
                      idata[0] == big[0] && idata[BIG_SZ - 1] == big[BIG_SZ - 1] &&
                      memcmp(idata, big, BIG_SZ) == 0,
                      "MprInfoBlockFind >1 MiB payload matches");
                CHECK(pDup(bh1, &bh2) == ERROR_SUCCESS && bh2 != NULL, "MprInfoDuplicate >1 MiB");
                if (bh2) {
                    BYTE *idata2 = NULL;
                    CHECK(pFind(bh2, 42u, &isz, &icnt, &idata2) == ERROR_SUCCESS &&
                          idata2 && memcmp(idata2, big, BIG_SZ) == 0,
                          "MprInfoDuplicate >1 MiB payload matches");
                    pDel(bh2);
                }
                pDel(bh1);
            }
            pDel(bh0);
        }
        free(big);
    }

    /* 6c. MprAdminServerSetCredentials / InterfaceSetCredentialsEx > 64 KiB (128 KiB) + overwrite/wipe round-trip */
    HANDLE hSrv = NULL;
    CHECK(pSrvConn(NULL, &hSrv) == ERROR_SUCCESS && hSrv, "MprAdminServerConnect");
    if (hSrv) {
        const DWORD CRED_SZ = 131072u; /* 128 KiB > 64 KiB */
        BYTE *c1 = (BYTE *)malloc(CRED_SZ);
        BYTE *c2 = (BYTE *)malloc(CRED_SZ);
        if (c1 && c2) {
            for (DWORD i = 0; i < CRED_SZ; i++) { c1[i] = (BYTE)(i ^ 0x5Au); c2[i] = (BYTE)(i ^ 0x3Cu); }
            H23_MPR_CRED0 in1 = { CRED_SZ, c1 };
            H23_MPR_CRED0 in2 = { CRED_SZ, c2 };
            CHECK(pSrvSetC(hSrv, 0, (BYTE *)&in1) == ERROR_SUCCESS, "MprAdminServerSetCredentials 128 KiB");
            BYTE *out = NULL;
            CHECK(pSrvGetC(hSrv, 0, &out) == ERROR_SUCCESS && out != NULL, "MprAdminServerGetCredentials 128 KiB");
            if (out) {
                H23_MPR_CRED0 *g = (H23_MPR_CRED0 *)out;
                CHECK(g->dwSize == CRED_SZ && g->lpbCredentialsInfo &&
                      memcmp(g->lpbCredentialsInfo, c1, CRED_SZ) == 0,
                      "ServerGetCredentials 128 KiB match");
                pBufFree(out);
            }
            /* Overwrite triggers wipe of previous cred */
            CHECK(pSrvSetC(hSrv, 0, (BYTE *)&in2) == ERROR_SUCCESS, "MprAdminServerSetCredentials overwrite");

            /* Interface credentials + Ex > 64 KiB */
            H23_MPR_IF0 if0;
            memset(&if0, 0, sizeof if0);
            wcscpy(if0.wszInterfaceName, L"H23WanIf");
            if0.fEnabled = TRUE;
            HANDLE hIf = NULL;
            CHECK(pIfCr(hSrv, 0, (BYTE *)&if0, &hIf) == ERROR_SUCCESS && hIf, "MprAdminInterfaceCreate");
            if (hIf) {
                CHECK(pIfSetC(NULL, L"H23WanIf", L"ruser", L"RDOM", L"FirstRouterSecretPasswordBeyondSso!") == ERROR_SUCCESS,
                      "MprAdminInterfaceSetCredentials 1");
                CHECK(pIfSetC(NULL, L"H23WanIf", L"ruser", L"RDOM", L"SecondRouterSecretPasswordBeyondSso!") == ERROR_SUCCESS,
                      "MprAdminInterfaceSetCredentials overwrite");
                WCHAR gu[64] = { 0 }, gd[64] = { 0 }, gp[64] = { 0 };
                CHECK(pIfGetC(NULL, L"H23WanIf", gu, gd, gp) == ERROR_SUCCESS &&
                      wcscmp(gu, L"ruser") == 0 && wcscmp(gd, L"RDOM") == 0 &&
                      wcscmp(gp, L"SecondRouterSecretPasswordBeyondSso!") == 0,
                      "MprAdminInterfaceGetCredentials match");

                CHECK(pIfSetCEx(hSrv, hIf, 0, (BYTE *)&in1) == ERROR_SUCCESS,
                      "MprAdminInterfaceSetCredentialsEx 128 KiB");
                BYTE *iout = NULL;
                CHECK(pIfGetCEx(hSrv, hIf, 0, &iout) == ERROR_SUCCESS && iout != NULL,
                      "MprAdminInterfaceGetCredentialsEx 128 KiB");
                if (iout) {
                    H23_MPR_CRED0 *g = (H23_MPR_CRED0 *)iout;
                    CHECK(g->dwSize == CRED_SZ && g->lpbCredentialsInfo &&
                          memcmp(g->lpbCredentialsInfo, c1, CRED_SZ) == 0,
                          "InterfaceGetCredentialsEx 128 KiB match");
                    pBufFree(iout);
                }
                CHECK(pIfSetCEx(hSrv, hIf, 0, (BYTE *)&in2) == ERROR_SUCCESS,
                      "MprAdminInterfaceSetCredentialsEx overwrite");
                CHECK(pIfDel(hSrv, hIf) == ERROR_SUCCESS, "MprAdminInterfaceDelete");
            }
        }
        free(c1);
        free(c2);
        pSrvDisc(hSrv);
    }
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_wsd_unwind();
    test_msi_script_unwind();
    test_winhttp_proxy_unwind();
    test_dnsapi_raw_and_tcp();
    test_samlib_and_ds_creds();
    test_mpr_uncapped_and_creds();

    CoUninitialize();
    WSACleanup();

    if (g_fails) {
        fprintf(stderr, "TEST_H23_S3_SECNET_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H23_S3_SECNET_1440 OK\n");
    return 0;
}

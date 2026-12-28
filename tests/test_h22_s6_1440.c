/*
 * Bug Hunt 22 Slice 6 regression test (test_h22_s6_1440), dual-arch:
 *   1. P0 src/p4_com_classes.cpp  IErrorRecords::AddErrorRecord: cNamedArgs * sizeof(DISPID) checked (i386 wrap), named args
 *      copied fallibly, and both copies freed when punkCustomError->AddRef unwinds.
 *   2. P0 src/p4_satellites.cpp   IMimePropertySet::CopyProps: cNames * sizeof(LPCSTR) checked (i386 wrap), no 4096 cap.
 *   3. P0 src/fwpuclnt.cpp        check_sa_bundle: numSAs * sizeof(IPSEC_SA0) checked (i386 wrap -> host OOB read).
 *   4. P1 src/dwmapi_ext.cpp      no dwm_d3d_lock across D3D11 calls: concurrent shared-surface get/update never deadlock.
 *   5. P1 src/utildll.cpp         ParseDecoratedAsyncDeviceName clamps ModemName at 128 WCHARs + NUL (516-byte struct).
 *   6. P2 src/p2_web_script_classes.cpp  SAXAttributes::setAttributes / SAXXMLReader::parse handlers that unwind.
 *   7. P2 src/p2_web_mshtml_classes.cpp  IPersistStreamInit::Save with an IStream::Write that unwinds.
 *   8. P2 src/dxva2.cpp           VideoProcessBltHD: plugin / StretchRect that unwinds (snapshot + self ref released).
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <msxml2.h>
#include <d3d9.h>
#include <dxvahd.h>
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

#define EXC_CODE 0xE0002206u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper: run fn(arg); an exception out of it is caught here after a full unwind ---- */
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
/* 1 when fn unwound with EXC_CODE */
static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

/* raw vtable call helpers */
#define VT(obj) (*(void ***)(obj))
typedef ULONG (WINAPI *rel_t)(void *);
static ULONG com_release(void *o) { return ((rel_t)VT(o)[2])(o); }
static ULONG com_addref(void *o) { return ((rel_t)VT(o)[1])(o); }

/* ---- a counting IUnknown whose AddRef may raise ---- */
typedef struct { void **vt; LONG refs; int raise_addref; } Unk;
static HRESULT WINAPI unk_qi(Unk *u, REFIID r, void **o) { (void)r; InterlockedIncrement(&u->refs); *o = u; return S_OK; }
static ULONG WINAPI unk_addref(Unk *u) { if (u->raise_addref) { u->raise_addref = 0; raise_it(); } return InterlockedIncrement(&u->refs); }
static ULONG WINAPI unk_release(Unk *u) { return InterlockedDecrement(&u->refs); }
static void *g_unk_vt[3] = { (void *)unk_qi, (void *)unk_addref, (void *)unk_release };

/* ================================================================== 1. AddErrorRecord */
static const GUID MY_CLSID_OLEDB_EXTERR = { 0xC8B522CF, 0x5CF3, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID MY_IID_IErrorRecords  = { 0x0C733A67, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
typedef struct { HRESULT hrError; DWORD dwMinor; GUID clsid; GUID iid; DISPID dispid; } ERRINFO_T;
typedef HRESULT (WINAPI *add_er_t)(void *, ERRINFO_T *, DWORD, DISPPARAMS *, void *, DWORD);
typedef HRESULT (WINAPI *get_params_t)(void *, ULONG, DISPPARAMS *);
typedef HRESULT (WINAPI *get_count_t)(void *, ULONG *);
struct add_er_ctx { void *er; ERRINFO_T *ei; DISPPARAMS *dp; void *cust; };
static void add_er_call(void *p)
{
    struct add_er_ctx *c = p;
    ((add_er_t)VT(c->er)[3])(c->er, c->ei, 0, c->dp, c->cust, 0);
}
static ULONG er_count(void *er) { ULONG n = 0xFFFF; ((get_count_t)VT(er)[8])(er, &n); return n; }

static void test_error_records(void)
{
    void *er = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_OLEDB_EXTERR, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IErrorRecords, &er);
    CHECK(hr == S_OK && er, "CoCreateInstance(ErrorRecords) hr=0x%08lx", (unsigned long)hr);
    if (!er) return;
    ERRINFO_T ei;
    memset(&ei, 0, sizeof ei);
    DISPID one_id = DISPID_PROPERTYPUT;

    /* i386: 0x40000001 * 4 wraps to 4 and passed the probe; x64: 4 GiB unreadable. Both: E_INVALIDARG, nothing kept. */
    DISPPARAMS dp = { NULL, &one_id, 0, 0x40000001u };
    hr = ((add_er_t)VT(er)[3])(er, &ei, 0, &dp, NULL, 0);
    CHECK(hr == E_INVALIDARG, "AddErrorRecord(cNamedArgs=0x40000001) hr=0x%08lx", (unsigned long)hr);
    CHECK(er_count(er) == 0, "record count after rejected add = %lu", (unsigned long)er_count(er));

    /* named args round-trip */
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_I4;
    v.lVal = 42;
    DISPID ids[2] = { DISPID_PROPERTYPUT, 7 };
    DISPPARAMS dp2 = { &v, ids, 1, 2 };
    hr = ((add_er_t)VT(er)[3])(er, &ei, 1, &dp2, NULL, 0);
    CHECK(hr == S_OK, "AddErrorRecord(named) hr=0x%08lx", (unsigned long)hr);
    DISPPARAMS out = { 0 };
    hr = ((get_params_t)VT(er)[7])(er, 0, &out);
    CHECK(hr == S_OK && out.cArgs == 1 && out.cNamedArgs == 2 && out.rgdispidNamedArgs &&
          out.rgdispidNamedArgs[0] == DISPID_PROPERTYPUT && out.rgdispidNamedArgs[1] == 7 &&
          out.rgvarg && out.rgvarg[0].vt == VT_I4 && out.rgvarg[0].lVal == 42,
          "GetErrorParameters hr=0x%08lx cArgs=%u cNamed=%u", (unsigned long)hr, out.cArgs, out.cNamedArgs);
    if (out.rgvarg) { VariantClear(&out.rgvarg[0]); CoTaskMemFree(out.rgvarg); }
    if (out.rgdispidNamedArgs) CoTaskMemFree(out.rgdispidNamedArgs);

    /* punkCustomError->AddRef unwinds: the copied VT_UNKNOWN arg (and the named args beside it) are released */
    Unk arg = { g_unk_vt, 1, 0 }, cust = { g_unk_vt, 1, 1 };
    VARIANT va;
    VariantInit(&va);
    va.vt = VT_UNKNOWN;
    va.punkVal = (IUnknown *)&arg;
    DISPPARAMS dp3 = { &va, ids, 1, 2 };
    struct add_er_ctx c = { er, &ei, &dp3, &cust };
    CHECK(unwinds(add_er_call, &c), "AddErrorRecord: AddRef exception not caught");
    CHECK(arg.refs == 1, "AddErrorRecord unwind leaked arg ref (refs=%ld)", (long)arg.refs);
    CHECK(cust.refs == 1, "AddErrorRecord unwind cust refs=%ld", (long)cust.refs);
    CHECK(er_count(er) == 1, "record count after unwound add = %lu", (unsigned long)er_count(er));
    com_release(er);
}

/* ================================================================== 2. CopyProps */
static const GUID kIID_IMimeBody = { 0xc558834c, 0x7f86, 0x11d0, { 0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4 } };
typedef struct { WORD vt, r1, r2, r3; union { LPSTR pszVal; uint64_t raw; }; } MIME_PV_T;
typedef HRESULT (WINAPI *mime_init_t)(void *);
typedef HRESULT (WINAPI *mime_bind_t)(void *, HANDLE, REFIID, void **);
typedef HRESULT (WINAPI *mime_prop_t)(void *, LPCSTR, DWORD, MIME_PV_T *);
typedef HRESULT (WINAPI *mime_copy_t)(void *, ULONG, LPCSTR *, void *);
static void *mime_body(void *msg)
{
    void *b = NULL;
    ((mime_init_t)VT(msg)[8])(msg);
    ((mime_bind_t)VT(msg)[16])(msg, (HANDLE)(intptr_t)-1 /* HBODY_ROOT */, &kIID_IMimeBody, &b);
    return b;
}

static void test_copy_props(void)
{
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    typedef HRESULT (WINAPI *cm_t)(IUnknown *, void **);
    cm_t pCM = hic ? (cm_t)(void *)GetProcAddress(hic, "MimeOleCreateMessage") : NULL;
    CHECK(pCM != NULL, "MimeOleCreateMessage");
    if (!pCM) return;
    void *m1 = NULL, *m2 = NULL;
    CHECK(pCM(NULL, &m1) == S_OK && m1 && pCM(NULL, &m2) == S_OK && m2, "create messages");
    void *b1 = m1 ? mime_body(m1) : NULL, *b2 = m2 ? mime_body(m2) : NULL;
    CHECK(b1 && b2, "bind bodies");
    if (b1 && b2) {
        MIME_PV_T pv;
        memset(&pv, 0, sizeof pv);
        pv.vt = 30; /* VT_LPSTR */
        pv.pszVal = (LPSTR)"one";
        CHECK(((mime_prop_t)VT(b1)[12])(b1, "X-Alpha", 0, &pv) == S_OK, "SetProp X-Alpha");

        LPCSTR one[1] = { "X-Alpha" };
        HRESULT hr = ((mime_copy_t)VT(b1)[15])(b1, 0x40000001u, one, b2);
        CHECK(hr == E_INVALIDARG, "CopyProps(0x40000001) hr=0x%08lx", (unsigned long)hr);

        /* more than the old 4096 cap: a real list works */
        const ULONG n = 5000;
        LPCSTR *names = malloc(n * sizeof *names);
        for (ULONG i = 0; names && i < n; i++) names[i] = "X-Alpha";
        hr = names ? ((mime_copy_t)VT(b1)[15])(b1, n, names, b2) : E_OUTOFMEMORY;
        CHECK(hr == S_OK, "CopyProps(5000 names) hr=0x%08lx", (unsigned long)hr);
        free(names);
        memset(&pv, 0, sizeof pv);
        pv.vt = 30;
        hr = ((mime_prop_t)VT(b2)[11])(b2, "X-Alpha", 0, &pv);
        CHECK(hr == S_OK && pv.pszVal && !strcmp(pv.pszVal, "one"), "copied X-Alpha hr=0x%08lx", (unsigned long)hr);
        if (pv.pszVal) CoTaskMemFree(pv.pszVal);
    }
    if (b1) com_release(b1);
    if (b2) com_release(b2);
    if (m1) com_release(m1);
    if (m2) com_release(m2);
}

/* ================================================================== 3. check_sa_bundle */
typedef struct { UINT32 spi, saTransformType; void *info; } SA0_T;
typedef struct {
    UINT32 flags, lifetime[3], idleTimeoutSeconds, ndAllowClearTimeoutSeconds;
    void *ipsecId;
    UINT32 napContext, qmSaId, numSAs;
    SA0_T *saList;
    void *keyModuleState;
    UINT32 ipVersion, peerV4PrivateAddress;
    UINT64 mmSaId __attribute__((aligned(8)));
    UINT32 pfsGroup;
} SA_BUNDLE_T;
_Static_assert(sizeof(SA_BUNDLE_T) == (sizeof(void *) == 8 ? 88 : 72), "IPSEC_SA_BUNDLE0 layout");

static void test_sa_bundle(void)
{
    HMODULE m = LoadLibraryA("fwpuclnt.dll");
    typedef DWORD (WINAPI *add_t)(HANDLE, UINT64, const SA_BUNDLE_T *);
    add_t in = m ? (add_t)(void *)GetProcAddress(m, "IPsecSaContextAddInbound0") : NULL;
    add_t outb = m ? (add_t)(void *)GetProcAddress(m, "IPsecSaContextAddOutbound0") : NULL;
    CHECK(in && outb, "resolve IPsecSaContextAdd*0");
    if (!in || !outb) return;
    /* one valid AH entry (no info) at the end of a page, NOACCESS after: the old wrapped probe read past it */
    BYTE *pg = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old = 0;
    CHECK(pg && VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &old), "guard pages");
    if (!pg) return;
    SA0_T *sa = (SA0_T *)(pg + 0x1000 - sizeof(SA0_T));
    memset(sa, 0, sizeof *sa);
    sa->saTransformType = 1; /* IPSEC_TRANSFORM_AH */
    SA_BUNDLE_T b;
    memset(&b, 0, sizeof b);
    b.ipVersion = 0; /* FWP_IP_VERSION_V4 */
    b.saList = sa;
    b.numSAs = 1;
    DWORD r1 = in(NULL, 1, &b);
    CHECK(r1 != 0x80320035u, "AddInbound0(1 valid SA) rejected as invalid parameter");
    /* i386: numSAs * 12 wraps to 8 bytes; x64: 4 GiB + 16 unreadable */
    b.numSAs = (UINT32)(0x100000000ull / sizeof(SA0_T)) + 1u;
    CHECK(in(NULL, 1, &b) == 0x80320035u, "AddInbound0(numSAs wrap) = 0x%08lx", (unsigned long)in(NULL, 1, &b));
    CHECK(outb(NULL, 1, &b) == 0x80320035u, "AddOutbound0(numSAs wrap) = 0x%08lx", (unsigned long)outb(NULL, 1, &b));
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ================================================================== 4. DWM shared surfaces */
typedef LONG (WINAPI *dwm_get_t)(HWND, LUID, HANDLE, DWORD, DWORD *, HANDLE *, ULONGLONG *);
typedef LONG (WINAPI *dwm_upd_t)(HWND, void *, void *, void *, void *, void *, void *, void *, void *);
static dwm_get_t g_dwm_get;
static dwm_upd_t g_dwm_upd;
static HWND g_dwm_wnd[3];
static volatile LONG g_dwm_bad;
static DWORD WINAPI dwm_worker(void *p)
{
    unsigned seed = (unsigned)(uintptr_t)p;
    for (int i = 0; i < 60; i++) {
        HWND w = g_dwm_wnd[(seed + (unsigned)i) % 3];
        LUID luid = { 0, 0 };
        DWORD fmt = 0;
        HANDLE h = NULL;
        ULONGLONG upd = 0;
        if (g_dwm_get(w, luid, NULL, 0, &fmt, &h, &upd) != 0 || !h || fmt != 87) InterlockedIncrement(&g_dwm_bad);
        if (g_dwm_upd(w, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) != 0) InterlockedIncrement(&g_dwm_bad);
    }
    return 0;
}

static void test_dwm_concurrent(void)
{
    HMODULE d = LoadLibraryA("dwmapi.dll");
    g_dwm_get = d ? (dwm_get_t)(void *)GetProcAddress(d, "DwmpDxGetWindowSharedSurface") : NULL;
    g_dwm_upd = d ? (dwm_upd_t)(void *)GetProcAddress(d, "DwmpDxUpdateWindowRedirectionBltSurface") : NULL;
    CHECK(g_dwm_get && g_dwm_upd, "resolve DwmpDx*");
    if (!g_dwm_get || !g_dwm_upd) return;
    for (int i = 0; i < 3; i++) {
        g_dwm_wnd[i] = CreateWindowExA(0, "STATIC", "h22s6", WS_POPUP, 0, 0, 24 + 8 * i, 16 + 4 * i, NULL, NULL, NULL, NULL);
        CHECK(g_dwm_wnd[i] != NULL, "CreateWindowExA %d", i);
        if (!g_dwm_wnd[i]) return;
    }
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, dwm_worker, (void *)(uintptr_t)i, 0, NULL);
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 4000);
    CHECK(w < WAIT_OBJECT_0 + 4, "DWM get/update threads deadlocked (wait=0x%lx)", (unsigned long)w);
    CHECK(g_dwm_bad == 0, "DWM get/update failures=%ld", (long)g_dwm_bad);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    for (int i = 0; i < 3; i++) DestroyWindow(g_dwm_wnd[i]);
}

/* ================================================================== 5. ParseDecoratedAsyncDeviceName */
typedef struct { WCHAR DeviceName[129]; WCHAR ModemName[129]; } ASYNC_DEVICE_NAME_T;
_Static_assert(sizeof(ASYNC_DEVICE_NAME_T) == 516, "ASYNC_DEVICE_NAME size");

static void test_parse_async_name(void)
{
    HMODULE m = LoadLibraryA("utildll.dll");
    typedef void (WINAPI *parse_t)(const WCHAR *, ASYNC_DEVICE_NAME_T *);
    parse_t parse = m ? (parse_t)(void *)GetProcAddress(m, "ParseDecoratedAsyncDeviceName") : NULL;
    CHECK(parse != NULL, "resolve ParseDecoratedAsyncDeviceName");
    if (!parse) return;
    struct { ASYNC_DEVICE_NAME_T n; BYTE canary[512]; } buf;
    static WCHAR in[1024];

    /* "COM1 - " + 200 'A': ModemName clamped at 128 + NUL, nothing written past the 516 bytes */
    wcscpy(in, L"COM1 - ");
    for (int i = 0; i < 200; i++) in[7 + i] = L'A';
    in[207] = 0;
    memset(&buf, 0xAA, sizeof buf);
    parse(in, &buf.n);
    int clean = 1;
    for (size_t i = 0; i < sizeof buf.canary; i++) clean &= buf.canary[i] == 0xAA;
    CHECK(clean, "ParseDecoratedAsyncDeviceName wrote past ASYNC_DEVICE_NAME");
    CHECK(!wcscmp(buf.n.DeviceName, L"COM1"), "DeviceName='%ls'", buf.n.DeviceName);
    CHECK(buf.n.ModemName[128] == 0 && wcsspn(buf.n.ModemName, L"A") == 128, "ModemName len=%u",
          (unsigned)wcsspn(buf.n.ModemName, L"A"));

    /* both fields overlong; spaces inside ModemName kept */
    int k = 0;
    for (int i = 0; i < 300; i++) in[k++] = L'D';
    in[k++] = L' '; in[k++] = L'-'; in[k++] = L' ';
    in[k++] = L'M'; in[k++] = L' ';
    for (int i = 0; i < 400; i++) in[k++] = L'B';
    in[k] = 0;
    memset(&buf, 0xAA, sizeof buf);
    parse(in, &buf.n);
    clean = 1;
    for (size_t i = 0; i < sizeof buf.canary; i++) clean &= buf.canary[i] == 0xAA;
    CHECK(clean, "ParseDecoratedAsyncDeviceName (both overlong) wrote past ASYNC_DEVICE_NAME");
    CHECK(wcslen(buf.n.DeviceName) == 128 && wcsspn(buf.n.DeviceName, L"D") == 128, "DeviceName len=%u",
          (unsigned)wcslen(buf.n.DeviceName));
    CHECK(wcslen(buf.n.ModemName) == 128 && buf.n.ModemName[0] == L'M' && buf.n.ModemName[1] == L' ' &&
          buf.n.ModemName[127] == L'B', "ModemName len=%u", (unsigned)wcslen(buf.n.ModemName));
}

/* ================================================================== 6. SAX */
static const GUID MY_CLSID_SAXAttributes60 = { 0x88D96A0E, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID MY_CLSID_SAXXMLReader60  = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID MY_IID_IMXAttributes     = { 0xF10D27CC, 0x3EC0, 0x415C, { 0x8E,0xD8,0x77,0xAB,0x1C,0x5E,0x72,0x62 } };
static const GUID MY_IID_ISAXAttributes    = { 0xF078ABE1, 0x45D2, 0x4832, { 0x91,0xEA,0x44,0x66,0xCE,0x2F,0x25,0xC9 } };
static const GUID MY_IID_ISAXXMLReader     = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };

/* a guest ISAXAttributes with 2 attributes whose getValue(1) may raise */
typedef struct { void **vt; LONG refs; int raise_at; } SaxAttrs;
static const WCHAR kAttrNames[2][3] = { L"a1", L"a2" };
static HRESULT WINAPI sa_qi(SaxAttrs *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI sa_addref(SaxAttrs *s) { return InterlockedIncrement(&s->refs); }
static ULONG WINAPI sa_release(SaxAttrs *s) { return InterlockedDecrement(&s->refs); }
static HRESULT WINAPI sa_len(SaxAttrs *s, int *n) { (void)s; *n = 2; return S_OK; }
static HRESULT WINAPI sa_name(SaxAttrs *s, int i, const WCHAR **u, int *ul, const WCHAR **l, int *ll, const WCHAR **q, int *ql)
{ (void)s; *u = L""; *ul = 0; *l = kAttrNames[i]; *ll = 2; *q = kAttrNames[i]; *ql = 2; return S_OK; }
static HRESULT WINAPI sa_type(SaxAttrs *s, int i, const WCHAR **t, int *tl) { (void)s; (void)i; *t = L"CDATA"; *tl = 5; return S_OK; }
static HRESULT WINAPI sa_value(SaxAttrs *s, int i, const WCHAR **v, int *vl)
{ if (i == s->raise_at) raise_it(); *v = L"val"; *vl = 3; return S_OK; }
static HRESULT WINAPI sa_notimpl(void) { return E_NOTIMPL; }
static void *g_sa_vt[16];

struct set_attrs_ctx { IMXAttributes *mx; VARIANT v; };
static void set_attrs_call(void *p) { struct set_attrs_ctx *c = p; IMXAttributes_setAttributes(c->mx, c->v); }

static void test_sax_set_attributes(void)
{
    for (int i = 0; i < 16; i++) g_sa_vt[i] = (void *)sa_notimpl;
    g_sa_vt[0] = (void *)sa_qi; g_sa_vt[1] = (void *)sa_addref; g_sa_vt[2] = (void *)sa_release;
    g_sa_vt[3] = (void *)sa_len; g_sa_vt[7] = (void *)sa_name; g_sa_vt[10] = (void *)sa_type; g_sa_vt[13] = (void *)sa_value;

    IMXAttributes *mx = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_SAXAttributes60, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IMXAttributes, (void **)&mx);
    CHECK(hr == S_OK && mx, "CoCreateInstance(SAXAttributes60) hr=0x%08lx", (unsigned long)hr);
    if (!mx) return;
    ISAXAttributes *own = NULL;
    IMXAttributes_QueryInterface(mx, &MY_IID_ISAXAttributes, (void **)&own);
    CHECK(own != NULL, "QI ISAXAttributes");

    SaxAttrs src = { g_sa_vt, 1, 1 };
    struct set_attrs_ctx c;
    VariantInit(&c.v);
    c.mx = mx;
    c.v.vt = VT_UNKNOWN;
    c.v.punkVal = (IUnknown *)&src;
    CHECK(unwinds(set_attrs_call, &c), "setAttributes: getValue exception not caught");
    CHECK(src.refs == 1, "setAttributes unwind leaked source ref (refs=%ld)", (long)src.refs);
    int n = -1;
    if (own) ISAXAttributes_getLength(own, &n);
    CHECK(n == 0, "attributes changed by unwound setAttributes (len=%d)", n);

    src.raise_at = -1;
    hr = IMXAttributes_setAttributes(mx, c.v);
    CHECK(hr == S_OK && src.refs == 1, "setAttributes hr=0x%08lx refs=%ld", (unsigned long)hr, (long)src.refs);
    n = -1;
    if (own) ISAXAttributes_getLength(own, &n);
    CHECK(n == 2, "setAttributes len=%d", n);
    if (own) ISAXAttributes_Release(own);
    IMXAttributes_Release(mx);
}

/* a guest ISAXContentHandler counting callbacks; mode 1 raises in startPrefixMapping, mode 2 in startElement */
typedef struct { void **vt; LONG refs; int mode, spm, epm, se, ee; } SaxCh;
static HRESULT WINAPI ch_qi(SaxCh *h, REFIID r, void **o) { (void)r; InterlockedIncrement(&h->refs); *o = h; return S_OK; }
static ULONG WINAPI ch_addref(SaxCh *h) { return InterlockedIncrement(&h->refs); }
static ULONG WINAPI ch_release(SaxCh *h) { return InterlockedDecrement(&h->refs); }
static HRESULT WINAPI ch_locator(SaxCh *h, void *l) { (void)h; (void)l; return S_OK; }
static HRESULT WINAPI ch_void(SaxCh *h) { (void)h; return S_OK; }
static HRESULT WINAPI ch_spm(SaxCh *h, const WCHAR *p, int pl, const WCHAR *u, int ul)
{
    if (h->mode == 1) raise_it();
    if (pl == 1 && p[0] == L'p' && ul == 5 && !wcsncmp(u, L"urn:p", 5)) h->spm++;
    return S_OK;
}
static HRESULT WINAPI ch_epm(SaxCh *h, const WCHAR *p, int pl) { if (pl == 1 && p[0] == L'p') h->epm++; return S_OK; }
static HRESULT WINAPI ch_se(SaxCh *h, const WCHAR *u, int ul, const WCHAR *l, int ll, const WCHAR *q, int ql, void *a)
{
    (void)u; (void)ul; (void)l; (void)ll; (void)a;
    if (h->mode == 2) raise_it();
    if ((ql == 1 && q[0] == L'r') || (ql == 3 && !wcsncmp(q, L"p:c", 3))) h->se++;
    return S_OK;
}
static HRESULT WINAPI ch_ee(SaxCh *h, const WCHAR *u, int ul, const WCHAR *l, int ll, const WCHAR *q, int ql)
{ (void)h; (void)u; (void)ul; (void)l; (void)ll; (void)q; (void)ql; h->ee++; return S_OK; }
static HRESULT WINAPI ch_chars(SaxCh *h, const WCHAR *c, int n) { (void)h; (void)c; (void)n; return S_OK; }
static HRESULT WINAPI ch_pi(SaxCh *h, const WCHAR *t, int tl, const WCHAR *d, int dl) { (void)h; (void)t; (void)tl; (void)d; (void)dl; return S_OK; }
static void *g_ch_vt[14] = {
    (void *)ch_qi, (void *)ch_addref, (void *)ch_release, (void *)ch_locator, (void *)ch_void, (void *)ch_void,
    (void *)ch_spm, (void *)ch_epm, (void *)ch_se, (void *)ch_ee, (void *)ch_chars, (void *)ch_chars, (void *)ch_pi,
    (void *)ch_chars,
};

struct parse_ctx { ISAXXMLReader *r; VARIANT v; };
static void parse_call(void *p) { struct parse_ctx *c = p; ISAXXMLReader_parse(c->r, c->v); }

static void test_sax_parse(void)
{
    ISAXXMLReader *r = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISAXXMLReader, (void **)&r);
    CHECK(hr == S_OK && r, "CoCreateInstance(SAXXMLReader60) hr=0x%08lx", (unsigned long)hr);
    if (!r) return;
    SaxCh h = { g_ch_vt, 1, 0, 0, 0, 0, 0 };
    CHECK(ISAXXMLReader_putContentHandler(r, (ISAXContentHandler *)&h) == S_OK, "putContentHandler");
    LONG base = h.refs;
    struct parse_ctx c;
    VariantInit(&c.v);
    c.r = r;
    c.v.vt = VT_BSTR;
    c.v.bstrVal = SysAllocString(L"<r xmlns:p='urn:p'><p:c a='1'/></r>");

    for (int mode = 1; mode <= 2; mode++) {
        h.mode = mode;
        CHECK(unwinds(parse_call, &c), "parse: handler exception (mode %d) not caught", mode);
        CHECK(h.refs == base, "parse unwind (mode %d) handler refs=%ld want %ld", mode, (long)h.refs, (long)base);
    }
    /* the reader still parses normally, with balanced prefix mappings and elements */
    h.mode = 0;
    h.spm = h.epm = h.se = h.ee = 0;
    hr = ISAXXMLReader_parse(r, c.v);
    CHECK(hr == S_OK && h.spm == 1 && h.epm == 1 && h.se == 2 && h.ee == 2,
          "parse hr=0x%08lx spm=%d epm=%d se=%d ee=%d", (unsigned long)hr, h.spm, h.epm, h.se, h.ee);
    CHECK(h.refs == base, "parse handler refs=%ld want %ld", (long)h.refs, (long)base);
    SysFreeString(c.v.bstrVal);
    ISAXXMLReader_Release(r);
}

/* ================================================================== 7. IPersistStreamInit::Save */
static const GUID MY_CLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
typedef struct { void **vt; LONG refs; int raise; ULONG written; } Stm;
static HRESULT WINAPI stm_qi(Stm *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG WINAPI stm_addref(Stm *s) { return InterlockedIncrement(&s->refs); }
static ULONG WINAPI stm_release(Stm *s) { return InterlockedDecrement(&s->refs); }
static HRESULT WINAPI stm_read(Stm *s, void *b, ULONG n, ULONG *got) { (void)s; (void)b; (void)n; if (got) *got = 0; return S_FALSE; }
static HRESULT WINAPI stm_write(Stm *s, const void *b, ULONG n, ULONG *w)
{
    (void)b;
    if (s->raise) raise_it();
    s->written += n;
    if (w) *w = n;
    return S_OK;
}
static void *g_stm_vt[14] = { (void *)stm_qi, (void *)stm_addref, (void *)stm_release, (void *)stm_read, (void *)stm_write };

struct save_ctx { IPersistStreamInit *p; Stm *s; };
static void save_call(void *p) { struct save_ctx *c = p; IPersistStreamInit_Save(c->p, (IStream *)c->s, TRUE); }

static void test_mshtml_save(void)
{
    IPersistStreamInit *psi = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStreamInit, (void **)&psi);
    CHECK(hr == S_OK && psi, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (!psi) return;
    IPersistStreamInit_InitNew(psi);
    Stm s = { g_stm_vt, 1, 1, 0 };
    struct save_ctx c = { psi, &s };
    CHECK(unwinds(save_call, &c), "Save: IStream::Write exception not caught");
    CHECK(s.refs == 1, "Save unwind stream refs=%ld", (long)s.refs);
    s.raise = 0;
    hr = IPersistStreamInit_Save(psi, (IStream *)&s, TRUE);
    CHECK(hr == S_OK && s.written > 0 && s.refs == 1, "Save hr=0x%08lx written=%lu", (unsigned long)hr, (unsigned long)s.written);
    IPersistStreamInit_Release(psi);
}

/* ================================================================== 8. DXVA-HD VideoProcessBltHD */
typedef struct { void **vt; LONG refs; } Obj;
static int g_blt_raise, g_blt_calls, g_stretch_raise, g_stretch_calls, g_vp_destroyed, g_destroyed_in_cb;
static IDXVAHD_VideoProcessor *g_release_vp;   /* the callback drops the caller's last processor ref */
static void drop_vp_in_cb(void)
{
    if (!g_release_vp) return;
    IDXVAHD_VideoProcessor_Release(g_release_vp);
    g_release_vp = NULL;
    g_destroyed_in_cb = g_vp_destroyed;
}
static HRESULT WINAPI dev_qi(Obj *o, REFIID r, void **out) { (void)r; InterlockedIncrement(&o->refs); *out = o; return S_OK; }
static ULONG WINAPI dev_addref(Obj *o) { return InterlockedIncrement(&o->refs); }
static ULONG WINAPI dev_release(Obj *o) { return InterlockedDecrement(&o->refs); }
static HRESULT WINAPI dev_stretch(Obj *o, void *src, const RECT *sr, void *dst, const RECT *dr, D3DTEXTUREFILTERTYPE f)
{
    (void)o; (void)src; (void)sr; (void)dst; (void)dr; (void)f;
    g_stretch_calls++;
    drop_vp_in_cb();
    if (g_stretch_raise) raise_it();
    return S_OK;
}
static void *g_dev_vt[119];
static Obj g_dev = { g_dev_vt, 1 };

static const GUID SW_VP_GUID = { 0x22061440, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x06 } };
static HRESULT CALLBACK sw_create_dev(IDirect3DDevice9Ex *d, HANDLE *h) { (void)d; *h = (HANDLE)0x101; return S_OK; }
static HRESULT CALLBACK sw_destroy_dev(HANDLE h) { (void)h; return S_OK; }
static HRESULT CALLBACK sw_dev_caps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, DXVAHD_VPDEVCAPS *c)
{
    (void)h; (void)d; (void)u;
    memset(c, 0, sizeof *c);
    c->DeviceType = DXVAHD_DEVICE_TYPE_OTHER;
    c->OutputFormatCount = 1; c->InputFormatCount = 1; c->VideoProcessorCount = 1;
    c->MaxInputStreams = 2; c->MaxStreamStates = 2;
    return S_OK;
}
static HRESULT CALLBACK sw_fmts(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, D3DFORMAT *f)
{ (void)h; (void)d; (void)u; if (n != 1) return E_INVALIDARG; f[0] = D3DFMT_A8R8G8B8; return S_OK; }
static HRESULT CALLBACK sw_vp_caps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, DXVAHD_VPCAPS *c)
{ (void)h; (void)d; (void)u; if (n != 1) return E_INVALIDARG; memset(c, 0, sizeof *c); c[0].VPGuid = SW_VP_GUID; return S_OK; }
static HRESULT CALLBACK sw_rates(HANDLE h, const GUID *g, UINT n, DXVAHD_CUSTOM_RATE_DATA *r) { (void)h; (void)g; (void)n; (void)r; return E_INVALIDARG; }
static HRESULT CALLBACK sw_filter(HANDLE h, DXVAHD_FILTER f, DXVAHD_FILTER_RANGE_DATA *r) { (void)h; (void)f; (void)r; return E_INVALIDARG; }
static HRESULT CALLBACK sw_create_vp(HANDLE h, const GUID *g, HANDLE *vp) { (void)h; (void)g; *vp = (HANDLE)0x202; return S_OK; }
static HRESULT CALLBACK sw_destroy_vp(HANDLE vp) { (void)vp; g_vp_destroyed++; return S_OK; }
static HRESULT CALLBACK sw_set_blt(HANDLE vp, DXVAHD_BLT_STATE s, UINT sz, const void *d) { (void)vp; (void)s; (void)sz; (void)d; return S_OK; }
static HRESULT CALLBACK sw_set_stream(HANDLE vp, UINT n, DXVAHD_STREAM_STATE s, UINT sz, const void *d) { (void)vp; (void)n; (void)s; (void)sz; (void)d; return S_OK; }
static HRESULT CALLBACK sw_blt(HANDLE vp, IDirect3DSurface9 *out, UINT frame, UINT count, const DXVAHD_STREAM_DATA *s)
{ (void)vp; (void)out; (void)frame; (void)count; (void)s; g_blt_calls++; drop_vp_in_cb(); if (g_blt_raise) raise_it(); return S_OK; }
static HRESULT CALLBACK sw_plugin(UINT size, void *p)
{
    if (size < sizeof(DXVAHDSW_CALLBACKS)) return E_INVALIDARG;
    DXVAHDSW_CALLBACKS *c = p;
    memset(c, 0, sizeof *c);
    c->CreateDevice = sw_create_dev; c->DestroyDevice = sw_destroy_dev;
    c->GetVideoProcessorDeviceCaps = sw_dev_caps;
    c->GetVideoProcessorOutputFormats = sw_fmts; c->GetVideoProcessorInputFormats = sw_fmts;
    c->GetVideoProcessorCaps = sw_vp_caps; c->GetVideoProcessorCustomRates = sw_rates;
    c->GetVideoProcessorFilterRange = sw_filter;
    c->CreateVideoProcessor = sw_create_vp; c->DestroyVideoProcessor = sw_destroy_vp;
    c->SetVideoProcessBltState = sw_set_blt; c->SetVideoProcessStreamState = sw_set_stream;
    c->VideoProcessBltHD = sw_blt;
    return S_OK;
}

struct blt_ctx { IDXVAHD_VideoProcessor *vp; DXVAHD_STREAM_DATA *sd; };
static void blt_call(void *p)
{
    struct blt_ctx *c = p;
    IDXVAHD_VideoProcessor_VideoProcessBltHD(c->vp, (IDirect3DSurface9 *)&g_dev, 0, 1, c->sd);
}

static void blt_unwind_case(PDXVAHDSW_Plugin plugin, int *raise, int *calls, const char *what)
{
    typedef HRESULT (WINAPI *create_t)(IDirect3DDevice9Ex *, const DXVAHD_CONTENT_DESC *, DXVAHD_DEVICE_USAGE, PDXVAHDSW_Plugin, IDXVAHD_Device **);
    HMODULE mod = LoadLibraryA("dxva2.dll");
    create_t pCreate = mod ? (create_t)(void *)GetProcAddress(mod, "DXVAHD_CreateDevice") : NULL;
    CHECK(pCreate != NULL, "resolve DXVAHD_CreateDevice");
    if (!pCreate) return;
    DXVAHD_CONTENT_DESC desc = { DXVAHD_FRAME_FORMAT_PROGRESSIVE, { 60, 1 }, 64, 48, { 60, 1 }, 64, 48 };
    IDXVAHD_Device *hd = NULL;
    HRESULT hr = pCreate((IDirect3DDevice9Ex *)&g_dev, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, plugin, &hd);
    CHECK(hr == S_OK && hd, "%s: DXVAHD_CreateDevice hr=0x%08lx", what, (unsigned long)hr);
    if (!hd) return;
    DXVAHD_VPCAPS caps;
    memset(&caps, 0, sizeof caps);
    IDXVAHD_VideoProcessor *vp = NULL;
    CHECK(IDXVAHD_Device_GetVideoProcessorCaps(hd, 1, &caps) == S_OK &&
          IDXVAHD_Device_CreateVideoProcessor(hd, &caps.VPGuid, &vp) == S_OK && vp, "%s: CreateVideoProcessor", what);
    if (vp) {
        DXVAHD_STREAM_DATA sd;
        memset(&sd, 0, sizeof sd);
        sd.Enable = TRUE;
        sd.pInputSurface = (IDirect3DSurface9 *)&g_dev;
        struct blt_ctx c = { vp, &sd };
        ULONG before = com_addref(vp) - 1;
        com_release(vp);
        *raise = 1;
        *calls = 0;
        CHECK(unwinds(blt_call, &c) && *calls == 1, "%s: VideoProcessBltHD exception not caught (calls=%d)", what, *calls);
        *raise = 0;
        ULONG after = com_addref(vp) - 1;
        com_release(vp);
        CHECK(after == before, "%s: VideoProcessBltHD unwind leaked a processor ref (%lu -> %lu)", what,
              (unsigned long)before, (unsigned long)after);
        hr = IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, (IDirect3DSurface9 *)&g_dev, 0, 1, &sd);
        CHECK(hr == S_OK && *calls == 2, "%s: VideoProcessBltHD hr=0x%08lx calls=%d", what, (unsigned long)hr, *calls);

        /* the callback releases the caller's last ref: the processor stays alive until the call is over (and then
         * goes, also when the callback unwinds) */
        g_vp_destroyed = 0;
        g_destroyed_in_cb = -1;
        g_release_vp = vp;
        if (plugin) {
            hr = IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, (IDirect3DSurface9 *)&g_dev, 0, 1, &sd);
            CHECK(hr == S_OK && g_destroyed_in_cb == 0 && g_vp_destroyed == 1,
                  "%s: processor released inside its own VideoProcessBltHD (hr=0x%08lx in_cb=%d destroyed=%d)", what,
                  (unsigned long)hr, g_destroyed_in_cb, g_vp_destroyed);
        } else {
            *raise = 1;
            CHECK(unwinds(blt_call, &c) && g_release_vp == NULL, "%s: release + exception not caught", what);
            *raise = 0;
        }
    }
    IDXVAHD_Device_Release(hd);
}

static void test_dxvahd_blt(void)
{
    g_dev_vt[0] = (void *)dev_qi; g_dev_vt[1] = (void *)dev_addref; g_dev_vt[2] = (void *)dev_release;
    g_dev_vt[34] = (void *)dev_stretch;
    blt_unwind_case(sw_plugin, &g_blt_raise, &g_blt_calls, "plugin");
    blt_unwind_case(NULL, &g_stretch_raise, &g_stretch_calls, "StretchRect");
    CHECK(g_dev.refs == 1, "fake d3d9 device refs=%ld", (long)g_dev.refs);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_error_records();
    test_copy_props();
    test_sa_bundle();
    test_dwm_concurrent();
    test_parse_async_name();
    test_sax_set_attributes();
    test_sax_parse();
    test_mshtml_save();
    test_dxvahd_blt();
    CoUninitialize();
    if (g_fails) { printf("TEST_H22_S6_1440 FAILED (%d)\n", g_fails); return 1; }
    printf("TEST_H22_S6_1440 OK\n");
    return 0;
}

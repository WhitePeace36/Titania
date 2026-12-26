/*
 * Regression tests for Hunt-15 P6B Satellites Fix Worker B (all 20 findings):
 *   - H15O-4,  H15O-16 (src/stdctrls.cpp): edit_paint GuestScratch<POINT>, EM_GETLINE probe/null, WM_CONTEXTMENU HMENU unwind
 *   - H15O-12, H15O-23 (src/p4_satellites.cpp): sat_stream/unk_vtable_ok tt_code_callable, post-callback poke, fallible buf
 *   - H15O-14 (src/session.cpp): RegisterApplicationRestart off-lock probe, WTSSendMessage cap/poke, make_hstring probe
 *   - H15O-15 (src/shobj.cpp): CreateBoundaryDescriptorW/A & CreatePrivateNamespaceW pre-alloc name/alias probes
 *   - H15O-19 (src/httpapi.cpp): HttpReceiveRequestEntityBody FILL_BUFFER rollback on failure
 *   - H15O-20 (src/hhctrl.cpp): HH_GET_WIN_TYPE immutable snapshot across HH_SET_WIN_TYPE
 *   - H15O-21 (src/avrt.cpp): AvSetMm* / AvQuerySystemResponsiveness probes & unwind safety
 *   - H15O-22 (src/qmgr.cpp): GetNotifyInterface post-AddRef poke + balanced Release
 *   - H15O-24 (src/p4_doc_satellites.cpp): DRMEncrypt/DRMDecrypt streaming & overlap, DRMEncode size query / streaming
 *   - H15O-25 (src/p2_security_ext.cpp): AuthzInitializeContextFromSid/Token & AuthzAccessCheck post-callback poke
 *   - H15O-26 (src/amd_adl.cpp): ADL2_*_Get post-alloc validation/poke & DisplayInfo_Get *n=0 on alloc fail
 *   - H15O-27 (src/ntdll_propset.cpp): RtlConvertPropertyToVariant post-pma_alloc d/pvar re-probe
 *   - H15O-29 (src/formatmsg.cpp): RtlFormatMessageEx array/va_list/string probes -> STATUS_ACCESS_VIOLATION
 *   - H15O-30 (src/ndr.cpp): NdrInterfacePointerMarshall SEH unwind safety (no IStream leak)
 *   - H15O-32 (src/directml.cpp): CreateOperator elementwise & activation tensor rank/shape equality
 *   - H15O-33 (src/ntdll_rtl_str_ext.cpp): RtlpApplyLengthFunction post-callback us re-probe
 *   - H15O-34 (src/kernelbase_nls_ext.cpp): SetIoRingCompletionEvent handle check & SubmitIoRing cq_cap bound
 *   - H15O-35 (src/rtl_ext.cpp): RtlCompareUnicodeStrings x64 64-to-32 truncation/sign-flip
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
#include <objbase.h>
#include <rpc.h>
#include <rpcndr.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx { DWORD code; };

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static BYTE *g_noaccess = NULL;
static BYTE *g_readonly = NULL;
static BYTE *g_nx_page  = NULL;

/* ============================================================================
 * 1. H15O-4 & H15O-16: src/stdctrls.cpp
 * ============================================================================ */
struct em_getline_args { HWND h; LPARAM lp; LRESULT r; };
static void call_em_getline(void *p)
{
    struct em_getline_args *a = (struct em_getline_args *)p;
    a->r = SendMessageW(a->h, EM_GETLINE, 0, a->lp);
}
static void call_em_getline_a(void *p)
{
    struct em_getline_args *a = (struct em_getline_args *)p;
    a->r = SendMessageA(a->h, EM_GETLINE, 0, a->lp);
}

static void test_stdctrls(void)
{
    HWND parent = CreateWindowExW(0, L"STATIC", L"P", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "H15O-4: create parent");
    if (!parent) return;

    HWND hEditW = CreateWindowExW(0, L"EDIT", L"HelloWorld", WS_CHILD | WS_VISIBLE | ES_LEFT,
                                  0, 0, 180, 30, parent, NULL, NULL, NULL);
    HWND hEditA = CreateWindowExA(0, "EDIT", "AnsiLine", WS_CHILD | WS_VISIBLE | ES_LEFT,
                                  0, 32, 180, 30, parent, NULL, NULL, NULL);
    CHECK(hEditW && hEditA, "H15O-4/16: create edits");

    if (hEditW) {
        /* H15O-4: edit_paint calls GetCaretPos_; on non-LAA i386 host-stack &cp failed with ERROR_NOACCESS (998) */
        SendMessageW(hEditW, WM_SETFOCUS, 0, 0);
        SendMessageW(hEditW, EM_SETSEL, 5, 5);
        POINT cp = { -1, -1 };
        BOOL got_cp = GetCaretPos(&cp);
        CHECK(got_cp && cp.x > 0, "H15O-4: caret positioned x=%ld", (long)cp.x);

        HDC sdc = GetDC(hEditW);
        HDC mdc = CreateCompatibleDC(sdc);
        HBITMAP bm = CreateCompatibleBitmap(sdc, 180, 30);
        HGDIOBJ old = SelectObject(mdc, bm);
        SetLastError(0x12345678u);
        SendMessageW(hEditW, WM_PRINTCLIENT, (WPARAM)mdc, PRF_CLIENT);
        DWORD le = GetLastError();
        CHECK(le != ERROR_NOACCESS, "H15O-4: edit_paint must not fail GetCaretPos with ERROR_NOACCESS (le=%lu)", (unsigned long)le);

        /* Also trigger WM_PAINT path directly */
        InvalidateRect(hEditW, NULL, TRUE);
        SetLastError(0x12345678u);
        UpdateWindow(hEditW);
        le = GetLastError();
        CHECK(le != ERROR_NOACCESS, "H15O-4: WM_PAINT must not set ERROR_NOACCESS (le=%lu)", (unsigned long)le);

        SelectObject(mdc, old);
        DeleteObject(bm);
        DeleteDC(mdc);
        ReleaseDC(hEditW, sdc);

        /* H15O-16: EM_GETLINE with PAGE_NOACCESS and PAGE_READONLY buffers (W) */
        struct seh_ctx sc = { 0 };
        struct em_getline_args ga = { hEditW, (LPARAM)g_noaccess, -1 };
        int caught = seh_call(call_em_getline, &ga, &sc);
        CHECK(!caught && ga.r == 0, "H15O-16: EM_GETLINE(W, NOACCESS) caught=%d r=%ld", caught, (long)ga.r);

        WORD *ro_cap = (WORD *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (ro_cap) {
            ro_cap[0] = 32;
            DWORD oldp = 0;
            VirtualProtect(ro_cap, 4096, PAGE_READONLY, &oldp);
            ga.lp = (LPARAM)ro_cap; ga.r = -1; sc.code = 0;
            caught = seh_call(call_em_getline, &ga, &sc);
            CHECK(!caught && ga.r == 0, "H15O-16: EM_GETLINE(W, READONLY) caught=%d r=%ld", caught, (long)ga.r);
            VirtualFree(ro_cap, 0, MEM_RELEASE);
        }

        /* Normal EM_GETLINE still works */
        WCHAR wbuf[32];
        wbuf[0] = 32;
        LRESULT got = SendMessageW(hEditW, EM_GETLINE, 0, (LPARAM)wbuf);
        CHECK(got == 10 && memcmp(wbuf, L"HelloWorld", 20) == 0, "H15O-16: EM_GETLINE(W) normal got=%ld", (long)got);
    }

    if (hEditA) {
        struct seh_ctx sc = { 0 };
        struct em_getline_args ga = { hEditA, (LPARAM)g_noaccess, -1 };
        int caught = seh_call(call_em_getline_a, &ga, &sc);
        CHECK(!caught && ga.r == 0, "H15O-16: EM_GETLINE(A, NOACCESS) caught=%d r=%ld", caught, (long)ga.r);

        WORD *ro_cap = (WORD *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (ro_cap) {
            ro_cap[0] = 32;
            DWORD oldp = 0;
            VirtualProtect(ro_cap, 4096, PAGE_READONLY, &oldp);
            ga.lp = (LPARAM)ro_cap; ga.r = -1; sc.code = 0;
            caught = seh_call(call_em_getline_a, &ga, &sc);
            CHECK(!caught && ga.r == 0, "H15O-16: EM_GETLINE(A, READONLY) caught=%d r=%ld", caught, (long)ga.r);
            VirtualFree(ro_cap, 0, MEM_RELEASE);
        }
    }

    DestroyWindow(parent);
}

/* ============================================================================
 * 2. H15O-12 & H15O-23: src/p4_satellites.cpp
 * ============================================================================ */
typedef struct {
    void **vt;
    void *protect_addr;
    LONG refs;
    int protect_on_addref;
} MockSatObj;

static HRESULT STDMETHODCALLTYPE msat_qi(MockSatObj *o, REFIID r, void **p)
{
    (void)r;
    if (p) *p = o;
    InterlockedIncrement(&o->refs);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE msat_ar(MockSatObj *o)
{
    ULONG r = (ULONG)InterlockedIncrement(&o->refs);
    if (o->protect_on_addref && o->protect_addr) {
        DWORD oldp = 0;
        VirtualProtect(o->protect_addr, 4096, PAGE_READONLY, &oldp);
    }
    return r;
}
static ULONG STDMETHODCALLTYPE msat_rl(MockSatObj *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT STDMETHODCALLTYPE msat_read(MockSatObj *o, void *pv, ULONG cb, ULONG *pcb)
{
    (void)o; (void)pv; (void)cb;
    if (pcb) *pcb = 0;
    return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE msat_write(MockSatObj *o, const void *pv, ULONG cb, ULONG *pcb)
{
    (void)pv;
    if (o->protect_addr) {
        DWORD oldp = 0;
        VirtualProtect(o->protect_addr, 4096, PAGE_READONLY, &oldp);
    }
    if (pcb) *pcb = cb;
    return S_OK;
}

typedef struct IStmSat_ IStmSat_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IStmSat_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IStmSat_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IStmSat_ *);
    HRESULT (STDMETHODCALLTYPE *Read)(IStmSat_ *, void *, ULONG, ULONG *);
    HRESULT (STDMETHODCALLTYPE *Write)(IStmSat_ *, const void *, ULONG, ULONG *);
    HRESULT (STDMETHODCALLTYPE *Seek)(IStmSat_ *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (STDMETHODCALLTYPE *SetSize)(IStmSat_ *, ULARGE_INTEGER);
    HRESULT (STDMETHODCALLTYPE *CopyTo)(IStmSat_ *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
} IStmSatVtbl_;
struct IStmSat_ { const IStmSatVtbl_ *lpVtbl; };

typedef struct IPartsSat_ IPartsSat_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IPartsSat_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IPartsSat_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IPartsSat_ *);
    HRESULT (STDMETHODCALLTYPE *CombineParts)(IPartsSat_ *, void **);
    HRESULT (STDMETHODCALLTYPE *AddPart)(IPartsSat_ *, void *);
    HRESULT (STDMETHODCALLTYPE *SetMaxParts)(IPartsSat_ *, ULONG);
    HRESULT (STDMETHODCALLTYPE *CountParts)(IPartsSat_ *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *EnumParts)(IPartsSat_ *, void **);
} IPartsSatVtbl_;
struct IPartsSat_ { const IPartsSatVtbl_ *lpVtbl; };

struct copyto_args { IStmSat_ *stm; void *dst; ULARGE_INTEGER cb; ULARGE_INTEGER *pr; ULARGE_INTEGER *pw; HRESULT hr; };
static void call_copyto(void *p)
{
    struct copyto_args *a = (struct copyto_args *)p;
    a->hr = a->stm->lpVtbl->CopyTo(a->stm, a->dst, a->cb, a->pr, a->pw);
}
struct combine_args { IPartsSat_ *parts; void **out; HRESULT hr; };
static void call_combine(void *p)
{
    struct combine_args *a = (struct combine_args *)p;
    a->hr = a->parts->lpVtbl->CombineParts(a->parts, a->out);
}

static void test_p4_satellites(void)
{
    HMODULE hInet = LoadLibraryA("inetcomm.dll");
    CHECK(hInet != NULL, "H15O-12: load inetcomm.dll");
    if (!hInet) return;

    typedef HRESULT (WINAPI *pCreateVStm)(IStmSat_ **);
    typedef HRESULT (WINAPI *pCreateParts)(IPartsSat_ **);
    pCreateVStm fnVStm = (pCreateVStm)(void *)GetProcAddress(hInet, "MimeOleCreateVirtualStream");
    pCreateParts fnParts = (pCreateParts)(void *)GetProcAddress(hInet, "MimeOleCreateMessageParts");
    CHECK(fnVStm != NULL, "H15O-12: MimeOleCreateVirtualStream");
    if (!fnVStm) return;

    IStmSat_ *stm = NULL;
    CHECK(fnVStm(&stm) == S_OK && stm, "H15O-12: create virtual stream");
    if (stm) {
        ULONG wr = 0;
        CHECK(stm->lpVtbl->Write(stm, "ABCDEFGH", 8, &wr) == S_OK && wr == 8, "H15O-23: write 8 bytes");
        LARGE_INTEGER z = { { 0, 0 } };
        stm->lpVtbl->Seek(stm, z, 0, NULL);

        /* H15O-12: vtable Write slot points to non-executable PAGE_READWRITE memory */
        void *nx_vt[5] = { (void *)msat_qi, (void *)msat_ar, (void *)msat_rl, (void *)msat_read, g_nx_page };
        MockSatObj nx_dst = { nx_vt, NULL, 1, 0 };
        ULARGE_INTEGER cb = { { 8, 0 } }, r = { { 0, 0 } }, w = { { 0, 0 } };
        struct copyto_args ca = { stm, &nx_dst, cb, &r, &w, S_OK };
        struct seh_ctx sc = { 0 };
        int caught = seh_call(call_copyto, &ca, &sc);
        CHECK(!caught && ca.hr == E_POINTER, "H15O-12: CopyTo NX vtable caught=%d hr=0x%lx", caught, (unsigned long)ca.hr);

        /* H15O-23: CopyTo where guest Write makes pcbR PAGE_READONLY */
        ULARGE_INTEGER *out_page = (ULARGE_INTEGER *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(out_page != NULL, "H15O-23: alloc out_page");
        if (out_page) {
            void *ro_vt[5] = { (void *)msat_qi, (void *)msat_ar, (void *)msat_rl, (void *)msat_read, (void *)msat_write };
            MockSatObj ro_dst = { ro_vt, out_page, 1, 0 };
            stm->lpVtbl->Seek(stm, z, 0, NULL);
            ca.dst = &ro_dst; ca.pr = out_page; ca.pw = &w; ca.hr = S_OK; sc.code = 0;
            caught = seh_call(call_copyto, &ca, &sc);
            CHECK(!caught && ca.hr == E_POINTER, "H15O-23: CopyTo post-Write RO pcbR caught=%d hr=0x%lx", caught, (unsigned long)ca.hr);
            VirtualFree(out_page, 0, MEM_RELEASE);
        }
        stm->lpVtbl->Release(stm);
    }

    if (fnParts) {
        IPartsSat_ *parts = NULL;
        CHECK(fnParts(&parts) == S_OK && parts, "H15O-23: MimeOleCreateMessageParts");
        if (parts) {
            void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (out_page) {
                void *part_vt[3] = { (void *)msat_qi, (void *)msat_ar, (void *)msat_rl };
                MockSatObj part = { part_vt, out_page, 1, 0 };
                CHECK(parts->lpVtbl->AddPart(parts, &part) == S_OK, "H15O-23: AddPart");
                LONG refs_before = part.refs;
                part.protect_on_addref = 1;
                struct combine_args cba = { parts, out_page, S_OK };
                struct seh_ctx sc = { 0 };
                int caught = seh_call(call_combine, &cba, &sc);
                CHECK(!caught && FAILED(cba.hr), "H15O-23: CombineParts post-AddRef RO out caught=%d hr=0x%lx", caught, (unsigned long)cba.hr);
                CHECK(part.refs == refs_before, "H15O-23: CombineParts balanced Release on write fail (before=%ld after=%ld)",
                      (long)refs_before, (long)part.refs);
                VirtualFree(out_page, 0, MEM_RELEASE);
            }
            parts->lpVtbl->Release(parts);
        }
    }
}

/* ============================================================================
 * 3. H15O-14: src/session.cpp
 * ============================================================================ */
struct reg_rst_args { HRESULT (WINAPI *fn)(PCWSTR, DWORD); PCWSTR cmd; DWORD flags; HRESULT hr; };
static void call_reg_rst(void *p) { struct reg_rst_args *a = (struct reg_rst_args *)p; a->hr = a->fn(a->cmd, a->flags); }

struct hstr_args { HRESULT (WINAPI *fn)(PCWSTR, UINT32, void **); PCWSTR s; UINT32 n; void **out; HRESULT hr; };
static void call_hstr(void *p) { struct hstr_args *a = (struct hstr_args *)p; a->hr = a->fn(a->s, a->n, a->out); }

static void test_session(void)
{
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    HRESULT (WINAPI *pRegRst)(PCWSTR, DWORD) = (HRESULT (WINAPI *)(PCWSTR, DWORD))(void *)GetProcAddress(hK32, "RegisterApplicationRestart");
    CHECK(pRegRst != NULL, "H15O-14: RegisterApplicationRestart");
    if (pRegRst) {
        struct reg_rst_args ra = { pRegRst, (PCWSTR)g_noaccess, 0, S_OK };
        struct seh_ctx sc = { 0 };
        int caught = seh_call(call_reg_rst, &ra, &sc);
        CHECK(!caught && FAILED(ra.hr), "H15O-14: RegisterApplicationRestart(NOACCESS) caught=%d hr=0x%lx", caught, (unsigned long)ra.hr);
        /* Lock must not be wedged */
        CHECK(pRegRst(L"--h15o-ok", 0) == S_OK, "H15O-14: RegisterApplicationRestart after bad ptr succeeds");
        /* Valid 1024-char cmd must return E_INVALIDARG (0x80070057), NOT E_POINTER! */
        WCHAR long_cmd[1026];
        for (int i = 0; i < 1024; i++) long_cmd[i] = L'x';
        long_cmd[1024] = 0;
        HRESULT hr_long = pRegRst(long_cmd, 0);
        CHECK(hr_long == E_INVALIDARG, "H15O-14: RegisterApplicationRestart 1024-char -> E_INVALIDARG (got 0x%lx)", (unsigned long)hr_long);
    }

    HMODULE hWts = LoadLibraryA("wtsapi32.dll");
    if (hWts) {
        typedef BOOL (WINAPI *pWtsSendA)(HANDLE, DWORD, LPSTR, DWORD, LPSTR, DWORD, DWORD, DWORD, DWORD *, BOOL);
        pWtsSendA fnSendA = (pWtsSendA)(void *)GetProcAddress(hWts, "WTSSendMessageA");
        if (fnSendA) {
            DWORD resp = 0;
            BOOL ok = fnSendA(NULL, 0, (LPSTR)"T", 0x80000001u, (LPSTR)"M", 1, 0, 0, &resp, FALSE);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "H15O-14: WTSSendMessageA >INT_MAX title_len rejected ok=%d le=%lu",
                  ok, (unsigned long)GetLastError());
            /* Empty title/msg (len 0 -> wt/wx == NULL) must succeed with IDASYNC and zero UB */
            resp = 0;
            ok = fnSendA(NULL, 0, (LPSTR)"", 0, (LPSTR)"", 0, 0, 0, &resp, FALSE);
            CHECK(ok && resp == 32001u, "H15O-14: WTSSendMessageA empty len=0 ok=%d resp=%lu", ok, (unsigned long)resp);
        }
    }

    HMODULE hCombase = LoadLibraryA("combase.dll");
    if (hCombase) {
        HRESULT (WINAPI *pCreateStr)(PCWSTR, UINT32, void **) =
            (HRESULT (WINAPI *)(PCWSTR, UINT32, void **))(void *)GetProcAddress(hCombase, "WindowsCreateString");
        if (pCreateStr) {
            void *hs = (void *)(uintptr_t)0x1234;
            struct hstr_args ha = { pCreateStr, (PCWSTR)g_noaccess, 4, &hs, S_OK };
            struct seh_ctx sc = { 0 };
            int caught = seh_call(call_hstr, &ha, &sc);
            CHECK(!caught && FAILED(ha.hr), "H15O-14: WindowsCreateString(NOACCESS s) caught=%d hr=0x%lx", caught, (unsigned long)ha.hr);

            ha.s = L"abc"; ha.n = 3; ha.out = (void **)g_readonly; ha.hr = S_OK; sc.code = 0;
            caught = seh_call(call_hstr, &ha, &sc);
            CHECK(!caught && FAILED(ha.hr), "H15O-14: WindowsCreateString(RO out) caught=%d hr=0x%lx", caught, (unsigned long)ha.hr);
        }
    }
}

/* ============================================================================
 * 4. H15O-15: src/shobj.cpp
 * ============================================================================ */
struct bd_w_args { HANDLE (WINAPI *fn)(LPCWSTR, ULONG); LPCWSTR name; HANDLE h; };
static void call_bd_w(void *p) { struct bd_w_args *a = (struct bd_w_args *)p; a->h = a->fn(a->name, 0); }
struct bd_a_args { HANDLE (WINAPI *fn)(LPCSTR, ULONG); LPCSTR name; HANDLE h; };
static void call_bd_a(void *p) { struct bd_a_args *a = (struct bd_a_args *)p; a->h = a->fn(a->name, 0); }
struct pns_args { HANDLE (WINAPI *fn)(void *, void *, LPCWSTR); void *bd; LPCWSTR alias; HANDLE h; };
static void call_pns(void *p) { struct pns_args *a = (struct pns_args *)p; a->h = a->fn(NULL, a->bd, a->alias); }

static void test_shobj(void)
{
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    HANDLE (WINAPI *pCreateBDW)(LPCWSTR, ULONG) = (HANDLE (WINAPI *)(LPCWSTR, ULONG))(void *)GetProcAddress(hK32, "CreateBoundaryDescriptorW");
    HANDLE (WINAPI *pCreateBDA)(LPCSTR, ULONG) = (HANDLE (WINAPI *)(LPCSTR, ULONG))(void *)GetProcAddress(hK32, "CreateBoundaryDescriptorA");
    void (WINAPI *pDeleteBD)(HANDLE) = (void (WINAPI *)(HANDLE))(void *)GetProcAddress(hK32, "DeleteBoundaryDescriptor");
    HANDLE (WINAPI *pCreatePNS)(void *, void *, LPCWSTR) = (HANDLE (WINAPI *)(void *, void *, LPCWSTR))(void *)GetProcAddress(hK32, "CreatePrivateNamespaceW");
    CHECK(pCreateBDW && pCreateBDA && pDeleteBD && pCreatePNS, "H15O-15: exports present");
    if (!pCreateBDW || !pCreateBDA || !pDeleteBD || !pCreatePNS) return;

    struct seh_ctx sc = { 0 };
    struct bd_w_args bw = { pCreateBDW, (LPCWSTR)g_noaccess, (HANDLE)1 };
    int caught = seh_call(call_bd_w, &bw, &sc);
    CHECK(!caught && bw.h == NULL, "H15O-15: CreateBoundaryDescriptorW(NOACCESS) caught=%d h=%p", caught, bw.h);

    struct bd_a_args ba = { pCreateBDA, (LPCSTR)g_noaccess, (HANDLE)1 };
    sc.code = 0;
    caught = seh_call(call_bd_a, &ba, &sc);
    CHECK(!caught && ba.h == NULL, "H15O-15: CreateBoundaryDescriptorA(NOACCESS) caught=%d h=%p", caught, ba.h);

    /* Valid 32768-char names must return ERROR_NOT_ENOUGH_MEMORY (NOT ERROR_NOACCESS!) */
    WCHAR *long_w = (WCHAR *)malloc(32770 * sizeof(WCHAR));
    char *long_a = (char *)malloc(32770);
    if (long_w && long_a) {
        for (int i = 0; i < 32768; i++) { long_w[i] = L'A'; long_a[i] = 'A'; }
        long_w[32768] = 0; long_a[32768] = 0;
        SetLastError(0);
        CHECK(pCreateBDW(long_w, 0) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "H15O-15: CreateBoundaryDescriptorW 32768-char -> ERROR_NOT_ENOUGH_MEMORY (le=%lu)", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(pCreateBDA(long_a, 0) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "H15O-15: CreateBoundaryDescriptorA 32768-char -> ERROR_NOT_ENOUGH_MEMORY (le=%lu)", (unsigned long)GetLastError());
    }

    HANDLE bd = pCreateBDW(L"H15O_BD_Test", 0);
    CHECK(bd != NULL, "H15O-15: valid CreateBoundaryDescriptorW");
    if (bd) {
        struct pns_args pa = { pCreatePNS, bd, (LPCWSTR)g_noaccess, (HANDLE)1 };
        sc.code = 0;
        caught = seh_call(call_pns, &pa, &sc);
        CHECK(!caught && pa.h == NULL, "H15O-15: CreatePrivateNamespaceW(NOACCESS alias) caught=%d h=%p", caught, pa.h);
        if (long_w) {
            SetLastError(0);
            CHECK(pCreatePNS(NULL, bd, long_w) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H15O-15: CreatePrivateNamespaceW 32768-char alias -> ERROR_INVALID_PARAMETER (le=%lu)", (unsigned long)GetLastError());
        }
        pDeleteBD(bd);
    }
    free(long_w);
    free(long_a);
}

/* ============================================================================
 * 4b. H15O-19: src/httpapi.cpp (HTTP_RECV_BODY_FILL_BUFFER rollback/integrity)
 * ============================================================================ */
static void test_httpapi(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;
    HTTPAPI_VERSION ver = { 1, 0 };
    if (HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL) != NO_ERROR) { WSACleanup(); return; }

    HANDLE q = NULL;
    if (HttpCreateHttpHandle(&q, 0) == NO_ERROR && q) {
        WCHAR url[128];
        unsigned short port = 0;
        for (unsigned short p = 43210; p < 43260; p++) {
            swprintf(url, 128, L"http://127.0.0.1:%u/h15o19/", (unsigned)p);
            if (HttpAddUrl(q, url, NULL) == NO_ERROR) { port = p; break; }
        }
        CHECK(port != 0, "H15O-19: HttpAddUrl ephemeral port");
        if (port) {
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_port = htons(port);
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (s != INVALID_SOCKET && connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                static char body_in[6000];
                for (int i = 0; i < (int)sizeof(body_in); i++) body_in[i] = (char)('a' + (i % 26));
                char hdr[256];
                int hlen = snprintf(hdr, sizeof(hdr),
                    "POST /h15o19/ HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nContent-Length: 6000\r\nConnection: close\r\n\r\n",
                    (unsigned)port);
                send(s, hdr, hlen, 0);
                /* Send first 2500 bytes, then the rest after pending FILL_BUFFER starts */
                send(s, body_in, 2500, 0);

                static BYTE req_buf[4096];
                ULONG got = 0;
                ULONG r = HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof(req_buf), &got, NULL);
                CHECK(r == NO_ERROR, "H15O-19: HttpReceiveHttpRequest r=%lu", (unsigned long)r);
                if (r == NO_ERROR) {
                    HTTP_REQUEST *req = (HTTP_REQUEST *)req_buf;
                    /* 1) FILL_BUFFER with unwritable buf -> ERROR_NOACCESS must NOT drop any body bytes */
                    ULONG r_bad = HttpReceiveRequestEntityBody(q, req->RequestId, 1 /* HTTP_RECV_BODY_FILL_BUFFER */,
                                                               g_readonly, 2048, &got, NULL);
                    CHECK(r_bad == ERROR_NOACCESS, "H15O-19: FILL_BUFFER RO buf -> ERROR_NOACCESS (got %lu)", (unsigned long)r_bad);

                    /* 2) Async FILL_BUFFER for full 6000 bytes: consumes initial 2500 + queues pending op */
                    static char body_out[6000];
                    memset(body_out, 0, sizeof(body_out));
                    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    OVERLAPPED ov;
                    memset(&ov, 0, sizeof(ov));
                    ov.hEvent = ev;
                    ULONG r_pend = HttpReceiveRequestEntityBody(q, req->RequestId, 1 /* HTTP_RECV_BODY_FILL_BUFFER */,
                                                                body_out, sizeof(body_out), NULL, &ov);
                    CHECK(r_pend == ERROR_IO_PENDING || r_pend == NO_ERROR,
                          "H15O-19: FILL_BUFFER async start r=%lu", (unsigned long)r_pend);
                    send(s, body_in + 2500, 3500, 0);
                    if (r_pend == ERROR_IO_PENDING) {
                        DWORD wr = WaitForSingleObject(ev, 3000);
                        DWORD xfer = 0;
                        BOOL ok = GetOverlappedResult(q, &ov, &xfer, FALSE);
                        CHECK(wr == WAIT_OBJECT_0 && ok && xfer == 6000,
                              "H15O-19: FILL_BUFFER async completed wr=%lu ok=%d xfer=%lu",
                              (unsigned long)wr, ok, (unsigned long)xfer);
                    }
                    CHECK(memcmp(body_out, body_in, 6000) == 0, "H15O-19: FILL_BUFFER body bytes intact (zero loss)");
                    CloseHandle(ev);
                }
            }
            if (s != INVALID_SOCKET) closesocket(s);
            HttpRemoveUrl(q, url);
        }
        CloseHandle(q);
    }
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    WSACleanup();
}

/* ============================================================================
 * 5. H15O-20: src/hhctrl.cpp
 * ============================================================================ */
typedef struct {
    int cbStruct;
    BOOL fUniCodeStrings;
    LPCWSTR pszType;
    DWORD fsValidMembers;
    DWORD fsWinProperties;
    LPCWSTR pszCaption;
    DWORD dwStyles;
    DWORD dwExStyles;
    RECT rcWindowPos;
    int nShowState;
    HWND hwndHelp;
    HWND hwndCaller;
    DWORD *paInfoTypes;
    HWND hwndToolBar;
    HWND hwndNavigation;
    HWND hwndHTML;
    int iNavWidth;
    RECT rcHTML;
    LPCWSTR pszToc;
    LPCWSTR pszIndex;
    LPCWSTR pszFile;
    LPCWSTR pszHome;
    DWORD fsToolBarFlags;
    BOOL fNotExpanded;
    int curNavType;
    int tabpos;
    int idNotify;
    BYTE tabOrder[20];
    int cHistory;
    LPCWSTR pszJump1;
    LPCWSTR pszJump2;
    LPCWSTR pszUrlJump1;
    LPCWSTR pszUrlJump2;
    RECT rcMinSize;
    int cbInfoTypes;
    LPCWSTR pszCustomTabs;
} HH_WINTYPEW_;

static void test_hhctrl(void)
{
    HMODULE hHh = LoadLibraryA("hhctrl.ocx");
    CHECK(hHh != NULL, "H15O-20: load hhctrl.ocx");
    if (!hHh) return;

    typedef HWND (WINAPI *pHtmlHelpW)(HWND, LPCWSTR, UINT, DWORD_PTR);
    pHtmlHelpW fnHHW = (pHtmlHelpW)(void *)GetProcAddress(hHh, "HtmlHelpW");
    CHECK(fnHHW != NULL, "H15O-20: HtmlHelpW");
    if (!fnHHW) return;

    HH_WINTYPEW_ wt1;
    memset(&wt1, 0, sizeof(wt1));
    wt1.cbStruct = sizeof(wt1);
    wt1.fUniCodeStrings = TRUE;
    wt1.pszType = L"H15O_Win";
    wt1.pszCaption = L"OriginalCaption";
    fnHHW(NULL, L"test.chm>H15O_Win", 0x0004 /* HH_SET_WIN_TYPE */, (DWORD_PTR)&wt1);

    HH_WINTYPEW_ *p1 = NULL;
    fnHHW(NULL, L"test.chm>H15O_Win", 0x0005 /* HH_GET_WIN_TYPE */, (DWORD_PTR)&p1);
    CHECK(p1 != NULL && p1->pszCaption != NULL && wcscmp(p1->pszCaption, L"OriginalCaption") == 0,
          "H15O-20: initial HH_GET_WIN_TYPE");
    if (!p1) return;
    LPCWSTR saved_cap_ptr = p1->pszCaption;

    /* HH_DISPLAY_TOPIC must update hwndHelp in place without reallocating pszCaption */
    HWND hw = fnHHW(NULL, L"test.chm::/intro.htm>H15O_Win", 0x0000 /* HH_DISPLAY_TOPIC */, 0);
    CHECK(hw != NULL && IsWindow(hw), "H15O-20: HH_DISPLAY_TOPIC creates live hwnd");
    CHECK(p1->pszCaption == saved_cap_ptr && p1->hwndHelp == hw,
          "H15O-20: HH_DISPLAY_TOPIC updates hwndHelp in place without changing pszCaption");

    /* Mutate with a long caption that forces std::u16string reallocation */
    WCHAR long_cap[512];
    for (int i = 0; i < 500; i++) long_cap[i] = L'Z';
    long_cap[500] = 0;
    HH_WINTYPEW_ wt2 = wt1;
    wt2.pszCaption = long_cap;
    fnHHW(NULL, L"test.chm>H15O_Win", 0x0004 /* HH_SET_WIN_TYPE */, (DWORD_PTR)&wt2);

    /* p1 and saved_cap_ptr must still point to the immutable original snapshot! */
    CHECK(p1->pszCaption == saved_cap_ptr && wcscmp(p1->pszCaption, L"OriginalCaption") == 0 &&
          p1->hwndHelp == hw,
          "H15O-20: prior HH_GET_WIN_TYPE snapshot must remain immutable across HH_SET_WIN_TYPE");

    HH_WINTYPEW_ *p2 = NULL;
    fnHHW(NULL, L"test.chm>H15O_Win", 0x0005 /* HH_GET_WIN_TYPE */, (DWORD_PTR)&p2);
    CHECK(p2 != NULL && p2 != p1 && p2->pszCaption != NULL && wcscmp(p2->pszCaption, long_cap) == 0 &&
          p2->hwndHelp == hw,
          "H15O-20: new HH_GET_WIN_TYPE sees updated caption and live hwndHelp");

    /* HH_CLOSE_ALL clears active view's hwndHelp in place while retired p1 stays untouched */
    fnHHW(NULL, NULL, 0x0012 /* HH_CLOSE_ALL */, 0);
    CHECK(!IsWindow(hw) && p2 != NULL && p2->hwndHelp == NULL && p1->hwndHelp == hw,
          "H15O-20: HH_CLOSE_ALL clears active hwndHelp in place without mutating retired view");
}

/* ============================================================================
 * 6. H15O-21: src/avrt.cpp
 * ============================================================================ */
struct av_w_args { HANDLE (WINAPI *fn)(LPCWSTR, DWORD *); LPCWSTR name; DWORD *idx; HANDLE h; };
static void call_av_w(void *p) { struct av_w_args *a = (struct av_w_args *)p; a->h = a->fn(a->name, a->idx); }
struct av_max_a_args { HANDLE (WINAPI *fn)(LPCSTR, LPCSTR, DWORD *); LPCSTR f; LPCSTR s; DWORD *idx; HANDLE h; };
static void call_av_max_a(void *p) { struct av_max_a_args *a = (struct av_max_a_args *)p; a->h = a->fn(a->f, a->s, a->idx); }
struct av_q_args { BOOL (WINAPI *fn)(HANDLE, ULONG *); HANDLE h; ULONG *val; BOOL ok; };
static void call_av_q(void *p) { struct av_q_args *a = (struct av_q_args *)p; a->ok = a->fn(a->h, a->val); }

static void test_avrt(void)
{
    HMODULE hAv = LoadLibraryA("avrt.dll");
    CHECK(hAv != NULL, "H15O-21: load avrt.dll");
    if (!hAv) return;

    HANDLE (WINAPI *pSetW)(LPCWSTR, DWORD *) = (HANDLE (WINAPI *)(LPCWSTR, DWORD *))(void *)GetProcAddress(hAv, "AvSetMmThreadCharacteristicsW");
    HANDLE (WINAPI *pSetMaxA)(LPCSTR, LPCSTR, DWORD *) = (HANDLE (WINAPI *)(LPCSTR, LPCSTR, DWORD *))(void *)GetProcAddress(hAv, "AvSetMmMaxThreadCharacteristicsA");
    BOOL (WINAPI *pQuery)(HANDLE, ULONG *) = (BOOL (WINAPI *)(HANDLE, ULONG *))(void *)GetProcAddress(hAv, "AvQuerySystemResponsiveness");
    BOOL (WINAPI *pRevert)(HANDLE) = (BOOL (WINAPI *)(HANDLE))(void *)GetProcAddress(hAv, "AvRevertMmThreadCharacteristics");
    CHECK(pSetW && pSetMaxA && pQuery && pRevert, "H15O-21: exports present");
    if (!pSetW || !pSetMaxA || !pQuery || !pRevert) return;

    DWORD idx = 0;
    struct seh_ctx sc = { 0 };
    struct av_w_args aw = { pSetW, (LPCWSTR)g_noaccess, &idx, (HANDLE)1 };
    int caught = seh_call(call_av_w, &aw, &sc);
    CHECK(!caught && aw.h == NULL, "H15O-21: AvSetMmThreadCharacteristicsW(NOACCESS) caught=%d h=%p", caught, aw.h);

    struct av_max_a_args ama = { pSetMaxA, "Audio", (LPCSTR)g_noaccess, &idx, (HANDLE)1 };
    sc.code = 0;
    caught = seh_call(call_av_max_a, &ama, &sc);
    CHECK(!caught && ama.h == NULL, "H15O-21: AvSetMmMaxThreadCharacteristicsA(NOACCESS second) caught=%d h=%p", caught, ama.h);

    /* Valid overlong task names (>= 260 WCHARs / 520 ANSI) must return ERROR_INVALID_TASK_NAME (1550),
     * and preserve ERROR_INVALID_HANDLE (6) when index == NULL! */
    WCHAR long_task_w[300];
    char long_task_a[540];
    for (int i = 0; i < 299; i++) long_task_w[i] = L'A';
    long_task_w[299] = 0;
    for (int i = 0; i < 539; i++) long_task_a[i] = 'A';
    long_task_a[539] = 0;
    SetLastError(0);
    CHECK(pSetW(long_task_w, &idx) == NULL && GetLastError() == 1550u /* ERROR_INVALID_TASK_NAME */,
          "H15O-21: AvSetMmThreadCharacteristicsW long name -> 1550 (le=%lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(pSetW(long_task_w, NULL) == NULL && GetLastError() == ERROR_INVALID_HANDLE,
          "H15O-21: AvSetMmThreadCharacteristicsW long name + NULL index -> ERROR_INVALID_HANDLE (le=%lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(pSetMaxA("Audio", long_task_a, &idx) == NULL && GetLastError() == 1550u,
          "H15O-21: AvSetMmMaxThreadCharacteristicsA long second -> 1550 (le=%lu)", (unsigned long)GetLastError());

    idx = 0;
    HANDLE h = pSetW(L"Audio", &idx);
    CHECK(h != NULL, "H15O-21: valid AvSetMmThreadCharacteristicsW");
    if (h) {
        struct av_q_args aq = { pQuery, h, (ULONG *)g_readonly, TRUE };
        sc.code = 0;
        caught = seh_call(call_av_q, &aq, &sc);
        CHECK(!caught && aq.ok == FALSE, "H15O-21: AvQuerySystemResponsiveness(RO val) caught=%d ok=%d", caught, aq.ok);
        pRevert(h);
    }
}

/* ============================================================================
 * 7. H15O-22: src/qmgr.cpp
 * ============================================================================ */
static const GUID CLSID_BCM_ = { 0x4991D34B, 0x80A1, 0x4291, { 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97 } };
static const GUID IID_IBCM_  = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C } };

typedef struct IBCM_ IBCM_;
typedef struct IBCJ_ IBCJ_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IBCM_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IBCM_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IBCM_ *);
    HRESULT (STDMETHODCALLTYPE *CreateJob)(IBCM_ *, LPCWSTR, DWORD, GUID *, IBCJ_ **);
} IBCMVtbl_;
struct IBCM_ { const IBCMVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IBCJ_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IBCJ_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IBCJ_ *);
    void *pad1[5]; /* 3..7: AddFileSet, AddFile, EnumFiles, Suspend, Resume */
    HRESULT (STDMETHODCALLTYPE *Cancel)(IBCJ_ *); /* slot 8 */
    void *pad2[16]; /* 9..24: Complete..GetNotifyFlags */
    HRESULT (STDMETHODCALLTYPE *SetNotifyInterface)(IBCJ_ *, IUnknown *); /* slot 25 */
    HRESULT (STDMETHODCALLTYPE *GetNotifyInterface)(IBCJ_ *, IUnknown **); /* slot 26 */
} IBCJVtbl_;
struct IBCJ_ { const IBCJVtbl_ *lpVtbl; };

struct qmgr_getni_args { IBCJ_ *job; IUnknown **out; HRESULT hr; };
static void call_qmgr_getni(void *p) { struct qmgr_getni_args *a = (struct qmgr_getni_args *)p; a->hr = a->job->lpVtbl->GetNotifyInterface(a->job, a->out); }

static void test_qmgr(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    BOOL need_uninit = SUCCEEDED(hr);

    IBCM_ *mgr = NULL;
    hr = CoCreateInstance(&CLSID_BCM_, NULL, CLSCTX_ALL, &IID_IBCM_, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr, "H15O-22: CoCreateInstance BackgroundCopyManager hr=0x%lx", (unsigned long)hr);
    if (mgr) {
        GUID jid = { 0 };
        IBCJ_ *job = NULL;
        hr = mgr->lpVtbl->CreateJob(mgr, L"H15O_BITS_Job", 0 /* DOWNLOAD */, &jid, &job);
        CHECK(SUCCEEDED(hr) && job, "H15O-22: CreateJob hr=0x%lx", (unsigned long)hr);
        if (job) {
            IUnknown **pval_page = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (pval_page) {
                void *ni_vt[3] = { (void *)msat_qi, (void *)msat_ar, (void *)msat_rl };
                MockSatObj ni = { ni_vt, pval_page, 1, 0 };
                hr = job->lpVtbl->SetNotifyInterface(job, (IUnknown *)&ni);
                CHECK(SUCCEEDED(hr), "H15O-22: SetNotifyInterface hr=0x%lx", (unsigned long)hr);
                LONG refs_before = ni.refs;
                ni.protect_on_addref = 1;

                struct qmgr_getni_args qa = { job, pval_page, S_OK };
                struct seh_ctx sc = { 0 };
                int caught = seh_call(call_qmgr_getni, &qa, &sc);
                CHECK(!caught && qa.hr == E_POINTER, "H15O-22: GetNotifyInterface post-AddRef RO pVal caught=%d hr=0x%lx", caught, (unsigned long)qa.hr);
                CHECK(ni.refs == refs_before, "H15O-22: GetNotifyInterface balanced Release (before=%ld after=%ld)",
                      (long)refs_before, (long)ni.refs);

                ni.protect_on_addref = 0;
                job->lpVtbl->SetNotifyInterface(job, NULL);
                VirtualFree(pval_page, 0, MEM_RELEASE);
            }
            job->lpVtbl->Cancel(job);
            job->lpVtbl->Release(job);
        }
        mgr->lpVtbl->Release(mgr);
    }
    if (need_uninit) CoUninitialize();
}

/* ============================================================================
 * 8. H15O-24: src/p4_doc_satellites.cpp
 * ============================================================================ */
static void test_drm(void)
{
    HMODULE hDrm = LoadLibraryA("msdrm.dll");
    CHECK(hDrm != NULL, "H15O-24: load msdrm.dll");
    if (!hDrm) return;

    typedef HRESULT (WINAPI *pDRMEncode)(WCHAR *, UINT, BYTE *, UINT *, WCHAR *);
    typedef HRESULT (WINAPI *pDRMDecode)(WCHAR *, WCHAR *, UINT *, BYTE *);
    pDRMEncode fnEnc = (pDRMEncode)(void *)GetProcAddress(hDrm, "DRMEncode");
    pDRMDecode fnDec = (pDRMDecode)(void *)GetProcAddress(hDrm, "DRMDecode");
    CHECK(fnEnc && fnDec, "H15O-24: DRMEncode/DRMDecode");
    if (fnEnc && fnDec) {
        /* 12 KiB multi-chunk streaming base64 encode + decode round-trip */
        const UINT len = 12289;
        BYTE *raw = (BYTE *)malloc(len);
        for (UINT i = 0; i < len; i++) raw[i] = (BYTE)((i * 37u + 13u) & 0xFFu);
        UINT need = 0;
        CHECK(fnEnc((WCHAR *)L"base64", len, raw, &need, NULL) == S_OK && need == ((len + 2u) / 3u) * 4u + 1u,
              "H15O-24: DRMEncode size query need=%u", need);
        WCHAR *enc = (WCHAR *)malloc(need * sizeof(WCHAR));
        UINT cap = need;
        CHECK(fnEnc((WCHAR *)L"base64", len, raw, &cap, enc) == S_OK && cap == need,
              "H15O-24: DRMEncode 12KiB");
        UINT dlen = len;
        BYTE *dec = (BYTE *)malloc(len);
        CHECK(fnDec((WCHAR *)L"base64", enc, &dlen, dec) == S_OK && dlen == len && memcmp(raw, dec, len) == 0,
              "H15O-24: DRMDecode round-trip matches");
        /* In-place overlapping buffer encode */
        BYTE *ov = (BYTE *)malloc(need * sizeof(WCHAR));
        memcpy(ov, raw, len);
        cap = need;
        CHECK(fnEnc((WCHAR *)L"base64", len, ov, &cap, (WCHAR *)ov) == S_OK && memcmp(ov, enc, need * sizeof(WCHAR)) == 0,
              "H15O-24: DRMEncode overlapping buffer matches");
        free(ov); free(dec); free(enc); free(raw);
    }
}

/* ============================================================================
 * 9. H15O-25: src/p2_security_ext.cpp
 * ============================================================================ */
static void *g_authz_protect_target = NULL;
static BOOL WINAPI authz_protect_compute_cb(HANDLE ctx, void *args, void **sids, DWORD *nsids, void **rsids, DWORD *nrsids)
{
    (void)ctx; (void)args;
    if (sids) *sids = NULL;
    if (nsids) *nsids = 0;
    if (rsids) *rsids = NULL;
    if (nrsids) *nrsids = 0;
    if (g_authz_protect_target) {
        DWORD oldp = 0;
        VirtualProtect(g_authz_protect_target, 4096, PAGE_READONLY, &oldp);
    }
    return TRUE;
}
static void WINAPI authz_noop_free_cb(void *p) { (void)p; }

struct authz_sid_args {
    BOOL (WINAPI *fn)(DWORD, PSID, HANDLE, void *, LUID, void *, HANDLE *);
    PSID sid; HANDLE rm; HANDLE *out; BOOL ok;
};
static void call_authz_sid(void *p)
{
    struct authz_sid_args *a = (struct authz_sid_args *)p;
    LUID id = { 1, 0 };
    a->ok = a->fn(0, a->sid, a->rm, NULL, id, NULL, a->out);
}
struct authz_tok_args {
    BOOL (WINAPI *fn)(DWORD, HANDLE, HANDLE, void *, LUID, void *, HANDLE *);
    HANDLE tok; HANDLE rm; HANDLE *out; BOOL ok;
};
static void call_authz_tok(void *p)
{
    struct authz_tok_args *a = (struct authz_tok_args *)p;
    LUID id = { 2, 0 };
    a->ok = a->fn(0, a->tok, a->rm, NULL, id, NULL, a->out);
}

static void test_authz(void)
{
    HMODULE hAuthz = LoadLibraryA("authz.dll");
    CHECK(hAuthz != NULL, "H15O-25: load authz.dll");
    if (!hAuthz) return;

    typedef BOOL (WINAPI *pInitRM)(DWORD, void *, void *, void *, const WCHAR *, HANDLE *);
    typedef BOOL (WINAPI *pFreeRM)(HANDLE);
    typedef BOOL (WINAPI *pInitSid)(DWORD, PSID, HANDLE, void *, LUID, void *, HANDLE *);
    typedef BOOL (WINAPI *pInitTok)(DWORD, HANDLE, HANDLE, void *, LUID, void *, HANDLE *);
    pInitRM fnInitRM = (pInitRM)(void *)GetProcAddress(hAuthz, "AuthzInitializeResourceManager");
    pFreeRM fnFreeRM = (pFreeRM)(void *)GetProcAddress(hAuthz, "AuthzFreeResourceManager");
    pInitSid fnInitSid = (pInitSid)(void *)GetProcAddress(hAuthz, "AuthzInitializeContextFromSid");
    pInitTok fnInitTok = (pInitTok)(void *)GetProcAddress(hAuthz, "AuthzInitializeContextFromToken");
    CHECK(fnInitRM && fnFreeRM && fnInitSid && fnInitTok, "H15O-25: Authz exports");
    if (!fnInitRM || !fnFreeRM || !fnInitSid || !fnInitTok) return;

    HANDLE rm = NULL;
    CHECK(fnInitRM(1, NULL, (void *)authz_protect_compute_cb, (void *)authz_noop_free_cb, L"H15O_RM", &rm) && rm,
          "H15O-25: AuthzInitializeResourceManager");
    if (!rm) return;

    HANDLE *out_page = (HANDLE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (out_page) {
        BYTE sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
        g_authz_protect_target = out_page;
        struct authz_sid_args sa = { fnInitSid, sid, rm, out_page, TRUE };
        struct seh_ctx sc = { 0 };
        int caught = seh_call(call_authz_sid, &sa, &sc);
        CHECK(!caught && sa.ok == FALSE && GetLastError() == ERROR_NOACCESS,
              "H15O-25: AuthzInitializeContextFromSid post-cb RO out caught=%d ok=%d le=%lu",
              caught, sa.ok, (unsigned long)GetLastError());

        DWORD oldp = 0;
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
        HANDLE tok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            g_authz_protect_target = out_page;
            struct authz_tok_args ta = { fnInitTok, tok, rm, out_page, TRUE };
            sc.code = 0;
            caught = seh_call(call_authz_tok, &ta, &sc);
            CHECK(!caught && ta.ok == FALSE && GetLastError() == ERROR_NOACCESS,
                  "H15O-25: AuthzInitializeContextFromToken post-cb RO out caught=%d ok=%d le=%lu",
                  caught, ta.ok, (unsigned long)GetLastError());
            CloseHandle(tok);
        }
        g_authz_protect_target = NULL;
        VirtualFree(out_page, 0, MEM_RELEASE);
    }
    fnFreeRM(rm);
}

/* ============================================================================
 * 10. H15O-26: src/amd_adl.cpp
 * ============================================================================ */
static int g_adl_mode = 0; /* 0=NULL, 1=RO buf, 2=protect out_ptr, 3=DisplayMapConfig protect mbuf on 2nd alloc */
static void *g_adl_protect_out = NULL;
static void *g_adl_first_buf = NULL;
static int g_adl_alloc_seq = 0;
static void * __cdecl adl_test_alloc(int size)
{
    if (g_adl_mode == 0) return NULL;
    if (g_adl_mode == 1) return g_readonly;
    if (g_adl_mode == 2 && g_adl_protect_out) {
        DWORD oldp = 0;
        VirtualProtect(g_adl_protect_out, 4096, PAGE_READONLY, &oldp);
        return calloc(1, (size_t)(size > 0 ? size : 16));
    }
    if (g_adl_mode == 3) {
        g_adl_alloc_seq++;
        if (g_adl_alloc_seq == 1) {
            g_adl_first_buf = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            return g_adl_first_buf;
        }
        if (g_adl_first_buf) {
            DWORD oldp = 0;
            VirtualProtect(g_adl_first_buf, 4096, PAGE_READONLY, &oldp);
        }
        return calloc(1, (size_t)(size > 0 ? size : 16));
    }
    return calloc(1, (size_t)(size > 0 ? size : 16));
}

struct adl_x2_args { int (__cdecl *fn)(void *, void **); void *ctx; void **out; int rc; };
static void call_adl_x2(void *p) { struct adl_x2_args *a = (struct adl_x2_args *)p; a->rc = a->fn(a->ctx, a->out); }
struct adl_map_args {
    int (__cdecl *fn)(void *, int, int *, void **, int *, void **, int);
    void *ctx; int *nm; void **m; int *nt; void **t; int rc;
};
static void call_adl_map(void *p) { struct adl_map_args *a = (struct adl_map_args *)p; a->rc = a->fn(a->ctx, -1, a->nm, a->m, a->nt, a->t, 0); }

static void test_amd_adl(void)
{
    HMODULE hAdl = LoadLibraryA("atiadlxx.dll");
#ifndef __x86_64__
    if (!hAdl) hAdl = LoadLibraryA("atiadlxy.dll");
#endif
    if (!hAdl) {
        printf("skip H15O-26 ADL: no AMD GPU present (atiadl not loaded)\n");
        return;
    }

    typedef void *(__cdecl *adl_malloc_t)(int);
    int (__cdecl *pCreate)(adl_malloc_t, int, void **) = (int (__cdecl *)(adl_malloc_t, int, void **))(void *)GetProcAddress(hAdl, "ADL2_Main_Control_Create");
    int (__cdecl *pDestroy)(void *) = (int (__cdecl *)(void *))(void *)GetProcAddress(hAdl, "ADL2_Main_Control_Destroy");
    int (__cdecl *pDispInfo)(void *, int, int *, void **, int) = (int (__cdecl *)(void *, int, int *, void **, int))(void *)GetProcAddress(hAdl, "ADL2_Display_DisplayInfo_Get");
    int (__cdecl *pX2)(void *, void **) = (int (__cdecl *)(void *, void **))(void *)GetProcAddress(hAdl, "ADL2_Adapter_AdapterInfoX2_Get");
    int (__cdecl *pNum)(void *, int *) = (int (__cdecl *)(void *, int *))(void *)GetProcAddress(hAdl, "ADL2_Adapter_NumberOfAdapters_Get");
    CHECK(pCreate && pDestroy && pDispInfo && pX2 && pNum, "H15O-26: ADL2 exports");
    if (!pCreate || !pDestroy || !pDispInfo || !pX2 || !pNum) return;

    void *ctx = NULL;
    CHECK(pCreate(adl_test_alloc, 1, &ctx) == 0 && ctx, "H15O-26: ADL2_Main_Control_Create");
    if (!ctx) return;

    int num_adapters = 0;
    pNum(ctx, &num_adapters);

    /* Mode 0: allocator returns NULL -> DisplayInfo_Get must leave *n == 0 */
    g_adl_mode = 0;
    int n = 999;
    void *dinfo = (void *)(uintptr_t)0x1234;
    int rc = pDispInfo(ctx, -1, &n, &dinfo, 0);
    CHECK(n == 0 && dinfo == NULL, "H15O-26: DisplayInfo_Get alloc NULL leaves n=0 (rc=%d n=%d out=%p)", rc, n, dinfo);

    if (num_adapters > 0) {
        /* Mode 1: allocator returns PAGE_READONLY buffer -> must not SIGSEGV */
        g_adl_mode = 1;
        void *x2out = NULL;
        struct adl_x2_args xa = { pX2, ctx, &x2out, 0 };
        struct seh_ctx sc = { 0 };
        int caught = seh_call(call_adl_x2, &xa, &sc);
        CHECK(!caught && xa.rc != 0, "H15O-26: AdapterInfoX2_Get RO alloc buf caught=%d rc=%d", caught, xa.rc);

        /* Mode 2: allocator protects *out page -> must not SIGSEGV */
        void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (out_page) {
            g_adl_mode = 2;
            g_adl_protect_out = out_page;
            xa.out = out_page; xa.rc = 0; sc.code = 0;
            caught = seh_call(call_adl_x2, &xa, &sc);
            CHECK(!caught && xa.rc != 0, "H15O-26: AdapterInfoX2_Get post-alloc RO out caught=%d rc=%d", caught, xa.rc);
            g_adl_protect_out = NULL;
            VirtualFree(out_page, 0, MEM_RELEASE);
        }
        /* Mode 3: DisplayMapConfig_Get 2nd alloc makes mbuf PAGE_READONLY -> must not SIGSEGV */
        int (__cdecl *pMapCfg)(void *, int, int *, void **, int *, void **, int) =
            (int (__cdecl *)(void *, int, int *, void **, int *, void **, int))(void *)GetProcAddress(hAdl, "ADL2_Display_DisplayMapConfig_Get");
        if (pMapCfg) {
            int nm = 0, nt = 0;
            void *mp = NULL, *tp = NULL;
            g_adl_mode = 3; g_adl_alloc_seq = 0; g_adl_first_buf = NULL;
            struct adl_map_args ma = { pMapCfg, ctx, &nm, &mp, &nt, &tp, -1 };
            sc.code = 0;
            caught = seh_call(call_adl_map, &ma, &sc);
            CHECK(!caught, "H15O-26: DisplayMapConfig_Get 2nd-alloc RO mbuf caught=%d rc=%d", caught, ma.rc);
            if (g_adl_first_buf) { VirtualFree(g_adl_first_buf, 0, MEM_RELEASE); g_adl_first_buf = NULL; }
            if (tp) free(tp);
        }
    }
    pDestroy(ctx);
}

/* ============================================================================
 * 11. H15O-27: src/ntdll_propset.cpp
 * ============================================================================ */
typedef struct my_pma { const void *vtbl; void *protect_addr; DWORD new_prot; BYTE *ret_buf; } my_pma;
static void * __attribute__((thiscall)) pma_alloc_cb(my_pma *self, ULONG cb)
{
    (void)cb;
    if (self->protect_addr) {
        DWORD oldp = 0;
        VirtualProtect(self->protect_addr, 4096, self->new_prot, &oldp);
    }
    return self->ret_buf;
}
static void *g_pma_vt[1];

typedef BOOLEAN (WINAPI *pRtlP2V_t)(const void *, USHORT, void *, void *);
struct p2v_args { pRtlP2V_t fn; const void *prop; void *pv; void *pma; BOOLEAN ok; };
static void call_p2v(void *p) { struct p2v_args *a = (struct p2v_args *)p; a->ok = a->fn(a->prop, 1252, a->pv, a->pma); }

static void test_propset(HMODULE ntdll)
{
    pRtlP2V_t fnP2V = (pRtlP2V_t)(void *)GetProcAddress(ntdll, "RtlConvertPropertyToVariant");
    CHECK(fnP2V != NULL, "H15O-27: RtlConvertPropertyToVariant");
    if (!fnP2V) return;

    g_pma_vt[0] = (void *)pma_alloc_cb;
    BYTE alloc_backing[128];

    /* Case A: Allocate callback makes pvar PAGE_READONLY */
    BYTE *pvar_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *prop_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (pvar_page && prop_page) {
        DWORD vt = 30 /* VT_LPSTR */, slen = 6;
        memcpy(prop_page, &vt, 4);
        memcpy(prop_page + 4, &slen, 4);
        memcpy(prop_page + 8, "hello", 6);

        my_pma pma = { g_pma_vt, pvar_page, PAGE_READONLY, alloc_backing };
        struct p2v_args pa = { fnP2V, prop_page, pvar_page, &pma, TRUE };
        struct seh_ctx sc = { 0 };
        int caught = seh_call(call_p2v, &pa, &sc);
        CHECK(!caught && pa.ok == FALSE, "H15O-27: post-Allocate RO pvar caught=%d ok=%d", caught, pa.ok);

        /* Case B: Allocate callback makes d (prop_page) PAGE_NOACCESS */
        DWORD oldp = 0;
        VirtualProtect(pvar_page, 4096, PAGE_READWRITE, &oldp);
        memset(pvar_page, 0, 64);
        pma.protect_addr = prop_page;
        pma.new_prot = PAGE_NOACCESS;
        pa.ok = TRUE; sc.code = 0;
        caught = seh_call(call_p2v, &pa, &sc);
        CHECK(!caught && pa.ok == FALSE, "H15O-27: post-Allocate NOACCESS d caught=%d ok=%d", caught, pa.ok);

        VirtualProtect(prop_page, 4096, PAGE_READWRITE, &oldp);
    }
    if (pvar_page) VirtualFree(pvar_page, 0, MEM_RELEASE);
    if (prop_page) VirtualFree(prop_page, 0, MEM_RELEASE);
}

/* ============================================================================
 * 12. H15O-29: src/formatmsg.cpp
 * ============================================================================ */
typedef LONG (WINAPI *pRtlFmtEx_t)(LPCWSTR, ULONG, BOOLEAN, BOOLEAN, BOOLEAN, void *, LPWSTR, ULONG, ULONG *, ULONG);
struct fmt_args { pRtlFmtEx_t fn; LPCWSTR src; BOOLEAN is_arr; void *args; LPWSTR buf; ULONG sz; LONG st; };
static void call_fmt(void *p)
{
    struct fmt_args *a = (struct fmt_args *)p;
    ULONG ret = 0;
    a->st = a->fn(a->src, 0, FALSE, FALSE, a->is_arr, a->args, a->buf, a->sz, &ret, 0);
}

static void test_formatmsg(HMODULE ntdll)
{
    pRtlFmtEx_t fnFmt = (pRtlFmtEx_t)(void *)GetProcAddress(ntdll, "RtlFormatMessageEx");
    CHECK(fnFmt != NULL, "H15O-29: RtlFormatMessageEx");
    if (!fnFmt) return;

    WCHAR out[64];
    struct seh_ctx sc = { 0 };

    /* 1) is_array=TRUE with NOACCESS args array */
    struct fmt_args fa = { fnFmt, L"%1!u!", TRUE, g_noaccess, out, sizeof(out), 0 };
    int caught = seh_call(call_fmt, &fa, &sc);
    CHECK(!caught && (DWORD)fa.st == 0xC0000005u, "H15O-29: RtlFormatMessageEx(NOACCESS slots) caught=%d st=0x%08lx", caught, (unsigned long)fa.st);

    /* 2) is_array=TRUE with NOACCESS string insert pointer */
    ULONG_PTR bad_str_slot[1] = { (ULONG_PTR)g_noaccess };
    fa.src = L"%1!s!"; fa.is_arr = TRUE; fa.args = bad_str_slot; fa.st = 0; sc.code = 0;
    caught = seh_call(call_fmt, &fa, &sc);
    CHECK(!caught && (DWORD)fa.st == 0xC0000005u, "H15O-29: RtlFormatMessageEx(NOACCESS %%1!s!) caught=%d st=0x%08lx", caught, (unsigned long)fa.st);

    /* 3) is_array=FALSE (va_list) with READONLY va_ptr page */
    ULONG_PTR vals[2] = { 42, 99 };
    ULONG_PTR **ro_va = (ULONG_PTR **)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (ro_va) {
        *ro_va = vals;
        DWORD oldp = 0;
        VirtualProtect(ro_va, 4096, PAGE_READONLY, &oldp);
        fa.src = L"%1!u!"; fa.is_arr = FALSE; fa.args = ro_va; fa.st = 0; sc.code = 0;
        caught = seh_call(call_fmt, &fa, &sc);
        CHECK(!caught && (DWORD)fa.st == 0xC0000005u, "H15O-29: RtlFormatMessageEx(RO va_ptr) caught=%d st=0x%08lx", caught, (unsigned long)fa.st);
        VirtualFree(ro_va, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 13. H15O-30: src/ndr.cpp
 * ============================================================================ */
static const GUID IID_IMarshal_t = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
typedef struct { void **vt; LONG refs; IStream *captured_stream; } ThrowMarshalObj;
static HRESULT STDMETHODCALLTYPE tm_qi(ThrowMarshalObj *o, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IMarshal_t)) { *p = o; InterlockedIncrement(&o->refs); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tm_ar(ThrowMarshalObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG STDMETHODCALLTYPE tm_rl(ThrowMarshalObj *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT STDMETHODCALLTYPE tm_get_clsid(ThrowMarshalObj *o, REFIID r, void *pv, DWORD ctx, void *pv2, DWORD f, CLSID *out)
{ (void)o; (void)r; (void)pv; (void)ctx; (void)pv2; (void)f; memset(out, 0, sizeof(*out)); return S_OK; }
static HRESULT STDMETHODCALLTYPE tm_get_max(ThrowMarshalObj *o, REFIID r, void *pv, DWORD ctx, void *pv2, DWORD f, DWORD *sz)
{ (void)o; (void)r; (void)pv; (void)ctx; (void)pv2; (void)f; *sz = 64; return S_OK; }
static HRESULT STDMETHODCALLTYPE tm_marshal(ThrowMarshalObj *o, IStream *pStm, REFIID r, void *pv, DWORD ctx, void *pv2, DWORD f)
{
    (void)r; (void)pv; (void)ctx; (void)pv2; (void)f;
    o->captured_stream = pStm;
    pStm->lpVtbl->AddRef(pStm);
    RaiseException(0xE0001530u, 0, 0, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tm_unimp(void) { return E_NOTIMPL; }

struct ndr_m_args {
    unsigned char * (WINAPI *fn)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
    PMIDL_STUB_MESSAGE msg; unsigned char *obj; PFORMAT_STRING fmt;
};
static void call_ndr_m(void *p) { struct ndr_m_args *a = (struct ndr_m_args *)p; a->fn(a->msg, a->obj, a->fmt); }

static void test_ndr(void)
{
    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hRpc != NULL, "H15O-30: load rpcrt4.dll");
    if (!hRpc) return;
    typedef unsigned char * (WINAPI *pNdrIfaceM)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
    pNdrIfaceM fnM = (pNdrIfaceM)(void *)GetProcAddress(hRpc, "NdrInterfacePointerMarshall");
    CHECK(fnM != NULL, "H15O-30: NdrInterfacePointerMarshall");
    if (!fnM) return;

    void *tm_vt[9] = { (void *)tm_qi, (void *)tm_ar, (void *)tm_rl, (void *)tm_get_clsid,
                       (void *)tm_get_max, (void *)tm_marshal, (void *)tm_unimp, (void *)tm_unimp, (void *)tm_unimp };
    ThrowMarshalObj obj = { tm_vt, 1, NULL };

    BYTE wire[256];
    memset(wire, 0, sizeof(wire));
    MIDL_STUB_MESSAGE msg;
    memset(&msg, 0, sizeof(msg));
    msg.Buffer = wire;
    msg.BufferStart = wire;
    msg.BufferEnd = wire + sizeof(wire);
    msg.dwDestContext = MSHCTX_INPROC;

    /* FC_IP (0x2f), FC_CONSTANT_IID (0x5a), 16-byte IID_IUnknown */
    BYTE fmt[18];
    fmt[0] = 0x2f; fmt[1] = 0x5a;
    memcpy(fmt + 2, &IID_IUnknown, 16);

    struct ndr_m_args na = { fnM, &msg, (unsigned char *)&obj, fmt };
    struct seh_ctx sc = { 0 };
    int caught = seh_call(call_ndr_m, &na, &sc);
    CHECK(caught && sc.code == 0xE0001530u && obj.captured_stream != NULL,
          "H15O-30: NdrInterfacePointerMarshall SEH caught=%d code=0x%lx stm=%p",
          caught, (unsigned long)sc.code, (void *)obj.captured_stream);
    if (obj.captured_stream) {
        /* If Eng::iface_data released its ref on SEH unwind, our single extra AddRef is the last one (Release -> 0)! */
        ULONG rem = obj.captured_stream->lpVtbl->Release(obj.captured_stream);
        CHECK(rem == 0, "H15O-30: memory IStream released on SEH unwind (rem=%lu, expected 0)", (unsigned long)rem);
    }
}

/* ============================================================================
 * 14. H15O-32: src/directml.cpp
 * ============================================================================ */
static const GUID IID_IDMLDevice_t   = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f } };
static const GUID IID_IDMLOperator_t = { 0x26caae7a, 0x3081, 0x4633, { 0x95, 0x81, 0x22, 0x6f, 0xbe, 0x57, 0x69, 0x4d } };
static const GUID IID_ID3D12Device_t = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };

typedef struct { UINT32 Type; const void *Desc; } DML_TD_;
typedef struct { UINT32 DataType, Flags, DimensionCount; const UINT32 *Sizes, *Strides; UINT64 TotalBytes; UINT32 Align; } DML_BTD_;
typedef struct { UINT32 Type; const void *Desc; } DML_OD_;
typedef struct { const DML_TD_ *A, *B, *Out; } DML_BIN_;
typedef struct { const DML_TD_ *In, *Out; } DML_ACT_;

typedef struct IDMLDev_t IDMLDev_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDMLDev_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDMLDev_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDMLDev_t *);
    void *pad[5];
    HRESULT (STDMETHODCALLTYPE *CreateOperator)(IDMLDev_t *, const DML_OD_ *, REFIID, void **);
} IDMLDevVtbl_t;
struct IDMLDev_t { const IDMLDevVtbl_t *lpVtbl; };

static HRESULT STDMETHODCALLTYPE dml_qi(void *o, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_ID3D12Device_t) || IsEqualGUID(r, &IID_IUnknown)) { *p = o; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dml_ar(void *o) { (void)o; return 2; }
static ULONG STDMETHODCALLTYPE dml_rl(void *o) { (void)o; return 1; }

static void test_directml(void)
{
    HMODULE hDml = LoadLibraryA("DirectML.dll");
    CHECK(hDml != NULL, "H15O-32: load DirectML.dll");
    if (!hDml) return;

    typedef HRESULT (WINAPI *pDMLCreate)(void *, UINT32, REFIID, void **);
    pDMLCreate fnCreate = (pDMLCreate)(void *)GetProcAddress(hDml, "DMLCreateDevice");
    CHECK(fnCreate != NULL, "H15O-32: DMLCreateDevice");
    if (!fnCreate) return;

    void *d12_vt[3] = { (void *)dml_qi, (void *)dml_ar, (void *)dml_rl };
    struct { void **vt; } d12_dev = { d12_vt };
    IDMLDev_t *dev = NULL;
    CHECK(fnCreate(&d12_dev, 0, &IID_IDMLDevice_t, (void **)&dev) == S_OK && dev, "H15O-32: DMLCreateDevice");
    if (!dev) return;

    UINT32 s14[2] = { 1, 4 };
    UINT32 s18[2] = { 1, 8 };
    UINT32 s122[3] = { 1, 2, 2 };
    DML_BTD_ b14  = { 1 /* FLOAT32 */, 0, 2, s14,  NULL, 16, 0 };
    DML_BTD_ b18  = { 1 /* FLOAT32 */, 0, 2, s18,  NULL, 32, 0 };
    DML_BTD_ b122 = { 1 /* FLOAT32 */, 0, 3, s122, NULL, 16, 0 };
    DML_TD_ t14 = { 1, &b14 }, t18 = { 1, &b18 }, t122 = { 1, &b122 };

    void *op = NULL;
    /* Mismatched binary ADD shape {1,4} + {1,4} -> {1,8} must return E_INVALIDARG */
    DML_BIN_ add_bad = { &t14, &t14, &t18 };
    DML_OD_ od_add_bad = { 4 /* ELEMENT_WISE_ADD */, &add_bad };
    HRESULT hr = dev->lpVtbl->CreateOperator(dev, &od_add_bad, &IID_IDMLOperator_t, &op);
    CHECK(hr == E_INVALIDARG && op == NULL, "H15O-32: ADD mismatched output shape hr=0x%lx", (unsigned long)hr);
    if (op) { ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op); op = NULL; }

    /* Mismatched activation RELU rank {1,4} -> {1,2,2} must return E_INVALIDARG */
    DML_ACT_ relu_bad = { &t14, &t122 };
    DML_OD_ od_relu_bad = { 44 /* ACTIVATION_RELU */, &relu_bad };
    hr = dev->lpVtbl->CreateOperator(dev, &od_relu_bad, &IID_IDMLOperator_t, &op);
    CHECK(hr == E_INVALIDARG && op == NULL, "H15O-32: RELU mismatched rank hr=0x%lx", (unsigned long)hr);
    if (op) { ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op); op = NULL; }

    /* Matching shapes still succeed */
    DML_BIN_ add_ok = { &t14, &t14, &t14 };
    DML_OD_ od_add_ok = { 4, &add_ok };
    hr = dev->lpVtbl->CreateOperator(dev, &od_add_ok, &IID_IDMLOperator_t, &op);
    CHECK(hr == S_OK && op != NULL, "H15O-32: ADD matching shape succeeds hr=0x%lx", (unsigned long)hr);
    if (op) ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);

    dev->lpVtbl->Release(dev);
}

/* ============================================================================
 * 15. H15O-33: src/ntdll_rtl_str_ext.cpp
 * ============================================================================ */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } MY_USTR_;
static void *g_apply_protect_us = NULL;
static LONG WINAPI apply_len_ro_cb(ULONG flags, MY_USTR_ *us, ULONG *new_chars)
{
    (void)flags; (void)us;
    *new_chars = 3;
    if (g_apply_protect_us) {
        DWORD oldp = 0;
        VirtualProtect(g_apply_protect_us, 4096, PAGE_READONLY, &oldp);
    }
    return 0; /* STATUS_SUCCESS */
}

typedef LONG (WINAPI *pApplyLen_t)(ULONG, ULONG, void *, void *);
struct apply_args { pApplyLen_t fn; void *us; LONG st; };
static void call_apply(void *p) { struct apply_args *a = (struct apply_args *)p; a->st = a->fn(0, sizeof(MY_USTR_), a->us, (void *)apply_len_ro_cb); }

static void test_rtl_str_ext(HMODULE ntdll)
{
    pApplyLen_t fnApply = (pApplyLen_t)(void *)GetProcAddress(ntdll, "RtlpApplyLengthFunction");
    CHECK(fnApply != NULL, "H15O-33: RtlpApplyLengthFunction");
    if (!fnApply) return;

    MY_USTR_ *us_page = (MY_USTR_ *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (us_page) {
        WCHAR buf[16] = L"abcdef";
        us_page->Length = 12;
        us_page->MaximumLength = 32;
        us_page->Buffer = buf;
        g_apply_protect_us = us_page;

        struct apply_args aa = { fnApply, us_page, 0 };
        struct seh_ctx sc = { 0 };
        int caught = seh_call(call_apply, &aa, &sc);
        CHECK(!caught && (DWORD)aa.st == 0xC0000005u, "H15O-33: RtlpApplyLengthFunction post-cb RO us caught=%d st=0x%08lx",
              caught, (unsigned long)aa.st);
        g_apply_protect_us = NULL;
        VirtualFree(us_page, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 16. H15O-34: src/kernelbase_nls_ext.cpp
 * ============================================================================ */
typedef struct { DWORD Required; DWORD Advisory; } IORING_FLAGS_;
typedef struct { DWORD Kind; union { HANDLE Handle; UINT32 Index; } u; } IORING_HREF_;
typedef struct { UINT_PTR UserData; HRESULT ResultCode; ULONG_PTR Information; } IORING_CQE_;

static void test_ioring(void)
{
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (!hKb) hKb = LoadLibraryA("kernelbase.dll");
    CHECK(hKb != NULL, "H15O-34: kernelbase.dll");
    if (!hKb) return;

    HRESULT (WINAPI *pCreate)(DWORD, IORING_FLAGS_, UINT32, UINT32, HANDLE *) =
        (HRESULT (WINAPI *)(DWORD, IORING_FLAGS_, UINT32, UINT32, HANDLE *))(void *)GetProcAddress(hKb, "CreateIoRing");
    HRESULT (WINAPI *pSetEv)(HANDLE, HANDLE) =
        (HRESULT (WINAPI *)(HANDLE, HANDLE))(void *)GetProcAddress(hKb, "SetIoRingCompletionEvent");
    HRESULT (WINAPI *pCancel)(HANDLE, IORING_HREF_, UINT_PTR, UINT_PTR) =
        (HRESULT (WINAPI *)(HANDLE, IORING_HREF_, UINT_PTR, UINT_PTR))(void *)GetProcAddress(hKb, "BuildIoRingCancelRequest");
    HRESULT (WINAPI *pSubmit)(HANDLE, UINT32, UINT32, UINT32 *) =
        (HRESULT (WINAPI *)(HANDLE, UINT32, UINT32, UINT32 *))(void *)GetProcAddress(hKb, "SubmitIoRing");
    HRESULT (WINAPI *pPop)(HANDLE, IORING_CQE_ *) =
        (HRESULT (WINAPI *)(HANDLE, IORING_CQE_ *))(void *)GetProcAddress(hKb, "PopIoRingCompletion");
    HRESULT (WINAPI *pClose)(HANDLE) =
        (HRESULT (WINAPI *)(HANDLE))(void *)GetProcAddress(hKb, "CloseIoRing");
    CHECK(pCreate && pSetEv && pCancel && pSubmit && pPop && pClose, "H15O-34: IoRing exports");
    if (!pCreate || !pSetEv || !pCancel || !pSubmit || !pPop || !pClose) return;

    HANDLE ring = NULL;
    IORING_FLAGS_ fl = { 0, 0 };
    CHECK(pCreate(3, fl, 4, 4, &ring) == S_OK && ring, "H15O-34: CreateIoRing(sq=4, cq=4)");
    if (!ring) return;

    /* Invalid event handle must return E_HANDLE (0x80070006) */
    HRESULT hr = pSetEv(ring, (HANDLE)(uintptr_t)0xDEAD1234u);
    CHECK(hr == (HRESULT)0x80070006u, "H15O-34: SetIoRingCompletionEvent(bogus handle) hr=0x%lx", (unsigned long)hr);

    /* Valid event handle and NULL still succeed */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(pSetEv(ring, ev) == S_OK, "H15O-34: SetIoRingCompletionEvent(valid ev)");
    CHECK(pSetEv(ring, NULL) == S_OK, "H15O-34: SetIoRingCompletionEvent(NULL)");
    CloseHandle(ev);

    /* Fill CQ to cq_cap=4 without popping */
    IORING_HREF_ href = { 0, { NULL } };
    for (int i = 0; i < 4; i++) CHECK(pCancel(ring, href, 0, (UINT_PTR)(i + 1)) == S_OK, "H15O-34: queue %d", i);
    UINT32 sub = 0;
    CHECK(pSubmit(ring, 0, 0, &sub) == S_OK && sub == 4, "H15O-34: first submit sub=%u", sub);

    /* Queue 1 more SQE while CQ is full -> SubmitIoRing must fail with IORING_E_SUBMISSION_QUEUE_FULL (0x80460002) */
    CHECK(pCancel(ring, href, 0, 5) == S_OK, "H15O-34: queue 5th");
    sub = 99;
    hr = pSubmit(ring, 0, 0, &sub);
    CHECK(hr == (HRESULT)0x80460002u && sub == 0, "H15O-34: SubmitIoRing on full CQ rejected hr=0x%lx sub=%u", (unsigned long)hr, sub);

    /* Pop 1 CQE -> now SubmitIoRing succeeds for the pending 5th SQE */
    IORING_CQE_ cqe;
    CHECK(pPop(ring, &cqe) == S_OK && cqe.UserData == 1, "H15O-34: pop 1st");
    hr = pSubmit(ring, 0, 0, &sub);
    CHECK(hr == S_OK && sub == 1, "H15O-34: SubmitIoRing succeeds after pop hr=0x%lx sub=%u", (unsigned long)hr, sub);

    pClose(ring);
}

/* ============================================================================
 * 17. H15O-35: src/rtl_ext.cpp
 * ============================================================================ */
static void test_rtl_ext(HMODULE ntdll)
{
    LONG (WINAPI *pCmp)(const WCHAR *, SIZE_T, const WCHAR *, SIZE_T, BOOLEAN) =
        (LONG (WINAPI *)(const WCHAR *, SIZE_T, const WCHAR *, SIZE_T, BOOLEAN))(void *)GetProcAddress(ntdll, "RtlCompareUnicodeStrings");
    CHECK(pCmp != NULL, "H15O-35: RtlCompareUnicodeStrings");
    if (!pCmp) return;

    CHECK(pCmp(L"ab", 2, L"abcd", 4, FALSE) == -2, "H15O-35: normal length diff preserved");
    CHECK(pCmp(L"abcd", 4, L"ab", 2, FALSE) == 2, "H15O-35: normal positive diff preserved");
#ifdef __x86_64__
    /* 0 - 0x100000000ULL truncated to 32-bit LONG was 0 (false equality)! */
    LONG r1 = pCmp(L"", 0, L"", (SIZE_T)0x100000000ULL, FALSE);
    LONG r2 = pCmp(L"", (SIZE_T)0x80000000ULL, L"", 0, FALSE);
    LONG r3 = pCmp(L"", 0, L"", (SIZE_T)0x80000000ULL, FALSE);
    CHECK(r1 < 0, "H15O-35: len 0 vs 0x100000000 must be < 0 (got %ld)", (long)r1);
    CHECK(r2 > 0, "H15O-35: len 0x80000000 vs 0 must be > 0 (got %ld)", (long)r2);
    CHECK(r3 < 0, "H15O-35: len 0 vs 0x80000000 must be < 0 (got %ld)", (long)r3);
#endif
}

int main(void)
{
    g_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_readonly = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_nx_page  = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (g_readonly) { DWORD o = 0; memset(g_readonly, 0x41, 4096); VirtualProtect(g_readonly, 4096, PAGE_READONLY, &o); }
    if (g_nx_page)  { memset(g_nx_page, 0xC3 /* ret */, 4096); }

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");

    test_stdctrls();
    test_p4_satellites();
    test_session();
    test_shobj();
    test_httpapi();
    test_hhctrl();
    test_avrt();
    test_qmgr();
    test_drm();
    test_authz();
    test_amd_adl();
    test_propset(ntdll);
    test_formatmsg(ntdll);
    test_ndr();
    test_directml();
    test_rtl_str_ext(ntdll);
    test_ioring();
    test_rtl_ext(ntdll);

    if (g_fails == 0) {
        printf("TEST_H15O_B_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H15O_B_1440 FAILED (%ld)\n", (long)g_fails);
    fflush(stdout);
    return 1;
}

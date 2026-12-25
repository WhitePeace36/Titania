/*
 * Regression test for Hunt-13 Wave 6C-2:
 *   H13X-5  (d3dcompiler):      D3DReflect NULL / invalid REFIID probe (const GUID *).
 *   H13X-6  (d3dcompiler):      D3DWriteBlobToFile / D3DDisassemble10Effect / D3DDisassemble11Trace
 *                               COM probes, AppCall, unreadable bytecode fallback, SEH handle leak.
 *   H13X-22 (d3dcompiler):      std_include::Open fallback o->dir + missing probes / DXBC snapshots.
 *   H13X-7  (d3dcompiler_link): ModuleInstance concurrent Bind* vs Linker::Link race +
 *                               UseLibrary / CallFunction invalid COM pointer probes & ComBox.
 *   H13X-8  (amd_ags):          COM probes, AppCall, retained dx11_ctx in DX11_Init, SEH unwind ref cleanup.
 *   H13X-20 (amd_gpu):          amdxc64 device_wmma_fp8 SEH unwind ref cleanup & AppCall.
 *   H13X-17 (directml):         VALUE_SCALE_2D ChannelCount cap + RecordDispatch SEH unwind Unmap/ref cleanup.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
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

/* ---- Dual-arch real SEH unwind harness (triggers RtlUnwind / RtlUnwindEx) ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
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

/* =========================================================================
 * D3DCompiler types & minimal DXBC builder
 * ========================================================================= */
typedef struct ID3DBlob_ ID3DBlob_;
typedef struct ID3DBlobVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ID3DBlob_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(ID3DBlob_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(ID3DBlob_ *);
    void *  (STDMETHODCALLTYPE *GetBufferPointer)(ID3DBlob_ *);
    SIZE_T  (STDMETHODCALLTYPE *GetBufferSize)(ID3DBlob_ *);
} ID3DBlobVtbl_;
struct ID3DBlob_ { const ID3DBlobVtbl_ *lpVtbl; };

typedef HRESULT (WINAPI *pfn_D3DCompile)(const void *, SIZE_T, const char *, const void *, void *, const char *,
                                         const char *, UINT, UINT, ID3DBlob_ **, ID3DBlob_ **);
typedef HRESULT (WINAPI *pfn_D3DCompileFromFile)(const WCHAR *, const void *, void *, const char *, const char *,
                                                 UINT, UINT, ID3DBlob_ **, ID3DBlob_ **);
typedef HRESULT (WINAPI *pfn_D3DPreprocess)(const void *, SIZE_T, const char *, const void *, void *,
                                            ID3DBlob_ **, ID3DBlob_ **);
typedef HRESULT (WINAPI *pfn_D3DReflect)(const void *, SIZE_T, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_D3DReadFileToBlob)(const WCHAR *, ID3DBlob_ **);
typedef HRESULT (WINAPI *pfn_D3DWriteBlobToFile)(ID3DBlob_ *, const WCHAR *, BOOL);
typedef HRESULT (WINAPI *pfn_D3DGetInputSignatureBlob)(const void *, SIZE_T, ID3DBlob_ **);
typedef HRESULT (WINAPI *pfn_D3DGetTraceInstructionOffsets)(const void *, SIZE_T, UINT, SIZE_T, SIZE_T, SIZE_T *, SIZE_T *);
typedef HRESULT (WINAPI *pfn_D3DDisassembleRegion)(const void *, SIZE_T, UINT, const char *, SIZE_T, SIZE_T, SIZE_T *, ID3DBlob_ **);
typedef HRESULT (WINAPI *pfn_D3DDisassemble10Effect)(void *, UINT, ID3DBlob_ **);
typedef HRESULT (WINAPI *pfn_D3DDisassemble11Trace)(const void *, SIZE_T, void *, UINT, UINT, UINT, ID3DBlob_ **);
typedef HRESULT (WINAPI *pfn_D3DLoadModule)(const void *, SIZE_T, void **);
typedef HRESULT (WINAPI *pfn_D3DCreateLinker)(void **);
typedef HRESULT (WINAPI *pfn_D3DCreateFunctionLinkingGraph)(UINT, void **);

static void wr32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xFF); p[1] = (unsigned char)((v >> 8) & 0xFF);
    p[2] = (unsigned char)((v >> 16) & 0xFF); p[3] = (unsigned char)((v >> 24) & 0xFF);
}

/* Build a minimal valid DXBC container with a 1-instruction SM4.0 PS SHDR chunk (ret). */
static size_t build_min_dxbc(unsigned char *buf, size_t cap)
{
    if (cap < 64) return 0;
    memset(buf, 0, 64);
    /* Header: "DXBC", 16-byte checksum (unused by parser), ver=1, total=56, chunks=1, off[0]=36 */
    buf[0] = 'D'; buf[1] = 'X'; buf[2] = 'B'; buf[3] = 'C';
    wr32(buf + 20, 1);
    wr32(buf + 24, 56);
    wr32(buf + 28, 1);
    wr32(buf + 32, 36);
    /* Chunk 0 at offset 36: "SHDR", size=12 (3 dwords: ver=ps_4_0, len=3, ret=0x0100003e) */
    buf[36] = 'S'; buf[37] = 'H'; buf[38] = 'D'; buf[39] = 'R';
    wr32(buf + 40, 12);
    wr32(buf + 44, 0x00000040u); /* PS 4.0 */
    wr32(buf + 48, 3);
    wr32(buf + 52, 0x0100003Eu); /* ret (len=1, op=62) */
    return 56;
}

/* ---- H13X-5: D3DReflect NULL / invalid REFIID ---- */
struct reflect_args { pfn_D3DReflect fn; const void *d; SIZE_T n; const GUID *iid; void **out; HRESULT hr; };
static void call_reflect(void *p)
{
    struct reflect_args *a = (struct reflect_args *)p;
    a->hr = a->fn(a->d, a->n, a->iid, a->out);
}

static void test_h13x5(HMODULE d47, HMODULE d46, const void *dxbc, SIZE_T dxbc_len)
{
    pfn_D3DReflect f47 = (pfn_D3DReflect)GetProcAddress(d47, "D3DReflect");
    CHECK(f47 != NULL, "H13X-5: D3DReflect(47)");
    if (f47) {
        void *out = (void *)0xDEAD;
        struct seh_node sn = { 0, 0 };
        struct reflect_args a = { f47, dxbc, dxbc_len, NULL, &out, S_OK };
        int caught = seh_call(call_reflect, &a, &sn);
        CHECK(!caught && a.hr == E_INVALIDARG && out == NULL,
              "H13X-5: D3DReflect_47(NULL iid) caught=%d hr=0x%lx out=%p", caught, (unsigned long)a.hr, out);

        out = (void *)0xDEAD;
        sn.asked = 0; sn.code = 0;
        a.iid = (const GUID *)(uintptr_t)0x1000;
        a.hr = S_OK;
        caught = seh_call(call_reflect, &a, &sn);
        CHECK(!caught && a.hr == E_INVALIDARG && out == NULL,
              "H13X-5: D3DReflect_47(0x1000 iid) caught=%d hr=0x%lx out=%p", caught, (unsigned long)a.hr, out);
    }
    if (d46) {
        pfn_D3DReflect f46 = (pfn_D3DReflect)GetProcAddress(d46, "D3DReflect");
        if (f46) {
            void *out = (void *)0xDEAD;
            struct seh_node sn = { 0, 0 };
            struct reflect_args a = { f46, dxbc, dxbc_len, NULL, &out, S_OK };
            int caught = seh_call(call_reflect, &a, &sn);
            CHECK(!caught && a.hr == E_INVALIDARG && out == NULL,
                  "H13X-5: D3DReflect_46(NULL iid) caught=%d hr=0x%lx out=%p", caught, (unsigned long)a.hr, out);
        }
    }
}

/* ---- H13X-6: D3DWriteBlobToFile, D3DDisassemble10Effect, D3DDisassemble11Trace ---- */
static HRESULT STDMETHODCALLTYPE throw_blob_qi(ID3DBlob_ *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   STDMETHODCALLTYPE throw_blob_addref(ID3DBlob_ *o) { (void)o; return 2; }
static ULONG   STDMETHODCALLTYPE throw_blob_release(ID3DBlob_ *o) { (void)o; return 1; }
static void *  STDMETHODCALLTYPE throw_blob_ptr(ID3DBlob_ *o) { (void)o; return (void *)"abc"; }
static SIZE_T  STDMETHODCALLTYPE throw_blob_size(ID3DBlob_ *o) { (void)o; RaiseException(0xE0001234u, 0, 0, NULL); return 3; }
static const ID3DBlobVtbl_ g_throw_blob_vtbl = {
    throw_blob_qi, throw_blob_addref, throw_blob_release, throw_blob_ptr, throw_blob_size
};
static ID3DBlob_ g_throw_blob = { &g_throw_blob_vtbl };

struct write_blob_args { pfn_D3DWriteBlobToFile fn; ID3DBlob_ *blob; const WCHAR *path; BOOL ovw; HRESULT hr; };
static void call_write_blob(void *p) { struct write_blob_args *a = (struct write_blob_args *)p; a->hr = a->fn(a->blob, a->path, a->ovw); }

/* Mock ID3D10Effect with unreadable Name & unreadable pBytecode */
typedef struct { const char *Name, *Semantic; UINT Flags, Annotations, BufferOffset, ExplicitBindPoint; } D10_VAR_DESC;
typedef struct { const char *Name; UINT Passes, Annotations; } D10_TECH_DESC;
typedef struct { BOOL IsChildEffect; UINT ConstantBuffers, SharedCBs, GlobalVariables, SharedGlobals, Techniques; } D10_EFF_DESC;
typedef struct { const BYTE *pInSig; BOOL IsInline; const BYTE *pBytecode; UINT BytecodeLength; const char *SODecl; UINT nIn, nOut; } D10_SH_DESC;
typedef struct { const char *Name; UINT Annotations; BYTE *pIA; SIZE_T IASize; UINT Stencil, Sample; float Blend[4]; } D10_PASS_DESC;
typedef struct { void *pShaderVariable; UINT ShaderIndex; } D10_PASS_SH_DESC;

static void *g_eff_vt[16], *g_var_vt[26], *g_tech_vt[7], *g_pass_vt[9];
static struct { void **vt; } g_eff = { g_eff_vt }, g_var = { g_var_vt }, g_tech = { g_tech_vt }, g_pass = { g_pass_vt };

static HRESULT STDMETHODCALLTYPE mk_qi(void *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   STDMETHODCALLTYPE mk_ar(void *o) { (void)o; return 2; }
static ULONG   STDMETHODCALLTYPE mk_rl(void *o) { (void)o; return 1; }
static BOOL    STDMETHODCALLTYPE mk_valid(void *o) { (void)o; return TRUE; }
static HRESULT STDMETHODCALLTYPE mk_eff_desc(void *o, D10_EFF_DESC *d) { (void)o; memset(d, 0, sizeof *d); d->GlobalVariables = 1; d->Techniques = 1; return S_OK; }
static void *  STDMETHODCALLTYPE mk_eff_var(void *o, UINT i) { (void)o; (void)i; return &g_var; }
static void *  STDMETHODCALLTYPE mk_eff_tech(void *o, UINT i) { (void)o; (void)i; return &g_tech; }
static void *  STDMETHODCALLTYPE mk_var_null(void *o) { (void)o; return NULL; }
static HRESULT STDMETHODCALLTYPE mk_var_desc(void *o, D10_VAR_DESC *d) { (void)o; memset(d, 0, sizeof *d); d->Name = (const char *)(uintptr_t)0x1000; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_var_shdesc(void *o, UINT i, D10_SH_DESC *d) { (void)o; (void)i; memset(d, 0, sizeof *d); d->pBytecode = (const BYTE *)(uintptr_t)0x1000; d->BytecodeLength = 64; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tech_desc(void *o, D10_TECH_DESC *d) { (void)o; memset(d, 0, sizeof *d); d->Name = "T0"; d->Passes = 1; return S_OK; }
static void *  STDMETHODCALLTYPE mk_tech_pass(void *o, UINT i) { (void)o; (void)i; return &g_pass; }
static HRESULT STDMETHODCALLTYPE mk_pass_desc(void *o, D10_PASS_DESC *d) { (void)o; memset(d, 0, sizeof *d); d->Name = "P0"; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_pass_vs(void *o, D10_PASS_SH_DESC *d) { (void)o; d->pShaderVariable = &g_var; d->ShaderIndex = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_pass_no(void *o, D10_PASS_SH_DESC *d) { (void)o; memset(d, 0, sizeof *d); return E_FAIL; }

struct dis10_args { pfn_D3DDisassemble10Effect fn; void *eff; UINT flags; ID3DBlob_ **out; HRESULT hr; };
static void call_dis10(void *p) { struct dis10_args *a = (struct dis10_args *)p; a->hr = a->fn(a->eff, a->flags, a->out); }

/* Mock ID3D11ShaderTrace */
static void *g_trace_vt[11];
static struct { void **vt; } g_trace = { g_trace_vt };
static int g_trace_called = 0;
static HRESULT STDMETHODCALLTYPE mk_trace_ready(void *o, uint64_t *cnt)
{
    (void)o;
    g_trace_called++;
    (void)GetCurrentThreadId();
    if (cnt) *cnt = 1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mk_trace_step(void *o, UINT idx, void *step) { (void)o; (void)idx; memset(step, 0, 24); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_trace_reg(void *o, UINT s, UINT r, void *reg, void *val) { (void)o; (void)s; (void)r; (void)reg; (void)val; return E_FAIL; }

struct dis11t_args { pfn_D3DDisassemble11Trace fn; const void *src; SIZE_T sz; void *tr; UINT st; UINT ns; UINT fl; ID3DBlob_ **out; HRESULT hr; };
static void call_dis11t(void *p) { struct dis11t_args *a = (struct dis11t_args *)p; a->hr = a->fn(a->src, a->sz, a->tr, a->st, a->ns, a->fl, a->out); }

static void test_h13x6(HMODULE d47, const void *dxbc, SIZE_T dxbc_len)
{
    pfn_D3DWriteBlobToFile fWrite = (pfn_D3DWriteBlobToFile)GetProcAddress(d47, "D3DWriteBlobToFile");
    pfn_D3DDisassemble10Effect fDis10 = (pfn_D3DDisassemble10Effect)GetProcAddress(d47, "D3DDisassemble10Effect");
    pfn_D3DDisassemble11Trace fDis11t = (pfn_D3DDisassemble11Trace)GetProcAddress(d47, "D3DDisassemble11Trace");
    CHECK(fWrite && fDis10 && fDis11t, "H13X-6: exports");

    WCHAR tmp_dir[MAX_PATH], fpath[MAX_PATH], fpath2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(fpath, MAX_PATH, L"%sh13x6_blob_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(fpath2, MAX_PATH, L"%sh13x6_throw_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(fpath);
    DeleteFileW(fpath2);

    if (fWrite) {
        struct seh_node sn = { 0, 0 };
        struct write_blob_args wa = { fWrite, (ID3DBlob_ *)(uintptr_t)0x1000, fpath, FALSE, S_OK };
        int caught = seh_call(call_write_blob, &wa, &sn);
        CHECK(!caught && wa.hr == E_INVALIDARG,
              "H13X-6: D3DWriteBlobToFile(bogus blob) caught=%d hr=0x%lx", caught, (unsigned long)wa.hr);

        /* Throwing ID3DBlob::GetBufferSize must NOT leave an open/created file handle behind */
        sn.asked = 0; sn.code = 0;
        wa.blob = &g_throw_blob;
        wa.path = fpath2;
        wa.hr = S_OK;
        caught = seh_call(call_write_blob, &wa, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001234u,
              "H13X-6: D3DWriteBlobToFile(throwing blob) caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        DWORD attr = GetFileAttributesW(fpath2);
        CHECK(attr == INVALID_FILE_ATTRIBUTES,
              "H13X-6: throwing blob must not create/leak file handle (attr=0x%lx)", (unsigned long)attr);
        DeleteFileW(fpath);
        DeleteFileW(fpath2);
    }

    if (fDis10) {
        ID3DBlob_ *out = (ID3DBlob_ *)0xDEAD;
        struct seh_node sn = { 0, 0 };
        struct dis10_args da = { fDis10, (void *)(uintptr_t)0x1000, 0, &out, S_OK };
        int caught = seh_call(call_dis10, &da, &sn);
        CHECK(!caught && da.hr == E_INVALIDARG && out == NULL,
              "H13X-6: D3DDisassemble10Effect(bogus) caught=%d hr=0x%lx out=%p", caught, (unsigned long)da.hr, (void *)out);

        g_eff_vt[0] = (void *)mk_qi; g_eff_vt[1] = (void *)mk_ar; g_eff_vt[2] = (void *)mk_rl;
        g_eff_vt[3] = (void *)mk_valid; g_eff_vt[6] = (void *)mk_eff_desc;
        g_eff_vt[9] = (void *)mk_eff_var; g_eff_vt[12] = (void *)mk_eff_tech;
        g_var_vt[0] = (void *)mk_valid; g_var_vt[1] = (void *)mk_var_null;
        g_var_vt[2] = (void *)mk_var_desc; g_var_vt[9] = (void *)mk_var_null;
        g_var_vt[25] = (void *)mk_var_shdesc;
        g_tech_vt[0] = (void *)mk_valid; g_tech_vt[1] = (void *)mk_tech_desc; g_tech_vt[4] = (void *)mk_tech_pass;
        g_pass_vt[0] = (void *)mk_valid; g_pass_vt[1] = (void *)mk_pass_desc;
        g_pass_vt[2] = (void *)mk_pass_vs; g_pass_vt[3] = (void *)mk_pass_no; g_pass_vt[4] = (void *)mk_pass_no;

        out = NULL; sn.asked = 0; sn.code = 0;
        da.eff = &g_eff; da.out = &out; da.hr = E_FAIL;
        caught = seh_call(call_dis10, &da, &sn);
        CHECK(!caught && da.hr == S_OK && out != NULL,
              "H13X-6: D3DDisassemble10Effect(unreadable Name/pBytecode) caught=%d hr=0x%lx out=%p",
              caught, (unsigned long)da.hr, (void *)out);
        if (out) out->lpVtbl->Release(out);
    }

    if (fDis11t) {
        ID3DBlob_ *out = (ID3DBlob_ *)0xDEAD;
        struct seh_node sn = { 0, 0 };
        struct dis11t_args ta = { fDis11t, dxbc, dxbc_len, (void *)(uintptr_t)0x1000, 0, 1, 0, &out, S_OK };
        int caught = seh_call(call_dis11t, &ta, &sn);
        CHECK(!caught && ta.hr == E_INVALIDARG && out == NULL,
              "H13X-6: D3DDisassemble11Trace(bogus trace) caught=%d hr=0x%lx out=%p", caught, (unsigned long)ta.hr, (void *)out);

        g_trace_vt[0] = (void *)mk_qi; g_trace_vt[1] = (void *)mk_ar; g_trace_vt[2] = (void *)mk_rl;
        g_trace_vt[3] = (void *)mk_trace_ready; g_trace_vt[8] = (void *)mk_trace_step;
        g_trace_vt[9] = (void *)mk_trace_reg; g_trace_vt[10] = (void *)mk_trace_reg;
        out = NULL; sn.asked = 0; sn.code = 0; g_trace_called = 0;
        ta.tr = &g_trace; ta.out = &out; ta.hr = E_FAIL;
        caught = seh_call(call_dis11t, &ta, &sn);
        CHECK(!caught && ta.hr == S_OK && out != NULL && g_trace_called == 1,
              "H13X-6: D3DDisassemble11Trace(valid mock) caught=%d hr=0x%lx called=%d", caught, (unsigned long)ta.hr, g_trace_called);
        if (out) out->lpVtbl->Release(out);
    }
}

/* ---- H13X-22: std_include::Open fallback dir + pointer probes ---- */
struct probe_ctx {
    pfn_D3DCompileFromFile fCompFile;
    pfn_D3DReadFileToBlob fReadBlob;
    pfn_D3DPreprocess fPre;
    pfn_D3DGetInputSignatureBlob fInSig;
    pfn_D3DGetTraceInstructionOffsets fTraceOff;
    pfn_D3DDisassembleRegion fDisReg;
    const void *dxbc; SIZE_T dxbc_len;
    const WCHAR *valid_file;
    int which;
    HRESULT hr;
};

static void call_probe_case(void *p)
{
    struct probe_ctx *c = (struct probe_ctx *)p;
    ID3DBlob_ *out = NULL;
    SIZE_T v = 0;
    switch (c->which) {
    case 0: c->hr = c->fCompFile((const WCHAR *)(uintptr_t)0x1000, NULL, NULL, "main", "ps_4_0", 0, 0, &out, NULL); break;
    case 1: c->hr = c->fCompFile(c->valid_file, NULL, NULL, "main", "ps_4_0", 0, 0, (ID3DBlob_ **)(uintptr_t)0x1000, NULL); break;
    case 2: c->hr = c->fReadBlob((const WCHAR *)(uintptr_t)0x1000, &out); break;
    case 3: c->hr = c->fReadBlob(c->valid_file, (ID3DBlob_ **)(uintptr_t)0x1000); break;
    case 4: c->hr = c->fPre("float x;", 8, NULL, NULL, NULL, (ID3DBlob_ **)(uintptr_t)0x1000, NULL); break;
    case 5: c->hr = c->fPre((const void *)(uintptr_t)0x1000, 8, NULL, NULL, NULL, &out, NULL); break;
    case 6: c->hr = c->fTraceOff(c->dxbc, c->dxbc_len, 0, 0, 1, (SIZE_T *)(uintptr_t)0x1000, NULL); break;
    case 7: c->hr = c->fTraceOff(c->dxbc, c->dxbc_len, 0, 0, 0, NULL, (SIZE_T *)(uintptr_t)0x1000); break;
    case 8: c->hr = c->fTraceOff((const void *)(uintptr_t)0x1000, 64, 0, 0, 0, NULL, &v); break;
    case 9: c->hr = c->fDisReg(c->dxbc, c->dxbc_len, 0, NULL, 0, 1, (SIZE_T *)(uintptr_t)0x1000, &out); break;
    case 10: c->hr = c->fDisReg(c->dxbc, c->dxbc_len, 0, NULL, 0, 1, &v, (ID3DBlob_ **)(uintptr_t)0x1000); break;
    case 11: c->hr = c->fDisReg((const void *)(uintptr_t)0x1000, 64, 0, NULL, 0, 1, &v, &out); break;
    case 12: c->hr = c->fInSig((const void *)(uintptr_t)0x1000, 64, &out); break;
    case 13: c->hr = c->fInSig(c->dxbc, c->dxbc_len, (ID3DBlob_ **)(uintptr_t)0x1000); break;
    }
    if (out) out->lpVtbl->Release(out);
}

static void write_text_file(const WCHAR *path, const char *s)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, s, (DWORD)strlen(s), &w, NULL);
        CloseHandle(h);
    }
}

static void test_h13x22(HMODULE d47, const void *dxbc, SIZE_T dxbc_len)
{
    pfn_D3DCompileFromFile fCompFile = (pfn_D3DCompileFromFile)GetProcAddress(d47, "D3DCompileFromFile");
    pfn_D3DReadFileToBlob fReadBlob = (pfn_D3DReadFileToBlob)GetProcAddress(d47, "D3DReadFileToBlob");
    pfn_D3DPreprocess fPre = (pfn_D3DPreprocess)GetProcAddress(d47, "D3DPreprocess");
    pfn_D3DGetInputSignatureBlob fInSig = (pfn_D3DGetInputSignatureBlob)GetProcAddress(d47, "D3DGetInputSignatureBlob");
    pfn_D3DGetTraceInstructionOffsets fTraceOff = (pfn_D3DGetTraceInstructionOffsets)GetProcAddress(d47, "D3DGetTraceInstructionOffsets");
    pfn_D3DDisassembleRegion fDisReg = (pfn_D3DDisassembleRegion)GetProcAddress(d47, "D3DDisassembleRegion");
    CHECK(fCompFile && fReadBlob && fPre && fInSig && fTraceOff && fDisReg, "H13X-22: exports");

    /* Nested relative include after CWD fallback in std_include::Open */
    WCHAR old_cwd[MAX_PATH], tmp[MAX_PATH], root[MAX_PATH], dmain[MAX_PATH], dsub[MAX_PATH];
    WCHAR fmain[MAX_PATH], fa[MAX_PATH], fb[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, old_cwd);
    GetTempPathW(MAX_PATH, tmp);
    swprintf(root, MAX_PATH, L"%sh13x22_%lu", tmp, (unsigned long)GetCurrentProcessId());
    swprintf(dmain, MAX_PATH, L"%s\\dir_main", root);
    swprintf(dsub, MAX_PATH, L"%s\\sub", root);
    swprintf(fmain, MAX_PATH, L"%s\\main.hlsl", dmain);
    swprintf(fa, MAX_PATH, L"%s\\a.hlsl", dsub);
    swprintf(fb, MAX_PATH, L"%s\\b.hlsl", dsub);
    CreateDirectoryW(root, NULL);
    CreateDirectoryW(dmain, NULL);
    CreateDirectoryW(dsub, NULL);
    write_text_file(fmain, "#include \"sub/a.hlsl\"\nfloat4 main() : SV_Target { return float4(VAL, 0, 0, 1); }\n");
    write_text_file(fa, "#include \"b.hlsl\"\n");
    write_text_file(fb, "#define VAL 1.0\n");

    if (SetCurrentDirectoryW(root) && fCompFile) {
        ID3DBlob_ *code = NULL, *err = NULL;
        HRESULT hr = fCompFile(L"dir_main\\main.hlsl", NULL, (void *)(uintptr_t)1 /* D3D_COMPILE_STANDARD_FILE_INCLUDE */,
                               "main", "ps_4_0", 0, 0, &code, &err);
        if (hr != (HRESULT)0x8007007E /* ERROR_MOD_NOT_FOUND: no vkd3d */) {
            CHECK(hr == S_OK && code != NULL,
                  "H13X-22: std_include nested relative after CWD fallback hr=0x%lx err=%s",
                  (unsigned long)hr, err ? (const char *)err->lpVtbl->GetBufferPointer(err) : "(none)");
        }
        if (code) code->lpVtbl->Release(code);
        if (err) err->lpVtbl->Release(err);
    }

    struct probe_ctx pc = { fCompFile, fReadBlob, fPre, fInSig, fTraceOff, fDisReg, dxbc, dxbc_len, fmain, 0, S_OK };
    for (int i = 0; i <= 13; i++) {
        struct seh_node sn = { 0, 0 };
        pc.which = i;
        pc.hr = S_OK;
        int caught = seh_call(call_probe_case, &pc, &sn);
        CHECK(!caught && FAILED(pc.hr),
              "H13X-22: probe case %d caught=%d code=0x%lx hr=0x%lx", i, caught, (unsigned long)sn.code, (unsigned long)pc.hr);
    }

    SetCurrentDirectoryW(old_cwd);
    DeleteFileW(fb); DeleteFileW(fa); DeleteFileW(fmain);
    RemoveDirectoryW(dsub); RemoveDirectoryW(dmain); RemoveDirectoryW(root);
}

/* ---- H13X-7: Linker::UseLibrary / FLG::CallFunction probes + ModuleInstance race ---- */
typedef struct ID3D11Mod_ ID3D11Mod_;
typedef struct ID3D11ModVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ID3D11Mod_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(ID3D11Mod_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(ID3D11Mod_ *);
    HRESULT (STDMETHODCALLTYPE *CreateInstance)(ID3D11Mod_ *, const char *, void **);
} ID3D11ModVtbl_;
struct ID3D11Mod_ { const ID3D11ModVtbl_ *lpVtbl; };

typedef struct ID3D11ModInst_ ID3D11ModInst_;
typedef struct ID3D11ModInstVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ID3D11ModInst_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(ID3D11ModInst_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(ID3D11ModInst_ *);
    HRESULT (STDMETHODCALLTYPE *BindConstantBuffer)(ID3D11ModInst_ *, UINT, UINT, UINT);
    HRESULT (STDMETHODCALLTYPE *BindConstantBufferByName)(ID3D11ModInst_ *, const char *, UINT, UINT);
    HRESULT (STDMETHODCALLTYPE *BindResource)(ID3D11ModInst_ *, UINT, UINT, UINT);
} ID3D11ModInstVtbl_;
struct ID3D11ModInst_ { const ID3D11ModInstVtbl_ *lpVtbl; };

typedef struct ID3D11Lnk_ ID3D11Lnk_;
typedef struct ID3D11LnkVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ID3D11Lnk_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(ID3D11Lnk_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(ID3D11Lnk_ *);
    HRESULT (STDMETHODCALLTYPE *Link)(ID3D11Lnk_ *, void *, const char *, const char *, UINT, ID3DBlob_ **, ID3DBlob_ **);
    HRESULT (STDMETHODCALLTYPE *UseLibrary)(ID3D11Lnk_ *, void *);
} ID3D11LnkVtbl_;
struct ID3D11Lnk_ { const ID3D11LnkVtbl_ *lpVtbl; };

typedef struct ID3D11Flg_ ID3D11Flg_;
typedef struct ID3D11FlgVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ID3D11Flg_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(ID3D11Flg_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(ID3D11Flg_ *);
    HRESULT (STDMETHODCALLTYPE *CreateModuleInstance)(ID3D11Flg_ *, void **, ID3DBlob_ **);
    HRESULT (STDMETHODCALLTYPE *SetInputSignature)(ID3D11Flg_ *, const void *, UINT, void **);
    HRESULT (STDMETHODCALLTYPE *SetOutputSignature)(ID3D11Flg_ *, const void *, UINT, void **);
    HRESULT (STDMETHODCALLTYPE *CallFunction)(ID3D11Flg_ *, const char *, void *, const char *, void **);
} ID3D11FlgVtbl_;
struct ID3D11Flg_ { const ID3D11FlgVtbl_ *lpVtbl; };

static LONG g_fake_mi_addref = 0;
static ULONG STDMETHODCALLTYPE fake_mi_ar(void *o) { (void)o; return (ULONG)InterlockedIncrement(&g_fake_mi_addref); }
static void *g_fake_mi_vt[3] = { (void *)mk_qi, (void *)fake_mi_ar, (void *)mk_rl };
static struct { void **vt; } g_fake_mi = { g_fake_mi_vt };

struct lnk_call_args { ID3D11Lnk_ *lnk; ID3D11Flg_ *flg; void *ptr; void *out; HRESULT hr; int is_flg; };
static void call_lnk_or_flg(void *p)
{
    struct lnk_call_args *a = (struct lnk_call_args *)p;
    if (a->is_flg) a->hr = a->flg->lpVtbl->CallFunction(a->flg, NULL, a->ptr, "fn", &a->out);
    else a->hr = a->lnk->lpVtbl->UseLibrary(a->lnk, a->ptr);
}

struct bind_race_ctx { ID3D11ModInst_ *inst; volatile LONG stop; };
static DWORD WINAPI bind_race_worker(LPVOID arg)
{
    struct bind_race_ctx *c = (struct bind_race_ctx *)arg;
    UINT i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->inst->lpVtbl->BindConstantBuffer(c->inst, i % 14, (i + 1) % 14, 0);
        c->inst->lpVtbl->BindResource(c->inst, i % 16, (i + 2) % 16, 1);
        i++;
    }
    return 0;
}

static void test_h13x7(HMODULE d47, const void *dxbc, SIZE_T dxbc_len)
{
    pfn_D3DLoadModule fLoad = (pfn_D3DLoadModule)GetProcAddress(d47, "D3DLoadModule");
    pfn_D3DCreateLinker fLnk = (pfn_D3DCreateLinker)GetProcAddress(d47, "D3DCreateLinker");
    pfn_D3DCreateFunctionLinkingGraph fFlg = (pfn_D3DCreateFunctionLinkingGraph)GetProcAddress(d47, "D3DCreateFunctionLinkingGraph");
    CHECK(fLoad && fLnk && fFlg, "H13X-7: exports");
    if (!fLoad || !fLnk || !fFlg) return;

    ID3D11Lnk_ *lnk = NULL;
    ID3D11Flg_ *flg = NULL;
    CHECK(fLnk((void **)&lnk) == S_OK && lnk, "H13X-7: CreateLinker");
    CHECK(fFlg(0, (void **)&flg) == S_OK && flg, "H13X-7: CreateFLG");

    if (lnk) {
        struct seh_node sn = { 0, 0 };
        struct lnk_call_args a = { lnk, flg, (void *)(uintptr_t)0x1000, NULL, S_OK, 0 };
        int caught = seh_call(call_lnk_or_flg, &a, &sn);
        CHECK(!caught && a.hr == E_INVALIDARG,
              "H13X-7: UseLibrary(0x1000) caught=%d hr=0x%lx", caught, (unsigned long)a.hr);

        g_fake_mi_addref = 0;
        sn.asked = 0; sn.code = 0; a.ptr = &g_fake_mi; a.hr = S_OK;
        caught = seh_call(call_lnk_or_flg, &a, &sn);
        CHECK(!caught && a.hr == E_INVALIDARG && g_fake_mi_addref == 0,
              "H13X-7: UseLibrary(fake COM) caught=%d hr=0x%lx ar=%ld", caught, (unsigned long)a.hr, (long)g_fake_mi_addref);
    }
    if (flg) {
        struct seh_node sn = { 0, 0 };
        struct lnk_call_args a = { lnk, flg, (void *)(uintptr_t)0x1000, (void *)0xDEAD, S_OK, 1 };
        int caught = seh_call(call_lnk_or_flg, &a, &sn);
        CHECK(!caught && a.hr == E_INVALIDARG && a.out == NULL,
              "H13X-7: CallFunction(0x1000) caught=%d hr=0x%lx out=%p", caught, (unsigned long)a.hr, a.out);
    }

    ID3D11Mod_ *mod = NULL;
    ID3D11ModInst_ *inst = NULL;
    if (fLoad(dxbc, dxbc_len, (void **)&mod) == S_OK && mod &&
        mod->lpVtbl->CreateInstance(mod, "", (void **)&inst) == S_OK && inst && lnk) {
        struct bind_race_ctx rc = { inst, 0 };
        HANDLE th = CreateThread(NULL, 0, bind_race_worker, &rc, 0, NULL);
        int ok_links = 0;
        for (int i = 0; i < 150; i++) {
            ID3DBlob_ *sh = NULL, *msg = NULL;
            if (lnk->lpVtbl->Link(lnk, inst, "main", "ps_4_0", 0, &sh, &msg) == S_OK && sh) {
                ok_links++;
                sh->lpVtbl->Release(sh);
            }
            if (msg) msg->lpVtbl->Release(msg);
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(ok_links == 150, "H13X-7: concurrent Bind* + Link ok=%d/150", ok_links);
        inst->lpVtbl->Release(inst);
    }
    if (mod) mod->lpVtbl->Release(mod);
    if (flg) flg->lpVtbl->Release(flg);
    if (lnk) lnk->lpVtbl->Release(lnk);
}

/* ---- H13X-8: AMD AGS probes, AppCall, retained dx11_ctx, SEH unwind ref cleanup ---- */
static const GUID IID_ID3D11VkExtDevice_  = { 0x8a6e3c42, 0xf74c, 0x45b7, { 0x82, 0x65, 0xa2, 0x31, 0xb6, 0x77, 0xca, 0x17 } };
static const GUID IID_ID3D11VkExtContext_ = { 0xfd0bca13, 0x5cb6, 0x4c3a, { 0x98, 0x7e, 0x47, 0x50, 0xde, 0x2c, 0xa7, 0x91 } };

typedef struct { void **vt; LONG refs; int throw_qi; int throw_depth; int throw_rel; } AgsMock;
static void *g_ags_dev_vt[41], *g_ags_ctx_vt[3], *g_ags_extdev_vt[4], *g_ags_extctx_vt[9];
static AgsMock g_ags_dev = { g_ags_dev_vt, 1, 0, 0, 0 };
static AgsMock g_ags_ctx = { g_ags_ctx_vt, 1, 0, 0, 0 };
static AgsMock g_ags_extdev = { g_ags_extdev_vt, 1, 0, 0, 0 };
static AgsMock g_ags_extctx = { g_ags_extctx_vt, 1, 0, 0, 0 };

static ULONG STDMETHODCALLTYPE ags_mk_ar(AgsMock *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG STDMETHODCALLTYPE ags_mk_rl(AgsMock *m)
{
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_rel) RaiseException(0xE0003344u, 0, 0, NULL);
    return r;
}
static HRESULT STDMETHODCALLTYPE ags_dev_qi(AgsMock *m, REFIID r, void **p)
{
    (void)m;
    if (IsEqualGUID(r, &IID_ID3D11VkExtDevice_)) { InterlockedIncrement(&g_ags_extdev.refs); *p = &g_ags_extdev; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static void STDMETHODCALLTYPE ags_dev_getctx(AgsMock *m, void **out)
{
    (void)m;
    InterlockedIncrement(&g_ags_ctx.refs);
    *out = &g_ags_ctx;
}
static BOOL STDMETHODCALLTYPE ags_extdev_sup(AgsMock *m, UINT e) { (void)m; return e <= 3; }
static HRESULT STDMETHODCALLTYPE ags_ctx_qi(AgsMock *m, REFIID r, void **p)
{
    if (m->throw_qi) RaiseException(0xE0003333u, 0, 0, NULL);
    if (IsEqualGUID(r, &IID_ID3D11VkExtContext_)) { InterlockedIncrement(&g_ags_extctx.refs); *p = &g_ags_extctx; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static void STDMETHODCALLTYPE ags_extctx_depth(AgsMock *m, BOOL en, float mn, float mx)
{
    (void)en; (void)mn; (void)mx;
    if (m->throw_depth) RaiseException(0xE0002222u, 0, 0, NULL);
}
static void STDMETHODCALLTYPE ags_extctx_noop(void) {}

typedef int (__cdecl *pfn_agsInit)(void **, const void *, void *);
typedef int (__cdecl *pfn_agsDeInit)(void *);
typedef int (__cdecl *pfn_agsGetTotalGPUCount)(void *, int *);
typedef int (__cdecl *pfn_agsDX11Init)(void *, void *, unsigned, unsigned *);
typedef int (__cdecl *pfn_agsDX11DeInit)(void *);
typedef int (__cdecl *pfn_agsDX11Create)(void *, const void *, const void *, void *);
typedef int (__cdecl *pfn_agsDX11Destroy)(void *, void *, unsigned *, void *, unsigned *);
typedef int (__cdecl *pfn_agsDX12Destroy)(void *, void *, unsigned *);
typedef int (__cdecl *pfn_agsDX11DepthNew)(void *, void *, int, float, float);

struct ags_call_args {
    int kind;
    void *ctx, *arg1;
    pfn_agsDX11Init fInit;
    pfn_agsDX11Create fCreate;
    pfn_agsDX11Destroy fD11;
    pfn_agsDX12Destroy fD12;
    pfn_agsDX11DepthNew fDepth;
    unsigned out_u;
    int r;
};
static void call_ags_case(void *p)
{
    struct ags_call_args *a = (struct ags_call_args *)p;
    if (a->kind == 0) a->r = a->fInit(a->ctx, a->arg1, 7, &a->out_u);
    else if (a->kind == 1) a->r = a->fD11(a->ctx, a->arg1, &a->out_u, NULL, NULL);
    else if (a->kind == 2) a->r = a->fD12(a->ctx, a->arg1, &a->out_u);
    else if (a->kind == 3) a->r = a->fDepth(a->ctx, a->arg1, 1, 0.2f, 0.8f);
    else if (a->kind == 4) {
        unsigned char cp[64], ret[64];
        memset(cp, 0, sizeof cp); memset(ret, 0, sizeof ret);
        a->r = a->fCreate(a->ctx, cp, NULL, ret);
    }
}

static void test_h13x8_ags(void)
{
#ifdef __x86_64__
    HMODULE h = LoadLibraryA("amd_ags_x64.dll");
#else
    HMODULE h = LoadLibraryA("amd_ags_x86.dll");
#endif
    CHECK(h != NULL, "H13X-8: LoadLibrary amd_ags");
    if (!h) return;

    pfn_agsInit fInit = (pfn_agsInit)GetProcAddress(h, "agsInit");
    pfn_agsDeInit fDeInit = (pfn_agsDeInit)GetProcAddress(h, "agsDeInit");
    pfn_agsGetTotalGPUCount fCount = (pfn_agsGetTotalGPUCount)GetProcAddress(h, "agsGetTotalGPUCount");
    pfn_agsDX11Init fD11Init = (pfn_agsDX11Init)GetProcAddress(h, "agsDriverExtensionsDX11_Init");
    pfn_agsDX11DeInit fD11DeInit = (pfn_agsDX11DeInit)GetProcAddress(h, "agsDriverExtensionsDX11_DeInit");
    pfn_agsDX11Create fD11Create = (pfn_agsDX11Create)GetProcAddress(h, "agsDriverExtensionsDX11_CreateDevice");
    pfn_agsDX11Destroy fD11Destroy = (pfn_agsDX11Destroy)GetProcAddress(h, "agsDriverExtensionsDX11_DestroyDevice");
    pfn_agsDX12Destroy fD12Destroy = (pfn_agsDX12Destroy)GetProcAddress(h, "agsDriverExtensionsDX12_DestroyDevice");
    pfn_agsDX11DepthNew fDepth = (pfn_agsDX11DepthNew)GetProcAddress(h, "agsDriverExtensionsDX11_SetDepthBounds");
    CHECK(fInit && fDeInit && fCount && fD11Init && fD11DeInit && fD11Create && fD11Destroy && fD12Destroy && fDepth, "H13X-8: AGS exports");
    if (!fInit || !fDeInit) return;

    void *ctx = NULL;
    unsigned char gi[64];
    memset(gi, 0, sizeof gi);
    int r = fInit(&ctx, NULL, gi);
    if (r != 0 || !ctx) {
        /* No AMD GPU in environment: skip live-context subchecks gracefully */
        printf("H13X-8: no AMD GPU (agsInit=%d), skipping live AGS context checks\n", r);
        return;
    }

    g_ags_dev_vt[0] = (void *)ags_dev_qi; g_ags_dev_vt[1] = (void *)ags_mk_ar; g_ags_dev_vt[2] = (void *)ags_mk_rl;
    g_ags_dev_vt[40] = (void *)ags_dev_getctx;
    g_ags_ctx_vt[0] = (void *)ags_ctx_qi; g_ags_ctx_vt[1] = (void *)ags_mk_ar; g_ags_ctx_vt[2] = (void *)ags_mk_rl;
    g_ags_extdev_vt[0] = (void *)mk_qi; g_ags_extdev_vt[1] = (void *)ags_mk_ar; g_ags_extdev_vt[2] = (void *)ags_mk_rl;
    g_ags_extdev_vt[3] = (void *)ags_extdev_sup;
    g_ags_extctx_vt[0] = (void *)mk_qi; g_ags_extctx_vt[1] = (void *)ags_mk_ar; g_ags_extctx_vt[2] = (void *)ags_mk_rl;
    for (int i = 3; i < 9; i++) g_ags_extctx_vt[i] = (void *)ags_extctx_noop;
    g_ags_extctx_vt[7] = (void *)ags_extctx_depth;

    struct ags_call_args a = { 0, ctx, (void *)(uintptr_t)0x1000, fD11Init, fD11Create, fD11Destroy, fD12Destroy, fDepth, 0, 0 };
    struct seh_node sn = { 0, 0 };

    /* Bogus COM pointers must return error codes without AV */
    a.kind = 0; a.r = 0;
    int caught = seh_call(call_ags_case, &a, &sn);
    CHECK(!caught && a.r == 2 /* INVALID_ARGS (5.4.1) */, "H13X-8: DX11_Init(0x1000) caught=%d r=%d", caught, a.r);

    a.kind = 1; a.r = 0; sn.asked = 0;
    caught = seh_call(call_ags_case, &a, &sn);
    CHECK(!caught && a.r == 2, "H13X-8: DX11_DestroyDevice(0x1000) caught=%d r=%d", caught, a.r);

    a.kind = 2; a.r = 0; sn.asked = 0;
    caught = seh_call(call_ags_case, &a, &sn);
    CHECK(!caught && a.r == 2, "H13X-8: DX12_DestroyDevice(0x1000) caught=%d r=%d", caught, a.r);

    /* Retain dx11_ctx in DX11_Init until DX11_DeInit */
    g_ags_ctx.refs = 1; g_ags_extdev.refs = 1; g_ags_extctx.refs = 1;
    g_ags_ctx.throw_qi = 0; g_ags_extctx.throw_depth = 0;
    unsigned ext = 0;
    CHECK(fD11Init(ctx, &g_ags_dev, 7, &ext) == 0 && (ext & (1u << 3)), "H13X-8: DX11_Init(mock) ext=0x%x", ext);
    CHECK(g_ags_ctx.refs == 2, "H13X-8: DX11_Init must retain dx11_ctx (refs=%ld, expected 2)", (long)g_ags_ctx.refs);
    CHECK(g_ags_extdev.refs == 1, "H13X-8: DX11_Init released extdev (refs=%ld)", (long)g_ags_extdev.refs);

    /* Bogus dc in SetDepthBounds must return EXT_NOT_SUPPORTED (7 in 5.4.1) without AV */
    a.kind = 3; a.arg1 = (void *)(uintptr_t)0x1000; a.r = 0; sn.asked = 0;
    caught = seh_call(call_ags_case, &a, &sn);
    CHECK(!caught && a.r == 7 /* EXT_NOT_SUPPORTED */, "H13X-8: SetDepthBounds(0x1000) caught=%d r=%d", caught, a.r);

    /* SEH inside SetDepthBoundsTest must NOT leak ID3D11VkExtContext ref */
    g_ags_extctx.throw_depth = 1;
    a.kind = 3; a.arg1 = &g_ags_ctx; sn.asked = 0; sn.code = 0;
    caught = seh_call(call_ags_case, &a, &sn);
    CHECK(caught == 1 && sn.code == 0xE0002222u, "H13X-8: SetDepthBounds SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    CHECK(g_ags_extctx.refs == 1, "H13X-8: extctx ref leaked on SEH (refs=%ld, expected 1)", (long)g_ags_extctx.refs);
    g_ags_extctx.throw_depth = 0;

    /* SEH inside QueryInterface must NOT leak context ref */
    g_ags_ctx.throw_qi = 1;
    a.kind = 3; a.arg1 = &g_ags_ctx; sn.asked = 0; sn.code = 0;
    caught = seh_call(call_ags_case, &a, &sn);
    CHECK(caught == 1 && sn.code == 0xE0003333u, "H13X-8: QI SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    g_ags_ctx.throw_qi = 0;

    /* Normal SetDepthBounds still works cleanly */
    CHECK(fDepth(ctx, &g_ags_ctx, 1, 0.2f, 0.8f) == 0 && g_ags_extctx.refs == 1, "H13X-8: SetDepthBounds post-SEH");

    /* DX11_DeInit releases the retained dx11_ctx ref */
    CHECK(fD11DeInit(ctx) == 0 && g_ags_ctx.refs == 1,
          "H13X-8: DX11_DeInit released dx11_ctx (refs=%ld, expected 1)", (long)g_ags_ctx.refs);

    /* R1-2: DX11_CreateDevice detaches & releases prior dx11_ctx_node BEFORE creating a new device */
    ext = 0;
    CHECK(fD11Init(ctx, &g_ags_dev, 7, &ext) == 0 && g_ags_ctx.refs == 2, "H13X-8 R1-2: re-init dx11_ctx");
    g_ags_ctx.throw_rel = 1;
    a.kind = 4; sn.asked = 0; sn.code = 0;
    caught = seh_call(call_ags_case, &a, &sn);
    g_ags_ctx.throw_rel = 0;
    CHECK(caught == 1 && sn.code == 0xE0003344u && g_ags_ctx.refs == 1,
          "H13X-8 R1-2: CreateDevice detached old_node before create caught=%d code=0x%lx refs=%ld",
          caught, (unsigned long)sn.code, (long)g_ags_ctx.refs);
    CHECK(fDepth(ctx, &g_ags_ctx, 1, 0.2f, 0.8f) == 7 /* EXT_NOT_SUPPORTED */,
          "H13X-8 R1-2: dx11 state cleanly cleared after old_node SEH");

    CHECK(fDeInit(ctx) == 0, "H13X-8: agsDeInit");
    int cnt = 0;
    CHECK(fCount(ctx, &cnt) == 2 /* INVALID_ARGS */, "H13X-8: context unregistered after agsDeInit");
}

/* ---- H13X-20: amdxc64 device_wmma_fp8 SEH unwind & AppCall (x64 only) ---- */
#ifdef __x86_64__
static const GUID IID_IAmdExtFfxApi_   = { 0xb58d6601, 0x7401, 0x4234, { 0x81, 0x80, 0x6f, 0xeb, 0xfc, 0x0e, 0x48, 0x4c } };
static const GUID IID_ID3D12DeviceExt3_ = { 0x3aefa75c, 0xc9f3, 0x4b7f, { 0xa1, 0x80, 0x5d, 0xf6, 0x95, 0xd0, 0x83, 0xbf } };

static void *g_d12_dev_vt[3], *g_d12_ext3_vt[18];
static AgsMock g_d12_dev = { g_d12_dev_vt, 1, 0, 0, 0 };
static AgsMock g_d12_ext3 = { g_d12_ext3_vt, 1, 0, 0, 0 };

static HRESULT STDMETHODCALLTYPE d12_dev_qi(AgsMock *m, REFIID r, void **p)
{
    (void)m;
    if (IsEqualGUID(r, &IID_ID3D12DeviceExt3_)) { InterlockedIncrement(&g_d12_ext3.refs); *p = &g_d12_ext3; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static BOOL STDMETHODCALLTYPE d12_ext3_sup(AgsMock *m, UINT ext)
{
    (void)ext;
    if (m->throw_depth) RaiseException(0xE0004444u, 0, 0, NULL);
    return TRUE;
}
typedef HRESULT (__cdecl *pfn_AmdExtCreate)(void *, const GUID *, void **);
struct amdxc_args { pfn_AmdExtCreate fn; void *outer; const GUID *iid; void *out; HRESULT hr; };
static void call_amdxc(void *p) { struct amdxc_args *a = (struct amdxc_args *)p; a->hr = a->fn(a->outer, a->iid, &a->out); }

static void test_h13x20_amdxc(void)
{
    HMODULE h = LoadLibraryA("amdxc64.dll");
    if (!h) { printf("H13X-20: amdxc64.dll not loaded (no AMD GPU), skipping\n"); return; }
    pfn_AmdExtCreate fCreate = (pfn_AmdExtCreate)GetProcAddress(h, "AmdExtD3DCreateInterface");
    CHECK(fCreate != NULL, "H13X-20: AmdExtD3DCreateInterface");
    if (!fCreate) return;

    g_d12_dev_vt[0] = (void *)d12_dev_qi; g_d12_dev_vt[1] = (void *)ags_mk_ar; g_d12_dev_vt[2] = (void *)ags_mk_rl;
    g_d12_ext3_vt[0] = (void *)mk_qi; g_d12_ext3_vt[1] = (void *)ags_mk_ar; g_d12_ext3_vt[2] = (void *)ags_mk_rl;
    g_d12_ext3_vt[16] = (void *)d12_ext3_sup;

    g_d12_ext3.refs = 1; g_d12_ext3.throw_depth = 1;
    struct seh_node sn = { 0, 0 };
    struct amdxc_args a = { fCreate, &g_d12_dev, &IID_IAmdExtFfxApi_, NULL, S_OK };
    int caught = seh_call(call_amdxc, &a, &sn);
    CHECK(caught == 1 && sn.code == 0xE0004444u, "H13X-20: device_wmma_fp8 SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    CHECK(g_d12_ext3.refs == 1, "H13X-20: ID3D12DeviceExt3 ref leaked on SEH (refs=%ld, expected 1)", (long)g_d12_ext3.refs);
}
#endif

/* ---- H13X-17: DirectML VALUE_SCALE_2D ChannelCount cap + RecordDispatch SEH unwind ---- */
static const GUID IID_IDMLDevice_ = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f } };

typedef struct { UINT32 Type; const void *Desc; } DML_TENSOR_DESC_;
typedef struct {
    UINT32 DataType, Flags, DimensionCount;
    const UINT32 *Sizes;
    const UINT32 *Strides;
    UINT64 TotalTensorSizeInBytes;
    UINT32 GuaranteedBaseOffsetAlignment;
} DML_BUFFER_TENSOR_DESC_;
typedef struct { UINT32 Type; const void *Desc; } DML_OPERATOR_DESC_;
typedef struct { const DML_TENSOR_DESC_ *ATensor, *BTensor, *OutputTensor; } DML_ADD_DESC_;
typedef struct {
    const DML_TENSOR_DESC_ *InputTensor, *OutputTensor;
    float Scale;
    UINT32 ChannelCount;
    const float *Bias;
} DML_VALUE_SCALE_2D_DESC_;
typedef struct { void *Dispatchable; UINT64 CpuDesc; UINT64 GpuDesc; UINT32 SizeInDescriptors; } DML_BT_DESC_;
typedef struct { UINT32 Type; const void *Desc; } DML_BINDING_DESC_;
typedef struct { void *Buffer; UINT64 Offset; UINT64 SizeInBytes; } DML_BUFFER_BINDING_;
typedef struct { SIZE_T Begin; SIZE_T End; } D3D12_RANGE_;

typedef struct IDMLDev_ IDMLDev_;
typedef struct IDMLDevVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDMLDev_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDMLDev_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDMLDev_ *);
    void *pad[4]; /* GetPrivateData, SetPrivateData, SetPrivateDataInterface, SetName */
    HRESULT (STDMETHODCALLTYPE *CheckFeatureSupport)(IDMLDev_ *, UINT32, UINT32, const void *, UINT32, void *);
    HRESULT (STDMETHODCALLTYPE *CreateOperator)(IDMLDev_ *, const DML_OPERATOR_DESC_ *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CompileOperator)(IDMLDev_ *, void *, UINT32, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CreateOperatorInitializer)(IDMLDev_ *, UINT32, void *const *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CreateCommandRecorder)(IDMLDev_ *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CreateBindingTable)(IDMLDev_ *, const DML_BT_DESC_ *, REFIID, void **);
} IDMLDevVtbl_;
struct IDMLDev_ { const IDMLDevVtbl_ *lpVtbl; };

typedef struct IDMLBT_ IDMLBT_;
typedef struct IDMLBTVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDMLBT_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDMLBT_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDMLBT_ *);
    void *pad[5];
    void    (STDMETHODCALLTYPE *BindInputs)(IDMLBT_ *, UINT32, const DML_BINDING_DESC_ *);
    void    (STDMETHODCALLTYPE *BindOutputs)(IDMLBT_ *, UINT32, const DML_BINDING_DESC_ *);
} IDMLBTVtbl_;
struct IDMLBT_ { const IDMLBTVtbl_ *lpVtbl; };

typedef struct IDMLRec_ IDMLRec_;
typedef struct IDMLRecVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDMLRec_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDMLRec_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDMLRec_ *);
    void *pad[5];
    void    (STDMETHODCALLTYPE *RecordDispatch)(IDMLRec_ *, void *, void *, void *);
} IDMLRecVtbl_;
struct IDMLRec_ { const IDMLRecVtbl_ *lpVtbl; };

static const GUID IID_IDMLOperator_         = { 0x26caae7a, 0x3081, 0x4633, { 0x95, 0x81, 0x22, 0x6f, 0xbe, 0x57, 0x69, 0x4d } };
static const GUID IID_IDMLCompiledOperator_ = { 0x6b15e56a, 0xbf5c, 0x4902, { 0x92, 0xd8, 0xda, 0x3a, 0x65, 0x0a, 0xfe, 0xa4 } };
static const GUID IID_IDMLBindingTable_     = { 0x29c687dc, 0xde74, 0x4e3b, { 0xab, 0x00, 0x11, 0x68, 0xf2, 0xfc, 0x3c, 0xfc } };
static const GUID IID_IDMLCommandRecorder_  = { 0xe6857a76, 0x2e3e, 0x4fdd, { 0xbf, 0xf4, 0x5d, 0x2b, 0xa1, 0x0f, 0xb4, 0x53 } };

typedef struct {
    void **vt;
    LONG refs;
    int map_cnt, unmap_cnt;
    int throw_on_map;
    int throw_on_unmap;
    float data[4];
} DmlMockRes;

static const GUID IID_ID3D12Device_dml_ = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static void *g_dml_res_vt[10], *g_dml_dummy_vt[4], *g_dml_dev_vt[4];
static struct { void **vt; } g_dml_d12dev = { g_dml_dev_vt }, g_dml_cmdlist = { g_dml_dummy_vt };
static HRESULT STDMETHODCALLTYPE dml_d12dev_qi(void *o, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_ID3D12Device_dml_) || IsEqualGUID(r, &IID_IUnknown)) { *p = o; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE dml_res_ar(DmlMockRes *r) { return (ULONG)InterlockedIncrement(&r->refs); }
static ULONG STDMETHODCALLTYPE dml_res_rl(DmlMockRes *r) { return (ULONG)InterlockedDecrement(&r->refs); }
static HRESULT STDMETHODCALLTYPE dml_res_map(DmlMockRes *r, UINT32 sub, const D3D12_RANGE_ *rng, void **out)
{
    (void)sub; (void)rng;
    if (r->throw_on_map) RaiseException(0xE0005678u, 0, 0, NULL);
    r->map_cnt++;
    *out = r->data;
    return S_OK;
}
static void STDMETHODCALLTYPE dml_res_unmap(DmlMockRes *r, UINT32 sub, const D3D12_RANGE_ *rng)
{
    (void)sub; (void)rng;
    r->unmap_cnt++;
    if (r->throw_on_unmap) RaiseException(0xE0005679u, 0, 0, NULL);
}
static void STDMETHODCALLTYPE dml_res_pad(void) {}

struct rec_disp_args { IDMLRec_ *rec; void *cmd; void *op; void *bt; };
static void call_rec_disp(void *p) { struct rec_disp_args *a = (struct rec_disp_args *)p; a->rec->lpVtbl->RecordDispatch(a->rec, a->cmd, a->op, a->bt); }

typedef HRESULT (WINAPI *pfn_DMLCreateDevice)(void *, UINT32, REFIID, void **);

static void test_h13x17_directml(void)
{
    HMODULE hdml = LoadLibraryA("DirectML.dll");
    CHECK(hdml != NULL, "H13X-17: LoadLibrary DirectML.dll");
    if (!hdml) return;
    pfn_DMLCreateDevice fCreate = (pfn_DMLCreateDevice)GetProcAddress(hdml, "DMLCreateDevice");
    CHECK(fCreate != NULL, "H13X-17: DMLCreateDevice");
    if (!fCreate) return;

    g_dml_dummy_vt[0] = (void *)mk_qi; g_dml_dummy_vt[1] = (void *)mk_ar; g_dml_dummy_vt[2] = (void *)mk_rl;
    g_dml_dev_vt[0] = (void *)dml_d12dev_qi; g_dml_dev_vt[1] = (void *)mk_ar; g_dml_dev_vt[2] = (void *)mk_rl;
    g_dml_res_vt[0] = (void *)mk_qi; g_dml_res_vt[1] = (void *)dml_res_ar; g_dml_res_vt[2] = (void *)dml_res_rl;
    for (int i = 3; i < 8; i++) g_dml_res_vt[i] = (void *)dml_res_pad;
    g_dml_res_vt[8] = (void *)dml_res_map;
    g_dml_res_vt[9] = (void *)dml_res_unmap;

    IDMLDev_ *dev = NULL;
    CHECK(fCreate(&g_dml_d12dev, 0, &IID_IDMLDevice_, (void **)&dev) == S_OK && dev, "H13X-17: DMLCreateDevice");
    if (!dev) return;

    /* Part 1: VALUE_SCALE_2D ChannelCount cap */
    UINT32 sizes4[4] = { 1, 2, 1, 2 };
    DML_BUFFER_TENSOR_DESC_ btd = { 1 /* FLOAT32 */, 0, 4, sizes4, NULL, 16, 0 };
    DML_TENSOR_DESC_ td = { 1 /* BUFFER */, &btd };

    float *big_bias = (float *)VirtualAlloc(NULL, 262144 * sizeof(float), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big_bias != NULL, "H13X-17: VirtualAlloc big_bias");
    if (big_bias) {
        DML_VALUE_SCALE_2D_DESC_ vs = { &td, &td, 1.0f, 262144u, big_bias };
        DML_OPERATOR_DESC_ od = { 65 /* DML_OP_VALUE_SCALE_2D */, &vs };
        void *op = NULL;
        HRESULT hr = dev->lpVtbl->CreateOperator(dev, &od, &IID_IDMLOperator_, &op);
        CHECK(hr == E_INVALIDARG && op == NULL, "H13X-17: VALUE_SCALE_2D ChannelCount=262144 rejected hr=0x%lx", (unsigned long)hr);
        if (op) ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);
        VirtualFree(big_bias, 0, MEM_RELEASE);
    }
    {
        DML_VALUE_SCALE_2D_DESC_ vs = { &td, &td, 1.0f, 0x10000000u, NULL };
        DML_OPERATOR_DESC_ od = { 65 /* DML_OP_VALUE_SCALE_2D */, &vs };
        void *op = NULL;
        HRESULT hr = dev->lpVtbl->CreateOperator(dev, &od, &IID_IDMLOperator_, &op);
        CHECK(hr == E_INVALIDARG && op == NULL, "H13X-17: VALUE_SCALE_2D ChannelCount=0x10000000 rejected hr=0x%lx", (unsigned long)hr);
        if (op) ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);
    }

    /* Part 2: RecordDispatch SEH unwind unmaps res0 and does not leak COM refs */
    DML_ADD_DESC_ add_d = { &td, &td, &td };
    DML_OPERATOR_DESC_ add_od = { 4 /* DML_OP_ELEMENT_WISE_ADD */, &add_d };
    IUnknown *op = NULL, *cop = NULL;
    IDMLBT_ *bt = NULL;
    IDMLRec_ *rec = NULL;
    CHECK(dev->lpVtbl->CreateOperator(dev, &add_od, &IID_IDMLOperator_, (void **)&op) == S_OK && op, "H13X-17: CreateOperator(ADD)");
    if (op) CHECK(dev->lpVtbl->CompileOperator(dev, op, 0, &IID_IDMLCompiledOperator_, (void **)&cop) == S_OK && cop, "H13X-17: CompileOperator");
    DML_BT_DESC_ btdesc = { cop, 0, 0, 4 };
    if (cop) CHECK(dev->lpVtbl->CreateBindingTable(dev, &btdesc, &IID_IDMLBindingTable_, (void **)&bt) == S_OK && bt, "H13X-17: CreateBindingTable");
    CHECK(dev->lpVtbl->CreateCommandRecorder(dev, &IID_IDMLCommandRecorder_, (void **)&rec) == S_OK && rec, "H13X-17: CreateCommandRecorder");

    if (cop && bt && rec) {
        DmlMockRes r0 = { g_dml_res_vt, 1, 0, 0, 0, 0, { 1, 2, 3, 4 } };
        DmlMockRes r1 = { g_dml_res_vt, 1, 0, 0, 1, 0, { 5, 6, 7, 8 } };
        DmlMockRes ro = { g_dml_res_vt, 1, 0, 0, 0, 0, { 0, 0, 0, 0 } };
        DML_BUFFER_BINDING_ bb_in[2] = { { &r0, 0, 16 }, { &r1, 0, 16 } };
        DML_BINDING_DESC_ bd_in[2] = { { 1, &bb_in[0] }, { 1, &bb_in[1] } };
        DML_BUFFER_BINDING_ bb_out = { &ro, 0, 16 };
        DML_BINDING_DESC_ bd_out = { 1, &bb_out };
        bt->lpVtbl->BindInputs(bt, 2, bd_in);
        bt->lpVtbl->BindOutputs(bt, 1, &bd_out);

        LONG r0_refs_before = r0.refs;
        LONG r1_refs_before = r1.refs;
        struct seh_node sn = { 0, 0 };
        struct rec_disp_args ra = { rec, &g_dml_cmdlist, cop, bt };
        int caught = seh_call(call_rec_disp, &ra, &sn);
        CHECK(caught == 1 && sn.code == 0xE0005678u,
              "H13X-17: RecordDispatch SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        CHECK(r0.map_cnt == 1 && r0.unmap_cnt == 1,
              "H13X-17: r0 map=%d unmap=%d (expected 1/1)", r0.map_cnt, r0.unmap_cnt);
        CHECK(r0.refs == r0_refs_before,
              "H13X-17: r0 refcount leaked on SEH (%ld vs %ld)", (long)r0.refs, (long)r0_refs_before);
        CHECK(r1.refs == r1_refs_before,
              "H13X-17: r1 refcount leaked on SEH (%ld vs %ld)", (long)r1.refs, (long)r1_refs_before);

        /* R1-1: SEH inside ro->Unmap() during normal cleanup must still unmap r0/r1 and free DispatchState */
        r0.map_cnt = r0.unmap_cnt = 0;
        r1.map_cnt = r1.unmap_cnt = 0; r1.throw_on_map = 0;
        ro.map_cnt = ro.unmap_cnt = 0; ro.throw_on_unmap = 1;
        LONG ro_refs_before = ro.refs;
        sn.asked = 0; sn.code = 0;
        caught = seh_call(call_rec_disp, &ra, &sn);
        CHECK(caught == 1 && sn.code == 0xE0005679u,
              "H13X-17 R1-1: Unmap SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        CHECK(r0.map_cnt == 1 && r0.unmap_cnt == 1 && r1.map_cnt == 1 && r1.unmap_cnt == 1 && ro.map_cnt == 1 && ro.unmap_cnt == 1,
              "H13X-17 R1-1: unmap counts r0=%d/%d r1=%d/%d ro=%d/%d",
              r0.map_cnt, r0.unmap_cnt, r1.map_cnt, r1.unmap_cnt, ro.map_cnt, ro.unmap_cnt);
        CHECK(r0.refs == r0_refs_before && r1.refs == r1_refs_before && ro.refs == ro_refs_before,
              "H13X-17 R1-1: refcounts balanced r0=%ld/%ld r1=%ld/%ld ro=%ld/%ld",
              (long)r0.refs, (long)r0_refs_before, (long)r1.refs, (long)r1_refs_before, (long)ro.refs, (long)ro_refs_before);
    }

    if (rec) rec->lpVtbl->Release(rec);
    if (bt) bt->lpVtbl->Release(bt);
    if (cop) cop->lpVtbl->Release(cop);
    if (op) op->lpVtbl->Release(op);
    dev->lpVtbl->Release(dev);
}

int main(void)
{
    HMODULE d47 = LoadLibraryA("d3dcompiler_47.dll");
    HMODULE d46 = LoadLibraryA("d3dcompiler_46.dll");
    CHECK(d47 != NULL, "LoadLibrary d3dcompiler_47.dll");
    unsigned char min_dxbc[64];
    SIZE_T min_len = build_min_dxbc(min_dxbc, sizeof min_dxbc);
    if (d47) {
        test_h13x5(d47, d46, min_dxbc, min_len);
        test_h13x6(d47, min_dxbc, min_len);
        test_h13x22(d47, min_dxbc, min_len);
        test_h13x7(d47, min_dxbc, min_len);
    }
    test_h13x8_ags();
#ifdef __x86_64__
    test_h13x20_amdxc();
#endif
    test_h13x17_directml();

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W6C2_D3DC_GPU_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W6C2_D3DC_GPU_1440 OK\n");
    return 0;
}

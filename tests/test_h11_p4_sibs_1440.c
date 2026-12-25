/*
 * Regression tests for Hunt-11/12 P4 siblings:
 *   - H11C-9-SIB64:  x64 cxx_eh64.cpp tmark stack + UnwindUndo (longjmp out of _set_se_translator,
 *                    nested SEH-to-C++ catch preserving outer tmark, destructor longjmp processing_throw)
 *   - H12K-19-SIB1:  ntdll!RtlIsApiSetImplemented safe guest string probing (NULL/unmapped/PAGE_NOACCESS/straddling)
 *   - H12S-4-SIB1:   fontsub!CreateFontPackage & t2embed callbacks executability check, AppCall, output probe
 *   - H12S-4-SIB2:   icmui!SetupColorMatchingW callback executability check & AppCall
 *   - H12G-25-SIB:   gdiplus_draw.cpp concurrent first-use gdi() initialization via pthread_once
 */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================== H11C-9-SIB64 (x64) */
#ifdef __x86_64__
struct fh3_unwind_info { int prev; UINT handler; };
struct fh3_catchblock { UINT flags; UINT type_info; int offset; UINT handler; UINT frame; };
struct fh3_tryblock { int start_level, end_level, catch_level; UINT catchblock_count; UINT catchblock; };
struct fh3_ipmap { UINT ip; int state; };
struct fh3_descr {
    UINT magic, unwind_count, unwind_table, tryblock_count, tryblock;
    UINT ipmap_count, ipmap;
    int unwind_help;
    UINT expect_list, flags;
};

struct x64_type_info { const void *vtable; char *name; char mangled[16]; };
struct x64_this_off { int this_offset, vbase_descr, vbase_offset; };
struct x64_cxx_type { UINT flags; UINT type_info; struct x64_this_off offsets; UINT size; UINT copy_ctor; };
struct x64_cxx_type_tbl { UINT count; UINT info[1]; };
struct x64_cxx_exc { UINT flags; UINT destructor; UINT custom_handler; UINT type_info_table; };

typedef void (__cdecl *se_trans_fn)(unsigned, EXCEPTION_POINTERS *);
typedef se_trans_fn (__cdecl *set_se_trans_fn)(se_trans_fn);
typedef void (__cdecl *term_fn)(void);
typedef term_fn (__cdecl *set_term_fn)(term_fn);
typedef void (__cdecl *cxx_throw_fn)(void *, const void *);
typedef int (__cdecl *uncaught_fn)(void);

static cxx_throw_fn g_cxx_throw;
static uncaught_fn g_uncaught;
static BYTE *g_eh_base;
static void (*g_stub_outer)(void (*)(void));
static void (*g_stub_inner)(void (*)(void));
static void (*g_stub_dtor)(void (*)(void));
static void *g_inner_cont;
static struct x64_type_info g_mod_ti = { NULL, NULL, ".H" };
static struct x64_cxx_type g_mod_ct;
static struct x64_cxx_type_tbl g_mod_tbl;
static struct x64_cxx_exc g_mod_exc;
static const struct x64_cxx_exc *g_dummy_exc;

static jmp_buf g_jb_main;
static jmp_buf g_jb_dtor_inner;
static jmp_buf g_jb_dtor_outer;
static volatile int g_tr_calls, g_tr_term, g_tr_inner_caught, g_tr_reentered, g_dtor_ran;

static void __cdecl on_terminate_64(void)
{
    g_tr_term++;
    longjmp(g_jb_main, 99);
}

static void *on_inner_catch(void)
{
    g_tr_inner_caught++;
    return g_inner_cont;
}

static void on_dtor_jump(void)
{
    g_dtor_ran++;
    longjmp(g_jb_dtor_outer, 1);
}

static void raise_02(void) { RaiseException(0xE0009002u, 0, 0, NULL); }
static void raise_03(void) { RaiseException(0xE0009003u, 0, 0, NULL); }
static void raise_04(void) { RaiseException(0xE0009004u, 0, 0, NULL); }
static void do_dtor_inner_lj(void) { longjmp(g_jb_dtor_inner, 1); }

static void __cdecl trans_lj_64(unsigned code, EXCEPTION_POINTERS *ep)
{
    (void)ep;
    if (code == 0xE0009002u) {
        g_tr_calls++;
        longjmp(g_jb_main, g_tr_calls);
    }
}

static void __cdecl trans_nested_64(unsigned code, EXCEPTION_POINTERS *ep)
{
    (void)ep;
    if (code == 0xE0009003u) {
        g_stub_inner(raise_04);
        /* Inner catch finished; outer tmark MUST still protect outer frame! */
        RaiseException(0xE0009005u, 0, 0, NULL);
    } else if (code == 0xE0009004u) {
        int val = 42;
        g_cxx_throw(&val, g_dummy_exc);
    } else if (code == 0xE0009005u) {
        /* Must NEVER re-enter translator: outer mark should call terminate()! */
        g_tr_reentered++;
        longjmp(g_jb_main, 88);
    }
}

static size_t emit_wrapper_stub(BYTE *p, size_t *cont_off_out)
{
    /* sub $0x38, %rsp (4 bytes prolog); movl $-2, 0x20(%rsp); movl $-1, 0x24(%rsp); call *%rcx; nop (keeps return addr out of epilog!); add $0x38, %rsp; ret */
    static const BYTE code[] = {
        0x48, 0x83, 0xEC, 0x38,
        0xC7, 0x44, 0x24, 0x20, 0xFE, 0xFF, 0xFF, 0xFF,
        0xC7, 0x44, 0x24, 0x24, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xD1,
        0x90,
        0x48, 0x83, 0xC4, 0x38,
        0xC3
    };
    memcpy(p, code, sizeof code);
    if (cont_off_out) *cont_off_out = 23; /* add $0x38, %rsp; ret */
    return sizeof code;
}

static size_t emit_jmp_abs(BYTE *p, const void *target)
{
    /* movabs $target, %rax; jmp *%rax */
    p[0] = 0x48; p[1] = 0xB8;
    memcpy(p + 2, &target, 8);
    p[10] = 0xFF; p[11] = 0xE0;
    return 12;
}

static size_t emit_call_abs_ret(BYTE *p, const void *target)
{
    /* sub $0x28, %rsp; movabs $target, %rax; call *%rax; add $0x28, %rsp; ret */
    p[0] = 0x48; p[1] = 0x83; p[2] = 0xEC; p[3] = 0x28;
    p[4] = 0x48; p[5] = 0xB8;
    memcpy(p + 6, &target, 8);
    p[14] = 0xFF; p[15] = 0xD0;
    p[16] = 0x48; p[17] = 0x83; p[18] = 0xC4; p[19] = 0x28;
    p[20] = 0xC3;
    return 21;
}

static void write_unwind_info(BYTE *ui, UINT handler_rva, UINT descr_rva)
{
    /* UNWIND_INFO: Version=1, Flags=UNW_FLAG_EHANDLER|UNW_FLAG_UHANDLER (3), Prolog=4, Codes=1, FrameReg=0 */
    ui[0] = (BYTE)(1 | (3 << 3));
    ui[1] = 4;  /* SizeOfProlog */
    ui[2] = 1;  /* CountOfCodes */
    ui[3] = 0;  /* FrameRegister/Offset */
    /* UNWIND_CODE: CodeOffset=4, UnwindOp=2 (UWOP_ALLOC_SMALL), OpInfo=6 ((6+1)*8 = 0x38) */
    ui[4] = 4;
    ui[5] = (BYTE)((6 << 4) | 2);
    /* 1-code padding to 4-byte boundary */
    ui[6] = 0;
    ui[7] = 0;
    memcpy(ui + 8, &handler_rva, 4);
    memcpy(ui + 12, &descr_rva, 4);
}

static void test_h11c9_sib64(void)
{
    HMODULE ms = GetModuleHandleA("msvcrt.dll");
    if (!ms) ms = LoadLibraryA("msvcrt.dll");
    CHECK(ms != NULL, "msvcrt.dll loaded");
    if (!ms) return;

    set_se_trans_fn set_trans = (set_se_trans_fn)(void *)GetProcAddress(ms, "_set_se_translator");
    set_term_fn set_term = (set_term_fn)(void *)GetProcAddress(ms, "set_terminate");
    void *fh3 = (void *)GetProcAddress(ms, "__CxxFrameHandler3");
    g_cxx_throw = (cxx_throw_fn)(void *)GetProcAddress(ms, "_CxxThrowException");
    g_uncaught = (uncaught_fn)(void *)GetProcAddress(ms, "__uncaught_exceptions");
    CHECK(set_trans && set_term && fh3 && g_cxx_throw && g_uncaught, "msvcrt EH64 exports");
    if (!set_trans || !set_term || !fh3 || !g_cxx_throw || !g_uncaught) return;

    g_eh_base = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(g_eh_base != NULL, "VirtualAlloc EH block");
    if (!g_eh_base) return;

    size_t inner_cont_rel = 0;
    const UINT off_outer = 0x000, off_inner = 0x040, off_dtor = 0x080;
    const UINT off_catch = 0x0C0, off_dtor_fn = 0x100, off_fh3_jmp = 0x140;
    size_t len_outer = emit_wrapper_stub(g_eh_base + off_outer, NULL);
    size_t len_inner = emit_wrapper_stub(g_eh_base + off_inner, &inner_cont_rel);
    size_t len_dtor  = emit_wrapper_stub(g_eh_base + off_dtor, NULL);
    emit_call_abs_ret(g_eh_base + off_catch, (const void *)on_inner_catch);
    emit_call_abs_ret(g_eh_base + off_dtor_fn, (const void *)on_dtor_jump);
    emit_jmp_abs(g_eh_base + off_fh3_jmp, fh3);

    g_stub_outer = (void (*)(void (*)(void)))(g_eh_base + off_outer);
    g_stub_inner = (void (*)(void (*)(void)))(g_eh_base + off_inner);
    g_stub_dtor  = (void (*)(void (*)(void)))(g_eh_base + off_dtor);
    g_inner_cont = g_eh_base + off_inner + inner_cont_rel;

    /* C++ exception metadata inside our PE module so _CxxThrowException resolves mod_base != 0 */
    uintptr_t mod_base = (uintptr_t)GetModuleHandleA(NULL);
    g_mod_ct.flags = 1;
    g_mod_ct.type_info = (UINT)((uintptr_t)&g_mod_ti - mod_base);
    g_mod_ct.offsets.vbase_descr = -1;
    g_mod_ct.size = sizeof(int);
    g_mod_tbl.count = 1;
    g_mod_tbl.info[0] = (UINT)((uintptr_t)&g_mod_ct - mod_base);
    g_mod_exc.type_info_table = (UINT)((uintptr_t)&g_mod_tbl - mod_base);
    g_dummy_exc = &g_mod_exc;

    /* Type info inside g_eh_base for outer FH3 typed catch(.X) that never matches .H */
    const UINT off_ti = 0x200;
    struct x64_type_info *ti = (struct x64_type_info *)(g_eh_base + off_ti);
    strcpy(ti->mangled, ".X");

    /* Shared no-op unwind_table[0] = { prev=-1, handler=0 } for state 0 in outer/inner FH3 frames */
    const UINT off_noop_uw = 0x2F0;
    struct fh3_unwind_info *nuw = (struct fh3_unwind_info *)(g_eh_base + off_noop_uw);
    nuw->prev = -1; nuw->handler = 0;

    /* Outer FH3 descriptor: tryblock with typed catch(.H) so SEH invokes translator but does not match catch */
    const UINT off_outer_cb = 0x300, off_outer_tb = 0x340, off_outer_ip = 0x380, off_outer_desc = 0x3C0;
    struct fh3_catchblock *ocb = (struct fh3_catchblock *)(g_eh_base + off_outer_cb);
    ocb->type_info = off_ti; ocb->handler = off_catch;
    struct fh3_tryblock *otb = (struct fh3_tryblock *)(g_eh_base + off_outer_tb);
    otb->start_level = 0; otb->end_level = 0; otb->catch_level = 1; otb->catchblock_count = 1; otb->catchblock = off_outer_cb;
    struct fh3_ipmap *oip = (struct fh3_ipmap *)(g_eh_base + off_outer_ip);
    oip->ip = off_outer; oip->state = 0;
    struct fh3_descr *od = (struct fh3_descr *)(g_eh_base + off_outer_desc);
    od->magic = 0x19930522u; od->unwind_count = 1; od->unwind_table = off_noop_uw;
    od->tryblock_count = 1; od->tryblock = off_outer_tb;
    od->ipmap_count = 1; od->ipmap = off_outer_ip; od->unwind_help = 0x20; od->flags = 0;

    /* Inner FH3 descriptor: tryblock with catch(...) matching translated C++ exception */
    const UINT off_inner_cb = 0x400, off_inner_tb = 0x440, off_inner_ip = 0x480, off_inner_desc = 0x4C0;
    struct fh3_catchblock *icb = (struct fh3_catchblock *)(g_eh_base + off_inner_cb);
    icb->type_info = 0; icb->handler = off_catch;
    struct fh3_tryblock *itb = (struct fh3_tryblock *)(g_eh_base + off_inner_tb);
    itb->start_level = 0; itb->end_level = 0; itb->catch_level = 1; itb->catchblock_count = 1; itb->catchblock = off_inner_cb;
    struct fh3_ipmap *iip = (struct fh3_ipmap *)(g_eh_base + off_inner_ip);
    iip->ip = off_inner; iip->state = 0;
    struct fh3_descr *id = (struct fh3_descr *)(g_eh_base + off_inner_desc);
    id->magic = 0x19930522u; id->unwind_count = 1; id->unwind_table = off_noop_uw;
    id->tryblock_count = 1; id->tryblock = off_inner_tb;
    id->ipmap_count = 1; id->ipmap = off_inner_ip; id->unwind_help = 0x20; id->flags = 0;

    /* Dtor FH3 descriptor: 1 unwind entry whose destructor longjmps out */
    const UINT off_dtor_uw = 0x500, off_dtor_ip = 0x540, off_dtor_desc = 0x580;
    struct fh3_unwind_info *duw = (struct fh3_unwind_info *)(g_eh_base + off_dtor_uw);
    duw->prev = -1; duw->handler = off_dtor_fn;
    struct fh3_ipmap *dip = (struct fh3_ipmap *)(g_eh_base + off_dtor_ip);
    dip->ip = off_dtor; dip->state = 0;
    struct fh3_descr *dd = (struct fh3_descr *)(g_eh_base + off_dtor_desc);
    dd->magic = 0x19930522u; dd->unwind_count = 1; dd->unwind_table = off_dtor_uw;
    dd->ipmap_count = 1; dd->ipmap = off_dtor_ip; dd->unwind_help = 0x20; dd->flags = 0;

    /* UNWIND_INFO blocks & RUNTIME_FUNCTION table */
    const UINT off_ui_outer = 0x600, off_ui_inner = 0x620, off_ui_dtor = 0x640;
    write_unwind_info(g_eh_base + off_ui_outer, off_fh3_jmp, off_outer_desc);
    write_unwind_info(g_eh_base + off_ui_inner, off_fh3_jmp, off_inner_desc);
    write_unwind_info(g_eh_base + off_ui_dtor,  off_fh3_jmp, off_dtor_desc);

    RUNTIME_FUNCTION *rfs = (RUNTIME_FUNCTION *)(g_eh_base + 0x700);
    rfs[0].BeginAddress = off_outer; rfs[0].EndAddress = off_outer + (DWORD)len_outer; rfs[0].UnwindData = off_ui_outer;
    rfs[1].BeginAddress = off_inner; rfs[1].EndAddress = off_inner + (DWORD)len_inner; rfs[1].UnwindData = off_ui_inner;
    rfs[2].BeginAddress = off_dtor;  rfs[2].EndAddress = off_dtor  + (DWORD)len_dtor;  rfs[2].UnwindData = off_ui_dtor;
    BOOLEAN added = RtlAddFunctionTable(rfs, 3, (DWORD64)g_eh_base);
    CHECK(added != 0, "RtlAddFunctionTable succeeded");
    if (!added) { VirtualFree(g_eh_base, 0, MEM_RELEASE); return; }

    term_fn prev_term = set_term(on_terminate_64);
    se_trans_fn prev_tr = set_trans(trans_lj_64);

    /* 1A: longjmp out of _set_se_translator must pop tmark (2nd raise must NOT hit stale tmark -> terminate) */
    g_tr_calls = 0; g_tr_term = 0;
    int lj = setjmp(g_jb_main);
    if (lj == 0) {
        g_stub_outer(raise_02);
    } else if (lj == 1) {
        g_stub_outer(raise_02);
    }
    CHECK(lj == 2 && g_tr_calls == 2 && g_tr_term == 0,
          "H11C-9-SIB64 1A longjmp out of translator: lj=%d calls=%d term=%d", lj, g_tr_calls, g_tr_term);

    /* 1B: nested SEH-to-C++ catch inside translator must NOT clobber outer tmark */
    set_trans(trans_nested_64);
    g_tr_term = 0; g_tr_inner_caught = 0; g_tr_reentered = 0;
    lj = setjmp(g_jb_main);
    if (lj == 0) {
        g_stub_outer(raise_03);
    }
    CHECK(lj == 99 && g_tr_inner_caught == 1 && g_tr_term == 1 && g_tr_reentered == 0,
          "H11C-9-SIB64 1B nested translator catch: lj=%d inner=%d term=%d reentered=%d",
          lj, g_tr_inner_caught, g_tr_term, g_tr_reentered);

    set_trans(prev_tr);
    set_term(prev_term);

    /* 1C: longjmp out of local_unwind3 destructor must NOT leak __uncaught_exceptions() */
    g_dtor_ran = 0;
    int before_uc = g_uncaught();
    if (setjmp(g_jb_dtor_outer) == 0) {
        if (setjmp(g_jb_dtor_inner) == 0) {
            g_stub_dtor(do_dtor_inner_lj);
        }
    }
    int after_uc = g_uncaught();
    CHECK(g_dtor_ran == 1 && before_uc == 0 && after_uc == 0,
          "H11C-9-SIB64 1C dtor longjmp processing_throw: dtor=%d before=%d after=%d",
          g_dtor_ran, before_uc, after_uc);

    RtlDeleteFunctionTable(rfs);
    VirtualFree(g_eh_base, 0, MEM_RELEASE);
}
#endif

/* ================================================================== H12K-19-SIB1 */
static void test_h12k19_sib1(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll.dll loaded");
    if (!ntdll) return;
    typedef BOOLEAN (WINAPI *is_apiset_fn)(const char *);
    is_apiset_fn pIsApiSet = (is_apiset_fn)(void *)GetProcAddress(ntdll, "RtlIsApiSetImplemented");
    CHECK(pIsApiSet != NULL, "RtlIsApiSetImplemented exported");
    if (!pIsApiSet) return;

    CHECK(pIsApiSet(NULL) == FALSE, "RtlIsApiSetImplemented(NULL) == FALSE");
    CHECK(pIsApiSet("") == FALSE, "RtlIsApiSetImplemented(\"\") == FALSE");
    CHECK(pIsApiSet((const char *)(ULONG_PTR)0x1234) == FALSE, "RtlIsApiSetImplemented(0x1234) == FALSE");

    BYTE *two = (BYTE *)VirtualAlloc(NULL, 2 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two != NULL, "VirtualAlloc 2 pages");
    if (two) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp), "PAGE_NOACCESS guard");
        CHECK(pIsApiSet((const char *)(two + 4096)) == FALSE, "RtlIsApiSetImplemented(PAGE_NOACCESS) == FALSE");
        /* Unterminated string crossing from RW page into PAGE_NOACCESS page */
        memset(two + 4096 - 16, 'a', 16);
        CHECK(pIsApiSet((const char *)(two + 4096 - 16)) == FALSE, "RtlIsApiSetImplemented(straddling NOACCESS) == FALSE");
        VirtualFree(two, 0, MEM_RELEASE);
    }

    CHECK(pIsApiSet("api-ms-win-core-synch-l1-2-0") == TRUE, "valid lowercase apiset == TRUE");
    CHECK(pIsApiSet("API-MS-WIN-CORE-SYNCH-L1-2-0") == TRUE, "valid uppercase apiset == TRUE");
    CHECK(pIsApiSet("api-ms-win-core-nonexistent-xyz-l9-9-9") == FALSE, "nonexistent apiset == FALSE");
}

/* ================================================================== H12S-4-SIB1 & H12S-4-SIB2 */
static void *__cdecl ok_cfp_alloc(size_t n) { return malloc(n); }
static void *__cdecl ok_cfp_realloc(void *p, size_t n) { return realloc(p, n); }
static void __cdecl ok_cfp_free(void *p) { free(p); }

static void *g_ro_page = NULL;
static void *__cdecl ro_cfp_alloc(size_t n) { (void)n; return g_ro_page; }
static void *__cdecl bad_cfp_alloc(size_t n) { (void)n; return (void *)(ULONG_PTR)0x1234; }

static jmp_buf g_seh_jb;
static volatile DWORD g_seh_code;
static LONG WINAPI veh_catch_custom(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE000A401u) {
        g_seh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *__cdecl throwing_cfp_alloc(size_t n)
{
    (void)n;
    RaiseException(0xE000A401u, 0, 0, NULL);
    return NULL;
}

static void test_h12s4_sib1(void)
{
    HMODULE hfs = LoadLibraryA("fontsub.dll");
    HMODULE ht2 = LoadLibraryA("t2embed.dll");
    CHECK(hfs != NULL && ht2 != NULL, "fontsub.dll & t2embed.dll loaded");
    if (!hfs || !ht2) { if (hfs) FreeLibrary(hfs); if (ht2) FreeLibrary(ht2); return; }

    typedef ULONG (__cdecl *cfp_fn)(const unsigned char *, ULONG, unsigned char **, ULONG *, ULONG *,
        unsigned short, unsigned short, unsigned short, unsigned short, unsigned short, unsigned short,
        const unsigned short *, unsigned short, void *, void *, void *, void *);
    cfp_fn pCFP = (cfp_fn)(void *)GetProcAddress(hfs, "CreateFontPackage");
    CHECK(pCFP != NULL, "CreateFontPackage exported");

    /* Minimal valid SFNT header (12 bytes) */
    static const unsigned char sfnt[16] = { 0,1,0,0, 0,0, 0,0, 0,0, 0,0, 0,0,0,0 };
    BYTE *rw_data = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(rw_data != NULL && g_ro_page != NULL, "alloc RW and RO pages");

    if (pCFP && rw_data && g_ro_page) {
        rw_data[0] = 0xC3; /* ret - non-executable! */
        unsigned char *out = NULL;
        ULONG out_len = 0, written = 0;

        /* Non-executable allocproc / reallocproc / freeproc must return FS_ERR_GENERIC (1000) */
        CHECK(pCFP(sfnt, sizeof sfnt, &out, &out_len, &written, 0, 0, 0, 0, 3, 1, NULL, 0,
                   rw_data, (void *)ok_cfp_realloc, (void *)ok_cfp_free, NULL) == 1000,
              "CreateFontPackage rejects non-exec allocproc");
        CHECK(pCFP(sfnt, sizeof sfnt, &out, &out_len, &written, 0, 0, 0, 0, 3, 1, NULL, 0,
                   (void *)(ULONG_PTR)0x1234, (void *)ok_cfp_realloc, (void *)ok_cfp_free, NULL) == 1000,
              "CreateFontPackage rejects unmapped allocproc");
        CHECK(pCFP(sfnt, sizeof sfnt, &out, &out_len, &written, 0, 0, 0, 0, 3, 1, NULL, 0,
                   (void *)ok_cfp_alloc, rw_data, (void *)ok_cfp_free, NULL) == 1000,
              "CreateFontPackage rejects non-exec reallocproc");
        CHECK(pCFP(sfnt, sizeof sfnt, &out, &out_len, &written, 0, 0, 0, 0, 3, 1, NULL, 0,
                   (void *)ok_cfp_alloc, (void *)ok_cfp_realloc, rw_data, NULL) == 1000,
              "CreateFontPackage rejects non-exec freeproc");

        /* Alloc callback returning non-writable or unmapped buffer must return FS_ERR_MEM (1005) */
        CHECK(pCFP(sfnt, sizeof sfnt, &out, &out_len, &written, 0, 0, 0, 0, 3, 1, NULL, 0,
                   (void *)ro_cfp_alloc, (void *)ok_cfp_realloc, (void *)ok_cfp_free, NULL) == 1005,
              "CreateFontPackage rejects RO alloc output");
        CHECK(pCFP(sfnt, sizeof sfnt, &out, &out_len, &written, 0, 0, 0, 0, 3, 1, NULL, 0,
                   (void *)bad_cfp_alloc, (void *)ok_cfp_realloc, (void *)ok_cfp_free, NULL) == 1005,
              "CreateFontPackage rejects unmapped alloc output");

        /* Valid call still succeeds */
        out = NULL; out_len = 0; written = 0;
        CHECK(pCFP(sfnt, sizeof sfnt, &out, &out_len, &written, 0, 0, 0, 0, 3, 1, NULL, 0,
                   (void *)ok_cfp_alloc, (void *)ok_cfp_realloc, (void *)ok_cfp_free, NULL) == 0 &&
              out != NULL && out_len == sizeof sfnt && written == sizeof sfnt && memcmp(out, sfnt, sizeof sfnt) == 0,
              "CreateFontPackage valid call succeeds");
        free(out);

        /* SEH raised inside guest alloc callback propagates cleanly via tt::AppCall */
        PVOID veh = AddVectoredExceptionHandler(1, veh_catch_custom);
        g_seh_code = 0;
        if (setjmp(g_seh_jb) == 0) {
            pCFP(sfnt, sizeof sfnt, &out, &out_len, &written, 0, 0, 0, 0, 3, 1, NULL, 0,
                 (void *)throwing_cfp_alloc, (void *)ok_cfp_realloc, (void *)ok_cfp_free, NULL);
        }
        RemoveVectoredExceptionHandler(veh);
        CHECK(g_seh_code == 0xE000A401u, "CreateFontPackage AppCall SEH delivery: code=0x%lx", (unsigned long)g_seh_code);
    }

    /* t2embed.dll non-exec callbacks */
    typedef LONG (WINAPI *getinfo_fn)(ULONG, ULONG *, ULONG, ULONG *, void *, void *, void *);
    typedef LONG (WINAPI *load_fn)(HANDLE *, ULONG, ULONG *, ULONG, ULONG *, void *, void *, LPWSTR, LPSTR, void *);
    typedef LONG (WINAPI *embed_fn)(HDC, ULONG, ULONG, ULONG *, ULONG *, void *, void *, USHORT *, USHORT, USHORT, void *);
    getinfo_fn pGetInfo = (getinfo_fn)(void *)GetProcAddress(ht2, "TTGetEmbeddedFontInfo");
    load_fn pLoad = (load_fn)(void *)GetProcAddress(ht2, "TTLoadEmbeddedFont");
    embed_fn pEmbed = (embed_fn)(void *)GetProcAddress(ht2, "TTEmbedFont");
    if (rw_data && pGetInfo && pLoad && pEmbed) {
        ULONG priv = 0, st = 0;
        HANDLE hfont = NULL;
        CHECK(pGetInfo(0, &priv, 0, &st, rw_data, NULL, NULL) == 0x0002,
              "TTGetEmbeddedFontInfo rejects non-exec reader");
        HDC hdc = CreateCompatibleDC(NULL);
        CHECK(pEmbed(hdc, 0, 1, &priv, &st, rw_data, NULL, NULL, 0, 0, NULL) == 0x0003,
              "TTEmbedFont rejects non-exec writer");
        if (hdc) DeleteDC(hdc);
        /* PAGE_GUARD | PAGE_EXECUTE_READ must be rejected by TTLoadEmbeddedFont */
        BYTE *rx_guard = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (rx_guard) {
            rx_guard[0] = 0xC3;
            DWORD oldp = 0;
            VirtualProtect(rx_guard, 4096, PAGE_EXECUTE_READ | PAGE_GUARD, &oldp);
            CHECK(pLoad(&hfont, 1, &priv, 0, &st, rx_guard, NULL, NULL, NULL, NULL) == 0x0105,
                  "TTLoadEmbeddedFont rejects PAGE_GUARD exec reader");
            VirtualFree(rx_guard, 0, MEM_RELEASE);
        }
    }

    if (rw_data) VirtualFree(rw_data, 0, MEM_RELEASE);
    if (g_ro_page) { VirtualFree(g_ro_page, 0, MEM_RELEASE); g_ro_page = NULL; }
    FreeLibrary(hfs);
    FreeLibrary(ht2);
}

struct cmsw_test_1440 {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFlags;
    HWND hwndOwner;
    const WCHAR *pSourceName;
    const WCHAR *pDisplayName;
    const WCHAR *pPrinterName;
    DWORD dwRenderIntent;
    DWORD dwProofingIntent;
    WCHAR *pMonitorProfile;
    DWORD ccMonitorProfile;
    WCHAR *pPrinterProfile;
    DWORD ccPrinterProfile;
    WCHAR *pTargetProfile;
    DWORD ccTargetProfile;
    void *lpfnHook;
    LPARAM lParam;
    void *lpfnApplyCallback;
    LPARAM lParamApplyCallback;
};

static volatile LPARAM g_scm_seen;
static BOOL WINAPI ok_scm_apply(struct cmsw_test_1440 *cms, LPARAM lp)
{
    (void)cms;
    g_scm_seen = lp;
    return TRUE;
}
static BOOL WINAPI throwing_scm_apply(struct cmsw_test_1440 *cms, LPARAM lp)
{
    (void)cms; (void)lp;
    RaiseException(0xE000A401u, 0, 0, NULL);
    return TRUE;
}

static void test_h12s4_sib2(void)
{
    HMODULE hicm = LoadLibraryA("icmui.dll");
    CHECK(hicm != NULL, "icmui.dll loaded");
    if (!hicm) return;
    typedef BOOL (WINAPI *scm_fn)(struct cmsw_test_1440 *);
    scm_fn pSCM = (scm_fn)(void *)GetProcAddress(hicm, "SetupColorMatchingW");
    CHECK(pSCM != NULL, "SetupColorMatchingW exported");
    BYTE *rw_data = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (pSCM && rw_data) {
        rw_data[0] = 0xC3;
        WCHAR mon[64] = { 0 };
        struct cmsw_test_1440 cms;
        memset(&cms, 0, sizeof cms);
        cms.dwSize = sizeof cms;
        cms.dwVersion = 0x0200u;
        cms.dwFlags = 0x0100u; /* CMS_USEAPPLYCALLBACK */
        cms.pMonitorProfile = mon;
        cms.ccMonitorProfile = 64;
        cms.lpfnApplyCallback = rw_data;

        SetLastError(0);
        BOOL ok = pSCM(&cms);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_INVALID_PARAMETER && mon[0] == 0,
              "SetupColorMatchingW rejects non-exec callback without mutating mon: ok=%d gle=%lu mon0=%u",
              (int)ok, (unsigned long)gle, (unsigned)mon[0]);

        cms.lpfnApplyCallback = (void *)(ULONG_PTR)0x1234;
        SetLastError(0);
        ok = pSCM(&cms);
        gle = GetLastError();
        CHECK(!ok && gle == ERROR_INVALID_PARAMETER && mon[0] == 0,
              "SetupColorMatchingW rejects unmapped callback: ok=%d gle=%lu", (int)ok, (unsigned long)gle);

        /* Valid callback works */
        cms.lpfnApplyCallback = (void *)ok_scm_apply;
        cms.lParamApplyCallback = 4242;
        g_scm_seen = 0;
        ok = pSCM(&cms);
        CHECK(ok && g_scm_seen == 4242 && wcsstr(mon, L"sRGB") != NULL,
              "SetupColorMatchingW valid callback: ok=%d seen=%ld", (int)ok, (long)g_scm_seen);

        /* SEH raised in guest callback propagates cleanly via tt::AppCall */
        cms.lpfnApplyCallback = (void *)throwing_scm_apply;
        PVOID veh = AddVectoredExceptionHandler(1, veh_catch_custom);
        g_seh_code = 0;
        if (setjmp(g_seh_jb) == 0) {
            pSCM(&cms);
        }
        RemoveVectoredExceptionHandler(veh);
        CHECK(g_seh_code == 0xE000A401u, "SetupColorMatchingW AppCall SEH delivery: code=0x%lx", (unsigned long)g_seh_code);
    }
    if (rw_data) VirtualFree(rw_data, 0, MEM_RELEASE);
    FreeLibrary(hicm);
}

/* ================================================================== H12G-25-SIB */
typedef int (WINAPI *gp_startup_fn)(ULONG_PTR *, const void *, void *);
typedef void (WINAPI *gp_shutdown_fn)(ULONG_PTR);
typedef int (WINAPI *gp_create_from_hdc_fn)(HDC, void **);
typedef int (WINAPI *gp_delete_graphics_fn)(void *);
typedef int (WINAPI *gp_create_solid_fn)(DWORD, void **);
typedef int (WINAPI *gp_delete_brush_fn)(void *);
typedef int (WINAPI *gp_fill_rect_i_fn)(void *, void *, int, int, int, int);

struct gp_worker_ctx {
    HANDLE start_ev;
    gp_create_from_hdc_fn pCreateFromHDC;
    gp_delete_graphics_fn pDeleteGraphics;
    gp_create_solid_fn pCreateSolid;
    gp_delete_brush_fn pDeleteBrush;
    gp_fill_rect_i_fn pFillRectI;
    volatile LONG ok_count;
};

static DWORD WINAPI gp_init_worker(void *arg)
{
    struct gp_worker_ctx *c = (struct gp_worker_ctx *)arg;
    WaitForSingleObject(c->start_ev, 5000);
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hbm = hdc ? CreateCompatibleBitmap(hdc, 16, 16) : NULL;
    HGDIOBJ old = (hdc && hbm) ? SelectObject(hdc, hbm) : NULL;
    void *g = NULL, *br = NULL;
    int s1 = hdc ? c->pCreateFromHDC(hdc, &g) : -1;
    int s2 = c->pCreateSolid(0xFFFF0000u, &br);
    int s3 = (s1 == 0 && s2 == 0) ? c->pFillRectI(g, br, 0, 0, 16, 16) : -1;
    if (br) c->pDeleteBrush(br);
    if (g) c->pDeleteGraphics(g);
    if (old) SelectObject(hdc, old);
    if (hbm) DeleteObject(hbm);
    if (hdc) DeleteDC(hdc);
    if (s1 == 0 && s2 == 0 && s3 == 0) InterlockedIncrement(&c->ok_count);
    return 0;
}

static void test_h12g25_sib(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "gdiplus.dll loaded");
    if (!hgp) return;

    gp_startup_fn pStartup = (gp_startup_fn)(void *)GetProcAddress(hgp, "GdiplusStartup");
    gp_shutdown_fn pShutdown = (gp_shutdown_fn)(void *)GetProcAddress(hgp, "GdiplusShutdown");
    struct gp_worker_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.pCreateFromHDC = (gp_create_from_hdc_fn)(void *)GetProcAddress(hgp, "GdipCreateFromHDC");
    ctx.pDeleteGraphics = (gp_delete_graphics_fn)(void *)GetProcAddress(hgp, "GdipDeleteGraphics");
    ctx.pCreateSolid = (gp_create_solid_fn)(void *)GetProcAddress(hgp, "GdipCreateSolidFill");
    ctx.pDeleteBrush = (gp_delete_brush_fn)(void *)GetProcAddress(hgp, "GdipDeleteBrush");
    ctx.pFillRectI = (gp_fill_rect_i_fn)(void *)GetProcAddress(hgp, "GdipFillRectangleI");

    CHECK(pStartup && pShutdown && ctx.pCreateFromHDC && ctx.pDeleteGraphics &&
          ctx.pCreateSolid && ctx.pDeleteBrush && ctx.pFillRectI, "gdiplus exports");
    if (!pStartup || !pShutdown || !ctx.pCreateFromHDC || !ctx.pDeleteGraphics ||
        !ctx.pCreateSolid || !ctx.pDeleteBrush || !ctx.pFillRectI) {
        FreeLibrary(hgp);
        return;
    }

    struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_ext; } in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    CHECK(pStartup(&tok, &in, NULL) == 0, "GdiplusStartup");

    ctx.start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, gp_init_worker, &ctx, 0, NULL);
    SetEvent(ctx.start_ev);
    WaitForMultipleObjects(8, th, TRUE, 5000);
    for (int i = 0; i < 8; i++) if (th[i]) CloseHandle(th[i]);
    CloseHandle(ctx.start_ev);
    CHECK(ctx.ok_count == 8, "H12G-25-SIB concurrent gdiplus_draw gdi() init: ok=%ld/8", (long)ctx.ok_count);

    pShutdown(tok);
    FreeLibrary(hgp);
}

int main(void)
{
#ifdef __x86_64__
    test_h11c9_sib64();
#endif
    test_h12k19_sib1();
    test_h12s4_sib1();
    test_h12s4_sib2();
    test_h12g25_sib();

    printf("test_h11_p4_sibs_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H11_P4_SIBS_1440 OK\n");
    return g_fail ? 1 : 0;
}

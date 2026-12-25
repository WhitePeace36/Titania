/*
 * Regression tests for Hunt-13 Wave 11 deferred bugs (H13O-4, H13S-18, OPWMI-SIB-2, H13C-14-SIB):
 *   - H13O-4 (src/richedit.cpp): EM_STREAMIN/EM_STREAMOUT & EM_FINDWORDBREAK wordbreak callbacks
 *     validate tt_code_callable, snapshot EDITSTREAM callback/cookie once (no TOCTOU), poke es->error
 *     fault-safely, clamp done <= chunk in stream_out, wrap callbacks in tt::AppCall, and guard
 *     multi-MB buffers with tt::UnwindUndo across SEH unwind.
 *   - H13S-18 & OPWMI-SIB-2 (src/crypt_asn1.cpp): CryptEncodeObjectEx/CryptDecodeObjectEx guard
 *     custom non-Ex coder buffer b with tt::UnwindUndo (both custom pfnFree and default heap),
 *     validate tt_code_callable for callbacks, probe custom pfnAlloc return pointers, and guard
 *     std::vector o / heap_snap (and CryptEnumOIDInfo snap) across guest AppCalls.
 *   - H13C-14-SIB (src/spawn.cpp, src/ntdll_thread.cpp): Remote-thread NtCreateThreadEx attaches
 *     custom SD and sets OBJ_INHERIT + granted access atomically at handle publication (no post-publish
 *     race window for concurrent handle-table observers).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <richedit.h>
#include <wincrypt.h>
#include <psapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ------------------------------------------------------------------ dual-arch SEH helper */
struct seh_node { volatile DWORD code; };
#ifdef __x86_64__
int seh_run(void (*fn)(void *), void *arg, struct seh_node *n);
__asm__(
    ".text\n.globl seh_run\n.def seh_run; .scl 2; .type 32; .endef\n.seh_proc seh_run\nseh_run:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_run_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_run_land\nseh_run_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
extern char seh_run_land[];
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_run_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_run_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static SIZE_T current_rss_bytes(void)
{
    PROCESS_MEMORY_COUNTERS pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
        return pmc.WorkingSetSize;
    return 0;
}

static BYTE *g_rw_page = NULL;
static BYTE *g_ro_page = NULL;
static BYTE *g_noacc_page = NULL;

static void setup_test_pages(void)
{
    DWORD old = 0;
    g_rw_page = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_rw_page[0] = 0xC3; /* ret in non-executable RW page */
    g_ro_page = g_rw_page + 0x1000;
    g_ro_page[0] = 0xC3;
    VirtualProtect(g_ro_page, 0x1000, PAGE_READONLY, &old);
    g_noacc_page = g_rw_page + 0x2000;
    VirtualProtect(g_noacc_page, 0x1000, PAGE_NOACCESS, &old);
}

/* ========================================================================= */
/* H13O-4: RichEdit EM_STREAMIN / EM_STREAMOUT / EM_FINDWORDBREAK            */
/* ========================================================================= */
struct re_toctou_ctx {
    EDITSTREAM *es;
    int chunks;
    int make_noacc;
    size_t sent;
    size_t total;
    int bad_cookie_seen;
};

static DWORD CALLBACK re_streamin_toctou_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    if (cookie == 0xDEADBEEFu) return 999;
    struct re_toctou_ctx *c = (struct re_toctou_ctx *)cookie;
    c->chunks++;
    if (c->chunks == 1) {
        if (c->make_noacc) {
            DWORD old = 0;
            VirtualProtect(c->es, 0x1000, PAGE_NOACCESS, &old);
            *pcb = 0;
            return 0x1234; /* forces stream_read to poke es->error into now-NOACCESS page */
        }
        /* Mutate guest EDITSTREAM mid-stream: snapshotted callback & cookie must still be used */
        c->es->dwCookie = 0xDEADBEEFu;
        c->es->pfnCallback = (EDITSTREAMCALLBACK)(void *)g_rw_page;
    }
    if (c->sent >= c->total) { *pcb = 0; return 0; }
    size_t rem = c->total - c->sent;
    LONG n = (rem < (size_t)cb) ? (LONG)rem : cb;
    memset(buf, 'X', (size_t)n);
    c->sent += (size_t)n;
    *pcb = n;
    return 0;
}

static DWORD CALLBACK re_streamout_toctou_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    (void)buf;
    if (cookie == 0xDEADBEEFu) return 999;
    struct re_toctou_ctx *c = (struct re_toctou_ctx *)cookie;
    c->chunks++;
    if (c->chunks == 1) {
        if (c->make_noacc) {
            DWORD old = 0;
            VirtualProtect(c->es, 0x1000, PAGE_NOACCESS, &old);
            *pcb = 0;
            return 0x5678; /* forces stream_out to poke es->error into now-NOACCESS page */
        }
        c->es->dwCookie = 0xDEADBEEFu;
        c->es->pfnCallback = (EDITSTREAMCALLBACK)(void *)g_rw_page;
    }
    c->sent += (size_t)cb;
    *pcb = cb;
    return 0;
}

struct re_overreport_ctx {
    int chunks;
    size_t seen_bytes;
};

static DWORD CALLBACK re_streamout_overreport_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    (void)buf;
    struct re_overreport_ctx *c = (struct re_overreport_ctx *)cookie;
    c->chunks++;
    c->seen_bytes += (size_t)cb;
    /* Deliberately report done > chunk on chunk 1: must clamp to chunk, not advance/wrap pos */
    *pcb = (c->chunks == 1) ? 0x7FFFFFFF : cb;
    return 0;
}

struct re_throw_in_ctx {
    int chunks_before_throw;
    int chunks;
};

static DWORD CALLBACK re_streamin_throw_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    struct re_throw_in_ctx *c = (struct re_throw_in_ctx *)cookie;
    if (c->chunks >= c->chunks_before_throw) {
        RaiseException(0xE0130001u, 0, 0, NULL);
    }
    memset(buf, 'A', (size_t)cb);
    c->chunks++;
    *pcb = cb;
    return 0;
}

static DWORD CALLBACK re_streamout_throw_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    (void)cookie; (void)buf; (void)cb; (void)pcb;
    RaiseException(0xE0130002u, 0, 0, NULL);
    return 0;
}

static int CALLBACK re_wordbreak_throw_cb(LPWSTR text, int ichCurrent, int cch, int code)
{
    (void)text; (void)ichCurrent; (void)cch; (void)code;
    RaiseException(0xE0130003u, 0, 0, NULL);
    return 0;
}

struct send_msg_args {
    HWND hwnd;
    UINT msg;
    WPARAM wp;
    LPARAM lp;
    LRESULT ret;
};

static void call_sendmsg(void *p)
{
    struct send_msg_args *a = (struct send_msg_args *)p;
    a->ret = SendMessageW(a->hwnd, a->msg, a->wp, a->lp);
}

static void test_h13o_4_richedit(void)
{
    HMODULE mod = LoadLibraryA("msftedit.dll");
    CHECK(mod != NULL, "H13O-4: LoadLibraryA(msftedit.dll) failed");
    if (!mod) return;

    HWND hwnd = CreateWindowExW(0, L"RICHEDIT50W", L"hello world test", WS_POPUP | ES_MULTILINE,
                                0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "H13O-4: CreateWindowExW(RICHEDIT50W) failed");
    if (!hwnd) return;

    /* 1. Non-executable callback pointers must be rejected cleanly (no NX crash) */
    {
        EDITSTREAM es;
        memset(&es, 0, sizeof(es));
        es.pfnCallback = (EDITSTREAMCALLBACK)(void *)g_rw_page;
        struct send_msg_args a = { hwnd, EM_STREAMIN, SF_TEXT, (LPARAM)&es, -1 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_sendmsg, &a, &sn);
        CHECK(!caught && a.ret == 0, "H13O-4: EM_STREAMIN non-exec cb caught=%d code=%#lx ret=%ld",
              caught, (unsigned long)sn.code, (long)a.ret);

        a.msg = EM_STREAMOUT; a.ret = -1; sn.code = 0;
        caught = seh_run(call_sendmsg, &a, &sn);
        CHECK(!caught && a.ret == 0, "H13O-4: EM_STREAMOUT non-exec cb caught=%d code=%#lx ret=%ld",
              caught, (unsigned long)sn.code, (long)a.ret);

        /* Non-executable wordbreak proc must fall back without crashing */
        SendMessageW(hwnd, EM_SETWORDBREAKPROC, 0, (LPARAM)g_rw_page);
        a.msg = EM_FINDWORDBREAK; a.wp = WB_MOVEWORDLEFT; a.lp = 10; a.ret = -1; sn.code = 0;
        caught = seh_run(call_sendmsg, &a, &sn);
        CHECK(!caught && a.ret >= 0, "H13O-4: WB_MOVEWORDLEFT non-exec cb caught=%d code=%#lx ret=%ld",
              caught, (unsigned long)sn.code, (long)a.ret);

        a.wp = WB_MOVEWORDRIGHT; a.lp = 0; a.ret = -1; sn.code = 0;
        caught = seh_run(call_sendmsg, &a, &sn);
        CHECK(!caught && a.ret > 0, "H13O-4: WB_MOVEWORDRIGHT non-exec cb caught=%d code=%#lx ret=%ld",
              caught, (unsigned long)sn.code, (long)a.ret);
        SendMessageW(hwnd, EM_SETWORDBREAKPROC, 0, 0);
    }

    /* 2. EDITSTREAM TOCTOU: callback mutates es->callback / es->cookie or unmaps es mid-stream */
    {
        EDITSTREAM *es = (EDITSTREAM *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(es != NULL, "H13O-4: VirtualAlloc EDITSTREAM failed");
        if (es) {
            /* 2a: EM_STREAMIN mutates es->callback + es->cookie on chunk 1 */
            struct re_toctou_ctx ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.es = es; ctx.total = 8192;
            es->dwCookie = (DWORD_PTR)&ctx;
            es->dwError = 0;
            es->pfnCallback = re_streamin_toctou_cb;
            struct send_msg_args a = { hwnd, EM_STREAMIN, SF_TEXT, (LPARAM)es, 0 };
            struct seh_node sn = { 0 };
            int caught = seh_run(call_sendmsg, &a, &sn);
            CHECK(!caught && a.ret == 8192 && ctx.chunks >= 2 && es->dwError == 0,
                  "H13O-4: EM_STREAMIN TOCTOU caught=%d code=%#lx ret=%ld chunks=%d err=%lu",
                  caught, (unsigned long)sn.code, (long)a.ret, ctx.chunks, (unsigned long)es->dwError);

            /* 2b: EM_STREAMOUT mutates es->callback + es->cookie on chunk 1 */
            memset(&ctx, 0, sizeof(ctx));
            ctx.es = es;
            es->dwCookie = (DWORD_PTR)&ctx;
            es->dwError = 0;
            es->pfnCallback = re_streamout_toctou_cb;
            a.msg = EM_STREAMOUT; a.wp = SF_TEXT; a.lp = (LPARAM)es; a.ret = 0; sn.code = 0;
            caught = seh_run(call_sendmsg, &a, &sn);
            CHECK(!caught && a.ret == 8192 && ctx.chunks >= 2 && ctx.sent == 8192,
                  "H13O-4: EM_STREAMOUT TOCTOU caught=%d code=%#lx ret=%ld chunks=%d sent=%lu",
                  caught, (unsigned long)sn.code, (long)a.ret, ctx.chunks, (unsigned long)ctx.sent);

            /* 2c: EM_STREAMIN makes es PAGE_NOACCESS before returning error (tt_poke es->error) */
            memset(&ctx, 0, sizeof(ctx));
            ctx.es = es; ctx.make_noacc = 1; ctx.total = 8192;
            es->dwCookie = (DWORD_PTR)&ctx;
            es->dwError = 0;
            es->pfnCallback = re_streamin_toctou_cb;
            a.msg = EM_STREAMIN; a.wp = SF_TEXT; a.lp = (LPARAM)es; a.ret = -1; sn.code = 0;
            caught = seh_run(call_sendmsg, &a, &sn);
            CHECK(!caught, "H13O-4: EM_STREAMIN es->NOACCESS crashed code=%#lx", (unsigned long)sn.code);

            DWORD old = 0;
            VirtualProtect(es, 0x1000, PAGE_READWRITE, &old);

            /* 2d: EM_STREAMOUT makes es PAGE_NOACCESS before returning error (tt_poke es->error) */
            SendMessageW(hwnd, WM_SETTEXT, 0, (LPARAM)L"abcdefghij");
            memset(&ctx, 0, sizeof(ctx));
            ctx.es = es; ctx.make_noacc = 1;
            es->dwCookie = (DWORD_PTR)&ctx;
            es->dwError = 0;
            es->pfnCallback = re_streamout_toctou_cb;
            a.msg = EM_STREAMOUT; a.wp = SF_TEXT; a.lp = (LPARAM)es; a.ret = -1; sn.code = 0;
            caught = seh_run(call_sendmsg, &a, &sn);
            CHECK(!caught, "H13O-4: EM_STREAMOUT es->NOACCESS crashed code=%#lx", (unsigned long)sn.code);

            VirtualFree(es, 0, MEM_RELEASE);
        }
    }

    /* 3. EM_STREAMOUT done > chunk must clamp to chunk (no cursor overrun/wrap) */
    {
        WCHAR *txt = (WCHAR *)malloc(6001 * sizeof(WCHAR));
        CHECK(txt != NULL, "H13O-4: malloc 6001 WCHARs");
        if (txt) {
            for (int i = 0; i < 6000; i++) txt[i] = L'M';
            txt[6000] = 0;
            SendMessageW(hwnd, WM_SETTEXT, 0, (LPARAM)txt);
            free(txt);

            struct re_overreport_ctx octx = { 0, 0 };
            EDITSTREAM es = { (DWORD_PTR)&octx, 0, re_streamout_overreport_cb };
            LRESULT written = SendMessageW(hwnd, EM_STREAMOUT, SF_TEXT, (LPARAM)&es);
            CHECK(written == 6000 && octx.chunks == 2 && octx.seen_bytes == 6000,
                  "H13O-4: EM_STREAMOUT done>chunk written=%ld chunks=%d seen=%lu (expected 6000/2/6000)",
                  (long)written, octx.chunks, (unsigned long)octx.seen_bytes);
        }
    }

    /* 4. SEH unwind leak checks (AppCall + UnwindUndo) for EM_STREAMIN, EM_STREAMOUT, word_left/right */
    {
        /* 4a: EM_STREAMIN 4 MiB x 10 = 40 MiB */
        SIZE_T rss0 = current_rss_bytes();
        int ok_caught = 0;
        for (int i = 0; i < 10; i++) {
            struct re_throw_in_ctx tctx = { 1024 /* 4 MiB */, 0 };
            EDITSTREAM es = { (DWORD_PTR)&tctx, 0, re_streamin_throw_cb };
            struct send_msg_args a = { hwnd, EM_STREAMIN, SF_TEXT, (LPARAM)&es, 0 };
            struct seh_node sn = { 0 };
            if (seh_run(call_sendmsg, &a, &sn) && sn.code == 0xE0130001u) ok_caught++;
        }
        SIZE_T rss1 = current_rss_bytes();
        SIZE_T delta = (rss1 > rss0) ? (rss1 - rss0) : 0;
        CHECK(ok_caught == 10 && delta < 16u * 1024u * 1024u,
              "H13O-4: EM_STREAMIN SEH unwind caught=%d/10 rss_delta=%lu KiB",
              ok_caught, (unsigned long)(delta / 1024));

        /* 4b: EM_STREAMOUT 2 MiB x 16 = 32 MiB */
        size_t big_chars = 2u * 1024u * 1024u;
        WCHAR *big = (WCHAR *)malloc((big_chars + 1) * sizeof(WCHAR));
        CHECK(big != NULL, "H13O-4: malloc 2M WCHARs");
        if (big) {
            for (size_t i = 0; i < big_chars; i++) big[i] = L'Z';
            big[big_chars] = 0;
            SendMessageW(hwnd, WM_SETTEXT, 0, (LPARAM)big);
            free(big);

            /* Warm one throw to stabilize allocator arenas, then measure 16 throws */
            {
                EDITSTREAM es = { 0, 0, re_streamout_throw_cb };
                struct send_msg_args a = { hwnd, EM_STREAMOUT, SF_TEXT, (LPARAM)&es, 0 };
                struct seh_node sn = { 0 };
                seh_run(call_sendmsg, &a, &sn);
            }
            rss0 = current_rss_bytes();
            ok_caught = 0;
            for (int i = 0; i < 16; i++) {
                EDITSTREAM es = { 0, 0, re_streamout_throw_cb };
                struct send_msg_args a = { hwnd, EM_STREAMOUT, SF_TEXT, (LPARAM)&es, 0 };
                struct seh_node sn = { 0 };
                if (seh_run(call_sendmsg, &a, &sn) && sn.code == 0xE0130002u) ok_caught++;
            }
            rss1 = current_rss_bytes();
            delta = (rss1 > rss0) ? (rss1 - rss0) : 0;
            CHECK(ok_caught == 16 && delta < 14u * 1024u * 1024u,
                  "H13O-4: EM_STREAMOUT SEH unwind caught=%d/16 rss_delta=%lu KiB",
                  ok_caught, (unsigned long)(delta / 1024));

            /* 4c: word_left & word_right (2M WCHAR = 4 MiB per buf x 10 = 40 MiB) */
            SendMessageW(hwnd, EM_SETWORDBREAKPROC, 0, (LPARAM)re_wordbreak_throw_cb);
            {
                struct send_msg_args a = { hwnd, EM_FINDWORDBREAK, WB_MOVEWORDLEFT, 100, 0 };
                struct seh_node sn = { 0 };
                seh_run(call_sendmsg, &a, &sn);
            }
            rss0 = current_rss_bytes();
            ok_caught = 0;
            for (int i = 0; i < 10; i++) {
                struct send_msg_args a = { hwnd, EM_FINDWORDBREAK, (i & 1) ? WB_MOVEWORDRIGHT : WB_MOVEWORDLEFT, 100, 0 };
                struct seh_node sn = { 0 };
                if (seh_run(call_sendmsg, &a, &sn) && sn.code == 0xE0130003u) ok_caught++;
            }
            rss1 = current_rss_bytes();
            delta = (rss1 > rss0) ? (rss1 - rss0) : 0;
            CHECK(ok_caught == 10 && delta < 16u * 1024u * 1024u,
                  "H13O-4: word_left/word_right SEH unwind caught=%d/10 rss_delta=%lu KiB",
                  ok_caught, (unsigned long)(delta / 1024));
            SendMessageW(hwnd, EM_SETWORDBREAKPROC, 0, 0);
        }
    }

    DestroyWindow(hwnd);
}

/* ========================================================================= */
/* H13S-18 & OPWMI-SIB-2: CryptEncodeObjectEx / CryptDecodeObjectEx          */
/* ========================================================================= */
static const char kCustomOid[] = "1.2.840.113549.1.9.999.1440";
static volatile LONG g_custom_allocs = 0;
static volatile LONG g_custom_frees = 0;
static void *volatile g_last_custom_ptr = NULL;
static volatile DWORD g_custom_need = 256;

static void *WINAPI tracking_alloc(size_t sz)
{
    void *p = HeapAlloc(GetProcessHeap(), 0, sz ? sz : 1);
    if (p) {
        g_last_custom_ptr = p;
        InterlockedIncrement(&g_custom_allocs);
    }
    return p;
}

static void WINAPI tracking_free(void *p)
{
    if (p) {
        InterlockedIncrement(&g_custom_frees);
        HeapFree(GetProcessHeap(), 0, p);
    }
}

static void *WINAPI ro_alloc(size_t sz)
{
    (void)sz;
    return g_ro_page;
}

static void *WINAPI throw_alloc(size_t sz)
{
    (void)sz;
    RaiseException(0xE0130011u, 0, 0, NULL);
    return NULL;
}

static void *g_protect_out_page = NULL;
static void *WINAPI protect_out_and_alloc(size_t sz)
{
    if (g_protect_out_page) {
        DWORD old = 0;
        VirtualProtect(g_protect_out_page, 0x1000, PAGE_READONLY, &old);
    }
    return HeapAlloc(GetProcessHeap(), 0, sz ? sz : 1);
}

static void WINAPI free_and_throw(void *p)
{
    if (p) HeapFree(GetProcessHeap(), 0, p);
    RaiseException(0xE0130013u, 0, 0, NULL);
}

struct crypt_enc_rawout_args {
    LPCSTR type;
    const void *info;
    DWORD flags;
    CRYPT_ENCODE_PARA *para;
    void *out_ptr;
    DWORD len;
    BOOL ok;
    DWORD err;
};

static void call_crypt_enc_rawout(void *p)
{
    struct crypt_enc_rawout_args *a = (struct crypt_enc_rawout_args *)p;
    a->len = 0;
    a->ok = CryptEncodeObjectEx(X509_ASN_ENCODING, a->type, a->info, a->flags, a->para, a->out_ptr, &a->len);
    a->err = GetLastError();
}

static BOOL WINAPI custom_nonex_enc_throw(DWORD enc, LPCSTR type, const void *info, BYTE *out, DWORD *len)
{
    (void)enc; (void)type; (void)info;
    if (!out) { *len = g_custom_need; return TRUE; }
    /* Touch every page so RSS reflects real committed memory if leaked */
    for (DWORD i = 0; i < *len; i += 4096) out[i] = 0x5A;
    RaiseException(0xE0130010u, 0, 0, NULL);
    return FALSE;
}

static BOOL WINAPI custom_nonex_dec_throw(DWORD enc, LPCSTR type, const BYTE *in, DWORD in_len, DWORD flags, void *out, DWORD *len)
{
    (void)enc; (void)type; (void)in; (void)in_len; (void)flags;
    if (!out) { *len = g_custom_need; return TRUE; }
    BYTE *b = (BYTE *)out;
    for (DWORD i = 0; i < *len; i += 4096) b[i] = 0xA5;
    RaiseException(0xE0130010u, 0, 0, NULL);
    return FALSE;
}

struct crypt_enc_args {
    LPCSTR type;
    const void *info;
    DWORD flags;
    CRYPT_ENCODE_PARA *para;
    BYTE *out;
    DWORD len;
    BOOL ok;
    DWORD err;
};

static void call_crypt_enc(void *p)
{
    struct crypt_enc_args *a = (struct crypt_enc_args *)p;
    a->out = NULL;
    a->len = 0;
    a->ok = CryptEncodeObjectEx(X509_ASN_ENCODING, a->type, a->info, a->flags, a->para, &a->out, &a->len);
    a->err = GetLastError();
}

struct crypt_dec_args {
    LPCSTR type;
    const BYTE *in;
    DWORD in_len;
    DWORD flags;
    CRYPT_DECODE_PARA *para;
    BYTE *out;
    DWORD len;
    BOOL ok;
    DWORD err;
};

static void call_crypt_dec(void *p)
{
    struct crypt_dec_args *a = (struct crypt_dec_args *)p;
    a->out = NULL;
    a->len = 0;
    a->ok = CryptDecodeObjectEx(X509_ASN_ENCODING, a->type, a->in, a->in_len, a->flags, a->para, &a->out, &a->len);
    a->err = GetLastError();
}

static void call_enum_oid_bad(void *p)
{
    BOOL *ok = (BOOL *)p;
    *ok = CryptEnumOIDInfo(0, 0, NULL, (PFN_CRYPT_ENUM_OID_INFO)(void *)g_rw_page);
}

static void test_h13s_18_crypt_asn1(void)
{
    CRYPT_OID_FUNC_ENTRY enc_ent = { kCustomOid, (void *)custom_nonex_enc_throw };
    CRYPT_OID_FUNC_ENTRY dec_ent = { kCustomOid, (void *)custom_nonex_dec_throw };
    CHECK(CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, CRYPT_OID_ENCODE_OBJECT_FUNC, 1, &enc_ent, 0),
          "H13S-18: CryptInstallOIDFunctionAddress(Encode)");
    CHECK(CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, CRYPT_OID_DECODE_OBJECT_FUNC, 1, &dec_ent, 0),
          "H13S-18: CryptInstallOIDFunctionAddress(Decode)");

    /* 1. Custom non-Ex encoder & decoder with custom pfnAlloc/pfnFree: SEH unwind must invoke pfnFree(b) */
    {
        CRYPT_ENCODE_PARA epara = { sizeof(epara), tracking_alloc, tracking_free };
        CRYPT_DECODE_PARA dpara = { sizeof(dpara), tracking_alloc, tracking_free };
        BYTE dummy[8] = { 1, 2, 3, 4 };
        g_custom_need = 256;
        g_custom_allocs = 0;
        g_custom_frees = 0;

        struct crypt_enc_args ea = { kCustomOid, dummy, CRYPT_ENCODE_ALLOC_FLAG, &epara, NULL, 0, FALSE, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_crypt_enc, &ea, &sn);
        CHECK(caught && sn.code == 0xE0130010u && g_custom_allocs == 1 && g_custom_frees == 1,
              "H13S-18: custom encode SEH unwind caught=%d code=%#lx allocs=%ld frees=%ld",
              caught, (unsigned long)sn.code, g_custom_allocs, g_custom_frees);

        struct crypt_dec_args da = { kCustomOid, dummy, sizeof(dummy), CRYPT_DECODE_ALLOC_FLAG, &dpara, NULL, 0, FALSE, 0 };
        sn.code = 0;
        caught = seh_run(call_crypt_dec, &da, &sn);
        CHECK(caught && sn.code == 0xE0130010u && g_custom_allocs == 2 && g_custom_frees == 2,
              "H13S-18: custom decode SEH unwind caught=%d code=%#lx allocs=%ld frees=%ld",
              caught, (unsigned long)sn.code, g_custom_allocs, g_custom_frees);
    }

    /* 2. Custom non-Ex encoder & decoder with default allocator (para == NULL): 2 MiB x 12 = 24 MiB each */
    {
        BYTE dummy[8] = { 1, 2, 3, 4 };
        g_custom_need = 2u * 1024u * 1024u;
        SIZE_T rss0 = current_rss_bytes();
        int enc_caught = 0, dec_caught = 0;
        for (int i = 0; i < 12; i++) {
            struct crypt_enc_args ea = { kCustomOid, dummy, CRYPT_ENCODE_ALLOC_FLAG, NULL, NULL, 0, FALSE, 0 };
            struct seh_node sn = { 0 };
            if (seh_run(call_crypt_enc, &ea, &sn) && sn.code == 0xE0130010u) enc_caught++;

            struct crypt_dec_args da = { kCustomOid, dummy, sizeof(dummy), CRYPT_DECODE_ALLOC_FLAG, NULL, NULL, 0, FALSE, 0 };
            sn.code = 0;
            if (seh_run(call_crypt_dec, &da, &sn) && sn.code == 0xE0130010u) dec_caught++;
        }
        SIZE_T rss1 = current_rss_bytes();
        SIZE_T delta = (rss1 > rss0) ? (rss1 - rss0) : 0;
        CHECK(enc_caught == 12 && dec_caught == 12 && delta < 16u * 1024u * 1024u,
              "H13S-18: custom coder default-alloc SEH unwind enc=%d/12 dec=%d/12 rss_delta=%lu KiB",
              enc_caught, dec_caught, (unsigned long)(delta / 1024));
    }

    /* 3. Unwritable pfnAlloc return & non-executable pfnAlloc/pfnFree/CryptEnumOIDInfo callbacks */
    {
        CRYPT_ENCODE_PARA ro_epara = { sizeof(ro_epara), ro_alloc, tracking_free };
        INT val = 42;
        struct crypt_enc_args ea = { X509_INTEGER, &val, CRYPT_ENCODE_ALLOC_FLAG, &ro_epara, NULL, 0, TRUE, 0 };
        struct seh_node sn = { 0 };
        int caught = seh_run(call_crypt_enc, &ea, &sn);
        CHECK(!caught && !ea.ok && ea.err == STATUS_ACCESS_VIOLATION,
              "H13S-18: CryptEncodeObjectEx ro pfnAlloc caught=%d ok=%d err=%#lx",
              caught, ea.ok, (unsigned long)ea.err);

        g_custom_need = 64;
        ea.type = kCustomOid; ea.info = &val; ea.ok = TRUE; ea.err = 0; sn.code = 0;
        caught = seh_run(call_crypt_enc, &ea, &sn);
        CHECK(!caught && !ea.ok && ea.err == STATUS_ACCESS_VIOLATION,
              "H13S-18: custom CryptEncodeObjectEx ro pfnAlloc caught=%d ok=%d err=%#lx",
              caught, ea.ok, (unsigned long)ea.err);

        CRYPT_ENCODE_PARA bad_epara = { sizeof(bad_epara), (PFN_CRYPT_ALLOC)(void *)g_rw_page, NULL };
        ea.type = X509_INTEGER; ea.para = &bad_epara; ea.ok = TRUE; ea.err = 0; sn.code = 0;
        caught = seh_run(call_crypt_enc, &ea, &sn);
        CHECK(!caught && !ea.ok && ea.err == STATUS_ACCESS_VIOLATION,
              "H13S-18: non-exec pfnAlloc caught=%d ok=%d err=%#lx", caught, ea.ok, (unsigned long)ea.err);

        BOOL eok = TRUE;
        sn.code = 0;
        caught = seh_run(call_enum_oid_bad, &eok, &sn);
        CHECK(!caught && !eok, "H13S-18: CryptEnumOIDInfo non-exec cb caught=%d ok=%d", caught, eok);
    }

    /* 4. OPWMI-SIB-2: built-in CryptEncodeObjectEx std::vector o & CryptDecodeObjectEx heap_snap unwind */
    {
        size_t blob_sz = 2u * 1024u * 1024u;
        BYTE *raw = (BYTE *)malloc(blob_sz);
        CHECK(raw != NULL, "OPWMI-SIB-2: malloc 2 MiB");
        if (raw) {
            memset(raw, 0x33, blob_sz);
            CRYPT_DATA_BLOB blob = { (DWORD)blob_sz, raw };
            CRYPT_ENCODE_PARA throw_epara = { sizeof(throw_epara), throw_alloc, NULL };
            CRYPT_DECODE_PARA throw_dpara = { sizeof(throw_dpara), throw_alloc, NULL };

            /* Encode once normally to get valid 2 MiB DER X509_OCTET_STRING for decode test */
            BYTE *der = NULL;
            DWORD der_len = 0;
            BOOL der_ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, &blob,
                                              CRYPT_ENCODE_ALLOC_FLAG, NULL, &der, &der_len);
            CHECK(der_ok && der != NULL && der_len > blob_sz, "OPWMI-SIB-2: setup encode 2MiB ok=%d len=%lu",
                  der_ok, (unsigned long)der_len);

            /* Warmup 1 iteration each */
            {
                struct crypt_enc_args ea = { X509_OCTET_STRING, &blob, CRYPT_ENCODE_ALLOC_FLAG, &throw_epara, NULL, 0, FALSE, 0 };
                struct seh_node sn = { 0 };
                seh_run(call_crypt_enc, &ea, &sn);
                if (der) {
                    struct crypt_dec_args da = { X509_OCTET_STRING, der, der_len, CRYPT_DECODE_ALLOC_FLAG, &throw_dpara, NULL, 0, FALSE, 0 };
                    seh_run(call_crypt_dec, &da, &sn);
                }
            }

            SIZE_T rss0 = current_rss_bytes();
            int enc_caught = 0, dec_caught = 0;
            for (int i = 0; i < 14; i++) {
                struct crypt_enc_args ea = { X509_OCTET_STRING, &blob, CRYPT_ENCODE_ALLOC_FLAG, &throw_epara, NULL, 0, FALSE, 0 };
                struct seh_node sn = { 0 };
                if (seh_run(call_crypt_enc, &ea, &sn) && sn.code == 0xE0130011u) enc_caught++;
            }
            SIZE_T rss1 = current_rss_bytes();
            SIZE_T delta_enc = (rss1 > rss0) ? (rss1 - rss0) : 0;
            CHECK(enc_caught == 14 && delta_enc < 14u * 1024u * 1024u,
                  "OPWMI-SIB-2: CryptEncodeObjectEx std::vector o SEH unwind caught=%d/14 rss_delta=%lu KiB",
                  enc_caught, (unsigned long)(delta_enc / 1024));

            if (der) {
                rss0 = current_rss_bytes();
                for (int i = 0; i < 14; i++) {
                    struct crypt_dec_args da = { X509_OCTET_STRING, der, der_len, CRYPT_DECODE_ALLOC_FLAG, &throw_dpara, NULL, 0, FALSE, 0 };
                    struct seh_node sn = { 0 };
                    if (seh_run(call_crypt_dec, &da, &sn) && sn.code == 0xE0130011u) dec_caught++;
                }
                rss1 = current_rss_bytes();
                SIZE_T delta_dec = (rss1 > rss0) ? (rss1 - rss0) : 0;
                CHECK(dec_caught == 14 && delta_dec < 14u * 1024u * 1024u,
                      "OPWMI-SIB-2: CryptDecodeObjectEx heap_snap SEH unwind caught=%d/14 rss_delta=%lu KiB",
                      dec_caught, (unsigned long)(delta_dec / 1024));
                LocalFree(der);
            }

            /* R1 #1: pfnAlloc protects *out read-only so tt_poke_copy fails and calls pfnFree, which throws SEH.
             * std::vector<BYTE>().swap(o) must release o's 2 MiB backing buffer before pfnFree runs. */
            {
                void *out_pg = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                CHECK(out_pg != NULL, "OPWMI-SIB-2 R1#1: VirtualAlloc out_pg");
                if (out_pg) {
                    g_protect_out_page = out_pg;
                    CRYPT_ENCODE_PARA fthrow_para = { sizeof(fthrow_para), protect_out_and_alloc, free_and_throw };
                    DWORD old = 0;
                    /* Warmup 1 iteration */
                    {
                        struct crypt_enc_rawout_args ea = { X509_OCTET_STRING, &blob, CRYPT_ENCODE_ALLOC_FLAG, &fthrow_para, out_pg, 0, FALSE, 0 };
                        struct seh_node sn = { 0 };
                        seh_run(call_crypt_enc_rawout, &ea, &sn);
                        VirtualProtect(out_pg, 0x1000, PAGE_READWRITE, &old);
                    }
                    SIZE_T frss0 = current_rss_bytes();
                    int fcaught = 0;
                    for (int i = 0; i < 14; i++) {
                        struct crypt_enc_rawout_args ea = { X509_OCTET_STRING, &blob, CRYPT_ENCODE_ALLOC_FLAG, &fthrow_para, out_pg, 0, FALSE, 0 };
                        struct seh_node sn = { 0 };
                        if (seh_run(call_crypt_enc_rawout, &ea, &sn) && sn.code == 0xE0130013u) fcaught++;
                        VirtualProtect(out_pg, 0x1000, PAGE_READWRITE, &old);
                    }
                    SIZE_T frss1 = current_rss_bytes();
                    SIZE_T fdelta = (frss1 > frss0) ? (frss1 - frss0) : 0;
                    CHECK(fcaught == 14 && fdelta < 14u * 1024u * 1024u,
                          "OPWMI-SIB-2 R1#1: CryptEncodeObjectEx o buffer freed before pfnFree SEH caught=%d/14 rss_delta=%lu KiB",
                          fcaught, (unsigned long)(fdelta / 1024));
                    g_protect_out_page = NULL;
                    VirtualFree(out_pg, 0, MEM_RELEASE);
                }
            }
            free(raw);
        }
    }
}

/* ========================================================================= */
/* H13C-14-SIB: Remote-thread NtCreateThreadEx atomic SD/OBJ_INHERIT/access  */
/* ========================================================================= */
typedef LONG NTSTATUS_;
#define ST_SUCCESS_ ((NTSTATUS_)0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJECT_BASIC_INFO_;

typedef NTSTATUS_ (WINAPI *pNtCreateThreadEx_t)(
    HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, HANDLE, void *, void *,
    ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
typedef NTSTATUS_ (WINAPI *pNtQueryObject_t)(HANDLE, ULONG, void *, ULONG, ULONG *);

static BOOL sd_has_single_custom_ace(HANDLE h)
{
    BYTE sdbuf[512];
    DWORD need = 0;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)sdbuf, sizeof(sdbuf), &need))
        return FALSE;
    BOOL present = FALSE, defaulted = TRUE;
    PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)sdbuf, &present, &dacl, &defaulted))
        return FALSE;
    if (!present || !dacl || defaulted) return FALSE;
    ACL_SIZE_INFORMATION asi;
    if (!GetAclInformation(dacl, &asi, sizeof(asi), AclSizeInformation)) return FALSE;
    return asi.AceCount == 1;
}

struct rthread_obs_ctx {
    pNtQueryObject_t qobj;
    HANDLE ready_ev;
    volatile LONG stop;
    volatile LONG saw_thread;
    volatile LONG bad_inherit;
    volatile LONG bad_access;
    volatile LONG bad_sd;
    HANDLE skip[5];
    volatile uintptr_t focus_hv;
    ACCESS_MASK expect_access;
};

static DWORD WINAPI rthread_observer(void *arg)
{
    struct rthread_obs_ctx *c = (struct rthread_obs_ctx *)arg;
    BYTE type_buf[256];
    SetEvent(c->ready_ev);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE h = (HANDLE)c->focus_hv;
        if (!h) continue;
        int skip = 0;
        for (int k = 0; k < 5; k++) if (h == c->skip[k]) { skip = 1; break; }
        if (skip) continue;

        OBJECT_BASIC_INFO_ obi;
        if (c->qobj(h, 0 /* ObjectBasicInformation */, &obi, sizeof(obi), NULL) != ST_SUCCESS_) continue;
        if (c->qobj(h, 2 /* ObjectTypeInformation */, type_buf, sizeof(type_buf), NULL) != ST_SUCCESS_) continue;
        UNICODE_STRING_ *tn = (UNICODE_STRING_ *)type_buf;
        if (tn->Length != 12 || !tn->Buffer || memcmp(tn->Buffer, L"Thread", 12) != 0) continue;

        InterlockedIncrement(&c->saw_thread);
        if (!(obi.Attributes & 2u /* OBJ_INHERIT */))
            InterlockedIncrement(&c->bad_inherit);
        if (obi.GrantedAccess != c->expect_access)
            InterlockedIncrement(&c->bad_access);
        if (!sd_has_single_custom_ace(h)) {
            OBJECT_BASIC_INFO_ obi2;
            if (c->qobj(h, 0, &obi2, sizeof(obi2), NULL) == ST_SUCCESS_)
                InterlockedIncrement(&c->bad_sd);
        }
    }
    return 0;
}

static void test_h13c_14_sib_remote_thread(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtCreateThreadEx_t ncte = (pNtCreateThreadEx_t)(void *)GetProcAddress(ntdll, "NtCreateThreadEx");
    pNtQueryObject_t qobj = (pNtQueryObject_t)(void *)GetProcAddress(ntdll, "NtQueryObject");
    CHECK(ncte != NULL && qobj != NULL, "H13C-14-SIB: ntdll exports missing");
    if (!ncte || !qobj) return;

    /* Spawn idle child process */
    WCHAR ev_name[96];
    swprintf(ev_name, 96, L"Local\\h13c14sib_stop_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE stop_ev = CreateEventW(NULL, TRUE, FALSE, ev_name);
    CHECK(stop_ev != NULL, "H13C-14-SIB: CreateEventW");
    if (!stop_ev) return;

    WCHAR self_path[MAX_PATH];
    DWORD plen = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    CHECK(plen > 0 && plen < MAX_PATH, "H13C-14-SIB: GetModuleFileNameW");
    if (!plen || plen >= MAX_PATH) { CloseHandle(stop_ev); return; }

    WCHAR cmd[MAX_PATH + 128];
    swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --sleep-child %ls", self_path, ev_name);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL spawned = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "H13C-14-SIB: CreateProcessW child failed err=%lu", (unsigned long)GetLastError());
    if (!spawned) { CloseHandle(stop_ev); return; }

    /* Allocate tiny remote thread stub: xor eax,eax; ret (x64) or ret 4 (i386) */
    void *remote_fn = VirtualAllocEx(pi.hProcess, NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(remote_fn != NULL, "H13C-14-SIB: VirtualAllocEx failed err=%lu", (unsigned long)GetLastError());
    if (remote_fn) {
#ifdef __x86_64__
        static const BYTE stub[] = { 0x31, 0xC0, 0xC3 };
#else
        static const BYTE stub[] = { 0x31, 0xC0, 0xC2, 0x04, 0x00 };
#endif
        SIZE_T wr = 0;
        CHECK(WriteProcessMemory(pi.hProcess, remote_fn, stub, sizeof(stub), &wr) && wr == sizeof(stub),
              "H13C-14-SIB: WriteProcessMemory stub failed");

        /* Build custom 1-ACE DACL SD */
        SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
        PSID world_sid = NULL;
        CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid),
              "H13C-14-SIB: AllocateAndInitializeSid");
        if (world_sid) {
            BYTE acl_buf[128];
            PACL dacl = (PACL)acl_buf;
            InitializeAcl(dacl, sizeof(acl_buf), ACL_REVISION);
            AddAccessAllowedAce(dacl, ACL_REVISION, THREAD_ALL_ACCESS, world_sid);

            SECURITY_DESCRIPTOR abs_sd;
            InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorDacl(&abs_sd, TRUE, dacl, FALSE);

            BYTE sr_sd[512];
            DWORD sr_len = sizeof(sr_sd);
            CHECK(MakeSelfRelativeSD(&abs_sd, (PSECURITY_DESCRIPTOR)sr_sd, &sr_len), "H13C-14-SIB: MakeSelfRelativeSD");

            ACCESS_MASK want_acc = THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL;
            OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, NULL, 2u /* OBJ_INHERIT */, sr_sd, NULL };

            struct rthread_obs_ctx ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.qobj = qobj;
            ctx.expect_access = want_acc;
            ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE obs = CreateThread(NULL, 0, rthread_observer, &ctx, CREATE_SUSPENDED, NULL);
            CHECK(obs != NULL && ctx.ready_ev != NULL, "H13C-14-SIB: observer thread creation");

            if (obs && ctx.ready_ev) {
                /* Two warmups to learn the exact per-iteration handle-stripe stride */
                HANDLE hw1 = NULL, hw2 = NULL;
                NTSTATUS_ st = ncte(&hw1, want_acc, &oa, pi.hProcess, remote_fn, NULL, 0, 0, 0, 0, NULL);
                CHECK(st == ST_SUCCESS_ && hw1 != NULL, "H13C-14-SIB: warmup1 remote NtCreateThreadEx st=%#lx", (unsigned long)st);
                uintptr_t hv1 = (uintptr_t)hw1;
                if (hw1) {
                    CHECK(WaitForSingleObject(hw1, 3000) == WAIT_OBJECT_0, "H13C-14-SIB: warmup remote thread did not exit");
                    DWORD hfl = 0;
                    CHECK(GetHandleInformation(hw1, &hfl) && (hfl & HANDLE_FLAG_INHERIT),
                          "H13C-14-SIB: warmup HANDLE_FLAG_INHERIT missing");
                    CHECK(sd_has_single_custom_ace(hw1), "H13C-14-SIB: warmup custom SD missing");
                    SetLastError(0);
                    CHECK(SuspendThread(hw1) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED,
                          "H13C-14-SIB: SuspendThread on restricted remote handle should fail ACCESS_DENIED");
                    CloseHandle(hw1);
                }
                st = ncte(&hw2, want_acc, &oa, pi.hProcess, remote_fn, NULL, 0, 0, 0, 0, NULL);
                CHECK(st == ST_SUCCESS_ && hw2 != NULL, "H13C-14-SIB: warmup2 remote NtCreateThreadEx st=%#lx", (unsigned long)st);
                uintptr_t hv2 = (uintptr_t)hw2;
                if (hw2) { WaitForSingleObject(hw2, 3000); CloseHandle(hw2); }
                uintptr_t step = (hv2 > hv1) ? (hv2 - hv1) : 0;
                uintptr_t prev_hv = hv2;

                ctx.focus_hv = prev_hv + step;
                ctx.skip[0] = obs;
                ctx.skip[1] = ctx.ready_ev;
                ctx.skip[2] = pi.hProcess;
                ctx.skip[3] = pi.hThread;
                ctx.skip[4] = stop_ev;

                ResumeThread(obs);
                WaitForSingleObject(ctx.ready_ev, 3000);

                for (int i = 0; i < 20; i++) {
                    /* Aim observer at the exact slot NtCreateThreadEx is about to publish BEFORE calling it */
                    ctx.focus_hv = prev_hv + step;
                    HANDLE h = NULL;
                    st = ncte(&h, want_acc, &oa, pi.hProcess, remote_fn, NULL, 0, 0, 0, 0, NULL);
                    if (st != ST_SUCCESS_ || !h) {
                        CHECK(0, "H13C-14-SIB: iter %d failed st=%#lx", i, (unsigned long)st);
                        break;
                    }
                    if ((uintptr_t)h > prev_hv) step = (uintptr_t)h - prev_hv;
                    prev_hv = (uintptr_t)h;
                    WaitForSingleObject(h, 3000);
                    CloseHandle(h);
                }

                InterlockedExchange(&ctx.stop, 1);
                WaitForSingleObject(obs, 3000);
                CloseHandle(obs);

                CHECK(ctx.saw_thread > 0, "H13C-14-SIB: observer saw 0 remote thread handles (hv1=%p hv2=%p step=%lu)",
                      (void *)hv1, (void *)hv2, (unsigned long)step);
                CHECK(ctx.bad_inherit == 0 && ctx.bad_access == 0 && ctx.bad_sd == 0,
                      "H13C-14-SIB: post-publish remote-thread race detected (saw=%ld bad_inherit=%ld bad_access=%ld bad_sd=%ld)",
                      ctx.saw_thread, ctx.bad_inherit, ctx.bad_access, ctx.bad_sd);
            }
            if (ctx.ready_ev) CloseHandle(ctx.ready_ev);
            FreeSid(world_sid);
        }
    }

    SetEvent(stop_ev);
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(stop_ev);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--sleep-child") == 0) {
        WCHAR ev_name[96];
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, ev_name, 96);
        HANDLE ev = OpenEventW(SYNCHRONIZE, FALSE, ev_name);
        if (ev) {
            WaitForSingleObject(ev, 10000);
            CloseHandle(ev);
        }
        return 0;
    }

    setup_test_pages();
    test_h13o_4_richedit();
    test_h13s_18_crypt_asn1();
    test_h13c_14_sib_remote_thread();

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W11_DEF1_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H13_W11_DEF1_1440 OK (%d checks)\n", g_checks);
    return 0;
}

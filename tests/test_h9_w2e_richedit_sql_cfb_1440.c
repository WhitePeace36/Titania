/*
 * Hunt-9 Wave 2 Batch 2E regression tests:
 *   H9G-8  (P1): RichEdit paste() GlobalSize-bounded CF_UNICODETEXT + EM_STREAMIN bounded TryBuf cap
 *   H9G-15 (P2): RichEdit ole_ImportDataObject checks e->dead after re-entrant IDataObject::GetData
 *   H9G-17 (P3): RichEdit RTF cached iconv_t + cached CF/intern in non-1252 default-font docs
 *   H9H-3  (P1): winsqlite3 %z validates/unregisters SQ_KIND_ALLOC (no double-free / non-sqlite free)
 *   H9H-8  (P2): winsqlite3 sq_valid(db) on autovacuum/errcode/errmsg* + sqlite3_close SQLITE_BUSY race
 *   H9H-4  (P1): cfb::File::open upfront can_alloc before DIFAT/FAT walk + O(N) DIFAT/FAT cycle checks
 *   H9H-5  (P1): msi_rollback backup_dir flock failure cleanup & safe fallback
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleidl.h>
#include <richedit.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)

/* =========================================================================
 * H9G-8 & H9G-17: RichEdit paste(), EM_STREAMIN cap, CP1251 + deff0 RTF
 * ========================================================================= */
struct big_stream_ctx {
    size_t sent;
    size_t limit;
    int chunks;
    DWORD fail_after;
};

static DWORD CALLBACK big_stream_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    struct big_stream_ctx *ctx = (struct big_stream_ctx *)cookie;
    if (ctx->fail_after && ctx->sent >= ctx->fail_after) { *pcb = 0; return (DWORD)0x80070070u /* ERROR_DISK_FULL */; }
    if (ctx->sent >= ctx->limit) { *pcb = 0; return 0; }
    size_t rem = ctx->limit - ctx->sent;
    LONG n = (rem < (size_t)cb) ? (LONG)rem : cb;
    static const char pfx[] = "{\\rtf1\\ansi{\\*\\h9skip ";
    static const char sfx[] = "}OK}";
    size_t plen = sizeof(pfx) - 1, slen = sizeof(sfx) - 1;
    size_t done = 0;
    while (done < (size_t)n) {
        size_t cur = ctx->sent + done;
        if (cur < plen) {
            size_t k = plen - cur;
            if (k > (size_t)n - done) k = (size_t)n - done;
            memcpy(buf + done, pfx + cur, k);
            done += k;
        } else if (cur < ctx->limit - slen) {
            size_t k = (ctx->limit - slen) - cur;
            if (k > (size_t)n - done) k = (size_t)n - done;
            memset(buf + done, 'A', k);
            done += k;
        } else {
            size_t off = cur - (ctx->limit - slen);
            size_t k = slen - off;
            if (k > (size_t)n - done) k = (size_t)n - done;
            memcpy(buf + done, sfx + off, k);
            done += k;
        }
    }
    ctx->sent += (size_t)n;
    ctx->chunks++;
    *pcb = n;
    return 0;
}

struct mem_stream_ctx {
    const char *data;
    size_t len;
    size_t pos;
};

static DWORD CALLBACK mem_stream_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    struct mem_stream_ctx *ctx = (struct mem_stream_ctx *)cookie;
    size_t rem = ctx->len - ctx->pos;
    if (!rem) { *pcb = 0; return 0; }
    LONG n = (rem < (size_t)cb) ? (LONG)rem : cb;
    memcpy(buf, ctx->data + ctx->pos, (size_t)n);
    ctx->pos += (size_t)n;
    *pcb = n;
    return 0;
}

static void test_h9g8_and_h9g17_richedit(void)
{
    HMODULE re_mod = LoadLibraryA("msftedit.dll");
    CHECK(re_mod != NULL, "LoadLibraryA(msftedit.dll)");
    if (!re_mod) return;

    HWND hwnd = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_POPUP | ES_MULTILINE,
                                0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExW RICHEDIT50W");
    if (!hwnd) return;

    /* H9G-8 part A: unterminated CF_UNICODETEXT must be bounded by GlobalSize(g) */
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 64);
    CHECK(g != NULL, "GlobalAlloc 64");
    if (g) {
        WCHAR *p = (WCHAR *)GlobalLock(g);
        CHECK(p != NULL, "GlobalLock 64");
        if (p) {
            for (int i = 0; i < 31; i++) p[i] = L'Z';
            p[31] = 0;
            GlobalUnlock(g);
        }
        /* Shrink to exact 8 bytes (4 WCHARs) leaving trailing 'Z's in heap memory after byte 8 */
        HGLOBAL g2 = GlobalReAlloc(g, 8, 0);
        if (g2) g = g2;
        p = (WCHAR *)GlobalLock(g);
        if (p) {
            p[0] = L'A'; p[1] = L'B'; p[2] = L'C'; p[3] = L'D'; /* NO NUL terminator */
            GlobalUnlock(g);
        }
        if (OpenClipboard(hwnd)) {
            EmptyClipboard();
            SetClipboardData(CF_UNICODETEXT, g);
            /* SetClipboardData NUL-terminates text handles; overwrite p[3] afterward so
             * the 8-byte HGLOBAL holds L"ABCD" with no NUL right before trailing 'Z's. */
            HANDLE cg = GetClipboardData(CF_UNICODETEXT);
            if (cg) {
                WCHAR *cp = (WCHAR *)GlobalLock(cg);
                if (cp) {
                    cp[0] = L'A'; cp[1] = L'B'; cp[2] = L'C'; cp[3] = L'D';
                    GlobalUnlock(cg);
                }
            }
            CloseClipboard();
        } else {
            GlobalFree(g);
        }
        SendMessageW(hwnd, WM_PASTE, 0, 0);
        WCHAR got[64] = { 0 };
        int len = GetWindowTextW(hwnd, got, 64);
        CHECK(len == 4 && wcscmp(got, L"ABCD") == 0,
              "H9G-8 paste OOB: len=%d got='%ls'", len, got);
    }

    /* H9G-8 part B (updated per H18F-14): >64 MiB EM_STREAMIN succeeds cleanly without OOM abort,
     * and real callback errors still propagate into es.dwError. */
    {
        struct big_stream_ctx bctx = { 0, 65u * 1024u * 1024u, 0, 0 };
        EDITSTREAM es = { (DWORD_PTR)&bctx, 0, big_stream_cb };
        LRESULT r = SendMessageW(hwnd, EM_STREAMIN, SF_RTF, (LPARAM)&es);
        WCHAR got_big[32] = { 0 };
        GetWindowTextW(hwnd, got_big, 32);
        CHECK(r > 0, "H9G-8 >64 MiB EM_STREAMIN return=%ld", (long)r);
        CHECK(es.dwError == 0 && bctx.sent == bctx.limit,
              "H9G-8 >64 MiB EM_STREAMIN err=0x%08lx sent=%zu", (unsigned long)es.dwError, bctx.sent);
        CHECK(wcscmp(got_big, L"OK") == 0, "H9G-8 >64 MiB EM_STREAMIN got='%ls'", got_big);

        struct big_stream_ctx fctx = { 0, 128u * 1024u, 0, 8192u };
        EDITSTREAM esf = { (DWORD_PTR)&fctx, 0, big_stream_cb };
        (void)SendMessageW(hwnd, EM_STREAMIN, SF_RTF, (LPARAM)&esf);
        CHECK(esf.dwError == (DWORD)0x80070070u, "H9G-8 callback error propagation dwError=0x%08lx", (unsigned long)esf.dwError);

        /* Small EM_STREAMIN still works cleanly */
        const char *hello = "hello123";
        struct mem_stream_ctx sctx = { hello, 8, 0 };
        EDITSTREAM es2 = { (DWORD_PTR)&sctx, 0, mem_stream_cb };
        LRESULT r2 = SendMessageW(hwnd, EM_STREAMIN, SF_TEXT, (LPARAM)&es2);
        WCHAR got2[32] = { 0 };
        GetWindowTextW(hwnd, got2, 32);
        CHECK(r2 == 8 && es2.dwError == 0 && wcscmp(got2, L"hello123") == 0,
              "H9G-8 small EM_STREAMIN r2=%ld err=0x%lx got='%ls'", (long)r2, (unsigned long)es2.dwError, got2);
    }

    /* H9G-17: CP1251 RTF with deff0 and 1500 control-word flushes */
    {
        const char *hdr = "{\\rtf1\\ansi\\ansicpg1251\\deff0{\\fonttbl{\\f0\\fcharset204 Arial;}}";
        const char *rep = "\\b \\'cf\\'f0\\b0 \\'e8\\'e2"; /* CP1251: U+041F U+0440 U+0438 U+0432 */
        const int reps = 1500;
        size_t hlen = strlen(hdr), rlen = strlen(rep);
        size_t total = hlen + (size_t)reps * rlen + 1;
        char *rtf = (char *)malloc(total + 1);
        CHECK(rtf != NULL, "malloc rtf");
        if (rtf) {
            memcpy(rtf, hdr, hlen);
            for (int i = 0; i < reps; i++) memcpy(rtf + hlen + (size_t)i * rlen, rep, rlen);
            rtf[total - 1] = '}';
            rtf[total] = '\0';

            struct mem_stream_ctx rctx = { rtf, total, 0 };
            EDITSTREAM es = { (DWORD_PTR)&rctx, 0, mem_stream_cb };
            DWORD t0 = GetTickCount();
            SendMessageW(hwnd, EM_STREAMIN, SF_RTF, (LPARAM)&es);
            DWORD dt = GetTickCount() - t0;
            CHECK(es.dwError == 0, "H9G-17 RTF dwError=0x%lx", (unsigned long)es.dwError);
            int wlen = GetWindowTextLengthW(hwnd);
            CHECK(wlen == reps * 4, "H9G-17 RTF wlen=%d expected=%d (dt=%lums)", wlen, reps * 4, (unsigned long)dt);
            WCHAR sample[16] = { 0 };
            GetWindowTextW(hwnd, sample, 10);
            CHECK(sample[0] == 0x041F && sample[1] == 0x0440 && sample[2] == 0x0438 && sample[3] == 0x0432 &&
                  sample[4] == 0x041F && sample[5] == 0x0440 && sample[6] == 0x0438 && sample[7] == 0x0432,
                  "H9G-17 CP1251 decode mismatch: %04x %04x %04x %04x",
                  sample[0], sample[1], sample[2], sample[3]);
            /* Verify bold on char 0 and non-bold on char 2, both keeping deff0 Arial + charset 204 */
            SendMessageW(hwnd, EM_SETSEL, 0, 1);
            CHARFORMAT2W cf = { 0 };
            cf.cbSize = sizeof(cf);
            SendMessageW(hwnd, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
            CHECK((cf.dwEffects & CFE_BOLD) != 0 && cf.bCharSet == 204 && wcscmp(cf.szFaceName, L"Arial") == 0,
                  "H9G-17 char0 cf: eff=0x%lx cs=%u face='%ls'", (unsigned long)cf.dwEffects, cf.bCharSet, cf.szFaceName);
            SendMessageW(hwnd, EM_SETSEL, 2, 3);
            memset(&cf, 0, sizeof(cf));
            cf.cbSize = sizeof(cf);
            SendMessageW(hwnd, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
            CHECK((cf.dwEffects & CFE_BOLD) == 0 && cf.bCharSet == 204 && wcscmp(cf.szFaceName, L"Arial") == 0,
                  "H9G-17 char2 cf: eff=0x%lx cs=%u face='%ls'", (unsigned long)cf.dwEffects, cf.bCharSet, cf.szFaceName);
            free(rtf);
        }
    }

    DestroyWindow(hwnd);
}

/* =========================================================================
 * H9G-15: ole_ImportDataObject checks e->dead after re-entrant GetData
 * ========================================================================= */
typedef struct re_ole_vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *m[15];
    HRESULT (WINAPI *ImportDataObject)(void *, void *, WORD, HANDLE);
} re_ole_vtbl;

typedef struct re_ole_iface {
    const re_ole_vtbl *lpVtbl;
} re_ole_iface;

static HWND g_h9g15_hwnd;
static int g_h9g15_rel_count;
static HGLOBAL g_h9g15_hglobal;

static HRESULT WINAPI rel_qi(IUnknown *self, REFIID riid, void **pp) { (void)self; (void)riid; *pp = NULL; return E_NOINTERFACE; }
static ULONG WINAPI rel_addref(IUnknown *self) { (void)self; return 2; }
static ULONG WINAPI rel_release(IUnknown *self)
{
    (void)self;
    g_h9g15_rel_count++;
    if (g_h9g15_hglobal) { GlobalFree(g_h9g15_hglobal); g_h9g15_hglobal = NULL; }
    return 0;
}
static IUnknownVtbl g_rel_vtbl = { rel_qi, rel_addref, rel_release };
static IUnknown g_rel_unk = { &g_rel_vtbl };

static HRESULT WINAPI dobj_qi(IDataObject *self, REFIID riid, void **pp) { (void)self; (void)riid; *pp = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dobj_addref(IDataObject *self) { (void)self; return 2; }
static ULONG WINAPI dobj_release(IDataObject *self) { (void)self; return 1; }
static HRESULT WINAPI dobj_getdata(IDataObject *self, FORMATETC *pfe, STGMEDIUM *pmed)
{
    (void)self;
    if (!pfe || !pmed || pfe->cfFormat != CF_UNICODETEXT) return DV_E_FORMATETC;
    /* Re-entrantly destroy the RichEdit window before returning data! */
    if (g_h9g15_hwnd) {
        DestroyWindow(g_h9g15_hwnd);
        g_h9g15_hwnd = NULL;
    }
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 10);
    if (!h) return E_OUTOFMEMORY;
    WCHAR *p = (WCHAR *)GlobalLock(h);
    if (p) { memcpy(p, L"BOOM", 10); GlobalUnlock(h); }
    g_h9g15_hglobal = h;
    pmed->tymed = TYMED_HGLOBAL;
    pmed->hGlobal = h;
    pmed->pUnkForRelease = &g_rel_unk;
    return S_OK;
}
static HRESULT WINAPI dobj_getdatahere(IDataObject *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dobj_querygetdata(IDataObject *s, FORMATETC *f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI dobj_getcanon(IDataObject *s, FORMATETC *i, FORMATETC *o) { (void)s; (void)i; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI dobj_setdata(IDataObject *s, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)s; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI dobj_enum(IDataObject *s, DWORD d, IEnumFORMATETC **o) { (void)s; (void)d; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI dobj_dadvise(IDataObject *s, FORMATETC *f, DWORD fl, IAdviseSink *a, DWORD *c) { (void)s; (void)f; (void)fl; (void)a; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI dobj_dunadvise(IDataObject *s, DWORD c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI dobj_enumdadvise(IDataObject *s, IEnumSTATDATA **o) { (void)s; (void)o; return E_NOTIMPL; }

static IDataObjectVtbl g_dobj_vtbl = {
    dobj_qi, dobj_addref, dobj_release,
    dobj_getdata, dobj_getdatahere, dobj_querygetdata, dobj_getcanon,
    dobj_setdata, dobj_enum, dobj_dadvise, dobj_dunadvise, dobj_enumdadvise
};
static IDataObject g_dobj = { &g_dobj_vtbl };

static void test_h9g15_import_reentrant(void)
{
    HWND hwnd = CreateWindowExW(0, L"RICHEDIT50W", L"init", WS_POPUP | ES_MULTILINE,
                                0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "H9G-15 CreateWindowExW");
    if (!hwnd) return;
    re_ole_iface *ole = NULL;
    LRESULT ok = SendMessageW(hwnd, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
    CHECK(ok && ole != NULL, "H9G-15 EM_GETOLEINTERFACE");
    if (!ole) { DestroyWindow(hwnd); return; }

    g_h9g15_hwnd = hwnd;
    g_h9g15_rel_count = 0;
    g_h9g15_hglobal = NULL;
    HRESULT hr = ole->lpVtbl->ImportDataObject(ole, &g_dobj, CF_UNICODETEXT, NULL);
    CHECK(hr == (HRESULT)0x800401FF /* CO_E_RELEASED */,
          "H9G-15 ImportDataObject after reentrant DestroyWindow: hr=0x%08lx", (unsigned long)hr);
    CHECK(g_h9g15_rel_count == 1,
          "H9G-15 pUnkForRelease Release count=%d (expected 1)", g_h9g15_rel_count);
    ole->lpVtbl->Release(ole);
    if (g_h9g15_hwnd) DestroyWindow(g_h9g15_hwnd);
}

/* =========================================================================
 * H9H-3 & H9H-8: winsqlite3 %z, sq_valid, sqlite3_close SQLITE_BUSY race
 * ========================================================================= */
typedef int (WINAPI *sq_open_fn)(const char *, void **);
typedef int (WINAPI *sq_close_fn)(void *);
typedef int (WINAPI *sq_prepare_v2_fn)(void *, const char *, int, void **, const char **);
typedef int (WINAPI *sq_finalize_fn)(void *);
typedef void *(WINAPI *sq_malloc_fn)(int);
typedef void (WINAPI *sq_free_fn)(void *);
typedef uint64_t (WINAPI *sq_msize_fn)(void *);
typedef char *(CDECL *sq_mprintf_fn)(const char *, ...);
typedef int (WINAPI *sq_autovac_fn)(void *, void *, void *, void *);
typedef int (WINAPI *sq_errcode_fn)(void *);
typedef const char *(WINAPI *sq_errmsg_fn)(void *);
typedef const void *(WINAPI *sq_errmsg16_fn)(void *);
typedef int (WINAPI *sq_erroff_fn)(void *);
typedef int (WINAPI *sq_autocommit_fn)(void *);

struct close_race_ctx {
    sq_close_fn p_close;
    void *db;
    volatile LONG start;
    volatile LONG done;
    int bad_rc;
};

static DWORD WINAPI close_race_thread(LPVOID arg)
{
    struct close_race_ctx *c = (struct close_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->start, 0, 0)) Sleep(0);
    for (int i = 0; i < 4000; i++) {
        int rc = c->p_close(c->db);
        if (rc != 5 /* SQLITE_BUSY */) { c->bad_rc = rc; break; }
    }
    InterlockedExchange(&c->done, 1);
    return 0;
}

static void test_h9h8_sqlite(HMODULE hsq)
{
    sq_open_fn p_open = (sq_open_fn)(void *)GetProcAddress(hsq, "sqlite3_open");
    sq_close_fn p_close = (sq_close_fn)(void *)GetProcAddress(hsq, "sqlite3_close");
    sq_prepare_v2_fn p_prep = (sq_prepare_v2_fn)(void *)GetProcAddress(hsq, "sqlite3_prepare_v2");
    sq_finalize_fn p_fin = (sq_finalize_fn)(void *)GetProcAddress(hsq, "sqlite3_finalize");
    sq_autovac_fn p_autovac = (sq_autovac_fn)(void *)GetProcAddress(hsq, "sqlite3_autovacuum_pages");
    sq_errcode_fn p_errcode = (sq_errcode_fn)(void *)GetProcAddress(hsq, "sqlite3_errcode");
    sq_errcode_fn p_exterr = (sq_errcode_fn)(void *)GetProcAddress(hsq, "sqlite3_extended_errcode");
    sq_errmsg_fn p_errmsg = (sq_errmsg_fn)(void *)GetProcAddress(hsq, "sqlite3_errmsg");
    sq_errmsg16_fn p_errmsg16 = (sq_errmsg16_fn)(void *)GetProcAddress(hsq, "sqlite3_errmsg16");
    sq_erroff_fn p_erroff = (sq_erroff_fn)(void *)GetProcAddress(hsq, "sqlite3_error_offset");
    sq_autocommit_fn p_ac = (sq_autocommit_fn)(void *)GetProcAddress(hsq, "sqlite3_get_autocommit");
    CHECK(p_open && p_close && p_prep && p_fin && p_autovac && p_errcode && p_exterr && p_errmsg && p_errmsg16 && p_erroff && p_ac,
          "H9H-8 sqlite3 exports");
    if (!p_open || !p_close || !p_prep || !p_fin || !p_autovac || !p_errcode || !p_exterr || !p_errmsg || !p_errmsg16 || !p_erroff || !p_ac)
        return;

    /* Part A: forged/unmapped/closed db rejected via sq_valid; NULL still accepted */
    unsigned char forged_db[512];
    memset(forged_db, 0, sizeof(forged_db));
    void *bad_ptr = (void *)(uintptr_t)0x1234;
    CHECK(p_autovac(forged_db, NULL, NULL, NULL) == 21 /* SQLITE_MISUSE */, "H9H-8 autovacuum forged db");
    CHECK(p_autovac(bad_ptr, NULL, NULL, NULL) == 21, "H9H-8 autovacuum unmapped db");
    CHECK(p_errcode(forged_db) == 21 && p_errcode(bad_ptr) == 21, "H9H-8 errcode forged/bad db");
    CHECK(p_exterr(forged_db) == 21 && p_exterr(bad_ptr) == 21, "H9H-8 extended_errcode forged/bad db");
    const char *em = p_errmsg(forged_db);
    const char *em2 = p_errmsg(bad_ptr);
    CHECK(em && strstr(em, "misuse") != NULL && em2 && strstr(em2, "misuse") != NULL,
          "H9H-8 errmsg forged/bad db='%s'", em ? em : "(null)");
    CHECK(p_errmsg16(forged_db) != NULL && p_errmsg16(bad_ptr) != NULL, "H9H-8 errmsg16 forged/bad db");
    CHECK(p_erroff(forged_db) == -1 && p_erroff(bad_ptr) == -1, "H9H-8 error_offset forged/bad db");

    /* NULL db preserves SQLite semantics */
    CHECK(p_errcode(NULL) == 7 /* SQLITE_NOMEM */, "H9H-8 errcode(NULL)=%d", p_errcode(NULL));
    CHECK(p_exterr(NULL) == 7, "H9H-8 extended_errcode(NULL)=%d", p_exterr(NULL));
    CHECK(p_errmsg(NULL) != NULL, "H9H-8 errmsg(NULL)");
    CHECK(p_erroff(NULL) == -1, "H9H-8 error_offset(NULL)=%d", p_erroff(NULL));

    /* Closed db rejected */
    void *cdb = NULL;
    CHECK(p_open(":memory:", &cdb) == 0 && cdb != NULL, "H9H-8 open closed_db");
    if (cdb) {
        CHECK(p_close(cdb) == 0, "H9H-8 close closed_db");
        CHECK(p_autovac(cdb, NULL, NULL, NULL) == 21, "H9H-8 autovacuum closed db");
        CHECK(p_errcode(cdb) == 21, "H9H-8 errcode closed db=%d", p_errcode(cdb));
    }

    /* Part B: concurrent sqlite3_close returning SQLITE_BUSY must NOT unregister db */
    void *db = NULL, *stmt = NULL;
    CHECK(p_open(":memory:", &db) == 0 && db != NULL, "H9H-8 open race db");
    if (db) {
        CHECK(p_prep(db, "SELECT 1", -1, &stmt, NULL) == 0 && stmt != NULL, "H9H-8 prepare");
        struct close_race_ctx rctx = { p_close, db, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, close_race_thread, &rctx, 0, NULL);
        CHECK(th != NULL, "H9H-8 CreateThread");
        if (th) {
            InterlockedExchange(&rctx.start, 1);
            int bad_ac = 0, bad_ec = 0;
            while (!InterlockedCompareExchange(&rctx.done, 0, 0)) {
                if (p_ac(db) != 1) bad_ac++;
                if (p_errcode(db) == 21 /* SQLITE_MISUSE */) bad_ec++;
            }
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(rctx.bad_rc == 0, "H9H-8 close thread saw unexpected rc=%d", rctx.bad_rc);
            CHECK(bad_ac == 0 && bad_ec == 0,
                  "H9H-8 SQLITE_BUSY close race dropped sq_valid: bad_ac=%d bad_ec=%d", bad_ac, bad_ec);
        }
        if (stmt) CHECK(p_fin(stmt) == 0, "H9H-8 finalize");
        CHECK(p_close(db) == 0, "H9H-8 final close");
        CHECK(p_close(db) == 21, "H9H-8 double close -> SQLITE_MISUSE");
    }
}

static void test_h9h3_sqlite_z(HMODULE hsq)
{
    sq_malloc_fn p_malloc = (sq_malloc_fn)(void *)GetProcAddress(hsq, "sqlite3_malloc");
    sq_free_fn p_free = (sq_free_fn)(void *)GetProcAddress(hsq, "sqlite3_free");
    sq_msize_fn p_msize = (sq_msize_fn)(void *)GetProcAddress(hsq, "sqlite3_msize");
    sq_mprintf_fn p_mprintf = (sq_mprintf_fn)(void *)GetProcAddress(hsq, "sqlite3_mprintf");
    CHECK(p_malloc && p_free && p_msize && p_mprintf, "H9H-3 exports");
    if (!p_malloc || !p_free || !p_msize || !p_mprintf) return;

    /* Valid sqlite3_malloc pointer passed to %z must be unregistered so msize==0 and subsequent free is a safe no-op */
    char *dyn = (char *)p_malloc(32);
    CHECK(dyn != NULL, "H9H-3 sqlite3_malloc");
    if (dyn) {
        strcpy(dyn, "sqlite_dyn");
        CHECK(p_msize(dyn) >= 32, "H9H-3 msize before %%z");
        char *res = p_mprintf("[%z]", dyn);
        CHECK(res && strcmp(res, "[sqlite_dyn]") == 0, "H9H-3 mprintf(%%z, dyn)='%s'", res ? res : "(null)");
        CHECK(p_msize(dyn) == 0, "H9H-3 dyn still registered after %%z! msize=%llu", (unsigned long long)p_msize(dyn));
        if (p_msize(dyn) == 0) p_free(dyn); /* safe no-op once properly unregistered */
        if (res) p_free(res);
    }

    /* Non-sqlite stack string passed to %z must NOT be passed to host free() */
    char stack_s[32];
    strcpy(stack_s, "stack_str");
    char *res2 = p_mprintf("<%z>", stack_s);
    CHECK(res2 && strcmp(res2, "<stack_str>") == 0, "H9H-3 mprintf(%%z, stack)='%s'", res2 ? res2 : "(null)");
    if (res2) p_free(res2);
}

/* =========================================================================
 * H9H-4: CFB File::open upfront can_alloc + O(N) DIFAT/FAT cycle detection
 * ========================================================================= */
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

enum { CFB_MODE_HUGE_NFAT = 0, CFB_MODE_DIFAT_CYCLE = 1, CFB_MODE_FAT_DIR_CYCLE = 2 };

typedef struct mock_lb {
    const ILockBytesVtbl *lpVtbl;
    int mode;
    uint64_t fsize;
    int read_calls;
} mock_lb;

static HRESULT WINAPI lb_qi(ILockBytes *s, REFIID r, void **pp)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ILockBytes)) { *pp = s; return S_OK; }
    *pp = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI lb_addref(ILockBytes *s) { (void)s; return 2; }
static ULONG WINAPI lb_release(ILockBytes *s) { (void)s; return 1; }
static HRESULT WINAPI lb_readat(ILockBytes *self, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    mock_lb *m = (mock_lb *)self;
    m->read_calls++;
    memset(pv, 0, cb);
    uint8_t *b = (uint8_t *)pv;
    if (off.QuadPart == 0 && cb >= 512) {
        static const uint8_t sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        memcpy(b, sig, 8);
        wr16(b + 0x18, 0x003E);
        wr16(b + 0x1A, 3);      /* major v3 */
        wr16(b + 0x1C, 0xFFFE);
        wr16(b + 0x1E, 9);      /* 512B sectors */
        wr16(b + 0x20, 6);      /* 64B mini sectors */
        wr32(b + 0x38, 4096);   /* mini_cutoff */
        wr32(b + 0x3C, 0xFFFFFFFEu); /* mf_start = ENDOFCHAIN */
        if (m->mode == CFB_MODE_HUGE_NFAT) {
            wr32(b + 0x2C, 4000000u); /* nfat: 4M * 512 = 2 GiB > 1 GiB can_alloc */
            wr32(b + 0x30, 1u);       /* dir_start */
            wr32(b + 0x44, 0u);       /* difat_start = sector 0 */
            for (uint32_t i = 0; i < 109; i++) wr32(b + 0x4C + i * 4, 100000u + i);
        } else if (m->mode == CFB_MODE_DIFAT_CYCLE) {
            wr32(b + 0x2C, 200u);     /* needs DIFAT */
            wr32(b + 0x30, 1u);
            wr32(b + 0x44, 0u);       /* difat_start = sector 0 */
            for (uint32_t i = 0; i < 109; i++) wr32(b + 0x4C + i * 4, 2u + i);
        } else {
            /* CFB_MODE_FAT_DIR_CYCLE */
            wr32(b + 0x2C, 1u);       /* 1 FAT sector at sector 0 */
            wr32(b + 0x30, 1u);       /* dir_start = sector 1 */
            wr32(b + 0x44, 0xFFFFFFFEu);
            wr32(b + 0x4C, 0u);       /* fat_secs[0] = 0 */
        }
    } else if (m->mode == CFB_MODE_HUGE_NFAT && off.QuadPart >= 512 && cb >= 512) {
        uint32_t sec = (uint32_t)((off.QuadPart / 512) - 1);
        for (uint32_t i = 0; i < 127; i++) wr32(b + i * 4, 200000u + sec * 127u + i);
        wr32(b + 127 * 4, sec + 1u); /* next DIFAT sector */
    } else if (m->mode == CFB_MODE_DIFAT_CYCLE && off.QuadPart == 512 && cb >= 512) {
        for (uint32_t i = 0; i < 127; i++) wr32(b + i * 4, 120u + i);
        wr32(b + 127 * 4, 0u); /* self-cycle back to sector 0! */
    } else if (m->mode == CFB_MODE_FAT_DIR_CYCLE && off.QuadPart == 512 && cb >= 512) {
        /* FAT sector 0: sector 0 = FATSECT, sector 1 -> 2, sector 2 -> 1 (dir cycle!) */
        for (uint32_t i = 0; i < 128; i++) wr32(b + i * 4, 0xFFFFFFFFu);
        wr32(b + 0 * 4, 0xFFFFFFFDu);
        wr32(b + 1 * 4, 2u);
        wr32(b + 2 * 4, 1u);
    }
    if (pcbRead) *pcbRead = cb;
    return S_OK;
}
static HRESULT WINAPI lb_writeat(ILockBytes *s, ULARGE_INTEGER o, const void *p, ULONG c, ULONG *w) { (void)s; (void)o; (void)p; (void)c; (void)w; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI lb_flush(ILockBytes *s) { (void)s; return S_OK; }
static HRESULT WINAPI lb_setsize(ILockBytes *s, ULARGE_INTEGER n) { (void)s; (void)n; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI lb_lock(ILockBytes *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI lb_unlock(ILockBytes *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI lb_stat(ILockBytes *self, STATSTG *ps, DWORD f)
{
    mock_lb *m = (mock_lb *)self;
    (void)f;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_LOCKBYTES;
    ps->cbSize.QuadPart = m->fsize;
    return S_OK;
}

static const ILockBytesVtbl g_lb_vtbl = {
    lb_qi, lb_addref, lb_release,
    lb_readat, lb_writeat, lb_flush, lb_setsize, lb_lock, lb_unlock, lb_stat
};

typedef HRESULT (WINAPI *stg_open_lb_fn)(ILockBytes *, IStorage *, DWORD, void *, DWORD, IStorage **);

static void test_h9h4_cfb(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "LoadLibraryA(ole32.dll)");
    if (!hole) return;
    stg_open_lb_fn p_open_lb = (stg_open_lb_fn)(void *)GetProcAddress(hole, "StgOpenStorageOnILockBytes");
    CHECK(p_open_lb != NULL, "StgOpenStorageOnILockBytes");
    if (!p_open_lb) return;

    /* Case 1: huge nfat rejected upfront BEFORE reading any DIFAT sector */
    {
        mock_lb lb = { &g_lb_vtbl, CFB_MODE_HUGE_NFAT, 32ULL << 30, 0 };
        IStorage *stg = NULL;
        HRESULT hr = p_open_lb((ILockBytes *)&lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
        CHECK(hr == STG_E_INSUFFICIENTMEMORY, "H9H-4 huge nfat hr=0x%08lx", (unsigned long)hr);
        CHECK(lb.read_calls == 1, "H9H-4 huge nfat read_calls=%d (expected 1, header only!)", lb.read_calls);
        if (stg) IStorage_Release(stg);
    }

    /* Case 2: DIFAT cycle cleanly rejected */
    {
        mock_lb lb = { &g_lb_vtbl, CFB_MODE_DIFAT_CYCLE, 512ULL * 256, 0 };
        IStorage *stg = NULL;
        HRESULT hr = p_open_lb((ILockBytes *)&lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
        CHECK(hr == STG_E_DOCFILECORRUPT, "H9H-4 DIFAT cycle hr=0x%08lx", (unsigned long)hr);
        if (stg) IStorage_Release(stg);
    }

    /* Case 3: FAT directory chain cycle cleanly rejected */
    {
        mock_lb lb = { &g_lb_vtbl, CFB_MODE_FAT_DIR_CYCLE, 512ULL * 16, 0 };
        IStorage *stg = NULL;
        HRESULT hr = p_open_lb((ILockBytes *)&lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
        CHECK(hr == STG_E_DOCFILECORRUPT, "H9H-4 FAT dir cycle hr=0x%08lx", (unsigned long)hr);
        if (stg) IStorage_Release(stg);
    }
}

/* =========================================================================
 * H9H-5: MSI rollback backup_dir flock failure cleanup + normal rollback
 * ========================================================================= */
typedef ULONG MSIHANDLE_;
typedef UINT (WINAPI *msi_open_db_fn)(LPCSTR, LPCSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *msi_open_view_fn)(MSIHANDLE_, LPCSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *msi_view_exec_fn)(MSIHANDLE_, MSIHANDLE_);
typedef UINT (WINAPI *msi_view_close_fn)(MSIHANDLE_);
typedef UINT (WINAPI *msi_commit_fn)(MSIHANDLE_);
typedef UINT (WINAPI *msi_close_fn)(MSIHANDLE_);
typedef UINT (WINAPI *msi_install_fn)(LPCSTR, LPCSTR);

static int count_tt_dirs(const char *dir)
{
    char pat[MAX_PATH];
    snprintf(pat, sizeof(pat), "%s\\tt*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

static void test_h9h5_msi_rollback(int expect_flock_fail)
{
    HMODULE hmsi = LoadLibraryA("msi.dll");
    CHECK(hmsi != NULL, "LoadLibraryA(msi.dll)");
    if (!hmsi) return;
    msi_open_db_fn p_open = (msi_open_db_fn)(void *)GetProcAddress(hmsi, "MsiOpenDatabaseA");
    msi_open_view_fn p_view = (msi_open_view_fn)(void *)GetProcAddress(hmsi, "MsiDatabaseOpenViewA");
    msi_view_exec_fn p_exec = (msi_view_exec_fn)(void *)GetProcAddress(hmsi, "MsiViewExecute");
    msi_view_close_fn p_vclose = (msi_view_close_fn)(void *)GetProcAddress(hmsi, "MsiViewClose");
    msi_commit_fn p_commit = (msi_commit_fn)(void *)GetProcAddress(hmsi, "MsiDatabaseCommit");
    msi_close_fn p_close = (msi_close_fn)(void *)GetProcAddress(hmsi, "MsiCloseHandle");
    msi_install_fn p_inst = (msi_install_fn)(void *)GetProcAddress(hmsi, "MsiInstallProductA");
    CHECK(p_open && p_view && p_exec && p_vclose && p_commit && p_close && p_inst, "H9H-5 msi exports");
    if (!p_open || !p_view || !p_exec || !p_vclose || !p_commit || !p_close || !p_inst) return;

    const char *dir = "C:\\h9h5_rb";
    const char *ini = "C:\\h9h5_rb\\app.ini";
    const char *pkg = "C:\\h9h5_rb\\p.msi";
    const char *seen = "C:\\h9h5_rb\\seen.txt";
    CreateDirectoryA(dir, NULL);
    DeleteFileA(pkg);
    DeleteFileA(seen);

    /* Write original app.ini */
    {
        HANDLE f = CreateFileA(ini, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD w = 0;
        const char *orig = "[s]\r\nk=old\r\n";
        CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, orig, (DWORD)strlen(orig), &w, NULL), "H9H-5 write app.ini");
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }

    /* Build minimal MSI that modifies app.ini and then fails to trigger rollback */
    MSIHANDLE_ db = 0;
    UINT r = p_open(pkg, (LPCSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == 0 && db != 0, "H9H-5 MsiOpenDatabaseA r=%u", r);
    if (!r && db) {
        static const char *const qs[] = {
            "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
            "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
            "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
            "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)",
            "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
            "INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`) VALUES ('C1', 'TARGETDIR', 0)",
            "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
            "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')",
            "CREATE TABLE `IniFile` (`IniFile` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `DirProperty` CHAR(72), `Section` CHAR(96) NOT NULL, `Key` CHAR(128) NOT NULL, `Value` CHAR(255) NOT NULL, `Action` SHORT NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `IniFile`)",
            "INSERT INTO `IniFile` (`IniFile`, `FileName`, `DirProperty`, `Section`, `Key`, `Value`, `Action`, `Component_`) VALUES ('i1', 'app.ini', 'WHERE', 's', 'k', 'new', 0, 'C1')",
            "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
            "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('Check', 50, 'SELFEXE', '--check-ttdir')",
            "INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES ('Fail', 19, 'fails')",
            "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('WriteIniValues', 5100)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallExecute', 5500)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('Check', 6000)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('Fail', 'DIE', 6500)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)"
        };
        for (size_t i = 0; i < sizeof(qs) / sizeof(qs[0]); i++) {
            MSIHANDLE_ v = 0;
            UINT vr = p_view(db, qs[i], &v);
            if (!vr) { vr = p_exec(v, 0); p_vclose(v); p_close(v); }
            CHECK(!vr, "H9H-5 SQL[%zu] vr=%u", i, vr);
        }
        CHECK(p_commit(db) == 0, "H9H-5 MsiDatabaseCommit");
        p_close(db);

        char me[MAX_PATH] = { 0 }, props[MAX_PATH + 160];
        GetModuleFileNameA(NULL, me, sizeof(me));
        snprintf(props, sizeof(props), "TARGETDIR=\"%s\" WHERE=\"%s\" SELFEXE=\"%s\" DIE=1", dir, dir, me);
        UINT ir = p_inst(pkg, props);
        CHECK(ir == ERROR_INSTALL_FAILURE, "H9H-5 MsiInstallProductA expected 1603 got %u", ir);

        /* Verify mid-install state: WriteIniValues ran (saw k=new) AND tt* dir count is 0 on flock_fail / >=1 on normal */
        char sbuf[64] = { 0 };
        DWORD sgot = 0;
        HANDLE sf = CreateFileA(seen, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (sf != INVALID_HANDLE_VALUE) { ReadFile(sf, sbuf, sizeof(sbuf) - 1, &sgot, NULL); CloseHandle(sf); }
        int mid_tt = -1, saw_new = 0;
        sscanf(sbuf, "%d %d", &mid_tt, &saw_new);
        CHECK(sgot > 0 && saw_new == 1 && (expect_flock_fail ? (mid_tt == 0) : (mid_tt >= 1)),
              "H9H-5 mid-install Config.Msi/tt* count=%d saw_new=%d (sgot=%lu, expect_flock_fail=%d)",
              mid_tt, saw_new, (unsigned long)sgot, expect_flock_fail);

        /* Verify app.ini was rolled back to 'old' and no stray tt* dir remains */
        char buf[128] = { 0 };
        DWORD got = 0;
        HANDLE f = CreateFileA(ini, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { ReadFile(f, buf, sizeof(buf) - 1, &got, NULL); CloseHandle(f); }
        CHECK(strstr(buf, "k=old") != NULL && strstr(buf, "k=new") == NULL,
              "H9H-5 rollback content='%s' (flock_fail=%d)", buf, expect_flock_fail);
        int leftover = count_tt_dirs("C:\\Config.Msi");
        CHECK(leftover == 0, "H9H-5 leftover Config.Msi/tt* dirs=%d", leftover);
    }

    DeleteFileA(seen);
    DeleteFileA(pkg);
    DeleteFileA(ini);
    RemoveDirectoryA(dir);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--check-ttdir")) {
        int n = count_tt_dirs("C:\\Config.Msi");
        char ibuf[128] = { 0 };
        DWORD igot = 0;
        HANDLE inf = CreateFileA("C:\\h9h5_rb\\app.ini", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (inf != INVALID_HANDLE_VALUE) { ReadFile(inf, ibuf, sizeof(ibuf) - 1, &igot, NULL); CloseHandle(inf); }
        int saw_new = (strstr(ibuf, "k=new") != NULL) ? 1 : 0;
        char out[32];
        int len = snprintf(out, sizeof(out), "%d %d\n", n, saw_new);
        HANDLE f = CreateFileA("C:\\h9h5_rb\\seen.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(f, out, (DWORD)len, &w, NULL); CloseHandle(f); }
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "--msi-flock-fail")) {
        test_h9h5_msi_rollback(1);
        if (g_fail) { printf("FAIL (%d)\n", g_fail); return 1; }
        printf("TEST_H9_W2E_RICHEDIT_SQL_CFB_1440 MSI_FLOCK_FAIL OK\n");
        return 0;
    }

    test_h9g8_and_h9g17_richedit();
    test_h9g15_import_reentrant();

    HMODULE hsq = LoadLibraryA("winsqlite3.dll");
    CHECK(hsq != NULL, "LoadLibraryA(winsqlite3.dll)");
    if (hsq) test_h9h8_sqlite(hsq);

    test_h9h4_cfb();
    test_h9h5_msi_rollback(0);

    if (hsq) test_h9h3_sqlite_z(hsq);

    if (g_fail) { printf("FAIL (%d)\n", g_fail); return 1; }
    printf("TEST_H9_W2E_RICHEDIT_SQL_CFB_1440 OK\n");
    return 0;
}

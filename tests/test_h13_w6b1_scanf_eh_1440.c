/*
 * Hunt-13 Wave 6B-1 regression test:
 *   H13E-1  (P0): UCRT __stdio_common_vfwscanf ISO C99 narrow %s/%c (no 2x WCHAR buffer overflow),
 *                 legacy opt=2 & msvcrt fwscanf/fwscanf_s/_winput_s still wide %s
 *   H13E-10 (P2): UCRT float scanf "0info"/"0infinity"/"0nan"/"0xinf" must not enter inf/nan after '0'/'0x'
 *   H13E-3  (P1): RTTI validation at exact page boundary before PAGE_NOACCESS (short ".H\0" type_info,
 *                 x64 4-byte BaseClassArray RVA, x64 4-byte vbtable displacement) + long template name
 *   H13E-4  (P1): msvcrt __dllonexit thread safety (8 threads x 200 concurrent registrations) + bounds checks
 *   H13E-8  (P1): __CxxExceptionFilter/__CxxDetectRethrow NULL ExceptionRecord + __FrameUnwindFilter set_terminate
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <math.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, #cond); \
        fails++; \
    } \
} while (0)

/* ---- H13E-1: UCRT __stdio_common_vfwscanf ISO C99 vs legacy wide ---- */
typedef int (__cdecl *vfwscanf_fn)(uint64_t, void *, const wchar_t *, void *, va_list);
typedef int (__cdecl *vsscanf_fn)(uint64_t, const char *, size_t, const char *, void *, va_list);
typedef int (__cdecl *vswscanf_fn)(uint64_t, const wchar_t *, size_t, const wchar_t *, void *, va_list);
typedef void *(__cdecl *fopen_fn)(const char *, const char *);
typedef int (__cdecl *fclose_fn)(void *);
typedef int (__cdecl *fwscanf_fn)(void *, const wchar_t *, ...);
typedef int (__cdecl *winput_s_fn)(void *, const wchar_t *, va_list);

static int call_vfwscanf(vfwscanf_fn fn, uint64_t opt, void *fp, const wchar_t *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(opt, fp, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int call_winput_s(winput_s_fn fn, void *fp, const wchar_t *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(fp, fmt, ap);
    va_end(ap);
    return r;
}

static int call_vsscanf(vsscanf_fn fn, uint64_t opt, const char *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(opt, s, (size_t)-1, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int call_vswscanf(vswscanf_fn fn, uint64_t opt, const wchar_t *s, const wchar_t *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(opt, s, (size_t)-1, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static void test_h13e1_vfwscanf(void)
{
    HMODULE u = LoadLibraryA("ucrtbase.dll");
    HMODULE m = GetModuleHandleA("msvcrt.dll");
    CHECK(u != NULL && m != NULL);
    if (!u || !m) return;

    vfwscanf_fn p_vfwscanf = (vfwscanf_fn)GetProcAddress(u, "__stdio_common_vfwscanf");
    fopen_fn u_fopen = (fopen_fn)GetProcAddress(u, "fopen");
    fclose_fn u_fclose = (fclose_fn)GetProcAddress(u, "fclose");
    fopen_fn m_fopen = (fopen_fn)GetProcAddress(m, "fopen");
    fclose_fn m_fclose = (fclose_fn)GetProcAddress(m, "fclose");
    fwscanf_fn m_fwscanf = (fwscanf_fn)GetProcAddress(m, "fwscanf");
    fwscanf_fn m_fwscanf_s = (fwscanf_fn)GetProcAddress(m, "fwscanf_s");
    winput_s_fn m_winput_s = (winput_s_fn)GetProcAddress(m, "_winput_s");
    CHECK(p_vfwscanf && u_fopen && u_fclose && m_fopen && m_fclose && m_fwscanf && m_fwscanf_s && m_winput_s);
    if (!p_vfwscanf || !u_fopen || !u_fclose || !m_fopen || !m_fclose || !m_fwscanf || !m_fwscanf_s || !m_winput_s)
        return;

    char tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmpdir), tmpdir);
    CHECK(n > 0 && n < sizeof(tmpdir));
    CHECK(GetTempFileNameA(tmpdir, "h13", 0, path) != 0);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        const char data[] = "hello world X\n";
        DWORD nw = 0;
        CHECK(WriteFile(hf, data, (DWORD)(sizeof(data) - 1), &nw, NULL) && nw == sizeof(data) - 1);
        CloseHandle(hf);
    }

    /* 1. UCRT ISO C99 mode (opt = 0): %s writes narrow char, %ls writes WCHAR, %c writes 1 char */
    {
        void *fp = u_fopen(path, "r");
        CHECK(fp != NULL);
        if (fp) {
            struct {
                char buf[8];
                unsigned char guard[8];
            } s;
            struct {
                char ch;
                unsigned char guard[7];
            } c;
            wchar_t wbuf[16];
            memset(s.buf, 0xCC, sizeof(s.buf));
            memset(s.guard, 0xAA, sizeof(s.guard));
            memset(&c, 0xBB, sizeof(c));
            memset(wbuf, 0xDD, sizeof(wbuf));

            int r = call_vfwscanf(p_vfwscanf, 0, fp, L"%s %ls %c", s.buf, wbuf, &c.ch);
            CHECK(r == 3);
            CHECK(memcmp(s.buf, "hello", 6) == 0);
            for (int i = 0; i < 8; i++) CHECK(s.guard[i] == 0xAA);
            CHECK(wcscmp(wbuf, L"world") == 0);
            CHECK(c.ch == 'X');
            for (int i = 0; i < 7; i++) CHECK(c.guard[i] == 0xBB);
            u_fclose(fp);
        }
    }

    /* 2. UCRT legacy wide mode (opt = 2 = _CRT_INTERNAL_SCANF_LEGACY_WIDE_SPECIFIERS): %s wide, %S narrow */
    {
        void *fp = u_fopen(path, "r");
        CHECK(fp != NULL);
        if (fp) {
            wchar_t wbuf[16] = { 0 };
            char nbuf[16] = { 0 };
            int r = call_vfwscanf(p_vfwscanf, 2, fp, L"%s %S", wbuf, nbuf);
            CHECK(r == 2);
            CHECK(wcscmp(wbuf, L"hello") == 0);
            CHECK(strcmp(nbuf, "world") == 0);
            u_fclose(fp);
        }
    }

    /* 3. Legacy msvcrt fwscanf / fwscanf_s / _winput_s keep legacy wide %s */
    {
        void *fp = m_fopen(path, "r");
        CHECK(fp != NULL);
        if (fp) {
            wchar_t wbuf[16] = { 0 };
            char nbuf[16] = { 0 };
            int r = m_fwscanf(fp, L"%s %S", wbuf, nbuf);
            CHECK(r == 2);
            CHECK(wcscmp(wbuf, L"hello") == 0);
            CHECK(strcmp(nbuf, "world") == 0);
            m_fclose(fp);
        }
    }
    {
        void *fp = m_fopen(path, "r");
        CHECK(fp != NULL);
        if (fp) {
            wchar_t wbuf[16] = { 0 };
            int r = m_fwscanf_s(fp, L"%s", wbuf, (unsigned)16);
            CHECK(r == 1);
            CHECK(wcscmp(wbuf, L"hello") == 0);
            m_fclose(fp);
        }
    }
    {
        void *fp = m_fopen(path, "r");
        CHECK(fp != NULL);
        if (fp) {
            wchar_t wbuf[16] = { 0 };
            int r = call_winput_s(m_winput_s, fp, L"%s", wbuf, (unsigned)16);
            CHECK(r == 1);
            CHECK(wcscmp(wbuf, L"hello") == 0);
            m_fclose(fp);
        }
    }

    DeleteFileA(path);
}

/* ---- H13E-10: UCRT float scanf "0info"/"0infinity"/"0nan"/"0xinf" ---- */
static void test_h13e10_scanf_0inf(void)
{
    HMODULE u = LoadLibraryA("ucrtbase.dll");
    CHECK(u != NULL);
    if (!u) return;

    vsscanf_fn p_vsscanf = (vsscanf_fn)GetProcAddress(u, "__stdio_common_vsscanf");
    vswscanf_fn p_vswscanf = (vswscanf_fn)GetProcAddress(u, "__stdio_common_vswscanf");
    CHECK(p_vsscanf && p_vswscanf);
    if (!p_vsscanf || !p_vswscanf) return;

    float x = -1.0f;
    char tail[32];

    memset(tail, 0, sizeof(tail));
    x = -1.0f;
    CHECK(call_vsscanf(p_vsscanf, 0, "0info", "%f%s", &x, tail) == 2);
    CHECK(x == 0.0f && strcmp(tail, "info") == 0);

    memset(tail, 0, sizeof(tail));
    x = -1.0f;
    CHECK(call_vsscanf(p_vsscanf, 0, "0infinity", "%f%s", &x, tail) == 2);
    CHECK(x == 0.0f && strcmp(tail, "infinity") == 0);

    memset(tail, 0, sizeof(tail));
    x = -1.0f;
    CHECK(call_vsscanf(p_vsscanf, 0, "0nan", "%f%s", &x, tail) == 2);
    CHECK(x == 0.0f && strcmp(tail, "nan") == 0);

    memset(tail, 0, sizeof(tail));
    x = -1.0f;
    CHECK(call_vsscanf(p_vsscanf, 0, "+0inf", "%f%s", &x, tail) == 2);
    CHECK(x == 0.0f && strcmp(tail, "inf") == 0);

    memset(tail, 0, sizeof(tail));
    x = 1.0f;
    CHECK(call_vsscanf(p_vsscanf, 0, "-0nan", "%f%s", &x, tail) == 2);
    CHECK(x == 0.0f && signbit(x) && strcmp(tail, "nan") == 0);

    /* "0xinf" must not enter infinity matcher */
    memset(tail, 0, sizeof(tail));
    x = -1.0f;
    CHECK(call_vsscanf(p_vsscanf, 0, "0xinf", "%f%s", &x, tail) == 0);

    /* Sanity: hex float, inf, -infinity, nan still work */
    x = 0.0f;
    CHECK(call_vsscanf(p_vsscanf, 0, "0x1p0", "%f", &x) == 1 && x == 1.0f);
    x = 0.0f;
    CHECK(call_vsscanf(p_vsscanf, 0, "inf", "%f", &x) == 1 && isinf(x) && x > 0);
    x = 0.0f;
    CHECK(call_vsscanf(p_vsscanf, 0, "-infinity", "%f", &x) == 1 && isinf(x) && x < 0);
    x = 0.0f;
    CHECK(call_vsscanf(p_vsscanf, 0, "nan", "%f", &x) == 1 && isnan(x));

    /* Wide UCRT vswscanf */
    wchar_t wtail[32] = { 0 };
    x = -1.0f;
    CHECK(call_vswscanf(p_vswscanf, 0, L"0info", L"%f%ls", &x, wtail) == 2);
    CHECK(x == 0.0f && wcscmp(wtail, L"info") == 0);
}

/* ---- H13E-3: RTTI page-edge validation (short ".H\0", 4-byte RVA, 4-byte vbtable disp) ---- */
typedef struct {
    char *undecorated;
    char decorated[1];
} ti_data_t;

typedef struct {
    const void *vtable;
    ti_data_t data;
} ti_t;

typedef struct {
    int this_offset, vbase_descr, vbase_offset;
} pmd_t;

#ifdef _WIN64
typedef struct {
    UINT signature;
    int offset;
    UINT cd_offset;
    UINT type_descriptor;
    UINT hierarchy;
    UINT self;
} rtti_col_t;

typedef struct {
    UINT signature, attributes, count, bases;
} rtti_hier_t;

typedef struct {
    UINT type_descriptor, num_contained;
    pmd_t where;
    UINT attributes, hierarchy;
} rtti_base_desc_t;
#else
typedef struct {
    UINT signature;
    int offset;
    UINT cd_offset;
    const ti_t *type_descriptor;
    const void *hierarchy;
} rtti_col_t;

typedef struct {
    UINT signature, attributes, count;
    const void *const *bases;
} rtti_hier_t;

typedef struct {
    const ti_t *type_descriptor;
    UINT num_contained;
    pmd_t where;
    UINT attributes;
} rtti_base_desc_t;
#endif

typedef const void *(__cdecl *rt_typeid_fn)(void *);
typedef void *(__cdecl *rt_dyncast_fn)(void *, int, const void *, const void *, BOOL);

static void test_h13e3_rtti_page_edge(void)
{
    HMODULE m = GetModuleHandleA("msvcrt.dll");
    rt_typeid_fn p_typeid = (rt_typeid_fn)GetProcAddress(m, "__RTtypeid");
    rt_dyncast_fn p_dyncast = (rt_dyncast_fn)GetProcAddress(m, "__RTDynamicCast");
    CHECK(p_typeid && p_dyncast);
    if (!p_typeid || !p_dyncast) return;

    /* 7 contiguous pages:
     *   p0: RW (vftable, col, hier, base_desc, obj, long_td)
     *   p1: RW (short ".H\0" type_info ending at exact last byte p1+4095)
     *   p2: PAGE_NOACCESS
     *   p3: RW (single 4-byte BaseClassArray entry at exact last 4 bytes p3+4092..4095)
     *   p4: PAGE_NOACCESS
     *   p5: RW (vbtable with 4-byte disp at exact last 4 bytes p5+4092..4095)
     *   p6: PAGE_NOACCESS
     */
    char *mem = (char *)VirtualAlloc(NULL, 7 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL);
    if (!mem) return;

    DWORD oldp = 0;
    CHECK(VirtualProtect(mem + 2 * 4096, 4096, PAGE_NOACCESS, &oldp));
    CHECK(VirtualProtect(mem + 4 * 4096, 4096, PAGE_NOACCESS, &oldp));
    CHECK(VirtualProtect(mem + 6 * 4096, 4096, PAGE_NOACCESS, &oldp));

    char *p0 = mem + 0 * 4096;
    char *p1 = mem + 1 * 4096;
    char *p3 = mem + 3 * 4096;
    char *p5 = mem + 5 * 4096;

    /* Short 3-byte decorated name ".H\0" flush against PAGE_NOACCESS at p2 */
    size_t dec_off = offsetof(ti_t, data) + offsetof(ti_data_t, decorated);
    ti_t *td = (ti_t *)(p1 + 4096 - dec_off - 3);
    td->vtable = p0;
    td->data.undecorated = NULL;
    memcpy(td->data.decorated, ".H", 3);

    /* vbtable: vbt[0]=0 at p5+4088, vbt[1]=16 at exact p5+4092..4095 */
    int *vbt = (int *)(p5 + 4088);
    vbt[0] = 0;
    vbt[1] = 16;

    /* Main objects in p0 */
    void **vftable = (void **)p0;
    rtti_col_t *col = (rtti_col_t *)(p0 + 64);
    rtti_hier_t *hier = (rtti_hier_t *)(p0 + 128);
    rtti_base_desc_t *bd = (rtti_base_desc_t *)(p0 + 192);
    struct {
        void *vfptr;
        void *vbptr;
        char pad[48];
    } *obj = (void *)(p0 + 256);

    vftable[0] = col;
    vftable[1] = (void *)test_h13e3_rtti_page_edge;
    obj->vfptr = &vftable[1];
    obj->vbptr = vbt;

    bd->num_contained = 0;
    bd->where.this_offset = 8;
    bd->where.vbase_descr = (int)sizeof(void *);
    bd->where.vbase_offset = 4;
    bd->attributes = 0;

    hier->signature = 0;
    hier->attributes = 0;
    hier->count = 1;

    col->offset = 0;
    col->cd_offset = 0;

#ifdef _WIN64
    col->signature = 1;
    col->type_descriptor = (UINT)((char *)td - mem);
    col->hierarchy = (UINT)((char *)hier - mem);
    col->self = (UINT)((char *)col - mem);
    *(UINT *)(p3 + 4092) = (UINT)((char *)bd - mem);
    hier->bases = (UINT)((p3 + 4092) - mem);
    bd->type_descriptor = (UINT)((char *)td - mem);
    bd->hierarchy = (UINT)((char *)hier - mem);
#else
    col->signature = 0;
    col->type_descriptor = td;
    col->hierarchy = hier;
    *(const void **)(p3 + 4092) = bd;
    hier->bases = (const void *const *)(p3 + 4092);
    bd->type_descriptor = td;
#endif

    const void *got_ti = p_typeid(obj);
    CHECK(got_ti == td);

    void *casted = p_dyncast(obj, 0, td, td, 0);
    void *expected = (char *)obj + sizeof(void *) + 16 + 8;
    CHECK(casted == expected);

    /* Also verify a >256-byte decorated template name is accepted */
    ti_t *long_td = (ti_t *)(p0 + 512);
    long_td->vtable = p0;
    long_td->data.undecorated = NULL;
    memcpy(long_td->data.decorated, ".?AV", 4);
    memset(long_td->data.decorated + 4, 'A', 300);
    memcpy(long_td->data.decorated + 304, "@@", 3);

    void **vft2 = (void **)(p0 + 1024);
    rtti_col_t *col2 = (rtti_col_t *)(p0 + 1088);
    rtti_hier_t *hier2 = (rtti_hier_t *)(p0 + 1152);
    rtti_base_desc_t *bd2 = (rtti_base_desc_t *)(p0 + 1216);
    void *obj2 = (void *)(p0 + 1280);
    vft2[0] = col2;
    vft2[1] = (void *)test_h13e3_rtti_page_edge;
    *(void **)obj2 = &vft2[1];
    bd2->num_contained = 0;
    bd2->where.this_offset = 0;
    bd2->where.vbase_descr = -1;
    bd2->where.vbase_offset = 0;
    bd2->attributes = 0;
    hier2->signature = 0;
    hier2->attributes = 0;
    hier2->count = 1;
    col2->offset = 0;
    col2->cd_offset = 0;
#ifdef _WIN64
    col2->signature = 1;
    col2->type_descriptor = (UINT)((char *)long_td - mem);
    col2->hierarchy = (UINT)((char *)hier2 - mem);
    col2->self = (UINT)((char *)col2 - mem);
    *(UINT *)(p0 + 1344) = (UINT)((char *)bd2 - mem);
    hier2->bases = (UINT)((p0 + 1344) - mem);
    bd2->type_descriptor = (UINT)((char *)long_td - mem);
    bd2->hierarchy = (UINT)((char *)hier2 - mem);
#else
    col2->signature = 0;
    col2->type_descriptor = long_td;
    col2->hierarchy = hier2;
    *(const void **)(p0 + 1344) = bd2;
    hier2->bases = (const void *const *)(p0 + 1344);
    bd2->type_descriptor = long_td;
#endif
    CHECK(p_typeid(obj2) == long_td);

    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---- H13E-4: __dllonexit thread safety & bounds validation ---- */
typedef void (__cdecl *onexit_fn)(void);
typedef onexit_fn (__cdecl *dllonexit_fn)(onexit_fn, onexit_fn **, onexit_fn **);
typedef void (__cdecl *crt_free_fn)(void *);

static void __cdecl dummy_onexit_0(void) {}
static void __cdecl dummy_onexit_1(void) {}
static void __cdecl dummy_onexit_2(void) {}
static void __cdecl dummy_onexit_3(void) {}
static void __cdecl dummy_onexit_4(void) {}
static void __cdecl dummy_onexit_5(void) {}
static void __cdecl dummy_onexit_6(void) {}
static void __cdecl dummy_onexit_7(void) {}

static const onexit_fn dummy_fns[8] = {
    dummy_onexit_0, dummy_onexit_1, dummy_onexit_2, dummy_onexit_3,
    dummy_onexit_4, dummy_onexit_5, dummy_onexit_6, dummy_onexit_7
};

typedef struct {
    dllonexit_fn fn;
    HANDLE go_ev;
    onexit_fn **pbegin;
    onexit_fn **pend;
    onexit_fn cb;
    int ok_count;
} onexit_thr_ctx;

static DWORD WINAPI onexit_worker(void *arg)
{
    onexit_thr_ctx *c = (onexit_thr_ctx *)arg;
    WaitForSingleObject(c->go_ev, 5000);
    int ok = 0;
    for (int i = 0; i < 200; i++) {
        if (c->fn(c->cb, c->pbegin, c->pend) == c->cb)
            ok++;
    }
    c->ok_count = ok;
    return 0;
}

static void test_h13e4_dllonexit(void)
{
    HMODULE m = GetModuleHandleA("msvcrt.dll");
    dllonexit_fn p_dllonexit = (dllonexit_fn)GetProcAddress(m, "__dllonexit");
    crt_free_fn p_free = (crt_free_fn)GetProcAddress(m, "free");
    CHECK(p_dllonexit && p_free);
    if (!p_dllonexit || !p_free) return;

    /* Bounds & NULL rejection */
    onexit_fn dummy_arr[4] = { 0 };
    onexit_fn *bad_b = &dummy_arr[2], *bad_e = &dummy_arr[1];
    CHECK(p_dllonexit(dummy_onexit_0, &bad_b, &bad_e) == NULL);
    CHECK(bad_b == &dummy_arr[2] && bad_e == &dummy_arr[1]);

    onexit_fn *mis_b = &dummy_arr[0], *mis_e = (onexit_fn *)((char *)&dummy_arr[0] + 1);
    CHECK(p_dllonexit(dummy_onexit_0, &mis_b, &mis_e) == NULL);

    CHECK(p_dllonexit(NULL, &bad_b, &bad_e) == NULL);
    CHECK(p_dllonexit(dummy_onexit_0, NULL, &bad_e) == NULL);
    CHECK(p_dllonexit(dummy_onexit_0, &bad_b, NULL) == NULL);

    /* Concurrent 8 threads x 200 registrations = 1600 exact entries */
    onexit_fn *begin = NULL, *end = NULL;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);
    if (!ev) return;

    onexit_thr_ctx ctx[8];
    HANDLE th[8];
    for (int i = 0; i < 8; i++) {
        ctx[i].fn = p_dllonexit;
        ctx[i].go_ev = ev;
        ctx[i].pbegin = &begin;
        ctx[i].pend = &end;
        ctx[i].cb = dummy_fns[i];
        ctx[i].ok_count = 0;
        th[i] = CreateThread(NULL, 0, onexit_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL);
    }
    SetEvent(ev);
    DWORD wr = WaitForMultipleObjects(8, th, TRUE, 5000);
    CHECK(wr == WAIT_OBJECT_0);
    for (int i = 0; i < 8; i++) {
        if (th[i]) CloseHandle(th[i]);
        CHECK(ctx[i].ok_count == 200);
    }
    CloseHandle(ev);

    CHECK(begin != NULL && end != NULL && end >= begin);
    size_t total = (begin && end >= begin) ? (size_t)(end - begin) : 0;
    CHECK(total == 1600);
    if (total == 1600) {
        int counts[8] = { 0 };
        int unknown = 0;
        for (size_t i = 0; i < total; i++) {
            int found = 0;
            for (int j = 0; j < 8; j++) {
                if (begin[i] == dummy_fns[j]) { counts[j]++; found = 1; break; }
            }
            if (!found) unknown++;
        }
        CHECK(unknown == 0);
        for (int j = 0; j < 8; j++) CHECK(counts[j] == 200);
    }
    if (begin) p_free(begin);
}

/* ---- H13E-8: NULL ExceptionRecord + __FrameUnwindFilter set_terminate ---- */
typedef int (__cdecl *cxx_filter_fn)(EXCEPTION_POINTERS *, const void *, int, void **);
typedef BOOL (__cdecl *cxx_rethrow_fn)(EXCEPTION_POINTERS *);
typedef int (__cdecl *frame_unwind_filter_fn)(EXCEPTION_POINTERS *);
typedef void (__cdecl *term_handler_t)(void);
typedef term_handler_t (__cdecl *set_term_fn)(term_handler_t);

static void __cdecl custom_terminate_handler(void)
{
    ExitProcess(42);
}

static int run_unwind_term_child(void)
{
    HMODULE m = GetModuleHandleA("msvcrt.dll");
    set_term_fn p_set_term = (set_term_fn)GetProcAddress(m, "set_terminate");
    frame_unwind_filter_fn p_fuf = (frame_unwind_filter_fn)GetProcAddress(m, "__FrameUnwindFilter");
    if (!p_set_term || !p_fuf) return 98;
    p_set_term(custom_terminate_handler);
    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof(rec));
    rec.ExceptionCode = 0xE06D7363u;
    EXCEPTION_POINTERS ep = { &rec, NULL };
    p_fuf(&ep);
    return 99;
}

static void test_h13e8_eh_null_and_terminate(void)
{
    HMODULE m = GetModuleHandleA("msvcrt.dll");
    cxx_filter_fn p_filter = (cxx_filter_fn)GetProcAddress(m, "__CxxExceptionFilter");
    cxx_rethrow_fn p_rethrow = (cxx_rethrow_fn)GetProcAddress(m, "__CxxDetectRethrow");
    CHECK(p_filter && p_rethrow);
    if (!p_filter || !p_rethrow) return;

    EXCEPTION_POINTERS empty_ep = { NULL, NULL };
    CHECK(p_filter(NULL, NULL, 0, NULL) == 0);
    CHECK(p_filter(&empty_ep, NULL, 0, NULL) == 0);
    CHECK(p_rethrow(NULL) == FALSE);
    CHECK(p_rethrow(&empty_ep) == FALSE);

    /* Spawn self with --unwind-term and verify __FrameUnwindFilter invokes set_terminate (exit 42) */
    char exe[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, exe, sizeof(exe));
    CHECK(len > 0 && len < sizeof(exe));
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --unwind-term", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok);
    if (ok) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 5000);
        CHECK(wr == WAIT_OBJECT_0);
        DWORD code = 0;
        CHECK(GetExitCodeProcess(pi.hProcess, &code));
        CHECK(code == 42);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--unwind-term") == 0)
        return run_unwind_term_child();

    const char *only = (argc >= 3 && strcmp(argv[1], "--only") == 0) ? argv[2] : NULL;
    if (!only || strcmp(only, "h13e1") == 0)  test_h13e1_vfwscanf();
    if (!only || strcmp(only, "h13e10") == 0) test_h13e10_scanf_0inf();
    if (!only || strcmp(only, "h13e3") == 0)  test_h13e3_rtti_page_edge();
    if (!only || strcmp(only, "h13e4") == 0)  test_h13e4_dllonexit();
    if (!only || strcmp(only, "h13e8") == 0)  test_h13e8_eh_null_and_terminate();

    if (fails) {
        printf("TEST_H13_W6B1_SCANF_EH_1440 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H13_W6B1_SCANF_EH_1440 OK\n");
    return 0;
}
